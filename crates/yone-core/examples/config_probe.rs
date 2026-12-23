//! Offline, line-oriented probe for the configuration parser.
//!
//! One request per LF-terminated line: `<id> <hex>` where `<id>` is a
//! canonical positive decimal integer and `<hex>` is an even-length sequence of
//! ASCII hex digits (possibly empty). Each request gets exactly one ASCII line:
//!
//! - `<id> ok`
//! - `<id> err <CODE> <RULE_INDEX|->`
//! - `<id> invalid_utf8`
//! - `<id> protocol_error <malformed_request|invalid_hex|request_too_large>`
//!
//! Only the id, a fixed keyword, the parser error code and an optional rule
//! index are ever written. Raw input, YAML, summaries, messages and
//! configuration values (including proxy passwords) are never echoed. Invalid
//! UTF-8 cannot be passed to `parse_config(&str)` and is rejected before
//! parsing; all valid UTF-8, including NUL bytes, is passed to the production
//! parser unchanged. I/O failures exit nonzero with a short stderr diagnostic.

use std::io::{self, BufRead, Write};
use std::process::ExitCode;
use yone_core::{parse_config, MAX_CONFIG_BYTES};

/// Decoded-byte cap per request; the production parser has the same cap.
const MAX_REQUEST_BYTES: usize = MAX_CONFIG_BYTES;
const MAX_HEX_DIGITS: usize = MAX_REQUEST_BYTES * 2;
/// `u64::MAX` (20 digits), one space, then at most `MAX_HEX_DIGITS`.
const MAX_LINE_BYTES: usize = 20 + 1 + MAX_HEX_DIGITS;

enum Incoming {
    Eof,
    TooLong,
    Line(Vec<u8>),
}

/// Read through the next LF while retaining at most `limit` bytes. Oversized
/// lines are consumed and reported as `TooLong` so later requests stay in sync.
fn read_line_bounded<R: BufRead>(reader: &mut R, limit: usize) -> io::Result<Incoming> {
    let mut line = Vec::new();
    let mut too_long = false;
    loop {
        let available = reader.fill_buf()?;
        if available.is_empty() {
            return Ok(if too_long {
                Incoming::TooLong
            } else if line.is_empty() {
                Incoming::Eof
            } else {
                Incoming::Line(line)
            });
        }
        let newline = available.iter().position(|&byte| byte == b'\n');
        let take = newline.unwrap_or(available.len());
        if !too_long {
            if line.len().saturating_add(take) > limit {
                too_long = true;
                line.clear();
            } else {
                line.extend_from_slice(&available[..take]);
            }
        }
        let consumed = newline.map_or(take, |at| at + 1);
        reader.consume(consumed);
        if newline.is_some() {
            return Ok(if too_long {
                Incoming::TooLong
            } else {
                Incoming::Line(line)
            });
        }
    }
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn decode_hex(text: &[u8]) -> Result<Vec<u8>, &'static str> {
    if text.len() > MAX_HEX_DIGITS {
        return Err("request_too_large");
    }
    if !text.len().is_multiple_of(2) {
        return Err("invalid_hex");
    }
    let mut decoded = Vec::with_capacity(text.len() / 2);
    for pair in text.chunks_exact(2) {
        let high = hex_nibble(pair[0]).ok_or("invalid_hex")?;
        let low = hex_nibble(pair[1]).ok_or("invalid_hex")?;
        decoded.push((high << 4) | low);
    }
    Ok(decoded)
}

fn parse_request_id(raw: &[u8]) -> Option<u64> {
    if raw.is_empty() || raw.len() > 20 || raw[0] == b'0' {
        return None;
    }
    if !raw.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let text = std::str::from_utf8(raw).ok()?;
    text.parse::<u64>().ok()
}

/// Error codes are fixed parser tokens; fail closed if a future caller ever
/// supplies something outside the line protocol alphabet.
fn stable_error_code(code: &str) -> &str {
    let mut bytes = code.bytes();
    let valid = matches!(bytes.next(), Some(b'A'..=b'Z'))
        && code.len() <= 64
        && bytes.all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b'_');
    if valid {
        code
    } else {
        "UNCLASSIFIED"
    }
}

fn respond<W: Write>(output: &mut W, line: &[u8]) -> io::Result<()> {
    let Some(split) = line.iter().position(|&byte| byte == b' ') else {
        writeln!(output, "0 protocol_error malformed_request")?;
        return output.flush();
    };
    let Some(id) = parse_request_id(&line[..split]) else {
        writeln!(output, "0 protocol_error malformed_request")?;
        return output.flush();
    };
    let decoded = match decode_hex(&line[split + 1..]) {
        Ok(bytes) => bytes,
        Err(reason) => {
            writeln!(output, "{id} protocol_error {reason}")?;
            return output.flush();
        }
    };
    let Ok(source) = std::str::from_utf8(&decoded) else {
        writeln!(output, "{id} invalid_utf8")?;
        return output.flush();
    };
    match parse_config(source) {
        // Deliberately discard Config and its summary: only the outcome crosses
        // the probe boundary, never config fields, outbound names or passwords.
        Ok(_) => writeln!(output, "{id} ok")?,
        Err(error) => {
            let code = stable_error_code(&error.code);
            match error.rule_index {
                Some(index) => writeln!(output, "{id} err {code} {index}")?,
                None => writeln!(output, "{id} err {code} -")?,
            }
        }
    }
    output.flush()
}

fn serve<R: BufRead, W: Write>(mut input: R, mut output: W) -> io::Result<()> {
    loop {
        match read_line_bounded(&mut input, MAX_LINE_BYTES)? {
            Incoming::Eof => return Ok(()),
            Incoming::TooLong => {
                writeln!(output, "0 protocol_error request_too_large")?;
                output.flush()?;
            }
            Incoming::Line(line) => respond(&mut output, &line)?,
        }
    }
}

fn main() -> ExitCode {
    let stdin = io::stdin();
    let stdout = io::stdout();
    match serve(stdin.lock(), stdout.lock()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            let _ = writeln!(io::stderr(), "config_probe: I/O error: {error}");
            ExitCode::FAILURE
        }
    }
}
