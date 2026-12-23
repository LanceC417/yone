//! Offline, line-oriented probe for configuration models and route decisions.
//!
//! Request: `<id> <config_hex> <host_hex> <port>` (LF terminated). Config and
//! host are decoded UTF-8 hex; the port is canonical decimal (0 accepted so
//! the decision API can report INVALID_PORT after host normalization).
//! Every response is one JSON object keyed by the numeric id. The probe
//! returns only normalized rule/summary fields and decision/error codes: raw
//! input, messages, credentials and parser-owned diagnostics never cross it.
//! Panics are contained at this development boundary and reported as a flag.

use serde_json::{json, Value};
use std::io::{self, BufRead, Write};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::process::ExitCode;
use yone_core::{parse_config, Config, MAX_CONFIG_BYTES};

const MAX_HOST_BYTES: usize = 4096;
const MAX_DECODED_LINE: usize = 20 + 1 + MAX_CONFIG_BYTES * 2 + 1 + MAX_HOST_BYTES * 2 + 1 + 5;
const RESPONSE_LIMIT_LINE: &str = "{\"id\":0,\"protocol_error\":\"malformed_request\"}";

enum Incoming {
    Eof,
    TooLong,
    Line(Vec<u8>),
}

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

fn nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn decode_hex(text: &[u8], max_bytes: usize) -> Result<Vec<u8>, &'static str> {
    if text.len() > max_bytes.saturating_mul(2) {
        return Err("request_too_large");
    }
    if !text.len().is_multiple_of(2) {
        return Err("invalid_hex");
    }
    let mut decoded = Vec::with_capacity(text.len() / 2);
    for pair in text.chunks_exact(2) {
        let Some(high) = nibble(pair[0]) else {
            return Err("invalid_hex");
        };
        let Some(low) = nibble(pair[1]) else {
            return Err("invalid_hex");
        };
        decoded.push((high << 4) | low);
    }
    Ok(decoded)
}

fn parse_id(raw: &[u8]) -> Option<u64> {
    if raw.is_empty() || raw.len() > 20 || raw[0] == b'0' || !raw.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(raw).ok()?.parse::<u64>().ok()
}

fn parse_port(raw: &[u8]) -> Option<u16> {
    if raw.is_empty() || raw.len() > 5 || !raw.iter().all(u8::is_ascii_digit) {
        return None;
    }
    if raw.len() > 1 && raw[0] == b'0' {
        return None;
    }
    std::str::from_utf8(raw).ok()?.parse::<u16>().ok()
}

fn protocol(id: u64, reason: &str) -> Value {
    json!({"id": id, "protocol_error": reason})
}

fn observe(config: &Config, host: &str, port: u16) -> Value {
    let summary = config.summary();
    let parsed = json!({
        "mode": summary.mode,
        "mixed_port": summary.mixed_port,
        "bind_address": summary.bind_address,
        "log_level": summary.log_level,
        "rules": summary.rules,
        "declared_outbounds": summary.declared_outbounds,
        "ignored_sections": summary.ignored_sections,
    });
    let decision = match config.decide(host, port) {
        Ok(value) => match serde_json::to_value(&value) {
            Ok(v) => json!({"ok": v}),
            Err(_) => return json!({"panic": true}),
        },
        Err(error) => json!({"error": error.code}),
    };
    json!({"parsed": parsed, "decision": decision})
}

fn respond<W: Write>(output: &mut W, line: &[u8]) -> io::Result<()> {
    let parts: Vec<&[u8]> = line.split(|&byte| byte == b' ').collect();
    if parts.len() != 4 {
        output.write_all(RESPONSE_LIMIT_LINE.as_bytes())?;
        return Ok(());
    }
    let Some(id) = parse_id(parts[0]) else {
        output.write_all(RESPONSE_LIMIT_LINE.as_bytes())?;
        return Ok(());
    };
    let config_bytes = match decode_hex(parts[1], MAX_CONFIG_BYTES) {
        Ok(bytes) => bytes,
        Err(reason) => {
            writeln!(output, "{}", protocol(id, reason))?;
            return Ok(());
        }
    };
    let host_bytes = match decode_hex(parts[2], MAX_HOST_BYTES) {
        Ok(bytes) => bytes,
        Err(reason) => {
            writeln!(output, "{}", protocol(id, reason))?;
            return Ok(());
        }
    };
    let Some(port) = parse_port(parts[3]) else {
        writeln!(output, "{}", protocol(id, "malformed_request"))?;
        return Ok(());
    };
    let Ok(config_text) = std::str::from_utf8(&config_bytes) else {
        writeln!(output, "{}", protocol(id, "invalid_utf8"))?;
        return Ok(());
    };
    let Ok(host) = std::str::from_utf8(&host_bytes) else {
        writeln!(output, "{}", protocol(id, "invalid_utf8"))?;
        return Ok(());
    };
    let result = catch_unwind(AssertUnwindSafe(|| match parse_config(config_text) {
        Ok(config) => {
            let mut value = observe(&config, host, port);
            value["id"] = json!(id);
            value
        }
        Err(error) => {
            json!({"id": id, "parse_error": {"code": error.code, "rule_index": error.rule_index}})
        }
    }));
    let value = result.unwrap_or_else(|_| json!({"id": id, "panic": true}));
    writeln!(output, "{value}")?;
    Ok(())
}

fn serve<R: BufRead, W: Write>(mut input: R, mut output: W) -> io::Result<()> {
    loop {
        match read_line_bounded(&mut input, MAX_DECODED_LINE)? {
            Incoming::Eof => return Ok(()),
            Incoming::TooLong => {
                writeln!(output, "{}", protocol(0, "request_too_large"))?;
            }
            Incoming::Line(line) => respond(&mut output, &line)?,
        }
        output.flush()?;
    }
}

fn main() -> ExitCode {
    // Caught panics must not leak a payload (possibly containing a secret) to stderr.
    std::panic::set_hook(Box::new(|_| {}));
    let stdin = io::stdin();
    let stdout = io::stdout();
    match serve(stdin.lock(), stdout.lock()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            let _ = writeln!(io::stderr(), "decision_probe: I/O error: {error}");
            ExitCode::FAILURE
        }
    }
}
