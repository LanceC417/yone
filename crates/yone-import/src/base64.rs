//! Strict, bounded base64/base64url decoder used for share links and wrappers.

use crate::{ImportError, MAX_INPUT_BYTES};

fn is_b64_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'-' | b'_')
}

fn is_ws(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\r' | b'\n')
}

/// True when every non-whitespace byte is a base64 alphabet byte or padding.
/// This deliberately excludes URI/YAML/JSON punctuation so those formats are
/// never mistaken for a wrapper.
pub(crate) fn looks_like_base64_wrapper(text: &str) -> bool {
    let mut has_char = false;
    for b in text.bytes() {
        if is_ws(b) {
            continue;
        }
        if is_b64_byte(b) || b == b'=' {
            has_char = true;
        } else {
            return false;
        }
    }
    has_char
}

fn b64_value(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' | b'-' => Some(62),
        b'/' | b'_' => Some(63),
        _ => None,
    }
}

/// Decode standard or URL-safe base64. Whitespace is ignored; padding is
/// optional but must be canonical; URL-safe and standard alphabet characters
/// may not be mixed. Non-canonical trailing bits are rejected.
pub(crate) fn decode_base64(input: &str) -> Result<Vec<u8>, ImportError> {
    let mut chars: Vec<u8> = Vec::with_capacity(input.len());
    for b in input.bytes() {
        if !is_ws(b) {
            chars.push(b);
        }
    }
    if chars.is_empty() {
        return Ok(Vec::new());
    }

    let mut std_seen = false;
    let mut url_seen = false;
    for &b in &chars {
        match b {
            b'+' | b'/' => std_seen = true,
            b'-' | b'_' => url_seen = true,
            _ => {}
        }
    }
    if std_seen && url_seen {
        return Err(ImportError::Base64Invalid);
    }

    let first_pad = chars.iter().position(|&b| b == b'=');
    let (data_len, pad_len) = match first_pad {
        Some(pos) => {
            let pad = chars.len() - pos;
            if pad > 2 || chars[pos..].iter().any(|&b| b != b'=') {
                return Err(ImportError::Base64Invalid);
            }
            (pos, pad)
        }
        None => (chars.len(), 0),
    };
    if data_len == 0 {
        return Err(ImportError::Base64Invalid);
    }
    for &b in &chars[..data_len] {
        if b64_value(b).is_none() {
            return Err(ImportError::Base64Invalid);
        }
    }

    let rem = data_len % 4;
    if rem == 1 {
        return Err(ImportError::Base64Invalid);
    }
    if pad_len > 0 {
        if !chars.len().is_multiple_of(4) {
            return Err(ImportError::Base64Invalid);
        }
        let needed = (4 - rem) % 4;
        if pad_len != needed {
            return Err(ImportError::Base64Invalid);
        }
    }

    let decoded_len = (data_len / 4) * 3
        + match rem {
            2 => 1,
            3 => 2,
            _ => 0,
        };
    if decoded_len > MAX_INPUT_BYTES {
        return Err(ImportError::InputTooLarge);
    }
    let mut out = Vec::with_capacity(decoded_len);
    let mut i = 0;
    while i + 4 <= data_len {
        let a = b64_value(chars[i]).ok_or(ImportError::Base64Invalid)?;
        let b = b64_value(chars[i + 1]).ok_or(ImportError::Base64Invalid)?;
        let c = b64_value(chars[i + 2]).ok_or(ImportError::Base64Invalid)?;
        let d = b64_value(chars[i + 3]).ok_or(ImportError::Base64Invalid)?;
        out.push((a << 2) | (b >> 4));
        out.push((b << 4) | (c >> 2));
        out.push((c << 6) | d);
        i += 4;
    }
    match rem {
        2 => {
            let a = b64_value(chars[i]).ok_or(ImportError::Base64Invalid)?;
            let b = b64_value(chars[i + 1]).ok_or(ImportError::Base64Invalid)?;
            if b & 0x0f != 0 {
                return Err(ImportError::Base64Invalid);
            }
            out.push((a << 2) | (b >> 4));
        }
        3 => {
            let a = b64_value(chars[i]).ok_or(ImportError::Base64Invalid)?;
            let b = b64_value(chars[i + 1]).ok_or(ImportError::Base64Invalid)?;
            let c = b64_value(chars[i + 2]).ok_or(ImportError::Base64Invalid)?;
            if c & 0x03 != 0 {
                return Err(ImportError::Base64Invalid);
            }
            out.push((a << 2) | (b >> 4));
            out.push((b << 4) | (c >> 2));
        }
        0 => {}
        _ => return Err(ImportError::Base64Invalid),
    }
    Ok(out)
}
