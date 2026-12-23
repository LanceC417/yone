//! Small bounded configuration readers shared by CLI commands.

use std::io::Read;

use serde_json::{json, Value};
use yone_import::ImportReport;

/// Read at most `limit` bytes and reject larger inputs without loading them.
pub fn read_bounded<R: Read>(mut reader: R, limit: usize) -> Result<Vec<u8>, &'static str> {
    let mut data = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        let n = reader.read(&mut chunk).map_err(|_| "READ_FAILED")?;
        if n == 0 {
            return Ok(data);
        }
        if data.len().saturating_add(n) > limit {
            return Err("INPUT_TOO_LARGE");
        }
        data.extend_from_slice(&chunk[..n]);
    }
}

/// Decode a bounded UTF-8 configuration. Invalid encoding is never echoed.
pub fn decode_config(bytes: &[u8]) -> Result<&str, &'static str> {
    std::str::from_utf8(bytes).map_err(|_| "CONFIG_NOT_UTF8")
}

/// Project an import report to metadata only. This is the CLI preview
/// boundary: node names/endpoints are shown, but no credentials, plugin
/// options, raw input, or YAML export body can cross it.
pub fn redacted_import_preview(report: &ImportReport) -> Value {
    json!({
        "format": report.format.as_str(),
        "base64_layers": report.base64_layers,
        "inner_format": report.inner_format.map(|format| format.as_str()),
        "nodes": report.nodes.iter().map(|node| json!({
            "name": node.name,
            "server": node.server,
            "port": node.port,
            "protocol": node.protocol_name(),
        })).collect::<Vec<_>>(),
        "rejected": report.rejected.iter().map(|item| json!({
            "index": item.index,
            "code": item.error.code(),
            "message": item.error.description(),
        })).collect::<Vec<_>>(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_reader_accepts_exact_limit_and_rejects_more() {
        let exact = vec![b'a'; 16];
        assert_eq!(read_bounded(&exact[..], 16).unwrap().len(), 16);
        let over = vec![b'a'; 17];
        assert_eq!(read_bounded(&over[..], 16).unwrap_err(), "INPUT_TOO_LARGE");
    }

    #[test]
    fn invalid_utf8_is_rejected_without_echo() {
        assert_eq!(decode_config(&[0xff, 0xfe]).unwrap_err(), "CONFIG_NOT_UTF8");
    }

    #[test]
    fn import_preview_never_contains_credentials() {
        let report = yone_import::import_subscription(
            b"ss://YWVzLTEyOC1nY206c3VwZXItc2VjcmV0@proxy.example:8388#Node",
        )
        .unwrap();
        let value = redacted_import_preview(&report);
        let rendered = serde_json::to_string(&value).unwrap();
        assert!(!rendered.contains("super-secret"));
        assert!(!rendered.contains("YWVz"));
        assert_eq!(value["nodes"][0]["name"], "Node");
        assert_eq!(value["nodes"][0]["protocol"], "ss");
        assert_eq!(value["nodes"][0]["server"], "proxy.example");
    }
}
