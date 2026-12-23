//! QF-08: OS-random request sentinels must not be echoed by real C ABI errors.
//!
//! Malformed envelopes, wrong parameter types, unknown fields and unknown
//! methods are rejected before any runtime can be allocated. The checks below
//! use only the exported C symbols. Random sentinels come from /dev/urandom;
//! no input, reply or sentinel is written to output or failure diagnostics.

use serde_json::{json, Map, Value};
use std::ffi::{CStr, CString};
use std::fs::File;
use std::io::Read;
use std::os::raw::c_char;
use yone_ffi::{yone_invoke_json, yone_string_free};

const _: unsafe extern "C" fn(*const c_char) -> *mut c_char = yone_invoke_json;
const _: unsafe extern "C" fn(*mut c_char) = yone_string_free;

const ROUNDS: usize = 24;
const SECRET_BODY_BYTES: usize = 32;

struct OsEntropy {
    source: File,
}

impl OsEntropy {
    fn open() -> Self {
        Self {
            source: File::open("/dev/urandom").expect("QF-08 needs the OS CSPRNG"),
        }
    }

    fn secret(&mut self) -> String {
        const ALPHABET: &[u8; 62] =
            b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
        let mut token = String::from("yoneqs");
        let mut body = 0;
        while body < SECRET_BODY_BYTES {
            let mut byte = [0u8; 1];
            self.source
                .read_exact(&mut byte)
                .expect("read entropy from the OS CSPRNG");
            // 248 = 62 * 4, so rejection sampling removes modulo bias.
            if byte[0] < 248 {
                token.push(ALPHABET[(byte[0] % 62) as usize] as char);
                body += 1;
            }
        }
        // 62^32 is about 190.5 bits of min-entropy; the public prefix identifies
        // this sentinel family without adding any predictable secret bytes.
        token
    }
}

struct Reply {
    pointer: *mut c_char,
}

impl Reply {
    fn invoke(request: &Value) -> (String, Value) {
        let encoded = serde_json::to_string(request).expect("test request serializes");
        let input = CString::new(encoded).expect("serialized JSON has no interior NUL");
        let pointer = unsafe { yone_invoke_json(input.as_ptr()) };
        assert!(
            !pointer.is_null(),
            "C ABI v1 must never return a null reply"
        );
        // Own the reply immediately so every later assertion also frees it.
        let reply = Self { pointer };
        let raw = unsafe { CStr::from_ptr(reply.pointer) }
            .to_str()
            .expect("reply must be valid UTF-8")
            .to_owned();
        let value = match serde_json::from_str(&raw) {
            Ok(value) => value,
            Err(error) => panic!("QF-08 C ABI reply was not JSON: {error}"),
        };
        (raw, value)
    }
}

impl Drop for Reply {
    fn drop(&mut self) {
        unsafe { yone_string_free(self.pointer) };
    }
}

fn expect_error_code(value: &Value, expected: &str, surface: &str) {
    assert_eq!(
        value.get("ok").and_then(Value::as_bool),
        Some(false),
        "{surface}: expected a C ABI error"
    );
    assert_eq!(
        value.pointer("/error/code").and_then(Value::as_str),
        Some(expected),
        "{surface}: unexpected C ABI error code"
    );
    assert!(
        value.pointer("/error/rule_index").is_none(),
        "{surface}: request-shape error must not carry a rule index"
    );
    assert!(
        value
            .pointer("/error/message")
            .and_then(Value::as_str)
            .is_some(),
        "{surface}: C ABI error must keep a diagnostic message"
    );
}

fn collect_json_strings(value: &Value, out: &mut Vec<String>) {
    match value {
        Value::String(text) => out.push(text.to_ascii_lowercase()),
        Value::Array(items) => {
            for item in items {
                collect_json_strings(item, out);
            }
        }
        Value::Object(fields) => {
            for (key, value) in fields {
                out.push(key.to_ascii_lowercase());
                collect_json_strings(value, out);
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

fn echoes_secret(raw: &str, parsed: &Value, secret: &str) -> bool {
    let folded = secret.to_ascii_lowercase();
    if raw.to_ascii_lowercase().contains(&folded) {
        return true;
    }
    let mut strings = Vec::new();
    collect_json_strings(parsed, &mut strings);
    // Also inspect decoded text so JSON Unicode escapes cannot mask an echo.
    strings.iter().any(|text| text.contains(&folded))
}

fn object_with_secret_field(secret: &str) -> Value {
    let mut object = Map::new();
    object.insert(secret.to_owned(), Value::Bool(true));
    object.insert("runtime".to_owned(), json!(1));
    Value::Object(object)
}

fn object_with_secret_key(secret: &str) -> Value {
    let mut object = Map::new();
    object.insert(secret.to_owned(), Value::Bool(true));
    object.insert("method".to_owned(), json!("runtime.status"));
    Value::Object(object)
}

#[test]
fn malformed_requests_do_not_echo_random_sentinels_through_the_real_c_abi() {
    let mut rng = OsEntropy::open();
    let mut failures: Vec<String> = Vec::new();
    for round in 0..ROUNDS {
        let secret = rng.secret();
        let surfaces: Vec<(&str, &str, Value)> = vec![
            (
                "unknown method",
                "UNKNOWN_METHOD",
                json!({"method": secret}),
            ),
            (
                "wrong runtime type",
                "INVALID_PARAMS",
                json!({"method": "runtime.start", "params": {"runtime": secret}}),
            ),
            (
                "invalid config YAML value",
                "CONFIG_YAML_INVALID",
                json!({"method": "runtime.create", "params": {"config": secret}}),
            ),
            (
                "wrong params type",
                "INVALID_PARAMS",
                json!({"method": "runtime.status", "params": secret}),
            ),
            (
                "core.info unexpected params",
                "INVALID_PARAMS",
                json!({"method": "core.info", "params": secret}),
            ),
            (
                "wrong explain port type",
                "INVALID_PARAMS",
                json!({"method": "runtime.explain", "params": {"runtime": 1, "host": "example.com", "port": secret}}),
            ),
            (
                "unknown params field",
                "INVALID_PARAMS",
                json!({"method": "runtime.start", "params": object_with_secret_field(&secret)}),
            ),
            (
                "unknown envelope field",
                "INVALID_REQUEST",
                json!(object_with_secret_key(&secret)),
            ),
        ];
        for (surface, expected_code, request) in surfaces {
            // Validate the request actually contains the sentinel as encoded;
            // otherwise a non-echo would be vacuous. No value is printed.
            assert!(
                serde_json::to_string(&request)
                    .expect("request serializes")
                    .contains(&secret),
                "QF-08 request fixture lost its sentinel"
            );
            let (raw, parsed) = Reply::invoke(&request);
            expect_error_code(&parsed, expected_code, surface);
            if echoes_secret(&raw, &parsed, &secret) {
                // Name only the diagnostic surface, never the sentinel or reply.
                failures.push(format!("round {round}: {surface}"));
            }
        }
    }
    assert!(
        failures.is_empty(),
        "QF-08 real C ABI request errors echoed random sentinels on: {}",
        failures.join("; ")
    );
}

#[test]
fn ordinary_business_names_remain_visible_after_malformed_requests() {
    // Sanitizing errors must not erase ordinary successful configuration output.
    let config = "mode: rule\nmixed-port: 0\nproxies:\n  - name: edge-control-node\n    type: socks5\n    server: example.com\n    port: 1080\nrules:\n  - MATCH,edge-control-node\n";
    let request = json!({"method": "runtime.create", "params": {"config": config}});
    let (raw, parsed) = Reply::invoke(&request);
    assert_eq!(
        parsed.get("ok").and_then(Value::as_bool),
        Some(true),
        "ordinary valid config must create"
    );
    assert_eq!(
        parsed
            .pointer("/data/summary/declared_outbounds/0/name")
            .and_then(Value::as_str),
        Some("edge-control-node"),
        "ordinary declared business name must remain diagnosable"
    );
    assert!(
        raw.contains("edge-control-node"),
        "ordinary name is not stripped from success output"
    );
    let id = parsed
        .pointer("/data/runtime")
        .and_then(Value::as_u64)
        .expect("created runtime id");
    let (_, destroyed) =
        Reply::invoke(&json!({"method": "runtime.destroy", "params": {"runtime": id}}));
    assert_eq!(
        destroyed.get("ok").and_then(Value::as_bool),
        Some(true),
        "ordinary runtime cleanup"
    );
}
