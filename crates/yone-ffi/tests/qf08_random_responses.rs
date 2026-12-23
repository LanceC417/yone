//! QF-08: random credential sentinels through the real exported C ABI responses.
//!
//! This binary calls only `yone_invoke_json` and releases every non-null reply
//! with `yone_string_free`. Each test process has one test, so there is no
//! sibling state in the process-wide registry. The random tokens come from
//! `/dev/urandom`; there is deliberately no predicted fallback. No input,
//! reply, or generated token is written to stdout/stderr, files, or failure
//! messages. Assertions name the surface and sentinel index only.

use serde_json::{json, Value};
use std::ffi::{CStr, CString};
use std::fs::File;
use std::io::Read;
use std::os::raw::c_char;
use yone_ffi::{yone_invoke_json, yone_string_free};

const _: unsafe extern "C" fn(*const c_char) -> *mut c_char = yone_invoke_json;
const _: unsafe extern "C" fn(*mut c_char) = yone_string_free;

const ROUNDS: usize = 24;
const SECRET_BODY_BYTES: usize = 32;
const BUSINESS_BODY_BYTES: usize = 16;

struct OsEntropy {
    source: File,
}

impl OsEntropy {
    fn open() -> Self {
        Self {
            source: File::open("/dev/urandom").expect("QF-08 needs the OS CSPRNG"),
        }
    }

    fn token(&mut self, prefix: &str, body_bytes: usize) -> String {
        const ALPHABET: &[u8; 62] =
            b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
        let mut token = String::from(prefix);
        let mut body = 0;
        while body < body_bytes {
            let mut byte = [0u8; 1];
            self.source
                .read_exact(&mut byte)
                .expect("read entropy from the OS CSPRNG");
            // 248 = 62 * 4: rejection sampling removes modulo bias.
            if byte[0] < 248 {
                token.push(ALPHABET[(byte[0] % 62) as usize] as char);
                body += 1;
            }
        }
        token
    }

    fn secret(&mut self) -> String {
        // 62^32 is roughly 190.5 bits of min-entropy per token; the prefix is
        // fixed and public so diagnostics can identify the sentinel family.
        self.token("yoneqs", SECRET_BODY_BYTES)
    }

    fn business(&mut self, role: &str) -> String {
        format!("{role}{}", self.token("edge", BUSINESS_BODY_BYTES))
    }

    fn business_domain_label(&mut self, role: &str) -> String {
        self.business(role).to_ascii_lowercase()
    }
}

// Owns one non-null reply from the exported symbol. Drop frees it exactly once.
struct Reply {
    pointer: *mut c_char,
}

impl Reply {
    fn invoke(request: &Value) -> (Self, String, Value) {
        let encoded = serde_json::to_string(request).expect("test request serializes");
        let input = CString::new(encoded).expect("serialized JSON has no interior NUL");
        let pointer = unsafe { yone_invoke_json(input.as_ptr()) };
        assert!(
            !pointer.is_null(),
            "C ABI v1 must never return a null reply"
        );
        let reply = Self { pointer };
        let raw = unsafe { CStr::from_ptr(pointer) }
            .to_str()
            .expect("reply must be valid UTF-8")
            .to_owned();
        let value: Value = match serde_json::from_str(&raw) {
            Ok(value) => value,
            Err(error) => panic!("QF-08 C ABI reply was not JSON: {error}"),
        };
        (reply, raw, value)
    }
}

impl Drop for Reply {
    fn drop(&mut self) {
        unsafe { yone_string_free(self.pointer) };
    }
}

fn data(value: &Value) -> &Value {
    assert!(
        value.get("ok").and_then(Value::as_bool) == Some(true),
        "QF-08 expected a successful C ABI response"
    );
    value
        .get("data")
        .unwrap_or_else(|| panic!("QF-08 successful response lacked data"))
}

fn error_code(value: &Value, expected: &str) {
    assert_eq!(
        value.get("ok").and_then(Value::as_bool),
        Some(false),
        "QF-08 expected an error response ({expected})"
    );
    assert_eq!(
        value.pointer("/error/code").and_then(Value::as_str),
        Some(expected),
        "QF-08 unexpected C ABI error code"
    );
}

fn assert_omits(round: usize, surface: &str, raw: &str, secrets: &[String]) {
    // Secret bodies are ASCII alphanumerics. Fold both sides so a case-changed
    // leak cannot pass. Also inspect decoded JSON strings: a leak encoded with
    // JSON Unicode escapes would not appear literally in the wire text. Never
    // include the reply or a sentinel in the panic.
    let folded = raw.to_ascii_lowercase();
    let parsed: Value = serde_json::from_str(raw).expect("validated reply must remain valid JSON");
    let mut decoded_strings = Vec::new();
    collect_json_strings(&parsed, &mut decoded_strings);
    for (index, secret) in secrets.iter().enumerate() {
        let folded_secret = secret.to_ascii_lowercase();
        assert!(
            !folded.contains(&folded_secret),
            "QF-08 C ABI round {round}: {surface} wire text leaked sentinel #{index}"
        );
        assert!(
            decoded_strings
                .iter()
                .all(|text| !text.contains(&folded_secret)),
            "QF-08 C ABI round {round}: {surface} decoded JSON string leaked sentinel #{index}"
        );
    }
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

#[test]
fn random_secrets_stay_out_of_real_c_abi_errors_explanations_and_lifecycle() {
    let mut rng = OsEntropy::open();
    // Positive/negative controls for the audit itself. A random ordinary token
    // is accepted; a case-changed wire leak and a JSON-Unicode-escaped leak are
    // both rejected. The caught panic messages contain only the surface label
    // and sentinel index, never the generated token.
    let audit_secret = rng.secret();
    let audit_ordinary = rng.business("ordinary");
    let ordinary_reply = json!({"value": audit_ordinary}).to_string();
    assert_omits(
        0,
        "synthetic ordinary control",
        &ordinary_reply,
        std::slice::from_ref(&audit_secret),
    );
    let changed_case = json!({"value": audit_secret.to_ascii_uppercase()}).to_string();
    assert!(
        std::panic::catch_unwind(|| {
            assert_omits(
                0,
                "synthetic wire leak",
                &changed_case,
                std::slice::from_ref(&audit_secret),
            )
        })
        .is_err(),
        "QF-08 audit failed to reject a case-changed wire leak"
    );
    let escaped: String = audit_secret
        .chars()
        .map(|character| format!("\\u{:04x}", character as u32))
        .collect();
    let escaped_reply = format!("{{{{\"value\":\"{escaped}\"}}}}");
    assert!(
        std::panic::catch_unwind(|| {
            assert_omits(
                0,
                "synthetic escaped leak",
                &escaped_reply,
                std::slice::from_ref(&audit_secret),
            )
        })
        .is_err(),
        "QF-08 audit failed to reject a JSON-escaped secret leak"
    );
    for round in 1..=ROUNDS {
        // Two separate credentials must both remain hidden, including when
        // duplicate-outbound diagnostics still identify the ordinary name.
        let mode_secret = rng.secret();
        let duplicate_password_a = rng.secret();
        let duplicate_password_b = rng.secret();
        let duplicate_name = rng.business("dupNode");
        let duplicate_secrets = vec![duplicate_password_a.clone(), duplicate_password_b.clone()];

        let bad_mode = format!(
            "mode: {mode_secret}
rules:
  - MATCH,DIRECT
"
        );
        let (guard, raw, value) = Reply::invoke(&json!({
            "method": "runtime.create",
            "params": {"config": bad_mode}
        }));
        assert_omits(
            round,
            "runtime.create UNSUPPORTED_MODE",
            &raw,
            &[mode_secret],
        );
        error_code(&value, "UNSUPPORTED_MODE");
        drop(guard);

        let duplicate_config = format!(
            r#"mixed-port: 0
proxies:
  - name: {duplicate_name}
    type: trojan
    server: first.invalid
    port: 443
    password: {duplicate_password_a}
  - name: {duplicate_name}
    type: trojan
    server: second.invalid
    port: 443
    password: {duplicate_password_b}
rules:
  - MATCH,DIRECT
"#
        );
        let (guard, raw, value) = Reply::invoke(&json!({
            "method": "runtime.create",
            "params": {"config": duplicate_config}
        }));
        assert_omits(
            round,
            "runtime.create DUPLICATE_OUTBOUND",
            &raw,
            &duplicate_secrets,
        );
        error_code(&value, "DUPLICATE_OUTBOUND");
        assert!(
            raw.contains(duplicate_name.as_str())
                && raw.contains("is declared more than once"),
            "QF-08 C ABI round {round}: duplicate-outbound diagnostic hid the ordinary outbound name"
        );
        drop(guard);

        let node_name = rng.business("node");
        let group_name = rng.business("group");
        let exact_label = rng.business_domain_label("exact");
        let tuning_section = rng.business("tuning");
        let exact_domain = format!("{exact_label}.example");
        // server, password, uuid, proxy auth-header, websocket path,
        // websocket Authorization value, group subscription URL, tuning token.
        let secrets: Vec<String> = (0..8).map(|_| rng.secret()).collect();
        let group_probe = format!("{group_name}.example");
        let config = format!(
            r#"mode: rule
mixed-port: 0
bind-address: 127.0.0.1
proxies:
  - name: {node_name}
    type: trojan
    server: {server}
    port: 443
    password: {password}
    uuid: {uuid}
    auth-header: "Bearer {auth_header}"
    ws-opts:
      path: "/{ws_path}"
      headers:
        Authorization: "Bearer {ws_auth}"
proxy-groups:
  - name: {group_name}
    type: select
    proxies: [{node_name}]
    url: "https://example.invalid/{subscription_url}"
{tuning_section}:
  token: {tuning_token}
rules:
  - DOMAIN,{exact_domain},{node_name}
  - DOMAIN,{group_probe},{group_name}
  - MATCH,DIRECT
"#,
            server = &secrets[0],
            password = &secrets[1],
            uuid = &secrets[2],
            auth_header = &secrets[3],
            ws_path = &secrets[4],
            ws_auth = &secrets[5],
            subscription_url = &secrets[6],
            tuning_token = &secrets[7],
        );
        for (index, secret) in secrets.iter().enumerate() {
            assert!(
                config.contains(secret.as_str()),
                "QF-08 C ABI round {round}: success fixture did not contain sentinel #{index}"
            );
        }

        let (created, raw, value) = Reply::invoke(&json!({
            "method": "runtime.create",
            "params": {"config": config}
        }));
        assert_omits(round, "runtime.create success response", &raw, &secrets);
        let created_data = data(&value);
        let runtime = created_data
            .get("runtime")
            .and_then(Value::as_u64)
            .unwrap_or_else(|| panic!("QF-08 round {round}: create response lacked runtime id"));
        assert!(
            runtime > 0,
            "QF-08 round {round}: runtime ids are allocated from one"
        );
        assert_eq!(
            created_data
                .pointer("/summary/rule_count")
                .and_then(Value::as_u64),
            Some(3),
            "QF-08 round {round}: created summary rule_count"
        );
        assert_eq!(
            created_data
                .pointer("/summary/mixed_port")
                .and_then(Value::as_u64),
            Some(0),
            "QF-08 round {round}: created summary mixed_port"
        );
        for (label, business) in [
            ("proxy node name", &node_name),
            ("proxy group name", &group_name),
            ("rule host", &exact_domain),
            ("ignored section name", &tuning_section),
        ] {
            assert!(
                raw.contains(business.as_str()),
                "QF-08 C ABI round {round}: create response hid random ordinary {label}"
            );
        }
        drop(created);

        let (explained, raw, value) = Reply::invoke(&json!({
            "method": "runtime.explain",
            "params": {"runtime": runtime, "host": exact_domain, "port": 443}
        }));
        assert_omits(round, "runtime.explain response", &raw, &secrets);
        let decision = data(&value);
        let textual_rule = format!("DOMAIN,{exact_domain},{node_name}");
        assert!(
            decision.get("host").and_then(Value::as_str) == Some(exact_domain.as_str())
                && decision.get("target").and_then(Value::as_str) == Some(node_name.as_str())
                && decision.get("action").and_then(Value::as_str) == Some("UNSUPPORTED_TARGET")
                && decision.get("rule").and_then(Value::as_str) == Some(textual_rule.as_str()),
            "QF-08 C ABI round {round}: explain lost ordinary host or named-target classification"
        );
        drop(explained);

        // Every remaining response is also checked: lifecycle/status fields must
        // not acquire summaries, raw config, or diagnostics when serialized.
        let started = Reply::invoke(&json!({
            "method": "runtime.start",
            "params": {"runtime": runtime}
        }));
        assert_omits(round, "runtime.start status", &started.1, &secrets);
        let running = data(&started.2);
        assert!(
            running.get("state").and_then(Value::as_str) == Some("running"),
            "QF-08 C ABI round {round}: start must expose running state"
        );
        let address = running
            .get("mixed_address")
            .and_then(Value::as_str)
            .map(str::to_owned)
            .unwrap_or_default();
        assert!(
            address.starts_with("127.0.0.1:") && !address.ends_with(":0"),
            "QF-08 C ABI round {round}: start must expose a bound loopback address"
        );
        drop(started);

        for (method, surface) in [
            ("runtime.status", "runtime.status while running"),
            ("runtime.stop", "runtime.stop status"),
            ("runtime.destroy", "runtime.destroy final status"),
        ] {
            let (guard, raw, value) = Reply::invoke(&json!({
                "method": method,
                "params": {"runtime": runtime}
            }));
            assert_omits(round, surface, &raw, &secrets);
            let response = data(&value);
            if method == "runtime.status" {
                assert!(
                    response.get("state").and_then(Value::as_str) == Some("running")
                        && response.get("mixed_address").and_then(Value::as_str)
                            == Some(address.as_str()),
                    "QF-08 C ABI round {round}: status must preserve running loopback state"
                );
            } else if method == "runtime.stop" {
                assert!(
                    response.get("state").and_then(Value::as_str) == Some("stopped")
                        && response.get("mixed_address").is_some_and(Value::is_null),
                    "QF-08 C ABI round {round}: stop must expose stopped state and no address"
                );
            } else {
                assert!(
                    response.get("destroyed").and_then(Value::as_bool) == Some(true)
                        && response
                            .pointer("/final_status/state")
                            .and_then(Value::as_str)
                            == Some("stopped"),
                    "QF-08 C ABI round {round}: destroy must expose cleanup state"
                );
            }
            drop(guard);
        }

        // The destroyed handle is absent through the same exported symbol and
        // its error does not retain any old configuration or credentials.
        let (guard, raw, value) = Reply::invoke(&json!({
            "method": "runtime.status",
            "params": {"runtime": runtime}
        }));
        assert_omits(round, "post-destroy RUNTIME_NOT_FOUND", &raw, &secrets);
        error_code(&value, "RUNTIME_NOT_FOUND");
        drop(guard);
    }
}
