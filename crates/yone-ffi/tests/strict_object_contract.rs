//! Strict JSON object contract at the real C ABI boundary.
//!
//! One test owns a fresh process because the runtime registry is process-wide.
//! It drives only yone_invoke_json / yone_string_free, never private helpers.

use serde_json::{json, Value};
use std::ffi::{CStr, CString};
use yone_ffi::{yone_abi_version, yone_invoke_json, yone_string_free};

const VALID_CONFIG: &str =
    "mixed-port: 0\nrules:\n  - DOMAIN-SUFFIX,blocked.invalid,REJECT\n  - MATCH,DIRECT\n";
const BAD_CONFIG: &str = "mode: [unterminated";
const INVALID_REQUEST_OBJECT: &str =
    "request must be a JSON object with a string method and optional params";
const INVALID_REQUEST_SYNTAX: &str = "request is not valid JSON";
const INVALID_PARAMS_SCHEMA: &str = "params do not match the method schema";
const INVALID_PARAMS_INFO: &str = "core.info takes no params";

fn invoke(request: &str) -> Value {
    let encoded = CString::new(request).expect("request must not contain an interior NUL");
    let pointer = unsafe { yone_invoke_json(encoded.as_ptr()) };
    assert!(!pointer.is_null(), "C ABI v1 must return a non-null reply");
    let text = unsafe { CStr::from_ptr(pointer) }
        .to_str()
        .expect("reply must be UTF-8")
        .to_owned();
    unsafe { yone_string_free(pointer) };
    serde_json::from_str(&text)
        .unwrap_or_else(|error| panic!("reply is not JSON ({error}): {text}"))
}

fn quoted(text: &str) -> String {
    serde_json::to_string(text).expect("string encodes as JSON")
}

fn expect_ok(reply: &Value) -> &Value {
    let object = reply.as_object().expect("reply must be an object");
    assert_eq!(object.len(), 2, "success envelope shape: {reply}");
    assert_eq!(
        object.get("ok").and_then(Value::as_bool),
        Some(true),
        "{reply}"
    );
    assert!(!object.contains_key("error"), "{reply}");
    object
        .get("data")
        .unwrap_or_else(|| panic!("missing success data: {reply}"))
}

fn expect_error(reply: &Value, code: &str, message: &str) {
    let object = reply.as_object().expect("reply must be an object");
    assert_eq!(object.len(), 2, "error envelope shape: {reply}");
    assert_eq!(
        object.get("ok").and_then(Value::as_bool),
        Some(false),
        "{reply}"
    );
    assert!(!object.contains_key("data"), "{reply}");
    let error = object
        .get("error")
        .and_then(Value::as_object)
        .unwrap_or_else(|| panic!("missing error object: {reply}"));
    assert_eq!(
        error.len(),
        2,
        "unexpected or missing error fields: {reply}"
    );
    assert_eq!(
        error.get("code").and_then(Value::as_str),
        Some(code),
        "{reply}"
    );
    assert_eq!(
        error.get("message").and_then(Value::as_str),
        Some(message),
        "{reply}"
    );
}

fn invalid_params(reply: &Value) {
    expect_error(reply, "INVALID_PARAMS", INVALID_PARAMS_SCHEMA);
}

#[test]
fn strict_object_contract_through_c_abi() {
    assert_eq!(yone_abi_version(), 1);

    // Top-level JSON arrays used to deserialize positionally into Envelope or
    // the params structs. None may run a method or allocate a runtime.
    let array_cases: Vec<String> = vec![
        r#"["core.info"]"#.to_owned(),
        r#"["core.info",null]"#.to_owned(),
        format!(
            r#"["runtime.create",{{"config":{quoted}}}]"#,
            quoted = quoted(VALID_CONFIG)
        ),
        format!(r#"["runtime.create",{}]"#, quoted(VALID_CONFIG)),
        r#"["nope"]"#.to_owned(),
        r#"[false]"#.to_owned(),
        "[]".to_owned(),
        "[null]".to_owned(),
    ];
    for request in array_cases {
        expect_error(&invoke(&request), "INVALID_REQUEST", INVALID_REQUEST_OBJECT);
    }

    // The envelope itself must be a single JSON object with known fields.
    for request in [
        "null",
        "true",
        "42",
        "\"core.info\"",
        "{}",
        r#"{"params":null}"#,
        r#"{"method":null}"#,
        r#"{"method":7}"#,
        r#"{"method":["core.info"]}"#,
        r#"{"method":"core.info","extra":1}"#,
        r#"{"method":"core.info","method":"runtime.status"}"#,
        r#"{"method":"core.info","m\u0065thod":"runtime.status"}"#,
        r#"{"method":"core.info","params":null,"params":null}"#,
    ] {
        expect_error(&invoke(request), "INVALID_REQUEST", INVALID_REQUEST_OBJECT);
    }
    for request in [
        "{",
        r#"{"method":"core.info"} {}"#,
        r#"{"method":"core.info",}"#,
    ] {
        expect_error(&invoke(request), "INVALID_REQUEST", INVALID_REQUEST_SYNTAX);
    }

    // core.info accepts omitted params or an explicit JSON null only.
    assert_eq!(
        expect_ok(&invoke(r#"{"method":"core.info"}"#))
            .pointer("/name")
            .and_then(Value::as_str),
        Some("yone")
    );
    assert_eq!(
        expect_ok(&invoke(r#"{"method":"core.info","params":null}"#))
            .pointer("/abi_version")
            .and_then(Value::as_u64),
        Some(1)
    );
    for params in [
        "{}",
        "[]",
        "[\"x\"]",
        "true",
        "1",
        "\"x\"",
        r#"{"x":1,"x":2}"#,
    ] {
        let request = format!(r#"{{"method":"core.info","params":{params}}}"#);
        expect_error(&invoke(&request), "INVALID_PARAMS", INVALID_PARAMS_INFO);
    }

    // runtime.create requires a named config string. Positional params and
    // duplicate named fields (including escaped spellings) must not create.
    let valid = quoted(VALID_CONFIG);
    let bad = quoted(BAD_CONFIG);
    let create_cases = [
        format!(r#"{{"method":"runtime.create","params":[{valid}]}}"#),
        format!(r#"{{"method":"runtime.create","params":{{"config":{valid},"config":{valid}}}}}"#),
        format!(r#"{{"method":"runtime.create","params":{{"config":{bad},"config":{valid}}}}}"#),
        format!(r#"{{"method":"runtime.create","params":{{"config":{valid},"config":{bad}}}}}"#),
        format!(
            r#"{{"method":"runtime.create","params":{{"config":{valid},"con\u0066ig":{bad}}}}}"#
        ),
        format!(r#"{{"method":"runtime.create","params":{{"config":{valid},"runtime":1}}}}"#),
        r#"{"method":"runtime.create","params":{"config":42}}"#.to_owned(),
    ];
    for request in create_cases {
        invalid_params(&invoke(&request));
    }
    // A syntactically valid params object still reaches the existing strict
    // configuration parser and keeps its domain-specific error code.
    let invalid_yaml = invoke(&format!(
        r#"{{"method":"runtime.create","params":{{"config":{bad}}}}}"#
    ));
    assert_eq!(
        invalid_yaml.pointer("/error/code").and_then(Value::as_str),
        Some("CONFIG_YAML_INVALID"),
        "invalid configuration string must retain its config error: {invalid_yaml}"
    );
    for params in ["null", "{}", "[]", "true", "7", "\"x\""] {
        let request = format!(r#"{{"method":"runtime.create","params":{params}}}"#);
        invalid_params(&invoke(&request));
    }

    // No rejected call above created a runtime: the first valid create is id 1.
    let created = invoke(&format!(
        r#"{{"method":"runtime.create","params":{{"config":{valid}}}}}"#
    ));
    let id = expect_ok(&created)
        .get("runtime")
        .and_then(Value::as_u64)
        .expect("runtime id");
    assert_eq!(
        id, 1,
        "rejected requests must not allocate runtime ids: {created}"
    );

    // Named methods must receive one object. Arrays were previously mapped
    // positionally into RuntimeParams and ExplainParams, even starting or
    // destroying a runtime as a side effect.
    for method in [
        "runtime.start",
        "runtime.status",
        "runtime.stop",
        "runtime.destroy",
    ] {
        for params in [
            format!("[{id}]"),
            format!("[{id},true]"),
            format!(r#"{{"runtime":{id},"runtime":{id}}}"#),
            format!(r#"{{"runtime":{id},"run\u0074ime":{id}}}"#),
            format!(r#"{{"runtime":{id},"extra":true}}"#),
            format!(r#"{{"runtime":{id},"runtime":7}}"#),
            "null".to_owned(),
            "{}".to_owned(),
            format!(r#"[{{"runtime":{id}}}]"#),
        ] {
            let request = format!(r#"{{"method":"{method}","params":{params}}}"#);
            invalid_params(&invoke(&request));
        }
        let request = format!(r#"{{"method":"{method}"}}"#);
        invalid_params(&invoke(&request));
    }
    let explain_cases = [
        format!(r#"{{"method":"runtime.explain","params":[{id},"a.invalid",443]}}"#),
        format!(
            r#"{{"method":"runtime.explain","params":{{"runtime":{id},"host":"a.invalid","port":443,"host":"b.invalid"}}}}"#
        ),
        format!(
            r#"{{"method":"runtime.explain","params":{{"runtime":{id},"host":"a.invalid","h\u006fst":"b.invalid","port":443}}}}"#
        ),
        format!(
            r#"{{"method":"runtime.explain","params":{{"runtime":{id},"host":"a.invalid","port":443,"port":443}}}}"#
        ),
        format!(
            r#"{{"method":"runtime.explain","params":{{"runtime":{id},"host":"a.invalid","port":443,"runtime":{id}}}}}"#
        ),
        format!(r#"{{"method":"runtime.explain","params":{{"runtime":{id},"host":"a.invalid"}}}}"#),
        format!(
            r#"{{"method":"runtime.explain","params":{{"runtime":{id},"host":"a.invalid","port":443.0}}}}"#
        ),
        format!(
            r#"{{"method":"runtime.explain","params":{{"runtime":{id},"host":"a.invalid","port":true}}}}"#
        ),
        r#"{"method":"runtime.explain","params":null}"#.to_owned(),
        r#"{"method":"runtime.explain","params":[]}"#.to_owned(),
    ];
    for request in explain_cases {
        invalid_params(&invoke(&request));
    }

    // The rejected lifecycle calls above must leave runtime 1 stopped and usable.
    let status_request = format!(r#"{{"method":"runtime.status","params":{{"runtime":{id}}}}}"#);
    let status = invoke(&status_request);
    assert_eq!(
        expect_ok(&status).get("state").and_then(Value::as_str),
        Some("stopped"),
        "rejected lifecycle params must not change state: {status}"
    );
    let explain_request = format!(
        r#"{{"method":"runtime.explain","params":{{"runtime":{id},"host":"a.blocked.invalid","port":443}}}}"#
    );
    assert_eq!(
        expect_ok(&invoke(&explain_request))
            .get("action")
            .and_then(Value::as_str),
        Some("REJECT")
    );
    let lifecycle = |method: &str| {
        invoke(&format!(
            r#"{{"method":"{method}","params":{{"runtime":{id}}}}}"#
        ))
    };
    let started_reply = lifecycle("runtime.start");
    let started = expect_ok(&started_reply);
    assert_eq!(
        started.get("state").and_then(Value::as_str),
        Some("running")
    );
    let address = started
        .get("mixed_address")
        .and_then(Value::as_str)
        .expect("loopback listener address");
    assert!(
        address.starts_with("127.0.0.1:"),
        "unexpected listener: {address}"
    );
    assert_eq!(
        expect_ok(&lifecycle("runtime.status"))
            .get("state")
            .and_then(Value::as_str),
        Some("running")
    );
    assert_eq!(
        expect_ok(&lifecycle("runtime.stop"))
            .get("state")
            .and_then(Value::as_str),
        Some("stopped")
    );
    let destroyed = lifecycle("runtime.destroy");
    assert_eq!(expect_ok(&destroyed).get("destroyed"), Some(&json!(true)));
    expect_error(
        &lifecycle("runtime.status"),
        "RUNTIME_NOT_FOUND",
        "no runtime with id 1",
    );
    // Unknown methods retain their fixed response and do not accept arrays either.
    expect_error(
        &invoke(r#"["unknown"]"#),
        "INVALID_REQUEST",
        INVALID_REQUEST_OBJECT,
    );
    expect_error(
        &invoke(r#"{"method":"unknown"}"#),
        "UNKNOWN_METHOD",
        "method is not a recognized Yone operation",
    );
}
