//! Contract tests for Yone's exported C ABI (QF-07 first slice).
//!
//! These tests live outside src/lib.rs and reach the library only through the
//! exported symbols yone_invoke_json, yone_string_free, and yone_abi_version.
//! The private dispatch helper is never called here. Inputs are real
//! NUL-terminated C buffers, and every non-null reply is released through
//! yone_string_free, including when an assertion fails, via Reply's Drop.
//!
//! Deliberate gaps (not claimed as covered):
//! - Panic containment: the nested-Tokio-host test reaches the catch_unwind
//!   path through the real C symbols because blocking the FFI-owned runtime
//!   from inside another Tokio runtime panics. Other unexpected panics still
//!   rely on the same fence without a test-only fault-injection seam; no
//!   cfg(test) backend or feature-gated test command is added.
//! - Double free, freeing a pointer not returned by yone_invoke_json, and
//!   unterminated or misaligned C pointers violate the header's caller
//!   obligations. Exercising them would be undefined behavior, not a contract.
//! - No network requests are issued. Lifecycle tests use mixed-port: 0 and only
//!   bind and stop loopback listeners.

use serde_json::{json, Value};
use std::collections::HashSet;
use std::ffi::{CStr, CString};
use std::os::raw::c_char;
use std::ptr;
use std::sync::{mpsc, Mutex, MutexGuard};
use std::thread;
use std::time::Duration;
use yone_ffi::{yone_abi_version, yone_invoke_json, yone_string_free};

// Compile-time signature checks: these are the real extern "C" exports.
const _: unsafe extern "C" fn(*const c_char) -> *mut c_char = yone_invoke_json;
const _: unsafe extern "C" fn(*mut c_char) = yone_string_free;
const _: extern "C" fn() -> u32 = yone_abi_version;

const ABI_VERSION_V1: u32 = 1;
const MAX_REQUEST_BYTES: usize = 2 * 1024 * 1024;
const MAX_CONFIG_BYTES: usize = 1024 * 1024;
const VALID_CONFIG: &str =
    "mixed-port: 0\nrules:\n  - DOMAIN-SUFFIX,blocked.invalid,REJECT\n  - MATCH,DIRECT\n";
const WORKER_TIMEOUT: Duration = Duration::from_secs(10);

// The runtime registry and host Tokio runtime are process-wide. Every test in
// this binary holds this guard; concurrency tests spawn their own workers while
// the parent keeps holding it, so no other test interleaves FFI state.
static FFI_SERIAL: Mutex<()> = Mutex::new(());

fn serial() -> MutexGuard<'static, ()> {
    FFI_SERIAL
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

// Owns one reply returned by yone_invoke_json. Drop releases it exactly once.
struct Reply {
    pointer: *mut c_char,
}

impl Reply {
    fn from_raw(pointer: *mut c_char) -> Self {
        assert!(
            !pointer.is_null(),
            "C ABI v1 must never return a null reply"
        );
        Self { pointer }
    }

    fn text(&self) -> &str {
        let bytes = unsafe { CStr::from_ptr(self.pointer) }.to_bytes();
        std::str::from_utf8(bytes).expect("reply must be valid UTF-8")
    }

    fn json(&self) -> Value {
        let text = self.text();
        serde_json::from_str(text)
            .unwrap_or_else(|error| panic!("reply must be a JSON document ({error}): {text:?}"))
    }

    fn address(&self) -> usize {
        self.pointer as usize
    }
}

impl Drop for Reply {
    fn drop(&mut self) {
        unsafe { yone_string_free(self.pointer) };
    }
}

// Sends a Rust string as a NUL-terminated UTF-8 C string. The CString lives
// until the call returns; only the reply is retained by Reply.
fn invoke(request: &str) -> Reply {
    let encoded = CString::new(request).expect("test request must not contain an interior NUL");
    let pointer = unsafe { yone_invoke_json(encoded.as_ptr()) };
    Reply::from_raw(pointer)
}

// Sends raw C buffer bytes, including bytes that are not valid UTF-8 and
// interior NULs. The caller includes the terminating NUL.
fn invoke_raw(raw: &[u8]) -> Reply {
    assert_eq!(raw.last(), Some(&0), "raw C buffer must be NUL-terminated");
    let pointer = unsafe { yone_invoke_json(raw.as_ptr().cast::<c_char>()) };
    Reply::from_raw(pointer)
}

fn call(request: Value) -> Value {
    invoke(&request.to_string()).json()
}

fn runtime_call(method: &str, runtime: u64) -> Value {
    call(json!({ "method": method, "params": { "runtime": runtime } }))
}

fn expect_ok(reply: &Value) -> &Value {
    let object = reply
        .as_object()
        .unwrap_or_else(|| panic!("reply must be a JSON object: {reply}"));
    assert_eq!(
        object.get("ok").and_then(Value::as_bool),
        Some(true),
        "expected a success envelope: {reply}"
    );
    assert_eq!(
        object.len(),
        2,
        "success envelope must contain only ok and data: {reply}"
    );
    assert!(
        !object.contains_key("error"),
        "success envelope must not carry an error field: {reply}"
    );
    object
        .get("data")
        .unwrap_or_else(|| panic!("success envelope is missing data: {reply}"))
}

fn expect_error<'a>(reply: &'a Value, expected_code: &str) -> &'a Value {
    let object = reply
        .as_object()
        .unwrap_or_else(|| panic!("reply must be a JSON object: {reply}"));
    assert_eq!(
        object.get("ok").and_then(Value::as_bool),
        Some(false),
        "expected an error envelope with code {expected_code}: {reply}"
    );
    assert_eq!(
        object.len(),
        2,
        "error envelope must contain only ok and error: {reply}"
    );
    assert!(
        !object.contains_key("data"),
        "error envelope must not carry data: {reply}"
    );
    let error = object
        .get("error")
        .and_then(Value::as_object)
        .unwrap_or_else(|| panic!("error envelope is missing the error object: {reply}"));
    assert_eq!(
        error.get("code").and_then(Value::as_str),
        Some(expected_code),
        "unexpected error code: {reply}"
    );
    let message = error
        .get("message")
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("error.message must be a string: {reply}"));
    assert!(
        !message.is_empty(),
        "error.message must not be empty: {reply}"
    );
    for key in error.keys() {
        assert!(
            matches!(key.as_str(), "code" | "message" | "rule_index"),
            "unexpected field {key:?} in error object: {reply}"
        );
    }
    object.get("error").expect("error was checked above")
}

fn expect_plain_error<'a>(reply: &'a Value, expected_code: &str) -> &'a Value {
    let error = expect_error(reply, expected_code);
    assert!(
        error.get("rule_index").is_none(),
        "a non-rule error must not carry rule_index: {reply}"
    );
    error
}

fn assert_idle_stats(data: &Value, context: &str) {
    let stats = data
        .get("stats")
        .and_then(Value::as_object)
        .unwrap_or_else(|| panic!("{context}: status is missing the stats object: {data}"));
    for field in [
        "accepted",
        "active",
        "direct",
        "rejected",
        "unsupported",
        "failed",
        "cancelled",
        "bytes_up",
        "bytes_down",
    ] {
        assert_eq!(
            stats.get(field).and_then(Value::as_u64),
            Some(0),
            "{context}: stats.{field} must stay zero when no traffic is sent: {data}"
        );
    }
}

// Cleans up a live runtime on drop so assertion failures do not leak handles.
struct LiveRuntime {
    id: u64,
    live: bool,
}

impl LiveRuntime {
    fn create(config: &str) -> Self {
        create_live(config).0
    }

    fn id(&self) -> u64 {
        self.id
    }

    fn disarm(&mut self) {
        self.live = false;
    }
}

impl Drop for LiveRuntime {
    fn drop(&mut self) {
        if !self.live {
            return;
        }
        let request =
            json!({ "method": "runtime.destroy", "params": { "runtime": self.id } }).to_string();
        let Ok(encoded) = CString::new(request) else {
            return;
        };
        unsafe {
            let pointer = yone_invoke_json(encoded.as_ptr());
            if !pointer.is_null() {
                yone_string_free(pointer);
            }
        }
    }
}

fn create_live(config: &str) -> (LiveRuntime, Value) {
    let reply = call(json!({ "method": "runtime.create", "params": { "config": config } }));
    let id = expect_ok(&reply)
        .get("runtime")
        .and_then(Value::as_u64)
        .unwrap_or_else(|| panic!("runtime.create did not return a numeric runtime id: {reply}"));
    (LiveRuntime { id, live: true }, reply)
}

fn runtime_error(reply: &Value) -> Option<&str> {
    reply.pointer("/error/code").and_then(Value::as_str)
}

// Valid YAML that is padded with a trailing comment to exactly exact_len bytes.
fn padded_config(exact_len: usize) -> String {
    const BASE: &str = "mixed-port: 0\nrules:\n  - DOMAIN,limit.invalid,REJECT\n  - MATCH,DIRECT\n";
    let mut config = String::with_capacity(exact_len);
    config.push_str(BASE);
    config.push_str("\n# ");
    assert!(
        config.len() <= exact_len,
        "fixture length {exact_len} is smaller than its YAML prefix"
    );
    config.extend(std::iter::repeat_n('x', exact_len - config.len()));
    assert_eq!(config.len(), exact_len);
    config
}

#[test]
fn abi_version_symbol_matches_core_info_and_documented_header() {
    let _serial = serial();
    assert_eq!(yone_abi_version(), ABI_VERSION_V1);
    let reply = invoke(r#"{"method":"core.info"}"#);
    let value = reply.json();
    let data = expect_ok(&value);
    assert_eq!(data.get("name").and_then(Value::as_str), Some("yone"));
    assert_eq!(
        data.get("abi_version").and_then(Value::as_u64),
        Some(u64::from(ABI_VERSION_V1)),
        "core.info must report the ABI version exposed by yone_abi_version"
    );
    assert_eq!(
        data.get("abi_version").and_then(Value::as_u64),
        Some(u64::from(yone_abi_version()))
    );
    assert!(
        data.get("version")
            .and_then(Value::as_str)
            .is_some_and(|v| !v.is_empty()),
        "core.info must carry a non-empty version string: {value}"
    );

    // core.info accepts omitted params or explicit JSON null.
    let with_null = call(json!({"method": "core.info", "params": null}));
    let null_data = expect_ok(&with_null);
    assert_eq!(null_data.get("abi_version"), data.get("abi_version"));
    assert_eq!(null_data.get("name"), data.get("name"));
}

#[test]
fn null_request_returns_owned_invalid_request_and_null_free_is_noop() {
    let _serial = serial();
    unsafe { yone_string_free(ptr::null_mut()) };
    unsafe { yone_string_free(ptr::null_mut()) };
    let reply = Reply::from_raw(unsafe { yone_invoke_json(ptr::null()) });
    let value = reply.json();
    expect_plain_error(&value, "INVALID_REQUEST");
    drop(reply);
    // NULL free and a rejected NULL request leave the ABI usable.
    let after = call(json!({"method": "core.info"}));
    assert_eq!(
        expect_ok(&after).get("name").and_then(Value::as_str),
        Some("yone")
    );
}

#[test]
fn empty_and_whitespace_only_requests_return_invalid_request() {
    let _serial = serial();
    for input in ["", " ", " \t\r\n", "\n\n"] {
        let reply = invoke(input);
        let value = reply.json();
        assert_eq!(
            runtime_error(&value),
            Some("INVALID_REQUEST"),
            "input {input:?} must be rejected as INVALID_REQUEST: {value}"
        );
        expect_plain_error(&value, "INVALID_REQUEST");
    }
    // A zero-length C string produces the same empty-input path.
    let reply = invoke_raw(b"\0");
    expect_plain_error(&reply.json(), "INVALID_REQUEST");
}

#[test]
fn invalid_utf8_request_bytes_return_invalid_request() {
    let _serial = serial();
    let cases: [(&str, &[u8]); 8] = [
        ("lone continuation byte", b"\x80\0"),
        ("invalid lead byte 0xFF", b"\xFF\0"),
        ("truncated two-byte sequence", b"\xC3\0"),
        ("truncated three-byte sequence", b"\xE2\x82\0"),
        ("overlong two-byte encoding", b"\xC0\xAF\0"),
        ("UTF-8 encoded surrogate", b"\xED\xA0\x80\0"),
        (
            "invalid byte inside a JSON string",
            b"{\"method\":\"\xFF\"}\0",
        ),
        (
            "valid JSON followed by invalid byte",
            b"{\"method\":\"core.info\"}\xFF\0",
        ),
    ];
    for (label, raw) in cases {
        let reply = invoke_raw(raw).json();
        assert_eq!(
            runtime_error(&reply),
            Some("INVALID_REQUEST"),
            "{label}: raw bytes {raw:02x?} must be rejected as INVALID_REQUEST: {reply}"
        );
        let error = expect_error(&reply, "INVALID_REQUEST");
        assert!(error.get("rule_index").is_none(), "{label}: {reply}");
    }
}

#[test]
fn embedded_nul_bytes_follow_c_string_termination_semantics() {
    let _serial = serial();

    // A leading NUL is an empty C string.
    let value = invoke_raw(b"\0{\"method\":\"core.info\"}\0").json();
    expect_plain_error(&value, "INVALID_REQUEST");

    // C ABI v1 receives only a const char pointer, so it cannot observe bytes
    // after the first NUL. The valid JSON prefix is the entire request.
    let value = invoke_raw(b"{\"method\":\"core.info\"}\0{\"method\":\"nope\"}\0").json();
    assert_eq!(
        expect_ok(&value).get("name").and_then(Value::as_str),
        Some("yone")
    );

    // A raw NUL inside a JSON token terminates it and leaves malformed JSON.
    let value = invoke_raw(b"{\"method\":\"core.info\x00suffix\"}\0").json();
    expect_plain_error(&value, "INVALID_REQUEST");

    // JSON's \u0000 escape differs: it survives C-string transport and becomes
    // U+0000 inside the method name, which is an unknown method.
    let value = invoke(r#"{"method":"core.info\u0000suffix"}"#).json();
    expect_plain_error(&value, "UNKNOWN_METHOD");
}

#[test]
fn malformed_json_and_non_object_envelopes_return_invalid_request() {
    let _serial = serial();
    let cases: [&str; 18] = [
        "{",
        "{\"method\":",
        "{\"method\":\"core.info\",}",
        "{'method':'core.info'}",
        "{\"method\":\"core.info\"} trailing",
        "{\"method\":\"core.info\"}{\"method\":\"core.info\"}",
        "[]",
        "[{\"method\":\"core.info\"}]",
        "\"core.info\"",
        "42",
        "true",
        "null",
        "{\"method\":42}",
        "{\"method\":null}",
        "{\"params\":null}",
        "{\"method\":\"core.info\",\"method\":\"core.info\"}",
        "{\"method\":\"core.info\",\"unknown\":true}",
        "{\"method\":\"core.info\",\"params\":null,\"extra\":{\"nested\":[1,2,3]}}",
    ];
    for input in cases {
        let reply = invoke(input).json();
        assert_eq!(
            runtime_error(&reply),
            Some("INVALID_REQUEST"),
            "input {input:?} must be rejected as INVALID_REQUEST: {reply}"
        );
        let error = expect_error(&reply, "INVALID_REQUEST");
        assert!(
            error.get("rule_index").is_none(),
            "input {input:?}: {reply}"
        );
    }
}

#[test]
fn missing_params_wrong_types_and_unknown_fields_return_invalid_params() {
    let _serial = serial();

    // core.info takes no params: only omission or null is valid.
    for params in [
        json!({}),
        json!([]),
        json!(""),
        json!(0),
        json!(false),
        json!({"unexpected": 1}),
    ] {
        let reply = call(json!({"method": "core.info", "params": params}));
        expect_plain_error(&reply, "INVALID_PARAMS");
    }

    // Every runtime method requires an object in params.
    for method in [
        "runtime.create",
        "runtime.explain",
        "runtime.start",
        "runtime.stop",
        "runtime.status",
        "runtime.destroy",
    ] {
        for request in [
            json!({"method": method}),
            json!({"method": method, "params": null}),
            json!({"method": method, "params": []}),
            json!({"method": method, "params": "text"}),
            json!({"method": method, "params": 42}),
        ] {
            let reply = call(request);
            expect_plain_error(&reply, "INVALID_PARAMS");
        }
    }

    // runtime.create requires a string config; missing or wrong typed fields
    // fail before any runtime can be allocated.
    for params in [
        json!({}),
        json!({"config": null}),
        json!({"config": 123}),
        json!({"config": true}),
        json!({"config": []}),
        json!({"config": {}}),
    ] {
        let reply = call(json!({"method": "runtime.create", "params": params}));
        expect_plain_error(&reply, "INVALID_PARAMS");
    }

    // runtime.start/stop/status/destroy require a u64 runtime id.
    for method in [
        "runtime.start",
        "runtime.stop",
        "runtime.status",
        "runtime.destroy",
    ] {
        for wrong in [
            json!(null),
            json!("1"),
            json!(-1),
            json!(1.5),
            json!(true),
            json!([]),
            json!({}),
        ] {
            let reply = call(json!({"method": method, "params": {"runtime": wrong}}));
            let error = expect_error(&reply, "INVALID_PARAMS");
            assert!(error.get("rule_index").is_none(), "{method}: {reply}");
        }
    }

    let runtime = LiveRuntime::create(VALID_CONFIG);
    let id = runtime.id();

    // runtime.explain requires runtime, host (string) and port (u16).
    let explain_bad = [
        (
            "missing runtime",
            json!({"host": "example.invalid", "port": 443}),
        ),
        ("missing host", json!({"runtime": id, "port": 443})),
        (
            "missing port",
            json!({"runtime": id, "host": "example.invalid"}),
        ),
        (
            "null host",
            json!({"runtime": id, "host": null, "port": 443}),
        ),
        (
            "numeric host",
            json!({"runtime": id, "host": 7, "port": 443}),
        ),
        (
            "null port",
            json!({"runtime": id, "host": "example.invalid", "port": null}),
        ),
        (
            "string port",
            json!({"runtime": id, "host": "example.invalid", "port": "443"}),
        ),
        (
            "negative port",
            json!({"runtime": id, "host": "example.invalid", "port": -1}),
        ),
        (
            "fractional port",
            json!({"runtime": id, "host": "example.invalid", "port": 443.5}),
        ),
        (
            "port above u16",
            json!({"runtime": id, "host": "example.invalid", "port": 65536}),
        ),
        (
            "fractional runtime",
            json!({"runtime": 1.5, "host": "example.invalid", "port": 443}),
        ),
        (
            "negative runtime",
            json!({"runtime": -1, "host": "example.invalid", "port": 443}),
        ),
        (
            "string runtime",
            json!({"runtime": id.to_string(), "host": "example.invalid", "port": 443}),
        ),
    ];
    for (label, params) in explain_bad {
        let reply = call(json!({"method": "runtime.explain", "params": params}));
        let error = expect_error(&reply, "INVALID_PARAMS");
        assert!(error.get("rule_index").is_none(), "{label}: {reply}");
    }

    // Unknown fields are denied at every params object, including when a live
    // handle exists, so a misspelled option cannot partially apply.
    let unknown_fields = [
        (
            "runtime.create",
            json!({"method": "runtime.create", "params": {"config": VALID_CONFIG, "extra": true}}),
        ),
        (
            "runtime.explain",
            json!({"method": "runtime.explain", "params": {"runtime": id, "host": "example.invalid", "port": 443, "extra": true}}),
        ),
        (
            "runtime.start",
            json!({"method": "runtime.start", "params": {"runtime": id, "extra": true}}),
        ),
        (
            "runtime.stop",
            json!({"method": "runtime.stop", "params": {"runtime": id, "extra": true}}),
        ),
        (
            "runtime.status",
            json!({"method": "runtime.status", "params": {"runtime": id, "extra": true}}),
        ),
        (
            "runtime.destroy",
            json!({"method": "runtime.destroy", "params": {"runtime": id, "extra": true}}),
        ),
    ];
    for (label, request) in unknown_fields {
        let reply = call(request);
        let error = expect_error(&reply, "INVALID_PARAMS");
        assert!(error.get("rule_index").is_none(), "{label}: {reply}");
    }

    // The live runtime stayed stopped: rejected params caused no side effects.
    let status = runtime_call("runtime.status", id);
    let data = expect_ok(&status);
    assert_eq!(data.get("state").and_then(Value::as_str), Some("stopped"));
    assert_eq!(data.get("mixed_address"), Some(&Value::Null));
    assert_idle_stats(data, "after rejected param requests");
}

#[test]
fn unknown_methods_return_unknown_method_without_touching_runtime_state() {
    let _serial = serial();
    let runtime = LiveRuntime::create(VALID_CONFIG);
    let id = runtime.id();
    let valid_before = runtime_call("runtime.status", id);
    for method in [
        "nope",
        "",
        "CORE.INFO",
        "core.info ",
        "runtime.delete",
        "runtime.info",
        "核心",
    ] {
        let reply = call(json!({"method": method}));
        let error = expect_plain_error(&reply, "UNKNOWN_METHOD");
        assert!(
            error.get("rule_index").is_none(),
            "method {method:?}: {reply}"
        );
    }
    let valid_after = runtime_call("runtime.status", id);
    assert_eq!(valid_after, valid_before);
    assert_eq!(
        expect_ok(&valid_after).get("state").and_then(Value::as_str),
        Some("stopped")
    );
}

#[test]
fn invalid_runtime_ids_return_runtime_not_found_for_every_method() {
    let _serial = serial();
    let bystander = LiveRuntime::create(VALID_CONFIG);
    // 0 is never allocated; these large values cannot be reached by a counter
    // that starts at 1 in this test process.
    for invalid in [0u64, u64::MAX - 1, u64::MAX] {
        for method in [
            "runtime.start",
            "runtime.stop",
            "runtime.status",
            "runtime.destroy",
        ] {
            let reply = runtime_call(method, invalid);
            assert_eq!(
                runtime_error(&reply),
                Some("RUNTIME_NOT_FOUND"),
                "{method} with id {invalid} must report RUNTIME_NOT_FOUND: {reply}"
            );
            expect_plain_error(&reply, "RUNTIME_NOT_FOUND");
        }
        let explain = call(json!({
            "method": "runtime.explain",
            "params": {"runtime": invalid, "host": "example.invalid", "port": 443}
        }));
        assert_eq!(
            runtime_error(&explain),
            Some("RUNTIME_NOT_FOUND"),
            "runtime.explain with id {invalid} must report RUNTIME_NOT_FOUND: {explain}"
        );
        expect_plain_error(&explain, "RUNTIME_NOT_FOUND");
    }
    let status = runtime_call("runtime.status", bystander.id());
    let data = expect_ok(&status);
    assert_eq!(data.get("state").and_then(Value::as_str), Some("stopped"));
    assert_idle_stats(data, "bystander after invalid handle calls");
}

#[test]
fn runtime_lifecycle_is_idempotent_and_observable_through_real_symbols() {
    let _serial = serial();
    let (mut runtime, created) = create_live(VALID_CONFIG);
    let id = runtime.id();
    let created_data = expect_ok(&created);
    assert_eq!(
        created_data.get("runtime").and_then(Value::as_u64),
        Some(id)
    );
    assert!(id > 0, "runtime ids start at 1: {created}");
    assert_eq!(
        created_data
            .pointer("/summary/rule_count")
            .and_then(Value::as_u64),
        Some(2)
    );
    assert_eq!(
        created_data
            .pointer("/summary/mixed_port")
            .and_then(Value::as_u64),
        Some(0)
    );

    // Fresh runtime is stopped and has no listener address or traffic.
    let initial = runtime_call("runtime.status", id);
    let initial_data = expect_ok(&initial);
    assert_eq!(
        initial_data.get("state").and_then(Value::as_str),
        Some("stopped")
    );
    assert_eq!(initial_data.get("mixed_address"), Some(&Value::Null));
    assert_idle_stats(initial_data, "fresh runtime");

    // Start binds an OS-assigned loopback port; repeated start is idempotent.
    let started = runtime_call("runtime.start", id);
    let started_data = expect_ok(&started);
    assert_eq!(
        started_data.get("state").and_then(Value::as_str),
        Some("running")
    );
    let address = started_data
        .get("mixed_address")
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("running runtime must report mixed_address: {started}"))
        .to_owned();
    let port: u16 = address
        .strip_prefix("127.0.0.1:")
        .unwrap_or_else(|| panic!("mixed_address must be loopback: {address}"))
        .parse()
        .unwrap_or_else(|_| panic!("mixed_address must end in a port: {address}"));
    assert!(port > 0, "OS-assigned port must be non-zero: {address}");
    assert_idle_stats(started_data, "after start without traffic");

    let running = runtime_call("runtime.status", id);
    let running_data = expect_ok(&running);
    assert_eq!(
        running_data.get("state").and_then(Value::as_str),
        Some("running")
    );
    assert_eq!(
        running_data.get("mixed_address").and_then(Value::as_str),
        Some(address.as_str())
    );
    assert_idle_stats(running_data, "running status without traffic");

    let started_again = runtime_call("runtime.start", id);
    let again_data = expect_ok(&started_again);
    assert_eq!(
        again_data.get("state").and_then(Value::as_str),
        Some("running")
    );
    assert_eq!(
        again_data.get("mixed_address").and_then(Value::as_str),
        Some(address.as_str()),
        "repeated start must keep the same listener"
    );

    // Stop is idempotent and releases the address.
    let stopped = runtime_call("runtime.stop", id);
    let stopped_data = expect_ok(&stopped);
    assert_eq!(
        stopped_data.get("state").and_then(Value::as_str),
        Some("stopped")
    );
    assert_eq!(stopped_data.get("mixed_address"), Some(&Value::Null));

    let stopped_again = runtime_call("runtime.stop", id);
    assert_eq!(
        stopped_again, stopped,
        "repeated stop must return the same final state"
    );

    let after_stop = runtime_call("runtime.status", id);
    let after_stop_data = expect_ok(&after_stop);
    assert_eq!(
        after_stop_data.get("state").and_then(Value::as_str),
        Some("stopped")
    );
    assert_eq!(after_stop_data.get("mixed_address"), Some(&Value::Null));
    assert_idle_stats(after_stop_data, "status after stop");

    // A stopped runtime can be started again and stopped again.
    let restarted = runtime_call("runtime.start", id);
    let restarted_data = expect_ok(&restarted);
    assert_eq!(
        restarted_data.get("state").and_then(Value::as_str),
        Some("running")
    );
    let restarted_address = restarted_data
        .get("mixed_address")
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("restarted runtime must report mixed_address: {restarted}"));
    assert!(
        restarted_address.starts_with("127.0.0.1:"),
        "restarted address must be loopback: {restarted_address}"
    );
    let stopped_twice = runtime_call("runtime.stop", id);
    assert_eq!(
        expect_ok(&stopped_twice)
            .get("state")
            .and_then(Value::as_str),
        Some("stopped")
    );

    let destroyed = runtime_call("runtime.destroy", id);
    let destroyed_data = expect_ok(&destroyed);
    runtime.disarm();
    assert_eq!(
        destroyed_data.get("runtime").and_then(Value::as_u64),
        Some(id)
    );
    assert_eq!(
        destroyed_data.get("destroyed").and_then(Value::as_bool),
        Some(true)
    );
    assert_eq!(
        destroyed_data
            .pointer("/final_status/state")
            .and_then(Value::as_str),
        Some("stopped")
    );
    assert_eq!(
        destroyed_data.pointer("/final_status/mixed_address"),
        Some(&Value::Null)
    );
    assert_idle_stats(
        destroyed_data
            .get("final_status")
            .expect("final_status is required"),
        "final_status after destroying a stopped runtime",
    );
}

#[test]
fn repeated_destroy_and_all_calls_after_destroy_return_runtime_not_found() {
    let _serial = serial();
    let (mut runtime, created) = create_live(VALID_CONFIG);
    let id = runtime.id();
    expect_ok(&created);
    let started = runtime_call("runtime.start", id);
    assert_eq!(
        expect_ok(&started).get("state").and_then(Value::as_str),
        Some("running")
    );

    // Destroy on a running runtime stops it and reports the final state.
    let destroyed = runtime_call("runtime.destroy", id);
    let destroyed_data = expect_ok(&destroyed);
    runtime.disarm();
    assert_eq!(
        destroyed_data.get("runtime").and_then(Value::as_u64),
        Some(id)
    );
    assert_eq!(
        destroyed_data.get("destroyed").and_then(Value::as_bool),
        Some(true)
    );
    assert_eq!(
        destroyed_data
            .pointer("/final_status/state")
            .and_then(Value::as_str),
        Some("stopped")
    );
    assert_eq!(
        destroyed_data.pointer("/final_status/mixed_address"),
        Some(&Value::Null)
    );
    assert_idle_stats(
        destroyed_data
            .get("final_status")
            .expect("final_status is required"),
        "final_status after destroying a running runtime",
    );

    // Repeated destroy reports RUNTIME_NOT_FOUND, not another success.
    for method in [
        "runtime.destroy",
        "runtime.status",
        "runtime.start",
        "runtime.stop",
    ] {
        let reply = runtime_call(method, id);
        assert_eq!(
            runtime_error(&reply),
            Some("RUNTIME_NOT_FOUND"),
            "{method} after destroy must report RUNTIME_NOT_FOUND: {reply}"
        );
        expect_plain_error(&reply, "RUNTIME_NOT_FOUND");
    }
    let explain = call(json!({
        "method": "runtime.explain",
        "params": {"runtime": id, "host": "blocked.invalid", "port": 443}
    }));
    assert_eq!(
        runtime_error(&explain),
        Some("RUNTIME_NOT_FOUND"),
        "runtime.explain after destroy must report RUNTIME_NOT_FOUND: {explain}"
    );
    expect_plain_error(&explain, "RUNTIME_NOT_FOUND");
}

#[test]
fn explain_is_pure_and_reports_decisions_and_route_errors() {
    let _serial = serial();
    let runtime = LiveRuntime::create(VALID_CONFIG);
    let id = runtime.id();

    let blocked = call(json!({
        "method": "runtime.explain",
        "params": {"runtime": id, "host": "A.Blocked.Invalid.", "port": 443}
    }));
    let blocked_data = expect_ok(&blocked);
    assert_eq!(
        blocked_data.get("action").and_then(Value::as_str),
        Some("REJECT")
    );
    assert_eq!(
        blocked_data.get("target").and_then(Value::as_str),
        Some("REJECT")
    );
    assert_eq!(
        blocked_data.get("rule").and_then(Value::as_str),
        Some("DOMAIN-SUFFIX,blocked.invalid,REJECT")
    );
    assert_eq!(
        blocked_data.get("rule_index").and_then(Value::as_u64),
        Some(1)
    );
    assert_eq!(
        blocked_data.get("host").and_then(Value::as_str),
        Some("a.blocked.invalid")
    );
    assert_eq!(blocked_data.get("port").and_then(Value::as_u64), Some(443));

    // Port 65535 is the largest valid u16 destination port.
    let direct = call(json!({
        "method": "runtime.explain",
        "params": {"runtime": id, "host": "other.invalid", "port": 65535}
    }));
    let direct_data = expect_ok(&direct);
    assert_eq!(
        direct_data.get("action").and_then(Value::as_str),
        Some("DIRECT")
    );
    assert_eq!(
        direct_data.get("target").and_then(Value::as_str),
        Some("DIRECT")
    );
    assert_eq!(
        direct_data.get("rule").and_then(Value::as_str),
        Some("MATCH,DIRECT")
    );
    assert_eq!(
        direct_data.get("rule_index").and_then(Value::as_u64),
        Some(2)
    );
    assert_eq!(
        direct_data.get("host").and_then(Value::as_str),
        Some("other.invalid")
    );
    assert_eq!(direct_data.get("port").and_then(Value::as_u64), Some(65535));

    let bad_port = call(json!({
        "method": "runtime.explain",
        "params": {"runtime": id, "host": "other.invalid", "port": 0}
    }));
    expect_plain_error(&bad_port, "INVALID_PORT");

    for host in ["", "bad host", "[not-ipv6]"] {
        let bad_host = call(json!({
            "method": "runtime.explain",
            "params": {"runtime": id, "host": host, "port": 443}
        }));
        let error = expect_plain_error(&bad_host, "INVALID_HOST");
        assert!(
            error.get("rule_index").is_none(),
            "host {host:?}: {bad_host}"
        );
    }

    // Explain is pure: it never starts the runtime or touches counters.
    let status = runtime_call("runtime.status", id);
    let data = expect_ok(&status);
    assert_eq!(data.get("state").and_then(Value::as_str), Some("stopped"));
    assert_eq!(data.get("mixed_address"), Some(&Value::Null));
    assert_idle_stats(data, "after runtime.explain calls");
}

#[test]
fn config_rule_errors_preserve_one_based_rule_index_and_plain_errors_omit_it() {
    let _serial = serial();
    let unsupported = call(json!({
        "method": "runtime.create",
        "params": {"config": "mixed-port: 0\nrules:\n  - DOMAIN,ok.invalid,DIRECT\n  - GEOIP,CN,DIRECT\n  - MATCH,DIRECT\n"}
    }));
    let error = expect_error(&unsupported, "UNSUPPORTED_RULE");
    assert_eq!(
        error.get("rule_index").and_then(Value::as_u64),
        Some(2),
        "second rule errors must report the 1-based index 2: {unsupported}"
    );

    let early_match = call(json!({
        "method": "runtime.create",
        "params": {"config": "mixed-port: 0\nrules:\n  - MATCH,DIRECT\n  - DOMAIN,unreachable.invalid,DIRECT\n"}
    }));
    let error = expect_error(&early_match, "INVALID_RULE");
    assert_eq!(error.get("rule_index").and_then(Value::as_u64), Some(1));

    let missing_match = call(json!({
        "method": "runtime.create",
        "params": {"config": "mixed-port: 0\nrules:\n  - DOMAIN,ok.invalid,DIRECT\n"}
    }));
    let error = expect_error(&missing_match, "MISSING_MATCH");
    assert!(
        error.get("rule_index").is_none(),
        "configuration-level errors must not invent a rule_index: {missing_match}"
    );

    let bad_yaml = call(json!({
        "method": "runtime.create",
        "params": {"config": "mixed-port: 0\nrules: [\n"}
    }));
    expect_plain_error(&bad_yaml, "CONFIG_YAML_INVALID");

    let empty = call(json!({"method": "runtime.create", "params": {"config": ""}}));
    expect_plain_error(&empty, "CONFIG_YAML_INVALID");

    let unsupported_mode = call(json!({
        "method": "runtime.create",
        "params": {"config": "mode: script\n"}
    }));
    expect_plain_error(&unsupported_mode, "UNSUPPORTED_MODE");
}

#[test]
fn rejected_create_requests_leave_registry_untouched() {
    let _serial = serial();
    let runtime = LiveRuntime::create(VALID_CONFIG);
    let id = runtime.id();
    // v1 allocates dense sequential runtime ids. Observing the next id is the
    // public-ABI way to see that failed creates not only return errors but also
    // neither inserted a handle nor consumed an id.
    let next_id = id.checked_add(1).expect("test id has room for a successor");
    let cases: [(&str, Value, &str, Option<u64>); 9] = [
        (
            "missing params",
            json!({"method": "runtime.create"}),
            "INVALID_PARAMS",
            None,
        ),
        (
            "null params",
            json!({"method": "runtime.create", "params": null}),
            "INVALID_PARAMS",
            None,
        ),
        (
            "missing config",
            json!({"method": "runtime.create", "params": {}}),
            "INVALID_PARAMS",
            None,
        ),
        (
            "non-string config",
            json!({"method": "runtime.create", "params": {"config": 42}}),
            "INVALID_PARAMS",
            None,
        ),
        (
            "unknown params field",
            json!({"method": "runtime.create", "params": {"config": VALID_CONFIG, "extra": 1}}),
            "INVALID_PARAMS",
            None,
        ),
        (
            "malformed YAML",
            json!({"method": "runtime.create", "params": {"config": "rules: [\n"}}),
            "CONFIG_YAML_INVALID",
            None,
        ),
        (
            "empty config",
            json!({"method": "runtime.create", "params": {"config": ""}}),
            "CONFIG_YAML_INVALID",
            None,
        ),
        (
            "unsupported mode",
            json!({"method": "runtime.create", "params": {"config": "mode: script\n"}}),
            "UNSUPPORTED_MODE",
            None,
        ),
        (
            "unsupported rule",
            json!({"method": "runtime.create", "params": {"config": "mixed-port: 0\nrules:\n  - GEOIP,CN,DIRECT\n"}}),
            "UNSUPPORTED_RULE",
            Some(1),
        ),
    ];

    for (label, request, expected_code, expected_rule_index) in cases {
        let reply = call(request);
        assert_eq!(
            runtime_error(&reply),
            Some(expected_code),
            "{label}: expected {expected_code}: {reply}"
        );
        let error = expect_error(&reply, expected_code);
        assert_eq!(
            error.get("rule_index").and_then(Value::as_u64),
            expected_rule_index,
            "{label}: unexpected rule_index: {reply}"
        );
        assert!(
            reply.get("data").is_none(),
            "{label}: failed create returned data: {reply}"
        );
    }

    assert_eq!(
        runtime_error(&runtime_call("runtime.status", next_id)),
        Some("RUNTIME_NOT_FOUND"),
        "failed creates must not leave a handle at the next id"
    );
    let after = LiveRuntime::create(VALID_CONFIG);
    assert_eq!(
        after.id(),
        next_id,
        "failed creates must not consume an id or insert a handle"
    );
    let status = runtime_call("runtime.status", id);
    let data = expect_ok(&status);
    assert_eq!(data.get("state").and_then(Value::as_str), Some("stopped"));
    assert_idle_stats(data, "original runtime after failed creates");
}

#[test]
fn requests_above_two_mib_return_request_too_large_with_exact_boundary_accepted() {
    let _serial = serial();
    let base = r#"{"method":"core.info"}"#;

    // Exactly 2 MiB of valid request bytes (JSON + trailing JSON whitespace)
    // is accepted: the guard is strictly greater than the cap.
    let mut payload = String::with_capacity(MAX_REQUEST_BYTES + 1);
    payload.push_str(base);
    payload.extend(std::iter::repeat_n(' ', MAX_REQUEST_BYTES - payload.len()));
    assert_eq!(payload.len(), MAX_REQUEST_BYTES);
    let accepted = invoke(&payload).json();
    assert_eq!(
        expect_ok(&accepted).get("name").and_then(Value::as_str),
        Some("yone"),
        "a request of exactly 2 MiB must pass the size guard"
    );

    // One byte over the cap is REQUEST_TOO_LARGE.
    payload.push(' ');
    assert_eq!(payload.len(), MAX_REQUEST_BYTES + 1);
    let rejected = invoke(&payload).json();
    assert_eq!(
        runtime_error(&rejected),
        Some("REQUEST_TOO_LARGE"),
        "a request of 2 MiB + 1 byte must be rejected as REQUEST_TOO_LARGE: {rejected}"
    );
    expect_plain_error(&rejected, "REQUEST_TOO_LARGE");
    drop(payload);

    // The size guard runs before JSON parsing: broken JSON over the cap still
    // reports REQUEST_TOO_LARGE rather than INVALID_REQUEST.
    let mut broken = String::from("{\"method\":");
    broken.extend(std::iter::repeat_n(
        ' ',
        MAX_REQUEST_BYTES + 1 - broken.len(),
    ));
    assert_eq!(broken.len(), MAX_REQUEST_BYTES + 1);
    let broken_reply = invoke(&broken).json();
    expect_plain_error(&broken_reply, "REQUEST_TOO_LARGE");
    drop(broken);

    // An otherwise valid runtime.create padded over 2 MiB must be rejected
    // without allocating a runtime handle or consuming an id.
    let runtime = LiveRuntime::create(VALID_CONFIG);
    let id = runtime.id();
    let next_id = id.checked_add(1).expect("test id has room for a successor");
    let mut oversized_create = json!({
        "method": "runtime.create",
        "params": {"config": "mixed-port: 0\nrules:\n  - MATCH,DIRECT\n"}
    })
    .to_string();
    assert!(oversized_create.len() < MAX_REQUEST_BYTES);
    oversized_create.extend(std::iter::repeat_n(
        ' ',
        MAX_REQUEST_BYTES + 1 - oversized_create.len(),
    ));
    assert_eq!(oversized_create.len(), MAX_REQUEST_BYTES + 1);
    let rejected_create = invoke(&oversized_create).json();
    let error = expect_error(&rejected_create, "REQUEST_TOO_LARGE");
    assert!(error.get("rule_index").is_none(), "{rejected_create}");
    assert_eq!(
        runtime_error(&runtime_call("runtime.status", next_id)),
        Some("RUNTIME_NOT_FOUND"),
        "an oversized create must not allocate a runtime"
    );
    let after = LiveRuntime::create(VALID_CONFIG);
    assert_eq!(
        after.id(),
        next_id,
        "an oversized create must not consume an id"
    );
}

#[test]
fn config_above_one_mib_returns_config_too_large_with_exact_boundary_accepted() {
    let _serial = serial();

    // Exactly 1 MiB is valid YAML padded with a comment and is accepted even
    // though the JSON request carries it under the 2 MiB request cap.
    let exact_request = json!({
        "method": "runtime.create",
        "params": {"config": padded_config(MAX_CONFIG_BYTES)}
    })
    .to_string();
    assert!(
        exact_request.len() < MAX_REQUEST_BYTES,
        "fixture must exercise the config cap, not the request cap: {} bytes",
        exact_request.len()
    );
    let created = invoke(&exact_request).json();
    drop(exact_request);
    let id = created
        .pointer("/data/runtime")
        .and_then(Value::as_u64)
        .unwrap_or_else(|| panic!("a config of exactly 1 MiB must be accepted: {created}"));
    let mut runtime = LiveRuntime { id, live: true };
    let data = expect_ok(&created);
    assert_eq!(
        data.pointer("/summary/rule_count").and_then(Value::as_u64),
        Some(2),
        "comment padding must leave the real rules intact: {created}"
    );
    assert_eq!(
        data.pointer("/summary/rules/0/value")
            .and_then(Value::as_str),
        Some("limit.invalid")
    );

    // One byte over the config cap is CONFIG_TOO_LARGE. The YAML itself would
    // parse if the cap were absent, so the error is attributable to the cap.
    let over_request = json!({
        "method": "runtime.create",
        "params": {"config": padded_config(MAX_CONFIG_BYTES + 1)}
    })
    .to_string();
    assert!(
        over_request.len() < MAX_REQUEST_BYTES,
        "fixture must exercise the config cap, not the request cap: {} bytes",
        over_request.len()
    );
    let rejected = invoke(&over_request).json();
    drop(over_request);
    assert_eq!(
        runtime_error(&rejected),
        Some("CONFIG_TOO_LARGE"),
        "a config of 1 MiB + 1 byte must be rejected as CONFIG_TOO_LARGE: {rejected}"
    );
    let error = expect_plain_error(&rejected, "CONFIG_TOO_LARGE");
    assert!(error.get("rule_index").is_none(), "{rejected}");

    let next_id = id.checked_add(1).expect("test id has room for a successor");
    assert_eq!(
        runtime_error(&runtime_call("runtime.status", next_id)),
        Some("RUNTIME_NOT_FOUND"),
        "an over-limit config must not allocate a runtime"
    );
    let after = LiveRuntime::create("mixed-port: 0\nrules:\n  - MATCH,DIRECT\n");
    assert_eq!(
        after.id(),
        next_id,
        "an over-limit config must not consume an id or leave a handle"
    );

    // The exact-boundary runtime is live and stopped, then destroyed cleanly.
    let status = runtime_call("runtime.status", id);
    let status_data = expect_ok(&status);
    assert_eq!(
        status_data.get("state").and_then(Value::as_str),
        Some("stopped")
    );
    assert_idle_stats(status_data, "runtime created with a 1 MiB config");
    let destroyed = runtime_call("runtime.destroy", id);
    let destroyed_data = expect_ok(&destroyed);
    runtime.disarm();
    assert_eq!(
        destroyed_data.get("destroyed").and_then(Value::as_bool),
        Some(true)
    );
    assert_eq!(
        destroyed_data
            .pointer("/final_status/state")
            .and_then(Value::as_str),
        Some("stopped")
    );
}

#[test]
fn every_reply_is_an_independent_owned_allocation() {
    let _serial = serial();
    let first = invoke(r#"{"method":"core.info"}"#);
    let error = invoke(r#"{"method":"nope"}"#);
    let third = invoke(r#"{"method":"core.info"}"#);
    let addresses: HashSet<usize> = [first.address(), error.address(), third.address()]
        .into_iter()
        .collect();
    assert_eq!(
        addresses.len(),
        3,
        "replies that are simultaneously alive must not share storage"
    );
    assert_eq!(
        expect_ok(&first.json()).get("name").and_then(Value::as_str),
        Some("yone")
    );
    expect_plain_error(&error.json(), "UNKNOWN_METHOD");
    assert_eq!(
        expect_ok(&third.json()).get("name").and_then(Value::as_str),
        Some("yone")
    );

    // Free the middle allocation first; its neighbours stay valid and intact.
    drop(error);
    assert_eq!(
        expect_ok(&first.json()).get("name").and_then(Value::as_str),
        Some("yone")
    );
    assert_eq!(
        expect_ok(&third.json()).get("name").and_then(Value::as_str),
        Some("yone")
    );
    drop(first);
    assert_eq!(
        expect_ok(&third.json()).get("name").and_then(Value::as_str),
        Some("yone")
    );
    drop(third);

    // Many outstanding replies stay distinct until each ownership token is
    // dropped, and success/error replies are both valid UTF-8 JSON.
    let mut batch = Vec::new();
    for index in 0..128 {
        let reply = if index % 3 == 2 {
            invoke(r#"{"method":"nope"}"#)
        } else {
            invoke(r#"{"method":"core.info"}"#)
        };
        batch.push((index, reply));
    }
    let live_addresses: HashSet<usize> = batch.iter().map(|(_, reply)| reply.address()).collect();
    assert_eq!(
        live_addresses.len(),
        batch.len(),
        "all simultaneously live replies need distinct allocations"
    );
    for (index, reply) in &batch {
        let value = reply.json();
        if index % 3 == 2 {
            expect_plain_error(&value, "UNKNOWN_METHOD");
        } else {
            assert_eq!(
                expect_ok(&value).get("name").and_then(Value::as_str),
                Some("yone")
            );
        }
    }
    // Keep the first allocation alive as an anchor and release the others
    // from alternating ends, checking the anchor after every release.
    while batch.len() > 1 {
        let (_, removed) = if batch.len() % 2 == 0 {
            batch.pop().expect("loop keeps more than one live reply")
        } else {
            batch.remove(1)
        };
        drop(removed);
        let (anchor_index, anchor) = batch.first().expect("loop keeps at least one live reply");
        assert_eq!(*anchor_index, 0, "the anchor allocation stays at the front");
        let value = anchor.json();
        let data = expect_ok(&value);
        assert_eq!(data.get("name").and_then(Value::as_str), Some("yone"));
    }
    drop(batch);

    // Allocation still works after every previous reply was released.
    let after = invoke(r#"{"method":"core.info"}"#);
    assert_eq!(
        expect_ok(&after.json()).get("name").and_then(Value::as_str),
        Some("yone")
    );
}

struct PhaseOne {
    index: usize,
    id: u64,
    own_host: String,
    other_host: String,
    created: Value,
    own_explain: Value,
    cross_explain: Value,
    started: Value,
    running_status: Value,
}

struct PhaseTwo {
    index: usize,
    stopped: Value,
    status_after_stop: Value,
    destroyed: Value,
    after_destroy: Value,
}

#[test]
fn concurrent_threads_manage_independent_runtime_lifecycles() {
    let _serial = serial();
    const WORKERS: usize = 8;
    let (ready_tx, ready_rx) = mpsc::channel::<PhaseOne>();
    let mut releases = Vec::with_capacity(WORKERS);
    let mut handles = Vec::with_capacity(WORKERS);

    for index in 0..WORKERS {
        let (release_tx, release_rx) = mpsc::channel::<()>();
        releases.push(release_tx);
        let ready_tx = ready_tx.clone();
        handles.push(thread::spawn(move || {
            let own_host = format!("worker-{index}.blocked.invalid");
            let other_host = format!("worker-{}.blocked.invalid", (index + 1) % WORKERS);
            let config =
                format!("mixed-port: 0\nrules:\n  - DOMAIN,{own_host},REJECT\n  - MATCH,DIRECT\n");
            let created = call(json!({"method": "runtime.create", "params": {"config": config}}));
            // u64::MAX is never a valid handle; using it on failure keeps the
            // worker non-panicking so it still reports observations.
            let id = created
                .pointer("/data/runtime")
                .and_then(Value::as_u64)
                .unwrap_or(u64::MAX);
            let own_explain = call(json!({
                "method": "runtime.explain",
                "params": {"runtime": id, "host": own_host, "port": 443}
            }));
            let cross_explain = call(json!({
                "method": "runtime.explain",
                "params": {"runtime": id, "host": other_host, "port": 443}
            }));
            let started = runtime_call("runtime.start", id);
            let running_status = runtime_call("runtime.status", id);
            ready_tx
                .send(PhaseOne {
                    index,
                    id,
                    own_host,
                    other_host,
                    created,
                    own_explain,
                    cross_explain,
                    started,
                    running_status,
                })
                .expect("parent keeps the ready receiver alive");

            // Stay running until the parent has received all workers' reports.
            let _ = release_rx.recv();
            let stopped = runtime_call("runtime.stop", id);
            let status_after_stop = runtime_call("runtime.status", id);
            let destroyed = runtime_call("runtime.destroy", id);
            let after_destroy = runtime_call("runtime.status", id);
            PhaseTwo {
                index,
                stopped,
                status_after_stop,
                destroyed,
                after_destroy,
            }
        }));
    }
    drop(ready_tx);

    let mut phase_one = Vec::with_capacity(WORKERS);
    for _ in 0..WORKERS {
        phase_one.push(
            ready_rx
                .recv_timeout(WORKER_TIMEOUT)
                .expect("every worker must report running before the timeout"),
        );
    }
    // Release all workers together; by now every runtime was concurrently live.
    for release in releases {
        let _ = release.send(());
    }
    let mut phase_two = Vec::with_capacity(WORKERS);
    for handle in handles {
        phase_two.push(handle.join().expect("worker thread must not panic"));
    }
    phase_one.sort_by_key(|report| report.index);
    phase_two.sort_by_key(|report| report.index);
    assert_eq!(phase_one.len(), WORKERS);
    assert_eq!(phase_two.len(), WORKERS);

    let mut ids = Vec::with_capacity(WORKERS);
    let mut ports = Vec::with_capacity(WORKERS);
    for (one, two) in phase_one.iter().zip(&phase_two) {
        let label = format!("worker {}", one.index);
        assert_eq!(one.index, two.index);
        let created = expect_ok(&one.created);
        let id = created
            .get("runtime")
            .and_then(Value::as_u64)
            .unwrap_or_else(|| panic!("{label}: create failed: {}", one.created));
        assert!(id > 0, "{label}: invalid id in {}", one.created);
        assert_eq!(id, one.id, "{label}: inconsistent created id");
        assert_eq!(
            created
                .pointer("/summary/rule_count")
                .and_then(Value::as_u64),
            Some(2),
            "{label}: worker config must be used: {}",
            one.created
        );
        ids.push(id);

        let own = expect_ok(&one.own_explain);
        assert_eq!(
            own.get("action").and_then(Value::as_str),
            Some("REJECT"),
            "{label}: own domain must hit the worker's own rule: {}",
            one.own_explain
        );
        assert_eq!(own.get("rule_index").and_then(Value::as_u64), Some(1));
        assert_eq!(
            own.get("host").and_then(Value::as_str),
            Some(one.own_host.as_str())
        );
        let cross = expect_ok(&one.cross_explain);
        assert_eq!(
            cross.get("action").and_then(Value::as_str),
            Some("DIRECT"),
            "{label}: another worker's domain must fall through to MATCH: {}",
            one.cross_explain
        );
        assert_eq!(cross.get("rule_index").and_then(Value::as_u64), Some(2));
        assert_eq!(
            cross.get("host").and_then(Value::as_str),
            Some(one.other_host.as_str())
        );

        let started = expect_ok(&one.started);
        assert_eq!(
            started.get("state").and_then(Value::as_str),
            Some("running"),
            "{label}: start must report running: {}",
            one.started
        );
        let address = started
            .get("mixed_address")
            .and_then(Value::as_str)
            .unwrap_or_else(|| {
                panic!(
                    "{label}: running worker lacks mixed_address: {}",
                    one.started
                )
            });
        let port: u16 = address
            .strip_prefix("127.0.0.1:")
            .unwrap_or_else(|| panic!("{label}: mixed_address must be loopback: {address}"))
            .parse()
            .unwrap_or_else(|_| panic!("{label}: mixed_address must end in a port: {address}"));
        assert!(
            port > 0,
            "{label}: OS-assigned port must be non-zero: {address}"
        );
        ports.push(port);
        assert_idle_stats(started, &format!("{label} after start"));
        let running = expect_ok(&one.running_status);
        assert_eq!(
            running.get("state").and_then(Value::as_str),
            Some("running")
        );
        assert_eq!(
            running.get("mixed_address").and_then(Value::as_str),
            Some(address),
            "{label}: status while running must keep its own address"
        );

        let stopped = expect_ok(&two.stopped);
        assert_eq!(
            stopped.get("state").and_then(Value::as_str),
            Some("stopped"),
            "{label}: stop must report stopped: {}",
            two.stopped
        );
        assert_eq!(stopped.get("mixed_address"), Some(&Value::Null));
        assert_idle_stats(stopped, &format!("{label} after stop"));
        let after_stop = expect_ok(&two.status_after_stop);
        assert_eq!(
            after_stop.get("state").and_then(Value::as_str),
            Some("stopped")
        );
        assert_eq!(after_stop.get("mixed_address"), Some(&Value::Null));

        let destroyed = expect_ok(&two.destroyed);
        assert_eq!(destroyed.get("runtime").and_then(Value::as_u64), Some(id));
        assert_eq!(
            destroyed.get("destroyed").and_then(Value::as_bool),
            Some(true)
        );
        assert_eq!(
            destroyed
                .pointer("/final_status/state")
                .and_then(Value::as_str),
            Some("stopped")
        );
        assert_eq!(
            destroyed.pointer("/final_status/mixed_address"),
            Some(&Value::Null)
        );
        assert_worker_not_found(&label, &two.after_destroy);
    }

    assert_eq!(
        ids.iter().copied().collect::<HashSet<_>>().len(),
        WORKERS,
        "each concurrent runtime must get a unique id: {ids:?}"
    );
    assert_eq!(
        ports.iter().copied().collect::<HashSet<_>>().len(),
        WORKERS,
        "all workers were running together and must hold distinct loopback ports: {ports:?}"
    );
}

fn assert_worker_not_found(label: &str, reply: &Value) {
    assert_eq!(
        runtime_error(reply),
        Some("RUNTIME_NOT_FOUND"),
        "{label}: post-destroy call must report RUNTIME_NOT_FOUND: {reply}"
    );
    let error = expect_error(reply, "RUNTIME_NOT_FOUND");
    assert!(
        error.get("rule_index").is_none(),
        "{label}: RUNTIME_NOT_FOUND must not carry rule_index: {reply}"
    );
}

#[test]
fn concurrent_destroy_of_shared_runtime_has_exactly_one_winner() {
    let _serial = serial();
    const WORKERS: usize = 8;
    let mut runtime = LiveRuntime::create(VALID_CONFIG);
    let id = runtime.id();
    let started = runtime_call("runtime.start", id);
    let started_data = expect_ok(&started);
    assert_eq!(
        started_data.get("state").and_then(Value::as_str),
        Some("running")
    );
    let address = started_data
        .get("mixed_address")
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("shared runtime must be running: {started}"))
        .to_owned();

    let (ready_tx, ready_rx) = mpsc::channel::<usize>();
    let mut releases = Vec::with_capacity(WORKERS);
    let mut handles = Vec::with_capacity(WORKERS);
    for index in 0..WORKERS {
        let (release_tx, release_rx) = mpsc::channel::<()>();
        releases.push(release_tx);
        let ready_tx = ready_tx.clone();
        handles.push(thread::spawn(move || {
            let status_before = runtime_call("runtime.status", id);
            ready_tx
                .send(index)
                .expect("parent keeps the ready receiver alive");
            let _ = release_rx.recv();
            let destroyed = runtime_call("runtime.destroy", id);
            let status_after = runtime_call("runtime.status", id);
            (status_before, destroyed, status_after)
        }));
    }
    drop(ready_tx);
    let mut ready_indices = Vec::with_capacity(WORKERS);
    for _ in 0..WORKERS {
        ready_indices.push(
            ready_rx
                .recv_timeout(WORKER_TIMEOUT)
                .expect("every worker must reach the start line before the timeout"),
        );
    }
    ready_indices.sort_unstable();
    assert_eq!(ready_indices, (0..WORKERS).collect::<Vec<_>>());

    // Every worker observed the shared runtime running before any destroy.
    for release in releases {
        let _ = release.send(());
    }
    let results: Vec<_> = handles
        .into_iter()
        .map(|handle| handle.join().expect("worker thread must not panic"))
        .collect();

    let mut winners = 0usize;
    let mut losers = 0usize;
    for (index, (status_before, destroyed, status_after)) in results.iter().enumerate() {
        let before = expect_ok(status_before);
        assert_eq!(
            before.get("state").and_then(Value::as_str),
            Some("running"),
            "worker {index}: pre-destroy status must see running: {status_before}"
        );
        assert_eq!(
            before.get("mixed_address").and_then(Value::as_str),
            Some(address.as_str()),
            "worker {index}: pre-destroy status must see the shared listener: {status_before}"
        );

        if destroyed.get("ok").and_then(Value::as_bool) == Some(true) {
            winners += 1;
            let data = expect_ok(destroyed);
            assert_eq!(
                data.get("runtime").and_then(Value::as_u64),
                Some(id),
                "worker {index}: destroy reported the wrong runtime: {destroyed}"
            );
            assert_eq!(
                data.get("destroyed").and_then(Value::as_bool),
                Some(true),
                "worker {index}: destroy must be marked destroyed: {destroyed}"
            );
            assert_eq!(
                data.pointer("/final_status/state").and_then(Value::as_str),
                Some("stopped"),
                "worker {index}: destroy must stop the running runtime: {destroyed}"
            );
            assert_eq!(
                data.pointer("/final_status/mixed_address"),
                Some(&Value::Null),
                "worker {index}: stopped runtime must clear mixed_address: {destroyed}"
            );
            assert_idle_stats(
                data.get("final_status").expect("final_status is required"),
                &format!("worker {index} final_status"),
            );
        } else {
            losers += 1;
            assert_eq!(
                runtime_error(destroyed),
                Some("RUNTIME_NOT_FOUND"),
                "worker {index}: a losing concurrent destroy must report RUNTIME_NOT_FOUND: {destroyed}"
            );
            let error = expect_error(destroyed, "RUNTIME_NOT_FOUND");
            assert!(
                error.get("rule_index").is_none(),
                "worker {index}: {destroyed}"
            );
        }
        assert_worker_not_found(&format!("worker {index} after destroy"), status_after);
    }
    assert_eq!(
        winners, 1,
        "exactly one concurrent destroy must win: {results:?}"
    );
    assert_eq!(losers, WORKERS - 1, "all other destroys must be rejected");
    runtime.disarm();
}

#[test]
fn nested_tokio_host_calls_are_contained_and_leave_the_runtime_retryable() {
    let _serial = serial();
    let runtime = LiveRuntime::create(VALID_CONFIG);
    let id = runtime.id();

    // `runtime.start` and `runtime.stop` enter the FFI-owned host runtime.
    // Calling them while another Tokio runtime is active makes that nested
    // block_on panic. The real C symbol must contain that unwind and return
    // the documented INTERNAL_ERROR envelope instead of aborting the host.
    let host = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("host test runtime must build");
    let nested_start = host.block_on(async {
        tokio::task::yield_now().await;
        runtime_call("runtime.start", id)
    });
    expect_plain_error(&nested_start, "INTERNAL_ERROR");
    assert_eq!(
        nested_start
            .pointer("/error/message")
            .and_then(Value::as_str),
        Some("a Rust panic was contained at the FFI boundary")
    );

    // The rejected call did not start the listener or corrupt the outer host
    // runtime, and the runtime remains usable from a synchronous host thread.
    let stopped = host.block_on(async { runtime_call("runtime.status", id) });
    let stopped_data = expect_ok(&stopped);
    assert_eq!(
        stopped_data.get("state").and_then(Value::as_str),
        Some("stopped")
    );
    assert_eq!(stopped_data.get("mixed_address"), Some(&Value::Null));
    assert_idle_stats(stopped_data, "status after contained start panic");
    assert_eq!(
        host.block_on(async {
            tokio::task::yield_now().await;
            7u8
        }),
        7,
        "the outer host runtime must remain healthy after the contained panic"
    );
    drop(host);

    let started = runtime_call("runtime.start", id);
    let started_data = expect_ok(&started);
    assert_eq!(
        started_data.get("state").and_then(Value::as_str),
        Some("running")
    );
    let address = started_data
        .get("mixed_address")
        .and_then(Value::as_str)
        .expect("retry after the contained panic must bind a loopback listener")
        .to_owned();
    assert!(address.starts_with("127.0.0.1:"), "{started}");

    // Stopping from another active host runtime hits the same fence. The
    // running listener and its state must remain intact for the later retry.
    let host = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("second host test runtime must build");
    let nested_stop = host.block_on(async {
        tokio::task::yield_now().await;
        runtime_call("runtime.stop", id)
    });
    expect_plain_error(&nested_stop, "INTERNAL_ERROR");
    assert_eq!(
        nested_stop
            .pointer("/error/message")
            .and_then(Value::as_str),
        Some("a Rust panic was contained at the FFI boundary")
    );
    let still_running = host.block_on(async { runtime_call("runtime.status", id) });
    let still_data = expect_ok(&still_running);
    assert_eq!(
        still_data.get("state").and_then(Value::as_str),
        Some("running")
    );
    assert_eq!(
        still_data.get("mixed_address").and_then(Value::as_str),
        Some(address.as_str())
    );
    assert_idle_stats(still_data, "status after contained stop panic");
    drop(host);

    // Destroy from an active host runtime must also leave the handle intact;
    // it is not removed until the stop has actually completed.
    let host = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("third host test runtime must build");
    let nested_destroy = host.block_on(async {
        tokio::task::yield_now().await;
        runtime_call("runtime.destroy", id)
    });
    expect_plain_error(&nested_destroy, "INTERNAL_ERROR");
    assert_eq!(
        nested_destroy
            .pointer("/error/message")
            .and_then(Value::as_str),
        Some("a Rust panic was contained at the FFI boundary")
    );
    let survives = host.block_on(async { runtime_call("runtime.status", id) });
    let survives_data = expect_ok(&survives);
    assert_eq!(
        survives_data.get("state").and_then(Value::as_str),
        Some("running")
    );
    assert_eq!(
        survives_data.get("mixed_address").and_then(Value::as_str),
        Some(address.as_str())
    );
    assert_idle_stats(survives_data, "status after contained destroy panic");
    drop(host);

    let stopped = runtime_call("runtime.stop", id);
    let stopped_data = expect_ok(&stopped);
    assert_eq!(
        stopped_data.get("state").and_then(Value::as_str),
        Some("stopped")
    );
    assert_eq!(stopped_data.get("mixed_address"), Some(&Value::Null));
    assert_idle_stats(stopped_data, "status after synchronous stop retry");
    let repeated = runtime_call("runtime.stop", id);
    assert_eq!(
        expect_ok(&repeated).get("state").and_then(Value::as_str),
        Some("stopped")
    );
    let destroyed = runtime_call("runtime.destroy", id);
    let destroyed_data = expect_ok(&destroyed);
    assert_eq!(
        destroyed_data.get("destroyed").and_then(Value::as_bool),
        Some(true)
    );
    let gone = runtime_call("runtime.status", id);
    expect_plain_error(&gone, "RUNTIME_NOT_FOUND");
}
