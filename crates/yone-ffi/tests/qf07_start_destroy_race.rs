//! Real C ABI regression: start, stop and destroy share one per-handle gate.
//!
//! Every call below goes through the exported yone_invoke_json/yone_string_free
//! symbols. No sleep is used: each round creates a fresh runtime, releases two
//! workers through a barrier for runtime.start and runtime.destroy, joins both,
//! and then probes the address returned by a successful start. On the original
//! registry implementation this probe reproduced a reachable leaked listener in
//! 25 of 2000 rounds: a start that had cloned its handle before removal could
//! run after destroy stopped and return a running address with no registry
//! entry. Retirement plus the lifecycle gate must make that outcome impossible.
use serde_json::{json, Value};
use std::ffi::{CStr, CString};
use std::net::{SocketAddr, TcpStream};
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::Duration;
use yone_ffi::{yone_invoke_json, yone_string_free};

const ROUNDS: usize = 2000;
const CONNECT_TIMEOUT: Duration = Duration::from_millis(250);

struct Reply(*mut std::os::raw::c_char);
impl Reply {
    fn invoke(request: &Value) -> Self {
        let text = CString::new(request.to_string()).expect("no interior NUL");
        let pointer = unsafe { yone_invoke_json(text.as_ptr()) };
        assert!(!pointer.is_null(), "C ABI must return an allocated reply");
        Self(pointer)
    }
    fn json(&self) -> Value {
        let text = unsafe { CStr::from_ptr(self.0) }
            .to_str()
            .expect("UTF-8 reply");
        serde_json::from_str(text).expect("JSON reply")
    }
}
impl Drop for Reply {
    fn drop(&mut self) {
        unsafe { yone_string_free(self.0) };
    }
}

fn call(request: &Value) -> Value {
    Reply::invoke(request).json()
}

fn runtime_call(method: &str, id: u64) -> Value {
    call(&json!({"method": method, "params": {"runtime": id}}))
}

fn error_code(reply: &Value) -> Option<&str> {
    reply.pointer("/error/code").and_then(Value::as_str)
}

#[test]
fn start_racing_destroy_never_leaves_a_listening_handle() {
    for round in 0..ROUNDS {
        let created = call(
            &json!({"method":"runtime.create","params":{"config":"mixed-port: 0\nrules:\n  - MATCH,DIRECT\n"}}),
        );
        let id = created
            .pointer("/data/runtime")
            .and_then(Value::as_u64)
            .unwrap_or_else(|| panic!("round {round}: create failed: {created}"));
        let barrier = Arc::new(Barrier::new(2));
        let start_barrier = Arc::clone(&barrier);
        let start = thread::spawn(move || {
            start_barrier.wait();
            runtime_call("runtime.start", id)
        });
        barrier.wait();
        let destroy = runtime_call("runtime.destroy", id);
        let start = start.join().expect("start worker must not panic");
        assert_eq!(
            destroy.pointer("/ok").and_then(Value::as_bool),
            Some(true),
            "round {round}: destroy failed: {destroy}"
        );
        assert_eq!(
            destroy.pointer("/data/destroyed").and_then(Value::as_bool),
            Some(true),
            "round {round}: destroy must report removal: {destroy}"
        );
        let address = if start.pointer("/ok").and_then(Value::as_bool) == Some(true) {
            assert_eq!(
                start.pointer("/data/state").and_then(Value::as_str),
                Some("running"),
                "round {round}: successful start must report running: {start}"
            );
            let address = start
                .pointer("/data/mixed_address")
                .and_then(Value::as_str)
                .unwrap_or_else(|| panic!("round {round}: running start lacks address: {start}"));
            Some(
                address
                    .parse::<SocketAddr>()
                    .expect("numeric loopback address"),
            )
        } else {
            assert_eq!(
                error_code(&start),
                Some("RUNTIME_NOT_FOUND"),
                "round {round}: only a retired handle rejection can fail start: {start}"
            );
            assert!(
                start.pointer("/data").is_none(),
                "rejected start must not carry data"
            );
            None
        };
        assert_eq!(
            error_code(&runtime_call("runtime.status", id)),
            Some("RUNTIME_NOT_FOUND"),
            "round {round}: status after destroy must reject the old id"
        );
        if let Some(address) = address {
            assert!(
                TcpStream::connect_timeout(&address, CONNECT_TIMEOUT).is_err(),
                "round {round}: start/destroy race left listener {address} reachable after both calls joined"
            );
        }
    }
}
