//! QF-07: real C ABI concurrency and independent handle lifecycle tests.
//!
//! Every request below goes through the exported yone_invoke_json symbol and
//! every returned pointer is released exactly once through yone_string_free.
//! The only unsafe blocks are the unavoidable FFI calls and the C-string read
//! needed to invoke those two exported C functions; synchronization and all
//! test logic are safe Rust. No fixed port is requested: every listener uses
//! mixed-port: 0 and stops/destroys its handle before the test returns.
//!
//! Deliberate limits (not claimed as covered):
//! - Interleavings are driven by a bounded number of threads and deterministic
//!   gates, not by wall-clock sleeps or a model checker. Timeouts only turn a
//!   missing worker into a test failure instead of a hung run.
//! - Start racing with destroy on the same handle is not constrained here: the
//!   registry lookup and the later lifecycle call can overlap in ways whose
//!   post-destroy return value is a timing race. This suite keeps destroy races
//!   out of its assertions and lets the parent destroy only after all workers
//!   that use a shared handle have joined.
//! - No proxy traffic is sent, so network data-plane accounting is outside this
//!   file. Idle stats are asserted to stay at zero for all lifecycle replies.
//! - Panic recovery for arbitrary injected faults, double free and invalid raw
//!   pointers remain outside the C ABI caller contract, as in the contract suite.

use serde_json::{json, Value};
use std::collections::HashSet;
use std::ffi::{CStr, CString};
use std::os::raw::c_char;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant};
use yone_ffi::{yone_invoke_json, yone_string_free};

// Compile-time checks that these are the real exported C ABI symbols.
const _: unsafe extern "C" fn(*const c_char) -> *mut c_char = yone_invoke_json;
const _: unsafe extern "C" fn(*mut c_char) = yone_string_free;

const WORKER_TIMEOUT: Duration = Duration::from_secs(10);

// Tests in this binary share the process-wide runtime registry. This guard
// keeps sibling tests from interleaving, so id-contiguity checks are exact.
static FFI_SERIAL: Mutex<()> = Mutex::new(());

fn serial() -> MutexGuard<'static, ()> {
    FFI_SERIAL
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

// Owns one reply returned by yone_invoke_json; Drop frees it exactly once.
struct Reply {
    pointer: *mut c_char,
}

impl Reply {
    fn invoke(request: &str) -> Self {
        let encoded = CString::new(request).expect("test request must not contain an interior NUL");
        let pointer = unsafe { yone_invoke_json(encoded.as_ptr()) };
        assert!(
            !pointer.is_null(),
            "C ABI v1 must never return a null reply"
        );
        Self { pointer }
    }

    fn json(&self) -> Value {
        let bytes = unsafe { CStr::from_ptr(self.pointer) }.to_bytes();
        let text = std::str::from_utf8(bytes).expect("reply must be valid UTF-8");
        serde_json::from_str(text)
            .unwrap_or_else(|error| panic!("reply must be a JSON document ({error}): {text:?}"))
    }
}

impl Drop for Reply {
    fn drop(&mut self) {
        unsafe { yone_string_free(self.pointer) };
    }
}

fn call(request: &Value) -> Value {
    let text = request.to_string();
    Reply::invoke(&text).json()
}

fn invoke_text(input: &str) -> Value {
    Reply::invoke(input).json()
}

fn runtime_call(method: &str, runtime: u64) -> Value {
    call(&json!({ "method": method, "params": { "runtime": runtime } }))
}

fn explain_call(runtime: u64, host: &str, port: u16) -> Value {
    call(&json!({
        "method": "runtime.explain",
        "params": { "runtime": runtime, "host": host, "port": port }
    }))
}

fn ok_data<'a>(reply: &'a Value, context: &str) -> &'a Value {
    let object = reply
        .as_object()
        .unwrap_or_else(|| panic!("{context}: reply must be a JSON object: {reply}"));
    assert_eq!(
        object.get("ok").and_then(Value::as_bool),
        Some(true),
        "{context}: expected a success envelope: {reply}"
    );
    assert_eq!(
        object.len(),
        2,
        "{context}: success envelope must contain only ok and data: {reply}"
    );
    assert!(
        !object.contains_key("error"),
        "{context}: success envelope must not carry an error field: {reply}"
    );
    object
        .get("data")
        .unwrap_or_else(|| panic!("{context}: success envelope is missing data: {reply}"))
}

fn error_code<'a>(reply: &'a Value, expected: &str, context: &str) -> &'a Value {
    let object = reply
        .as_object()
        .unwrap_or_else(|| panic!("{context}: reply must be a JSON object: {reply}"));
    assert_eq!(
        object.get("ok").and_then(Value::as_bool),
        Some(false),
        "{context}: expected an error envelope with code {expected}: {reply}"
    );
    assert_eq!(
        object.len(),
        2,
        "{context}: error envelope must contain only ok and error: {reply}"
    );
    assert!(
        !object.contains_key("data"),
        "{context}: error envelope must not carry data: {reply}"
    );
    let error = object
        .get("error")
        .and_then(Value::as_object)
        .unwrap_or_else(|| {
            panic!("{context}: error envelope is missing the error object: {reply}")
        });
    assert_eq!(
        error.get("code").and_then(Value::as_str),
        Some(expected),
        "{context}: unexpected error code: {reply}"
    );
    let message = error
        .get("message")
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("{context}: error.message must be a string: {reply}"));
    assert!(
        !message.is_empty(),
        "{context}: error.message must not be empty: {reply}"
    );
    for key in error.keys() {
        assert!(
            matches!(key.as_str(), "code" | "message" | "rule_index"),
            "{context}: unexpected field {key:?} in error object: {reply}"
        );
    }
    object.get("error").expect("error was checked above")
}

fn expect_plain_error<'a>(reply: &'a Value, expected: &str, context: &str) -> &'a Value {
    let error = error_code(reply, expected, context);
    assert!(
        error.get("rule_index").is_none(),
        "{context}: non-rule error {expected} must not carry rule_index: {reply}"
    );
    error
}

fn assert_not_found(reply: &Value, context: &str) {
    expect_plain_error(reply, "RUNTIME_NOT_FOUND", context);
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

fn assert_status(
    data: &Value,
    expected_state: &str,
    expected_address: Option<&str>,
    context: &str,
) {
    assert_eq!(
        data.get("state").and_then(Value::as_str),
        Some(expected_state),
        "{context}: unexpected state: {data}"
    );
    match expected_address {
        Some(address) => assert_eq!(
            data.get("mixed_address").and_then(Value::as_str),
            Some(address),
            "{context}: expected listener address {address}: {data}"
        ),
        None => assert_eq!(
            data.get("mixed_address"),
            Some(&Value::Null),
            "{context}: stopped status must report a null mixed_address: {data}"
        ),
    }
    assert_idle_stats(data, context);
}

fn loopback_address_and_port(data: &Value, context: &str) -> (String, u16) {
    let address = data
        .get("mixed_address")
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("{context}: running status lacks mixed_address: {data}"));
    let port_text = address
        .strip_prefix("127.0.0.1:")
        .unwrap_or_else(|| panic!("{context}: listener must be IPv4 loopback: {address}"));
    let port: u16 = port_text
        .parse()
        .unwrap_or_else(|_| panic!("{context}: listener must end in a u16 port: {address}"));
    assert!(
        port > 0,
        "{context}: OS-assigned port must be non-zero: {address}"
    );
    (address.to_owned(), port)
}

// A deterministic reusable barrier with a deadline used only as a failure guard.
// If a sibling worker panics before arriving, waiters return Err at the deadline
// rather than keeping the whole test binary hung forever.
struct Gate {
    party: usize,
    state: Mutex<GateState>,
    ready: Condvar,
}

struct GateState {
    arrived: usize,
    generation: usize,
}

impl Gate {
    fn new(party: usize) -> Self {
        assert!(party > 0, "a gate needs at least one participant");
        Self {
            party,
            state: Mutex::new(GateState {
                arrived: 0,
                generation: 0,
            }),
            ready: Condvar::new(),
        }
    }

    fn wait(&self, timeout: Duration) -> Result<(), ()> {
        let deadline = Instant::now() + timeout;
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let generation = state.generation;
        state.arrived += 1;
        if state.arrived == self.party {
            state.arrived = 0;
            state.generation = state.generation.wrapping_add(1);
            self.ready.notify_all();
            return Ok(());
        }
        loop {
            if state.generation != generation {
                return Ok(());
            }
            let now = Instant::now();
            if now >= deadline {
                return Err(());
            }
            let (guard, outcome) = self
                .ready
                .wait_timeout(state, deadline - now)
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            state = guard;
            if state.generation != generation {
                return Ok(());
            }
            if outcome.timed_out() {
                return Err(());
            }
        }
    }
}

fn gate_wait(gate: &Gate, context: &str) {
    gate.wait(WORKER_TIMEOUT)
        .unwrap_or_else(|_| panic!("{context}: timed out waiting for sibling workers"));
}

// Parent-owned handle guard: an assertion failure still destroys the runtime.
struct LiveHandle {
    id: u64,
    live: bool,
}

impl LiveHandle {
    fn create(config: &str, context: &str) -> (Self, Value) {
        let reply = call(&json!({ "method": "runtime.create", "params": { "config": config } }));
        let id = ok_data(&reply, context)
            .get("runtime")
            .and_then(Value::as_u64)
            .unwrap_or_else(|| {
                panic!("{context}: runtime.create did not return a numeric id: {reply}")
            });
        (Self { id, live: true }, reply)
    }

    fn disarm(&mut self) {
        self.live = false;
    }
}

impl Drop for LiveHandle {
    fn drop(&mut self) {
        if !self.live {
            return;
        }
        let request =
            json!({ "method": "runtime.destroy", "params": { "runtime": self.id } }).to_string();
        let Ok(encoded) = CString::new(request) else {
            return;
        };
        let pointer = unsafe { yone_invoke_json(encoded.as_ptr()) };
        if !pointer.is_null() {
            unsafe { yone_string_free(pointer) };
        }
    }
}

// ---------------------------------------------------------------------------
// Case 1: independent handles with different configuration profiles.
// ---------------------------------------------------------------------------

const LIFECYCLE_WORKERS: usize = 12;
const LIFECYCLE_ROUNDS: usize = 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Profile {
    RuleReject,
    DirectMode,
    RuleDeclared,
}

fn profile_of(worker: usize) -> Profile {
    match worker % 3 {
        0 => Profile::RuleReject,
        1 => Profile::DirectMode,
        _ => Profile::RuleDeclared,
    }
}

fn reject_host(worker: usize) -> String {
    format!("w{worker}.rule-reject.invalid")
}

fn direct_host(worker: usize) -> String {
    format!("w{worker}.direct-mode.invalid")
}

fn node_host(worker: usize) -> String {
    format!("w{worker}.declared-node.invalid")
}

fn group_host(worker: usize) -> String {
    format!("w{worker}.declared-group.invalid")
}

fn proxy_name(worker: usize) -> String {
    format!("EdgeNode-{worker}")
}

fn group_name(worker: usize) -> String {
    format!("SelectGroup-{worker}")
}

fn probe_host(worker: usize) -> String {
    match profile_of(worker) {
        Profile::RuleReject => reject_host(worker),
        Profile::DirectMode => direct_host(worker),
        Profile::RuleDeclared => node_host(worker),
    }
}

fn config_for(worker: usize) -> String {
    match profile_of(worker) {
        Profile::RuleReject => format!(
            "mixed-port: 0\nrules:\n  - DOMAIN,{},REJECT\n  - MATCH,DIRECT\n",
            reject_host(worker)
        ),
        Profile::DirectMode => format!(
            "mode: direct\nmixed-port: 0\nlog-level: error\nrules:\n  - DOMAIN,{},REJECT\n  - MATCH,DIRECT\n",
            direct_host(worker)
        ),
        Profile::RuleDeclared => {
            let proxy = proxy_name(worker);
            let group = group_name(worker);
            let node = node_host(worker);
            let group_target_host = group_host(worker);
            format!(
                "mode: rule\nmixed-port: 0\nlog-level: warning\nproxies:\n  - name: {proxy}\n    type: socks5\nproxy-groups:\n  - name: {group}\n    type: select\nrules:\n  - DOMAIN,{node},{proxy}\n  - DOMAIN,{group_target_host},{group}\n  - MATCH,DIRECT\n"
            )
        }
    }
}

fn expected_summary(worker: usize) -> Value {
    let mut fallback = json!({
        "index": null,
        "kind": "MATCH",
        "value": null,
        "target": "DIRECT",
        "action": "DIRECT",
        "no_resolve": false,
    });
    match profile_of(worker) {
        Profile::RuleReject => {
            fallback["index"] = json!(2);
            json!({
                "mode": "rule",
                "mixed_port": 0,
                "bind_address": "127.0.0.1",
                "log_level": "info",
                "rule_count": 2,
                "rules": [
                    {
                        "index": 1,
                        "kind": "DOMAIN",
                        "value": reject_host(worker),
                        "target": "REJECT",
                        "action": "REJECT",
                        "no_resolve": false,
                    },
                    fallback,
                ],
                "declared_outbounds": [],
                "ignored_sections": [],
                "warnings": [],
            })
        }
        Profile::DirectMode => {
            fallback["index"] = json!(2);
            json!({
                "mode": "direct",
                "mixed_port": 0,
                "bind_address": "127.0.0.1",
                "log_level": "error",
                "rule_count": 2,
                "rules": [
                    {
                        "index": 1,
                        "kind": "DOMAIN",
                        "value": direct_host(worker),
                        "target": "REJECT",
                        "action": "REJECT",
                        "no_resolve": false,
                    },
                    fallback,
                ],
                "declared_outbounds": [],
                "ignored_sections": [],
                "warnings": [],
            })
        }
        Profile::RuleDeclared => {
            let proxy = proxy_name(worker);
            let group = group_name(worker);
            let node = node_host(worker);
            let group_target_host = group_host(worker);
            fallback["index"] = json!(3);
            json!({
                "mode": "rule",
                "mixed_port": 0,
                "bind_address": "127.0.0.1",
                "log_level": "warning",
                "rule_count": 3,
                "rules": [
                    {
                        "index": 1,
                        "kind": "DOMAIN",
                        "value": node,
                        "target": proxy,
                        "action": "UNSUPPORTED_TARGET",
                        "no_resolve": false,
                    },
                    {
                        "index": 2,
                        "kind": "DOMAIN",
                        "value": group_target_host,
                        "target": group,
                        "action": "UNSUPPORTED_TARGET",
                        "no_resolve": false,
                    },
                    fallback,
                ],
                "declared_outbounds": [
                    { "name": proxy_name(worker), "kind": "socks5", "group": false },
                    { "name": group_name(worker), "kind": "select", "group": true },
                ],
                "ignored_sections": [],
                "warnings": [
                    "1 proxy definition parsed as declarations only; selecting one returns UNSUPPORTED_TARGET",
                    "1 proxy group parsed as declarations only; selecting one returns UNSUPPORTED_TARGET",
                ],
            })
        }
    }
}

fn expected_decision(handle: usize, host: &str, port: u16) -> Value {
    let (action, target, rule, rule_index): (&str, String, String, Value) = match profile_of(handle)
    {
        Profile::DirectMode => (
            "DIRECT",
            "DIRECT".to_owned(),
            "mode:direct".to_owned(),
            Value::Null,
        ),
        Profile::RuleReject => {
            let reject = reject_host(handle);
            if host == reject.as_str() {
                (
                    "REJECT",
                    "REJECT".to_owned(),
                    format!("DOMAIN,{reject},REJECT"),
                    json!(1),
                )
            } else {
                (
                    "DIRECT",
                    "DIRECT".to_owned(),
                    "MATCH,DIRECT".to_owned(),
                    json!(2),
                )
            }
        }
        Profile::RuleDeclared => {
            let node = node_host(handle);
            let group = group_host(handle);
            if host == node.as_str() {
                let proxy = proxy_name(handle);
                (
                    "UNSUPPORTED_TARGET",
                    proxy.clone(),
                    format!("DOMAIN,{node},{proxy}"),
                    json!(1),
                )
            } else if host == group.as_str() {
                let group_target = group_name(handle);
                (
                    "UNSUPPORTED_TARGET",
                    group_target.clone(),
                    format!("DOMAIN,{group},{group_target}"),
                    json!(2),
                )
            } else {
                (
                    "DIRECT",
                    "DIRECT".to_owned(),
                    "MATCH,DIRECT".to_owned(),
                    json!(3),
                )
            }
        }
    };
    json!({
        "action": action,
        "target": target,
        "rule": rule,
        "rule_index": rule_index,
        "host": host,
        "port": port,
    })
}

struct RoundGates {
    create: Gate,
    created: Gate,
    running: Gate,
    before_stop: Gate,
    round_end: Gate,
}

impl RoundGates {
    fn new() -> Self {
        Self {
            create: Gate::new(LIFECYCLE_WORKERS),
            created: Gate::new(LIFECYCLE_WORKERS),
            running: Gate::new(LIFECYCLE_WORKERS),
            before_stop: Gate::new(LIFECYCLE_WORKERS),
            round_end: Gate::new(LIFECYCLE_WORKERS),
        }
    }
}

struct LifecycleRound {
    created: Value,
    own_explain: Value,
    foreign_explain: Value,
    neighbor_explain: Value,
    started: Value,
    running_status: Value,
    stopped: Value,
    stopped_status: Value,
    destroyed: Value,
    after_status: Value,
    after_explain: Value,
    after_start: Value,
    after_stop: Value,
    after_destroy: Value,
}

#[test]
fn concurrent_distinct_configs_keep_ids_summaries_listeners_and_decisions_isolated() {
    let _serial = serial();
    let gates = Arc::new(RoundGates::new());
    let ids: Arc<Vec<AtomicU64>> =
        Arc::new((0..LIFECYCLE_WORKERS).map(|_| AtomicU64::new(0)).collect());
    let mut handles = Vec::with_capacity(LIFECYCLE_WORKERS);
    for index in 0..LIFECYCLE_WORKERS {
        let gates = Arc::clone(&gates);
        let ids = Arc::clone(&ids);
        handles.push(thread::spawn(move || -> Vec<LifecycleRound> {
            let mut reports = Vec::with_capacity(LIFECYCLE_ROUNDS);
            let next = (index + 1) % LIFECYCLE_WORKERS;
            let own_host = probe_host(index);
            let neighbor_host = probe_host(next);
            let own_port = 4000 + index as u16;
            let foreign_port = 5000 + index as u16;
            for _round in 0..LIFECYCLE_ROUNDS {
                gate_wait(&gates.create, "create start gate");
                let created = call(&json!({
                    "method": "runtime.create",
                    "params": { "config": config_for(index) }
                }));
                let id = created
                    .pointer("/data/runtime")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                ids[index].store(id, Ordering::Release);
                gate_wait(&gates.created, "all-created gate");

                let active = if id == 0 { u64::MAX } else { id };
                let neighbor_raw = ids[next].load(Ordering::Acquire);
                let neighbor_id = if neighbor_raw == 0 {
                    u64::MAX
                } else {
                    neighbor_raw
                };
                let own_explain = explain_call(active, &own_host, own_port);
                // Querying the neighbor handle with our host must follow the
                // neighbor config, never the calling thread or our handle.
                let neighbor_explain = explain_call(neighbor_id, &own_host, own_port);
                // Querying our handle with the neighbor host must follow our
                // config and must not inherit the neighbor handle rules.
                let foreign_explain = explain_call(active, &neighbor_host, foreign_port);
                let started = runtime_call("runtime.start", active);
                gate_wait(&gates.running, "all-running gate");
                let running_status = runtime_call("runtime.status", active);
                gate_wait(&gates.before_stop, "before-stop gate");
                let stopped = runtime_call("runtime.stop", active);
                let stopped_status = runtime_call("runtime.status", active);
                let destroyed = runtime_call("runtime.destroy", active);
                let after_status = runtime_call("runtime.status", active);
                let after_explain = explain_call(active, &own_host, own_port);
                let after_start = runtime_call("runtime.start", active);
                let after_stop = runtime_call("runtime.stop", active);
                let after_destroy = runtime_call("runtime.destroy", active);
                reports.push(LifecycleRound {
                    created,
                    own_explain,
                    foreign_explain,
                    neighbor_explain,
                    started,
                    running_status,
                    stopped,
                    stopped_status,
                    destroyed,
                    after_status,
                    after_explain,
                    after_start,
                    after_stop,
                    after_destroy,
                });
                gate_wait(&gates.round_end, "round cleanup gate");
            }
            reports
        }));
    }

    let reports: Vec<Vec<LifecycleRound>> = handles
        .into_iter()
        .enumerate()
        .map(|(index, handle)| {
            handle
                .join()
                .unwrap_or_else(|_| panic!("lifecycle worker {index} panicked"))
        })
        .collect();
    for (index, rounds) in reports.iter().enumerate() {
        assert_eq!(
            rounds.len(),
            LIFECYCLE_ROUNDS,
            "worker {index} returned an unexpected number of rounds"
        );
    }

    let mut all_ids = HashSet::new();
    for (round, _) in reports[0].iter().enumerate() {
        let mut round_ports = HashSet::new();
        let mut round_addresses = HashSet::new();
        for (index, worker_rounds) in reports.iter().enumerate() {
            let label = format!("worker {index} ({:?}) round {round}", profile_of(index));
            let report = &worker_rounds[round];
            let created = ok_data(&report.created, &format!("{label} create"));
            let id = created
                .get("runtime")
                .and_then(Value::as_u64)
                .unwrap_or_else(|| panic!("{label}: create lacks runtime id: {}", report.created));
            assert!(
                id > 0,
                "{label}: runtime ids start at 1: {}",
                report.created
            );
            assert!(
                all_ids.insert(id),
                "{label}: runtime id {id} was reused across concurrent lifecycles"
            );
            assert_eq!(
                created.as_object().map(|object| object.len()),
                Some(2),
                "{label}: create data must contain only runtime and summary: {}",
                report.created
            );
            assert_eq!(
                created.get("summary"),
                Some(&expected_summary(index)),
                "{label}: summary must belong to this worker config: {}",
                report.created
            );

            let own_host = probe_host(index);
            let next = (index + 1) % LIFECYCLE_WORKERS;
            let neighbor_host = probe_host(next);
            let own_port = 4000 + index as u16;
            let foreign_port = 5000 + index as u16;
            let context = format!("{label} own explain");
            assert_eq!(
                ok_data(&report.own_explain, &context),
                &expected_decision(index, &own_host, own_port),
                "{label}: own handle did not apply its own config: {}",
                report.own_explain
            );
            let context = format!("{label} foreign-on-own explain");
            assert_eq!(
                ok_data(&report.foreign_explain, &context),
                &expected_decision(index, &neighbor_host, foreign_port),
                "{label}: neighbor host must not trigger rules of this handle: {}",
                report.foreign_explain
            );
            let context = format!("{label} neighbor explain");
            assert_eq!(
                ok_data(&report.neighbor_explain, &context),
                &expected_decision(next, &own_host, own_port),
                "{label}: neighbor handle must answer from its own config: {}",
                report.neighbor_explain
            );

            let started = ok_data(&report.started, &format!("{label} start"));
            assert_eq!(
                started.get("state").and_then(Value::as_str),
                Some("running"),
                "{label}: start must report running: {}",
                report.started
            );
            let (address, port) = loopback_address_and_port(started, &format!("{label} start"));
            assert!(
                round_addresses.insert(address.clone()),
                "{label}: listener address {address} is shared with a concurrently running worker in round {round}"
            );
            assert!(
                round_ports.insert(port),
                "{label}: ephemeral port {port} is shared with a concurrently running worker in round {round}"
            );
            assert_idle_stats(started, &format!("{label} start"));

            let running = ok_data(&report.running_status, &format!("{label} running status"));
            assert_status(
                running,
                "running",
                Some(address.as_str()),
                &format!("{label} running status"),
            );

            let stopped = ok_data(&report.stopped, &format!("{label} stop"));
            assert_status(stopped, "stopped", None, &format!("{label} stop"));
            let stopped_status = ok_data(
                &report.stopped_status,
                &format!("{label} status after stop"),
            );
            assert_status(
                stopped_status,
                "stopped",
                None,
                &format!("{label} status after stop"),
            );

            let destroyed = ok_data(&report.destroyed, &format!("{label} destroy"));
            assert_eq!(
                destroyed.get("runtime").and_then(Value::as_u64),
                Some(id),
                "{label}: destroy returned a different runtime id: {}",
                report.destroyed
            );
            assert_eq!(
                destroyed.get("destroyed").and_then(Value::as_bool),
                Some(true),
                "{label}: destroy must report destroyed=true: {}",
                report.destroyed
            );
            assert_eq!(
                destroyed.as_object().map(|object| object.len()),
                Some(3),
                "{label}: destroy data must contain only runtime, destroyed and final_status: {}",
                report.destroyed
            );
            let final_status = destroyed.get("final_status").unwrap_or_else(|| {
                panic!("{label}: destroy lacks final_status: {}", report.destroyed)
            });
            assert_status(
                final_status,
                "stopped",
                None,
                &format!("{label} destroy final_status"),
            );

            for (method, reply) in [
                ("status", &report.after_status),
                ("explain", &report.after_explain),
                ("start", &report.after_start),
                ("stop", &report.after_stop),
                ("destroy", &report.after_destroy),
            ] {
                assert_not_found(reply, &format!("{label} {method} after destroy"));
            }
        }
        assert_eq!(
            round_addresses.len(),
            LIFECYCLE_WORKERS,
            "round {round}: every concurrently running worker must hold a distinct loopback address"
        );
        assert_eq!(
            round_ports.len(),
            LIFECYCLE_WORKERS,
            "round {round}: every concurrently running worker must hold a distinct ephemeral port"
        );
    }
    assert_eq!(
        all_ids.len(),
        LIFECYCLE_WORKERS * LIFECYCLE_ROUNDS,
        "every successful create across all rounds must produce a unique id"
    );
}

// ---------------------------------------------------------------------------
// Case 2: shared registry under mixed valid and invalid concurrent traffic.
// ---------------------------------------------------------------------------

const REGISTRY_LIFECYCLE_WORKERS: usize = 4;
const REGISTRY_ROUNDS: usize = 4;
const REGISTRY_POLLUTERS: usize = 4;
const REGISTRY_POLLUTER_CALLS: usize = 60;
const REGISTRY_INFO_WORKERS: usize = 2;
const REGISTRY_INFO_CALLS: usize = 80;

#[derive(Clone, Copy, Debug)]
enum Expected {
    CoreInfo,
    PlainError(&'static str),
    RuleError(&'static str, u64),
}

struct ProbeCase {
    name: &'static str,
    request: String,
    expected: Expected,
}

fn probe_case(name: &'static str, request: String, expected: Expected) -> ProbeCase {
    ProbeCase {
        name,
        request,
        expected,
    }
}

fn registry_probe_cases() -> Vec<ProbeCase> {
    let mut cases = Vec::new();
    cases.push(probe_case(
        "malformed JSON",
        "{".to_owned(),
        Expected::PlainError("INVALID_REQUEST"),
    ));
    cases.push(probe_case(
        "truncated JSON",
        "{\"method\":\"core.info\"".to_owned(),
        Expected::PlainError("INVALID_REQUEST"),
    ));
    cases.push(probe_case(
        "non-object JSON",
        "[1,2,3]".to_owned(),
        Expected::PlainError("INVALID_REQUEST"),
    ));
    cases.push(probe_case(
        "unknown method",
        json!({ "method": "runtime.delete" }).to_string(),
        Expected::PlainError("UNKNOWN_METHOD"),
    ));
    cases.push(probe_case(
        "wrong-case method",
        json!({ "method": "CORE.INFO" }).to_string(),
        Expected::PlainError("UNKNOWN_METHOD"),
    ));
    cases.push(probe_case(
        "core.info",
        json!({ "method": "core.info" }).to_string(),
        Expected::CoreInfo,
    ));
    for (method, invalid) in [
        ("runtime.status", u64::MAX),
        ("runtime.start", u64::MAX),
        ("runtime.stop", u64::MAX / 2),
        ("runtime.destroy", 0),
    ] {
        cases.push(probe_case(
            "unknown runtime",
            json!({ "method": method, "params": { "runtime": invalid } }).to_string(),
            Expected::PlainError("RUNTIME_NOT_FOUND"),
        ));
    }
    cases.push(probe_case(
        "unknown runtime explain",
        json!({
            "method": "runtime.explain",
            "params": { "runtime": u64::MAX - 1, "host": "unknown.invalid", "port": 443 }
        })
        .to_string(),
        Expected::PlainError("RUNTIME_NOT_FOUND"),
    ));
    cases.push(probe_case(
        "create missing config",
        json!({ "method": "runtime.create", "params": {} }).to_string(),
        Expected::PlainError("INVALID_PARAMS"),
    ));
    cases.push(probe_case(
        "create wrong config type",
        json!({ "method": "runtime.create", "params": { "config": 7 } }).to_string(),
        Expected::PlainError("INVALID_PARAMS"),
    ));
    cases.push(probe_case(
        "create malformed YAML",
        json!({ "method": "runtime.create", "params": { "config": "rules: [\n" } }).to_string(),
        Expected::PlainError("CONFIG_YAML_INVALID"),
    ));
    cases.push(probe_case(
        "create unsupported mode",
        json!({ "method": "runtime.create", "params": { "config": "mode: script\n" } }).to_string(),
        Expected::PlainError("UNSUPPORTED_MODE"),
    ));
    cases.push(probe_case(
        "create missing MATCH",
        json!({
            "method": "runtime.create",
            "params": { "config": "mixed-port: 0\nrules:\n  - DOMAIN,ok.invalid,DIRECT\n" }
        })
        .to_string(),
        Expected::PlainError("MISSING_MATCH"),
    ));
    cases.push(probe_case(
        "create unsupported rule at index 2",
        json!({
            "method": "runtime.create",
            "params": {
                "config": "mixed-port: 0\nrules:\n  - DOMAIN,ok.invalid,DIRECT\n  - GEOIP,CN,DIRECT\n"
            }
        })
        .to_string(),
        Expected::RuleError("UNSUPPORTED_RULE", 2),
    ));
    cases.push(probe_case(
        "explain port above u16 range",
        json!({
            "method": "runtime.explain",
            "params": { "runtime": 1, "host": "example.invalid", "port": 70000 }
        })
        .to_string(),
        Expected::PlainError("INVALID_PARAMS"),
    ));
    cases
}

fn check_probe_reply(observed: &Value, expected: Expected, baseline_info: &Value, context: &str) {
    match expected {
        Expected::CoreInfo => assert_eq!(
            observed, baseline_info,
            "{context}: core.info changed under concurrency: {observed}"
        ),
        Expected::PlainError(code) => {
            expect_plain_error(observed, code, context);
        }
        Expected::RuleError(code, rule_index) => {
            let error = error_code(observed, code, context);
            assert_eq!(
                error.get("rule_index").and_then(Value::as_u64),
                Some(rule_index),
                "{context}: unexpected rule_index: {observed}"
            );
        }
    }
}

struct RegistryLifecycleRound {
    created: Value,
    own_explain: Value,
    cross_explain: Value,
    status_before_destroy: Value,
    destroyed: Value,
    after_status: Value,
    after_explain: Value,
    after_destroy: Value,
}

#[test]
fn mixed_registry_traffic_keeps_bad_replies_stable_and_leaves_no_handles_behind() {
    let _serial = serial();
    let baseline_info = call(&json!({ "method": "core.info" }));
    let baseline_data = ok_data(&baseline_info, "baseline core.info");
    assert_eq!(
        baseline_data.get("name").and_then(Value::as_str),
        Some("yone")
    );
    assert_eq!(
        baseline_data.get("abi_version").and_then(Value::as_u64),
        Some(1)
    );

    let cases = Arc::new(registry_probe_cases());
    let total_threads = REGISTRY_LIFECYCLE_WORKERS + REGISTRY_POLLUTERS + REGISTRY_INFO_WORKERS;
    let start_gate = Arc::new(Gate::new(total_threads));

    let mut lifecycle_handles = Vec::with_capacity(REGISTRY_LIFECYCLE_WORKERS);
    for worker in 0..REGISTRY_LIFECYCLE_WORKERS {
        let start_gate = Arc::clone(&start_gate);
        lifecycle_handles.push(thread::spawn(move || -> Vec<RegistryLifecycleRound> {
            gate_wait(&start_gate, "registry lifecycle start gate");
            let mut reports = Vec::with_capacity(REGISTRY_ROUNDS);
            for round in 0..REGISTRY_ROUNDS {
                let host = format!("registry-{worker}-{round}.lifecycle.invalid");
                let cross_host = format!("other-registry-{worker}-{round}.invalid");
                let rule_mode = (worker + round) % 2 == 0;
                let config = if rule_mode {
                    format!("mixed-port: 0\nrules:\n  - DOMAIN,{host},REJECT\n  - MATCH,DIRECT\n")
                } else {
                    format!("mode: direct\nmixed-port: 0\nrules:\n  - DOMAIN,{host},REJECT\n  - MATCH,DIRECT\n")
                };
                let created = call(&json!({
                    "method": "runtime.create",
                    "params": { "config": config }
                }));
                let id = created
                    .pointer("/data/runtime")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                let active = if id == 0 { u64::MAX } else { id };
                // Give error-only workers a scheduling window while this
                // successfully created handle is live, without sleeping.
                thread::yield_now();
                let own_explain = explain_call(active, &host, 443);
                let cross_explain = explain_call(active, &cross_host, 8443);
                let status_before_destroy = runtime_call("runtime.status", active);
                thread::yield_now();
                let destroyed = runtime_call("runtime.destroy", active);
                let after_status = runtime_call("runtime.status", active);
                let after_explain = explain_call(active, &host, 443);
                let after_destroy = runtime_call("runtime.destroy", active);
                reports.push(RegistryLifecycleRound {
                    created,
                    own_explain,
                    cross_explain,
                    status_before_destroy,
                    destroyed,
                    after_status,
                    after_explain,
                    after_destroy,
                });
            }
            reports
        }));
    }

    let mut polluter_handles = Vec::with_capacity(REGISTRY_POLLUTERS);
    for worker in 0..REGISTRY_POLLUTERS {
        let start_gate = Arc::clone(&start_gate);
        let cases = Arc::clone(&cases);
        polluter_handles.push(thread::spawn(move || -> Vec<(usize, Value)> {
            gate_wait(&start_gate, "registry polluter start gate");
            let mut results = Vec::with_capacity(REGISTRY_POLLUTER_CALLS);
            for iteration in 0..REGISTRY_POLLUTER_CALLS {
                let case_index = (worker * 7 + iteration) % cases.len();
                let reply = invoke_text(&cases[case_index].request);
                results.push((case_index, reply));
                if iteration % 3 == 0 {
                    thread::yield_now();
                }
            }
            results
        }));
    }

    let mut info_handles = Vec::with_capacity(REGISTRY_INFO_WORKERS);
    for _worker in 0..REGISTRY_INFO_WORKERS {
        let start_gate = Arc::clone(&start_gate);
        info_handles.push(thread::spawn(move || -> Vec<Value> {
            gate_wait(&start_gate, "registry info start gate");
            let mut results = Vec::with_capacity(REGISTRY_INFO_CALLS);
            for iteration in 0..REGISTRY_INFO_CALLS {
                let request = if iteration % 2 == 0 {
                    json!({ "method": "core.info" })
                } else {
                    json!({ "method": "core.info", "params": null })
                };
                results.push(call(&request));
                if iteration % 4 == 0 {
                    thread::yield_now();
                }
            }
            results
        }));
    }

    let lifecycle_reports: Vec<Vec<RegistryLifecycleRound>> = lifecycle_handles
        .into_iter()
        .enumerate()
        .map(|(worker, handle)| {
            handle
                .join()
                .unwrap_or_else(|_| panic!("registry lifecycle worker {worker} panicked"))
        })
        .collect();
    let polluter_reports: Vec<Vec<(usize, Value)>> = polluter_handles
        .into_iter()
        .enumerate()
        .map(|(worker, handle)| {
            handle
                .join()
                .unwrap_or_else(|_| panic!("registry polluter worker {worker} panicked"))
        })
        .collect();
    let info_reports: Vec<Vec<Value>> = info_handles
        .into_iter()
        .enumerate()
        .map(|(worker, handle)| {
            handle
                .join()
                .unwrap_or_else(|_| panic!("registry info worker {worker} panicked"))
        })
        .collect();

    for (worker, results) in polluter_reports.iter().enumerate() {
        assert_eq!(
            results.len(),
            REGISTRY_POLLUTER_CALLS,
            "polluter {worker} returned an unexpected number of replies"
        );
        for (iteration, (case_index, reply)) in results.iter().enumerate() {
            let case = &cases[*case_index];
            let context = format!(
                "polluter {worker} call {iteration} case {case_index} ({})",
                case.name
            );
            check_probe_reply(reply, case.expected, &baseline_info, &context);
        }
    }
    for (worker, results) in info_reports.iter().enumerate() {
        assert_eq!(
            results.len(),
            REGISTRY_INFO_CALLS,
            "info worker {worker} returned an unexpected number of replies"
        );
        for (iteration, reply) in results.iter().enumerate() {
            assert_eq!(
                reply, &baseline_info,
                "info worker {worker} call {iteration}: core.info changed under concurrency: {reply}"
            );
        }
    }

    let mut created_ids = Vec::with_capacity(REGISTRY_LIFECYCLE_WORKERS * REGISTRY_ROUNDS);
    for (worker, rounds) in lifecycle_reports.iter().enumerate() {
        assert_eq!(
            rounds.len(),
            REGISTRY_ROUNDS,
            "lifecycle worker {worker} returned an unexpected number of rounds"
        );
        for (round, report) in rounds.iter().enumerate() {
            let label = format!("registry lifecycle worker {worker} round {round}");
            let host = format!("registry-{worker}-{round}.lifecycle.invalid");
            let cross_host = format!("other-registry-{worker}-{round}.invalid");
            let rule_mode = (worker + round) % 2 == 0;
            let created = ok_data(&report.created, &format!("{label} create"));
            let id = created
                .get("runtime")
                .and_then(Value::as_u64)
                .unwrap_or_else(|| panic!("{label}: create lacks runtime id: {}", report.created));
            assert!(id > 0, "{label}: invalid runtime id: {}", report.created);
            assert_eq!(
                created.pointer("/summary/mode").and_then(Value::as_str),
                Some(if rule_mode { "rule" } else { "direct" }),
                "{label}: summary mode must match the worker config: {}",
                report.created
            );
            assert_eq!(
                created
                    .pointer("/summary/rule_count")
                    .and_then(Value::as_u64),
                Some(2),
                "{label}: summary rule count must match the worker config: {}",
                report.created
            );
            created_ids.push(id);

            let own_expected = if rule_mode {
                json!({
                    "action": "REJECT",
                    "target": "REJECT",
                    "rule": format!("DOMAIN,{host},REJECT"),
                    "rule_index": 1,
                    "host": host,
                    "port": 443,
                })
            } else {
                json!({
                    "action": "DIRECT",
                    "target": "DIRECT",
                    "rule": "mode:direct",
                    "rule_index": null,
                    "host": host,
                    "port": 443,
                })
            };
            let context = format!("{label} own explain");
            assert_eq!(
                ok_data(&report.own_explain, &context),
                &own_expected,
                "{label}: explain did not follow this handle config: {}",
                report.own_explain
            );
            let cross_expected = if rule_mode {
                json!({
                    "action": "DIRECT",
                    "target": "DIRECT",
                    "rule": "MATCH,DIRECT",
                    "rule_index": 2,
                    "host": cross_host,
                    "port": 8443,
                })
            } else {
                json!({
                    "action": "DIRECT",
                    "target": "DIRECT",
                    "rule": "mode:direct",
                    "rule_index": null,
                    "host": cross_host,
                    "port": 8443,
                })
            };
            let context = format!("{label} cross explain");
            assert_eq!(
                ok_data(&report.cross_explain, &context),
                &cross_expected,
                "{label}: unrelated host must fall through this handle config: {}",
                report.cross_explain
            );
            let context = format!("{label} status before destroy");
            assert_status(
                ok_data(&report.status_before_destroy, &context),
                "stopped",
                None,
                &context,
            );
            let destroyed = ok_data(&report.destroyed, &format!("{label} destroy"));
            assert_eq!(
                destroyed.get("runtime").and_then(Value::as_u64),
                Some(id),
                "{label}: destroy reported a different runtime id: {}",
                report.destroyed
            );
            assert_eq!(
                destroyed.get("destroyed").and_then(Value::as_bool),
                Some(true),
                "{label}: destroy must report destroyed=true: {}",
                report.destroyed
            );
            let final_status = destroyed.get("final_status").unwrap_or_else(|| {
                panic!("{label}: destroy lacks final_status: {}", report.destroyed)
            });
            assert_status(
                final_status,
                "stopped",
                None,
                &format!("{label} destroy final_status"),
            );
            assert_not_found(
                &report.after_status,
                &format!("{label} status after destroy"),
            );
            assert_not_found(
                &report.after_explain,
                &format!("{label} explain after destroy"),
            );
            assert_not_found(&report.after_destroy, &format!("{label} repeated destroy"));
        }
    }

    assert_eq!(
        created_ids.len(),
        REGISTRY_LIFECYCLE_WORKERS * REGISTRY_ROUNDS,
        "every lifecycle worker must have created a handle each round"
    );
    let mut sorted_ids = created_ids;
    sorted_ids.sort_unstable();
    let first_id = *sorted_ids.first().expect("at least one handle was created");
    let last_id = *sorted_ids.last().expect("at least one handle was created");
    let expected_ids: Vec<u64> = (first_id..=last_id).collect();
    assert_eq!(
        sorted_ids, expected_ids,
        "successful creates must receive dense consecutive ids: a rejected create consumed an id or a hidden handle took a slot in [{first_id}, {last_id}]"
    );

    // Sweep every id in the allocated range: none may still exist after all
    // successful handles were destroyed. This also detects any hidden handle
    // that occupied an id inside the range.
    for id in first_id..=last_id {
        let reply = runtime_call("runtime.status", id);
        assert_not_found(&reply, &format!("final registry sweep for id {id}"));
    }
    for unknown in [0u64, u64::MAX] {
        let reply = runtime_call("runtime.status", unknown);
        assert_not_found(&reply, &format!("unknown runtime id {unknown} after load"));
    }

    // The next public successful create must be exactly one past the last id
    // observed during the mixed load: rejected creates neither consumed an id
    // nor inserted a handle, and no successful handle was left registered.
    let expected_next_id = last_id.checked_add(1).expect("test id headroom");
    let (mut sentinel, sentinel_created) = LiveHandle::create(
        "mixed-port: 0\nrules:\n  - MATCH,DIRECT\n",
        "post-load sentinel create",
    );
    assert_eq!(
        sentinel.id, expected_next_id,
        "next id after mixed load must be {expected_next_id}: {}",
        sentinel_created
    );
    let sentinel_status = runtime_call("runtime.status", sentinel.id);
    assert_status(
        ok_data(&sentinel_status, "sentinel status"),
        "stopped",
        None,
        "sentinel status after creation",
    );
    let sentinel_destroyed = runtime_call("runtime.destroy", sentinel.id);
    let sentinel_data = ok_data(&sentinel_destroyed, "sentinel destroy");
    assert_eq!(
        sentinel_data.get("runtime").and_then(Value::as_u64),
        Some(sentinel.id)
    );
    assert_eq!(
        sentinel_data.get("destroyed").and_then(Value::as_bool),
        Some(true)
    );
    let sentinel_final = sentinel_data
        .get("final_status")
        .unwrap_or_else(|| panic!("sentinel destroy lacks final_status: {sentinel_destroyed}"));
    assert_status(
        sentinel_final,
        "stopped",
        None,
        "sentinel destroy final_status",
    );
    sentinel.disarm();
    for (method, reply) in [
        ("status", runtime_call("runtime.status", sentinel.id)),
        ("destroy", runtime_call("runtime.destroy", sentinel.id)),
    ] {
        assert_not_found(&reply, &format!("sentinel {method} after destroy"));
    }
}

// ---------------------------------------------------------------------------
// Case 3: one already-started runtime shared by concurrent readers and stops.
// ---------------------------------------------------------------------------

const SHARED_STATUS_WORKERS: usize = 4;
const SHARED_EXPLAIN_WORKERS: usize = 4;
const SHARED_STOP_WORKERS: usize = 6;
const SHARED_PRE_STATUS_CALLS: usize = 6;
const SHARED_POST_STATUS_CALLS: usize = 10;
const SHARED_PRE_EXPLAIN_CALLS: usize = 6;
const SHARED_POST_EXPLAIN_CALLS: usize = 8;
const SHARED_STOP_CALLS: usize = 4;
const SHARED_CONFIG: &str = "mixed-port: 0\nrules:\n  - DOMAIN,shared.blocked.invalid,REJECT\n  - DOMAIN-SUFFIX,shared-suffix.invalid,REJECT\n  - MATCH,DIRECT\n";
type SharedExplainObservation = (usize, Value);
type SharedExplainReport = (Vec<SharedExplainObservation>, Vec<SharedExplainObservation>);

fn shared_explain_case(worker: usize, iteration: usize) -> usize {
    (worker + iteration) % 5
}

fn shared_explain_query(id: u64, case: usize) -> Value {
    match case {
        0 => explain_call(id, "SHARED.Blocked.Invalid.", 443),
        1 => explain_call(id, "node.shared-suffix.invalid", 8443),
        2 => explain_call(id, "direct.shared.invalid", 80),
        3 => call(&json!({
            "method": "runtime.explain",
            "params": { "runtime": id, "host": "direct.shared.invalid", "port": 0 }
        })),
        4 => explain_call(id, "bad host", 443),
        _ => unreachable!("shared explain cases are 0 through 4"),
    }
}

fn assert_shared_explain_reply(reply: &Value, case: usize, context: &str) {
    match case {
        0 => assert_eq!(
            ok_data(reply, context),
            &json!({
                "action": "REJECT",
                "target": "REJECT",
                "rule": "DOMAIN,shared.blocked.invalid,REJECT",
                "rule_index": 1,
                "host": "shared.blocked.invalid",
                "port": 443,
            }),
            "{context}: unexpected blocked-domain decision: {reply}"
        ),
        1 => assert_eq!(
            ok_data(reply, context),
            &json!({
                "action": "REJECT",
                "target": "REJECT",
                "rule": "DOMAIN-SUFFIX,shared-suffix.invalid,REJECT",
                "rule_index": 2,
                "host": "node.shared-suffix.invalid",
                "port": 8443,
            }),
            "{context}: unexpected suffix decision: {reply}"
        ),
        2 => assert_eq!(
            ok_data(reply, context),
            &json!({
                "action": "DIRECT",
                "target": "DIRECT",
                "rule": "MATCH,DIRECT",
                "rule_index": 3,
                "host": "direct.shared.invalid",
                "port": 80,
            }),
            "{context}: unexpected fallback decision: {reply}"
        ),
        3 => {
            expect_plain_error(reply, "INVALID_PORT", context);
        }
        4 => {
            expect_plain_error(reply, "INVALID_HOST", context);
        }
        _ => unreachable!("shared explain cases are 0 through 4"),
    }
}

#[test]
fn shared_started_runtime_handles_concurrent_status_explain_and_repeated_stops() {
    let _serial = serial();
    let (mut runtime, created) = LiveHandle::create(SHARED_CONFIG, "shared runtime create");
    let id = runtime.id;
    let created_data = ok_data(&created, "shared runtime create");
    assert_eq!(
        created_data.get("runtime").and_then(Value::as_u64),
        Some(id),
        "shared runtime create returned a different id: {created}"
    );
    assert_eq!(
        created_data
            .pointer("/summary/mode")
            .and_then(Value::as_str),
        Some("rule")
    );
    assert_eq!(
        created_data
            .pointer("/summary/rule_count")
            .and_then(Value::as_u64),
        Some(3)
    );

    let started = runtime_call("runtime.start", id);
    let started_data = ok_data(&started, "shared runtime start");
    assert_eq!(
        started_data.get("state").and_then(Value::as_str),
        Some("running"),
        "shared runtime must start before concurrent readers are released: {started}"
    );
    let (address, port) = loopback_address_and_port(started_data, "shared runtime start");
    assert_eq!(
        started_data.get("mixed_address").and_then(Value::as_str),
        Some(address.as_str())
    );
    assert_idle_stats(started_data, "shared runtime start");
    assert!(
        port > 0,
        "shared runtime must bind a non-zero ephemeral port"
    );

    let total_threads = SHARED_STATUS_WORKERS + SHARED_EXPLAIN_WORKERS + SHARED_STOP_WORKERS;
    let start_gate = Arc::new(Gate::new(total_threads));
    let before_stop_gate = Arc::new(Gate::new(total_threads));

    // Status readers: all pre-stop calls finish while stop workers wait at
    // before_stop_gate. Then status reads race directly with the stop calls.
    let mut status_handles = Vec::with_capacity(SHARED_STATUS_WORKERS);
    for _worker in 0..SHARED_STATUS_WORKERS {
        let start_gate = Arc::clone(&start_gate);
        let before_stop_gate = Arc::clone(&before_stop_gate);
        status_handles.push(thread::spawn(move || -> (Vec<Value>, Vec<Value>) {
            gate_wait(&start_gate, "shared status start gate");
            let mut pre = Vec::with_capacity(SHARED_PRE_STATUS_CALLS);
            for _ in 0..SHARED_PRE_STATUS_CALLS {
                pre.push(runtime_call("runtime.status", id));
                thread::yield_now();
            }
            gate_wait(&before_stop_gate, "shared reader release gate");
            let mut post = Vec::with_capacity(SHARED_POST_STATUS_CALLS);
            for _ in 0..SHARED_POST_STATUS_CALLS {
                post.push(runtime_call("runtime.status", id));
                thread::yield_now();
            }
            (pre, post)
        }));
    }

    // Explain callers do the same two phases. Valid and malformed queries keep
    // returning their own pure results regardless of any concurrent stop.
    let mut explain_handles = Vec::with_capacity(SHARED_EXPLAIN_WORKERS);
    for worker in 0..SHARED_EXPLAIN_WORKERS {
        let start_gate = Arc::clone(&start_gate);
        let before_stop_gate = Arc::clone(&before_stop_gate);
        explain_handles.push(thread::spawn(move || -> SharedExplainReport {
            gate_wait(&start_gate, "shared explain start gate");
            let mut pre = Vec::with_capacity(SHARED_PRE_EXPLAIN_CALLS);
            for iteration in 0..SHARED_PRE_EXPLAIN_CALLS {
                let case = shared_explain_case(worker, iteration);
                pre.push((case, shared_explain_query(id, case)));
                thread::yield_now();
            }
            gate_wait(&before_stop_gate, "shared reader release gate");
            let mut post = Vec::with_capacity(SHARED_POST_EXPLAIN_CALLS);
            for iteration in 0..SHARED_POST_EXPLAIN_CALLS {
                let case = shared_explain_case(worker, SHARED_PRE_EXPLAIN_CALLS + iteration);
                post.push((case, shared_explain_query(id, case)));
                thread::yield_now();
            }
            (pre, post)
        }));
    }

    // Stop callers wait until all pre-stop reader calls have completed, then
    // all stop workers release together through before_stop_gate.
    let mut stop_handles = Vec::with_capacity(SHARED_STOP_WORKERS);
    for _worker in 0..SHARED_STOP_WORKERS {
        let start_gate = Arc::clone(&start_gate);
        let before_stop_gate = Arc::clone(&before_stop_gate);
        stop_handles.push(thread::spawn(move || -> Vec<Value> {
            gate_wait(&start_gate, "shared stop start gate");
            gate_wait(&before_stop_gate, "shared stop release gate");
            let mut stops = Vec::with_capacity(SHARED_STOP_CALLS);
            for _ in 0..SHARED_STOP_CALLS {
                stops.push(runtime_call("runtime.stop", id));
                thread::yield_now();
            }
            stops
        }));
    }

    let status_reports: Vec<(Vec<Value>, Vec<Value>)> = status_handles
        .into_iter()
        .enumerate()
        .map(|(worker, handle)| {
            handle
                .join()
                .unwrap_or_else(|_| panic!("shared status worker {worker} panicked"))
        })
        .collect();
    let explain_reports: Vec<SharedExplainReport> = explain_handles
        .into_iter()
        .enumerate()
        .map(|(worker, handle)| {
            handle
                .join()
                .unwrap_or_else(|_| panic!("shared explain worker {worker} panicked"))
        })
        .collect();
    let stop_reports: Vec<Vec<Value>> = stop_handles
        .into_iter()
        .enumerate()
        .map(|(worker, handle)| {
            handle
                .join()
                .unwrap_or_else(|_| panic!("shared stop worker {worker} panicked"))
        })
        .collect();

    for (worker, (pre, post)) in status_reports.iter().enumerate() {
        assert_eq!(
            pre.len(),
            SHARED_PRE_STATUS_CALLS,
            "status worker {worker} returned an unexpected number of pre-stop replies"
        );
        for (iteration, reply) in pre.iter().enumerate() {
            let context = format!("status worker {worker} pre-stop call {iteration}");
            let data = ok_data(reply, &context);
            assert_status(data, "running", Some(address.as_str()), &context);
        }
        assert_eq!(
            post.len(),
            SHARED_POST_STATUS_CALLS,
            "status worker {worker} returned an unexpected number of post-release replies"
        );
        for (iteration, reply) in post.iter().enumerate() {
            let context = format!("status worker {worker} concurrent-with-stop call {iteration}");
            let data = ok_data(reply, &context);
            match data.get("state").and_then(Value::as_str) {
                Some("running") => {
                    assert_status(data, "running", Some(address.as_str()), &context);
                }
                Some("stopped") => {
                    assert_status(data, "stopped", None, &context);
                }
                other => panic!("{context}: unexpected state {other:?}: {reply}"),
            }
        }
    }

    for (worker, (pre, post)) in explain_reports.iter().enumerate() {
        assert_eq!(
            pre.len(),
            SHARED_PRE_EXPLAIN_CALLS,
            "explain worker {worker} returned an unexpected number of pre-stop replies"
        );
        for (iteration, (case, reply)) in pre.iter().enumerate() {
            let context = format!("explain worker {worker} pre-stop call {iteration} case {case}");
            assert_shared_explain_reply(reply, *case, &context);
        }
        assert_eq!(
            post.len(),
            SHARED_POST_EXPLAIN_CALLS,
            "explain worker {worker} returned an unexpected number of post-release replies"
        );
        for (iteration, (case, reply)) in post.iter().enumerate() {
            let context = format!(
                "explain worker {worker} concurrent-with-stop call {iteration} case {case}"
            );
            assert_shared_explain_reply(reply, *case, &context);
        }
    }

    let mut stop_template: Option<Value> = None;
    for (worker, stops) in stop_reports.iter().enumerate() {
        assert_eq!(
            stops.len(),
            SHARED_STOP_CALLS,
            "stop worker {worker} returned an unexpected number of replies"
        );
        for (iteration, reply) in stops.iter().enumerate() {
            let context = format!("stop worker {worker} call {iteration}");
            let data = ok_data(reply, &context);
            assert_status(data, "stopped", None, &context);
            match &stop_template {
                Some(template) => assert_eq!(
                    reply, template,
                    "{context}: every concurrent or repeated stop must be idempotent: {reply}"
                ),
                None => stop_template = Some(reply.clone()),
            }
        }
    }
    let stop_template = stop_template.expect("at least one stop worker ran");

    let after_wave = runtime_call("runtime.status", id);
    assert_status(
        ok_data(&after_wave, "status after shared wave"),
        "stopped",
        None,
        "status after shared wave",
    );
    let stopped_again = runtime_call("runtime.stop", id);
    assert_status(
        ok_data(&stopped_again, "stop after shared wave"),
        "stopped",
        None,
        "stop after shared wave",
    );
    assert_eq!(
        stopped_again, stop_template,
        "stopping an already stopped shared runtime must return the same status"
    );

    // The same live handle must still be reusable: restart binds a fresh
    // loopback listener and a subsequent stop releases it again.
    let restarted = runtime_call("runtime.start", id);
    let restarted_data = ok_data(&restarted, "restart after shared stop wave");
    assert_eq!(
        restarted_data.get("state").and_then(Value::as_str),
        Some("running"),
        "restart after concurrent stops must succeed: {restarted}"
    );
    let (restarted_address, restarted_port) =
        loopback_address_and_port(restarted_data, "restart after shared stop wave");
    assert!(restarted_port > 0);
    assert_idle_stats(restarted_data, "restart after shared stop wave");
    let restarted_status = runtime_call("runtime.status", id);
    assert_status(
        ok_data(&restarted_status, "status after restart"),
        "running",
        Some(restarted_address.as_str()),
        "status after restart",
    );
    let final_stop = runtime_call("runtime.stop", id);
    assert_status(
        ok_data(&final_stop, "stop after restart"),
        "stopped",
        None,
        "stop after restart",
    );
    assert_eq!(
        final_stop, stop_template,
        "stopping a restarted runtime must return the same stopped status"
    );

    let destroyed = runtime_call("runtime.destroy", id);
    let destroyed_data = ok_data(&destroyed, "shared runtime destroy");
    assert_eq!(
        destroyed_data.get("runtime").and_then(Value::as_u64),
        Some(id),
        "destroy reported a different runtime id: {destroyed}"
    );
    assert_eq!(
        destroyed_data.get("destroyed").and_then(Value::as_bool),
        Some(true),
        "destroy must report destroyed=true: {destroyed}"
    );
    let final_status = destroyed_data
        .get("final_status")
        .unwrap_or_else(|| panic!("destroy lacks final_status: {destroyed}"));
    assert_status(
        final_status,
        "stopped",
        None,
        "shared runtime destroy final_status",
    );
    runtime.disarm();
    for (method, reply) in [
        ("status", runtime_call("runtime.status", id)),
        ("explain", explain_call(id, "direct.shared.invalid", 80)),
        ("start", runtime_call("runtime.start", id)),
        ("stop", runtime_call("runtime.stop", id)),
        ("destroy", runtime_call("runtime.destroy", id)),
    ] {
        assert_not_found(&reply, &format!("shared runtime {method} after destroy"));
    }
}
