//! End-to-end contract for FFI on-demand automatic-group probing.
//! All health exchanges use a local synthetic HTTP responder on loopback;
//! this is adapter evidence, not real remote or production monitoring proof.

use serde_json::{json, Value};
use std::ffi::{CStr, CString};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
use yone_ffi::{yone_invoke_json, yone_string_free};

const LEGACY_MESSAGE: &str = "on-demand health probing requires yone-profile: full-v2";
const UNAVAILABLE_MESSAGE: &str =
    "no active automatic-group probe runtime is available for this generation";
const NOT_FOUND_MESSAGE: &str =
    "no automatic group with this name is configured in this generation";
const BUSY_MESSAGE: &str =
    "the on-demand probe queue for this group is full; retry after an in-flight round completes";
const HEALTH_PATH: &str = "/probe-secret-marker";
const HEALTH_URL_SENTINEL: &str = "health-url-sentinel";

fn invoke(request: &str) -> Value {
    let encoded = CString::new(request).expect("request has no NUL");
    let pointer = unsafe { yone_invoke_json(encoded.as_ptr()) };
    assert!(!pointer.is_null(), "C ABI returns a non-null reply");
    let text = unsafe { CStr::from_ptr(pointer) }
        .to_str()
        .expect("reply is UTF-8")
        .to_owned();
    unsafe { yone_string_free(pointer) };
    serde_json::from_str(&text).unwrap_or_else(|error| panic!("invalid JSON ({error}): {text}"))
}

fn call(method: &str, params: Value) -> Value {
    invoke(&json!({"method": method, "params": params}).to_string())
}

fn expect_ok(reply: &Value) -> &Value {
    assert_eq!(reply["ok"], true, "{reply}");
    assert!(reply.get("error").is_none(), "{reply}");
    assert_eq!(reply.as_object().unwrap().len(), 2, "{reply}");
    &reply["data"]
}

fn expect_error(reply: &Value, code: &str, message: &str) {
    assert_eq!(reply["ok"], false, "{reply}");
    assert!(reply.get("data").is_none(), "{reply}");
    assert_eq!(reply.as_object().unwrap().len(), 2, "{reply}");
    assert_eq!(reply["error"]["code"], code, "{reply}");
    assert_eq!(reply["error"]["message"], message, "{reply}");
    assert_eq!(reply["error"].as_object().unwrap().len(), 2, "{reply}");
}

fn read_request_line(stream: &mut TcpStream) -> Option<String> {
    stream.set_read_timeout(Some(Duration::from_secs(2))).ok()?;
    let mut buffer = Vec::new();
    let mut chunk = [0_u8; 1024];
    while buffer.len() < 16 * 1024 {
        let count = stream.read(&mut chunk).ok()?;
        if count == 0 {
            return None;
        }
        buffer.extend_from_slice(&chunk[..count]);
        if let Some(position) = buffer.windows(4).position(|window| window == b"\r\n\r\n") {
            let head = std::str::from_utf8(&buffer[..position]).ok()?;
            return head.lines().next().map(str::to_owned);
        }
    }
    None
}

fn write_status(stream: &mut TcpStream, status: u16) -> bool {
    let reason = match status {
        200 => "OK",
        503 => "Service Unavailable",
        _ => "Unknown",
    };
    let response =
        format!("HTTP/1.1 {status} {reason}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
    stream.write_all(response.as_bytes()).is_ok() && stream.flush().is_ok()
}

fn write_proxy_established(stream: &mut TcpStream) -> bool {
    stream
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .is_ok()
        && stream.flush().is_ok()
}

/// Loopback responder whose HTTP status can change between probe rounds.
/// It also answers the named upstream CONNECT on the same loopback socket,
/// so the probe traverses the real local upstream handshake before its HEAD.
struct SyntheticHealth {
    addr: SocketAddr,
    status: Arc<AtomicU16>,
    hits: Arc<AtomicUsize>,
    methods: Arc<Mutex<Vec<String>>>,
    stop: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
}

impl SyntheticHealth {
    fn start(status: u16) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let status = Arc::new(AtomicU16::new(status));
        let hits = Arc::new(AtomicUsize::new(0));
        let methods = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let observed_hits = Arc::clone(&hits);
        let observed_methods = Arc::clone(&methods);
        let observed_status = Arc::clone(&status);
        let halt = Arc::clone(&stop);
        let worker = thread::spawn(move || {
            while !halt.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let Some(connect) = read_request_line(&mut stream) else {
                            continue;
                        };
                        if !connect.starts_with("CONNECT ") || !write_proxy_established(&mut stream)
                        {
                            continue;
                        }
                        let Some(line) = read_request_line(&mut stream) else {
                            continue;
                        };
                        observed_hits.fetch_add(1, Ordering::AcqRel);
                        observed_methods.lock().unwrap().push(line);
                        let _ = write_status(&mut stream, observed_status.load(Ordering::Acquire));
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(2));
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            addr,
            status,
            hits,
            methods,
            stop,
            worker: Some(worker),
        }
    }

    fn set_status(&self, status: u16) {
        self.status.store(status, Ordering::Release);
    }

    fn hits(&self) -> usize {
        self.hits.load(Ordering::Acquire)
    }

    fn method_lines(&self) -> Vec<String> {
        self.methods.lock().unwrap().clone()
    }
}

impl Drop for SyntheticHealth {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

/// Loopback responder that holds the first request until explicitly released.
/// It lets a test keep a real probe round in flight and exercise waiter
/// coalescing, cancellation and stop/reload progress without sleeping for an
/// interval.
struct GatedHealth {
    addr: SocketAddr,
    hits: Arc<AtomicUsize>,
    released: Arc<(Mutex<bool>, Condvar)>,
    stop: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
}

impl GatedHealth {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let released = Arc::new((Mutex::new(false), Condvar::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let observed_hits = Arc::clone(&hits);
        let gate = Arc::clone(&released);
        let halt = Arc::clone(&stop);
        let worker = thread::spawn(move || {
            while !halt.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let Some(connect) = read_request_line(&mut stream) else {
                            continue;
                        };
                        if !connect.starts_with("CONNECT ") || !write_proxy_established(&mut stream)
                        {
                            continue;
                        }
                        let Some(_line) = read_request_line(&mut stream) else {
                            continue;
                        };
                        observed_hits.fetch_add(1, Ordering::AcqRel);
                        let (lock, ready) = &*gate;
                        let released = lock.lock().unwrap();
                        let _unused = ready
                            .wait_while(released, |released| {
                                !*released && !halt.load(Ordering::Acquire)
                            })
                            .unwrap();
                        if halt.load(Ordering::Acquire) {
                            break;
                        }
                        let _ = write_status(&mut stream, 200);
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(2));
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            addr,
            hits,
            released,
            stop,
            worker: Some(worker),
        }
    }

    fn hits(&self) -> usize {
        self.hits.load(Ordering::Acquire)
    }

    fn release(&self) {
        let (lock, ready) = &*self.released;
        *lock.lock().unwrap() = true;
        ready.notify_all();
    }
}

impl Drop for GatedHealth {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        self.release();
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

fn full_config(port: u16, interval: u32) -> String {
    format!(
        concat!(
            "yone-profile: full-v2\n",
            "mode: rule\n",
            "mixed-port: 0\n",
            "bind-address: 127.0.0.1\n",
            "log-level: info\n",
            "proxies:\n",
            "  - {{name: loop-node, type: http, server: 127.0.0.1, port: {port}}}\n",
            "proxy-groups:\n",
            "  - {{name: Auto, type: url-test, proxies: [loop-node], url: \"http://127.0.0.1:{port}{path}?sentinel={secret}\", interval: {interval}, timeout: 2, tolerance: 0, lazy: false, method: HEAD}}\n",
            "rules:\n",
            "  - MATCH,DIRECT\n"
        ),
        port = port,
        interval = interval,
        path = HEALTH_PATH,
        secret = HEALTH_URL_SENTINEL,
    )
}

fn wait_auto_rounds(runtime: u64, completed: u64) -> Value {
    let deadline = Instant::now() + Duration::from_secs(8);
    loop {
        let reply = call("runtime.health", json!({"runtime": runtime}));
        let data = expect_ok(&reply).clone();
        if data["groups"]["Auto"]["completed_rounds"].as_u64() >= Some(completed) {
            return data;
        }
        assert!(
            Instant::now() < deadline,
            "health did not reach {completed} committed rounds: {data}"
        );
        thread::sleep(Duration::from_millis(10));
    }
}

fn assert_node(snapshot: &Value, alive: bool, attempts: u64, consecutive: u64, outcome: &str) {
    let node = &snapshot["nodes"]["loop-node"];
    assert_eq!(node["alive"], alive, "{snapshot}");
    assert_eq!(node["attempts"], attempts, "{snapshot}");
    assert_eq!(node["consecutive_failures"], consecutive, "{snapshot}");
    assert_eq!(node["outcome"], outcome, "{snapshot}");
    let latency = &node["latency_ms"];
    if alive {
        assert!(latency.as_u64().is_some(), "{snapshot}");
    } else {
        assert!(latency.is_null(), "{snapshot}");
    }
    assert_eq!(node.as_object().unwrap().len(), 5, "{snapshot}");
    let serialized = snapshot.to_string();
    for private in [
        HEALTH_PATH,
        HEALTH_URL_SENTINEL,
        "127.0.0.1",
        "http://",
        "loopback",
        "password",
        "username",
        "max-failed-times",
        "tolerance",
    ] {
        assert!(
            !serialized.contains(private),
            "private fixture marker leaked: {serialized}"
        );
    }
}

#[test]
fn probe_method_rejects_malformed_legacy_unknown_and_unavailable_requests() {
    let legacy = call(
        "runtime.create",
        json!({"config": "mixed-port: 0\nrules:\n  - MATCH,DIRECT\n"}),
    );
    let legacy_id = expect_ok(&legacy)["runtime"].as_u64().unwrap();
    let legacy_request = json!({"runtime": legacy_id, "group": "Auto"});
    expect_error(
        &call("runtime.probe_group_now", legacy_request.clone()),
        "UNSUPPORTED_PROFILE_FEATURE",
        LEGACY_MESSAGE,
    );
    let _ = expect_ok(&call("runtime.start", json!({"runtime": legacy_id})));
    expect_error(
        &call("runtime.probe_group_now", legacy_request),
        "UNSUPPORTED_PROFILE_FEATURE",
        LEGACY_MESSAGE,
    );

    let unknown_runtime = u64::MAX;
    expect_error(
        &call(
            "runtime.probe_group_now",
            json!({"runtime": unknown_runtime, "group": "Auto"}),
        ),
        "RUNTIME_NOT_FOUND",
        &format!("no runtime with id {unknown_runtime}"),
    );
    for reply in [
        invoke(r#"{"method":"runtime.probe_group_now"}"#),
        invoke(r#"{"method":"runtime.probe_group_now","params":null}"#),
        invoke(r#"{"method":"runtime.probe_group_now","params":[1,"Auto"]}"#),
        call("runtime.probe_group_now", json!({})),
        call("runtime.probe_group_now", json!({"runtime": 1})),
        call("runtime.probe_group_now", json!({"group": "Auto"})),
        call(
            "runtime.probe_group_now",
            json!({"runtime": "1", "group": "Auto"}),
        ),
        call(
            "runtime.probe_group_now",
            json!({"runtime": 1.5, "group": "Auto"}),
        ),
        call(
            "runtime.probe_group_now",
            json!({"runtime": 1, "group": null}),
        ),
        call("runtime.probe_group_now", json!({"runtime": 1, "group": 7})),
        call(
            "runtime.probe_group_now",
            json!({"runtime": 1, "group": ["Auto"]}),
        ),
        call(
            "runtime.probe_group_now",
            json!({"runtime": 1, "group": {"name": "Auto"}}),
        ),
        call(
            "runtime.probe_group_now",
            json!({"runtime": 1, "group": "Auto", "extra": true}),
        ),
        invoke(
            r#"{"method":"runtime.probe_group_now","params":{"runtime":1,"group":"Auto","group":"Other"}}"#,
        ),
    ] {
        expect_error(
            &reply,
            "INVALID_PARAMS",
            "params do not match the method schema",
        );
    }

    let synthetic_port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let created = call(
        "runtime.create",
        json!({"config": full_config(synthetic_port, 300)}),
    );
    let id = expect_ok(&created)["runtime"].as_u64().unwrap();
    expect_error(
        &call(
            "runtime.probe_group_now",
            json!({"runtime": id, "group": "Auto"}),
        ),
        "GROUP_HEALTH_UNAVAILABLE",
        UNAVAILABLE_MESSAGE,
    );
    let _ = expect_ok(&call("runtime.start", json!({"runtime": id})));
    expect_error(
        &call(
            "runtime.probe_group_now",
            json!({"runtime": id, "group": "missing"}),
        ),
        "GROUP_NOT_FOUND",
        NOT_FOUND_MESSAGE,
    );
    let _ = expect_ok(&call("runtime.stop", json!({"runtime": id})));
    expect_error(
        &call(
            "runtime.probe_group_now",
            json!({"runtime": id, "group": "Auto"}),
        ),
        "GROUP_HEALTH_UNAVAILABLE",
        UNAVAILABLE_MESSAGE,
    );
    let _ = expect_ok(&call("runtime.destroy", json!({"runtime": legacy_id})));
    let _ = expect_ok(&call("runtime.destroy", json!({"runtime": id})));
}

#[test]
fn ffi_on_demand_probe_refreshes_live_health_and_recovers_without_waiting_for_interval() {
    let health = SyntheticHealth::start(200);
    let created = call(
        "runtime.create",
        json!({"config": full_config(health.addr.port(), 300)}),
    );
    let id = expect_ok(&created)["runtime"].as_u64().unwrap();
    let _ = expect_ok(&call("runtime.start", json!({"runtime": id})));
    let initial = wait_auto_rounds(id, 1);
    assert_eq!(initial["generation"], 1);
    assert_eq!(initial["groups"]["Auto"]["kind"], "url-test");
    assert_eq!(initial["groups"]["Auto"]["completed_rounds"], 1);
    assert_node(&initial["groups"]["Auto"], true, 1, 0, "HEALTH_OK");
    assert_eq!(health.hits(), 1);

    health.set_status(503);
    let failed_reply = call(
        "runtime.probe_group_now",
        json!({"runtime": id, "group": "Auto"}),
    );
    let failed = expect_ok(&failed_reply);
    assert_eq!(failed["kind"], "url-test", "{failed}");
    assert_eq!(failed["completed_rounds"], 2, "{failed}");
    assert_node(failed, false, 2, 1, "HEALTH_HTTP_UNEXPECTED_STATUS");
    assert_eq!(failed.as_object().unwrap().len(), 3, "{failed}");
    let after_failure = wait_auto_rounds(id, 2);
    assert_eq!(after_failure["generation"], 1);
    assert_eq!(&after_failure["groups"]["Auto"], failed);
    assert_eq!(health.hits(), 2);
    assert_eq!(
        health.method_lines(),
        vec![
            format!("HEAD {HEALTH_PATH}?sentinel={HEALTH_URL_SENTINEL} HTTP/1.1"),
            format!("HEAD {HEALTH_PATH}?sentinel={HEALTH_URL_SENTINEL} HTTP/1.1"),
        ]
    );

    health.set_status(200);
    let recovered_reply = call(
        "runtime.probe_group_now",
        json!({"runtime": id, "group": "Auto"}),
    );
    let recovered = expect_ok(&recovered_reply);
    assert_eq!(recovered["kind"], "url-test", "{recovered}");
    assert_eq!(recovered["completed_rounds"], 3, "{recovered}");
    assert_node(recovered, true, 3, 0, "HEALTH_OK");
    assert_eq!(recovered.as_object().unwrap().len(), 3, "{recovered}");
    let after_recovery = wait_auto_rounds(id, 3);
    assert_eq!(after_recovery["generation"], 1);
    assert_eq!(&after_recovery["groups"]["Auto"], recovered);
    let groups = call("runtime.groups", json!({"runtime": id}));
    let groups = expect_ok(&groups);
    assert_eq!(groups["generation"], 1);
    assert_eq!(groups["selections"].as_object().unwrap().len(), 0);
    assert_eq!(health.hits(), 3);

    let _ = expect_ok(&call("runtime.stop", json!({"runtime": id})));
    expect_error(
        &call(
            "runtime.probe_group_now",
            json!({"runtime": id, "group": "Auto"}),
        ),
        "GROUP_HEALTH_UNAVAILABLE",
        UNAVAILABLE_MESSAGE,
    );
    let _ = expect_ok(&call("runtime.destroy", json!({"runtime": id})));
    expect_error(
        &call(
            "runtime.probe_group_now",
            json!({"runtime": id, "group": "Auto"}),
        ),
        "RUNTIME_NOT_FOUND",
        &format!("no runtime with id {id}"),
    );
}

#[test]
fn ffi_stop_and_reload_cancel_waiters_while_a_gated_probe_round_is_in_flight() {
    // Stop must not wait behind a network-bound on-demand call.
    let gate = GatedHealth::start();
    let created = call(
        "runtime.create",
        json!({"config": full_config(gate.addr.port(), 300)}),
    );
    let id = expect_ok(&created)["runtime"].as_u64().unwrap();
    let _ = expect_ok(&call("runtime.start", json!({"runtime": id})));
    let deadline = Instant::now() + Duration::from_secs(5);
    while gate.hits() == 0 {
        assert!(
            Instant::now() < deadline,
            "initial gated request did not arrive"
        );
        thread::sleep(Duration::from_millis(5));
    }
    let request =
        json!({"method": "runtime.probe_group_now", "params": {"runtime": id, "group": "Auto"}})
            .to_string();
    let (probe_started_tx, probe_started_rx) = mpsc::channel();
    let (probe_done_tx, probe_done_rx) = mpsc::channel();
    let probe_handle = thread::spawn(move || {
        probe_started_tx.send(()).unwrap();
        probe_done_tx.send(invoke(&request)).unwrap();
    });
    probe_started_rx
        .recv_timeout(Duration::from_secs(1))
        .unwrap();
    thread::sleep(Duration::from_millis(100));
    let (stop_tx, stop_rx) = mpsc::channel();
    let stop_handle = thread::spawn(move || {
        stop_tx
            .send(call("runtime.stop", json!({"runtime": id})))
            .unwrap();
    });
    let stopped = stop_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("stop must not hold behind the probe waiter");
    let stopped_data = expect_ok(&stopped);
    assert_eq!(stopped_data["state"], "stopped", "{stopped_data}");
    let cancelled = probe_done_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("stop must resolve the waiter");
    expect_error(&cancelled, "GROUP_HEALTH_UNAVAILABLE", UNAVAILABLE_MESSAGE);
    probe_handle.join().unwrap();
    stop_handle.join().unwrap();
    let after_stop = call("runtime.health", json!({"runtime": id}));
    let after_stop = expect_ok(&after_stop);
    assert_eq!(after_stop["generation"], 1);
    assert_eq!(after_stop["groups"]["Auto"]["completed_rounds"], 0);
    let _ = expect_ok(&call("runtime.destroy", json!({"runtime": id})));
    gate.release();

    // Reload cancels a waiter on the retired generation; the next generation
    // can still commit its initial round and accept another on-demand round.
    let gate = GatedHealth::start();
    let created = call(
        "runtime.create",
        json!({"config": full_config(gate.addr.port(), 300)}),
    );
    let id = expect_ok(&created)["runtime"].as_u64().unwrap();
    let _ = expect_ok(&call("runtime.start", json!({"runtime": id})));
    let deadline = Instant::now() + Duration::from_secs(5);
    while gate.hits() == 0 {
        assert!(
            Instant::now() < deadline,
            "initial reloaded fixture request did not arrive"
        );
        thread::sleep(Duration::from_millis(5));
    }
    let request =
        json!({"method": "runtime.probe_group_now", "params": {"runtime": id, "group": "Auto"}})
            .to_string();
    let (probe_started_tx, probe_started_rx) = mpsc::channel();
    let (probe_done_tx, probe_done_rx) = mpsc::channel();
    let probe_handle = thread::spawn(move || {
        probe_started_tx.send(()).unwrap();
        probe_done_tx.send(invoke(&request)).unwrap();
    });
    probe_started_rx
        .recv_timeout(Duration::from_secs(1))
        .unwrap();
    thread::sleep(Duration::from_millis(100));
    let new_config = full_config(gate.addr.port(), 600);
    let reloaded = call(
        "runtime.reload",
        json!({"runtime": id, "config": new_config}),
    );
    let reloaded = expect_ok(&reloaded);
    assert_eq!(reloaded["generation"], 2, "{reloaded}");
    let cancelled = probe_done_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("reload must resolve the old waiter");
    expect_error(&cancelled, "GROUP_HEALTH_UNAVAILABLE", UNAVAILABLE_MESSAGE);
    probe_handle.join().unwrap();
    gate.release();
    let after_reload = wait_auto_rounds(id, 1);
    assert_eq!(after_reload["generation"], 2);
    let refreshed = call(
        "runtime.probe_group_now",
        json!({"runtime": id, "group": "Auto"}),
    );
    let refreshed = expect_ok(&refreshed);
    assert_eq!(refreshed["kind"], "url-test", "{refreshed}");
    assert_eq!(refreshed["completed_rounds"], 2, "{refreshed}");
    assert_node(refreshed, true, 2, 0, "HEALTH_OK");
    // One request was the retired round, one was the new generation's initial
    // round, and one was the explicit refresh. The explicit refresh must not
    // reuse the initial round's observation.
    assert_eq!(gate.hits(), 3);
    let _ = expect_ok(&call("runtime.destroy", json!({"runtime": id})));
}

#[test]
fn ffi_on_demand_queue_is_bounded_and_coalesces_with_the_inflight_round() {
    const MAX: usize = yone_runtime::MAX_ON_DEMAND_PROBES_PER_GROUP;
    assert_eq!(MAX, 16);
    let gate = GatedHealth::start();
    let created = call(
        "runtime.create",
        json!({"config": full_config(gate.addr.port(), 300)}),
    );
    let id = expect_ok(&created)["runtime"].as_u64().unwrap();
    let _ = expect_ok(&call("runtime.start", json!({"runtime": id})));
    let deadline = Instant::now() + Duration::from_secs(5);
    while gate.hits() == 0 {
        assert!(
            Instant::now() < deadline,
            "busy fixture request did not arrive"
        );
        thread::sleep(Duration::from_millis(5));
    }
    let request =
        json!({"method": "runtime.probe_group_now", "params": {"runtime": id, "group": "Auto"}})
            .to_string();
    let (started_tx, started_rx) = mpsc::channel();
    let (done_tx, done_rx) = mpsc::channel();
    let mut handles = Vec::new();
    for _ in 0..=MAX {
        let request = request.clone();
        let started_tx = started_tx.clone();
        let done_tx = done_tx.clone();
        handles.push(thread::spawn(move || {
            started_tx.send(()).unwrap();
            let reply = invoke(&request);
            done_tx.send(reply).unwrap();
        }));
    }
    drop(started_tx);
    drop(done_tx);
    for _ in 0..=MAX {
        started_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("all probe callers started");
    }
    let immediate = done_rx
        .recv_timeout(Duration::from_secs(3))
        .expect("one caller over capacity returns immediately");
    expect_error(&immediate, "GROUP_HEALTH_BUSY", BUSY_MESSAGE);
    assert!(
        done_rx.recv_timeout(Duration::from_millis(150)).is_err(),
        "waiters must remain pending while the gated round is in flight"
    );
    assert_eq!(gate.hits(), 1);
    gate.release();
    let mut successes = 0;
    for _ in 0..MAX {
        let reply = done_rx
            .recv_timeout(Duration::from_secs(3))
            .expect("all admitted waiters resolve");
        let snapshot = expect_ok(&reply);
        assert_eq!(snapshot["kind"], "url-test", "{snapshot}");
        assert_eq!(snapshot["completed_rounds"], 1, "{snapshot}");
        assert_node(snapshot, true, 1, 0, "HEALTH_OK");
        successes += 1;
    }
    assert_eq!(successes, MAX);
    assert!(done_rx.recv_timeout(Duration::from_millis(50)).is_err());
    assert_eq!(
        gate.hits(),
        1,
        "all admitted callers share the already in-flight round"
    );
    for handle in handles {
        handle.join().unwrap();
    }
    let _ = expect_ok(&call("runtime.destroy", json!({"runtime": id})));
}
