//! End-to-end contract for the additive DNS cache methods across the C ABI.
//! Every packet stays on loopback and the DNS responder is a test fixture,
//! not a production resolver or real upstream.

use serde_json::{json, Value};
use std::ffi::{CStr, CString};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
use yone_ffi::{yone_invoke_json, yone_string_free};

fn invoke(request: &str) -> Value {
    let encoded = CString::new(request).expect("request has no NUL");
    let pointer = unsafe { yone_invoke_json(encoded.as_ptr()) };
    assert!(!pointer.is_null(), "C ABI v1 returns a non-null reply");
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

/// Minimal loopback UDP authority returning one A record (127.0.0.1) or one
/// AAAA record (::1) with TTL 30. Both families use the same synthetic name.
struct SyntheticDns {
    addr: SocketAddr,
    queries: Arc<AtomicUsize>,
    queries_a: Arc<AtomicUsize>,
    queries_aaaa: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
}

impl SyntheticDns {
    fn start() -> Self {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        socket
            .set_read_timeout(Some(Duration::from_millis(40)))
            .unwrap();
        let addr = socket.local_addr().unwrap();
        let queries = Arc::new(AtomicUsize::new(0));
        let queries_a = Arc::new(AtomicUsize::new(0));
        let queries_aaaa = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let observed = Arc::clone(&queries);
        let observed_a = Arc::clone(&queries_a);
        let observed_aaaa = Arc::clone(&queries_aaaa);
        let halt = Arc::clone(&stop);
        let worker = thread::spawn(move || {
            let mut request = [0_u8; 512];
            while !halt.load(Ordering::Acquire) {
                let (length, peer) = match socket.recv_from(&mut request) {
                    Ok(received) => received,
                    Err(error)
                        if matches!(
                            error.kind(),
                            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                        ) =>
                    {
                        continue;
                    }
                    Err(_) => break,
                };
                if length < 16 || request[4] != 0 || request[5] != 1 {
                    continue;
                }
                let mut cursor = 12;
                let valid_name = loop {
                    if cursor >= length {
                        break false;
                    }
                    let label = usize::from(request[cursor]);
                    if label == 0 {
                        cursor += 1;
                        break cursor + 4 <= length;
                    }
                    if label & 0xc0 != 0 || cursor + 1 + label > length {
                        break false;
                    }
                    cursor += 1 + label;
                };
                if !valid_name {
                    continue;
                }
                let question_end = cursor + 4;
                let qtype = request[cursor + 1];
                if !matches!(qtype, 1 | 28) || request[cursor + 3] != 1 {
                    continue;
                }
                observed.fetch_add(1, Ordering::AcqRel);
                if qtype == 1 {
                    observed_a.fetch_add(1, Ordering::AcqRel);
                } else {
                    observed_aaaa.fetch_add(1, Ordering::AcqRel);
                }
                let mut response = Vec::with_capacity(question_end + 32);
                response.extend_from_slice(&request[..2]);
                response.extend_from_slice(&[0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0]);
                response.extend_from_slice(&request[12..question_end]);
                if qtype == 1 {
                    response.extend_from_slice(&[
                        0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4, 127, 0, 0, 1,
                    ]);
                } else {
                    response.extend_from_slice(&[
                        0xc0, 0x0c, 0, 28, 0, 1, 0, 0, 0, 30, 0, 16, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                        0, 0, 0, 0, 0, 1,
                    ]);
                }
                let _ = socket.send_to(&response, peer);
            }
        });
        Self {
            addr,
            queries,
            queries_a,
            queries_aaaa,
            stop,
            worker: Some(worker),
        }
    }

    fn queries(&self) -> usize {
        self.queries.load(Ordering::Acquire)
    }

    fn queries_a(&self) -> usize {
        self.queries_a.load(Ordering::Acquire)
    }

    fn queries_aaaa(&self) -> usize {
        self.queries_aaaa.load(Ordering::Acquire)
    }
}

impl Drop for SyntheticDns {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

/// Loopback TCP target that counts accepted dials and immediately closes them.
struct AcceptCounter {
    addr: SocketAddr,
    accepts: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
}

impl AcceptCounter {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let accepts = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let observed = Arc::clone(&accepts);
        let halt = Arc::clone(&stop);
        let worker = thread::spawn(move || {
            while !halt.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        observed.fetch_add(1, Ordering::AcqRel);
                        drop(stream);
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            addr,
            accepts,
            stop,
            worker: Some(worker),
        }
    }

    fn accepts(&self) -> usize {
        self.accepts.load(Ordering::Acquire)
    }
}

impl Drop for AcceptCounter {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

fn connect_through(mixed: SocketAddr, host: &str, port: u16) -> String {
    let mut stream = TcpStream::connect_timeout(&mixed, Duration::from_secs(3)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(4)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(4)))
        .unwrap();
    write!(
        stream,
        "CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n"
    )
    .unwrap();
    stream.flush().unwrap();
    let mut head = Vec::new();
    let mut byte = [0_u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        assert!(head.len() < 4096, "oversized CONNECT response");
        stream.read_exact(&mut byte).unwrap();
        head.push(byte[0]);
    }
    String::from_utf8(head).unwrap()
}

fn wait_for_accepts(target: &AcceptCounter, expected: usize) {
    let deadline = Instant::now() + Duration::from_secs(2);
    while target.accepts() < expected && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(target.accepts(), expected);
}

fn cache_config(dns: SocketAddr, max_ttl: u32) -> String {
    format!(
        concat!(
            "yone-profile: full-v2\n",
            "mode: rule\n",
            "mixed-port: 0\n",
            "bind-address: 127.0.0.1\n",
            "log-level: info\n",
            "proxies:\n",
            "  - {{name: synthetic, type: http, server: 127.0.0.1, port: 18080, username: cache-surface-user, password: cache-surface-secret}}\n",
            "dns:\n",
            "  enable: true\n",
            "  ipv6: false\n",
            "  nameserver:\n",
            "    - udp://{dns}\n",
            "  cache:\n",
            "    max-entries: 3\n",
            "    min-ttl: 0\n",
            "    max-ttl: {max_ttl}\n",
            "    negative-ttl: 30\n",
            "rules:\n",
            "  - MATCH,DIRECT\n",
        ),
        dns = dns,
        max_ttl = max_ttl
    )
}

fn zero_snapshot(generation: u64, max_entries: u64) -> Value {
    json!({
        "generation": generation,
        "entries": 0,
        "max_entries": max_entries,
        "hits": 0,
        "misses": 0,
        "negative_hits": 0,
        "insertions": 0,
        "evictions": 0,
        "expired": 0,
        "invalidations": 0,
        "stale_fills_dropped": 0,
    })
}

#[test]
fn ffi_cache_observation_and_clear_control_the_live_resolver_only() {
    let dns = SyntheticDns::start();
    let target = AcceptCounter::start();
    let created = call(
        "runtime.create",
        json!({"config": cache_config(dns.addr, 30)}),
    );
    let id = expect_ok(&created)["runtime"].as_u64().unwrap();
    let runtime = json!({"runtime": id});

    // No published resolver before start: observation is JSON null and an
    // explicit clear is a successful no-op, not an error or implicit start.
    assert_eq!(
        expect_ok(&call("runtime.dns_cache_stats", runtime.clone())),
        &Value::Null
    );
    assert_eq!(
        expect_ok(&call("runtime.clear_dns_cache", runtime.clone())),
        &json!({"cleared": false})
    );
    assert_eq!(dns.queries(), 0);
    assert_eq!(target.accepts(), 0);

    let started = call("runtime.start", runtime.clone());
    let mixed: SocketAddr = expect_ok(&started)["mixed_address"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    assert_eq!(
        expect_ok(&call("runtime.dns_cache_stats", runtime.clone())),
        &zero_snapshot(1, 3)
    );
    assert_eq!(dns.queries(), 0, "observation itself must not query DNS");

    // First connection resolves through the fixture and accepts at the target.
    let head = connect_through(mixed, "cached.cache.invalid", target.addr.port());
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    let first = call("runtime.dns_cache_stats", runtime.clone());
    let first_data = expect_ok(&first);
    let mut expected = zero_snapshot(1, 3);
    expected["entries"] = json!(1);
    expected["hits"] = json!(0);
    expected["misses"] = json!(1);
    expected["insertions"] = json!(1);
    assert_eq!(first_data, &expected, "{first}");
    assert_eq!(dns.queries(), 1);
    wait_for_accepts(&target, 1);

    // A second session is served from the published cache: no DNS packet and
    // only the aggregate hit counters move.
    let head = connect_through(mixed, "cached.cache.invalid", target.addr.port());
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    expected["hits"] = json!(1);
    let second = call("runtime.dns_cache_stats", runtime.clone());
    assert_eq!(expect_ok(&second), &expected);
    assert_eq!(dns.queries(), 1);
    wait_for_accepts(&target, 2);

    let cleared = call("runtime.clear_dns_cache", runtime.clone());
    assert_eq!(expect_ok(&cleared), &json!({"cleared": true}));
    expected["entries"] = json!(0);
    expected["invalidations"] = json!(1);
    assert_eq!(
        expect_ok(&call("runtime.dns_cache_stats", runtime.clone())),
        &expected
    );
    assert_eq!(dns.queries(), 1, "clear itself sends no DNS traffic");
    assert_eq!(target.accepts(), 2, "clear itself dials no target");

    // The next request repopulates through the same resolver and authority.
    let head = connect_through(mixed, "cached.cache.invalid", target.addr.port());
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    expected["entries"] = json!(1);
    expected["misses"] = json!(2);
    expected["insertions"] = json!(2);
    let third = call("runtime.dns_cache_stats", runtime.clone());
    assert_eq!(expect_ok(&third), &expected);
    assert_eq!(dns.queries(), 2);
    wait_for_accepts(&target, 3);

    // Reload publishes a new resolver with a new generation and fresh counters.
    let payload = cache_config(dns.addr, 20);
    let reloaded = call("runtime.reload", json!({"runtime": id, "config": payload}));
    assert_eq!(expect_ok(&reloaded)["generation"], 2, "{reloaded}");
    assert_eq!(
        expect_ok(&call("runtime.dns_cache_stats", runtime.clone())),
        &zero_snapshot(2, 3)
    );
    assert_eq!(
        expect_ok(&call("runtime.clear_dns_cache", runtime.clone())),
        &json!({"cleared": true})
    );
    let mut cleared_gen2 = zero_snapshot(2, 3);
    cleared_gen2["invalidations"] = json!(1);
    let final_reply = call("runtime.dns_cache_stats", runtime.clone());
    assert_eq!(expect_ok(&final_reply), &cleared_gen2);
    let snapshot_text = final_reply.to_string();
    for private in [
        "cached.cache.invalid",
        "cache-surface-user",
        "cache-surface-secret",
        "127.0.0.1",
    ] {
        assert!(
            !snapshot_text.contains(private),
            "snapshot leaked {private}"
        );
    }

    // Stopping drops the published resolver. Observation is null again and
    // clearing is a no-op; restarting constructs fresh resolver counters while
    // the last committed configuration generation remains observable.
    expect_ok(&call("runtime.stop", runtime.clone()));
    assert_eq!(
        expect_ok(&call("runtime.dns_cache_stats", runtime.clone())),
        &Value::Null
    );
    assert_eq!(
        expect_ok(&call("runtime.clear_dns_cache", runtime.clone())),
        &json!({"cleared": false})
    );
    expect_ok(&call("runtime.start", runtime.clone()));
    assert_eq!(
        expect_ok(&call("runtime.dns_cache_stats", runtime.clone())),
        &zero_snapshot(2, 3)
    );
    expect_ok(&call("runtime.stop", runtime.clone()));
    expect_ok(&call("runtime.destroy", runtime.clone()));
    for method in ["runtime.dns_cache_stats", "runtime.clear_dns_cache"] {
        expect_error(
            &call(method, runtime.clone()),
            "RUNTIME_NOT_FOUND",
            &format!("no runtime with id {id}"),
        );
    }
    wait_for_accepts(&target, 3);
    assert_eq!(dns.queries(), 2);
}

#[test]
fn ffi_expired_purge_reclaims_due_entries_without_invalidating_live_counters() {
    let dns = SyntheticDns::start();
    let target = AcceptCounter::start();
    let created = call(
        "runtime.create",
        json!({"config": cache_config(dns.addr, 1)}),
    );
    let id = expect_ok(&created)["runtime"].as_u64().unwrap();
    let runtime = json!({"runtime": id});

    // No resolver before start is represented by JSON null, not zero.
    assert_eq!(
        expect_ok(&call("runtime.purge_expired_dns_cache", runtime.clone())),
        &json!({"removed": null})
    );
    let started = call("runtime.start", runtime.clone());
    let mixed: SocketAddr = expect_ok(&started)["mixed_address"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    assert_eq!(
        expect_ok(&call("runtime.purge_expired_dns_cache", runtime.clone())),
        &json!({"removed": 0})
    );
    assert_eq!(
        expect_ok(&call("runtime.dns_cache_stats", runtime.clone())),
        &zero_snapshot(1, 3)
    );
    assert_eq!(dns.queries(), 0);
    assert_eq!(target.accepts(), 0);

    // The wire TTL is 30 seconds; max-ttl bounds this cache entry to one.
    let head = connect_through(mixed, "cached.cache.invalid", target.addr.port());
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    wait_for_accepts(&target, 1);
    let mut expected = zero_snapshot(1, 3);
    expected["entries"] = json!(1);
    expected["misses"] = json!(1);
    expected["insertions"] = json!(1);
    assert_eq!(
        expect_ok(&call("runtime.dns_cache_stats", runtime.clone())),
        &expected
    );
    assert_eq!(dns.queries(), 1);

    // Extended wait margin, not a timer boundary assertion. Do not observe
    // stats here because that observation also reclaims expired records.
    thread::sleep(Duration::from_millis(1200));
    let purged = call("runtime.purge_expired_dns_cache", runtime.clone());
    assert_eq!(expect_ok(&purged), &json!({"removed": 1}));
    assert_eq!(purged["data"].as_object().unwrap().len(), 1);
    let reply_text = purged.to_string();
    for private in [
        "cached.cache.invalid",
        "cache-surface-user",
        "cache-surface-secret",
        "127.0.0.1",
    ] {
        assert!(!reply_text.contains(private), "purge leaked {private}");
    }
    expected["entries"] = json!(0);
    expected["expired"] = json!(1);
    expected["invalidations"] = json!(0);
    expected["stale_fills_dropped"] = json!(0);
    assert_eq!(
        expect_ok(&call("runtime.dns_cache_stats", runtime.clone())),
        &expected
    );
    assert_eq!(
        expect_ok(&call("runtime.purge_expired_dns_cache", runtime.clone())),
        &json!({"removed": 0})
    );
    assert_eq!(
        expect_ok(&call("runtime.dns_cache_stats", runtime.clone())),
        &expected
    );
    assert_eq!(dns.queries(), 1, "explicit expiry purge sends no DNS query");
    assert_eq!(target.accepts(), 1, "explicit expiry purge dials nothing");

    // The same generation and resolver can repopulate the reclaimed name.
    let head = connect_through(mixed, "cached.cache.invalid", target.addr.port());
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    wait_for_accepts(&target, 2);
    expected["entries"] = json!(1);
    expected["misses"] = json!(2);
    expected["insertions"] = json!(2);
    assert_eq!(
        expect_ok(&call("runtime.dns_cache_stats", runtime.clone())),
        &expected
    );
    assert_eq!(dns.queries(), 2);

    expect_ok(&call("runtime.stop", runtime.clone()));
    assert_eq!(
        expect_ok(&call("runtime.purge_expired_dns_cache", runtime.clone())),
        &json!({"removed": null})
    );
    expect_ok(&call("runtime.destroy", runtime.clone()));
    expect_error(
        &call("runtime.purge_expired_dns_cache", runtime),
        "RUNTIME_NOT_FOUND",
        &format!("no runtime with id {id}"),
    );
}

#[test]
fn cache_methods_reject_legacy_malformed_and_unknown_requests_without_side_effects() {
    let legacy = expect_ok(&call(
        "runtime.create",
        json!({"config": "mixed-port: 0\nrules:\n  - MATCH,DIRECT\n"}),
    ))["runtime"]
        .as_u64()
        .unwrap();
    expect_error(
        &call("runtime.dns_cache_stats", json!({"runtime": legacy})),
        "UNSUPPORTED_PROFILE_FEATURE",
        "runtime.dns_cache_stats requires yone-profile: full-v2",
    );
    expect_error(
        &call("runtime.clear_dns_cache", json!({"runtime": legacy})),
        "UNSUPPORTED_PROFILE_FEATURE",
        "runtime.clear_dns_cache requires yone-profile: full-v2",
    );
    expect_error(
        &call(
            "runtime.purge_expired_dns_cache",
            json!({"runtime": legacy}),
        ),
        "UNSUPPORTED_PROFILE_FEATURE",
        "runtime.purge_expired_dns_cache requires yone-profile: full-v2",
    );
    expect_ok(&call("runtime.destroy", json!({"runtime": legacy})));

    // A running full-v2 engine with runtime DNS disabled publishes no resolver:
    // both methods are available, observation is null and clear is a no-op.
    let disabled = expect_ok(&call(
        "runtime.create",
        json!({"config": "yone-profile: full-v2\nmode: rule\nmixed-port: 0\nbind-address: 127.0.0.1\nrules:\n  - MATCH,DIRECT\n"}),
    ))["runtime"]
        .as_u64()
        .unwrap();
    let disabled_params = json!({"runtime": disabled});
    expect_ok(&call("runtime.start", disabled_params.clone()));
    assert_eq!(
        expect_ok(&call("runtime.dns_cache_stats", disabled_params.clone())),
        &Value::Null
    );
    assert_eq!(
        expect_ok(&call("runtime.clear_dns_cache", disabled_params.clone())),
        &json!({"cleared": false})
    );
    assert_eq!(
        expect_ok(&call(
            "runtime.purge_expired_dns_cache",
            disabled_params.clone()
        )),
        &json!({"removed": null})
    );
    expect_ok(&call("runtime.stop", disabled_params.clone()));
    expect_ok(&call("runtime.destroy", disabled_params));

    // A configured but disabled cache still owns a resolver: explicit expiry
    // reclamation is a successful zero, unlike a missing resolver's null.
    let disabled_cache = expect_ok(&call(
        "runtime.create",
        json!({"config": "yone-profile: full-v2\nmode: rule\nmixed-port: 0\nbind-address: 127.0.0.1\ndns:\n  enable: true\n  ipv6: false\n  nameserver:\n    - udp://127.0.0.1:9\n  cache:\n    enabled: false\n    max-entries: 3\n    min-ttl: 0\n    max-ttl: 60\n    negative-ttl: 30\nrules:\n  - MATCH,DIRECT\n"}),
    ))["runtime"]
        .as_u64()
        .unwrap();
    let disabled_cache_params = json!({"runtime": disabled_cache});
    expect_ok(&call("runtime.start", disabled_cache_params.clone()));
    assert_eq!(
        expect_ok(&call(
            "runtime.purge_expired_dns_cache",
            disabled_cache_params.clone()
        )),
        &json!({"removed": 0})
    );
    assert_eq!(
        expect_ok(&call(
            "runtime.dns_cache_stats",
            disabled_cache_params.clone()
        )),
        &zero_snapshot(1, 3)
    );
    expect_ok(&call("runtime.stop", disabled_cache_params.clone()));
    expect_ok(&call("runtime.destroy", disabled_cache_params));

    let malformed = [
        r#"{"method":"METHOD","params":null}"#.to_owned(),
        r#"{"method":"METHOD","params":[]}"#.to_owned(),
        r#"{"method":"METHOD","params":{}}"#.to_owned(),
        r#"{"method":"METHOD","params":{"runtime":"1"}}"#.to_owned(),
        r#"{"method":"METHOD","params":{"runtime":-1}}"#.to_owned(),
        r#"{"method":"METHOD","params":{"runtime":1.5}}"#.to_owned(),
        r#"{"method":"METHOD","params":{"runtime":null}}"#.to_owned(),
        r#"{"method":"METHOD","params":{"runtime":1,"extra":true}}"#.to_owned(),
        r#"{"method":"METHOD","params":{"runtime":1,"runtime":1}}"#.to_owned(),
    ];
    for method in [
        "runtime.dns_cache_stats",
        "runtime.clear_dns_cache",
        "runtime.purge_expired_dns_cache",
    ] {
        for request in &malformed {
            let reply = invoke(&request.replace("METHOD", method));
            expect_error(
                &reply,
                "INVALID_PARAMS",
                "params do not match the method schema",
            );
        }
        expect_error(
            &call(method, json!({"runtime": u64::MAX})),
            "RUNTIME_NOT_FOUND",
            &format!("no runtime with id {}", u64::MAX),
        );
    }
}

#[test]
fn ffi_selective_invalidation_evicts_exact_hosts_and_preserves_the_others() {
    let dns = SyntheticDns::start();
    let target = AcceptCounter::start();
    let created = call(
        "runtime.create",
        json!({"config": cache_config(dns.addr, 30)}),
    );
    let id = expect_ok(&created)["runtime"].as_u64().unwrap();
    let runtime = json!({"runtime": id});

    // No resolver is published before start, so a valid exact host is a
    // successful no-op rather than an error or an implicit start.
    assert_eq!(
        expect_ok(&call(
            "runtime.invalidate_dns_host",
            json!({"runtime": id, "host": "alpha.cache.invalid"})
        )),
        &json!({"invalidated": false})
    );
    assert_eq!(dns.queries(), 0);
    assert_eq!(target.accepts(), 0);

    let started = call("runtime.start", runtime.clone());
    let mixed: SocketAddr = expect_ok(&started)["mixed_address"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();

    // Two distinct hosts populate two positive entries via the synthetic
    // authority. Each accepted CONNECT reaches the counting loopback target.
    for (host, accepts) in [("alpha.cache.invalid", 1), ("beta.cache.invalid", 2)] {
        let head = connect_through(mixed, host, target.addr.port());
        assert!(head.starts_with("HTTP/1.1 200"), "{head}");
        wait_for_accepts(&target, accepts);
    }
    let mut expected = zero_snapshot(1, 3);
    expected["entries"] = json!(2);
    expected["misses"] = json!(2);
    expected["insertions"] = json!(2);
    assert_eq!(
        expect_ok(&call("runtime.dns_cache_stats", runtime.clone())),
        &expected
    );
    assert_eq!(dns.queries(), 2);

    // beta is served by the cache before any invalidation.
    let head = connect_through(mixed, "beta.cache.invalid", target.addr.port());
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    wait_for_accepts(&target, 3);
    expected["hits"] = json!(1);
    assert_eq!(
        expect_ok(&call("runtime.dns_cache_stats", runtime.clone())),
        &expected
    );
    assert_eq!(dns.queries(), 2);

    // Canonical spelling (case and one trailing dot) selects only alpha's
    // exact entry. beta remains cached and no DNS query or dial is triggered.
    let reply = call(
        "runtime.invalidate_dns_host",
        json!({"runtime": id, "host": "ALPHA.CACHE.INVALID."}),
    );
    assert_eq!(expect_ok(&reply), &json!({"invalidated": true}));
    assert_eq!(reply["data"].as_object().unwrap().len(), 1);
    for private in ["ALPHA", "alpha", "cache.invalid", "127.0.0.1"] {
        assert!(!reply.to_string().contains(private), "{reply}");
    }
    expected["entries"] = json!(1);
    expected["invalidations"] = json!(1);
    assert_eq!(
        expect_ok(&call("runtime.dns_cache_stats", runtime.clone())),
        &expected
    );
    assert_eq!(dns.queries(), 2);
    assert_eq!(target.accepts(), 3);

    // A valid host with no entry still advances the invalidation counter and
    // global epoch, but neither drops existing entries nor queries upstream.
    let reply = call(
        "runtime.invalidate_dns_host",
        json!({"runtime": id, "host": "gamma.cache.invalid"}),
    );
    assert_eq!(expect_ok(&reply), &json!({"invalidated": true}));
    expected["invalidations"] = json!(2);
    assert_eq!(
        expect_ok(&call("runtime.dns_cache_stats", runtime.clone())),
        &expected
    );
    assert_eq!(dns.queries(), 2);
    assert_eq!(target.accepts(), 3);

    // alpha misses again and repopulates; beta still hits its retained entry.
    let head = connect_through(mixed, "alpha.cache.invalid", target.addr.port());
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    wait_for_accepts(&target, 4);
    expected["entries"] = json!(2);
    expected["misses"] = json!(3);
    expected["insertions"] = json!(3);
    assert_eq!(dns.queries(), 3);
    let head = connect_through(mixed, "beta.cache.invalid", target.addr.port());
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    wait_for_accepts(&target, 5);
    expected["hits"] = json!(2);
    assert_eq!(
        expect_ok(&call("runtime.dns_cache_stats", runtime.clone())),
        &expected
    );
    assert_eq!(dns.queries(), 3);

    // The existing whole-cache clear remains distinct and aggregate.
    assert_eq!(
        expect_ok(&call("runtime.clear_dns_cache", runtime.clone())),
        &json!({"cleared": true})
    );
    expected["entries"] = json!(0);
    expected["invalidations"] = json!(3);
    assert_eq!(
        expect_ok(&call("runtime.dns_cache_stats", runtime.clone())),
        &expected
    );
    assert_eq!(dns.queries(), 3);
    assert_eq!(target.accepts(), 5);
    let head = connect_through(mixed, "alpha.cache.invalid", target.addr.port());
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    wait_for_accepts(&target, 6);
    expected["entries"] = json!(1);
    expected["misses"] = json!(4);
    expected["insertions"] = json!(4);
    assert_eq!(
        expect_ok(&call("runtime.dns_cache_stats", runtime.clone())),
        &expected
    );
    assert_eq!(dns.queries(), 4);

    // Reload publishes a new resolver with fresh counters. Selective
    // invalidation addresses that new resolver only.
    let reloaded = call(
        "runtime.reload",
        json!({"runtime": id, "config": cache_config(dns.addr, 20)}),
    );
    assert_eq!(expect_ok(&reloaded)["generation"], 2, "{reloaded}");
    assert_eq!(
        expect_ok(&call("runtime.dns_cache_stats", runtime.clone())),
        &zero_snapshot(2, 3)
    );
    let reply = call(
        "runtime.invalidate_dns_host",
        json!({"runtime": id, "host": "beta.cache.invalid"}),
    );
    assert_eq!(expect_ok(&reply), &json!({"invalidated": true}));
    let mut gen2 = zero_snapshot(2, 3);
    gen2["invalidations"] = json!(1);
    assert_eq!(
        expect_ok(&call("runtime.dns_cache_stats", runtime.clone())),
        &gen2
    );
    assert_eq!(dns.queries(), 4);
    assert_eq!(target.accepts(), 6);

    // Stopping retires the published resolver without clearing its counters:
    // valid invalidation is a no-op and an invalid host is still rejected.
    expect_ok(&call("runtime.stop", runtime.clone()));
    assert_eq!(
        expect_ok(&call(
            "runtime.invalidate_dns_host",
            json!({"runtime": id, "host": "beta.cache.invalid"})
        )),
        &json!({"invalidated": false})
    );
    expect_error(
        &call(
            "runtime.invalidate_dns_host",
            json!({"runtime": id, "host": "*.cache.invalid"}),
        ),
        "INVALID_DNS_HOST",
        "DNS cache invalidation requires a valid non-root ASCII lookup host without wildcard labels",
    );
    assert_eq!(
        expect_ok(&call("runtime.dns_cache_stats", runtime.clone())),
        &Value::Null
    );

    // Restarting builds fresh counters under the last committed generation.
    expect_ok(&call("runtime.start", runtime.clone()));
    assert_eq!(
        expect_ok(&call("runtime.dns_cache_stats", runtime.clone())),
        &zero_snapshot(2, 3)
    );
    assert_eq!(
        expect_ok(&call(
            "runtime.invalidate_dns_host",
            json!({"runtime": id, "host": "alpha.cache.invalid"})
        )),
        &json!({"invalidated": true})
    );
    assert_eq!(
        expect_ok(&call("runtime.dns_cache_stats", runtime.clone())),
        &gen2
    );
    expect_ok(&call("runtime.stop", runtime.clone()));
    expect_ok(&call("runtime.destroy", runtime.clone()));
    expect_error(
        &call(
            "runtime.invalidate_dns_host",
            json!({"runtime": id, "host": "alpha.cache.invalid"}),
        ),
        "RUNTIME_NOT_FOUND",
        &format!("no runtime with id {id}"),
    );
    assert_eq!(dns.queries(), 4);
    assert_eq!(target.accepts(), 6);
}

#[test]
fn invalid_dns_host_ffi_method_is_strict_sanitized_and_never_starts_a_runtime() {
    const UNSUPPORTED: &str = "selective DNS cache invalidation requires yone-profile: full-v2";
    const INVALID: &str =
        "DNS cache invalidation requires a valid non-root ASCII lookup host without wildcard labels";
    const SCHEMA: &str = "params do not match the method schema";
    let method = "runtime.invalidate_dns_host";

    let legacy = expect_ok(&call(
        "runtime.create",
        json!({"config": "mixed-port: 0\nrules:\n  - MATCH,DIRECT\n"}),
    ))["runtime"]
        .as_u64()
        .unwrap();
    let legacy_params = json!({"runtime": legacy, "host": "valid.legacy.invalid"});
    expect_error(
        &call(method, legacy_params),
        "UNSUPPORTED_PROFILE_FEATURE",
        UNSUPPORTED,
    );
    // Runtime validation precedes the backend check on every facade.
    expect_error(
        &call(
            method,
            json!({"runtime": legacy, "host": "*.legacy-echo-sentinel.invalid"}),
        ),
        "INVALID_DNS_HOST",
        INVALID,
    );
    expect_ok(&call("runtime.destroy", json!({"runtime": legacy})));

    // A running explicit full-v2 runtime without runtime DNS publishes no
    // resolver: the method is available, returns false and sends no traffic.
    let id = expect_ok(&call(
        "runtime.create",
        json!({"config": "yone-profile: full-v2\nmode: rule\nmixed-port: 0\nbind-address: 127.0.0.1\nrules:\n  - MATCH,DIRECT\n"}),
    ))["runtime"]
        .as_u64()
        .unwrap();
    expect_ok(&call("runtime.start", json!({"runtime": id})));
    assert_eq!(
        expect_ok(&call(
            method,
            json!({"runtime": id, "host": "CACHE.NO-DNS.INVALID."}),
        )),
        &json!({"invalidated": false})
    );
    assert_eq!(
        expect_ok(&call("runtime.dns_cache_stats", json!({"runtime": id}))),
        &Value::Null
    );

    // Invalid names never reflect the supplied value and never change state.
    let long_label = format!("{}.invalid", "a".repeat(64));
    let overlong = format!(
        "{}.{}.{}.{}.invalid",
        "b".repeat(63),
        "c".repeat(63),
        "d".repeat(63),
        "e".repeat(63)
    );
    let invalid = [
        String::new(),
        ".".to_owned(),
        "..".to_owned(),
        "*.invalid-echo-sentinel".to_owned(),
        "alpha.*.invalid-echo-sentinel".to_owned(),
        "alpha..invalid-echo-sentinel".to_owned(),
        "alpha.invalid-echo-sentinel..".to_owned(),
        "invalid echo sentinel".to_owned(),
        "无效.invalid-echo-sentinel".to_owned(),
        "alpha\\invalid-echo-sentinel".to_owned(),
        long_label,
        overlong,
    ];
    for host in &invalid {
        let reply = call(method, json!({"runtime": id, "host": host}));
        expect_error(&reply, "INVALID_DNS_HOST", INVALID);
        let text = reply.to_string();
        assert!(!text.contains("invalid-echo-sentinel"), "{text}");
    }
    assert_eq!(
        expect_ok(&call("runtime.dns_cache_stats", json!({"runtime": id}))),
        &Value::Null
    );

    // Typed decoding is exact about required fields, value types and unknown
    // members; wrong parameter shapes are not accepted as a convenience.
    let malformed = [
        Value::Null,
        json!([]),
        json!(id),
        json!({}),
        json!({"runtime": id}),
        json!({"host": "alpha.invalid"}),
        json!({"runtime": id.to_string(), "host": "alpha.invalid"}),
        json!({"runtime": id, "host": null}),
        json!({"runtime": id, "host": 53}),
        json!({"runtime": id, "host": true}),
        json!({"runtime": id, "host": ["alpha.invalid"]}),
        json!({"runtime": id, "host": {"name": "alpha.invalid"}}),
        json!({"runtime": id, "host": "alpha.invalid", "extra": true}),
        json!({"runtime": u64::MAX}),
        json!([id, "alpha.invalid"]),
    ];
    for params in malformed {
        let reply = call(method, params);
        expect_error(&reply, "INVALID_PARAMS", SCHEMA);
    }
    let duplicate_host = invoke(&format!(
        r#"{{"method":"{method}","params":{{"runtime":{id},"host":"alpha.invalid","host":"beta.invalid"}}}}"#
    ));
    expect_error(&duplicate_host, "INVALID_PARAMS", SCHEMA);
    let duplicate_runtime = invoke(&format!(
        r#"{{"method":"{method}","params":{{"runtime":{id},"runtime":{id},"host":"alpha.invalid"}}}}"#
    ));
    expect_error(&duplicate_runtime, "INVALID_PARAMS", SCHEMA);
    expect_error(
        &call(
            method,
            json!({"runtime": u64::MAX, "host": "alpha.invalid"}),
        ),
        "RUNTIME_NOT_FOUND",
        &format!("no runtime with id {}", u64::MAX),
    );
    expect_ok(&call("runtime.stop", json!({"runtime": id})));
    expect_ok(&call("runtime.destroy", json!({"runtime": id})));
    expect_error(
        &call(method, json!({"runtime": id, "host": "alpha.invalid"})),
        "RUNTIME_NOT_FOUND",
        &format!("no runtime with id {id}"),
    );
}

fn subtree_cache_config(dns: SocketAddr) -> String {
    cache_config(dns, 30).replace("max-entries: 3", "max-entries: 16")
}

#[test]
fn ffi_subtree_invalidation_evicts_apex_descendants_and_preserves_neighbors() {
    let dns = SyntheticDns::start();
    let target = AcceptCounter::start();
    let id = expect_ok(&call(
        "runtime.create",
        json!({"config": subtree_cache_config(dns.addr)}),
    ))["runtime"]
        .as_u64()
        .unwrap();
    let runtime = json!({"runtime": id});
    let method = "runtime.invalidate_dns_subtree";

    // A valid apex before start is a successful no-op; the method never
    // starts a runtime or publishes a resolver by itself.
    assert_eq!(
        expect_ok(&call(
            method,
            json!({"runtime": id, "apex": "alpha.cache.invalid"})
        )),
        &json!({"invalidated": false})
    );
    assert_eq!(dns.queries(), 0);
    assert_eq!(target.accepts(), 0);

    let started = call("runtime.start", runtime.clone());
    let mixed: SocketAddr = expect_ok(&started)["mixed_address"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    let mut expected = zero_snapshot(1, 16);
    let cached = [
        "alpha.cache.invalid",
        "child.alpha.cache.invalid",
        "deep.child.alpha.cache.invalid",
        "cache.invalid",
        "beta.cache.invalid",
        "notalpha.cache.invalid",
        "alpha.cache.invalid.example",
    ];
    let mut settled = 0_usize;
    for (index, host) in cached.iter().enumerate() {
        let head = connect_through(mixed, host, target.addr.port());
        assert!(head.starts_with("HTTP/1.1 200"), "{host}: {head}");
        settled += 1;
        wait_for_accepts(&target, settled);
        expected["entries"] = json!(index + 1);
        expected["misses"] = json!(index + 1);
        expected["insertions"] = json!(index + 1);
        assert_eq!(dns.queries(), index + 1, "{host}");
        assert_eq!(
            expect_ok(&call("runtime.dns_cache_stats", runtime.clone())),
            &expected,
            "{host}"
        );
    }
    assert_eq!(settled, 7);

    // A retained neighbor hits the existing cache before any invalidation.
    let head = connect_through(mixed, "beta.cache.invalid", target.addr.port());
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    settled += 1;
    wait_for_accepts(&target, settled);
    expected["hits"] = json!(1);
    assert_eq!(
        expect_ok(&call("runtime.dns_cache_stats", runtime.clone())),
        &expected
    );
    assert_eq!(dns.queries(), 7);

    // Canonical case and one trailing dot are accepted, but no input is
    // reflected by the boolean-only data object or any fixed error.
    let reply = call(
        method,
        json!({"runtime": id, "apex": "ALPHA.CACHE.INVALID."}),
    );
    assert_eq!(expect_ok(&reply), &json!({"invalidated": true}));
    assert_eq!(reply["data"].as_object().unwrap().len(), 1);
    for private in ["ALPHA", "alpha", "cache.invalid", "127.0.0.1"] {
        assert!(!reply.to_string().contains(private), "{reply}");
    }
    expected["entries"] = json!(4);
    expected["invalidations"] = json!(1);
    assert_eq!(
        expect_ok(&call("runtime.dns_cache_stats", runtime.clone())),
        &expected
    );
    assert_eq!(dns.queries(), 7);
    assert_eq!(target.accepts(), settled);

    // The apex and both strict descendants miss and refill. Their exact
    // diagnostic query count and insertions prove all three were evicted.
    for (offset, host) in cached[..3].iter().enumerate() {
        let head = connect_through(mixed, host, target.addr.port());
        assert!(head.starts_with("HTTP/1.1 200"), "{host}: {head}");
        settled += 1;
        wait_for_accepts(&target, settled);
        expected["entries"] = json!(5 + offset);
        expected["misses"] = json!(8 + offset);
        expected["insertions"] = json!(8 + offset);
        assert_eq!(dns.queries(), 8 + offset, "{host}");
    }
    assert_eq!(
        expect_ok(&call("runtime.dns_cache_stats", runtime.clone())),
        &expected
    );
    assert_eq!(dns.queries(), 10);
    assert_eq!(settled, 11);

    // The parent, sibling and both lookalike names still hit the existing
    // positive cache entries even after the subtree was repopulated.
    for (offset, host) in [
        "cache.invalid",
        "beta.cache.invalid",
        "notalpha.cache.invalid",
        "alpha.cache.invalid.example",
    ]
    .iter()
    .enumerate()
    {
        let head = connect_through(mixed, host, target.addr.port());
        assert!(head.starts_with("HTTP/1.1 200"), "{host}: {head}");
        settled += 1;
        wait_for_accepts(&target, settled);
        expected["hits"] = json!(2 + offset);
        assert_eq!(
            expect_ok(&call("runtime.dns_cache_stats", runtime.clone())),
            &expected,
            "{host}"
        );
        assert_eq!(dns.queries(), 10, "{host}");
    }

    // A valid unmatched apex still advances the invalidation event count
    // and shared epoch without dropping retained entries or sending traffic.
    let reply = call(
        method,
        json!({"runtime": id, "apex": "absent.alpha.cache.invalid"}),
    );
    assert_eq!(expect_ok(&reply), &json!({"invalidated": true}));
    expected["invalidations"] = json!(2);
    assert_eq!(
        expect_ok(&call("runtime.dns_cache_stats", runtime.clone())),
        &expected
    );
    assert_eq!(dns.queries(), 10);
    assert_eq!(target.accepts(), settled);

    // Whole-resolver clearing remains distinct from subtree invalidation.
    expect_ok(&call("runtime.clear_dns_cache", runtime.clone()));
    expected["entries"] = json!(0);
    expected["invalidations"] = json!(3);
    assert_eq!(
        expect_ok(&call("runtime.dns_cache_stats", runtime.clone())),
        &expected
    );
    let head = connect_through(mixed, "cache.invalid", target.addr.port());
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    settled += 1;
    wait_for_accepts(&target, settled);
    expected["entries"] = json!(1);
    expected["misses"] = json!(11);
    expected["insertions"] = json!(11);
    assert_eq!(
        expect_ok(&call("runtime.dns_cache_stats", runtime.clone())),
        &expected
    );
    assert_eq!(dns.queries(), 11);

    // Reload builds a new generation with fresh cache counters and entries.
    let reloaded = call(
        "runtime.reload",
        json!({"runtime": id, "config": subtree_cache_config(dns.addr)}),
    );
    assert_eq!(expect_ok(&reloaded)["generation"], 2, "{reloaded}");
    assert_eq!(
        expect_ok(&call("runtime.dns_cache_stats", runtime.clone())),
        &zero_snapshot(2, 16)
    );
    let reply = call(method, json!({"runtime": id, "apex": "beta.cache.invalid"}));
    assert_eq!(expect_ok(&reply), &json!({"invalidated": true}));
    let mut gen2 = zero_snapshot(2, 16);
    gen2["invalidations"] = json!(1);
    assert_eq!(
        expect_ok(&call("runtime.dns_cache_stats", runtime.clone())),
        &gen2
    );
    assert_eq!(dns.queries(), 11);
    assert_eq!(target.accepts(), settled);

    // Valid calls while stopped are no-ops; invalid apexes remain errors.
    expect_ok(&call("runtime.stop", runtime.clone()));
    assert_eq!(
        expect_ok(&call(
            method,
            json!({"runtime": id, "apex": "beta.cache.invalid"})
        )),
        &json!({"invalidated": false})
    );
    expect_error(
        &call(method, json!({"runtime": id, "apex": "*.cache.invalid"})),
        "INVALID_DNS_HOST",
        "DNS cache invalidation requires a valid non-root ASCII lookup host without wildcard labels",
    );
    assert_eq!(
        expect_ok(&call("runtime.dns_cache_stats", runtime.clone())),
        &Value::Null
    );
    expect_ok(&call("runtime.start", runtime.clone()));
    assert_eq!(
        expect_ok(&call("runtime.dns_cache_stats", runtime.clone())),
        &zero_snapshot(2, 16)
    );
    assert_eq!(
        expect_ok(&call(
            method,
            json!({"runtime": id, "apex": "cache.invalid"})
        )),
        &json!({"invalidated": true})
    );
    assert_eq!(
        expect_ok(&call("runtime.dns_cache_stats", runtime.clone())),
        &gen2
    );
    expect_ok(&call("runtime.stop", runtime.clone()));
    expect_ok(&call("runtime.destroy", runtime.clone()));
    expect_error(
        &call(method, json!({"runtime": id, "apex": "cache.invalid"})),
        "RUNTIME_NOT_FOUND",
        &format!("no runtime with id {id}"),
    );
    assert_eq!(dns.queries(), 11);
    assert_eq!(target.accepts(), settled);
}

#[test]
fn invalid_subtree_ffi_method_is_strict_sanitized_and_never_starts_a_runtime() {
    const UNSUPPORTED: &str = "DNS cache subtree invalidation requires yone-profile: full-v2";
    const INVALID: &str =
        "DNS cache invalidation requires a valid non-root ASCII lookup host without wildcard labels";
    const SCHEMA: &str = "params do not match the method schema";
    let method = "runtime.invalidate_dns_subtree";
    let legacy = expect_ok(&call(
        "runtime.create",
        json!({"config": "mixed-port: 0\nrules:\n  - MATCH,DIRECT\n"}),
    ))["runtime"]
        .as_u64()
        .unwrap();
    expect_error(
        &call(
            method,
            json!({"runtime": legacy, "apex": "valid.legacy.invalid"}),
        ),
        "UNSUPPORTED_PROFILE_FEATURE",
        UNSUPPORTED,
    );
    // Runtime validation still precedes the backend check on legacy.
    expect_error(
        &call(
            method,
            json!({"runtime": legacy, "apex": "*.legacy-echo-sentinel.invalid"}),
        ),
        "INVALID_DNS_HOST",
        INVALID,
    );
    expect_ok(&call("runtime.destroy", json!({"runtime": legacy})));

    // An explicit full-v2 runtime without runtime DNS publishes no resolver.
    let id = expect_ok(&call(
        "runtime.create",
        json!({"config": "yone-profile: full-v2\nmode: rule\nmixed-port: 0\nbind-address: 127.0.0.1\nrules:\n  - MATCH,DIRECT\n"}),
    ))["runtime"]
        .as_u64()
        .unwrap();
    // Before start and after start without DNS, a valid apex is a successful
    // no-op: this method never starts a runtime or publishes a resolver.
    let valid = json!({"runtime": id, "apex": "CACHE.NO-DNS.INVALID."});
    assert_eq!(
        expect_ok(&call(method, valid.clone())),
        &json!({"invalidated": false})
    );
    assert_eq!(
        expect_ok(&call("runtime.dns_cache_stats", json!({"runtime": id}))),
        &Value::Null
    );
    expect_ok(&call("runtime.start", json!({"runtime": id})));
    assert_eq!(
        expect_ok(&call(method, valid)),
        &json!({"invalidated": false})
    );
    assert_eq!(
        expect_ok(&call("runtime.dns_cache_stats", json!({"runtime": id}))),
        &Value::Null
    );

    // Invalid names never reflect the supplied value and never change state.
    let long_label = format!("{}.invalid", "a".repeat(64));
    let overlong = format!(
        "{}.{}.{}.{}.invalid",
        "b".repeat(63),
        "c".repeat(63),
        "d".repeat(63),
        "e".repeat(63)
    );
    let invalid = [
        String::new(),
        ".".to_owned(),
        "..".to_owned(),
        "*.invalid-echo-sentinel".to_owned(),
        "alpha.*.invalid-echo-sentinel".to_owned(),
        "alpha..invalid-echo-sentinel".to_owned(),
        "alpha.invalid-echo-sentinel..".to_owned(),
        "invalid echo sentinel".to_owned(),
        "无效.invalid-echo-sentinel".to_owned(),
        "alpha\\invalid-echo-sentinel".to_owned(),
        long_label,
        overlong,
    ];
    for apex in &invalid {
        let reply = call(method, json!({"runtime": id, "apex": apex}));
        expect_error(&reply, "INVALID_DNS_HOST", INVALID);
        let text = reply.to_string();
        assert!(!text.contains("invalid-echo-sentinel"), "{text}");
    }
    assert_eq!(
        expect_ok(&call("runtime.dns_cache_stats", json!({"runtime": id}))),
        &Value::Null
    );

    // The schema is strict about required string fields, unknown members,
    // duplicate keys and positional arrays; it is a separate adapter shape.
    let malformed = [
        Value::Null,
        json!([]),
        json!(id),
        json!({}),
        json!({"runtime": id}),
        json!({"apex": "alpha.invalid"}),
        json!({"runtime": id.to_string(), "apex": "alpha.invalid"}),
        json!({"runtime": id, "apex": null}),
        json!({"runtime": id, "apex": 53}),
        json!({"runtime": id, "apex": true}),
        json!({"runtime": id, "apex": ["alpha.invalid"]}),
        json!({"runtime": id, "apex": {"name": "alpha.invalid"}}),
        json!({"runtime": id, "apex": "alpha.invalid", "extra": true}),
        json!({"runtime": id, "host": "alpha.invalid"}),
        json!({"runtime": u64::MAX}),
        json!([id, "alpha.invalid"]),
    ];
    for params in malformed {
        let reply = call(method, params);
        expect_error(&reply, "INVALID_PARAMS", SCHEMA);
    }
    let duplicate_apex = invoke(&format!(
        r#"{{"method":"{method}","params":{{"runtime":{id},"apex":"alpha.invalid","apex":"beta.invalid"}}}}"#
    ));
    expect_error(&duplicate_apex, "INVALID_PARAMS", SCHEMA);
    let duplicate_runtime = invoke(&format!(
        r#"{{"method":"{method}","params":{{"runtime":{id},"runtime":{id},"apex":"alpha.invalid"}}}}"#
    ));
    expect_error(&duplicate_runtime, "INVALID_PARAMS", SCHEMA);
    expect_error(
        &call(
            method,
            json!({"runtime": u64::MAX, "apex": "alpha.invalid"}),
        ),
        "RUNTIME_NOT_FOUND",
        &format!("no runtime with id {}", u64::MAX),
    );
    expect_ok(&call("runtime.stop", json!({"runtime": id})));
    expect_ok(&call("runtime.destroy", json!({"runtime": id})));
    expect_error(
        &call(method, json!({"runtime": id, "apex": "alpha.invalid"})),
        "RUNTIME_NOT_FOUND",
        &format!("no runtime with id {id}"),
    );
}

#[test]
fn ffi_typed_invalidation_evicts_only_the_selected_family_and_preserves_other_entries() {
    let dns = SyntheticDns::start();
    let target = AcceptCounter::start();
    // The same fixture answers both address families. The IPv4 loopback echo
    // target makes the direct dial successful; the AAAA is still cached and
    // counted by the published resolver.
    let config = cache_config(dns.addr, 30)
        .replace("ipv6: false", "ipv6: true")
        .replace("max-entries: 3", "max-entries: 8");
    let id = expect_ok(&call("runtime.create", json!({"config": config})))["runtime"]
        .as_u64()
        .unwrap();
    let runtime = json!({"runtime": id});
    let method = "runtime.invalidate_dns_host_type";
    let invalidate = |host: &str, record_type: &str| {
        call(
            method,
            json!({"runtime": id, "host": host, "record_type": record_type}),
        )
    };

    // Nothing is published before start; validation still precedes the
    // backend no-op and never starts the runtime.
    assert_eq!(
        expect_ok(&invalidate("dual.typed.invalid.", "A")),
        &json!({"invalidated": false})
    );
    assert_eq!(dns.queries(), 0);
    assert_eq!(target.accepts(), 0);
    let mixed: SocketAddr = expect_ok(&call("runtime.start", runtime.clone()))["mixed_address"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    assert_eq!(
        expect_ok(&call("runtime.dns_cache_stats", runtime.clone())),
        &zero_snapshot(1, 8)
    );

    // First lookup: both families miss, are answered by the synthetic
    // authority, and populate two positive entries for the same host.
    let first = "dual.typed.invalid";
    let head = connect_through(mixed, first, target.addr.port());
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    wait_for_accepts(&target, 1);
    let mut expected = zero_snapshot(1, 8);
    expected["entries"] = json!(2);
    expected["misses"] = json!(2);
    expected["insertions"] = json!(2);
    let observed = call("runtime.dns_cache_stats", runtime.clone());
    assert_eq!(expect_ok(&observed), &expected, "{observed}");
    assert_eq!((dns.queries_a(), dns.queries_aaaa()), (1, 1));

    // A second host owns two entries of its own and must survive every
    // family-selective invalidation directed at the first host.
    let peer = "peer.typed.invalid";
    let head = connect_through(mixed, peer, target.addr.port());
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    wait_for_accepts(&target, 2);
    expected["entries"] = json!(4);
    expected["misses"] = json!(4);
    expected["insertions"] = json!(4);
    assert_eq!(
        expect_ok(&call("runtime.dns_cache_stats", runtime.clone())),
        &expected
    );
    assert_eq!((dns.queries_a(), dns.queries_aaaa()), (2, 2));

    // Both families hit the cache for the peer before any invalidation.
    let head = connect_through(mixed, peer, target.addr.port());
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    wait_for_accepts(&target, 3);
    expected["hits"] = json!(2);
    assert_eq!(
        expect_ok(&call("runtime.dns_cache_stats", runtime.clone())),
        &expected
    );
    assert_eq!((dns.queries_a(), dns.queries_aaaa()), (2, 2));

    // Canonical case/trailing-dot spelling selects only the A entry of the
    // first host. The reply is a single boolean that never reflects input.
    let reply = invalidate("DUAL.TYPED.INVALID.", "A");
    assert_eq!(expect_ok(&reply), &json!({"invalidated": true}));
    assert_eq!(reply["data"].as_object().unwrap().len(), 1);
    for private in ["DUAL", "typed.invalid", "record_type", "127.0.0.1"] {
        assert!(!reply.to_string().contains(private), "{reply}");
    }
    expected["entries"] = json!(3);
    expected["invalidations"] = json!(1);
    assert_eq!(
        expect_ok(&call("runtime.dns_cache_stats", runtime.clone())),
        &expected
    );
    assert_eq!(dns.queries(), 4);
    assert_eq!(target.accepts(), 3);

    // The next lookup misses only A; the retained AAAA is a hit. The one A
    // wire query repopulates the evicted entry without touching other keys.
    let head = connect_through(mixed, first, target.addr.port());
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    wait_for_accepts(&target, 4);
    expected["entries"] = json!(4);
    expected["misses"] = json!(5);
    expected["hits"] = json!(3);
    expected["insertions"] = json!(5);
    assert_eq!(
        expect_ok(&call("runtime.dns_cache_stats", runtime.clone())),
        &expected
    );
    assert_eq!((dns.queries_a(), dns.queries_aaaa()), (3, 2));

    // Both families are cached again: no packet and only two cache hits.
    let head = connect_through(mixed, first, target.addr.port());
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    wait_for_accepts(&target, 5);
    expected["hits"] = json!(5);
    assert_eq!(
        expect_ok(&call("runtime.dns_cache_stats", runtime.clone())),
        &expected
    );
    assert_eq!(dns.queries(), 5);

    // Now evict only AAAA of the first host. Its A and both peer entries
    // remain; the next lookup misses only AAAA and leaves A as a cache hit.
    assert_eq!(
        expect_ok(&invalidate(first, "AAAA")),
        &json!({"invalidated": true})
    );
    expected["entries"] = json!(3);
    expected["invalidations"] = json!(2);
    assert_eq!(
        expect_ok(&call("runtime.dns_cache_stats", runtime.clone())),
        &expected
    );
    let head = connect_through(mixed, first, target.addr.port());
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    wait_for_accepts(&target, 6);
    expected["entries"] = json!(4);
    expected["misses"] = json!(6);
    expected["hits"] = json!(6);
    expected["insertions"] = json!(6);
    assert_eq!(
        expect_ok(&call("runtime.dns_cache_stats", runtime.clone())),
        &expected
    );
    assert_eq!((dns.queries_a(), dns.queries_aaaa()), (3, 3));

    // A valid typed invalidation for an absent host is a successful, counted
    // event and sends no DNS traffic. The peer still serves both families
    // from cache afterwards.
    assert_eq!(
        expect_ok(&invalidate("absent.typed.invalid", "AAAA")),
        &json!({"invalidated": true})
    );
    expected["invalidations"] = json!(3);
    assert_eq!(
        expect_ok(&call("runtime.dns_cache_stats", runtime.clone())),
        &expected
    );
    let head = connect_through(mixed, peer, target.addr.port());
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    wait_for_accepts(&target, 7);
    expected["hits"] = json!(8);
    assert_eq!(
        expect_ok(&call("runtime.dns_cache_stats", runtime.clone())),
        &expected
    );
    assert_eq!(dns.queries(), 6);

    // The family selector is exact, uppercase and validated before the host.
    const TYPE_INVALID: &str = "DNS cache invalidation record_type must be exactly A or AAAA";
    for selector in [
        "",
        "a",
        "aaaa",
        " A",
        "AAAA ",
        "A/AAAA",
        "CNAME",
        "0",
        "*",
        "AAAA-sentinel",
    ] {
        let reply = invalidate("dual.typed.invalid", selector);
        expect_error(&reply, "INVALID_DNS_RECORD_TYPE", TYPE_INVALID);
        for private in ["AAAA-sentinel", "dual.typed.invalid", "127.0.0.1"] {
            assert!(!reply.to_string().contains(private), "{reply}");
        }
        let reply = invalidate("*.typed-host-sentinel.invalid", selector);
        expect_error(&reply, "INVALID_DNS_RECORD_TYPE", TYPE_INVALID);
        assert!(!reply.to_string().contains("typed-host-sentinel"));
    }
    for host in ["", ".", "*.typed.invalid", "bad host", "无效.typed.invalid"] {
        expect_error(&invalidate(host, "A"), "INVALID_DNS_HOST",
            "DNS cache invalidation requires a valid non-root ASCII lookup host without wildcard labels");
    }
    assert_eq!(
        expect_ok(&call("runtime.dns_cache_stats", runtime.clone())),
        &expected,
        "rejected selectors and hosts never change cache state"
    );

    // Reload publishes a new generation/resolver with fresh counters.
    let reloaded = config.replace("max-ttl: 30", "max-ttl: 20");
    let reply = call("runtime.reload", json!({"runtime": id, "config": reloaded}));
    assert_eq!(expect_ok(&reply)["generation"], 2, "{reply}");
    assert_eq!(
        expect_ok(&call("runtime.dns_cache_stats", runtime.clone())),
        &zero_snapshot(2, 8)
    );
    let mut gen2 = zero_snapshot(2, 8);
    gen2["invalidations"] = json!(1);
    assert_eq!(
        expect_ok(&invalidate("fresh.typed.invalid.", "A")),
        &json!({"invalidated": true})
    );
    assert_eq!(
        expect_ok(&call("runtime.dns_cache_stats", runtime.clone())),
        &gen2
    );

    // Stop unpublishes the resolver; a valid typed request is a no-op and
    // schema/runtime diagnostics remain available. Restart gets fresh counts
    // under the last committed generation.
    expect_ok(&call("runtime.stop", runtime.clone()));
    assert_eq!(
        expect_ok(&invalidate("fresh.typed.invalid", "AAAA")),
        &json!({"invalidated": false})
    );
    expect_error(
        &invalidate("fresh.typed.invalid", "BOGUS"),
        "INVALID_DNS_RECORD_TYPE",
        TYPE_INVALID,
    );
    assert_eq!(
        expect_ok(&call("runtime.dns_cache_stats", runtime.clone())),
        &Value::Null
    );
    expect_ok(&call("runtime.start", runtime.clone()));
    assert_eq!(
        expect_ok(&call("runtime.dns_cache_stats", runtime.clone())),
        &zero_snapshot(2, 8)
    );
    assert_eq!(
        expect_ok(&invalidate("fresh.typed.invalid", "A")),
        &json!({"invalidated": true})
    );
    assert_eq!(
        expect_ok(&call("runtime.dns_cache_stats", runtime.clone())),
        &gen2
    );
    expect_ok(&call("runtime.stop", runtime.clone()));
    expect_ok(&call("runtime.destroy", runtime.clone()));
    expect_error(
        &invalidate("fresh.typed.invalid", "A"),
        "RUNTIME_NOT_FOUND",
        &format!("no runtime with id {id}"),
    );
    assert_eq!(dns.queries(), 6);
    assert_eq!(target.accepts(), 7);
}

#[test]
fn invalid_typed_dns_ffi_method_is_strict_sanitized_and_never_starts_a_runtime() {
    const UNSUPPORTED: &str = "typed DNS cache invalidation requires yone-profile: full-v2";
    const TYPE_INVALID: &str = "DNS cache invalidation record_type must be exactly A or AAAA";
    const HOST_INVALID: &str =
        "DNS cache invalidation requires a valid non-root ASCII lookup host without wildcard labels";
    const SCHEMA: &str = "params do not match the method schema";
    let method = "runtime.invalidate_dns_host_type";

    // Legacy profiles validate both inputs before refusing the surface.
    let legacy = expect_ok(&call(
        "runtime.create",
        json!({"config": "mixed-port: 0\nrules:\n  - MATCH,DIRECT\n"}),
    ))["runtime"]
        .as_u64()
        .unwrap();
    expect_error(
        &call(
            method,
            json!({"runtime": legacy, "host": "valid.legacy.invalid", "record_type": "AAAA"}),
        ),
        "UNSUPPORTED_PROFILE_FEATURE",
        UNSUPPORTED,
    );
    let invalid_type = call(
        method,
        json!({"runtime": legacy, "host": "*.typed-echo-sentinel.invalid", "record_type": "aaaa"}),
    );
    expect_error(&invalid_type, "INVALID_DNS_RECORD_TYPE", TYPE_INVALID);
    assert!(!invalid_type.to_string().contains("typed-echo-sentinel"));
    let invalid_host = call(
        method,
        json!({"runtime": legacy, "host": "*.typed-echo-sentinel.invalid", "record_type": "A"}),
    );
    expect_error(&invalid_host, "INVALID_DNS_HOST", HOST_INVALID);
    assert!(!invalid_host.to_string().contains("typed-echo-sentinel"));
    expect_ok(&call("runtime.destroy", json!({"runtime": legacy})));

    // Explicit full-v2 without runtime DNS is running but has no resolver.
    let id = expect_ok(&call(
        "runtime.create",
        json!({"config": "yone-profile: full-v2\nmode: rule\nmixed-port: 0\nbind-address: 127.0.0.1\nrules:\n  - MATCH,DIRECT\n"}),
    ))["runtime"]
        .as_u64()
        .unwrap();
    let runtime = json!({"runtime": id});
    expect_ok(&call("runtime.start", runtime.clone()));
    assert_eq!(
        expect_ok(&call(
            method,
            json!({"runtime": id, "host": "CACHE.NO-DNS.INVALID.", "record_type": "A"}),
        )),
        &json!({"invalidated": false})
    );
    assert_eq!(
        expect_ok(&call("runtime.dns_cache_stats", runtime.clone())),
        &Value::Null
    );

    // Selector errors never reflect the supplied value or change state. Both
    // valid selectors fail on a bad host with the fixed host diagnostic, not
    // by silently treating the name as a suffix or wildcard.
    for record_type in [
        "",
        "a",
        "aaaa",
        " A",
        "AAAA ",
        "A/AAAA",
        "A,AAAA",
        "AAAAA",
        "CNAME",
        "0",
        "*",
        "AAAA-sentinel",
    ] {
        let reply = call(
            method,
            json!({"runtime": id, "host": "*.typed-echo-sentinel.invalid", "record_type": record_type}),
        );
        expect_error(&reply, "INVALID_DNS_RECORD_TYPE", TYPE_INVALID);
        assert!(!reply.to_string().contains("AAAA-sentinel"), "{reply}");
        assert!(
            !reply.to_string().contains("typed-echo-sentinel"),
            "{reply}"
        );
    }
    for record_type in ["A", "AAAA"] {
        let reply = call(
            method,
            json!({"runtime": id, "host": "*.typed-echo-sentinel.invalid", "record_type": record_type}),
        );
        expect_error(&reply, "INVALID_DNS_HOST", HOST_INVALID);
        assert!(
            !reply.to_string().contains("typed-echo-sentinel"),
            "{reply}"
        );
    }
    assert_eq!(
        expect_ok(&call("runtime.dns_cache_stats", runtime.clone())),
        &Value::Null
    );

    // Strict object decoding: no positional arrays, extra fields, missing
    // fields, wrong scalar types, wrong runtime type, or duplicate keys.
    let malformed = [
        Value::Null,
        json!([]),
        json!(id),
        json!({}),
        json!({"runtime": id}),
        json!({"runtime": id, "host": "alpha.invalid"}),
        json!({"runtime": id, "record_type": "A"}),
        json!({"host": "alpha.invalid", "record_type": "A"}),
        json!({"runtime": id.to_string(), "host": "alpha.invalid", "record_type": "A"}),
        json!({"runtime": -1, "host": "alpha.invalid", "record_type": "A"}),
        json!({"runtime": 1.5, "host": "alpha.invalid", "record_type": "A"}),
        json!({"runtime": null, "host": "alpha.invalid", "record_type": "A"}),
        json!({"runtime": id, "host": null, "record_type": "A"}),
        json!({"runtime": id, "host": 53, "record_type": "A"}),
        json!({"runtime": id, "host": true, "record_type": "A"}),
        json!({"runtime": id, "host": ["alpha.invalid"], "record_type": "A"}),
        json!({"runtime": id, "host": {"name": "alpha.invalid"}, "record_type": "A"}),
        json!({"runtime": id, "host": "alpha.invalid", "record_type": null}),
        json!({"runtime": id, "host": "alpha.invalid", "record_type": 1}),
        json!({"runtime": id, "host": "alpha.invalid", "record_type": true}),
        json!({"runtime": id, "host": "alpha.invalid", "record_type": ["A"]}),
        json!({"runtime": id, "host": "alpha.invalid", "record_type": {"name": "A"}}),
        json!({"runtime": id, "host": "alpha.invalid", "record_type": "A", "extra": true}),
        json!({"runtime": id, "host": "alpha.invalid", "record_type": "A", "type": "A"}),
        json!([id, "alpha.invalid", "A"]),
    ];
    for params in malformed {
        let reply = call(method, params);
        expect_error(&reply, "INVALID_PARAMS", SCHEMA);
    }
    for duplicate in [
        format!(
            r#"{{"runtime":{id},"host":"alpha.invalid","host":"beta.invalid","record_type":"A"}}"#
        ),
        format!(
            r#"{{"runtime":{id},"host":"alpha.invalid","record_type":"A","record_type":"AAAA"}}"#
        ),
        format!(r#"{{"runtime":{id},"runtime":{id},"host":"alpha.invalid","record_type":"A"}}"#),
    ] {
        expect_error(
            &invoke(&format!(r#"{{"method":"{method}","params":{duplicate}}}"#)),
            "INVALID_PARAMS",
            SCHEMA,
        );
    }
    expect_error(
        &call(
            method,
            json!({"runtime": u64::MAX, "host": "alpha.invalid", "record_type": "A"}),
        ),
        "RUNTIME_NOT_FOUND",
        &format!("no runtime with id {}", u64::MAX),
    );
    expect_ok(&call("runtime.stop", runtime.clone()));
    expect_ok(&call("runtime.destroy", runtime.clone()));
    expect_error(
        &call(
            method,
            json!({"runtime": id, "host": "alpha.invalid", "record_type": "A"}),
        ),
        "RUNTIME_NOT_FOUND",
        &format!("no runtime with id {id}"),
    );
}
