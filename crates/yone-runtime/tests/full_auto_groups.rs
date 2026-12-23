//! Real loopback integration coverage for observed-health automatic groups.
//!
//! Every peer here is a synthetic local fixture. HTTPS coverage uses the
//! checked-in localhost certificate and explicit test trust anchors; it does
//! not claim public-WebPKI or external-network interoperability.

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, AtomicU8, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::ServerConfig;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio::time::{sleep, timeout};
use tokio_rustls::TlsAcceptor;
use yone_core::parse_config;
use yone_runtime::{FullEngine, FullHealthSnapshot, FullStatsSnapshot, TrustAnchors};

const IO: Duration = Duration::from_secs(5);
const SAFETY: Duration = Duration::from_secs(15);
const WAIT: Duration = Duration::from_secs(15);
const TEST_CA: &[u8] = include_bytes!("../../yone-transport/tests/fixtures/certs/test_ca.der");
const SERVER_CERT: &[u8] =
    include_bytes!("../../yone-transport/tests/fixtures/certs/server_localhost.der");
const SERVER_KEY: &[u8] =
    include_bytes!("../../yone-transport/tests/fixtures/certs/server_localhost.key.der");
const HTTP_FORWARD: u8 = 0;
const HTTP_REJECT_502: u8 = 1;

fn yaml_config(proxies: &str, groups: &str, rules: &str) -> String {
    format!(
        "yone-profile: full-v2\nmode: rule\nmixed-port: 0\nbind-address: 127.0.0.1\nlog-level: info\nproxies:\n{proxies}proxy-groups:\n{groups}rules:\n{rules}"
    )
}

fn http_node(name: &str, port: u16, extra: &str) -> String {
    format!("  - {{name: {name}, type: http, server: 127.0.0.1, port: {port}{extra}}}\n")
}

fn automatic_group(
    name: &str,
    kind: &str,
    members: &str,
    url: &str,
    interval: u32,
    timeout_seconds: u32,
    lazy: bool,
) -> String {
    format!(
        "  - {{name: {name}, type: {kind}, proxies: [{members}], url: \"{url}\", interval: {interval}, timeout: {timeout_seconds}, tolerance: 0, lazy: {lazy}}}\n"
    )
}

fn custom_trust() -> TrustAnchors {
    TrustAnchors::Custom(vec![TEST_CA.to_vec()])
}

fn engine_from(source: &str, trust: Option<TrustAnchors>) -> FullEngine {
    let config = parse_config(source)
        .unwrap_or_else(|error| panic!("fixture rejected {}: {}", error.code, error.message));
    match trust {
        Some(trust) => FullEngine::with_trust_anchors(config, trust),
        None => FullEngine::new(config),
    }
}

async fn started(source: &str, trust: Option<TrustAnchors>) -> (FullEngine, SocketAddr) {
    let engine = engine_from(source, trust);
    let status = timeout(IO, engine.start())
        .await
        .expect("start timeout")
        .expect("start failed");
    assert_eq!(status.state, "running");
    let addr: SocketAddr = status
        .mixed_address
        .expect("mixed address")
        .parse()
        .unwrap();
    assert!(addr.ip().is_loopback());
    (engine, addr)
}

async fn stop_engine(engine: &FullEngine) {
    let status = timeout(IO, engine.stop()).await.expect("stop timeout");
    assert_eq!(status.state, "stopped");
    assert!(status.mixed_address.is_none());
}

async fn wait_health(
    engine: &FullEngine,
    label: &str,
    predicate: impl Fn(&FullHealthSnapshot) -> bool,
) -> FullHealthSnapshot {
    let deadline = tokio::time::Instant::now() + WAIT;
    loop {
        let snapshot = engine.health();
        if predicate(&snapshot) {
            return snapshot;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "{label}: health timeout: {snapshot:?}"
        );
        sleep(Duration::from_millis(5)).await;
    }
}

async fn wait_any_stats(
    engine: &FullEngine,
    label: &str,
    predicate: impl Fn(&FullStatsSnapshot) -> bool,
) -> FullStatsSnapshot {
    let deadline = tokio::time::Instant::now() + WAIT;
    loop {
        let snapshot = engine.stats();
        if predicate(&snapshot) {
            assert!(snapshot.is_conserved(), "{label}: unconserved {snapshot:?}");
            return snapshot;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "{label}: stats timeout: {snapshot:?}"
        );
        sleep(Duration::from_millis(5)).await;
    }
}

async fn wait_stats(
    engine: &FullEngine,
    label: &str,
    predicate: impl Fn(&FullStatsSnapshot) -> bool,
) -> FullStatsSnapshot {
    wait_any_stats(engine, label, |snapshot| {
        snapshot.legacy.active == 0 && predicate(snapshot)
    })
    .await
}

async fn wait_at_least(counter: &AtomicUsize, minimum: usize, label: &str) {
    let deadline = tokio::time::Instant::now() + IO;
    loop {
        if counter.load(Ordering::SeqCst) >= minimum {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "{label}: timeout at {} < {minimum}",
            counter.load(Ordering::SeqCst)
        );
        sleep(Duration::from_millis(5)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn automatic_load_balance_fails_closed_before_first_round_then_real_round_robin() {
    let echo = spawn_echo().await;
    let health = spawn_http_target(TargetMode::Ok).await;
    let gate = Arc::new(Gate::new());
    let alpha = spawn_http_named(false, 0, Some(gate.clone())).await;
    let beta = spawn_http_named(false, 0, Some(gate.clone())).await;
    let health_url = format!(
        "http://127.0.0.1:{}/health?token=SYNTHETIC_URL_MARKER",
        health.addr.port()
    );
    let proxies = format!(
        "{}{}",
        http_node(
            "alpha",
            alpha.addr.port(),
            ", username: alice, password: synthetic-auto-secret-A1"
        ),
        http_node("beta", beta.addr.port(), "")
    );
    let groups = automatic_group(
        "auto",
        "load-balance",
        "alpha, beta",
        &health_url,
        30,
        30,
        false,
    );
    let source = yaml_config(&proxies, &groups, "  - MATCH,auto\n");
    let (engine, proxy) = started(&source, None).await;
    wait_at_least(&alpha.hits, 1, "alpha initial blocked probe").await;
    wait_at_least(&beta.hits, 1, "beta initial blocked probe").await;

    // The first round is in flight and has not committed any observation.
    let genesis = engine.health();
    assert_eq!(genesis.generation, 1);
    let group = &genesis.groups["auto"];
    assert_eq!(group.kind, "load-balance");
    assert_eq!(group.completed_rounds, 0);
    for member in ["alpha", "beta"] {
        let node = &group.nodes[member];
        assert!(!node.alive);
        assert_eq!(node.latency_ms, None);
        assert_eq!(node.outcome, "NOT_YET_PROBED");
        assert_eq!(node.attempts, 0);
    }
    let snapshot_json = serde_json::to_string(&genesis).unwrap();
    assert!(!snapshot_json.contains("SYNTHETIC_URL_MARKER"));
    assert!(!snapshot_json.contains("synthetic-auto-secret-A1"));
    assert!(!snapshot_json.contains("/health"));

    // Explain is pure: repeated calls neither probe nor consume a
    // load-balance turn. Missing health keeps the route non-executable.
    for _ in 0..4 {
        let explained = engine.explain("example.test", 443).unwrap();
        assert_eq!(explained["executable"], false);
        assert_eq!(explained["reason"], "NO_AVAILABLE_PROXY");
        let text = serde_json::to_string(&explained).unwrap();
        assert!(!text.contains("SYNTHETIC_URL_MARKER"));
        assert!(!text.contains("synthetic-auto-secret-A1"));
        assert!(!text.contains("/health"));
    }
    let status_json = serde_json::to_string(&engine.status()).unwrap();
    assert!(!status_json.contains("SYNTHETIC_URL_MARKER"));
    assert!(!status_json.contains("synthetic-auto-secret-A1"));
    assert_eq!(alpha.hits.load(Ordering::SeqCst), 1);
    assert_eq!(beta.hits.load(Ordering::SeqCst), 1);
    assert_eq!(engine.health(), genesis);

    // Both real inbound protocols fail closed, with no dial to either named
    // upstream and no DIRECT fallback, while the initial probes are blocked.
    let (failed_http, head) = http_connect(proxy, &echo.addr.to_string()).await;
    assert!(head.starts_with(b"HTTP/1.1 502 "));
    drop(failed_http);
    let (failed_socks, reply) = socks_connect(proxy, "127.0.0.1", echo.addr.port()).await;
    assert_eq!(reply[1], 1);
    drop(failed_socks);
    let failed = wait_stats(&engine, "genesis fail closed", |s| s.legacy.failed == 2).await;
    assert_eq!(failed.legacy.accepted, 2);
    assert_eq!(failed.legacy.named_failed, 0);
    assert_eq!(failed.legacy.proxied, 0);
    assert_eq!(failed.legacy.direct, 0);
    assert_eq!(failed.legacy.bytes_up, 0);
    assert_eq!(failed.legacy.bytes_down, 0);
    assert_eq!(failed.by_group["auto"].sessions, 2);
    assert_eq!(failed.by_group["auto"].failed, 2);
    assert!(failed.by_node.is_empty());
    assert!(failed.by_protocol.is_empty());
    assert_eq!(echo.hits.load(Ordering::SeqCst), 0);
    assert_eq!(health.requests.load(Ordering::SeqCst), 0);
    assert_eq!(alpha.hits.load(Ordering::SeqCst), 1);
    assert_eq!(beta.hits.load(Ordering::SeqCst), 1);
    assert_eq!(engine.health(), genesis);

    // Releasing the gate lets the real probes complete and commit together.
    gate.open();
    let alive = wait_health(&engine, "first completed health round", |h| {
        h.generation == 1
            && h.groups["auto"].completed_rounds >= 1
            && h.groups["auto"].nodes.values().all(|n| {
                n.alive && n.latency_ms.is_some() && n.attempts >= 1 && n.outcome == "HEALTH_OK"
            })
    })
    .await;
    assert_eq!(alive.groups["auto"].nodes.len(), 2);
    assert!(health.requests.load(Ordering::SeqCst) >= 2);
    let explained = engine.explain("example.test", 443).unwrap();
    assert_eq!(explained["executable"], true);
    assert_eq!(explained["group"], "auto");
    assert_eq!(explained["plan"]["planned_node"], serde_json::Value::Null);
    let text = serde_json::to_string(&explained).unwrap();
    assert!(!text.contains("SYNTHETIC_URL_MARKER"));
    assert!(!text.contains("synthetic-auto-secret-A1"));
    assert_eq!(engine.health().groups["auto"].completed_rounds, 1);

    // Three HTTP CONNECT and three SOCKS5 sessions alternate alpha, beta
    // starting at declaration index zero because explain consumed no turn.
    let mut payload_total = 0u64;
    for turn in 0..6usize {
        let payload = if turn < 3 {
            format!("auto-http-round-{turn}-payload")
        } else {
            format!("auto-socks-round-{turn}-payload")
        };
        payload_total += payload.len() as u64;
        let mut tunnel = if turn < 3 {
            let (stream, head) = http_connect(proxy, &echo.addr.to_string()).await;
            assert!(
                head.starts_with(b"HTTP/1.1 200 "),
                "unexpected CONNECT reply: {:?}",
                String::from_utf8_lossy(&head)
            );
            stream
        } else {
            let (stream, reply) = socks_connect(proxy, "127.0.0.1", echo.addr.port()).await;
            assert_eq!(reply, [5, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
            stream
        };
        timeout(IO, tunnel.write_all(payload.as_bytes()))
            .await
            .unwrap()
            .unwrap();
        let mut echoed = vec![0u8; payload.len()];
        read_exact_timed(&mut tunnel, &mut echoed).await;
        assert_eq!(echoed, payload.as_bytes());
        let _ = tunnel.shutdown().await;
        drop(tunnel);
        let expected = (turn + 1) as u64;
        let snapshot = wait_stats(&engine, "automatic round robin", |s| {
            s.legacy.proxied == expected && s.by_group["auto"].succeeded == expected
        })
        .await;
        assert_eq!(snapshot.legacy.direct, 0);
        assert_eq!(snapshot.legacy.failed, 2);
        let alpha_done = snapshot.by_node["alpha"].sessions;
        let beta_done = snapshot.by_node.get("beta").map_or(0, |node| node.sessions);
        assert_eq!(alpha_done, expected.div_ceil(2));
        assert_eq!(beta_done, expected / 2);
    }
    let done = wait_stats(&engine, "all automatic sessions settled", |s| {
        s.legacy.proxied == 6
    })
    .await;
    assert_eq!(done.legacy.accepted, 8);
    assert_eq!(done.legacy.direct, 0);
    assert_eq!(done.legacy.rejected, 0);
    assert_eq!(done.legacy.unsupported, 0);
    assert_eq!(done.legacy.failed, 2);
    assert_eq!(done.legacy.named_failed, 0);
    assert_eq!(done.legacy.cancelled, 0);
    assert_eq!(done.legacy.bytes_up, payload_total);
    assert_eq!(done.legacy.bytes_down, payload_total);
    assert_eq!(done.by_group["auto"].sessions, 8);
    assert_eq!(done.by_group["auto"].succeeded, 6);
    assert_eq!(done.by_group["auto"].failed, 2);
    assert_eq!(done.by_group["auto"].bytes_up, payload_total);
    assert_eq!(done.by_group["auto"].bytes_down, payload_total);
    for node in ["alpha", "beta"] {
        let entry = &done.by_node[node];
        assert_eq!(entry.sessions, 3);
        assert_eq!(entry.succeeded, 3);
        assert_eq!(entry.failed, 0);
        assert_eq!(entry.unsupported, 0);
        assert_eq!(entry.cancelled, 0);
        assert_eq!(entry.bytes_up, entry.bytes_down);
        assert!(entry.bytes_up > 0);
    }
    assert_eq!(
        done.by_node["alpha"].bytes_up + done.by_node["beta"].bytes_up,
        payload_total
    );
    assert_eq!(done.by_protocol["http"].sessions, 6);
    assert_eq!(done.by_protocol["http"].succeeded, 6);
    assert_eq!(done.by_protocol["http"].bytes_up, payload_total);
    assert_eq!(done.by_protocol.len(), 1);
    assert_eq!(echo.hits.load(Ordering::SeqCst), 6);
    assert_eq!(engine.stats(), done);
    let _ = engine.explain("example.test", 443).unwrap();
    assert_eq!(engine.stats(), done);
    stop_engine(&engine).await;
    drop(echo);
    drop(health);
    drop(alpha);
    drop(beta);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn url_test_routes_to_lowest_measured_latency_and_switches_after_new_round() {
    let echo = spawn_echo().await;
    let health = spawn_http_target(TargetMode::Ok).await;
    let fast = spawn_http_named(false, 20, None).await;
    let slow = spawn_http_named(false, 500, None).await;
    let health_url = format!("http://127.0.0.1:{}/health", health.addr.port());
    let proxies = format!(
        "{}{}",
        http_node("slow-first", slow.addr.port(), ""),
        http_node("fast-second", fast.addr.port(), "")
    );
    let groups = automatic_group(
        "auto",
        "url-test",
        "slow-first, fast-second",
        &health_url,
        2,
        2,
        false,
    );
    let source = yaml_config(&proxies, &groups, "  - MATCH,auto\n");
    let (engine, proxy) = started(&source, None).await;
    let first = wait_health(&engine, "url-test initial measurements", |h| {
        h.generation == 1
            && h.groups["auto"].completed_rounds >= 1
            && h.groups["auto"].nodes["fast-second"].alive
            && h.groups["auto"].nodes["slow-first"].alive
    })
    .await;
    let fast_ms = first.groups["auto"].nodes["fast-second"]
        .latency_ms
        .unwrap();
    let slow_ms = first.groups["auto"].nodes["slow-first"].latency_ms.unwrap();
    assert!(fast_ms < slow_ms, "expected measured {fast_ms} < {slow_ms}");
    assert!(
        slow_ms >= 500,
        "slow synthetic proxy delay not measured: {slow_ms}"
    );
    let initial = engine.explain("example.test", 80).unwrap();
    assert_eq!(initial["executable"], true);
    assert_eq!(initial["node"], "fast-second");
    assert_eq!(initial["plan"]["planned_node"], "fast-second");

    let mut first_tunnel = http_connect(proxy, &echo.addr.to_string()).await;
    assert!(first_tunnel.1.starts_with(b"HTTP/1.1 200 "));
    let first_payload = b"url-test-initial-fast-member";
    timeout(IO, first_tunnel.0.write_all(first_payload))
        .await
        .unwrap()
        .unwrap();
    let mut first_echo = vec![0u8; first_payload.len()];
    read_exact_timed(&mut first_tunnel.0, &mut first_echo).await;
    assert_eq!(first_echo, first_payload);
    let _ = first_tunnel.0.shutdown().await;
    drop(first_tunnel);
    let after_first = wait_stats(&engine, "url-test first route", |s| s.legacy.proxied == 1).await;
    assert_eq!(after_first.by_node["fast-second"].sessions, 1);
    assert!(!after_first.by_node.contains_key("slow-first"));
    assert_eq!(after_first.legacy.direct, 0);

    // Reverse the real network delays through the same synthetic proxies.
    slow.delay_ms.store(0, Ordering::SeqCst);
    fast.delay_ms.store(700, Ordering::SeqCst);
    let switched = wait_health(&engine, "url-test switched measurements", |h| {
        let group = &h.groups["auto"];
        let a = &group.nodes["slow-first"];
        let b = &group.nodes["fast-second"];
        group.completed_rounds >= 2
            && a.attempts >= 2
            && b.attempts >= 2
            && a.alive
            && b.alive
            && a.latency_ms.unwrap() < b.latency_ms.unwrap()
    })
    .await;
    let now_slow = switched.groups["auto"].nodes["fast-second"]
        .latency_ms
        .unwrap();
    let now_fast = switched.groups["auto"].nodes["slow-first"]
        .latency_ms
        .unwrap();
    assert!(now_fast < now_slow, "expected {now_fast} < {now_slow}");
    assert!(
        now_slow >= 700,
        "new fast-second delay not measured: {now_slow}"
    );
    let next = engine.explain("example.test", 80).unwrap();
    assert_eq!(next["executable"], true);
    assert_eq!(next["node"], "slow-first");
    assert_eq!(next["plan"]["planned_node"], "slow-first");

    let mut second_tunnel = http_connect(proxy, &echo.addr.to_string()).await;
    assert!(second_tunnel.1.starts_with(b"HTTP/1.1 200 "));
    let second_payload = b"url-test-second-round-other-member";
    timeout(IO, second_tunnel.0.write_all(second_payload))
        .await
        .unwrap()
        .unwrap();
    let mut second_echo = vec![0u8; second_payload.len()];
    read_exact_timed(&mut second_tunnel.0, &mut second_echo).await;
    assert_eq!(second_echo, second_payload);
    let _ = second_tunnel.0.shutdown().await;
    drop(second_tunnel);
    let done = wait_stats(&engine, "url-test second route", |s| s.legacy.proxied == 2).await;
    assert_eq!(done.by_node["slow-first"].sessions, 1);
    assert_eq!(done.by_node["fast-second"].sessions, 1);
    assert_eq!(
        done.by_node["slow-first"].bytes_up,
        second_payload.len() as u64
    );
    assert_eq!(
        done.by_node["fast-second"].bytes_up,
        first_payload.len() as u64
    );
    assert_eq!(
        done.legacy.bytes_up,
        (first_payload.len() + second_payload.len()) as u64
    );
    assert_eq!(done.legacy.bytes_down, done.legacy.bytes_up);
    assert_eq!(done.legacy.direct, 0);
    assert_eq!(done.legacy.failed, 0);
    assert_eq!(done.by_protocol["http"].sessions, 2);
    stop_engine(&engine).await;
    drop(echo);
    drop(health);
    drop(fast);
    drop(slow);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fallback_moves_to_first_alive_member_and_recovers_after_first_repairs() {
    let echo = spawn_echo().await;
    let health = spawn_http_target(TargetMode::Ok).await;
    let first = spawn_http_named(false, 0, None).await;
    let second = spawn_http_named(false, 0, None).await;
    first.mode.store(HTTP_REJECT_502, Ordering::SeqCst);
    let health_url = format!("http://127.0.0.1:{}/health", health.addr.port());
    let proxies = format!(
        "{}{}",
        http_node("first", first.addr.port(), ""),
        http_node("second", second.addr.port(), "")
    );
    let groups = automatic_group(
        "auto",
        "fallback",
        "first, second",
        &health_url,
        1,
        1,
        false,
    );
    let source = yaml_config(&proxies, &groups, "  - MATCH,auto\n");
    let (engine, proxy) = started(&source, None).await;
    let degraded = wait_health(&engine, "fallback first round", |h| {
        let group = &h.groups["auto"];
        group.completed_rounds >= 1
            && group.nodes["first"].attempts >= 1
            && !group.nodes["first"].alive
            && group.nodes["first"].latency_ms.is_none()
            && group.nodes["second"].alive
    })
    .await;
    assert!(!degraded.groups["auto"].nodes["first"].outcome.is_empty());
    assert_ne!(degraded.groups["auto"].nodes["first"].outcome, "HEALTH_OK");
    let degraded_plan = engine.explain("example.test", 80).unwrap();
    assert_eq!(degraded_plan["executable"], true);
    assert_eq!(degraded_plan["node"], "second");
    assert_eq!(degraded_plan["plan"]["planned_node"], "second");

    let first_payload = b"fallback-uses-live-second";
    let (mut tunnel, head) = http_connect(proxy, &echo.addr.to_string()).await;
    assert!(head.starts_with(b"HTTP/1.1 200 "));
    timeout(IO, tunnel.write_all(first_payload))
        .await
        .unwrap()
        .unwrap();
    let mut echoed = vec![0u8; first_payload.len()];
    read_exact_timed(&mut tunnel, &mut echoed).await;
    assert_eq!(echoed, first_payload);
    let _ = tunnel.shutdown().await;
    drop(tunnel);
    let one = wait_stats(&engine, "fallback routed via second", |s| {
        s.legacy.proxied == 1
    })
    .await;
    assert_eq!(one.by_node["second"].sessions, 1);
    assert!(!one.by_node.contains_key("first"));
    assert_eq!(one.legacy.direct, 0);
    assert_eq!(one.by_group["auto"].failed, 0);

    // Repair the first proxy. It becomes preferred again only after another
    // real health round observes it alive.
    first.mode.store(HTTP_FORWARD, Ordering::SeqCst);
    let recovered = wait_health(&engine, "fallback first recovers", |h| {
        let group = &h.groups["auto"];
        group.completed_rounds >= 2
            && group.nodes["first"].alive
            && group.nodes["second"].alive
            && group.nodes["first"].attempts >= 2
            && group.nodes["first"].latency_ms.is_some()
    })
    .await;
    assert_eq!(recovered.groups["auto"].nodes["first"].outcome, "HEALTH_OK");
    let recovered_plan = engine.explain("example.test", 80).unwrap();
    assert_eq!(recovered_plan["executable"], true);
    assert_eq!(recovered_plan["node"], "first");
    let second_payload = b"fallback-first-recovered";
    let (mut tunnel, head) = http_connect(proxy, &echo.addr.to_string()).await;
    assert!(head.starts_with(b"HTTP/1.1 200 "));
    timeout(IO, tunnel.write_all(second_payload))
        .await
        .unwrap()
        .unwrap();
    let mut echoed = vec![0u8; second_payload.len()];
    read_exact_timed(&mut tunnel, &mut echoed).await;
    assert_eq!(echoed, second_payload);
    let _ = tunnel.shutdown().await;
    drop(tunnel);
    let two = wait_stats(&engine, "fallback routed via recovered first", |s| {
        s.legacy.proxied == 2
    })
    .await;
    assert_eq!(two.by_node["first"].sessions, 1);
    assert_eq!(two.by_node["second"].sessions, 1);
    assert_eq!(two.by_node["first"].bytes_up, second_payload.len() as u64);
    assert_eq!(two.by_node["second"].bytes_up, first_payload.len() as u64);
    assert_eq!(two.legacy.direct, 0);
    assert!(first.responses.load(Ordering::SeqCst) >= 1);
    stop_engine(&engine).await;
    drop(echo);
    drop(health);
    drop(first);
    drop(second);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn https_health_probe_enforces_strict_tls_hostname_and_never_falls_back_to_direct() {
    let echo = spawn_echo().await;
    let https = spawn_https_target().await;
    let named = spawn_http_named(false, 0, None).await;
    let proxies = http_node("tunnel-http", named.addr.port(), "");
    let rules = "  - MATCH,auto\n";

    // Positive: custom test CA, localhost certificate and real TLS termination
    // at the synthetic health target behind the named CONNECT upstream.
    let good_url = format!("https://localhost:{}/health", https.addr.port());
    let groups = automatic_group("auto", "url-test", "tunnel-http", &good_url, 2, 2, false);
    let source = yaml_config(&proxies, &groups, rules);
    let (trusted, proxy) = started(&source, Some(custom_trust())).await;
    let alive = wait_health(&trusted, "trusted HTTPS probe", |h| {
        h.generation == 1
            && h.groups["auto"].completed_rounds >= 1
            && h.groups["auto"].nodes["tunnel-http"].alive
            && h.groups["auto"].nodes["tunnel-http"].attempts >= 1
    })
    .await;
    assert_eq!(
        alive.groups["auto"].nodes["tunnel-http"].outcome,
        "HEALTH_OK"
    );
    assert!(alive.groups["auto"].nodes["tunnel-http"]
        .latency_ms
        .is_some());
    let good_requests = https.requests.load(Ordering::SeqCst);
    assert!(good_requests >= 1);
    let plan = trusted.explain("example.test", 443).unwrap();
    assert_eq!(plan["executable"], true);
    assert_eq!(plan["node"], "tunnel-http");
    let payload = b"https-health-positive-client-payload";
    let (mut tunnel, head) = http_connect(proxy, &echo.addr.to_string()).await;
    assert!(head.starts_with(b"HTTP/1.1 200 "));
    timeout(IO, tunnel.write_all(payload))
        .await
        .unwrap()
        .unwrap();
    let mut echoed = vec![0u8; payload.len()];
    read_exact_timed(&mut tunnel, &mut echoed).await;
    assert_eq!(echoed, payload);
    let _ = tunnel.shutdown().await;
    drop(tunnel);
    let good = wait_stats(&trusted, "trusted HTTPS automatic route", |s| {
        s.legacy.proxied == 1
    })
    .await;
    assert_eq!(good.by_node["tunnel-http"].sessions, 1);
    assert_eq!(good.by_node["tunnel-http"].bytes_up, payload.len() as u64);
    assert_eq!(good.legacy.direct, 0);
    assert_eq!(good.legacy.failed, 0);
    stop_engine(&trusted).await;

    // Negative: default public roots must reject the synthetic certificate;
    // the resulting dead observation never authorizes DIRECT or named dial.
    let (untrusted, proxy) = started(&source, None).await;
    let rejected = wait_health(&untrusted, "untrusted HTTPS probe rejected", |h| {
        h.generation == 1
            && h.groups["auto"].completed_rounds >= 1
            && h.groups["auto"].nodes["tunnel-http"].attempts >= 1
    })
    .await;
    let bad = &rejected.groups["auto"].nodes["tunnel-http"];
    assert!(!bad.alive);
    assert_eq!(bad.latency_ms, None);
    assert_eq!(bad.outcome, "HEALTH_TLS_HANDSHAKE_FAILED");
    assert_eq!(https.requests.load(Ordering::SeqCst), good_requests);
    let denied = untrusted.explain("example.test", 443).unwrap();
    assert_eq!(denied["executable"], false);
    assert_eq!(denied["reason"], "NO_AVAILABLE_PROXY");
    let (mut failed, head) = http_connect(proxy, &echo.addr.to_string()).await;
    assert!(head.starts_with(b"HTTP/1.1 502 "));
    let _ = failed.shutdown().await;
    drop(failed);
    let denied_stats = wait_stats(&untrusted, "HTTPS fail closed", |s| s.legacy.failed == 1).await;
    assert_eq!(denied_stats.legacy.accepted, 1);
    assert_eq!(denied_stats.legacy.proxied, 0);
    assert_eq!(denied_stats.legacy.direct, 0);
    assert_eq!(denied_stats.legacy.named_failed, 0);
    assert_eq!(denied_stats.by_group["auto"].failed, 1);
    assert!(denied_stats.by_node.is_empty());
    assert_eq!(echo.hits.load(Ordering::SeqCst), 1);
    stop_engine(&untrusted).await;

    // Negative: the custom CA is trusted, but an IP-literal URL does not
    // match the localhost certificate name. Strict hostname verification
    // must fail before any HTTP request bytes are sent.
    let wrong_host_url = format!("https://127.0.0.1:{}/health", https.addr.port());
    let groups = automatic_group(
        "auto",
        "url-test",
        "tunnel-http",
        &wrong_host_url,
        2,
        2,
        false,
    );
    let wrong_source = yaml_config(&proxies, &groups, rules);
    let (wrong_name, _) = started(&wrong_source, Some(custom_trust())).await;
    let wrong = wait_health(&wrong_name, "wrong-hostname HTTPS probe rejected", |h| {
        h.generation == 1
            && h.groups["auto"].completed_rounds >= 1
            && h.groups["auto"].nodes["tunnel-http"].attempts >= 1
    })
    .await;
    let wrong_node = &wrong.groups["auto"].nodes["tunnel-http"];
    assert!(!wrong_node.alive);
    assert_eq!(wrong_node.latency_ms, None);
    assert_eq!(wrong_node.outcome, "HEALTH_TLS_HANDSHAKE_FAILED");
    assert_eq!(https.requests.load(Ordering::SeqCst), good_requests);
    let wrong_plan = wrong_name.explain("example.test", 443).unwrap();
    assert_eq!(wrong_plan["executable"], false);
    assert_eq!(wrong_plan["reason"], "NO_AVAILABLE_PROXY");
    assert_eq!(wrong_name.stats().legacy.accepted, 0);
    stop_engine(&wrong_name).await;
    drop(echo);
    drop(https);
    drop(named);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn automatic_groups_probe_and_forward_over_tls_http_and_socks5_named_upstreams() {
    let echo = spawn_echo().await;
    let health = spawn_http_target(TargetMode::Ok).await;
    let tls_proxy = spawn_http_named(true, 0, None).await;
    let socks_proxy = spawn_socks_named().await;
    let health_url = format!("http://127.0.0.1:{}/health", health.addr.port());
    let proxies = format!(
        "  - {{name: https-up, type: http, server: 127.0.0.1, port: {}, tls: true, sni: localhost, alpn: [http/1.1]}}\n  - {{name: socks-up, type: socks5, server: 127.0.0.1, port: {}}}\n",
        tls_proxy.addr.port(),
        socks_proxy.addr.port()
    );
    let groups = format!(
        "{}{}",
        automatic_group(
            "https-auto",
            "url-test",
            "https-up",
            &health_url,
            2,
            2,
            false
        ),
        automatic_group(
            "socks-auto",
            "url-test",
            "socks-up",
            &health_url,
            2,
            2,
            false
        )
    );
    let rules = "  - DOMAIN,socks.test,socks-auto\n  - MATCH,https-auto\n";
    let source = yaml_config(&proxies, &groups, rules);
    let (engine, proxy) = started(&source, Some(custom_trust())).await;
    let observed = wait_health(&engine, "TLS and SOCKS named upstream probes", |h| {
        h.generation == 1
            && h.groups["https-auto"].completed_rounds >= 1
            && h.groups["socks-auto"].completed_rounds >= 1
            && h.groups["https-auto"].nodes["https-up"].alive
            && h.groups["socks-auto"].nodes["socks-up"].alive
    })
    .await;
    assert_eq!(
        observed.groups["https-auto"].nodes["https-up"].outcome,
        "HEALTH_OK"
    );
    assert_eq!(
        observed.groups["socks-auto"].nodes["socks-up"].outcome,
        "HEALTH_OK"
    );
    assert!(health.requests.load(Ordering::SeqCst) >= 2);
    assert!(tls_proxy.responses.load(Ordering::SeqCst) >= 1);
    assert!(socks_proxy.hits.load(Ordering::SeqCst) >= 1);
    let https_plan = engine.explain("example.test", 80).unwrap();
    assert_eq!(https_plan["executable"], true);
    assert_eq!(https_plan["node"], "https-up");
    assert_eq!(https_plan["protocol"], "http");
    let socks_plan = engine.explain("socks.test", 80).unwrap();
    assert_eq!(socks_plan["executable"], true);
    assert_eq!(socks_plan["node"], "socks-up");
    assert_eq!(socks_plan["protocol"], "socks5");

    // HTTP CONNECT inbound, selected MATCH group, forwarded over a strict-TLS
    // HTTP CONNECT named upstream.
    let http_payload = b"automatic-group-over-tls-http-proxy";
    let (mut tunnel, head) = http_connect(proxy, &echo.addr.to_string()).await;
    assert!(head.starts_with(b"HTTP/1.1 200 "));
    timeout(IO, tunnel.write_all(http_payload))
        .await
        .unwrap()
        .unwrap();
    let mut echoed = vec![0u8; http_payload.len()];
    read_exact_timed(&mut tunnel, &mut echoed).await;
    assert_eq!(echoed, http_payload);
    let _ = tunnel.shutdown().await;
    drop(tunnel);
    let one = wait_stats(&engine, "automatic TLS named route", |s| {
        s.legacy.proxied == 1
    })
    .await;
    assert_eq!(one.by_node["https-up"].sessions, 1);
    assert_eq!(one.by_node["https-up"].bytes_up, http_payload.len() as u64);
    assert_eq!(one.by_group["https-auto"].sessions, 1);
    assert!(!one.by_node.contains_key("socks-up"));
    assert_eq!(one.legacy.direct, 0);

    // SOCKS5 inbound, selected DOMAIN group, forwarded to a synthetic SOCKS5
    // named upstream. The domain is mapped only inside the local fixture.
    let socks_payload = b"automatic-group-over-socks5-proxy";
    let (mut tunnel, reply) = socks_connect(proxy, "socks.test", echo.addr.port()).await;
    assert_eq!(reply, [5, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    timeout(IO, tunnel.write_all(socks_payload))
        .await
        .unwrap()
        .unwrap();
    let mut echoed = vec![0u8; socks_payload.len()];
    read_exact_timed(&mut tunnel, &mut echoed).await;
    assert_eq!(echoed, socks_payload);
    let _ = tunnel.shutdown().await;
    drop(tunnel);
    let two = wait_stats(&engine, "automatic SOCKS5 named route", |s| {
        s.legacy.proxied == 2
    })
    .await;
    assert_eq!(two.by_node["socks-up"].sessions, 1);
    assert_eq!(two.by_node["socks-up"].bytes_up, socks_payload.len() as u64);
    assert_eq!(two.by_group["socks-auto"].sessions, 1);
    assert_eq!(two.by_protocol["http"].sessions, 1);
    assert_eq!(two.by_protocol["socks5"].sessions, 1);
    assert_eq!(two.by_node["https-up"].sessions, 1);
    let total = (http_payload.len() + socks_payload.len()) as u64;
    assert_eq!(two.legacy.accepted, 2);
    assert_eq!(two.legacy.bytes_up, total);
    assert_eq!(two.legacy.bytes_down, total);
    assert_eq!(two.legacy.direct, 0);
    assert_eq!(two.legacy.failed, 0);
    assert_eq!(echo.hits.load(Ordering::SeqCst), 2);
    stop_engine(&engine).await;
    drop(echo);
    drop(health);
    drop(tls_proxy);
    drop(socks_proxy);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn non_2xx_redirect_malformed_and_timed_out_health_responses_stay_dead() {
    let echo = spawn_echo().await;
    let status503 = spawn_http_target(TargetMode::Status503).await;
    let redirect = spawn_http_target(TargetMode::Redirect).await;
    let malformed = spawn_http_target(TargetMode::Malformed).await;
    let hanging = spawn_http_target(TargetMode::Hang).await;
    let proxy_server = spawn_http_named(false, 0, None).await;
    let proxies = http_node("via-upstream", proxy_server.addr.port(), "");
    let mut groups = String::new();
    let fixtures = [
        ("g503", "status", status503.addr.port()),
        ("g302", "redirect", redirect.addr.port()),
        ("gmalformed", "malformed", malformed.addr.port()),
        ("ghang", "hang", hanging.addr.port()),
    ];
    for (group, label, port) in fixtures {
        let url = format!("http://127.0.0.1:{port}/{label}?secret=SYNTHETIC_NEGATIVE_HEALTH_URL");
        groups.push_str(&automatic_group(
            group,
            "url-test",
            "via-upstream",
            &url,
            1,
            1,
            false,
        ));
    }
    let source = yaml_config(&proxies, &groups, "  - MATCH,g503\n");
    let (engine, proxy) = started(&source, None).await;
    let snapshot = wait_health(
        &engine,
        "negative health responses complete first round",
        |h| {
            h.generation == 1
                && fixtures
                    .iter()
                    .all(|(group, _, _)| h.groups[*group].completed_rounds >= 1)
        },
    )
    .await;
    let expected = [
        ("g503", "HEALTH_HTTP_NON_2XX"),
        ("g302", "HEALTH_HTTP_NON_2XX"),
        ("gmalformed", "HEALTH_INVALID_RESPONSE"),
        ("ghang", "HEALTH_TIMEOUT"),
    ];
    for (group, outcome) in expected {
        let node = &snapshot.groups[group].nodes["via-upstream"];
        assert_eq!(node.outcome, outcome, "group {group}");
        assert!(!node.alive, "group {group}");
        assert_eq!(node.latency_ms, None, "group {group}");
        assert!(node.attempts >= 1, "group {group}");
    }
    assert!(hanging.requests.load(Ordering::SeqCst) >= 1);
    assert!(status503.requests.load(Ordering::SeqCst) >= 1);
    assert!(redirect.requests.load(Ordering::SeqCst) >= 1);
    assert!(malformed.requests.load(Ordering::SeqCst) >= 1);
    wait_at_least(
        &hanging.hang_closed,
        1,
        "timed-out probe closed upstream socket",
    )
    .await;
    let text = serde_json::to_string(&snapshot).unwrap();
    assert!(!text.contains("SYNTHETIC_NEGATIVE_HEALTH_URL"));
    assert!(!text.contains("/hang"));
    let plan = engine.explain("example.test", 80).unwrap();
    assert_eq!(plan["executable"], false);
    assert_eq!(plan["reason"], "NO_AVAILABLE_PROXY");
    let (mut failed, head) = http_connect(proxy, &echo.addr.to_string()).await;
    assert!(head.starts_with(b"HTTP/1.1 502 "));
    let _ = failed.shutdown().await;
    drop(failed);
    let stats = wait_stats(&engine, "negative health group refuses traffic", |s| {
        s.legacy.failed == 1
    })
    .await;
    assert_eq!(stats.legacy.accepted, 1);
    assert_eq!(stats.legacy.proxied, 0);
    assert_eq!(stats.legacy.direct, 0);
    assert_eq!(stats.legacy.named_failed, 0);
    assert_eq!(stats.legacy.bytes_up, 0);
    assert_eq!(stats.legacy.bytes_down, 0);
    assert_eq!(stats.by_group["g503"].failed, 1);
    assert!(stats.by_node.is_empty());
    assert_eq!(echo.hits.load(Ordering::SeqCst), 0);
    stop_engine(&engine).await;
    drop(echo);
    drop(status503);
    drop(redirect);
    drop(malformed);
    drop(hanging);
    drop(proxy_server);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reload_swaps_automatic_generation_pins_old_sessions_and_failed_reloads_keep_observation() {
    let echo = spawn_echo().await;
    let health = spawn_http_target(TargetMode::Ok).await;
    let old_proxy = spawn_http_named(false, 0, None).await;
    let new_proxy = spawn_http_named(false, 0, None).await;
    let health_url = format!("http://127.0.0.1:{}/health", health.addr.port());
    let old_groups = automatic_group("auto", "url-test", "n-old", &health_url, 2, 1, false);
    let old_source = yaml_config(
        &http_node("n-old", old_proxy.addr.port(), ""),
        &old_groups,
        "  - MATCH,auto\n",
    );
    let new_groups = automatic_group("auto", "url-test", "n-new", &health_url, 2, 1, false);
    let new_source = yaml_config(
        &http_node("n-new", new_proxy.addr.port(), ""),
        &new_groups,
        "  - MATCH,auto\n",
    );
    let (engine, proxy) = started(&old_source, None).await;
    wait_health(&engine, "generation one observed", |h| {
        h.generation == 1
            && h.groups["auto"].completed_rounds >= 1
            && h.groups["auto"].nodes["n-old"].alive
    })
    .await;

    // An established tunnel and an idle accepted connection both belong to
    // generation one before publication of generation two.
    let (mut established, head) = http_connect(proxy, &echo.addr.to_string()).await;
    assert!(head.starts_with(b"HTTP/1.1 200 "));
    let pre = b"established-before-reload";
    timeout(IO, established.write_all(pre))
        .await
        .unwrap()
        .unwrap();
    let mut echoed = vec![0u8; pre.len()];
    read_exact_timed(&mut established, &mut echoed).await;
    assert_eq!(echoed, pre);
    let mut idle = timeout(IO, TcpStream::connect(proxy))
        .await
        .unwrap()
        .unwrap();
    wait_any_stats(&engine, "two generation-one sessions accepted", |s| {
        s.legacy.accepted == 2 && s.legacy.active == 2
    })
    .await;

    let receipt = engine
        .reload_config(&new_source)
        .expect("valid replacement");
    assert_eq!(receipt.previous_generation, 1);
    assert_eq!(receipt.generation, 2);
    assert_eq!(engine.config_generation(), 2);
    assert_eq!(engine.status().generation, 2);
    let fresh = engine.health();
    assert_eq!(fresh.generation, 2);
    assert!(fresh.groups["auto"].nodes.contains_key("n-new"));
    assert!(!fresh.groups["auto"].nodes.contains_key("n-old"));
    wait_at_least(&new_proxy.hits, 1, "new generation probes new upstream").await;
    wait_health(&engine, "generation two observed", |h| {
        h.generation == 2
            && h.groups["auto"].completed_rounds >= 1
            && h.groups["auto"].nodes["n-new"].alive
    })
    .await;

    // The already established tunnel pinned generation one and its old node.
    let post = b"established-after-reload-still-old";
    timeout(IO, established.write_all(post))
        .await
        .unwrap()
        .unwrap();
    let mut echoed = vec![0u8; post.len()];
    read_exact_timed(&mut established, &mut echoed).await;
    assert_eq!(echoed, post);
    let _ = established.shutdown().await;
    drop(established);
    let pinned = wait_any_stats(&engine, "established old session retained old node", |s| {
        s.legacy.proxied == 1 && s.legacy.active == 1
    })
    .await;
    assert_eq!(pinned.by_node["n-old"].sessions, 1);
    assert_eq!(
        pinned.by_node["n-old"].bytes_up,
        (pre.len() + post.len()) as u64
    );
    assert!(!pinned.by_node.contains_key("n-new"));

    // A new accepted session routes through the new generation's member.
    let new_payload = b"new-session-on-new-generation";
    let (mut tunnel, head) = http_connect(proxy, &echo.addr.to_string()).await;
    assert!(head.starts_with(b"HTTP/1.1 200 "));
    timeout(IO, tunnel.write_all(new_payload))
        .await
        .unwrap()
        .unwrap();
    let mut echoed = vec![0u8; new_payload.len()];
    read_exact_timed(&mut tunnel, &mut echoed).await;
    assert_eq!(echoed, new_payload);
    let _ = tunnel.shutdown().await;
    drop(tunnel);
    let fresh_done = wait_any_stats(&engine, "new session used new node", |s| {
        s.legacy.proxied == 2 && s.legacy.active == 1
    })
    .await;
    assert_eq!(fresh_done.by_node["n-new"].sessions, 1);
    assert_eq!(
        fresh_done.by_node["n-new"].bytes_up,
        new_payload.len() as u64
    );
    assert_eq!(fresh_done.by_node["n-old"].sessions, 1);

    // The connection accepted under generation one but silent until after the
    // reload still resolves with the pinned old snapshot's last observation.
    let authority = echo.addr.to_string();
    let request = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n");
    timeout(IO, idle.write_all(request.as_bytes()))
        .await
        .unwrap()
        .unwrap();
    let idle_head = timeout(IO, read_head_io(&mut idle))
        .await
        .unwrap()
        .expect("pinned idle session reply head");
    assert!(
        idle_head.starts_with(b"HTTP/1.1 200 "),
        "pinned old session was not routed by its old snapshot: {:?}",
        String::from_utf8_lossy(&idle_head)
    );
    let pinned_payload = b"pinned-unrouted-session-uses-old-generation";
    timeout(IO, idle.write_all(pinned_payload))
        .await
        .unwrap()
        .unwrap();
    let mut echoed = vec![0u8; pinned_payload.len()];
    read_exact_timed(&mut idle, &mut echoed).await;
    assert_eq!(echoed, pinned_payload);
    let _ = idle.shutdown().await;
    drop(idle);
    let all = wait_stats(&engine, "all reload sessions settled", |s| {
        s.legacy.proxied == 3
    })
    .await;
    assert_eq!(all.legacy.accepted, 3);
    assert_eq!(all.legacy.direct, 0);
    assert_eq!(all.by_node["n-old"].sessions, 2);
    assert_eq!(all.by_node["n-new"].sessions, 1);
    let old_total = (pre.len() + post.len() + pinned_payload.len()) as u64;
    assert_eq!(all.by_node["n-old"].bytes_up, old_total);
    assert_eq!(all.by_node["n-new"].bytes_up, new_payload.len() as u64);
    assert_eq!(all.by_group["auto"].sessions, 3);
    assert_eq!(all.by_group["auto"].succeeded, 3);
    assert_eq!(all.legacy.bytes_up, old_total + new_payload.len() as u64);

    // Rejected reload candidates do not disturb published routing or the
    // still-running generation-two health probes.
    let before_failed = wait_health(&engine, "generation two observation before failures", |h| {
        h.generation == 2
            && h.groups["auto"].completed_rounds >= 1
            && h.groups["auto"].nodes["n-new"].alive
    })
    .await;
    let rounds_before = before_failed.groups["auto"].completed_rounds;
    let lazy_candidate = new_source.replace("lazy: false", "lazy: true");
    assert_ne!(lazy_candidate, new_source);
    let error = engine
        .reload_config(&lazy_candidate)
        .expect_err("lazy candidate rejected");
    assert_eq!(error.code, "RELOAD_INVALID_CONFIG");
    assert!(
        error.message.contains("GROUP_HEALTH_LAZY_UNSUPPORTED"),
        "{}",
        error.message
    );
    assert_eq!(engine.config_generation(), 2);
    let immutable_candidate = new_source.replace("mixed-port: 0", "mixed-port: 1080");
    let error = engine
        .reload_config(&immutable_candidate)
        .expect_err("immutable candidate rejected");
    assert_eq!(error.code, "RELOAD_IMMUTABLE_FIELD");
    assert_eq!(engine.config_generation(), 2);
    assert_eq!(engine.status().state, "running");
    assert_eq!(engine.status().generation, 2);
    let after_failed = engine.health();
    assert_eq!(after_failed.generation, 2);
    assert!(after_failed.groups["auto"].nodes.contains_key("n-new"));
    assert!(!after_failed.groups["auto"].nodes.contains_key("n-old"));
    assert!(after_failed.groups["auto"].nodes["n-new"].alive);
    assert!(
        after_failed.groups["auto"].nodes["n-new"].attempts
            >= before_failed.groups["auto"].nodes["n-new"].attempts
    );
    wait_health(
        &engine,
        "active generation health kept probing after failed reloads",
        |h| {
            h.generation == 2
                && h.groups["auto"].nodes["n-new"].alive
                && h.groups["auto"].nodes["n-new"].attempts
                    > before_failed.groups["auto"].nodes["n-new"].attempts
                && h.groups["auto"].completed_rounds > rounds_before
        },
    )
    .await;
    let still = engine.explain("example.test", 80).unwrap();
    assert_eq!(still["executable"], true);
    assert_eq!(still["node"], "n-new");
    stop_engine(&engine).await;
    drop(echo);
    drop(health);
    drop(old_proxy);
    drop(new_proxy);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reload_cancels_old_generation_probes_and_late_results_cannot_commit() {
    let echo = spawn_echo().await;
    let health = spawn_http_target(TargetMode::Ok).await;
    let gate = Arc::new(Gate::new());
    let old_proxy = spawn_http_named(false, 0, Some(gate.clone())).await;
    let new_proxy = spawn_http_named(false, 0, None).await;
    let health_url = format!("http://127.0.0.1:{}/health", health.addr.port());
    let old_groups = automatic_group("auto", "url-test", "n-old", &health_url, 30, 30, false);
    let old_source = yaml_config(
        &http_node("n-old", old_proxy.addr.port(), ""),
        &old_groups,
        "  - MATCH,auto\n",
    );
    let new_groups = automatic_group("auto", "url-test", "n-new", &health_url, 30, 30, false);
    let new_source = yaml_config(
        &http_node("n-new", new_proxy.addr.port(), ""),
        &new_groups,
        "  - MATCH,auto\n",
    );
    let (engine, proxy) = started(&old_source, None).await;
    wait_at_least(&old_proxy.hits, 1, "blocked old generation probe").await;
    assert_eq!(old_proxy.released.load(Ordering::SeqCst), 0);
    let before = engine.health();
    assert_eq!(before.generation, 1);
    assert_eq!(before.groups["auto"].completed_rounds, 0);
    let mut old_idle = timeout(IO, TcpStream::connect(proxy))
        .await
        .unwrap()
        .unwrap();
    wait_any_stats(&engine, "old generation idle accepted", |s| {
        s.legacy.accepted == 1 && s.legacy.active == 1
    })
    .await;

    let receipt = engine
        .reload_config(&new_source)
        .expect("valid replacement");
    assert_eq!(receipt.generation, 2);
    wait_at_least(&new_proxy.hits, 1, "new generation probe started").await;
    wait_health(&engine, "new generation healthy", |h| {
        h.generation == 2 && h.groups["auto"].nodes["n-new"].alive
    })
    .await;

    // Let the retired generation's blocked synthetic peer continue. The old
    // probe task must already be cancelled, and any late outcome must not be
    // committed to the old snapshot nor appear in the new generation.
    gate.open();
    wait_at_least(
        &old_proxy.released,
        1,
        "retired peer observes released gate",
    )
    .await;
    sleep(Duration::from_millis(200)).await;
    let authority = echo.addr.to_string();
    let request = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n");
    timeout(IO, old_idle.write_all(request.as_bytes()))
        .await
        .unwrap()
        .unwrap();
    let head = timeout(IO, read_head_io(&mut old_idle))
        .await
        .unwrap()
        .expect("old pinned session closed response");
    assert!(
        head.starts_with(b"HTTP/1.1 502 "),
        "late retired-generation observation changed pinned routing: {:?}",
        String::from_utf8_lossy(&head)
    );
    let _ = old_idle.shutdown().await;
    drop(old_idle);
    let refused = wait_stats(&engine, "old pinned gen fails closed after reload", |s| {
        s.legacy.failed == 1
    })
    .await;
    assert_eq!(refused.legacy.accepted, 1);
    assert_eq!(refused.legacy.proxied, 0);
    assert_eq!(refused.legacy.direct, 0);
    assert_eq!(refused.legacy.named_failed, 0);
    assert_eq!(refused.by_group["auto"].failed, 1);
    assert!(refused.by_node.is_empty());
    assert_eq!(echo.hits.load(Ordering::SeqCst), 0);
    let after = engine.health();
    assert_eq!(after.generation, 2);
    assert!(after.groups["auto"].nodes.contains_key("n-new"));
    assert!(!after.groups["auto"].nodes.contains_key("n-old"));
    assert!(after.groups["auto"].nodes["n-new"].alive);
    let explained = engine.explain("example.test", 80).unwrap();
    assert_eq!(explained["executable"], true);
    assert_eq!(explained["node"], "n-new");
    stop_engine(&engine).await;
    drop(echo);
    drop(health);
    drop(old_proxy);
    drop(new_proxy);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stop_cancels_hung_probe_promptly_and_restart_starts_with_unobserved_health() {
    let health = spawn_http_target(TargetMode::Ok).await;
    let proxy_server = spawn_http_named(false, 0, None).await;
    let health_url = format!("http://127.0.0.1:{}/health", health.addr.port());
    let groups = automatic_group("auto", "url-test", "n", &health_url, 30, 30, false);
    let source = yaml_config(
        &http_node("n", proxy_server.addr.port(), ""),
        &groups,
        "  - MATCH,auto\n",
    );
    let (engine, _) = started(&source, None).await;
    wait_health(&engine, "successful round before stop", |h| {
        h.generation == 1
            && h.groups["auto"].completed_rounds >= 1
            && h.groups["auto"].nodes["n"].alive
    })
    .await;
    assert_eq!(engine.health().groups["auto"].nodes["n"].attempts, 1);
    assert_eq!(engine.stats().legacy.accepted, 0);
    stop_engine(&engine).await;
    let hits_stopped = proxy_server.hits.load(Ordering::SeqCst);
    sleep(Duration::from_millis(100)).await;
    assert_eq!(proxy_server.hits.load(Ordering::SeqCst), hits_stopped);
    let old = engine.health();
    assert_eq!(old.generation, 1);
    assert!(old.groups["auto"].nodes["n"].alive);
    assert_eq!(old.groups["auto"].nodes["n"].attempts, 1);
    assert_eq!(old.groups["auto"].completed_rounds, 1);

    // A fresh run starts with no observed health even though the published
    // configuration and generation number are unchanged. Hang its real probe.
    health.set_mode(TargetMode::Hang);
    let requests_before_restart = health.requests.load(Ordering::SeqCst);
    let closed_before_restart = health.hang_closed.load(Ordering::SeqCst);
    let status = timeout(IO, engine.start())
        .await
        .expect("restart timeout")
        .expect("restart failed");
    assert_eq!(status.state, "running");
    assert_eq!(status.generation, 1);
    wait_at_least(&proxy_server.hits, hits_stopped + 1, "restart probe dialed").await;
    wait_at_least(
        &health.requests,
        requests_before_restart + 1,
        "restart probe reached hanging target",
    )
    .await;
    let fresh = engine.health();
    assert_eq!(fresh.generation, 1);
    assert_eq!(fresh.groups["auto"].completed_rounds, 0);
    let node = &fresh.groups["auto"].nodes["n"];
    assert!(!node.alive);
    assert_eq!(node.latency_ms, None);
    assert_eq!(node.outcome, "NOT_YET_PROBED");
    assert_eq!(node.attempts, 0);
    assert_eq!(engine.stats().legacy.accepted, 0);

    // Stop must promptly abort the blocked health probe (well before its
    // 30-second timeout/interval) and never commit a terminal timeout after.
    let hits_before_stop = proxy_server.hits.load(Ordering::SeqCst);
    stop_engine(&engine).await;
    wait_at_least(
        &health.hang_closed,
        closed_before_restart + 1,
        "stopped run probe socket closed by runtime",
    )
    .await;
    let stopped = engine.health();
    assert_eq!(stopped.generation, 1);
    assert_eq!(stopped.groups["auto"].completed_rounds, 0);
    let node = &stopped.groups["auto"].nodes["n"];
    assert!(!node.alive);
    assert_eq!(node.outcome, "NOT_YET_PROBED");
    assert_eq!(node.attempts, 0);
    assert_eq!(proxy_server.hits.load(Ordering::SeqCst), hits_before_stop);
    assert_eq!(engine.stats().legacy.accepted, 0);
    assert_eq!(engine.stats().legacy.cancelled, 0);
    drop(health);
    drop(proxy_server);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unsupported_automatic_group_requirements_are_rejected_before_bind_or_probe() {
    let named = spawn_http_named(false, 0, None).await;
    let target = spawn_http_target(TargetMode::Ok).await;
    let url = format!("http://{}/health", target.addr);
    let port = named.addr.port();
    let proxies = http_node("primary", port, "");
    let valid = automatic_group("auto", "url-test", "primary", &url, 30, 5, false);
    let uuid = "11111111-1111-4111-8111-111111111111";
    let nested = format!(
        "  - {{name: inner, type: select, proxies: [primary]}}\n{}",
        automatic_group("auto", "fallback", "inner", &url, 30, 5, false)
    );
    let unsupported_vmess = format!(
        "  - {{name: primary, type: vmess, server: 127.0.0.1, port: {port}, uuid: {uuid}, alterId: 0, cipher: auto}}\n"
    );
    let unsupported_vless = format!(
        "  - {{name: primary, type: vless, server: 127.0.0.1, port: {port}, uuid: {uuid}, flow: xtls-rprx-vision, tls: true}}\n"
    );
    let cases = [
        (
            "explicit lazy:true",
            proxies.clone(),
            valid.replace("lazy: false", "lazy: true"),
            "GROUP_HEALTH_LAZY_UNSUPPORTED",
        ),
        (
            "default lazy",
            proxies.clone(),
            valid.replace(", lazy: false", ""),
            "GROUP_HEALTH_LAZY_UNSUPPORTED",
        ),
        (
            "nonzero tolerance",
            proxies.clone(),
            valid.replace("tolerance: 0", "tolerance: 1"),
            "GROUP_HEALTH_TOLERANCE_UNSUPPORTED",
        ),
        (
            "nested member",
            proxies.clone(),
            nested,
            "GROUP_NESTING_UNSUPPORTED",
        ),
        (
            "unsupported VMess",
            unsupported_vmess,
            valid.clone(),
            "UNSUPPORTED_OUTBOUND_TYPE",
        ),
        (
            "unsupported VLESS Vision flow",
            unsupported_vless,
            valid,
            "VLESS_FLOW_UNSUPPORTED",
        ),
    ];
    for (label, proxies, groups, expected_code) in cases {
        let source = yaml_config(&proxies, &groups, "  - MATCH,auto\n");
        let config = parse_config(&source)
            .unwrap_or_else(|error| panic!("{label}: fixture rejected: {error:?}"));
        let engine = FullEngine::with_trust_anchors(config, custom_trust());
        let error = match timeout(IO, engine.start()).await {
            Ok(Ok(_)) => panic!("{label}: unsupported auto group unexpectedly started"),
            Ok(Err(error)) => error,
            Err(_) => panic!("{label}: start did not promptly reject candidate"),
        };
        assert_eq!(error.code, expected_code, "{label}: {}", error.message);
        let status = engine.status();
        assert_eq!(status.state, "stopped", "{label}");
        assert_eq!(status.mixed_address, None, "{label}");
        assert_eq!(status.generation, 1, "{label}");
        assert!(engine.health().groups.is_empty(), "{label}");
        let stats = engine.stats();
        assert!(stats.is_conserved(), "{label}: {stats:?}");
        assert_eq!(stats.legacy.accepted, 0, "{label}");
        assert_eq!(stats.legacy.direct, 0, "{label}");
        assert_eq!(stats.legacy.failed, 0, "{label}");
        assert_eq!(stats.legacy.named_failed, 0, "{label}");
        assert!(stats.by_node.is_empty(), "{label}");
    }
    sleep(Duration::from_millis(50)).await;
    assert_eq!(named.hits.load(Ordering::SeqCst), 0);
    assert_eq!(target.requests.load(Ordering::SeqCst), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unsupported_relay_and_nested_select_fail_closed_until_a_direct_member_is_chosen() {
    let named = spawn_http_named(false, 0, None).await;
    let target = spawn_http_target(TargetMode::Ok).await;
    let echo = spawn_echo().await;
    let port = named.addr.port();
    let url = format!("http://{}/health", target.addr);
    let proxies = format!(
        "{}{}",
        http_node("primary", port, ""),
        http_node("secondary", port, "")
    );
    let groups = format!(
        concat!(
            "{}\n",
            "  - {{name: relay, type: relay, proxies: [primary, secondary]}}\n",
            "  - {{name: outer, type: select, proxies: [initial, primary]}}\n"
        ),
        automatic_group(
            "initial",
            "url-test",
            "primary, secondary",
            &url,
            30,
            5,
            false
        )
    );
    let rules = "  - DOMAIN,relay.test,relay\n  - MATCH,outer\n";
    let (engine, addr) = started(&yaml_config(&proxies, &groups, rules), None).await;
    wait_health(&engine, "nested-select members observed", |snapshot| {
        snapshot.groups.get("initial").is_some_and(|group| {
            group.nodes.get("primary").is_some_and(|node| node.alive)
                && group.nodes.get("secondary").is_some_and(|node| node.alive)
        })
    })
    .await;
    let hits_baseline = named.hits.load(Ordering::SeqCst);

    let (relay_stream, head) = timeout(IO, http_connect(addr, "relay.test:80"))
        .await
        .expect("relay rejection timed out");
    assert!(
        head.starts_with(b"HTTP/1.1 502"),
        "relay must be rejected: {}",
        String::from_utf8_lossy(&head)
    );
    drop(relay_stream);
    let stats = wait_stats(&engine, "relay rejected", |snapshot| {
        snapshot.legacy.accepted == 1
    })
    .await;
    assert_eq!(stats.legacy.unsupported, 1);
    assert_eq!(stats.legacy.failed, 0);
    assert_eq!(stats.legacy.named_failed, 0);
    assert_eq!(stats.legacy.direct, 0);
    assert_eq!(stats.legacy.proxied, 0);
    assert_eq!(named.hits.load(Ordering::SeqCst), hits_baseline);

    let error = match engine.set_group_selection("outer", "initial") {
        Ok(_) => panic!("nested select member unexpectedly accepted"),
        Err(error) => error,
    };
    assert_eq!(error.code, "GROUP_NESTING_UNSUPPORTED");
    assert_eq!(engine.group_selection("outer"), None);
    let (nested_stream, head) = timeout(
        IO,
        http_connect(addr, &format!("127.0.0.1:{}", echo.addr.port())),
    )
    .await
    .expect("nested select rejection timed out");
    assert!(
        head.starts_with(b"HTTP/1.1 502"),
        "nested select must fail closed: {}",
        String::from_utf8_lossy(&head)
    );
    drop(nested_stream);
    let stats = wait_stats(&engine, "nested select rejected", |snapshot| {
        snapshot.legacy.accepted == 2
    })
    .await;
    assert_eq!(stats.legacy.unsupported, 2, "{stats:?}");
    assert_eq!(stats.legacy.direct, 0);
    assert_eq!(stats.legacy.proxied, 0);
    assert_eq!(stats.legacy.failed, 0);
    assert_eq!(stats.legacy.named_failed, 0);
    assert_eq!(stats.by_group["relay"].unsupported, 1);
    assert_eq!(stats.by_group["outer"].unsupported, 1);
    assert!(stats.by_node.is_empty(), "{stats:?}");
    assert_eq!(named.hits.load(Ordering::SeqCst), hits_baseline);

    let receipt = engine
        .set_group_selection("outer", "primary")
        .expect("direct member");
    assert_eq!(receipt.group, "outer");
    assert_eq!(receipt.previous, None);
    assert_eq!(receipt.selected, "primary");
    assert_eq!(receipt.generation, 1);
    assert_eq!(engine.group_selection("outer").as_deref(), Some("primary"));
    let (mut stream, head) = timeout(
        IO,
        http_connect(addr, &format!("127.0.0.1:{}", echo.addr.port())),
    )
    .await
    .expect("selected direct member timed out");
    assert!(
        head.starts_with(b"HTTP/1.1 200"),
        "direct selection must route: {}",
        String::from_utf8_lossy(&head)
    );
    let payload = b"observed-auto-group-manual-select";
    stream.write_all(payload).await.unwrap();
    let mut echoed = vec![0u8; payload.len()];
    timeout(IO, stream.read_exact(&mut echoed))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(echoed, payload);
    drop(stream);
    let stats = wait_stats(&engine, "direct select forwarded", |snapshot| {
        snapshot.legacy.proxied == 1
    })
    .await;
    assert_eq!(stats.legacy.accepted, 3);
    assert_eq!(stats.legacy.unsupported, 2);
    assert_eq!(stats.legacy.direct, 0);
    assert_eq!(stats.legacy.failed, 0);
    assert_eq!(stats.legacy.named_failed, 0);
    assert_eq!(stats.by_group["outer"].sessions, 2);
    assert_eq!(stats.by_group["outer"].succeeded, 1);
    assert_eq!(stats.by_group["outer"].unsupported, 1);
    assert_eq!(stats.by_node["primary"].succeeded, 1);
    assert!(!stats.by_node.contains_key("secondary"), "{stats:?}");
    assert!(!stats.by_protocol.contains_key("direct"), "{stats:?}");
    assert_eq!(named.hits.load(Ordering::SeqCst), hits_baseline + 1);
    stop_engine(&engine).await;
}

// ---------- synthetic loopback fixtures ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TargetMode {
    Ok,
    Status503,
    Redirect,
    Malformed,
    Hang,
}
impl TargetMode {
    fn code(self) -> u8 {
        match self {
            Self::Ok => 0,
            Self::Status503 => 1,
            Self::Redirect => 2,
            Self::Malformed => 3,
            Self::Hang => 4,
        }
    }
    fn from_code(code: u8) -> Self {
        match code {
            0 => Self::Ok,
            1 => Self::Status503,
            2 => Self::Redirect,
            3 => Self::Malformed,
            _ => Self::Hang,
        }
    }
}

struct Gate {
    tx: watch::Sender<bool>,
}
impl Gate {
    fn new() -> Self {
        let (tx, _receiver) = watch::channel(false);
        Self { tx }
    }
    fn open(&self) {
        self.tx.send_replace(true);
    }
    async fn wait(&self) {
        let mut receiver = self.tx.subscribe();
        let _ = receiver.wait_for(|open| *open).await;
    }
}

#[derive(Default)]
struct NamedHttpState {
    hits: Arc<AtomicUsize>,
    responses: Arc<AtomicUsize>,
    released: Arc<AtomicUsize>,
    mode: Arc<AtomicU8>,
    delay_ms: Arc<AtomicU64>,
}
struct NamedHttp {
    addr: SocketAddr,
    hits: Arc<AtomicUsize>,
    mode: Arc<AtomicU8>,
    delay_ms: Arc<AtomicU64>,
    responses: Arc<AtomicUsize>,
    released: Arc<AtomicUsize>,
    handle: JoinHandle<()>,
}
impl Drop for NamedHttp {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

async fn spawn_http_named(tls: bool, delay_ms: u64, gate: Option<Arc<Gate>>) -> NamedHttp {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let state = NamedHttpState::default();
    state.delay_ms.store(delay_ms, Ordering::SeqCst);
    let acceptor = tls.then(|| tls_acceptor(Some(b"http/1.1")));
    let task_state = NamedHttpState {
        hits: state.hits.clone(),
        responses: state.responses.clone(),
        released: state.released.clone(),
        mode: state.mode.clone(),
        delay_ms: state.delay_ms.clone(),
    };
    let handle = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            task_state.hits.fetch_add(1, Ordering::SeqCst);
            let mode = task_state.mode.clone();
            let delay_ms = task_state.delay_ms.clone();
            let responses = task_state.responses.clone();
            let released = task_state.released.clone();
            let gate = gate.clone();
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let _ = timeout(SAFETY, async move {
                    match acceptor {
                        Some(acceptor) => {
                            if let Ok(Ok(stream)) = timeout(IO, acceptor.accept(stream)).await {
                                serve_http_named(stream, mode, delay_ms, gate, responses, released)
                                    .await;
                            }
                        }
                        None => {
                            serve_http_named(stream, mode, delay_ms, gate, responses, released)
                                .await;
                        }
                    }
                })
                .await;
            });
        }
    });
    NamedHttp {
        addr,
        hits: state.hits,
        mode: state.mode,
        delay_ms: state.delay_ms,
        responses: state.responses,
        released: state.released,
        handle,
    }
}

async fn fail_http_upstream<S: AsyncWrite + Unpin>(stream: &mut S) {
    let _ = stream
        .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        .await;
    let _ = stream.shutdown().await;
}

async fn serve_http_named<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    mode: Arc<AtomicU8>,
    delay_ms: Arc<AtomicU64>,
    gate: Option<Arc<Gate>>,
    responses: Arc<AtomicUsize>,
    released: Arc<AtomicUsize>,
) {
    let Some(head) = read_head_io(&mut stream).await else {
        return;
    };
    let text = String::from_utf8_lossy(&head);
    let mut parts = text.lines().next().unwrap_or("").split_whitespace();
    if parts.next() != Some("CONNECT") {
        return;
    }
    let Some(authority) = parts.next() else {
        return;
    };
    if let Some(gate) = gate {
        gate.wait().await;
        released.fetch_add(1, Ordering::SeqCst);
    }
    let delay = delay_ms.load(Ordering::SeqCst);
    if delay > 0 {
        sleep(Duration::from_millis(delay)).await;
    }
    if mode.load(Ordering::SeqCst) == HTTP_REJECT_502 {
        fail_http_upstream(&mut stream).await;
        return;
    }
    let Some(target) = local_socket(authority) else {
        fail_http_upstream(&mut stream).await;
        return;
    };
    let Ok(mut upstream) = TcpStream::connect(target).await else {
        fail_http_upstream(&mut stream).await;
        return;
    };
    if stream
        .write_all(b"HTTP/1.1 200 Connection Established\r\nProxy-Agent: synthetic-auto\r\n\r\n")
        .await
        .is_err()
    {
        return;
    }
    responses.fetch_add(1, Ordering::SeqCst);
    let _ = tokio::io::copy_bidirectional(&mut stream, &mut upstream).await;
    let _ = stream.shutdown().await;
    let _ = upstream.shutdown().await;
}

struct NamedSocks {
    addr: SocketAddr,
    hits: Arc<AtomicUsize>,
    handle: JoinHandle<()>,
}
impl Drop for NamedSocks {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

async fn spawn_socks_named() -> NamedSocks {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let task_hits = hits.clone();
    let handle = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            task_hits.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let _ = timeout(SAFETY, serve_socks_named(stream)).await;
            });
        }
    });
    NamedSocks { addr, hits, handle }
}

async fn serve_socks_named(mut stream: TcpStream) {
    let mut greeting = [0u8; 2];
    if stream.read_exact(&mut greeting).await.is_err() || greeting[0] != 5 {
        return;
    }
    let mut methods = vec![0u8; greeting[1] as usize];
    if stream.read_exact(&mut methods).await.is_err() {
        return;
    }
    if !methods.contains(&0) {
        let _ = stream.write_all(&[5, 0xff]).await;
        return;
    }
    if stream.write_all(&[5, 0]).await.is_err() {
        return;
    }
    let mut header = [0u8; 4];
    if stream.read_exact(&mut header).await.is_err() || header[..3] != [5, 1, 0] {
        return;
    }
    let host = match header[3] {
        1 => {
            let mut octets = [0u8; 4];
            if stream.read_exact(&mut octets).await.is_err() {
                return;
            }
            Ipv4Addr::from(octets).to_string()
        }
        3 => {
            let mut length = [0u8; 1];
            if stream.read_exact(&mut length).await.is_err() || length[0] == 0 {
                return;
            }
            let mut domain = vec![0u8; length[0] as usize];
            if stream.read_exact(&mut domain).await.is_err() {
                return;
            }
            let Ok(domain) = String::from_utf8(domain) else {
                return;
            };
            domain
        }
        _ => {
            let _ = stream.write_all(&[5, 8, 0, 1, 0, 0, 0, 0, 0, 0]).await;
            return;
        }
    };
    let mut port_bytes = [0u8; 2];
    if stream.read_exact(&mut port_bytes).await.is_err() {
        return;
    }
    let port = u16::from_be_bytes(port_bytes);
    let Some(target) = local_socket(&format!("{host}:{port}")) else {
        let _ = stream.write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0]).await;
        return;
    };
    let Ok(mut upstream) = TcpStream::connect(target).await else {
        let _ = stream.write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0]).await;
        return;
    };
    if stream
        .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0])
        .await
        .is_err()
    {
        return;
    }
    let _ = tokio::io::copy_bidirectional(&mut stream, &mut upstream).await;
    let _ = stream.shutdown().await;
    let _ = upstream.shutdown().await;
}

struct HttpTarget {
    addr: SocketAddr,
    requests: Arc<AtomicUsize>,
    hang_closed: Arc<AtomicUsize>,
    mode: Arc<AtomicU8>,
    handle: JoinHandle<()>,
}
impl HttpTarget {
    fn set_mode(&self, mode: TargetMode) {
        self.mode.store(mode.code(), Ordering::SeqCst);
    }
}
impl Drop for HttpTarget {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

async fn spawn_http_target(initial: TargetMode) -> HttpTarget {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let requests = Arc::new(AtomicUsize::new(0));
    let hang_closed = Arc::new(AtomicUsize::new(0));
    let mode = Arc::new(AtomicU8::new(initial.code()));
    let task_requests = requests.clone();
    let task_hang_closed = hang_closed.clone();
    let task_mode = mode.clone();
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let requests = task_requests.clone();
            let hang_closed = task_hang_closed.clone();
            let mode = task_mode.clone();
            tokio::spawn(async move {
                let _ = timeout(SAFETY, async move {
                    let Some(_head) = read_head_io(&mut stream).await else {
                        return;
                    };
                    requests.fetch_add(1, Ordering::SeqCst);
                    match TargetMode::from_code(mode.load(Ordering::SeqCst)) {
                        TargetMode::Ok => {
                            let _ = stream
                                .write_all(
                                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                                )
                                .await;
                            let _ = stream.shutdown().await;
                        }
                        TargetMode::Status503 => {
                            let _ = stream
                                .write_all(
                                    b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                                )
                                .await;
                            let _ = stream.shutdown().await;
                        }
                        TargetMode::Redirect => {
                            let _ = stream
                                .write_all(
                                    b"HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1/never-follow\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                                )
                                .await;
                            let _ = stream.shutdown().await;
                        }
                        TargetMode::Malformed => {
                            let _ = stream
                                .write_all(b"SSH-2.0-synthetic-auto\r\n\r\n")
                                .await;
                            let _ = stream.shutdown().await;
                        }
                        TargetMode::Hang => {
                            let mut byte = [0u8; 1];
                            let _ = stream.read(&mut byte).await;
                            hang_closed.fetch_add(1, Ordering::SeqCst);
                        }
                    }
                })
                .await;
            });
        }
    });
    HttpTarget {
        addr,
        requests,
        hang_closed,
        mode,
        handle,
    }
}

struct HttpsTarget {
    addr: SocketAddr,
    requests: Arc<AtomicUsize>,
    handle: JoinHandle<()>,
}
impl Drop for HttpsTarget {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

async fn spawn_https_target() -> HttpsTarget {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let requests = Arc::new(AtomicUsize::new(0));
    let task_requests = requests.clone();
    let acceptor = tls_acceptor(Some(b"http/1.1"));
    let handle = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let requests = task_requests.clone();
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let _ = timeout(SAFETY, async move {
                    let Ok(Ok(mut stream)) = timeout(IO, acceptor.accept(stream)).await else {
                        return;
                    };
                    let Some(_head) = read_head_io(&mut stream).await else {
                        return;
                    };
                    requests.fetch_add(1, Ordering::SeqCst);
                    let _ = stream
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                        )
                        .await;
                    let _ = stream.shutdown().await;
                })
                .await;
            });
        }
    });
    HttpsTarget {
        addr,
        requests,
        handle,
    }
}

struct EchoServer {
    addr: SocketAddr,
    hits: Arc<AtomicUsize>,
    handle: JoinHandle<()>,
}
impl Drop for EchoServer {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

async fn spawn_echo() -> EchoServer {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let task_hits = hits.clone();
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            task_hits.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut buffer = [0u8; 4096];
                loop {
                    let Ok(Ok(n)) = timeout(SAFETY, stream.read(&mut buffer)).await else {
                        break;
                    };
                    if n == 0 {
                        break;
                    }
                    if stream.write_all(&buffer[..n]).await.is_err() {
                        break;
                    }
                }
                let _ = stream.shutdown().await;
            });
        }
    });
    EchoServer { addr, hits, handle }
}

#[allow(deprecated)]
fn tls_acceptor(alpn: Option<&[u8]>) -> TlsAcceptor {
    let mut config =
        ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(SERVER_CERT)],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(SERVER_KEY)),
            )
            .unwrap();
    if let Some(protocol) = alpn {
        config.alpn_protocols = vec![protocol.to_vec()];
    }
    TlsAcceptor::from(Arc::new(config))
}

fn local_socket(authority: &str) -> Option<SocketAddr> {
    let (host, port) = authority.rsplit_once(':')?;
    let host = host
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .unwrap_or(host);
    let ip = match host {
        "127.0.0.1" | "localhost" | "socks.test" => Ipv4Addr::LOCALHOST,
        _ => return None,
    };
    Some(SocketAddr::new(ip.into(), port.parse().ok()?))
}

async fn read_head_io<R: AsyncRead + Unpin>(stream: &mut R) -> Option<Vec<u8>> {
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 1024];
    loop {
        if buffer.len() > 32 * 1024 {
            return None;
        }
        let n = stream.read(&mut chunk).await.ok()?;
        if n == 0 {
            return None;
        }
        buffer.extend_from_slice(&chunk[..n]);
        if let Some(position) = buffer.windows(4).position(|window| window == b"\r\n\r\n") {
            buffer.truncate(position + 4);
            return Some(buffer);
        }
    }
}

async fn read_exact_timed(stream: &mut TcpStream, bytes: &mut [u8]) {
    timeout(IO, stream.read_exact(bytes))
        .await
        .expect("read timeout")
        .expect("unexpected EOF");
}

async fn http_connect(proxy: SocketAddr, authority: &str) -> (TcpStream, Vec<u8>) {
    let mut stream = timeout(IO, TcpStream::connect(proxy))
        .await
        .unwrap()
        .unwrap();
    let request = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n");
    timeout(IO, stream.write_all(request.as_bytes()))
        .await
        .unwrap()
        .unwrap();
    let head = timeout(IO, read_head_io(&mut stream))
        .await
        .unwrap()
        .expect("CONNECT response head");
    (stream, head)
}

fn socks_addr(host: &str, port: u16) -> Vec<u8> {
    let mut msg = vec![5, 1, 0];
    match host.parse::<Ipv4Addr>() {
        Ok(ip) => {
            msg.push(1);
            msg.extend_from_slice(&ip.octets());
        }
        Err(_) => {
            assert!(host.len() <= 255);
            msg.push(3);
            msg.push(host.len() as u8);
            msg.extend_from_slice(host.as_bytes());
        }
    }
    msg.extend_from_slice(&port.to_be_bytes());
    msg
}

async fn socks_connect(proxy: SocketAddr, host: &str, port: u16) -> (TcpStream, [u8; 10]) {
    let mut stream = timeout(IO, TcpStream::connect(proxy))
        .await
        .unwrap()
        .unwrap();
    timeout(IO, stream.write_all(&[5, 1, 0]))
        .await
        .unwrap()
        .unwrap();
    let mut greeting = [0u8; 2];
    timeout(IO, stream.read_exact(&mut greeting))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(greeting, [5, 0]);
    timeout(IO, stream.write_all(&socks_addr(host, port)))
        .await
        .unwrap()
        .unwrap();
    let mut reply = [0u8; 10];
    timeout(IO, stream.read_exact(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(reply[0], 5);
    assert_eq!(reply[2..], [0, 1, 0, 0, 0, 0, 0, 0]);
    (stream, reply)
}
