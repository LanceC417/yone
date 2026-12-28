//! Real loopback integration coverage for observed-health automatic groups.
//!
//! Every peer here is a synthetic local fixture. HTTPS coverage uses the
//! checked-in localhost certificate and explicit test trust anchors; it does
//! not claim public-WebPKI or external-network interoperability.

use std::collections::BTreeSet;
use std::io::ErrorKind;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, AtomicU8, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::ServerConfig;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tokio::time::{sleep, timeout};
use tokio_rustls::TlsAcceptor;
use yone_core::parse_config;
use yone_runtime::{
    FullEngine, FullGroupHealthSnapshot, FullHealthSnapshot, FullStatsSnapshot, TrustAnchors,
    MAX_ON_DEMAND_PROBES_PER_GROUP,
};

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
async fn url_test_tolerance_keeps_incumbent_within_margin_and_switches_beyond_it() {
    let echo = spawn_echo().await;
    let health = spawn_http_target(TargetMode::Ok).await;
    let incumbent = spawn_http_named(false, 0, None).await;
    let challenger = spawn_http_named(false, 350, None).await;
    let health_url = format!("http://127.0.0.1:{}/health", health.addr.port());
    let proxies = format!(
        "{}{}",
        http_node("incumbent", incumbent.addr.port(), ""),
        http_node("challenger", challenger.addr.port(), "")
    );
    let groups = automatic_group(
        "auto",
        "url-test",
        "incumbent, challenger",
        &health_url,
        2,
        2,
        false,
    )
    .replace("tolerance: 0", "tolerance: 255");
    assert!(groups.contains("tolerance: 255"));
    let source = yaml_config(&proxies, &groups, "  - MATCH,auto\n");
    let (engine, proxy) = started(&source, None).await;

    let first = wait_health(&engine, "tolerant initial measurements", |h| {
        h.generation == 1
            && h.groups["auto"].completed_rounds >= 1
            && h.groups["auto"].nodes["incumbent"].alive
            && h.groups["auto"].nodes["challenger"].alive
    })
    .await;
    let first_incumbent = first.groups["auto"].nodes["incumbent"].latency_ms.unwrap();
    let first_challenger = first.groups["auto"].nodes["challenger"].latency_ms.unwrap();
    assert!(
        first_incumbent < first_challenger,
        "initial round should select the lower-latency incumbent: {first_incumbent} vs {first_challenger}"
    );
    let initial = engine.explain("example.test", 80).unwrap();
    assert_eq!(initial["node"], "incumbent");
    assert_eq!(initial["plan"]["planned_node"], "incumbent");
    let first_payload = b"tolerant-url-test-initial-incumbent";
    assert_eq!(
        connect_echo_round_trip(proxy, &echo.addr.to_string(), first_payload).await,
        first_payload
    );
    let after_first = wait_stats(&engine, "tolerant first route", |s| s.legacy.proxied == 1).await;
    assert_eq!(after_first.by_node["incumbent"].sessions, 1);
    assert!(!after_first.by_node.contains_key("challenger"));
    assert_eq!(after_first.legacy.direct, 0);

    // The challenger is now faster, but by less than tolerance. Keep the live incumbent.
    incumbent.delay_ms.store(170, Ordering::SeqCst);
    challenger.delay_ms.store(0, Ordering::SeqCst);
    let retained = wait_health(&engine, "measurements within tolerance", |h| {
        let group = &h.groups["auto"];
        let a = &group.nodes["incumbent"];
        let b = &group.nodes["challenger"];
        group.completed_rounds >= 2
            && a.alive
            && b.alive
            && a.attempts >= 2
            && b.attempts >= 2
            && a.latency_ms.unwrap() >= 170
            && b.latency_ms.unwrap() < a.latency_ms.unwrap()
            && a.latency_ms.unwrap() - b.latency_ms.unwrap() <= 255
    })
    .await;
    let retained_a = retained.groups["auto"].nodes["incumbent"]
        .latency_ms
        .unwrap();
    let retained_b = retained.groups["auto"].nodes["challenger"]
        .latency_ms
        .unwrap();
    assert!(retained_b < retained_a);
    let hysteresis = engine.explain("example.test", 80).unwrap();
    assert_eq!(hysteresis["executable"], true);
    assert_eq!(hysteresis["node"], "incumbent");
    assert_eq!(hysteresis["plan"]["planned_node"], "incumbent");
    let second_payload = b"tolerant-url-test-hysteresis-holds-incumbent";
    assert_eq!(
        connect_echo_round_trip(proxy, &echo.addr.to_string(), second_payload).await,
        second_payload
    );
    let after_second = wait_stats(&engine, "tolerant retained route", |s| {
        s.legacy.proxied == 2
    })
    .await;
    assert_eq!(after_second.by_node["incumbent"].sessions, 2);
    assert!(!after_second.by_node.contains_key("challenger"));
    assert_eq!(after_second.legacy.direct, 0);

    // Once the challenger improves on the incumbent by more than tolerance, switch.
    incumbent.delay_ms.store(500, Ordering::SeqCst);
    let switched = wait_health(&engine, "measurements beyond tolerance", |h| {
        let group = &h.groups["auto"];
        let a = &group.nodes["incumbent"];
        let b = &group.nodes["challenger"];
        group.completed_rounds >= 3
            && a.alive
            && b.alive
            && a.latency_ms.unwrap() >= 500
            && b.latency_ms.unwrap() + 255 < a.latency_ms.unwrap()
    })
    .await;
    let switched_a = switched.groups["auto"].nodes["incumbent"]
        .latency_ms
        .unwrap();
    let switched_b = switched.groups["auto"].nodes["challenger"]
        .latency_ms
        .unwrap();
    assert!(switched_b + 255 < switched_a);
    let next = engine.explain("example.test", 80).unwrap();
    assert_eq!(next["node"], "challenger");
    assert_eq!(next["plan"]["planned_node"], "challenger");
    let third_payload = b"tolerant-url-test-switches-beyond-margin";
    assert_eq!(
        connect_echo_round_trip(proxy, &echo.addr.to_string(), third_payload).await,
        third_payload
    );
    let done = wait_stats(&engine, "tolerant switched route", |s| {
        s.legacy.proxied == 3
    })
    .await;
    assert_eq!(done.by_node["incumbent"].sessions, 2);
    assert_eq!(done.by_node["challenger"].sessions, 1);
    let payload_total = (first_payload.len() + second_payload.len() + third_payload.len()) as u64;
    assert_eq!(done.legacy.bytes_up, payload_total);
    assert_eq!(done.legacy.bytes_down, payload_total);
    assert_eq!(done.legacy.direct, 0);
    assert_eq!(done.legacy.failed, 0);
    assert_eq!(done.legacy.named_failed, 0);
    assert_eq!(done.by_protocol["http"].sessions, 3);
    stop_engine(&engine).await;
    drop(echo);
    drop(health);
    drop(incumbent);
    drop(challenger);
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
        ("g503", "HEALTH_HTTP_UNEXPECTED_STATUS"),
        ("g302", "HEALTH_HTTP_UNEXPECTED_STATUS"),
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
async fn expected_status_matches_explicit_policies_each_round_and_keeps_heads_strict() {
    let echo = spawn_echo().await;
    let status503 = spawn_http_target(TargetMode::Status503).await;
    let status404 = spawn_http_target(TargetMode::Status404).await;
    let status429 = spawn_http_target(TargetMode::Status429).await;
    let redirect = spawn_http_target(TargetMode::Redirect).await;
    let malformed = spawn_http_target(TargetMode::Malformed).await;
    let dynamic = spawn_http_target(TargetMode::Status429).await;
    let proxy_server = spawn_http_named(false, 0, None).await;
    let proxies = http_node("via-upstream", proxy_server.addr.port(), "");
    let make = |group: &str, port: u16, policy: &str| {
        let url = format!("http://127.0.0.1:{port}/health");
        automatic_group(group, "url-test", "via-upstream", &url, 1, 1, false).replacen(
            ", lazy: false",
            &format!(", expected-status: {policy}, lazy: false"),
            1,
        )
    };
    let mut groups = String::new();
    groups.push_str(&make("g503", status503.addr.port(), "503"));
    groups.push_str(&make("gwild302", redirect.addr.port(), "\"*\""));
    groups.push_str(&make("gwild404", status404.addr.port(), "\"*\""));
    groups.push_str(&make("grange", status429.addr.port(), "\"429-431/404\""));
    let default_url = format!("http://127.0.0.1:{}/health", status503.addr.port());
    groups.push_str(&automatic_group(
        "gdefault",
        "url-test",
        "via-upstream",
        &default_url,
        1,
        1,
        false,
    ));
    groups.push_str(&make("gnull", status404.addr.port(), "null"));
    groups.push_str(&make("gmiss", status429.addr.port(), "\"500-502/301-303\""));
    groups.push_str(&make("ginvalid", malformed.addr.port(), "\"*\""));
    groups.push_str(&make("gdynamic", dynamic.addr.port(), "\"429/503\""));
    let source = yaml_config(&proxies, &groups, "  - MATCH,g503\n");
    let (engine, proxy) = started(&source, None).await;
    let snapshot = wait_health(
        &engine,
        "expected-status groups complete first round",
        |health| {
            health.generation == 1
                && health.groups.len() == 9
                && health
                    .groups
                    .values()
                    .all(|group| group.completed_rounds >= 1)
        },
    )
    .await;
    let alive = ["g503", "gwild302", "gwild404", "grange", "gdynamic"];
    for group in alive {
        let node = &snapshot.groups[group].nodes["via-upstream"];
        assert!(node.alive, "group {group} must be alive: {node:?}");
        assert_eq!(node.outcome, "HEALTH_OK", "group {group}");
        assert!(node.latency_ms.is_some(), "group {group}");
        assert!(node.attempts >= 1, "group {group}");
    }
    let dead = [
        ("gdefault", "HEALTH_HTTP_UNEXPECTED_STATUS"),
        ("gnull", "HEALTH_HTTP_UNEXPECTED_STATUS"),
        ("gmiss", "HEALTH_HTTP_UNEXPECTED_STATUS"),
        ("ginvalid", "HEALTH_INVALID_RESPONSE"),
    ];
    for (group, outcome) in dead {
        let node = &snapshot.groups[group].nodes["via-upstream"];
        assert!(!node.alive, "group {group} must stay dead: {node:?}");
        assert_eq!(node.outcome, outcome, "group {group}");
        assert_eq!(node.latency_ms, None, "group {group}");
        assert!(node.attempts >= 1, "group {group}");
    }
    for target in [
        &status503, &status404, &status429, &redirect, &malformed, &dynamic,
    ] {
        assert!(target.requests.load(Ordering::SeqCst) >= 1);
    }

    dynamic.set_mode(TargetMode::Status404);
    let second = wait_health(&engine, "dynamic policy leaves the list", |health| {
        health.groups["gdynamic"].completed_rounds >= 2
    })
    .await;
    let node = &second.groups["gdynamic"].nodes["via-upstream"];
    assert!(!node.alive);
    assert_eq!(node.outcome, "HEALTH_HTTP_UNEXPECTED_STATUS");
    assert_eq!(node.latency_ms, None);
    assert!(node.attempts >= 2);

    dynamic.set_mode(TargetMode::Status503);
    let third = wait_health(&engine, "dynamic policy returns to the list", |health| {
        health.groups["gdynamic"].completed_rounds >= 3
    })
    .await;
    let node = &third.groups["gdynamic"].nodes["via-upstream"];
    assert!(node.alive);
    assert_eq!(node.outcome, "HEALTH_OK");
    assert!(node.latency_ms.is_some());
    assert!(node.attempts >= 3);

    let payload = b"expected-status-explicit-503-route";
    let echoed = timeout(
        IO,
        connect_echo_round_trip(proxy, &echo.addr.to_string(), payload),
    )
    .await
    .expect("explicitly accepted health status must route");
    assert_eq!(echoed, payload);
    let stats = wait_stats(&engine, "accepted-status route is accounted", |stats| {
        stats.legacy.accepted == 1 && stats.legacy.proxied == 1 && stats.legacy.active == 0
    })
    .await;
    assert_eq!(stats.legacy.direct, 0);
    assert_eq!(stats.legacy.failed, 0);
    assert_eq!(stats.legacy.named_failed, 0);
    assert_eq!(stats.by_group["g503"].succeeded, 1);
    assert_eq!(stats.by_node["via-upstream"].succeeded, 1);
    assert_eq!(stats.by_node.len(), 1);
    stop_engine(&engine).await;
    drop(echo);
    drop(status503);
    drop(status404);
    drop(status429);
    drop(redirect);
    drop(malformed);
    drop(dynamic);
    drop(proxy_server);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn health_probe_methods_default_to_get_and_exact_head_options_or_post_change_wire_request() {
    let echo = spawn_echo().await;
    let health_target = spawn_http_target(TargetMode::HeadOptionsOrPost).await;
    let proxy_server = spawn_http_named(false, 0, None).await;
    let proxies = http_node("via-upstream", proxy_server.addr.port(), "");
    let health_url = format!("http://127.0.0.1:{}/health", health_target.addr.port());
    let make = |group: &str, kind: &str, method: Option<&str>| {
        let base = automatic_group(group, kind, "via-upstream", &health_url, 1, 1, false);
        match method {
            Some(verb) => base.replacen(
                ", lazy: false",
                &format!(", method: {verb}, lazy: false"),
                1,
            ),
            None => base,
        }
    };
    let mut groups = String::new();
    groups.push_str(&make("ghead", "url-test", Some("HEAD")));
    groups.push_str(&make("gheadfallback", "fallback", Some("HEAD")));
    groups.push_str(&make("gheadbalance", "load-balance", Some("HEAD")));
    groups.push_str(&make("goption", "url-test", Some("OPTIONS")));
    groups.push_str(&make("goptionfallback", "fallback", Some("OPTIONS")));
    groups.push_str(&make("goptionbalance", "load-balance", Some("OPTIONS")));
    groups.push_str(&make("gpost", "url-test", Some("POST")));
    groups.push_str(&make("gpostfallback", "fallback", Some("POST")));
    groups.push_str(&make("gpostbalance", "load-balance", Some("POST")));
    groups.push_str(&make("gdefault", "url-test", None));
    groups.push_str(&make("gget", "fallback", Some("GET")));
    groups.push_str(&make("gheadnull", "load-balance", Some("null")));
    let source = yaml_config(&proxies, &groups, "  - MATCH,ghead\n");
    let (engine, proxy) = started(&source, None).await;
    let snapshot = wait_health(&engine, "method groups complete first round", |health| {
        health.generation == 1
            && health.groups.len() == 12
            && health
                .groups
                .values()
                .all(|group| group.completed_rounds >= 1)
    })
    .await;
    for group in ["ghead", "gheadfallback", "gheadbalance"] {
        let node = &snapshot.groups[group].nodes["via-upstream"];
        assert!(node.alive, "group {group} must accept HEAD: {node:?}");
        assert_eq!(node.outcome, "HEALTH_OK", "group {group}");
        assert!(node.latency_ms.is_some(), "group {group}");
        assert!(node.attempts >= 1, "group {group}");
    }
    for group in ["goption", "goptionfallback", "goptionbalance"] {
        let node = &snapshot.groups[group].nodes["via-upstream"];
        assert!(node.alive, "group {group} must accept OPTIONS: {node:?}");
        assert_eq!(node.outcome, "HEALTH_OK", "group {group}");
        assert!(node.latency_ms.is_some(), "group {group}");
        assert_eq!(node.consecutive_failures, 0, "group {group}");
        assert!(node.attempts >= 1, "group {group}");
    }
    for group in ["gpost", "gpostfallback", "gpostbalance"] {
        let node = &snapshot.groups[group].nodes["via-upstream"];
        assert!(node.alive, "group {group} must accept POST: {node:?}");
        assert_eq!(node.outcome, "HEALTH_OK", "group {group}");
        assert!(node.latency_ms.is_some(), "group {group}");
        assert_eq!(node.consecutive_failures, 0, "group {group}");
        assert!(node.attempts >= 1, "group {group}");
    }
    for group in ["gdefault", "gget", "gheadnull"] {
        let node = &snapshot.groups[group].nodes["via-upstream"];
        assert!(!node.alive, "group {group} must send GET: {node:?}");
        assert_eq!(
            node.outcome, "HEALTH_HTTP_UNEXPECTED_STATUS",
            "group {group}"
        );
        assert_eq!(node.latency_ms, None, "group {group}");
        assert!(node.attempts >= 1, "group {group}");
    }
    let methods = health_target
        .methods
        .lock()
        .expect("method log lock")
        .clone();
    assert!(methods
        .iter()
        .all(|method| matches!(method.as_str(), "GET" | "HEAD" | "OPTIONS" | "POST")));
    assert!(methods.iter().any(|method| method == "HEAD"));
    assert!(methods.iter().any(|method| method == "OPTIONS"));
    assert!(methods.iter().any(|method| method == "POST"));
    assert!(methods.iter().any(|method| method == "GET"));

    let payload = b"explicit-head-health-route";
    let echoed = timeout(
        IO,
        connect_echo_round_trip(proxy, &echo.addr.to_string(), payload),
    )
    .await
    .expect("a healthy HEAD-probed group must route");
    assert_eq!(echoed, payload);
    let stats = wait_stats(&engine, "HEAD-probed route is accounted", |stats| {
        stats.legacy.accepted == 1 && stats.legacy.proxied == 1 && stats.legacy.active == 0
    })
    .await;
    assert_eq!(stats.legacy.direct, 0);
    assert_eq!(stats.legacy.failed, 0);
    assert_eq!(stats.legacy.named_failed, 0);
    assert_eq!(stats.by_group["ghead"].succeeded, 1);
    assert_eq!(stats.by_node["via-upstream"].succeeded, 1);
    assert_eq!(stats.by_node.len(), 1);
    stop_engine(&engine).await;
    drop(echo);
    drop(health_target);
    drop(proxy_server);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn max_failed_times_retains_routes_until_bound_resets_on_success_and_recovers() {
    let echo = spawn_echo().await;
    let health_target = spawn_http_target(TargetMode::Ok).await;
    let proxy_server = spawn_http_named(false, 0, None).await;
    let proxies = http_node("via-upstream", proxy_server.addr.port(), "");
    let health_url = format!("http://127.0.0.1:{}/health", health_target.addr.port());
    let groups = automatic_group(
        "gthreshold",
        "fallback",
        "via-upstream",
        &health_url,
        2,
        2,
        false,
    )
    .replacen(", lazy: false", ", max-failed-times: 3, lazy: false", 1);
    let source = yaml_config(&proxies, &groups, "  - MATCH,gthreshold\n");
    let (engine, proxy) = started(&source, None).await;
    let baseline = wait_health(&engine, "threshold group has a live baseline", |health| {
        health.generation == 1
            && health.groups["gthreshold"].completed_rounds >= 1
            && health.groups["gthreshold"].nodes["via-upstream"].alive
    })
    .await;
    let first = &baseline.groups["gthreshold"];
    let first_round = first.completed_rounds;
    let initial_latency = first.nodes["via-upstream"]
        .latency_ms
        .expect("a live probe must have measured latency");
    assert_eq!(first.nodes["via-upstream"].outcome, "HEALTH_OK");
    assert_eq!(first.nodes["via-upstream"].attempts, first_round);
    assert_eq!(first.nodes["via-upstream"].consecutive_failures, 0);

    health_target.set_mode(TargetMode::Status503);
    let failed_one = wait_health(
        &engine,
        "first failed probe stays provisionally live",
        |health| health.groups["gthreshold"].completed_rounds > first_round,
    )
    .await;
    let group = &failed_one.groups["gthreshold"];
    assert_eq!(group.completed_rounds, first_round + 1);
    let node = &group.nodes["via-upstream"];
    assert!(node.alive);
    assert_eq!(node.latency_ms, Some(initial_latency));
    assert_eq!(node.outcome, "HEALTH_HTTP_UNEXPECTED_STATUS");
    assert_eq!(node.attempts, first_round + 1);
    assert_eq!(node.consecutive_failures, 1);
    let authority = echo.addr.to_string();
    let payload = b"threshold-pending-one";
    let echoed = timeout(IO, connect_echo_round_trip(proxy, &authority, payload))
        .await
        .expect("a provisionally live fallback must still route");
    assert_eq!(echoed, payload);
    wait_stats(
        &engine,
        "first pending-failure route is accounted",
        |stats| stats.legacy.accepted == 1 && stats.legacy.proxied == 1 && stats.legacy.active == 0,
    )
    .await;
    assert_eq!(echo.hits.load(Ordering::SeqCst), 1);

    let failed_two = wait_health(
        &engine,
        "second failed probe remains below bound",
        |health| health.groups["gthreshold"].completed_rounds >= first_round + 2,
    )
    .await;
    let group = &failed_two.groups["gthreshold"];
    assert_eq!(group.completed_rounds, first_round + 2);
    let node = &group.nodes["via-upstream"];
    assert!(node.alive);
    assert_eq!(node.latency_ms, Some(initial_latency));
    assert_eq!(node.outcome, "HEALTH_HTTP_UNEXPECTED_STATUS");
    assert_eq!(node.attempts, first_round + 2);
    assert_eq!(node.consecutive_failures, 2);
    let payload = b"threshold-pending-two";
    let echoed = timeout(IO, connect_echo_round_trip(proxy, &authority, payload))
        .await
        .expect("the second pending failure must still route below the bound");
    assert_eq!(echoed, payload);
    let stats = wait_stats(
        &engine,
        "second pending-failure route is accounted",
        |stats| stats.legacy.accepted == 2 && stats.legacy.proxied == 2 && stats.legacy.active == 0,
    )
    .await;
    let only = "gthreshold";
    assert_eq!(stats.legacy.direct, 0);
    assert_eq!(stats.legacy.failed, 0);
    assert_eq!(stats.by_group[only].succeeded, 2);
    assert_eq!(stats.by_node["via-upstream"].succeeded, 2);
    assert_eq!(echo.hits.load(Ordering::SeqCst), 2);

    // A success before reaching the bound clears the streak. A subsequent
    // failure must start a fresh count rather than withdrawing the member.
    health_target.set_mode(TargetMode::Ok);
    let repaired = wait_health(
        &engine,
        "success before bound resets the streak",
        |health| health.groups["gthreshold"].completed_rounds >= first_round + 3,
    )
    .await;
    let group = &repaired.groups["gthreshold"];
    assert_eq!(group.completed_rounds, first_round + 3);
    let node = &group.nodes["via-upstream"];
    assert!(node.alive);
    assert_eq!(node.outcome, "HEALTH_OK");
    let refreshed_latency = node.latency_ms.expect("repaired probe latency");
    assert_eq!(node.attempts, first_round + 3);
    assert_eq!(node.consecutive_failures, 0);

    health_target.set_mode(TargetMode::Status503);
    let restarted = wait_health(
        &engine,
        "first failure after reset is pending again",
        |health| health.groups["gthreshold"].completed_rounds >= first_round + 4,
    )
    .await;
    let group = &restarted.groups["gthreshold"];
    assert_eq!(group.completed_rounds, first_round + 4);
    let node = &group.nodes["via-upstream"];
    assert!(
        node.alive,
        "a success must reset the prior two-failure streak: {node:?}"
    );
    assert_eq!(node.latency_ms, Some(refreshed_latency));
    assert_eq!(node.outcome, "HEALTH_HTTP_UNEXPECTED_STATUS");
    assert_eq!(node.attempts, first_round + 4);
    assert_eq!(node.consecutive_failures, 1);

    let second_fresh_failure =
        wait_health(&engine, "second failure after reset is pending", |health| {
            health.groups["gthreshold"].completed_rounds >= first_round + 5
        })
        .await;
    let group = &second_fresh_failure.groups["gthreshold"];
    assert_eq!(group.completed_rounds, first_round + 5);
    let node = &group.nodes["via-upstream"];
    assert!(node.alive);
    assert_eq!(node.latency_ms, Some(refreshed_latency));
    assert_eq!(node.outcome, "HEALTH_HTTP_UNEXPECTED_STATUS");
    assert_eq!(node.attempts, first_round + 5);
    assert_eq!(node.consecutive_failures, 2);

    let withdrawn = wait_health(&engine, "third fresh failure reaches the bound", |health| {
        health.groups["gthreshold"].completed_rounds >= first_round + 6
    })
    .await;
    let group = &withdrawn.groups["gthreshold"];
    assert_eq!(group.completed_rounds, first_round + 6);
    let node = &group.nodes["via-upstream"];
    assert!(!node.alive);
    assert_eq!(node.latency_ms, None);
    assert_eq!(node.outcome, "HEALTH_HTTP_UNEXPECTED_STATUS");
    assert_eq!(node.attempts, first_round + 6);
    assert_eq!(node.consecutive_failures, 3);
    let (mut refused, head) = http_connect(proxy, &authority).await;
    assert!(
        head.starts_with(b"HTTP/1.1 502 "),
        "withdrawn fallback must fail closed, got {:?}",
        String::from_utf8_lossy(&head)
    );
    let _ = refused.shutdown().await;
    drop(refused);
    let stats = wait_stats(
        &engine,
        "withdrawn fallback rejects without direct dial",
        |stats| stats.legacy.accepted == 3 && stats.legacy.failed == 1 && stats.legacy.active == 0,
    )
    .await;
    assert_eq!(stats.legacy.proxied, 2);
    assert_eq!(stats.legacy.direct, 0);
    assert_eq!(stats.legacy.rejected, 0);
    assert_eq!(stats.legacy.named_failed, 0);
    assert_eq!(stats.by_group[only].succeeded, 2);
    assert_eq!(stats.by_group[only].failed, 1);
    assert_eq!(stats.by_node["via-upstream"].succeeded, 2);
    assert_eq!(echo.hits.load(Ordering::SeqCst), 2);

    health_target.set_mode(TargetMode::Ok);
    let recovered = wait_health(&engine, "recovery after withdrawal is observed", |health| {
        health.groups["gthreshold"].completed_rounds >= first_round + 7
    })
    .await;
    let group = &recovered.groups["gthreshold"];
    assert_eq!(group.completed_rounds, first_round + 7);
    let node = &group.nodes["via-upstream"];
    assert!(node.alive);
    assert_eq!(node.outcome, "HEALTH_OK");
    assert!(node.latency_ms.is_some());
    assert_eq!(node.attempts, first_round + 7);
    assert_eq!(node.consecutive_failures, 0);
    let payload = b"threshold-recovered-route";
    let echoed = timeout(IO, connect_echo_round_trip(proxy, &authority, payload))
        .await
        .expect("a recovered fallback must route again");
    assert_eq!(echoed, payload);
    let stats = wait_stats(&engine, "recovered route is accounted", |stats| {
        stats.legacy.accepted == 4 && stats.legacy.proxied == 3 && stats.legacy.active == 0
    })
    .await;
    assert_eq!(stats.legacy.failed, 1);
    assert_eq!(stats.legacy.direct, 0);
    assert_eq!(stats.legacy.rejected, 0);
    assert_eq!(stats.by_group[only].succeeded, 3);
    assert_eq!(stats.by_group[only].failed, 1);
    assert_eq!(stats.by_node["via-upstream"].succeeded, 3);
    assert_eq!(echo.hits.load(Ordering::SeqCst), 3);
    stop_engine(&engine).await;
    drop(echo);
    drop(health_target);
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
    // A malformed candidate is still rejected atomically while the eager
    // generation keeps its published state and probes. Lazy booleans are
    // valid since ADR-0066 and have their own scheduling tests below.
    let invalid_candidate = new_source.replace("lazy: false", "lazy: not-a-boolean");
    assert_ne!(invalid_candidate, new_source);
    let error = engine
        .reload_config(&invalid_candidate)
        .expect_err("invalid health candidate rejected");
    assert_eq!(error.code, "RELOAD_INVALID_CONFIG");
    assert!(
        error.message.contains("INVALID_HEALTH_CHECK"),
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
            "nonzero fallback tolerance",
            proxies.clone(),
            valid
                .replace("type: url-test", "type: fallback")
                .replace("tolerance: 0", "tolerance: 1"),
            "GROUP_HEALTH_TOLERANCE_UNSUPPORTED",
        ),
        (
            "nonzero load-balance tolerance",
            proxies.clone(),
            valid
                .replace("type: url-test", "type: load-balance")
                .replace("tolerance: 0", "tolerance: 1"),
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
            valid.clone(),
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
    Status404,
    Status429,
    Redirect,
    Malformed,
    Hang,
    HeadOptionsOrPost,
    StallBeforeRequest,
}
impl TargetMode {
    fn code(self) -> u8 {
        match self {
            Self::Ok => 0,
            Self::Status503 => 1,
            Self::Redirect => 2,
            Self::Malformed => 3,
            Self::Hang => 4,
            Self::Status404 => 5,
            Self::Status429 => 6,
            Self::HeadOptionsOrPost => 7,
            Self::StallBeforeRequest => 8,
        }
    }
    fn from_code(code: u8) -> Self {
        match code {
            0 => Self::Ok,
            1 => Self::Status503,
            2 => Self::Redirect,
            3 => Self::Malformed,
            5 => Self::Status404,
            6 => Self::Status429,
            7 => Self::HeadOptionsOrPost,
            8 => Self::StallBeforeRequest,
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

#[derive(Default)]
struct HangSessionState {
    entered: BTreeSet<usize>,
    closed: BTreeSet<usize>,
}

#[derive(Default)]
struct HangSessions {
    next_id: AtomicUsize,
    state: Mutex<HangSessionState>,
}

impl HangSessions {
    fn enter(&self) -> usize {
        let id = self.next_id.fetch_add(1, Ordering::SeqCst) + 1;
        let mut state = self.state.lock().expect("hang session state lock");
        assert!(state.entered.insert(id), "duplicate hang session id {id}");
        id
    }

    fn close(&self, id: usize) {
        let mut state = self.state.lock().expect("hang session state lock");
        assert!(state.entered.contains(&id), "unknown hang session {id}");
        assert!(state.closed.insert(id), "hang session {id} closed twice");
    }

    fn snapshot(&self) -> (BTreeSet<usize>, BTreeSet<usize>) {
        let state = self.state.lock().expect("hang session state lock");
        (state.entered.clone(), state.closed.clone())
    }
}

/// A hanging peer counts only a real EOF or an expected transport disconnect.
/// A follow-up data byte is not closure; neither is a timeout or interruption.
fn is_expected_hang_disconnect(result: &std::io::Result<usize>) -> bool {
    match result {
        Ok(0) => true,
        Ok(_) => false,
        Err(error) => matches!(
            error.kind(),
            ErrorKind::ConnectionReset
                | ErrorKind::ConnectionAborted
                | ErrorKind::BrokenPipe
                | ErrorKind::UnexpectedEof
                | ErrorKind::NotConnected
        ),
    }
}

struct ActiveHandlerGuard(Arc<AtomicUsize>);
impl Drop for ActiveHandlerGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

struct HttpTarget {
    addr: SocketAddr,
    accepted: Arc<AtomicUsize>,
    active_handlers: Arc<AtomicUsize>,
    requests: Arc<AtomicUsize>,
    methods: Arc<Mutex<Vec<String>>>,
    hang_closed: Arc<AtomicUsize>,
    hang_extra_bytes: Arc<AtomicUsize>,
    hang_sessions: Arc<HangSessions>,
    request_gate: Arc<Gate>,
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
    let request_gate = Arc::new(Gate::new());
    request_gate.open();
    spawn_http_target_with_request_gate(initial, request_gate).await
}

async fn spawn_stalled_before_request_target() -> HttpTarget {
    spawn_http_target_with_request_gate(TargetMode::StallBeforeRequest, Arc::new(Gate::new())).await
}

async fn spawn_http_target_with_request_gate(
    initial: TargetMode,
    request_gate: Arc<Gate>,
) -> HttpTarget {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let accepted = Arc::new(AtomicUsize::new(0));
    let active_handlers = Arc::new(AtomicUsize::new(0));
    let requests = Arc::new(AtomicUsize::new(0));
    let methods = Arc::new(Mutex::new(Vec::new()));
    let hang_closed = Arc::new(AtomicUsize::new(0));
    let hang_extra_bytes = Arc::new(AtomicUsize::new(0));
    let hang_sessions = Arc::new(HangSessions::default());
    let mode = Arc::new(AtomicU8::new(initial.code()));
    let task_accepted = accepted.clone();
    let task_active_handlers = active_handlers.clone();
    let task_requests = requests.clone();
    let task_methods = methods.clone();
    let task_hang_closed = hang_closed.clone();
    let task_hang_extra_bytes = hang_extra_bytes.clone();
    let task_hang_sessions = hang_sessions.clone();
    let task_request_gate = request_gate.clone();
    let task_mode = mode.clone();
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            task_accepted.fetch_add(1, Ordering::SeqCst);
            task_active_handlers.fetch_add(1, Ordering::SeqCst);
            let active_handlers = task_active_handlers.clone();
            let requests = task_requests.clone();
            let methods = task_methods.clone();
            let hang_closed = task_hang_closed.clone();
            let hang_extra_bytes = task_hang_extra_bytes.clone();
            let hang_sessions = task_hang_sessions.clone();
            let request_gate = task_request_gate.clone();
            let mode = task_mode.clone();
            tokio::spawn(async move {
                let _active = ActiveHandlerGuard(active_handlers);
                let _ = timeout(SAFETY, async move {
                    if TargetMode::from_code(mode.load(Ordering::SeqCst))
                        == TargetMode::StallBeforeRequest
                    {
                        // Controlled pre-request stall: while gated this peer
                        // neither reads nor counts a request head. On release
                        // it drops the connection without consuming whatever
                        // the kernel buffered for an already-timed-out probe.
                        request_gate.wait().await;
                        let _ = stream.shutdown().await;
                        return;
                    }
                    let Some(head) = read_head_io(&mut stream).await else {
                        return;
                    };
                    let method = {
                        let text = String::from_utf8_lossy(&head);
                        text.lines()
                            .next()
                            .and_then(|line| line.split(' ').next())
                            .unwrap_or("")
                            .to_owned()
                    };
                    methods.lock().expect("method log lock").push(method.clone());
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
                        TargetMode::Status404 => {
                            let _ = stream
                                .write_all(
                                    b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                                )
                                .await;
                            let _ = stream.shutdown().await;
                        }
                        TargetMode::Status429 => {
                            let _ = stream
                                .write_all(
                                    b"HTTP/1.1 429 Too Many Requests\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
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
                            let session = hang_sessions.enter();
                            loop {
                                let mut byte = [0u8; 1];
                                let result = stream.read(&mut byte).await;
                                if is_expected_hang_disconnect(&result) {
                                    hang_sessions.close(session);
                                    hang_closed.fetch_add(1, Ordering::SeqCst);
                                    break;
                                }
                                match result {
                                    Ok(n) if n > 0 => {
                                        // Follow-up data is not closure; keep
                                        // waiting for the peer to actually go.
                                        hang_extra_bytes.fetch_add(1, Ordering::SeqCst);
                                    }
                                    Ok(_) => break,
                                    Err(_) => break,
                                }
                            }
                        }
                        TargetMode::HeadOptionsOrPost => {
                            let response: &[u8] = if method == "HEAD" {
                                b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\nConnection: close\r\n\r\n"
                            } else if method == "OPTIONS" || method == "POST" {
                                b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            } else {
                                b"HTTP/1.1 405 Method Not Allowed\r\nAllow: HEAD, OPTIONS, POST\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            };
                            let _ = stream.write_all(response).await;
                            let _ = stream.shutdown().await;
                        }
                        TargetMode::StallBeforeRequest => {
                            unreachable!("pre-request stall handled before reading a head")
                        }
                    }
                })
                .await;
            });
        }
    });
    HttpTarget {
        addr,
        accepted,
        active_handlers,
        requests,
        methods,
        hang_closed,
        hang_extra_bytes,
        hang_sessions,
        request_gate,
        mode,
        handle,
    }
}

async fn wait_target_handlers_idle(target: &HttpTarget, label: &str) {
    let deadline = tokio::time::Instant::now() + IO;
    loop {
        let active = target.active_handlers.load(Ordering::SeqCst);
        if active == 0 {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "{label}: {active} target handler(s) still active"
        );
        sleep(Duration::from_millis(5)).await;
    }
}

async fn wait_hang_state(
    target: &HttpTarget,
    label: &str,
    predicate: impl Fn(&BTreeSet<usize>, &BTreeSet<usize>) -> bool,
) -> (BTreeSet<usize>, BTreeSet<usize>) {
    let deadline = tokio::time::Instant::now() + IO;
    loop {
        let (entered, closed) = target.hang_sessions.snapshot();
        if predicate(&entered, &closed) {
            return (entered, closed);
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "{label}: hang sessions entered={entered:?} closed={closed:?}"
        );
        sleep(Duration::from_millis(5)).await;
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

async fn connect_echo_round_trip(proxy: SocketAddr, authority: &str, payload: &[u8]) -> Vec<u8> {
    let (mut tunnel, head) = http_connect(proxy, authority).await;
    assert!(
        head.starts_with(b"HTTP/1.1 200 "),
        "CONNECT failed: {}",
        String::from_utf8_lossy(&head)
    );
    timeout(IO, tunnel.write_all(payload))
        .await
        .expect("payload write timeout")
        .expect("payload write failed");
    let mut echoed = vec![0u8; payload.len()];
    read_exact_timed(&mut tunnel, &mut echoed).await;
    let _ = tunnel.shutdown().await;
    drop(tunnel);
    echoed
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn on_demand_probe_wakes_idle_group_refreshes_health_and_rejects_unknown_and_stopped_groups()
{
    let health = spawn_http_target(TargetMode::Ok).await;
    let alpha = spawn_http_named(false, 0, None).await;
    let health_url = format!("http://127.0.0.1:{}/health", health.addr.port());
    let proxies = http_node("alpha", alpha.addr.port(), "");
    let groups = format!(
        "{}{}",
        automatic_group("auto", "url-test", "alpha", &health_url, 300, 2, false),
        "  - {name: manual, type: select, proxies: [alpha]}\n"
    );
    let manual_declared = groups.contains("name: manual");
    let source = yaml_config(&proxies, &groups, "  - MATCH,auto\n");
    let (engine, _proxy) = started(&source, None).await;
    assert!(manual_declared);

    let initial = wait_health(&engine, "initial idle automatic round", |h| {
        h.generation == 1
            && h.groups["auto"].completed_rounds == 1
            && h.groups["auto"].nodes["alpha"].attempts == 1
            && h.groups["auto"].nodes["alpha"].alive
    })
    .await;
    assert_eq!(initial.groups["auto"].nodes["alpha"].outcome, "HEALTH_OK");
    assert_eq!(
        initial.groups["auto"].nodes["alpha"].consecutive_failures,
        0
    );
    assert_eq!(health.requests.load(Ordering::SeqCst), 1);
    let active = engine.explain("example.test", 80).unwrap();
    assert_eq!(active["executable"], true);
    assert_eq!(active["node"], "alpha");

    // The configured interval is five minutes; this refresh must be driven by
    // the explicit request while the owning task is idle between rounds.
    health.set_mode(TargetMode::Status503);
    let failed = timeout(IO, engine.probe_group_now("auto"))
        .await
        .expect("on-demand probe did not wake the idle group")
        .expect("a committed round with a failed probe is still a refresh");
    let failed_node = &failed.nodes["alpha"];
    assert_eq!(failed.kind, "url-test");
    assert_eq!(failed.completed_rounds, 2);
    assert!(!failed_node.alive);
    assert_eq!(failed_node.latency_ms, None);
    assert_eq!(failed_node.outcome, "HEALTH_HTTP_UNEXPECTED_STATUS");
    assert_eq!(failed_node.attempts, 2);
    assert_eq!(failed_node.consecutive_failures, 1);
    assert_eq!(engine.health().groups["auto"], failed);
    assert_eq!(health.requests.load(Ordering::SeqCst), 2);
    let denied = engine.explain("example.test", 80).unwrap();
    assert_eq!(denied["executable"], false);
    assert_eq!(denied["reason"], "NO_AVAILABLE_PROXY");

    health.set_mode(TargetMode::Ok);
    let recovered = timeout(IO, engine.probe_group_now("auto"))
        .await
        .expect("second on-demand probe did not wake the idle group")
        .expect("recovered probe round");
    let recovered_node = &recovered.nodes["alpha"];
    assert_eq!(recovered.kind, "url-test");
    assert_eq!(recovered.completed_rounds, 3);
    assert!(recovered_node.alive);
    assert!(recovered_node.latency_ms.is_some());
    assert_eq!(recovered_node.outcome, "HEALTH_OK");
    assert_eq!(recovered_node.attempts, 3);
    assert_eq!(recovered_node.consecutive_failures, 0);
    assert_eq!(engine.health().groups["auto"], recovered);
    assert_eq!(health.requests.load(Ordering::SeqCst), 3);
    let restored = engine.explain("example.test", 80).unwrap();
    assert_eq!(restored["executable"], true);
    assert_eq!(restored["node"], "alpha");

    let unknown = timeout(IO, engine.probe_group_now("missing"))
        .await
        .expect("unknown group rejection")
        .expect_err("unknown group cannot be probed");
    assert_eq!(unknown.code, "GROUP_NOT_FOUND");
    assert_eq!(
        unknown.message,
        "no automatic group with this name is configured in this generation"
    );
    let manual = timeout(IO, engine.probe_group_now("manual"))
        .await
        .expect("manual group rejection")
        .expect_err("manual group cannot be probed");
    assert_eq!(manual.code, "GROUP_NOT_FOUND");
    assert_eq!(
        manual.message,
        "no automatic group with this name is configured in this generation"
    );
    assert_eq!(health.requests.load(Ordering::SeqCst), 3);
    assert_eq!(engine.health().groups["auto"].completed_rounds, 3);

    stop_engine(&engine).await;
    let stopped = timeout(IO, engine.probe_group_now("auto"))
        .await
        .expect("stopped rejection")
        .expect_err("stopped engine cannot schedule a probe");
    assert_eq!(stopped.code, "GROUP_HEALTH_UNAVAILABLE");
    assert_eq!(
        stopped.message,
        "no active automatic-group probe runtime is available for this generation"
    );
    assert_eq!(health.requests.load(Ordering::SeqCst), 3);
    drop(health);
    drop(alpha);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn on_demand_woken_round_counts_its_waiter_in_bounded_outstanding_requests() {
    let health = spawn_http_target(TargetMode::Ok).await;
    // Keep the probe in flight long enough to fill the queue, while the long
    // interval leaves no periodic round competing with the manual wakeup.
    let alpha = spawn_http_named(false, 5_000, None).await;
    let health_url = format!("http://127.0.0.1:{}/health", health.addr.port());
    let proxies = http_node("alpha", alpha.addr.port(), "");
    let groups = automatic_group("auto", "url-test", "alpha", &health_url, 60_000, 30, false);
    let source = yaml_config(&proxies, &groups, "  - MATCH,auto\n");
    let (engine, _proxy) = started(&source, None).await;
    let engine = Arc::new(engine);
    let initial = wait_health(&engine, "initial delayed probe", |h| {
        h.generation == 1
            && h.groups["auto"].completed_rounds == 1
            && h.groups["auto"].nodes["alpha"].alive
    })
    .await;
    assert_eq!(initial.groups["auto"].nodes["alpha"].attempts, 1);
    assert_eq!(alpha.hits.load(Ordering::SeqCst), 1);

    // This caller wakes round 2. Once selected by run_group it is no longer
    // buffered in the channel, but must still consume one of the 16 permits.
    let leading_engine = engine.clone();
    let leading = tokio::spawn(async move { leading_engine.probe_group_now("auto").await });
    let deadline = tokio::time::Instant::now() + IO;
    while alpha.hits.load(Ordering::SeqCst) < 2 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "woken round did not start"
        );
        sleep(Duration::from_millis(5)).await;
    }

    let (done_tx, mut done_rx) =
        mpsc::channel::<Result<u64, String>>(MAX_ON_DEMAND_PROBES_PER_GROUP);
    let mut extras = Vec::new();
    for _ in 0..MAX_ON_DEMAND_PROBES_PER_GROUP {
        let caller = engine.clone();
        let done = done_tx.clone();
        extras.push(tokio::spawn(async move {
            let observed = caller
                .probe_group_now("auto")
                .await
                .map(|snapshot| snapshot.completed_rounds)
                .map_err(|error| error.code);
            let _ = done.send(observed).await;
        }));
    }
    drop(done_tx);
    let refused = timeout(SAFETY, done_rx.recv())
        .await
        .expect("overflow response timed out")
        .expect("overflow task did not report");
    assert_eq!(refused, Err("GROUP_HEALTH_BUSY".to_owned()));
    assert_eq!(alpha.hits.load(Ordering::SeqCst), 2);
    assert_eq!(health.requests.load(Ordering::SeqCst), 1);

    let leading = timeout(SAFETY, leading)
        .await
        .expect("leading refresh timed out")
        .expect("leading task panicked")
        .expect("leading refresh should commit round 2");
    assert_eq!(leading.completed_rounds, 2);
    assert!(leading.nodes["alpha"].alive);
    for _ in 0..MAX_ON_DEMAND_PROBES_PER_GROUP - 1 {
        let joined = timeout(SAFETY, done_rx.recv())
            .await
            .expect("joined refresh timed out")
            .expect("joined task did not report");
        assert_eq!(joined, Ok(2));
    }
    for extra in extras {
        timeout(SAFETY, extra)
            .await
            .expect("extra task did not finish")
            .expect("extra task panicked");
    }
    assert!(timeout(IO, done_rx.recv())
        .await
        .expect("channel close timed out")
        .is_none());
    assert_eq!(alpha.hits.load(Ordering::SeqCst), 2);
    assert_eq!(health.requests.load(Ordering::SeqCst), 2);
    stop_engine(&engine).await;
    drop(engine);
    drop(health);
    drop(alpha);
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn on_demand_probes_coalesce_with_an_inflight_round_and_bound_the_waiting_queue() {
    let health = spawn_http_target(TargetMode::Ok).await;
    let gate = Arc::new(Gate::new());
    let alpha = spawn_http_named(false, 0, Some(gate.clone())).await;
    let health_url = format!("http://127.0.0.1:{}/health", health.addr.port());
    let proxies = http_node("alpha", alpha.addr.port(), "");
    let groups = automatic_group("auto", "url-test", "alpha", &health_url, 300, 30, false);
    let source = yaml_config(&proxies, &groups, "  - MATCH,auto\n");
    let (engine, _proxy) = started(&source, None).await;
    wait_at_least(&alpha.hits, 1, "blocked initial automatic probe").await;
    assert_eq!(alpha.released.load(Ordering::SeqCst), 0);
    assert_eq!(engine.health().groups["auto"].completed_rounds, 0);

    let (done_tx, mut done_rx) = mpsc::unbounded_channel();
    let started = Arc::new(AtomicUsize::new(0));
    let request_total = MAX_ON_DEMAND_PROBES_PER_GROUP + 1;
    let mut handles: Vec<Option<JoinHandle<Result<FullGroupHealthSnapshot, String>>>> =
        Vec::with_capacity(request_total);
    for index in 0..request_total {
        let engine = engine.clone();
        let started = started.clone();
        let done_tx = done_tx.clone();
        handles.push(Some(tokio::spawn(async move {
            started.fetch_add(1, Ordering::SeqCst);
            let result = engine.probe_group_now("auto").await.map_err(|e| e.code);
            let _ = done_tx.send(index);
            result
        })));
    }
    // While the gate is closed no request can succeed. The first completed
    // request must therefore be the overflow request rejected by try_send.
    let busy_index = timeout(IO, done_rx.recv())
        .await
        .expect("neither a bounded request nor a busy error completed")
        .expect("request completion channel closed");
    assert_eq!(started.load(Ordering::SeqCst), request_total);
    let busy_handle = handles[busy_index]
        .take()
        .expect("completed request has one task handle");
    let busy_result = timeout(IO, busy_handle)
        .await
        .expect("busy request join timed out")
        .expect("busy request task panicked");
    let busy_error = busy_result.expect_err("busy request must not be queued");
    assert_eq!(busy_error, "GROUP_HEALTH_BUSY");
    let mut waiting: Vec<JoinHandle<Result<FullGroupHealthSnapshot, String>>> = handles
        .into_iter()
        .enumerate()
        .filter_map(|(index, handle)| {
            if index == busy_index {
                None
            } else {
                Some(handle.expect("only the busy request completed while gated"))
            }
        })
        .collect();
    assert_eq!(waiting.len(), MAX_ON_DEMAND_PROBES_PER_GROUP);
    assert!(done_rx.try_recv().is_err());
    assert_eq!(alpha.hits.load(Ordering::SeqCst), 1);
    assert_eq!(health.requests.load(Ordering::SeqCst), 0);

    // Cancelling a client future drops only its queued request. The owning
    // scheduled round remains in flight for the other waiters.
    let cancelled = waiting.pop().expect("one accepted waiter");
    cancelled.abort();
    assert!(cancelled
        .await
        .expect_err("aborted waiter cannot return a snapshot")
        .is_cancelled());
    assert_eq!(waiting.len(), MAX_ON_DEMAND_PROBES_PER_GROUP - 1);
    assert_eq!(engine.health().groups["auto"].completed_rounds, 0);

    gate.open();
    let mut snapshots = Vec::new();
    for waiter in waiting {
        let snapshot = timeout(IO, waiter)
            .await
            .expect("coalesced on-demand waiter timed out")
            .expect("waiter task panicked")
            .expect("gated round should commit and wake all remaining waiters");
        snapshots.push(snapshot);
    }
    assert_eq!(snapshots.len(), MAX_ON_DEMAND_PROBES_PER_GROUP - 1);
    for snapshot in &snapshots {
        assert_eq!(snapshot, &snapshots[0]);
    }
    let coalesced = &snapshots[0];
    assert_eq!(coalesced.kind, "url-test");
    let node = &coalesced.nodes["alpha"];
    assert!(node.alive);
    assert_eq!(node.outcome, "HEALTH_OK");
    assert_eq!(node.attempts, 1);
    assert_eq!(coalesced.completed_rounds, 1);
    assert_eq!(node.consecutive_failures, 0);
    // All waiters shared the one already-running round, not one probe each.
    assert_eq!(alpha.hits.load(Ordering::SeqCst), 1);
    assert_eq!(health.requests.load(Ordering::SeqCst), 1);

    // A fresh accepted request after the round wakes a new single round.
    let refreshed = timeout(IO, engine.probe_group_now("auto"))
        .await
        .expect("post-round on-demand refresh timed out")
        .expect("post-round refresh should succeed");
    assert_eq!(refreshed.kind, "url-test");
    assert_eq!(refreshed.completed_rounds, 2);
    assert_eq!(refreshed.nodes["alpha"].attempts, 2);
    assert!(refreshed.nodes["alpha"].alive);
    assert_eq!(refreshed.nodes["alpha"].outcome, "HEALTH_OK");
    assert_eq!(alpha.hits.load(Ordering::SeqCst), 2);
    assert_eq!(health.requests.load(Ordering::SeqCst), 2);
    stop_engine(&engine).await;
    drop(health);
    drop(alpha);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reload_and_stop_cancel_on_demand_waiters_without_committing_retired_rounds() {
    let health = spawn_http_target(TargetMode::Ok).await;
    let reload_gate = Arc::new(Gate::new());
    let old_proxy = spawn_http_named(false, 0, Some(reload_gate.clone())).await;
    let new_proxy = spawn_http_named(false, 0, None).await;
    let stop_gate = Arc::new(Gate::new());
    let stop_proxy = spawn_http_named(false, 0, Some(stop_gate.clone())).await;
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
    let stop_groups = automatic_group("auto", "url-test", "n-stop", &health_url, 30, 30, false);
    let stop_source = yaml_config(
        &http_node("n-stop", stop_proxy.addr.port(), ""),
        &stop_groups,
        "  - MATCH,auto\n",
    );
    let (engine, _proxy) = started(&old_source, None).await;
    wait_at_least(&old_proxy.hits, 1, "blocked old generation probe").await;
    assert_eq!(old_proxy.released.load(Ordering::SeqCst), 0);
    let before = engine.health();
    assert_eq!(before.generation, 1);
    assert_eq!(before.groups["auto"].completed_rounds, 0);

    // This task increments the counter immediately before polling the public
    // method; the method queues synchronously before its first await point.
    let entered = Arc::new(AtomicUsize::new(0));
    let waiter_engine = engine.clone();
    let waiter_entered = entered.clone();
    let old_waiter = tokio::spawn(async move {
        waiter_entered.fetch_add(1, Ordering::SeqCst);
        waiter_engine
            .probe_group_now("auto")
            .await
            .map_err(|error| error.code)
    });
    wait_at_least(&entered, 1, "old generation on-demand waiter").await;
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    assert!(!old_waiter.is_finished());
    let receipt = engine
        .reload_config(&new_source)
        .expect("valid replacement");
    assert_eq!(receipt.generation, 2);
    let retired_error = timeout(IO, old_waiter)
        .await
        .expect("retired waiter did not wake")
        .expect("waiter task panicked")
        .expect_err("retired generation waiter must not receive a snapshot");
    assert_eq!(retired_error, "GROUP_HEALTH_UNAVAILABLE");
    wait_at_least(&new_proxy.hits, 1, "new generation probe started").await;
    wait_health(&engine, "new generation healthy", |h| {
        h.generation == 2 && h.groups["auto"].nodes["n-new"].alive
    })
    .await;

    // Release the retired synthetic peer only after the replacement commits.
    // Its old outcome and the old waiter must not enter generation two.
    reload_gate.open();
    wait_at_least(&old_proxy.released, 1, "retired peer released").await;
    sleep(Duration::from_millis(200)).await;
    let after_reload = engine.health();
    assert_eq!(after_reload.generation, 2);
    assert_eq!(after_reload.groups["auto"].completed_rounds, 1);
    assert!(!after_reload.groups["auto"].nodes.contains_key("n-old"));
    assert_eq!(
        after_reload.groups["auto"].nodes["n-new"].outcome,
        "HEALTH_OK"
    );
    let refreshed = timeout(IO, engine.probe_group_now("auto"))
        .await
        .expect("generation two on-demand refresh timed out")
        .expect("generation two should commit a fresh round");
    assert_eq!(refreshed.kind, "url-test");
    assert_eq!(refreshed.completed_rounds, 2);
    assert_eq!(refreshed.nodes["n-new"].attempts, 2);
    assert!(refreshed.nodes["n-new"].alive);

    let receipt = engine
        .reload_config(&stop_source)
        .expect("third generation");
    assert_eq!(receipt.generation, 3);
    wait_at_least(&stop_proxy.hits, 1, "blocked third generation probe").await;
    assert_eq!(stop_proxy.released.load(Ordering::SeqCst), 0);
    let stop_entered = Arc::new(AtomicUsize::new(0));
    let stop_waiter_engine = engine.clone();
    let stop_waiter_entered = stop_entered.clone();
    let stop_waiter = tokio::spawn(async move {
        stop_waiter_entered.fetch_add(1, Ordering::SeqCst);
        stop_waiter_engine
            .probe_group_now("auto")
            .await
            .map_err(|error| error.code)
    });
    wait_at_least(&stop_entered, 1, "third generation on-demand waiter").await;
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    assert!(!stop_waiter.is_finished());
    stop_engine(&engine).await;
    let stopped_error = timeout(IO, stop_waiter)
        .await
        .expect("stop did not wake the on-demand waiter")
        .expect("waiter task panicked")
        .expect_err("stopped generation cannot commit a snapshot");
    assert_eq!(stopped_error, "GROUP_HEALTH_UNAVAILABLE");
    stop_gate.open();
    wait_at_least(&stop_proxy.released, 1, "stopped peer released").await;
    sleep(Duration::from_millis(200)).await;
    let stopped = engine.health();
    assert_eq!(stopped.generation, 3);
    assert_eq!(stopped.groups["auto"].completed_rounds, 0);
    let stopped_node = &stopped.groups["auto"].nodes["n-stop"];
    assert!(!stopped_node.alive);
    assert_eq!(stopped_node.attempts, 0);
    assert_eq!(stopped_node.outcome, "NOT_YET_PROBED");
    let after_stop = timeout(IO, engine.probe_group_now("auto"))
        .await
        .expect("stopped rejection timed out")
        .expect_err("stopped engine cannot schedule");
    assert_eq!(after_stop.code, "GROUP_HEALTH_UNAVAILABLE");
    drop(health);
    drop(old_proxy);
    drop(new_proxy);
    drop(stop_proxy);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_on_demand_requests_after_commit_share_a_new_single_round() {
    let health = spawn_http_target(TargetMode::Ok).await;
    let alpha = spawn_http_named(false, 300, None).await;
    let health_url = format!("http://127.0.0.1:{}/health", health.addr.port());
    let proxies = http_node("alpha", alpha.addr.port(), "");
    let groups = automatic_group("auto", "url-test", "alpha", &health_url, 300, 30, false);
    let source = yaml_config(&proxies, &groups, "  - MATCH,auto\n");
    let (engine, _proxy) = started(&source, None).await;
    let initial = wait_health(&engine, "initial delayed probe", |h| {
        h.generation == 1
            && h.groups["auto"].completed_rounds == 1
            && h.groups["auto"].nodes["alpha"].alive
            && h.groups["auto"].nodes["alpha"].attempts == 1
    })
    .await;
    assert_eq!(initial.groups["auto"].nodes["alpha"].outcome, "HEALTH_OK");
    assert_eq!(alpha.hits.load(Ordering::SeqCst), 1);
    assert_eq!(health.requests.load(Ordering::SeqCst), 1);

    // Both requests arrive while the group task is idle after the initial
    // commit. The first wakes a new round; the second must join that round
    // rather than driving an overlapping probe or committing a third round.
    let (left, right) = timeout(IO, async {
        tokio::join!(
            engine.probe_group_now("auto"),
            engine.probe_group_now("auto")
        )
    })
    .await
    .expect("concurrent on-demand refresh timed out");
    let left = left.expect("first refresh should commit");
    let right = right.expect("second refresh should join the same commit");
    assert_eq!(left, right);
    assert_eq!(left.kind, "url-test");
    assert_eq!(left.completed_rounds, 2);
    assert!(left.nodes["alpha"].alive);
    assert_eq!(left.nodes["alpha"].outcome, "HEALTH_OK");
    assert_eq!(left.nodes["alpha"].attempts, 2);
    assert_eq!(left.nodes["alpha"].consecutive_failures, 0);
    assert_eq!(alpha.hits.load(Ordering::SeqCst), 2);
    assert_eq!(health.requests.load(Ordering::SeqCst), 2);
    assert_eq!(engine.health().groups["auto"], left);

    // The queue drained after that commit, so a later caller can wake round 3.
    let next = timeout(IO, engine.probe_group_now("auto"))
        .await
        .expect("later refresh timed out")
        .expect("later refresh should commit");
    assert_eq!(next.kind, "url-test");
    assert_eq!(next.completed_rounds, 3);
    assert_eq!(next.nodes["alpha"].attempts, 3);
    assert!(next.nodes["alpha"].alive);
    assert_eq!(alpha.hits.load(Ordering::SeqCst), 3);
    assert_eq!(health.requests.load(Ordering::SeqCst), 3);
    stop_engine(&engine).await;
    drop(health);
    drop(alpha);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lazy_default_and_null_groups_never_auto_probe_and_explicit_refresh_is_exact() {
    let health = spawn_http_target(TargetMode::Ok).await;
    let alpha = spawn_http_named(false, 0, None).await;
    let health_url = format!("http://127.0.0.1:{}/health", health.addr.port());
    let proxies = http_node("alpha", alpha.addr.port(), "");
    let explicit = automatic_group("explicit", "url-test", "alpha", &health_url, 1, 1, true);
    let default = automatic_group("default", "fallback", "alpha", &health_url, 1, 1, true)
        .replace(", lazy: true", "");
    let implicit_null = automatic_group(
        "implicit_null",
        "url-test",
        "alpha",
        &health_url,
        1,
        1,
        true,
    )
    .replace(", lazy: true", ", lazy: null");
    assert!(!default.contains("lazy"));
    assert!(implicit_null.contains("lazy: null"));
    let groups = format!("{explicit}{default}{implicit_null}");
    let source = yaml_config(&proxies, &groups, "  - MATCH,explicit\n");
    let (engine, _proxy) = started(&source, None).await;

    // One full one-second interval plus margin: a lazy group must not dial at
    // activation or arm a periodic timer even when its interval is exhausted.
    sleep(Duration::from_millis(1150)).await;
    let idle = engine.health();
    assert_eq!(idle.generation, 1);
    for (name, kind) in [
        ("explicit", "url-test"),
        ("default", "fallback"),
        ("implicit_null", "url-test"),
    ] {
        let group = &idle.groups[name];
        assert_eq!(group.kind, kind);
        assert_eq!(group.completed_rounds, 0);
        let node = &group.nodes["alpha"];
        assert!(!node.alive);
        assert_eq!(node.latency_ms, None);
        assert_eq!(node.outcome, "NOT_YET_PROBED");
        assert_eq!(node.attempts, 0);
        assert_eq!(node.consecutive_failures, 0);
    }
    assert_eq!(alpha.hits.load(Ordering::SeqCst), 0);
    assert_eq!(health.requests.load(Ordering::SeqCst), 0);
    let before_first = engine.explain("example.test", 80).unwrap();
    assert_eq!(before_first["executable"], false);
    assert_eq!(before_first["reason"], "NO_AVAILABLE_PROXY");

    let first = timeout(IO, engine.probe_group_now("explicit"))
        .await
        .expect("explicit lazy probe timed out")
        .expect("explicit lazy probe should commit one round");
    assert_eq!(first.kind, "url-test");
    assert_eq!(first.completed_rounds, 1);
    assert_eq!(first.nodes.len(), 1);
    let node = &first.nodes["alpha"];
    assert!(node.alive);
    assert!(node.latency_ms.is_some());
    assert_eq!(node.outcome, "HEALTH_OK");
    assert_eq!(node.attempts, 1);
    assert_eq!(node.consecutive_failures, 0);
    assert_eq!(engine.health().groups["explicit"], first);
    assert_eq!(alpha.hits.load(Ordering::SeqCst), 1);
    assert_eq!(health.requests.load(Ordering::SeqCst), 1);
    for name in ["default", "implicit_null"] {
        assert_eq!(engine.health().groups[name].completed_rounds, 0);
        assert_eq!(engine.health().groups[name].nodes["alpha"].attempts, 0);
    }

    // Lazy is explicit-only, not delayed startup. The committed observation is
    // deliberately retained until the caller refreshes it; no timer fires.
    sleep(Duration::from_millis(1250)).await;
    assert_eq!(alpha.hits.load(Ordering::SeqCst), 1);
    assert_eq!(health.requests.load(Ordering::SeqCst), 1);
    let retained = engine.health();
    assert_eq!(retained.generation, 1);
    assert_eq!(retained.groups["explicit"], first);
    let after_first = engine.explain("example.test", 80).unwrap();
    assert_eq!(after_first["executable"], true);
    assert_eq!(after_first["node"], "alpha");

    let default_first = timeout(IO, engine.probe_group_now("default"))
        .await
        .expect("omitted-lazy explicit probe timed out")
        .expect("omitted lazy defaults to explicit-only and should commit");
    assert_eq!(default_first.kind, "fallback");
    assert_eq!(default_first.completed_rounds, 1);
    assert!(default_first.nodes["alpha"].alive);
    assert_eq!(default_first.nodes["alpha"].attempts, 1);
    assert_eq!(alpha.hits.load(Ordering::SeqCst), 2);
    assert_eq!(engine.health().groups["explicit"], first);
    assert_eq!(engine.health().groups["implicit_null"].completed_rounds, 0);

    let null_first = timeout(IO, engine.probe_group_now("implicit_null"))
        .await
        .expect("null-lazy explicit probe timed out")
        .expect("null lazy uses the default explicit-only mode");
    assert_eq!(null_first.kind, "url-test");
    assert_eq!(null_first.completed_rounds, 1);
    assert!(null_first.nodes["alpha"].alive);
    assert_eq!(alpha.hits.load(Ordering::SeqCst), 3);
    assert_eq!(health.requests.load(Ordering::SeqCst), 3);
    assert_eq!(engine.health().groups["explicit"], first);
    assert_eq!(engine.health().groups["default"], default_first);

    // Existing failure/outcome/threshold semantics still apply per explicit
    // round; only the scheduler differs. The last good observation is not
    // refreshed behind the caller's back.
    health.set_mode(TargetMode::Status503);
    let failed = timeout(IO, engine.probe_group_now("explicit"))
        .await
        .expect("failed lazy refresh timed out")
        .expect("a committed failed round is still an explicit refresh");
    assert_eq!(failed.kind, "url-test");
    assert_eq!(failed.completed_rounds, 2);
    let failed_node = &failed.nodes["alpha"];
    assert!(!failed_node.alive);
    assert_eq!(failed_node.latency_ms, None);
    assert_eq!(failed_node.outcome, "HEALTH_HTTP_UNEXPECTED_STATUS");
    assert_eq!(failed_node.attempts, 2);
    assert_eq!(failed_node.consecutive_failures, 1);
    assert_eq!(alpha.hits.load(Ordering::SeqCst), 4);
    assert_eq!(health.requests.load(Ordering::SeqCst), 4);
    let denied = engine.explain("example.test", 80).unwrap();
    assert_eq!(denied["executable"], false);
    assert_eq!(denied["reason"], "NO_AVAILABLE_PROXY");

    health.set_mode(TargetMode::Ok);
    let recovered = timeout(IO, engine.probe_group_now("explicit"))
        .await
        .expect("recovery lazy refresh timed out")
        .expect("recovered explicit round should commit");
    assert_eq!(recovered.kind, "url-test");
    assert_eq!(recovered.completed_rounds, 3);
    let recovered_node = &recovered.nodes["alpha"];
    assert!(recovered_node.alive);
    assert!(recovered_node.latency_ms.is_some());
    assert_eq!(recovered_node.outcome, "HEALTH_OK");
    assert_eq!(recovered_node.attempts, 3);
    assert_eq!(recovered_node.consecutive_failures, 0);
    assert_eq!(alpha.hits.load(Ordering::SeqCst), 5);
    assert_eq!(health.requests.load(Ordering::SeqCst), 5);
    assert_eq!(engine.health().groups["explicit"], recovered);
    assert_eq!(engine.explain("example.test", 80).unwrap()["node"], "alpha");
    stop_engine(&engine).await;
    drop(health);
    drop(alpha);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reload_from_eager_to_lazy_and_stop_cancel_rounds_without_auto_or_late_commits() {
    let health = spawn_http_target(TargetMode::Ok).await;
    let old_gate = Arc::new(Gate::new());
    let old_proxy = spawn_http_named(false, 0, Some(old_gate.clone())).await;
    let new_proxy = spawn_http_named(false, 0, None).await;
    let stop_gate = Arc::new(Gate::new());
    let stop_proxy = spawn_http_named(false, 0, Some(stop_gate.clone())).await;
    let health_url = format!("http://127.0.0.1:{}/health", health.addr.port());
    let old_source = yaml_config(
        &http_node("n-old", old_proxy.addr.port(), ""),
        &automatic_group("auto", "url-test", "n-old", &health_url, 30, 30, false),
        "  - MATCH,auto\n",
    );
    let new_source = yaml_config(
        &http_node("n-new", new_proxy.addr.port(), ""),
        &automatic_group("auto", "url-test", "n-new", &health_url, 1, 1, true),
        "  - MATCH,auto\n",
    );
    let stop_source = yaml_config(
        &http_node("n-stop", stop_proxy.addr.port(), ""),
        &automatic_group("auto", "url-test", "n-stop", &health_url, 30, 30, true),
        "  - MATCH,auto\n",
    );

    let (engine, _proxy) = started(&old_source, None).await;
    wait_at_least(&old_proxy.hits, 1, "eager generation started a gated probe").await;
    let before = engine.health();
    assert_eq!(before.generation, 1);
    assert_eq!(before.groups["auto"].completed_rounds, 0);
    assert_eq!(old_proxy.released.load(Ordering::SeqCst), 0);

    let receipt = engine
        .reload_config(&new_source)
        .expect("lazy generation accepted at reload");
    assert_eq!(receipt.generation, 2);
    let initial = engine.health();
    assert_eq!(initial.generation, 2);
    assert_eq!(initial.groups["auto"].completed_rounds, 0);
    let node = &initial.groups["auto"].nodes["n-new"];
    assert!(!node.alive);
    assert_eq!(node.outcome, "NOT_YET_PROBED");
    assert_eq!(node.attempts, 0);
    assert_eq!(node.consecutive_failures, 0);
    sleep(Duration::from_millis(300)).await;
    assert_eq!(new_proxy.hits.load(Ordering::SeqCst), 0);

    // Releasing the retired peer after the reload must not publish its old
    // outcome or wake an automatic round in the lazy replacement.
    old_gate.open();
    wait_at_least(&old_proxy.released, 1, "retired eager peer released").await;
    sleep(Duration::from_millis(200)).await;
    let after_retired = engine.health();
    assert_eq!(after_retired.generation, 2);
    assert_eq!(after_retired.groups["auto"].completed_rounds, 0);
    assert_eq!(after_retired.groups["auto"].nodes["n-new"].attempts, 0);
    assert_eq!(
        after_retired.groups["auto"].nodes["n-new"].outcome,
        "NOT_YET_PROBED"
    );
    assert!(!after_retired.groups["auto"].nodes.contains_key("n-old"));
    assert_eq!(new_proxy.hits.load(Ordering::SeqCst), 0);

    let observed = timeout(IO, engine.probe_group_now("auto"))
        .await
        .expect("generation two explicit lazy probe timed out")
        .expect("generation two lazy group should commit on demand");
    assert_eq!(observed.completed_rounds, 1);
    assert_eq!(observed.nodes["n-new"].attempts, 1);
    assert_eq!(observed.nodes["n-new"].outcome, "HEALTH_OK");
    assert!(observed.nodes["n-new"].alive);
    assert_eq!(new_proxy.hits.load(Ordering::SeqCst), 1);

    let receipt = engine
        .reload_config(&stop_source)
        .expect("third lazy generation accepted");
    assert_eq!(receipt.generation, 3);
    let initial = engine.health();
    assert_eq!(initial.generation, 3);
    assert_eq!(initial.groups["auto"].completed_rounds, 0);
    assert_eq!(
        initial.groups["auto"].nodes["n-stop"].outcome,
        "NOT_YET_PROBED"
    );
    sleep(Duration::from_millis(200)).await;
    assert_eq!(stop_proxy.hits.load(Ordering::SeqCst), 0);
    assert_eq!(new_proxy.hits.load(Ordering::SeqCst), 1);

    let waiter_engine = engine.clone();
    let waiter = tokio::spawn(async move {
        waiter_engine
            .probe_group_now("auto")
            .await
            .map_err(|error| error.code)
    });
    wait_at_least(
        &stop_proxy.hits,
        1,
        "explicit lazy round reached gated peer",
    )
    .await;
    assert_eq!(stop_proxy.released.load(Ordering::SeqCst), 0);
    assert_eq!(engine.health().groups["auto"].completed_rounds, 0);
    stop_engine(&engine).await;
    let stopped_error = timeout(IO, waiter)
        .await
        .expect("stop did not wake explicit lazy waiter")
        .expect("waiter task panicked")
        .expect_err("stopped lazy group cannot commit");
    assert_eq!(stopped_error, "GROUP_HEALTH_UNAVAILABLE");
    stop_gate.open();
    wait_at_least(&stop_proxy.released, 1, "stopped lazy peer released").await;
    sleep(Duration::from_millis(200)).await;
    let stopped = engine.health();
    assert_eq!(stopped.generation, 3);
    assert_eq!(stopped.groups["auto"].completed_rounds, 0);
    let node = &stopped.groups["auto"].nodes["n-stop"];
    assert!(!node.alive);
    assert_eq!(node.latency_ms, None);
    assert_eq!(node.outcome, "NOT_YET_PROBED");
    assert_eq!(node.attempts, 0);
    assert_eq!(node.consecutive_failures, 0);
    assert_eq!(stop_proxy.hits.load(Ordering::SeqCst), 1);
    let unavailable = timeout(IO, engine.probe_group_now("auto"))
        .await
        .expect("stopped lazy probe rejection timed out")
        .expect_err("stopped lazy group has no active runtime");
    assert_eq!(unavailable.code, "GROUP_HEALTH_UNAVAILABLE");
    drop(health);
    drop(old_proxy);
    drop(new_proxy);
    drop(stop_proxy);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lazy_first_explicit_round_coalesces_concurrent_waiters_without_a_followup_round() {
    let health = spawn_http_target(TargetMode::Ok).await;
    let gate = Arc::new(Gate::new());
    let alpha = spawn_http_named(false, 0, Some(gate.clone())).await;
    let health_url = format!("http://127.0.0.1:{}/health", health.addr.port());
    let source = yaml_config(
        &http_node("alpha", alpha.addr.port(), ""),
        &automatic_group("auto", "url-test", "alpha", &health_url, 30, 30, true),
        "  - MATCH,auto\n",
    );
    let (engine, _proxy) = started(&source, None).await;
    sleep(Duration::from_millis(100)).await;
    assert_eq!(alpha.hits.load(Ordering::SeqCst), 0);
    assert_eq!(health.requests.load(Ordering::SeqCst), 0);

    let entered = Arc::new(AtomicUsize::new(0));
    let mut waiters = Vec::new();
    for _ in 0..3 {
        let engine = engine.clone();
        let entered = entered.clone();
        waiters.push(tokio::spawn(async move {
            entered.fetch_add(1, Ordering::SeqCst);
            engine
                .probe_group_now("auto")
                .await
                .map_err(|error| error.code)
        }));
    }
    wait_at_least(&entered, 3, "lazy explicit waiter tasks entered").await;
    wait_at_least(
        &alpha.hits,
        1,
        "first lazy explicit probe reached gated peer",
    )
    .await;
    sleep(Duration::from_millis(50)).await;
    assert_eq!(alpha.hits.load(Ordering::SeqCst), 1);
    assert_eq!(alpha.released.load(Ordering::SeqCst), 0);
    assert_eq!(engine.health().groups["auto"].completed_rounds, 0);
    for waiter in &waiters {
        assert!(
            !waiter.is_finished(),
            "gated lazy waiters must stay pending"
        );
    }

    gate.open();
    let mut snapshots = Vec::new();
    for waiter in waiters {
        let snapshot = timeout(IO, waiter)
            .await
            .expect("coalesced lazy waiter timed out")
            .expect("lazy waiter task panicked")
            .expect("shared lazy round should commit for every waiter");
        snapshots.push(snapshot);
    }
    for snapshot in &snapshots {
        assert_eq!(snapshot, &snapshots[0]);
    }
    let first = &snapshots[0];
    assert_eq!(first.kind, "url-test");
    assert_eq!(first.completed_rounds, 1);
    assert_eq!(first.nodes.len(), 1);
    let node = &first.nodes["alpha"];
    assert!(node.alive);
    assert!(node.latency_ms.is_some());
    assert_eq!(node.outcome, "HEALTH_OK");
    assert_eq!(node.attempts, 1);
    assert_eq!(node.consecutive_failures, 0);
    assert_eq!(alpha.hits.load(Ordering::SeqCst), 1);
    assert_eq!(health.requests.load(Ordering::SeqCst), 1);
    assert_eq!(engine.health().groups["auto"], snapshots[0]);

    // Draining the waiters must not leave an extra round queued behind the
    // shared commit; a later explicit call is still required for round 2.
    sleep(Duration::from_millis(250)).await;
    assert_eq!(alpha.hits.load(Ordering::SeqCst), 1);
    assert_eq!(health.requests.load(Ordering::SeqCst), 1);
    assert_eq!(engine.health().groups["auto"].completed_rounds, 1);
    let second = timeout(IO, engine.probe_group_now("auto"))
        .await
        .expect("fresh lazy refresh timed out")
        .expect("fresh explicit refresh should commit");
    assert_eq!(second.completed_rounds, 2);
    assert_eq!(second.nodes["alpha"].attempts, 2);
    assert!(second.nodes["alpha"].alive);
    assert_eq!(alpha.hits.load(Ordering::SeqCst), 2);
    assert_eq!(health.requests.load(Ordering::SeqCst), 2);
    stop_engine(&engine).await;
    drop(health);
    drop(alpha);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn millisecond_interval_and_timeout_drive_six_eager_healthy_rounds_before_the_legacy_second_cadence(
) {
    let health = spawn_http_target(TargetMode::Ok).await;
    let alpha = spawn_http_named(false, 0, None).await;
    let url = format!("http://127.0.0.1:{}/health", health.addr.port());
    let groups = format!(
        "  - {{name: auto, type: url-test, proxies: [alpha], url: \"{url}\", interval-ms: 100, timeout-ms: 100, tolerance: 0, lazy: false}}\n"
    );
    let source = yaml_config(
        &http_node("alpha", alpha.addr.port(), ""),
        &groups,
        "  - MATCH,auto\n",
    );
    let begin = tokio::time::Instant::now();
    let (engine, _) = started(&source, None).await;
    let snapshot = wait_health(&engine, "six millisecond eager healthy rounds", |h| {
        h.generation == 1 && h.groups["auto"].completed_rounds >= 6
    })
    .await;
    let elapsed = begin.elapsed();
    let group = &snapshot.groups["auto"];
    let node = &group.nodes["alpha"];
    assert_eq!(group.kind, "url-test");
    assert!(node.alive, "{group:?}");
    assert_eq!(node.outcome, "HEALTH_OK", "{group:?}");
    assert!(node.latency_ms.is_some(), "{group:?}");
    assert!(node.attempts >= group.completed_rounds, "{group:?}");
    assert_eq!(node.consecutive_failures, 0);
    assert!(
        elapsed < Duration::from_secs(3),
        "six genuinely millisecond rounds took {elapsed:?}; the observed cadence must beat five legacy one-second intervals"
    );
    let requests = health.requests.load(Ordering::SeqCst);
    assert!(requests >= 6, "observed requests: {requests}");
    assert!(alpha.hits.load(Ordering::SeqCst) >= 1);
    assert!(health
        .methods
        .lock()
        .expect("method log lock")
        .iter()
        .all(|method| method == "GET"));
    stop_engine(&engine).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn millisecond_timeout_cancels_each_hanging_probe_before_the_legacy_second_cadence() {
    let health = spawn_http_target(TargetMode::Hang).await;
    let alpha = spawn_http_named(false, 0, None).await;
    let url = format!("http://127.0.0.1:{}/health", health.addr.port());
    let groups = format!(
        "  - {{name: auto, type: url-test, proxies: [alpha], url: \"{url}\", interval-ms: 75, timeout-ms: 25, tolerance: 0, lazy: false}}\n"
    );
    let source = yaml_config(
        &http_node("alpha", alpha.addr.port(), ""),
        &groups,
        "  - MATCH,auto\n",
    );
    let begin = tokio::time::Instant::now();
    let (engine, _) = started(&source, None).await;
    let snapshot = wait_health(&engine, "five millisecond hanging timeouts", |h| {
        h.generation == 1 && h.groups["auto"].completed_rounds >= 5
    })
    .await;
    let elapsed = begin.elapsed();
    let group = &snapshot.groups["auto"];
    let node = &group.nodes["alpha"];
    assert_eq!(group.kind, "url-test");
    assert_eq!(node.outcome, "HEALTH_TIMEOUT", "{group:?}");
    assert!(!node.alive, "{group:?}");
    assert_eq!(node.latency_ms, None, "{group:?}");
    assert!(node.attempts >= group.completed_rounds, "{group:?}");
    assert!(node.consecutive_failures >= 1, "{group:?}");
    assert!(
        elapsed < Duration::from_secs(3),
        "five millisecond-bounded timeouts took {elapsed:?}; each must cancel without a one-second wait"
    );
    let completed = usize::try_from(group.completed_rounds).unwrap();
    let requests = health.requests.load(Ordering::SeqCst);
    // Committed timeouts may happen before the loopback peer has read the
    // request head, so they never imply one observed request each. Only a
    // session that actually entered Hang may appear in the entered set.
    let (entered_at_snapshot, closed_at_snapshot) = health.hang_sessions.snapshot();
    assert!(
        entered_at_snapshot.len() <= requests,
        "{completed} committed rounds observed {requests} requests but {} hang entries",
        entered_at_snapshot.len()
    );
    assert!(closed_at_snapshot.is_subset(&entered_at_snapshot));
    assert!(alpha.hits.load(Ordering::SeqCst) >= 1);
    assert!(health
        .methods
        .lock()
        .expect("method log lock")
        .iter()
        .all(|method| method == "GET"));
    stop_engine(&engine).await;
    wait_target_handlers_idle(&health, "hanging target handlers after stop").await;
    let (entered, closed) = health.hang_sessions.snapshot();
    assert_eq!(
        entered, closed,
        "every session that entered the hang phase must observe its real close; entered={entered:?} closed={closed:?}"
    );
    assert_eq!(
        health.hang_closed.load(Ordering::SeqCst),
        closed.len(),
        "closure counter must match the exact closed session set"
    );
    assert_eq!(health.hang_extra_bytes.load(Ordering::SeqCst), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lazy_millisecond_timing_schedules_no_rounds_and_keeps_explicit_on_demand_commit() {
    let health = spawn_http_target(TargetMode::Ok).await;
    let alpha = spawn_http_named(false, 0, None).await;
    let url = format!("http://127.0.0.1:{}/health", health.addr.port());
    let groups = format!(
        "  - {{name: auto, type: url-test, proxies: [alpha], url: \"{url}\", interval-ms: 30, timeout-ms: 25, tolerance: 0, lazy: true}}\n"
    );
    let source = yaml_config(
        &http_node("alpha", alpha.addr.port(), ""),
        &groups,
        "  - MATCH,auto\n",
    );
    let (engine, _) = started(&source, None).await;
    sleep(Duration::from_millis(220)).await;
    let idle = engine.health();
    let group = &idle.groups["auto"];
    let node = &group.nodes["alpha"];
    assert_eq!(group.completed_rounds, 0, "{idle:?}");
    assert_eq!(node.outcome, "NOT_YET_PROBED", "{idle:?}");
    assert!(!node.alive && node.latency_ms.is_none(), "{idle:?}");
    assert_eq!(node.attempts, 0, "{idle:?}");
    assert_eq!(health.requests.load(Ordering::SeqCst), 0);
    assert_eq!(alpha.hits.load(Ordering::SeqCst), 0);
    let refreshed = timeout(IO, engine.probe_group_now("auto"))
        .await
        .expect("explicit millisecond refresh timed out")
        .expect("explicit millisecond refresh should commit");
    assert_eq!(refreshed.completed_rounds, 1, "{refreshed:?}");
    let node = &refreshed.nodes["alpha"];
    assert!(node.alive && node.latency_ms.is_some(), "{refreshed:?}");
    assert_eq!(node.outcome, "HEALTH_OK", "{refreshed:?}");
    assert_eq!(node.attempts, 1, "{refreshed:?}");
    assert_eq!(health.requests.load(Ordering::SeqCst), 1);
    sleep(Duration::from_millis(220)).await;
    let committed = engine.health();
    assert_eq!(
        committed.groups["auto"].completed_rounds, 1,
        "{committed:?}"
    );
    assert_eq!(
        committed.groups["auto"].nodes["alpha"].attempts, 1,
        "{committed:?}"
    );
    assert_eq!(health.requests.load(Ordering::SeqCst), 1);
    assert_eq!(committed.groups["auto"], refreshed);
    stop_engine(&engine).await;
}

#[test]
fn hanging_peer_counts_only_real_eof_or_expected_disconnect() {
    assert!(is_expected_hang_disconnect(&Ok(0)));
    assert!(!is_expected_hang_disconnect(&Ok(1)));
    assert!(!is_expected_hang_disconnect(&Ok(1024)));
    for kind in [
        ErrorKind::ConnectionReset,
        ErrorKind::ConnectionAborted,
        ErrorKind::BrokenPipe,
        ErrorKind::UnexpectedEof,
        ErrorKind::NotConnected,
    ] {
        assert!(
            is_expected_hang_disconnect(&Err(std::io::Error::from(kind))),
            "expected disconnect kind {kind:?}"
        );
    }
    for kind in [
        ErrorKind::WouldBlock,
        ErrorKind::TimedOut,
        ErrorKind::Interrupted,
        ErrorKind::Other,
    ] {
        assert!(
            !is_expected_hang_disconnect(&Err(std::io::Error::from(kind))),
            "non-disconnect read result {kind:?}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hanging_target_does_not_count_extra_data_as_closure_until_real_eof() {
    let target = spawn_http_target(TargetMode::Hang).await;
    let mut client = TcpStream::connect(target.addr).await.unwrap();
    client
        .write_all(b"GET /hang HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await
        .unwrap();
    wait_at_least(&target.requests, 1, "head consumed before extra byte").await;
    let (entered, _) = wait_hang_state(&target, "peer enters hang phase", |entered, _| {
        entered.len() == 1
    })
    .await;
    let first = *entered.iter().next().unwrap();
    client.write_all(b"X").await.unwrap();
    wait_at_least(
        &target.hang_extra_bytes,
        1,
        "follow-up data byte consumed by hanging peer",
    )
    .await;
    let (entered, closed) = target.hang_sessions.snapshot();
    assert_eq!(entered.len(), 1);
    assert!(entered.contains(&first));
    assert!(
        closed.is_empty(),
        "data byte before EOF must not count as closure: {closed:?}"
    );
    assert_eq!(target.hang_closed.load(Ordering::SeqCst), 0);

    client.shutdown().await.unwrap();
    wait_at_least(&target.hang_closed, 1, "real client EOF observed").await;
    wait_target_handlers_idle(&target, "hanging target handler after EOF").await;
    let (entered, closed) = target.hang_sessions.snapshot();
    assert_eq!(entered, BTreeSet::from([first]));
    assert_eq!(closed, BTreeSet::from([first]));
    assert_eq!(target.hang_extra_bytes.load(Ordering::SeqCst), 1);
    drop(client);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn millisecond_timeouts_before_request_arrival_commit_failures_without_fabricating_arrivals()
{
    let health = spawn_stalled_before_request_target().await;
    let alpha = spawn_http_named(false, 0, None).await;
    let url = format!("http://127.0.0.1:{}/health", health.addr.port());
    let groups = format!(
        "  - {{name: auto, type: url-test, proxies: [alpha], url: \"{url}\", interval-ms: 75, timeout-ms: 25, tolerance: 0, lazy: false}}\n"
    );
    let source = yaml_config(
        &http_node("alpha", alpha.addr.port(), ""),
        &groups,
        "  - MATCH,auto\n",
    );
    let begin = tokio::time::Instant::now();
    let (engine, _) = started(&source, None).await;
    let snapshot = wait_health(&engine, "five pre-arrival millisecond timeouts", |h| {
        h.generation == 1 && h.groups["auto"].completed_rounds >= 5
    })
    .await;
    let elapsed = begin.elapsed();
    let group = &snapshot.groups["auto"];
    let node = &group.nodes["alpha"];
    assert_eq!(node.outcome, "HEALTH_TIMEOUT", "{group:?}");
    assert!(!node.alive, "{group:?}");
    assert_eq!(node.latency_ms, None, "{group:?}");
    assert!(node.attempts >= group.completed_rounds, "{group:?}");
    assert!(node.consecutive_failures >= 1, "{group:?}");
    assert!(
        elapsed < Duration::from_secs(3),
        "five pre-arrival millisecond timeouts took {elapsed:?}"
    );
    let completed = usize::try_from(group.completed_rounds).unwrap();
    wait_at_least(
        &health.accepted,
        completed,
        "connections accepted while peer stalls before reading the request",
    )
    .await;
    assert_eq!(
        health.requests.load(Ordering::SeqCst),
        0,
        "the peer never read a request head; timeouts must not fabricate arrivals"
    );
    assert_eq!(health.hang_extra_bytes.load(Ordering::SeqCst), 0);
    assert_eq!(health.hang_closed.load(Ordering::SeqCst), 0);
    let (entered, closed) = health.hang_sessions.snapshot();
    assert!(entered.is_empty() && closed.is_empty());
    assert!(alpha.hits.load(Ordering::SeqCst) >= 1);

    stop_engine(&engine).await;
    health.request_gate.open();
    wait_target_handlers_idle(&health, "stalled peers after stop and gate release").await;
    assert_eq!(health.requests.load(Ordering::SeqCst), 0);
    let (entered, closed) = health.hang_sessions.snapshot();
    assert!(entered.is_empty() && closed.is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn timeout_after_request_reaches_hanging_target_closes_that_exact_session_before_next_interval(
) {
    let health = spawn_http_target(TargetMode::Hang).await;
    let alpha = spawn_http_named(false, 0, None).await;
    let url = format!("http://127.0.0.1:{}/health", health.addr.port());
    let groups = format!(
        "  - {{name: auto, type: url-test, proxies: [alpha], url: \"{url}\", interval-ms: 5000, timeout-ms: 600, tolerance: 0, lazy: false}}\n"
    );
    let source = yaml_config(
        &http_node("alpha", alpha.addr.port(), ""),
        &groups,
        "  - MATCH,auto\n",
    );
    let begin = tokio::time::Instant::now();
    let (engine, _) = started(&source, None).await;
    let (entered, _) = wait_hang_state(
        &health,
        "probe request reached hanging peer",
        |entered, _| entered.len() == 1,
    )
    .await;
    let first = *entered.iter().next().unwrap();
    assert_eq!(health.requests.load(Ordering::SeqCst), 1);
    let (entered, closed) = wait_hang_state(
        &health,
        "timed-out hanging probe observed as a real disconnect",
        |entered, closed| entered.len() == 1 && entered == closed,
    )
    .await;
    let elapsed = begin.elapsed();
    assert_eq!(entered, BTreeSet::from([first]));
    assert_eq!(closed, BTreeSet::from([first]));
    assert!(
        elapsed < Duration::from_secs(3),
        "600ms timeout must close the entered hang session well before the 5000ms next interval; took {elapsed:?}"
    );
    assert_eq!(health.hang_closed.load(Ordering::SeqCst), 1);
    assert_eq!(health.hang_extra_bytes.load(Ordering::SeqCst), 0);
    let snapshot = wait_health(&engine, "first committed health timeout", |h| {
        h.generation == 1 && h.groups["auto"].completed_rounds >= 1
    })
    .await;
    let group = &snapshot.groups["auto"];
    let node = &group.nodes["alpha"];
    assert_eq!(group.completed_rounds, 1, "{group:?}");
    assert_eq!(node.outcome, "HEALTH_TIMEOUT", "{group:?}");
    assert!(!node.alive, "{group:?}");
    assert_eq!(node.latency_ms, None, "{group:?}");
    assert_eq!(node.attempts, 1, "{group:?}");
    assert!(node.consecutive_failures >= 1, "{group:?}");
    assert!(alpha.hits.load(Ordering::SeqCst) >= 1);

    stop_engine(&engine).await;
    wait_target_handlers_idle(&health, "hanging target after controlled close").await;
    let (entered, closed) = health.hang_sessions.snapshot();
    assert_eq!(entered, BTreeSet::from([first]));
    assert_eq!(closed, BTreeSet::from([first]));
}
