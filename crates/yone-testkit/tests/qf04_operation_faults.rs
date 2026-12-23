//! Operation-level connect and DNS faults around the real engine. These
//! scenarios use the deterministic environment, manual clock and DNS stub:
//! no host sockets, wall clock or host resolver are involved.

use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::task::{Context, Wake, Waker};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use yone_core::parse_config;
use yone_runtime::{Engine, RuntimeEnv};
use yone_testkit::{
    DnsQuery, FaultDirection, FaultEnv, FaultPlan, FaultRole, FaultRule, MemoryListener,
    OperationFaultHit, OperationFaultKind, OperationFaultRule, OperationTarget, TestEnv,
};

const BOUNDED_WAIT: Duration = Duration::from_secs(1);
const DIAL_TIMEOUT: Duration = Duration::from_secs(10);

fn loopback() -> SocketAddr {
    SocketAddr::from((Ipv4Addr::LOCALHOST, 0))
}

fn engine_for(env: &FaultEnv<TestEnv>) -> Engine<FaultEnv<TestEnv>> {
    let config = parse_config("mode: rule\nmixed-port: 0\nrules:\n  - MATCH,DIRECT\n").unwrap();
    Engine::with_env(config, env.clone())
}

async fn until_status(
    env: &TestEnv,
    engine: &Engine<FaultEnv<TestEnv>>,
    check: impl Fn(&yone_runtime::Status) -> bool,
) -> yone_runtime::Status {
    for _ in 0..10_000 {
        let status = engine.status();
        if check(&status) {
            return status;
        }
        env.yield_now().await;
    }
    panic!(
        "engine did not reach expected terminal state: {:?}",
        engine.status()
    );
}

async fn read_head<S: tokio::io::AsyncRead + Unpin>(stream: &mut S) -> Vec<u8> {
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        stream.read_exact(&mut byte).await.unwrap();
        head.push(byte[0]);
        assert!(head.len() <= 8192);
    }
    head
}

struct NoopWake;

impl Wake for NoopWake {
    fn wake(self: Arc<Self>) {}
}

/// Proves no connection is queued without advancing the manual clock.
fn assert_no_queued_accept(env: &TestEnv, listener: &MemoryListener) {
    let waker = Waker::from(Arc::new(NoopWake));
    let mut context = Context::from_waker(&waker);
    let mut pending = Box::pin(env.accept(listener));
    assert!(
        pending.as_mut().poll(&mut context).is_pending(),
        "an unexpected connection reached this listener"
    );
}

async fn wait_for_operation_hits(env: &TestEnv, plan: &FaultPlan, expected: usize) {
    for _ in 0..10_000 {
        if plan.operation_hits().len() == expected {
            return;
        }
        env.yield_now().await;
    }
    panic!(
        "expected {expected} operation hit(s), observed {:?}",
        plan.operation_hits()
    );
}

#[tokio::test]
async fn connect_error_is_one_shot_and_engine_falls_back_through_resolved_addresses() {
    let base = TestEnv::new();
    let (backend_listener, backend_addr) = base.bind(loopback()).await.unwrap();
    let first_ip = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2));
    let backend_ip = backend_addr.ip();
    let first_addr = SocketAddr::new(first_ip, backend_addr.port());
    let (first_listener, bound_first) = base.bind(first_addr).await.unwrap();
    assert_eq!(bound_first, first_addr);

    let ttl = Duration::from_secs(30);
    base.dns()
        .set_addresses("fallback.example", &[first_ip, backend_ip], ttl);
    let connect_rule = OperationFaultRule::connect(
        first_addr,
        0,
        OperationFaultKind::Error(io::ErrorKind::ConnectionRefused),
    );
    let plan = FaultPlan::new().with_operation(connect_rule.clone());
    let env = FaultEnv::with_plan(base.clone(), plan.clone());
    let engine = engine_for(&env);
    let started = engine.start().await.unwrap();
    let proxy_addr: SocketAddr = started.mixed_address.as_deref().unwrap().parse().unwrap();

    let payload = b"fallback-payload";
    let reply = b"fallback-reply";
    let mut client = base.connect(proxy_addr).await.unwrap();
    let request = format!(
        "CONNECT fallback.example:{} HTTP/1.1\r\nHost: fallback.example:{}\r\n\r\n",
        backend_addr.port(),
        backend_addr.port()
    );
    client.write_all(request.as_bytes()).await.unwrap();
    let (mut backend, _) = base
        .timeout(BOUNDED_WAIT, base.accept(&backend_listener))
        .await
        .unwrap()
        .unwrap();
    let head = base
        .timeout(BOUNDED_WAIT, read_head(&mut client))
        .await
        .unwrap();
    assert_eq!(
        head,
        b"HTTP/1.1 200 Connection Established\r\nProxy-Agent: Yone\r\n\r\n"
    );

    client.write_all(payload).await.unwrap();
    client.shutdown().await.unwrap();
    let mut received = Vec::new();
    base.timeout(BOUNDED_WAIT, backend.read_to_end(&mut received))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(received, payload);
    backend.write_all(reply).await.unwrap();
    backend.shutdown().await.unwrap();
    let mut returned = Vec::new();
    base.timeout(BOUNDED_WAIT, client.read_to_end(&mut returned))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(returned, reply);

    let expected_hit = OperationFaultHit {
        rule: connect_rule.clone(),
    };
    assert_eq!(plan.operation_hits(), vec![expected_hit]);
    assert_eq!(plan.remaining_operations(), Vec::new());
    assert!(plan.hits().is_empty());
    assert_eq!(
        base.dns().queries(),
        vec![DnsQuery {
            host: "fallback.example".to_owned(),
            port: backend_addr.port(),
        }]
    );
    assert_eq!(base.dns().ttl("fallback.example"), Some(ttl));

    let status = until_status(&base, &engine, |status| {
        status.stats.direct == 1 && status.stats.active == 0
    })
    .await;
    assert_eq!(status.stats.accepted, 1);
    assert_eq!(status.stats.rejected, 0);
    assert_eq!(status.stats.unsupported, 0);
    assert_eq!(status.stats.failed, 0);
    assert_eq!(status.stats.bytes_up, payload.len() as u64);
    assert_eq!(status.stats.bytes_down, reply.len() as u64);
    let resources = engine.resources();
    assert_eq!(resources.active, 0);
    assert_eq!(resources.acquired_total, resources.released_total);
    assert_no_queued_accept(&base, &first_listener);
    assert_eq!(engine.stop().await.state, "stopped");
    assert_eq!(base.clock().pending_timers(), 0);
    plan.assert_exhausted().unwrap();
}

#[tokio::test]
async fn stalled_connect_expires_at_shared_deadline_without_reaching_inner_network() {
    let base = TestEnv::new();
    let clock = base.clock().clone();
    let (backend_listener, backend_addr) = base.bind(loopback()).await.unwrap();
    let rule = OperationFaultRule::connect(backend_addr, 0, OperationFaultKind::Stall);
    let plan = FaultPlan::new().with_operation(rule.clone());
    let env = FaultEnv::with_plan(base.clone(), plan.clone());
    let engine = engine_for(&env);
    let started = engine.start().await.unwrap();
    let proxy_addr: SocketAddr = started.mixed_address.as_deref().unwrap().parse().unwrap();

    let mut client = base.connect(proxy_addr).await.unwrap();
    let request = format!("CONNECT {backend_addr} HTTP/1.1\r\nHost: {backend_addr}\r\n\r\n");
    client.write_all(request.as_bytes()).await.unwrap();
    wait_for_operation_hits(&base, &plan, 1).await;
    assert_eq!(
        plan.operation_hits(),
        vec![OperationFaultHit { rule: rule.clone() }]
    );
    assert_eq!(
        clock.now(),
        Duration::ZERO,
        "calling the stalled operation must not advance the clock"
    );
    assert_eq!(
        clock.pending_timers(),
        2,
        "the outer handshake bound and inner dial bound are both pending"
    );
    let waiting = engine.status();
    assert_eq!(waiting.stats.accepted, 1);
    assert_eq!(waiting.stats.active, 1);
    assert_eq!(waiting.stats.failed, 0);

    let report = clock.advance(DIAL_TIMEOUT);
    assert_eq!(
        report.released.len(),
        2,
        "both deadlines at the same instant should be released together"
    );
    let status = until_status(&base, &engine, |status| {
        status.stats.failed == 1 && status.stats.active == 0
    })
    .await;
    let mut response = Vec::new();
    base.timeout(BOUNDED_WAIT, client.read_to_end(&mut response))
        .await
        .unwrap()
        .unwrap();
    assert!(
        response.is_empty(),
        "the outer handshake deadline expires at the same instant and cancels the handler before an error response: {:?}",
        String::from_utf8_lossy(&response)
    );
    assert_eq!(status.stats.accepted, 1);
    assert_eq!(status.stats.direct, 0);
    assert_eq!(status.stats.rejected, 0);
    assert_eq!(status.stats.unsupported, 0);
    assert_eq!(status.stats.bytes_up, 0);
    assert_eq!(status.stats.bytes_down, 0);
    assert_eq!(engine.resources().active, 0);
    assert_eq!(engine.resources().waiting, 0);
    assert_no_queued_accept(&base, &backend_listener);
    assert_eq!(engine.stop().await.state, "stopped");
    assert_eq!(clock.now(), DIAL_TIMEOUT);
    assert_eq!(clock.pending_timers(), 0);
    plan.assert_exhausted().unwrap();
}

#[tokio::test]
async fn resolve_error_normalizes_the_target_and_suppresses_only_the_matching_attempt() {
    let base = TestEnv::new();
    let raw_rule = OperationFaultRule {
        target: OperationTarget::Resolve {
            host: "Broken.Example.".to_owned(),
            port: 443,
        },
        at: 0,
        kind: OperationFaultKind::Error(io::ErrorKind::TimedOut),
    };
    let expected_rule = OperationFaultRule::resolve(
        "broken.example",
        443,
        0,
        OperationFaultKind::Error(io::ErrorKind::TimedOut),
    );
    let plan = FaultPlan::new().with_operation(raw_rule.clone());
    let env = FaultEnv::with_plan(base.clone(), plan.clone());
    let engine = engine_for(&env);
    let started = engine.start().await.unwrap();
    let proxy_addr: SocketAddr = started.mixed_address.as_deref().unwrap().parse().unwrap();

    let mut client = base.connect(proxy_addr).await.unwrap();
    let request = b"CONNECT broken.example:443 HTTP/1.1\r\nHost: broken.example:443\r\n\r\n";
    client.write_all(request).await.unwrap();
    let mut response = Vec::new();
    base.timeout(BOUNDED_WAIT, client.read_to_end(&mut response))
        .await
        .unwrap()
        .unwrap();
    let text = String::from_utf8_lossy(&response);
    assert!(text.starts_with("HTTP/1.1 502 Bad Gateway\r\n"), "{text}");

    let status = until_status(&base, &engine, |status| {
        status.stats.failed == 1 && status.stats.active == 0
    })
    .await;
    assert_eq!(status.stats.accepted, 1);
    assert_eq!(status.stats.direct, 0);
    assert_eq!(status.stats.rejected, 0);
    assert_eq!(status.stats.unsupported, 0);
    assert_eq!(status.stats.bytes_up, 0);
    assert_eq!(status.stats.bytes_down, 0);
    assert_eq!(engine.resources().active, 0);
    assert_eq!(
        plan.operation_hits(),
        vec![OperationFaultHit {
            rule: raw_rule.clone()
        }]
    );
    assert!(base.dns().queries().is_empty());
    assert_eq!(engine.stop().await.state, "stopped");
    assert_eq!(base.clock().pending_timers(), 0);

    let ttl = Duration::from_secs(30);
    base.dns()
        .set_a("broken.example", &[Ipv4Addr::LOCALHOST], ttl);
    let addresses = env.resolve("broken.example", 443).await.unwrap();
    assert_eq!(
        addresses,
        vec![SocketAddr::from((Ipv4Addr::LOCALHOST, 443))]
    );
    assert_eq!(base.dns().ttl("broken.example"), Some(ttl));
    assert_eq!(
        base.dns().queries(),
        vec![DnsQuery {
            host: "broken.example".to_owned(),
            port: 443,
        }],
        "the next attempt must reach the inner resolver"
    );
    assert_eq!(
        plan.operation_hits(),
        vec![OperationFaultHit {
            rule: raw_rule.clone()
        }]
    );
    assert_ne!(raw_rule.target, expected_rule.target);
    plan.assert_exhausted().unwrap();
}

#[tokio::test]
async fn stalled_resolve_expires_at_shared_deadline_without_querying_the_stub() {
    let base = TestEnv::new();
    let clock = base.clock().clone();
    let ttl = Duration::from_secs(3600);
    base.dns()
        .set_a("lookup.example", &[Ipv4Addr::LOCALHOST], ttl);
    let rule = OperationFaultRule::resolve("lookup.example", 443, 0, OperationFaultKind::Stall);
    let plan = FaultPlan::new().with_operation(rule.clone());
    let env = FaultEnv::with_plan(base.clone(), plan.clone());
    let engine = engine_for(&env);
    let started = engine.start().await.unwrap();
    let proxy_addr: SocketAddr = started.mixed_address.as_deref().unwrap().parse().unwrap();

    let mut client = base.connect(proxy_addr).await.unwrap();
    let request = b"CONNECT lookup.example:443 HTTP/1.1\r\nHost: lookup.example:443\r\n\r\n";
    client.write_all(request).await.unwrap();
    wait_for_operation_hits(&base, &plan, 1).await;
    assert_eq!(
        plan.operation_hits(),
        vec![OperationFaultHit { rule: rule.clone() }]
    );
    assert_eq!(clock.now(), Duration::ZERO);
    assert_eq!(
        clock.pending_timers(),
        2,
        "the outer handshake bound and inner dial bound are both pending"
    );
    let waiting = engine.status();
    assert_eq!(waiting.stats.accepted, 1);
    assert_eq!(waiting.stats.active, 1);
    assert_eq!(waiting.stats.failed, 0);

    let report = clock.advance(DIAL_TIMEOUT);
    assert_eq!(report.released.len(), 2);
    let status = until_status(&base, &engine, |status| {
        status.stats.failed == 1 && status.stats.active == 0
    })
    .await;
    let mut response = Vec::new();
    base.timeout(BOUNDED_WAIT, client.read_to_end(&mut response))
        .await
        .unwrap()
        .unwrap();
    assert!(
        response.is_empty(),
        "the outer handshake deadline expires at the same instant and cancels the handler before an error response: {:?}",
        String::from_utf8_lossy(&response)
    );
    assert_eq!(status.stats.accepted, 1);
    assert_eq!(status.stats.direct, 0);
    assert_eq!(status.stats.rejected, 0);
    assert_eq!(status.stats.unsupported, 0);
    assert_eq!(status.stats.bytes_up, 0);
    assert_eq!(status.stats.bytes_down, 0);
    assert_eq!(engine.resources().active, 0);
    assert_eq!(engine.resources().waiting, 0);
    assert!(
        base.dns().queries().is_empty(),
        "the stalled lookup must never be forwarded to the stub"
    );
    assert_eq!(base.dns().ttl("lookup.example"), Some(ttl));
    assert_eq!(engine.stop().await.state, "stopped");
    assert_eq!(clock.now(), DIAL_TIMEOUT);
    assert_eq!(clock.pending_timers(), 0);
    plan.assert_exhausted().unwrap();
}

#[tokio::test]
async fn unhit_operation_rules_join_stream_rules_in_exhaustion_diagnostics() {
    let base = TestEnv::new();
    let never_connected = SocketAddr::from(([127, 0, 0, 1], 9));
    let stream_rule = FaultRule::error(
        FaultRole::Connected,
        FaultDirection::Read,
        2,
        io::ErrorKind::ConnectionReset,
    );
    let connect_rule = OperationFaultRule::connect(
        never_connected,
        0,
        OperationFaultKind::Error(io::ErrorKind::ConnectionRefused),
    );
    let resolve_rule =
        OperationFaultRule::resolve("expected.example", 53, 2, OperationFaultKind::Stall);
    let plan = FaultPlan::new()
        .with(stream_rule)
        .with_operation(connect_rule.clone())
        .with_operation(resolve_rule.clone());
    let env = FaultEnv::with_plan(base.clone(), plan.clone());

    let error = env.resolve("other.example", 80).await.unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::NotFound);
    assert!(plan.operation_hits().is_empty());
    assert!(plan.hits().is_empty());
    assert!(!plan.is_exhausted());

    let exhaustion = plan.assert_exhausted().unwrap_err();
    assert_eq!(exhaustion.remaining, vec![stream_rule]);
    assert_eq!(
        exhaustion.remaining_operations,
        vec![connect_rule.clone(), resolve_rule.clone()]
    );
    let message = exhaustion.to_string();
    assert!(
        message.starts_with("3 planned fault(s) not hit: "),
        "{message}"
    );
    assert!(message.contains(&stream_rule.to_string()), "{message}");
    assert!(message.contains(&connect_rule.to_string()), "{message}");
    assert!(message.contains(&resolve_rule.to_string()), "{message}");
    assert_eq!(base.dns().queries().len(), 1);
    assert_eq!(
        plan.remaining_operations(),
        vec![connect_rule, resolve_rule]
    );
}
