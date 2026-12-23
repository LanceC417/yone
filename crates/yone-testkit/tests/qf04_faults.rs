//! Offline engine paths driven through the deterministic environment and
//! exact-position transport faults. No host sockets, wall clock, or DNS.

use std::net::{Ipv4Addr, SocketAddr};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use yone_core::parse_config;
use yone_runtime::{Engine, RuntimeEnv};
use yone_testkit::{FaultDirection, FaultEnv, FaultPlan, FaultRole, FaultRule, TestEnv};

const BOUNDED_WAIT: Duration = Duration::from_secs(1);
const HANDSHAKE: Duration = Duration::from_secs(10);

fn loopback() -> SocketAddr {
    SocketAddr::from((Ipv4Addr::LOCALHOST, 0))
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

fn engine_for(env: &FaultEnv<TestEnv>) -> Engine<FaultEnv<TestEnv>> {
    let config = parse_config("mode: rule\nmixed-port: 0\nrules:\n  - MATCH,DIRECT\n").unwrap();
    Engine::with_env(config, env.clone())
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

#[tokio::test]
async fn stalled_upstream_handshake_expires_without_counting_bytes_or_leaking_tasks() {
    let base = TestEnv::new();
    let clock = base.clock().clone();
    let rule = FaultRule::stall(FaultRole::Connected, FaultDirection::Write, 0);
    let plan = FaultPlan::new().with(rule);
    let env = FaultEnv::with_plan(base.clone(), plan.clone());
    let (listener, backend_addr) = base.bind(loopback()).await.unwrap();
    let engine = engine_for(&env);
    let started = engine.start().await.unwrap();
    let proxy_addr: SocketAddr = started.mixed_address.as_deref().unwrap().parse().unwrap();
    let mut client = base.connect(proxy_addr).await.unwrap();
    let request =
        format!("GET http://{backend_addr}/probe HTTP/1.1\r\nHost: {backend_addr}\r\n\r\n");
    client.write_all(request.as_bytes()).await.unwrap();
    for _ in 0..10_000 {
        if !plan.hits().is_empty() {
            break;
        }
        base.yield_now().await;
    }
    assert_eq!(plan.hits().len(), 1);
    assert_eq!(plan.hits()[0].rule, rule);
    assert_eq!(clock.now(), Duration::ZERO);
    let waiting = engine.status();
    assert_eq!(waiting.stats.accepted, 1);
    assert_eq!(waiting.stats.active, 1);
    assert_eq!(waiting.stats.failed, 0);
    let (mut backend, _) = base
        .timeout(BOUNDED_WAIT, base.accept(&listener))
        .await
        .unwrap()
        .unwrap();
    let report = clock.advance(HANDSHAKE);
    assert_eq!(
        report.released.len(),
        1,
        "the pending handshake deadline should be the only released timer"
    );
    let status = until_status(&base, &engine, |s| {
        s.stats.failed == 1 && s.stats.active == 0
    })
    .await;
    assert_eq!(status.stats.accepted, 1);
    assert_eq!(status.stats.direct, 0);
    assert_eq!(status.stats.rejected, 0);
    assert_eq!(status.stats.unsupported, 0);
    assert_eq!(status.stats.bytes_up, 0);
    assert_eq!(status.stats.bytes_down, 0);
    assert_eq!(clock.pending_timers(), 0);
    let mut backend_bytes = [0u8; 1];
    let read = base
        .timeout(BOUNDED_WAIT, backend.read(&mut backend_bytes))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        read, 0,
        "the stalled forward must never reach the real peer bytes"
    );
    let mut client_bytes = Vec::new();
    let read = base
        .timeout(BOUNDED_WAIT, client.read_to_end(&mut client_bytes))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        read, 0,
        "a timed-out handshake must not become a successful response or tunnel"
    );
    let stopped = engine.stop().await;
    assert_eq!(stopped.state, "stopped");
    assert_eq!(stopped.stats, status.stats);
    plan.assert_exhausted().unwrap();
}

#[tokio::test]
async fn upstream_reset_mid_relay_fails_once_without_counting_forwarded_bytes() {
    let base = TestEnv::new();
    let rule = FaultRule::reset(FaultRole::Connected, FaultDirection::Write, 4);
    let plan = FaultPlan::new().with(rule);
    let env = FaultEnv::with_plan(base.clone(), plan.clone());
    let (listener, backend_addr) = base.bind(loopback()).await.unwrap();
    let engine = engine_for(&env);
    let started = engine.start().await.unwrap();
    let proxy_addr: SocketAddr = started.mixed_address.as_deref().unwrap().parse().unwrap();
    let mut client = base.connect(proxy_addr).await.unwrap();
    let request = format!("CONNECT {backend_addr} HTTP/1.1\r\nHost: {backend_addr}\r\n\r\n");
    client.write_all(request.as_bytes()).await.unwrap();
    let head = base
        .timeout(BOUNDED_WAIT, read_head(&mut client))
        .await
        .unwrap();
    assert_eq!(
        head,
        b"HTTP/1.1 200 Connection Established\r\nProxy-Agent: Yone\r\n\r\n"
    );
    let (mut backend, _) = base
        .timeout(BOUNDED_WAIT, base.accept(&listener))
        .await
        .unwrap()
        .unwrap();
    client.write_all(b"abcdefgh").await.unwrap();
    let mut prefix = [0u8; 4];
    base.timeout(BOUNDED_WAIT, backend.read_exact(&mut prefix))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&prefix, b"abcd");
    for _ in 0..10_000 {
        if plan.hits().len() == 1 && engine.status().stats.active == 0 {
            break;
        }
        base.yield_now().await;
    }
    assert_eq!(
        plan.hits().len(),
        1,
        "reset must fire only after exactly four delivered bytes"
    );
    assert_eq!(plan.hits()[0].rule, rule);
    let status = engine.status();
    assert_eq!(status.stats.accepted, 1);
    assert_eq!(status.stats.active, 0);
    assert_eq!(status.stats.direct, 0);
    assert_eq!(status.stats.failed, 1);
    assert_eq!(
        status.stats.bytes_up, 0,
        "partial relay bytes are not a successful terminal transfer"
    );
    assert_eq!(status.stats.bytes_down, 0);
    let mut tail = [0u8; 4];
    let read = base
        .timeout(BOUNDED_WAIT, backend.read(&mut tail))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        read, 0,
        "bytes beyond the reset boundary must not be forwarded"
    );
    let mut visible = Vec::new();
    let read = base
        .timeout(BOUNDED_WAIT, client.read_to_end(&mut visible))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        read, 0,
        "reset must not look like a successful response body"
    );
    let stopped = engine.stop().await;
    assert_eq!(stopped.stats, status.stats);
    assert_eq!(base.clock().pending_timers(), 0);
    plan.assert_exhausted().unwrap();
}

#[tokio::test]
async fn refused_backend_is_explicit_and_never_silently_direct_or_leaked() {
    let base = TestEnv::new();
    let plan = FaultPlan::new();
    let env = FaultEnv::with_plan(base.clone(), plan.clone());
    let (placeholder, backend_addr) = base.bind(loopback()).await.unwrap();
    drop(placeholder);
    let engine = engine_for(&env);
    let started = engine.start().await.unwrap();
    let proxy_addr: SocketAddr = started.mixed_address.as_deref().unwrap().parse().unwrap();
    let mut client = base.connect(proxy_addr).await.unwrap();
    let request = format!("CONNECT {backend_addr} HTTP/1.1\r\nHost: {backend_addr}\r\n\r\n");
    client.write_all(request.as_bytes()).await.unwrap();
    let mut response = vec![0u8; 4096];
    let read = base
        .timeout(BOUNDED_WAIT, client.read(&mut response))
        .await
        .unwrap()
        .unwrap();
    response.truncate(read);
    let text = String::from_utf8_lossy(&response);
    assert!(text.starts_with("HTTP/1.1 502 Bad Gateway\r\n"), "{text}");
    assert!(text.contains("direct dial failed"), "{text}");
    let status = until_status(&base, &engine, |s| {
        s.stats.failed == 1 && s.stats.active == 0
    })
    .await;
    assert_eq!(status.stats.accepted, 1);
    assert_eq!(status.stats.direct, 0);
    assert_eq!(status.stats.rejected, 0);
    assert_eq!(status.stats.unsupported, 0);
    assert_eq!(status.stats.bytes_up, 0);
    assert_eq!(status.stats.bytes_down, 0);
    assert_eq!(engine.stop().await.state, "stopped");
    assert_eq!(base.clock().pending_timers(), 0);
    assert!(plan.is_exhausted());
}
