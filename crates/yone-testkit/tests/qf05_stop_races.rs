//! Shared stop-race contracts for accepted sessions. Each scenario runs
//! against both real-loopback `TokioEnv` and the deterministic `TestEnv`.

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use yone_core::{parse_config, Config};
use yone_runtime::{
    Engine, ObservationSink, ObservationSnapshot, ObservedOutcome, RuntimeEnv, RuntimeObservation,
    TokioEnv, DEFAULT_SESSION_LIMIT,
};
use yone_testkit::{
    FaultDirection, FaultEnv, FaultPlan, FaultRole, FaultRule, OperationFaultKind,
    OperationFaultRule, TestEnv,
};

const WAIT: Duration = Duration::from_secs(5);
const OBSERVATION_CAPACITY: usize = 8;

fn loopback() -> SocketAddr {
    SocketAddr::from((Ipv4Addr::LOCALHOST, 0))
}

fn config() -> Config {
    parse_config("mode: rule\nmixed-port: 0\nrules:\n  - MATCH,DIRECT\n").unwrap()
}

struct Recorder {
    events: Mutex<Vec<RuntimeObservation>>,
    changed: Condvar,
}

impl Recorder {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            events: Mutex::new(Vec::new()),
            changed: Condvar::new(),
        })
    }

    fn wait_count(&self, expected: usize) -> Vec<RuntimeObservation> {
        let deadline = Instant::now() + WAIT;
        let mut events = self
            .events
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        while events.len() < expected {
            let left = deadline.saturating_duration_since(Instant::now());
            assert!(
                !left.is_zero(),
                "observation worker delivered only {:?}",
                *events
            );
            events = self
                .changed
                .wait_timeout(events, left)
                .unwrap_or_else(|error| error.into_inner())
                .0;
        }
        events.clone()
    }
}

impl ObservationSink for Recorder {
    fn record(&self, event: RuntimeObservation) {
        let mut events = self
            .events
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        events.push(event);
        self.changed.notify_all();
    }
}

async fn wait_ready<E: RuntimeEnv>(
    env: &E,
    engine: &Engine<E>,
    label: &str,
    ready: impl Fn() -> bool,
) {
    for _ in 0..100_000 {
        if ready() {
            return;
        }
        env.yield_now().await;
    }
    panic!(
        "timed out waiting for {label}; resources={:?} observations={:?} status={:?}",
        engine.resources(),
        engine.observations(),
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

fn expected_cancelled_events() -> Vec<RuntimeObservation> {
    vec![
        RuntimeObservation::RuntimeStarted {
            session_limit: DEFAULT_SESSION_LIMIT,
        },
        RuntimeObservation::SessionFinished {
            session: 1,
            outcome: ObservedOutcome::Cancelled,
            bytes_up: 0,
            bytes_down: 0,
        },
        RuntimeObservation::RuntimeStopped,
    ]
}

async fn assert_cancelled_accounting<E: RuntimeEnv>(env: &E, engine: &Engine<E>, sink: &Recorder) {
    let stopped = env.timeout(WAIT, engine.stop()).await.unwrap();
    assert_eq!(stopped.state, "stopped");
    assert_eq!(stopped.mixed_address, None);
    let stats = stopped.stats;
    assert_eq!(stats.accepted, 1);
    assert_eq!(stats.active, 0);
    assert_eq!(stats.direct, 0);
    assert_eq!(stats.rejected, 0);
    assert_eq!(stats.unsupported, 0);
    assert_eq!(stats.failed, 0);
    assert_eq!(stats.cancelled, 1);
    assert_eq!(stats.bytes_up, 0);
    assert_eq!(stats.bytes_down, 0);
    assert_eq!(
        stats.accepted,
        stats.direct
            + stats.rejected
            + stats.unsupported
            + stats.failed
            + stats.cancelled
            + stats.active
    );
    assert_eq!(
        engine.resources(),
        yone_runtime::ResourceSnapshot {
            limit: DEFAULT_SESSION_LIMIT,
            active: 0,
            peak: 1,
            waiting: 0,
            acquired_total: 1,
            released_total: 1,
        }
    );
    assert_eq!(engine.status(), stopped);
    assert_eq!(sink.wait_count(3), expected_cancelled_events());
    wait_ready(env, engine, "cancelled observation delivery", || {
        engine.observations().delivered == 3
    })
    .await;
    assert_eq!(
        engine.observations(),
        ObservationSnapshot {
            capacity: OBSERVATION_CAPACITY,
            delivered: 3,
            dropped: 0,
            failed: 0,
        }
    );
}

async fn stop_while_dial_is_stalled<E: RuntimeEnv>(base: E, sink: Arc<Recorder>)
where
    E::Listener: Sync,
{
    let target = SocketAddr::from(([127, 0, 0, 1], 9));
    let plan = FaultPlan::new().with_operation(OperationFaultRule::connect(
        target,
        0,
        OperationFaultKind::Stall,
    ));
    let env = FaultEnv::with_plan(base, plan.clone());
    let engine = Engine::with_env(config(), env.clone());
    let proxy: SocketAddr = engine
        .start()
        .await
        .unwrap()
        .mixed_address
        .unwrap()
        .parse()
        .unwrap();
    let mut client = env
        .timeout(WAIT, env.connect(proxy))
        .await
        .unwrap()
        .unwrap();
    env.timeout(
        WAIT,
        client.write_all(b"CONNECT 127.0.0.1:9 HTTP/1.1\r\nHost: 127.0.0.1:9\r\n\r\n"),
    )
    .await
    .unwrap()
    .unwrap();
    wait_ready(&env, &engine, "stalled dial", || {
        plan.operation_hits().len() == 1 && engine.status().stats.active == 1
    })
    .await;
    assert_eq!(engine.status().stats.accepted, 1);
    assert_eq!(engine.resources().active, 1);
    assert_eq!(plan.operation_hits().len(), 1);
    assert_cancelled_accounting(&env, &engine, &sink).await;
    assert_eq!(plan.operation_hits().len(), 1);
    plan.assert_exhausted().unwrap();
}

async fn stop_while_handshake_is_partial<E: RuntimeEnv>(base: E, sink: Arc<Recorder>)
where
    E::Listener: Sync,
{
    let rule = FaultRule::stall(FaultRole::Accepted, FaultDirection::Read, 1);
    let plan = FaultPlan::new().with(rule);
    let env = FaultEnv::with_plan(base, plan.clone());
    let engine = Engine::with_env(config(), env.clone());
    let proxy: SocketAddr = engine
        .start()
        .await
        .unwrap()
        .mixed_address
        .unwrap()
        .parse()
        .unwrap();
    let mut client = env
        .timeout(WAIT, env.connect(proxy))
        .await
        .unwrap()
        .unwrap();
    env.timeout(WAIT, client.write_all(b"G"))
        .await
        .unwrap()
        .unwrap();
    wait_ready(&env, &engine, "partial HTTP head", || {
        plan.hits().len() == 1 && engine.status().stats.active == 1
    })
    .await;
    assert_eq!(plan.hits().len(), 1);
    assert_eq!(plan.hits()[0].rule, rule);
    assert_eq!(engine.status().stats.accepted, 1);
    assert_eq!(engine.status().stats.failed, 0);
    assert_eq!(engine.resources().active, 1);
    assert_cancelled_accounting(&env, &engine, &sink).await;
    assert_eq!(plan.hits().len(), 1);
    plan.assert_exhausted().unwrap();
}

async fn stop_while_relay_is_active<E: RuntimeEnv>(env: E, sink: Arc<Recorder>) {
    let (listener, backend_addr) = env.bind(loopback()).await.unwrap();
    let backend_env = env.clone();
    let (forwarded_tx, forwarded_rx) = std::sync::mpsc::channel::<Vec<u8>>();
    let sent_back = Arc::new(AtomicU64::new(0));
    let backend_sent = sent_back.clone();
    let backend = env.spawn(async move {
        let (mut upstream, _) = backend_env.accept(&listener).await.unwrap();
        let mut received = [0u8; 7];
        upstream.read_exact(&mut received).await.unwrap();
        upstream.write_all(b"pong").await.unwrap();
        backend_sent.fetch_add(1, Ordering::Relaxed);
        forwarded_tx.send(received.to_vec()).unwrap();
        let mut tail = Vec::new();
        let _ = upstream.read_to_end(&mut tail).await;
    });
    let engine = Engine::with_env(config(), env.clone());
    let proxy: SocketAddr = engine
        .start()
        .await
        .unwrap()
        .mixed_address
        .unwrap()
        .parse()
        .unwrap();
    let mut client = env
        .timeout(WAIT, env.connect(proxy))
        .await
        .unwrap()
        .unwrap();
    let request = format!("CONNECT {backend_addr} HTTP/1.1\r\nHost: {backend_addr}\r\n\r\n");
    env.timeout(WAIT, client.write_all(request.as_bytes()))
        .await
        .unwrap()
        .unwrap();
    let head = env.timeout(WAIT, read_head(&mut client)).await.unwrap();
    assert!(head.starts_with(b"HTTP/1.1 200 Connection Established\r\n"));
    let payload = b"payload";
    env.timeout(WAIT, client.write_all(payload))
        .await
        .unwrap()
        .unwrap();
    let mut forwarded = None;
    for _ in 0..100_000 {
        match forwarded_rx.try_recv() {
            Ok(bytes) => {
                forwarded = Some(bytes);
                break;
            }
            Err(std::sync::mpsc::TryRecvError::Empty) => env.yield_now().await,
            Err(std::sync::mpsc::TryRecvError::Disconnected) => break,
        }
    }
    assert_eq!(forwarded.as_deref(), Some(payload.as_slice()));
    let mut pong = [0u8; 4];
    env.timeout(WAIT, client.read_exact(&mut pong))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&pong, b"pong");
    assert_eq!(sent_back.load(Ordering::Relaxed), 1);
    let active = engine.status();
    assert_eq!(active.state, "running");
    assert_eq!(active.stats.accepted, 1);
    assert_eq!(active.stats.active, 1);
    assert_eq!(active.stats.direct, 0);
    assert_eq!(active.stats.failed, 0);
    assert_eq!(active.stats.cancelled, 0);
    assert_eq!(engine.resources().active, 1);
    assert_cancelled_accounting(&env, &engine, &sink).await;
    backend.abort();
    let _ = backend.await;
}

#[tokio::test]
async fn stop_during_stalled_dial_is_cancelled_on_both_adapters() {
    let tokio_sink = Recorder::new();
    let tokio = TokioEnv::new().with_observer(tokio_sink.clone(), OBSERVATION_CAPACITY);
    stop_while_dial_is_stalled(tokio, tokio_sink).await;

    let test_sink = Recorder::new();
    let base = TestEnv::new();
    let test_env = base
        .clone()
        .with_observer(test_sink.clone(), OBSERVATION_CAPACITY);
    stop_while_dial_is_stalled(test_env, test_sink).await;
    assert_eq!(base.clock().pending_timers(), 0);
}

#[tokio::test]
async fn stop_during_partial_handshake_is_cancelled_on_both_adapters() {
    let tokio_sink = Recorder::new();
    let tokio = TokioEnv::new().with_observer(tokio_sink.clone(), OBSERVATION_CAPACITY);
    stop_while_handshake_is_partial(tokio, tokio_sink).await;

    let test_sink = Recorder::new();
    let base = TestEnv::new();
    let test_env = base
        .clone()
        .with_observer(test_sink.clone(), OBSERVATION_CAPACITY);
    stop_while_handshake_is_partial(test_env, test_sink).await;
    assert_eq!(base.clock().pending_timers(), 0);
}

#[tokio::test]
async fn stop_during_active_relay_is_cancelled_on_both_adapters() {
    let tokio_sink = Recorder::new();
    let tokio = TokioEnv::new().with_observer(tokio_sink.clone(), OBSERVATION_CAPACITY);
    stop_while_relay_is_active(tokio, tokio_sink).await;

    let test_sink = Recorder::new();
    let base = TestEnv::new();
    let test_env = base
        .clone()
        .with_observer(test_sink.clone(), OBSERVATION_CAPACITY);
    stop_while_relay_is_active(test_env, test_sink).await;
    assert_eq!(base.clock().pending_timers(), 0);
}
