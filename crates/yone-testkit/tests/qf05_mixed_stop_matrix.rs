//! Mixed-outcome stop matrix: completed terminal classes and active sessions
//! share one engine, then stop finalizes only the unfinished sessions.
//! Every scenario runs on real-loopback `TokioEnv` and deterministic `TestEnv`.

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use yone_core::{parse_config, Config};
use yone_runtime::{
    Engine, ObservationSink, ObservationSnapshot, ObservedOutcome, ResourceSnapshot, RuntimeEnv,
    RuntimeObservation, TokioEnv, DEFAULT_SESSION_LIMIT,
};
use yone_testkit::{FaultEnv, FaultPlan, OperationFaultKind, OperationFaultRule, TestEnv};

const WAIT: Duration = Duration::from_secs(5);
const PAYLOAD: &[u8] = b"completed-payload";
const REPLY: &[u8] = b"completed-reply";
const STALL_ADDR: SocketAddr =
    SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 9);

fn loopback() -> SocketAddr {
    SocketAddr::from((Ipv4Addr::LOCALHOST, 0))
}

fn mixed_config() -> Config {
    parse_config(concat!(
        "mode: rule\n",
        "mixed-port: 0\n",
        "proxies:\n",
        "  - name: remote\n",
        "    type: ss\n",
        "rules:\n",
        "  - DOMAIN,blocked.invalid,REJECT\n",
        "  - DOMAIN,proxy.invalid,remote\n",
        "  - MATCH,DIRECT\n",
    ))
    .unwrap()
}

fn direct_config() -> Config {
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

    fn len(&self) -> usize {
        self.events
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .len()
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

async fn request_response<E: RuntimeEnv>(env: &E, proxy: SocketAddr, request: &[u8]) -> Vec<u8> {
    let mut client = env
        .timeout(WAIT, env.connect(proxy))
        .await
        .unwrap()
        .unwrap();
    env.timeout(WAIT, client.write_all(request))
        .await
        .unwrap()
        .unwrap();
    let mut response = Vec::new();
    env.timeout(WAIT, client.read_to_end(&mut response))
        .await
        .unwrap()
        .unwrap();
    response
}

fn assert_conserved(stats: &yone_runtime::StatsSnapshot) {
    assert_eq!(
        stats.accepted,
        stats.direct
            + stats.rejected
            + stats.unsupported
            + stats.failed
            + stats.cancelled
            + stats.active
    );
}

async fn mixed_completed_outcomes_then_cancel<E: RuntimeEnv>(base: E, sink: Arc<Recorder>)
where
    E::Listener: Sync,
{
    let plan = FaultPlan::new().with_operation(OperationFaultRule::connect(
        STALL_ADDR,
        0,
        OperationFaultKind::Stall,
    ));
    let env = FaultEnv::with_plan(base, plan.clone());
    let (listener, backend_addr) = env.bind(loopback()).await.unwrap();
    let backend_env = env.clone();
    let backend = env.spawn(async move {
        let (mut upstream, _) = backend_env.accept(&listener).await.unwrap();
        let mut received = vec![0u8; PAYLOAD.len()];
        upstream.read_exact(&mut received).await.unwrap();
        assert_eq!(received, PAYLOAD);
        upstream.write_all(REPLY).await.unwrap();
        upstream.shutdown().await.unwrap();
        let mut tail = Vec::new();
        upstream.read_to_end(&mut tail).await.unwrap();
        assert!(tail.is_empty(), "unexpected client bytes: {tail:?}");
    });
    let engine = Engine::with_env(mixed_config(), env.clone());
    let proxy: SocketAddr = engine
        .start()
        .await
        .unwrap()
        .mixed_address
        .unwrap()
        .parse()
        .unwrap();

    let malformed = request_response(&env, proxy, b"BAD\r\n\r\n").await;
    assert!(malformed.starts_with(b"HTTP/1.1 400 Bad Request\r\n"));
    wait_ready(&env, &engine, "failed terminal", || {
        engine.status().stats.failed == 1 && engine.status().stats.active == 0
    })
    .await;

    let rejected = request_response(
        &env,
        proxy,
        b"CONNECT blocked.invalid:443 HTTP/1.1\r\nHost: blocked.invalid:443\r\n\r\n",
    )
    .await;
    assert!(rejected.starts_with(b"HTTP/1.1 403 Forbidden\r\n"));
    wait_ready(&env, &engine, "rejected terminal", || {
        engine.status().stats.rejected == 1 && engine.status().stats.active == 0
    })
    .await;

    let unsupported = request_response(
        &env,
        proxy,
        b"CONNECT proxy.invalid:443 HTTP/1.1\r\nHost: proxy.invalid:443\r\n\r\n",
    )
    .await;
    assert!(unsupported.starts_with(b"HTTP/1.1 502 Bad Gateway\r\n"));
    wait_ready(&env, &engine, "unsupported terminal", || {
        engine.status().stats.unsupported == 1 && engine.status().stats.active == 0
    })
    .await;

    let mut good = env
        .timeout(WAIT, env.connect(proxy))
        .await
        .unwrap()
        .unwrap();
    let request = format!("CONNECT {backend_addr} HTTP/1.1\r\nHost: {backend_addr}\r\n\r\n");
    env.timeout(WAIT, good.write_all(request.as_bytes()))
        .await
        .unwrap()
        .unwrap();
    let head = env.timeout(WAIT, read_head(&mut good)).await.unwrap();
    assert!(head.starts_with(b"HTTP/1.1 200 Connection Established\r\n"));
    env.timeout(WAIT, good.write_all(PAYLOAD))
        .await
        .unwrap()
        .unwrap();
    env.timeout(WAIT, good.shutdown()).await.unwrap().unwrap();
    let mut reply = vec![0u8; REPLY.len()];
    env.timeout(WAIT, good.read_exact(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(reply, REPLY);
    let mut tail = Vec::new();
    env.timeout(WAIT, good.read_to_end(&mut tail))
        .await
        .unwrap()
        .unwrap();
    assert!(tail.is_empty());
    env.timeout(WAIT, backend).await.unwrap().unwrap();
    wait_ready(&env, &engine, "completed direct relay", || {
        engine.status().stats.direct == 1 && engine.status().stats.active == 0
    })
    .await;

    let mut stalled = env
        .timeout(WAIT, env.connect(proxy))
        .await
        .unwrap()
        .unwrap();
    env.timeout(
        WAIT,
        stalled.write_all(b"CONNECT 127.0.0.1:9 HTTP/1.1\r\nHost: 127.0.0.1:9\r\n\r\n"),
    )
    .await
    .unwrap()
    .unwrap();
    wait_ready(
        &env,
        &engine,
        "active stalled dial beside terminals",
        || plan.operation_hits().len() == 1 && engine.status().stats.active == 1,
    )
    .await;
    let active = engine.status();
    assert_eq!(active.stats.accepted, 5);
    assert_eq!((active.stats.direct, active.stats.rejected), (1, 1));
    assert_eq!((active.stats.unsupported, active.stats.failed), (1, 1));
    assert_eq!(active.stats.cancelled, 0);
    assert_eq!(active.stats.bytes_up, PAYLOAD.len() as u64);
    assert_eq!(active.stats.bytes_down, REPLY.len() as u64);
    assert_conserved(&active.stats);

    let stopped = env.timeout(WAIT, engine.stop()).await.unwrap();
    assert_eq!(stopped.state, "stopped");
    assert_eq!(stopped.mixed_address, None);
    assert_eq!(stopped.stats.accepted, 5);
    assert_eq!(stopped.stats.active, 0);
    assert_eq!(stopped.stats.direct, 1);
    assert_eq!(stopped.stats.rejected, 1);
    assert_eq!(stopped.stats.unsupported, 1);
    assert_eq!(stopped.stats.failed, 1);
    assert_eq!(stopped.stats.cancelled, 1);
    assert_eq!(stopped.stats.bytes_up, PAYLOAD.len() as u64);
    assert_eq!(stopped.stats.bytes_down, REPLY.len() as u64);
    assert_conserved(&stopped.stats);
    assert_eq!(
        engine.resources(),
        ResourceSnapshot {
            limit: DEFAULT_SESSION_LIMIT,
            active: 0,
            peak: 1,
            waiting: 0,
            acquired_total: 5,
            released_total: 5,
        }
    );
    let expected = vec![
        RuntimeObservation::RuntimeStarted {
            session_limit: DEFAULT_SESSION_LIMIT,
        },
        RuntimeObservation::SessionFinished {
            session: 1,
            outcome: ObservedOutcome::Failed,
            bytes_up: 0,
            bytes_down: 0,
        },
        RuntimeObservation::SessionFinished {
            session: 2,
            outcome: ObservedOutcome::Rejected,
            bytes_up: 0,
            bytes_down: 0,
        },
        RuntimeObservation::SessionFinished {
            session: 3,
            outcome: ObservedOutcome::Unsupported,
            bytes_up: 0,
            bytes_down: 0,
        },
        RuntimeObservation::SessionFinished {
            session: 4,
            outcome: ObservedOutcome::Direct,
            bytes_up: PAYLOAD.len() as u64,
            bytes_down: REPLY.len() as u64,
        },
        RuntimeObservation::SessionFinished {
            session: 5,
            outcome: ObservedOutcome::Cancelled,
            bytes_up: 0,
            bytes_down: 0,
        },
        RuntimeObservation::RuntimeStopped,
    ];
    assert_eq!(sink.wait_count(expected.len()), expected);
    wait_ready(&env, &engine, "mixed observation delivery", || {
        engine.observations().delivered == expected.len() as u64
    })
    .await;
    assert_eq!(
        engine.observations(),
        ObservationSnapshot {
            capacity: 16,
            delivered: expected.len() as u64,
            dropped: 0,
            failed: 0,
        }
    );

    let again = env.timeout(WAIT, engine.stop()).await.unwrap();
    assert_eq!(again, stopped);
    assert_eq!(engine.status(), stopped);
    assert_eq!(sink.len(), expected.len());
    assert_eq!(plan.operation_hits().len(), 1);
    plan.assert_exhausted().unwrap();
}

async fn stop_with_two_active_dials_and_one_waiting_reservation<E: RuntimeEnv>(
    base: E,
    sink: Arc<Recorder>,
) where
    E::Listener: Sync,
{
    let plan = FaultPlan::new()
        .with_operation(OperationFaultRule::connect(
            STALL_ADDR,
            0,
            OperationFaultKind::Stall,
        ))
        .with_operation(OperationFaultRule::connect(
            STALL_ADDR,
            1,
            OperationFaultKind::Stall,
        ));
    let env = FaultEnv::with_plan(base, plan.clone());
    let engine = Engine::with_env(direct_config(), env.clone());
    let proxy: SocketAddr = engine
        .start()
        .await
        .unwrap()
        .mixed_address
        .unwrap()
        .parse()
        .unwrap();
    let request = b"CONNECT 127.0.0.1:9 HTTP/1.1\r\nHost: 127.0.0.1:9\r\n\r\n";
    let mut first = env
        .timeout(WAIT, env.connect(proxy))
        .await
        .unwrap()
        .unwrap();
    env.timeout(WAIT, first.write_all(request))
        .await
        .unwrap()
        .unwrap();
    wait_ready(&env, &engine, "first active stalled dial", || {
        plan.operation_hits().len() == 1 && engine.status().stats.active == 1
    })
    .await;
    let mut second = env
        .timeout(WAIT, env.connect(proxy))
        .await
        .unwrap()
        .unwrap();
    env.timeout(WAIT, second.write_all(request))
        .await
        .unwrap()
        .unwrap();
    wait_ready(&env, &engine, "second active stalled dial", || {
        plan.operation_hits().len() == 2 && engine.status().stats.active == 2
    })
    .await;
    let third = env
        .timeout(WAIT, env.connect(proxy))
        .await
        .unwrap()
        .unwrap();
    wait_ready(&env, &engine, "third session waiting for capacity", || {
        engine.resources().waiting == 1
    })
    .await;
    assert_eq!(engine.status().stats.accepted, 2);
    assert_eq!(engine.status().stats.cancelled, 0);
    assert_eq!(
        engine.resources(),
        ResourceSnapshot {
            limit: 2,
            active: 2,
            peak: 2,
            waiting: 1,
            acquired_total: 2,
            released_total: 0,
        }
    );

    let stopped = env.timeout(WAIT, engine.stop()).await.unwrap();
    assert_eq!(stopped.state, "stopped");
    assert_eq!(stopped.mixed_address, None);
    assert_eq!(stopped.stats.accepted, 2);
    assert_eq!(stopped.stats.active, 0);
    assert_eq!(stopped.stats.direct, 0);
    assert_eq!(stopped.stats.failed, 0);
    assert_eq!(stopped.stats.cancelled, 2);
    assert_eq!(stopped.stats.bytes_up, 0);
    assert_eq!(stopped.stats.bytes_down, 0);
    assert_conserved(&stopped.stats);
    assert_eq!(
        engine.resources(),
        ResourceSnapshot {
            limit: 2,
            active: 0,
            peak: 2,
            waiting: 0,
            acquired_total: 2,
            released_total: 2,
        }
    );
    let expected = vec![
        RuntimeObservation::RuntimeStarted { session_limit: 2 },
        RuntimeObservation::SessionFinished {
            session: 1,
            outcome: ObservedOutcome::Cancelled,
            bytes_up: 0,
            bytes_down: 0,
        },
        RuntimeObservation::SessionFinished {
            session: 2,
            outcome: ObservedOutcome::Cancelled,
            bytes_up: 0,
            bytes_down: 0,
        },
        RuntimeObservation::RuntimeStopped,
    ];
    assert_eq!(sink.wait_count(expected.len()), expected);
    wait_ready(&env, &engine, "cancelled observation delivery", || {
        engine.observations().delivered == expected.len() as u64
    })
    .await;
    assert_eq!(
        engine.observations(),
        ObservationSnapshot {
            capacity: 8,
            delivered: expected.len() as u64,
            dropped: 0,
            failed: 0,
        }
    );
    let again = env.timeout(WAIT, engine.stop()).await.unwrap();
    assert_eq!(again, stopped);
    assert_eq!(sink.len(), expected.len());
    assert_eq!(plan.operation_hits().len(), 2);
    plan.assert_exhausted().unwrap();
    drop(third);
    drop(second);
    drop(first);
}

#[tokio::test]
async fn mixed_completed_outcomes_survive_stop_with_only_active_cancelled_on_both_adapters() {
    let tokio_sink = Recorder::new();
    let tokio = TokioEnv::new().with_observer(tokio_sink.clone(), 16);
    mixed_completed_outcomes_then_cancel(tokio, tokio_sink).await;

    let test_sink = Recorder::new();
    let base = TestEnv::new();
    let test = base.clone().with_observer(test_sink.clone(), 16);
    mixed_completed_outcomes_then_cancel(test, test_sink).await;
    assert_eq!(base.clock().pending_timers(), 0);
}

#[tokio::test]
async fn stop_cancels_two_active_dials_and_drops_one_waiting_reservation_on_both_adapters() {
    let tokio_sink = Recorder::new();
    let tokio = TokioEnv::new()
        .with_session_limit(2)
        .with_observer(tokio_sink.clone(), 8);
    stop_with_two_active_dials_and_one_waiting_reservation(tokio, tokio_sink).await;

    let test_sink = Recorder::new();
    let base = TestEnv::new()
        .with_session_limit(2)
        .with_observer(test_sink.clone(), 8);
    stop_with_two_active_dials_and_one_waiting_reservation(base.clone(), test_sink).await;
    assert_eq!(base.clock().pending_timers(), 0);
}
