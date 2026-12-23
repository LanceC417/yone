use std::future::Future;
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::Arc;
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::task::JoinHandle;
use yone_core::parse_config;
use yone_runtime::{
    Engine, ObservationSink, ResourceSnapshot, RuntimeEnv, RuntimeObservation, StatsSnapshot,
    TokioEnv,
};
use yone_testkit::{
    FaultEnv, FaultPlan, OperationFaultHit, OperationFaultKind, OperationFaultRule, TestEnv,
};

const WALL_LIMIT: Duration = Duration::from_secs(5);
const PAYLOAD: &[u8] = b"bind-accept-recovery-payload";
const REPLY: &[u8] = b"independent-origin-reply";

struct RecordingSink {
    tx: Sender<RuntimeObservation>,
}

impl ObservationSink for RecordingSink {
    fn record(&self, observation: RuntimeObservation) {
        let _ = self.tx.send(observation);
    }
}

fn recording() -> (Arc<RecordingSink>, Receiver<RuntimeObservation>) {
    let (tx, rx) = mpsc::channel();
    (Arc::new(RecordingSink { tx }), rx)
}

async fn bounded<F: Future>(future: F) -> F::Output {
    tokio::time::timeout(WALL_LIMIT, future)
        .await
        .expect("test operation exceeded wall-clock safety bound")
}

fn loopback() -> SocketAddr {
    SocketAddr::from((Ipv4Addr::LOCALHOST, 0))
}

fn configured<E: RuntimeEnv>(env: FaultEnv<E>) -> Engine<FaultEnv<E>>
where
    E::Listener: Sync,
{
    let config = parse_config("mode: rule\nmixed-port: 0\nrules:\n  - MATCH,DIRECT\n").unwrap();
    Engine::with_env(config, env)
}

fn assert_idle(stats: &StatsSnapshot, resources: &ResourceSnapshot) {
    assert_eq!(
        *stats,
        StatsSnapshot {
            accepted: 0,
            active: 0,
            direct: 0,
            rejected: 0,
            unsupported: 0,
            failed: 0,
            cancelled: 0,
            bytes_up: 0,
            bytes_down: 0,
            proxied: 0,
            named_failed: 0,
            handshake_bytes_up: 0,
            handshake_bytes_down: 0,
        }
    );
    assert_eq!(
        *resources,
        ResourceSnapshot {
            limit: 1024,
            active: 0,
            peak: 0,
            waiting: 0,
            acquired_total: 0,
            released_total: 0,
        }
    );
}

async fn wait_for_hits<E: RuntimeEnv>(base: &E, plan: &FaultPlan, expected: usize) {
    for _ in 0..100_000 {
        if plan.operation_hits().len() == expected {
            return;
        }
        base.yield_now().await;
    }
    panic!("operation fault did not hit: {:?}", plan.operation_hits());
}

async fn wait_for_observations<E>(engine: &Engine<FaultEnv<E>>, expected: u64)
where
    E: RuntimeEnv,
    E::Listener: Sync,
{
    for _ in 0..100_000 {
        if engine.observations().delivered == expected {
            return;
        }
        tokio::task::yield_now().await;
    }
    panic!("observations stalled: {:?}", engine.observations());
}

fn recv_event(events: &Receiver<RuntimeObservation>) -> RuntimeObservation {
    events
        .recv_timeout(WALL_LIMIT)
        .expect("observation event was not delivered")
}

async fn spawn_echo<E: RuntimeEnv>(base: &E) -> (SocketAddr, JoinHandle<io::Result<()>>)
where
    E::Listener: Sync,
{
    let (listener, addr) = bounded(base.bind(loopback())).await.expect("backend bind");
    let env = base.clone();
    let join = base.spawn(async move {
        let (mut stream, _peer) = bounded(env.accept(&listener)).await?;
        let mut got = vec![0u8; PAYLOAD.len()];
        bounded(stream.read_exact(&mut got)).await?;
        assert_eq!(got, PAYLOAD);
        bounded(stream.write_all(REPLY)).await?;
        bounded(stream.shutdown()).await?;
        Ok(())
    });
    (addr, join)
}

async fn relay_once<E: RuntimeEnv>(base: &E, proxy: SocketAddr, backend: SocketAddr) {
    let mut client = bounded(base.connect(proxy)).await.expect("proxy connect");
    let request = format!("CONNECT {backend} HTTP/1.1\r\nHost: {backend}\r\n\r\n");
    bounded(client.write_all(request.as_bytes()))
        .await
        .expect("CONNECT write");
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        let mut byte = [0u8; 1];
        bounded(client.read_exact(&mut byte))
            .await
            .expect("CONNECT response head");
        head.push(byte[0]);
        assert!(head.len() <= 4096, "CONNECT response head was not bounded");
    }
    assert_eq!(
        head.as_slice(),
        b"HTTP/1.1 200 Connection Established\r\nProxy-Agent: Yone\r\n\r\n"
    );
    bounded(client.write_all(PAYLOAD))
        .await
        .expect("payload write");
    bounded(client.shutdown()).await.expect("client shutdown");
    let mut got = Vec::new();
    bounded(client.read_to_end(&mut got))
        .await
        .expect("relay reply");
    assert_eq!(got, REPLY);
}

async fn wait_for_direct<E>(base: &E, engine: &Engine<FaultEnv<E>>) -> StatsSnapshot
where
    E: RuntimeEnv,
    E::Listener: Sync,
{
    for _ in 0..100_000 {
        let stats = engine.status().stats;
        let resources = engine.resources();
        if stats.accepted == 1
            && stats.direct == 1
            && stats.active == 0
            && stats.failed == 0
            && resources.active == 0
            && resources.released_total == 1
        {
            return stats;
        }
        base.yield_now().await;
    }
    panic!(
        "direct relay did not settle: status={:?} resources={:?}",
        engine.status(),
        engine.resources()
    );
}

async fn bind_error_contract<E: RuntimeEnv>(
    base: E,
    kind: io::ErrorKind,
    events: Receiver<RuntimeObservation>,
) where
    E::Listener: Sync,
{
    let requested = loopback();
    let rule = OperationFaultRule::bind(requested, 0, OperationFaultKind::Error(kind));
    let plan = FaultPlan::new().with_operation(rule.clone());
    let engine = configured(FaultEnv::with_plan(base, plan.clone()));

    let error = bounded(engine.start())
        .await
        .expect_err("injected bind error must fail start");
    assert_eq!(error.code, "BIND_FAILED");
    assert_eq!(
        error.message,
        format!(
            "cannot bind {requested}: injected operation fault: Bind {requested} attempt 0 (Error({kind:?}))"
        )
    );
    let status = engine.status();
    assert_eq!(status.state, "stopped");
    assert_eq!(status.mixed_address, None);
    assert_idle(&status.stats, &engine.resources());
    assert_eq!(
        engine.observations(),
        yone_runtime::ObservationSnapshot {
            capacity: 8,
            delivered: 0,
            dropped: 0,
            failed: 0,
        }
    );
    assert!(events.try_recv().is_err(), "failed bind emitted an event");
    assert_eq!(plan.operation_hits(), vec![OperationFaultHit { rule }]);
    assert!(plan.remaining_operations().is_empty());
    plan.assert_exhausted().unwrap();

    let status = bounded(engine.start())
        .await
        .expect("retry after injected bind error must succeed");
    assert_eq!(status.state, "running");
    let proxy: SocketAddr = status.mixed_address.as_deref().unwrap().parse().unwrap();
    assert!(proxy.ip().is_loopback() && proxy.port() != 0);
    assert_idle(&engine.status().stats, &engine.resources());
    assert_eq!(plan.operation_hits().len(), 1);

    let stopped = bounded(engine.stop()).await;
    assert_eq!(stopped.state, "stopped");
    assert_eq!(stopped.mixed_address, None);
    assert_idle(&stopped.stats, &engine.resources());
    wait_for_observations(&engine, 2).await;
    assert_eq!(
        vec![recv_event(&events), recv_event(&events)],
        vec![
            RuntimeObservation::RuntimeStarted {
                session_limit: 1024
            },
            RuntimeObservation::RuntimeStopped,
        ]
    );
    assert!(
        events.try_recv().is_err(),
        "unexpected observation after stop"
    );
    plan.assert_exhausted().unwrap();
}

async fn stalled_bind_contract<E: RuntimeEnv>(base: E, events: Receiver<RuntimeObservation>)
where
    E::Listener: Sync,
{
    let requested = loopback();
    let rule = OperationFaultRule::bind(requested, 0, OperationFaultKind::Stall);
    let plan = FaultPlan::new().with_operation(rule.clone());
    let engine = configured(FaultEnv::with_plan(base, plan.clone()));
    let waker = Waker::noop();
    let mut context = Context::from_waker(waker);
    let mut starting = Box::pin(engine.start());
    assert!(matches!(
        starting.as_mut().poll(&mut context),
        Poll::Pending
    ));
    assert_eq!(plan.operation_hits(), vec![OperationFaultHit { rule }]);
    let status = engine.status();
    assert_eq!(status.state, "stopped");
    assert_eq!(status.mixed_address, None);
    assert_idle(&status.stats, &engine.resources());
    assert!(events.try_recv().is_err(), "stalled bind emitted an event");

    drop(starting);
    let status = bounded(engine.start())
        .await
        .expect("dropping a stalled bind must release start serialization");
    assert_eq!(status.state, "running");
    let proxy: SocketAddr = status.mixed_address.as_deref().unwrap().parse().unwrap();
    assert!(proxy.ip().is_loopback() && proxy.port() != 0);
    assert_idle(&engine.status().stats, &engine.resources());
    assert_eq!(plan.operation_hits().len(), 1);

    let stopped = bounded(engine.stop()).await;
    assert_eq!(stopped.state, "stopped");
    assert_idle(&stopped.stats, &engine.resources());
    wait_for_observations(&engine, 2).await;
    assert_eq!(
        vec![recv_event(&events), recv_event(&events)],
        vec![
            RuntimeObservation::RuntimeStarted {
                session_limit: 1024
            },
            RuntimeObservation::RuntimeStopped,
        ]
    );
    assert!(events.try_recv().is_err());
    plan.assert_exhausted().unwrap();
}

async fn accept_error_contract<E: RuntimeEnv>(
    base: E,
    kind: io::ErrorKind,
    events: Receiver<RuntimeObservation>,
) where
    E::Listener: Sync,
{
    let rule = OperationFaultRule::accept(0, OperationFaultKind::Error(kind));
    let plan = FaultPlan::new().with_operation(rule.clone());
    let engine = configured(FaultEnv::with_plan(base.clone(), plan.clone()));
    let (backend, backend_task) = spawn_echo(&base).await;
    let status = bounded(engine.start())
        .await
        .expect("engine start for accept fault");
    assert_eq!(status.state, "running");
    let proxy: SocketAddr = status.mixed_address.as_deref().unwrap().parse().unwrap();
    bounded(wait_for_hits(&base, &plan, 1)).await;
    relay_once(&base, proxy, backend).await;
    bounded(backend_task)
        .await
        .expect("backend task safety bound")
        .expect("backend echo task");
    let stats = bounded(wait_for_direct(&base, &engine)).await;
    assert_eq!(
        stats,
        StatsSnapshot {
            accepted: 1,
            active: 0,
            direct: 1,
            rejected: 0,
            unsupported: 0,
            failed: 0,
            cancelled: 0,
            bytes_up: PAYLOAD.len() as u64,
            bytes_down: REPLY.len() as u64,
            proxied: 0,
            named_failed: 0,
            handshake_bytes_up: 0,
            handshake_bytes_down: 0,
        }
    );
    assert_eq!(
        engine.resources(),
        ResourceSnapshot {
            limit: 1024,
            active: 0,
            peak: 1,
            waiting: 0,
            acquired_total: 1,
            released_total: 1,
        }
    );
    assert_eq!(plan.operation_hits(), vec![OperationFaultHit { rule }]);
    plan.assert_exhausted().unwrap();

    let stopped = bounded(engine.stop()).await;
    assert_eq!(stopped.state, "stopped");
    assert_eq!(stopped.stats, stats);
    assert_eq!(engine.resources().active, 0);
    assert!(bounded(base.connect(proxy)).await.is_err());
    wait_for_observations(&engine, 3).await;
    assert_eq!(
        vec![
            recv_event(&events),
            recv_event(&events),
            recv_event(&events)
        ],
        vec![
            RuntimeObservation::RuntimeStarted {
                session_limit: 1024
            },
            RuntimeObservation::SessionFinished {
                session: 1,
                outcome: yone_runtime::ObservedOutcome::Direct,
                bytes_up: PAYLOAD.len() as u64,
                bytes_down: REPLY.len() as u64,
            },
            RuntimeObservation::RuntimeStopped,
        ]
    );
    assert!(events.try_recv().is_err());
    assert_eq!(plan.operation_hits().len(), 1);
}

async fn stalled_accept_contract<E: RuntimeEnv>(base: E, events: Receiver<RuntimeObservation>)
where
    E::Listener: Sync,
{
    let rule = OperationFaultRule::accept(0, OperationFaultKind::Stall);
    let plan = FaultPlan::new().with_operation(rule.clone());
    let engine = configured(FaultEnv::with_plan(base.clone(), plan.clone()));
    let status = bounded(engine.start())
        .await
        .expect("engine start for stalled accept");
    assert_eq!(status.state, "running");
    let proxy: SocketAddr = status.mixed_address.as_deref().unwrap().parse().unwrap();
    bounded(wait_for_hits(&base, &plan, 1)).await;
    assert_eq!(plan.operation_hits(), vec![OperationFaultHit { rule }]);
    let status = engine.status();
    assert_eq!(status.state, "running");
    assert_idle(&status.stats, &engine.resources());
    wait_for_observations(&engine, 1).await;
    assert_eq!(
        recv_event(&events),
        RuntimeObservation::RuntimeStarted {
            session_limit: 1024
        }
    );
    assert!(
        events.try_recv().is_err(),
        "stalled accept emitted a session event"
    );

    let stopped = bounded(engine.stop()).await;
    assert_eq!(stopped.state, "stopped");
    assert_eq!(stopped.mixed_address, None);
    assert_idle(&stopped.stats, &engine.resources());
    assert!(bounded(base.connect(proxy)).await.is_err());
    wait_for_observations(&engine, 2).await;
    assert_eq!(recv_event(&events), RuntimeObservation::RuntimeStopped);
    assert!(events.try_recv().is_err());
    assert_eq!(plan.operation_hits().len(), 1);
    assert!(plan.remaining_operations().is_empty());
    plan.assert_exhausted().unwrap();
}

#[tokio::test]
async fn bind_faults_are_typed_unaccounted_and_recover_on_both_adapters() {
    for kind in [
        io::ErrorKind::AddrInUse,
        io::ErrorKind::PermissionDenied,
        io::ErrorKind::AddrNotAvailable,
        io::ErrorKind::ConnectionAborted,
        io::ErrorKind::Other,
    ] {
        let (sink, events) = recording();
        let base = TokioEnv::new().with_observer(sink, 8);
        bind_error_contract(base, kind, events).await;
        let (sink, events) = recording();
        let base = TestEnv::new().with_observer(sink, 8);
        bind_error_contract(base, kind, events).await;
    }
}

#[tokio::test]
async fn stalled_bind_cancellation_releases_serialization_on_both_adapters() {
    let (sink, events) = recording();
    let base = TokioEnv::new().with_observer(sink, 8);
    stalled_bind_contract(base, events).await;
    let (sink, events) = recording();
    let base = TestEnv::new().with_observer(sink, 8);
    stalled_bind_contract(base, events).await;
}

#[tokio::test]
async fn accept_faults_do_not_account_a_session_and_recover_on_both_adapters() {
    for kind in [
        io::ErrorKind::ConnectionAborted,
        io::ErrorKind::ConnectionReset,
        io::ErrorKind::Interrupted,
        io::ErrorKind::WouldBlock,
        io::ErrorKind::Other,
    ] {
        let (sink, events) = recording();
        let base = TokioEnv::new().with_observer(sink, 8);
        accept_error_contract(base, kind, events).await;
        let (sink, events) = recording();
        let base = TestEnv::new().with_observer(sink, 8);
        accept_error_contract(base, kind, events).await;
    }
}

#[tokio::test]
async fn stalled_accept_stops_cleanly_without_admitting_a_session_on_both_adapters() {
    let (sink, events) = recording();
    let base = TokioEnv::new().with_observer(sink, 8);
    stalled_accept_contract(base, events).await;
    let (sink, events) = recording();
    let base = TestEnv::new().with_observer(sink, 8);
    stalled_accept_contract(base, events).await;
}
