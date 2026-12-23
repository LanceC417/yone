use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;

use tokio::sync::mpsc::{self, UnboundedReceiver, UnboundedSender};
use yone_core::parse_config;
use yone_runtime::{
    Engine, ObservationSink, ObservedOutcome, RuntimeEnv, RuntimeObservation, TokioEnv,
    DEFAULT_SESSION_LIMIT,
};
use yone_testkit::TestEnv;

const SAFETY_TIMEOUT: Duration = Duration::from_secs(5);

struct ChannelSink(UnboundedSender<RuntimeObservation>);

impl ObservationSink for ChannelSink {
    fn record(&self, observation: RuntimeObservation) {
        let _ = self.0.send(observation);
    }
}

fn recorder() -> (Arc<ChannelSink>, UnboundedReceiver<RuntimeObservation>) {
    let (sender, receiver) = mpsc::unbounded_channel();
    (Arc::new(ChannelSink(sender)), receiver)
}

fn config(port: u16) -> String {
    format!("mode: rule\nbind-address: 127.0.0.1\nmixed-port: {port}\nrules:\n  - MATCH,DIRECT\n")
}

async fn reserve_loopback_port<E: RuntimeEnv>(env: &E) -> u16 {
    let requested: SocketAddr = "127.0.0.1:0".parse().expect("literal socket address");
    let (listener, bound) = env.bind(requested).await.expect("reserve ephemeral port");
    drop(listener);
    assert_eq!(bound.ip().to_string(), "127.0.0.1");
    assert_ne!(bound.port(), 0);
    bound.port()
}

async fn cancel_once_after_starting_stop<E: RuntimeEnv>(engine: &Engine<E>) {
    let mut stopping = Box::pin(engine.stop());
    std::future::poll_fn(|cx| match stopping.as_mut().poll(cx) {
        Poll::Pending => Poll::Ready(()),
        Poll::Ready(status) => {
            panic!("stop finished before it could be cancelled in this single-threaded poll: {status:?}")
        }
    })
    .await;
    drop(stopping);
}

async fn next_events(
    receiver: &mut UnboundedReceiver<RuntimeObservation>,
    count: usize,
) -> Vec<RuntimeObservation> {
    let mut events = Vec::with_capacity(count);
    for _ in 0..count {
        events.push(
            tokio::time::timeout(SAFETY_TIMEOUT, receiver.recv())
                .await
                .expect("observation timed out")
                .expect("observation channel closed"),
        );
    }
    events
}

async fn wait_observation_count<E: RuntimeEnv>(engine: &Engine<E>, delivered: u64) {
    for _ in 0..100_000 {
        if engine.observations().delivered == delivered {
            return;
        }
        tokio::task::yield_now().await;
    }
    panic!(
        "observer did not deliver {delivered} events: {:?}",
        engine.observations()
    );
}

async fn cancelled_stop_orders_cleanup_before_same_port_restart<E: RuntimeEnv>(
    env: E,
    mut receiver: UnboundedReceiver<RuntimeObservation>,
) {
    let port = reserve_loopback_port(&env).await;
    let engine = Engine::with_env(parse_config(&config(port)).expect("valid test config"), env);
    let bound = format!("127.0.0.1:{port}");
    let initial = engine.start().await.expect("initial bind");
    assert_eq!(initial.state, "running");
    assert_eq!(initial.mixed_address.as_deref(), Some(bound.as_str()));

    // The first stop has already sent shutdown and is waiting for cleanup.
    cancel_once_after_starting_stop(&engine).await;
    let restarted = tokio::time::timeout(SAFETY_TIMEOUT, engine.start())
        .await
        .expect("restart after cancelled stop timed out")
        .expect("restart must wait for cleanup and then bind the same port");
    assert_eq!(restarted.state, "running");
    assert_eq!(restarted.mixed_address.as_deref(), Some(bound.as_str()));
    assert_eq!(restarted.stats.accepted, 0);

    let stopped = tokio::time::timeout(SAFETY_TIMEOUT, engine.stop())
        .await
        .expect("final stop timed out");
    assert_eq!(stopped.state, "stopped");
    assert_eq!(stopped.mixed_address, None);
    assert_eq!(engine.status(), stopped);
    let resources = engine.resources();
    assert_eq!(resources.limit, DEFAULT_SESSION_LIMIT);
    assert_eq!(resources.active, 0);
    assert_eq!(resources.peak, 0);
    assert_eq!(resources.waiting, 0);
    assert_eq!(resources.acquired_total, 0);
    assert_eq!(resources.released_total, 0);

    let expected = vec![
        RuntimeObservation::RuntimeStarted {
            session_limit: DEFAULT_SESSION_LIMIT,
        },
        RuntimeObservation::RuntimeStopped,
        RuntimeObservation::RuntimeStarted {
            session_limit: DEFAULT_SESSION_LIMIT,
        },
        RuntimeObservation::RuntimeStopped,
    ];
    assert_eq!(next_events(&mut receiver, expected.len()).await, expected);
    wait_observation_count(&engine, 4).await;
    assert_eq!(
        engine.observations(),
        yone_runtime::ObservationSnapshot {
            capacity: 8,
            delivered: 4,
            dropped: 0,
            failed: 0,
        }
    );
}

async fn cancelled_stop_still_joins_cancelled_session_before_later_stop_returns<E: RuntimeEnv>(
    env: E,
    mut receiver: UnboundedReceiver<RuntimeObservation>,
) {
    let engine = Engine::with_env(
        parse_config(&config(0)).expect("valid test config"),
        env.clone(),
    );
    let started = engine.start().await.expect("start with an ephemeral port");
    assert_eq!(started.state, "running");
    let proxy: SocketAddr = started
        .mixed_address
        .as_deref()
        .expect("running engine address")
        .parse()
        .expect("socket address");
    let _client = tokio::time::timeout(SAFETY_TIMEOUT, env.connect(proxy))
        .await
        .expect("client connect timed out")
        .expect("client connect");
    let mut admitted = false;
    for _ in 0..100_000 {
        let status = engine.status();
        if status.stats.accepted == 1 && status.stats.active == 1 {
            admitted = true;
            break;
        }
        tokio::task::yield_now().await;
    }
    assert!(admitted, "engine never admitted the idle handshake");
    let active = engine.resources();
    assert_eq!(active.active, 1);
    assert_eq!(active.peak, 1);
    assert_eq!(active.acquired_total, 1);
    assert_eq!(active.released_total, 0);

    // The first stop is cancelled after it has requested shutdown and is
    // waiting for the active handler to be cancelled and reaped.
    cancel_once_after_starting_stop(&engine).await;
    let stopped = tokio::time::timeout(SAFETY_TIMEOUT, engine.stop())
        .await
        .expect("a later stop must wait for the cancelled stop's cleanup");
    assert_eq!(stopped.state, "stopped");
    assert_eq!(stopped.mixed_address, None);
    assert_eq!(stopped.stats.accepted, 1);
    assert_eq!(stopped.stats.active, 0);
    assert_eq!(stopped.stats.direct, 0);
    assert_eq!(stopped.stats.rejected, 0);
    assert_eq!(stopped.stats.unsupported, 0);
    assert_eq!(stopped.stats.failed, 0);
    assert_eq!(stopped.stats.cancelled, 1);
    assert_eq!(stopped.stats.bytes_up, 0);
    assert_eq!(stopped.stats.bytes_down, 0);
    let resources = engine.resources();
    assert_eq!(resources.active, 0);
    assert_eq!(resources.peak, 1);
    assert_eq!(resources.waiting, 0);
    assert_eq!(resources.acquired_total, 1);
    assert_eq!(resources.released_total, 1);
    assert_eq!(engine.status(), stopped);

    let refused = tokio::time::timeout(SAFETY_TIMEOUT, env.connect(proxy))
        .await
        .expect("post-stop probe timed out");
    assert!(refused.is_err(), "listener remained reachable after stop");

    let expected = vec![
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
    ];
    assert_eq!(next_events(&mut receiver, expected.len()).await, expected);
    wait_observation_count(&engine, 3).await;
    assert_eq!(
        engine.observations(),
        yone_runtime::ObservationSnapshot {
            capacity: 8,
            delivered: 3,
            dropped: 0,
            failed: 0,
        }
    );
}

#[tokio::test(flavor = "current_thread")]
async fn cancelled_stop_orders_cleanup_before_same_port_restart_on_both_adapters() {
    let (sink, receiver) = recorder();
    cancelled_stop_orders_cleanup_before_same_port_restart(
        TokioEnv::new().with_observer(sink, 8),
        receiver,
    )
    .await;
    let (sink, receiver) = recorder();
    cancelled_stop_orders_cleanup_before_same_port_restart(
        TestEnv::new().with_observer(sink, 8),
        receiver,
    )
    .await;
}

#[tokio::test(flavor = "current_thread")]
async fn cancelled_stop_still_joins_cancelled_session_before_later_stop_returns_on_both_adapters() {
    let (sink, receiver) = recorder();
    cancelled_stop_still_joins_cancelled_session_before_later_stop_returns(
        TokioEnv::new().with_observer(sink, 8),
        receiver,
    )
    .await;
    let (sink, receiver) = recorder();
    cancelled_stop_still_joins_cancelled_session_before_later_stop_returns(
        TestEnv::new().with_observer(sink, 8),
        receiver,
    )
    .await;
}
