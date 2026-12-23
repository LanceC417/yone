//! Shared resource-admission and observation-isolation contracts. Each
//! scenario runs against both real-loopback `TokioEnv` and `TestEnv`.

use std::net::SocketAddr;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use yone_core::parse_config;
use yone_runtime::{
    Engine, ObservationSink, ObservedOutcome, RuntimeEnv, RuntimeObservation, TokioEnv,
    DEFAULT_SESSION_LIMIT,
};
use yone_testkit::TestEnv;

const WAIT: Duration = Duration::from_secs(5);

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|error| error.into_inner())
}

async fn wait_for<E: RuntimeEnv>(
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

async fn malformed_session<E: RuntimeEnv>(env: &E, proxy: SocketAddr) -> Vec<u8> {
    let mut stream = env
        .timeout(WAIT, env.connect(proxy))
        .await
        .unwrap()
        .unwrap();
    env.timeout(WAIT, stream.write_all(b"BROKEN\r\n\r\n"))
        .await
        .unwrap()
        .unwrap();
    let mut response = Vec::new();
    env.timeout(WAIT, stream.read_to_end(&mut response))
        .await
        .unwrap()
        .unwrap();
    response
}

async fn budget_contract<E: RuntimeEnv>(env: E) {
    let config = parse_config("mode: rule\nmixed-port: 0\nrules:\n  - MATCH,DIRECT\n").unwrap();
    let engine = Engine::with_env(config, env.clone());
    assert_eq!(engine.resources().limit, 1);
    let started = engine.start().await.unwrap();
    let proxy: SocketAddr = started.mixed_address.unwrap().parse().unwrap();

    let first = env
        .timeout(WAIT, env.connect(proxy))
        .await
        .unwrap()
        .unwrap();
    wait_for(&env, &engine, "first active lease", || {
        let resources = engine.resources();
        resources.active == 1 && resources.acquired_total == 1 && engine.status().stats.active == 1
    })
    .await;
    assert_eq!(engine.resources().peak, 1);

    let mut second = env
        .timeout(WAIT, env.connect(proxy))
        .await
        .unwrap()
        .unwrap();
    env.timeout(WAIT, second.write_all(b"BROKEN\r\n\r\n"))
        .await
        .unwrap()
        .unwrap();
    wait_for(&env, &engine, "second reservation waiting", || {
        engine.resources().waiting == 1
    })
    .await;
    let saturated = engine.resources();
    assert_eq!(saturated.limit, 1);
    assert_eq!(saturated.active, 1);
    assert_eq!(saturated.peak, 1);
    assert_eq!(saturated.acquired_total, 1);
    assert_eq!(saturated.released_total, 0);
    assert_eq!(
        engine.status().stats.accepted,
        1,
        "waiting session is not yet accepted"
    );

    drop(first);
    wait_for(
        &env,
        &engine,
        "second session admitted after release",
        || {
            let resources = engine.resources();
            resources.waiting == 0 && resources.acquired_total == 2
        },
    )
    .await;
    let mut response = Vec::new();
    env.timeout(WAIT, second.read_to_end(&mut response))
        .await
        .unwrap()
        .unwrap();
    assert!(response.starts_with(b"HTTP/1.1 400 Bad Request\r\n"));
    wait_for(&env, &engine, "both terminals and leases released", || {
        let resources = engine.resources();
        let stats = engine.status().stats;
        stats.failed == 2
            && stats.active == 0
            && stats.accepted == 2
            && stats.direct == 0
            && resources.active == 0
            && resources.waiting == 0
            && resources.released_total == 2
    })
    .await;
    let final_probe = engine.resources();
    assert_eq!(final_probe.peak, 1);
    assert!(final_probe.peak <= final_probe.limit);
    assert_eq!(final_probe.acquired_total, final_probe.released_total);
    assert_eq!(engine.observations().capacity, 0, "no observer configured");
    let stopped = engine.stop().await;
    assert_eq!(stopped.state, "stopped");
    assert_eq!(stopped.stats.failed, 2);
    assert_eq!(stopped.stats.bytes_up + stopped.stats.bytes_down, 0);
    assert_eq!(engine.resources(), final_probe);
    assert_eq!(
        engine.stop().await.stats,
        stopped.stats,
        "idempotent stop preserves probe"
    );
}

#[tokio::test]
async fn bounded_budget_waits_then_releases_slots_on_both_adapters() {
    budget_contract(TokioEnv::new().with_session_limit(1)).await;
    budget_contract(TestEnv::new().with_session_limit(1)).await;
}

#[derive(Default)]
struct GateState {
    entered: bool,
    released: bool,
    events: Vec<RuntimeObservation>,
}

struct GatedSink {
    state: Mutex<GateState>,
    changed: Condvar,
}

impl GatedSink {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(GateState::default()),
            changed: Condvar::new(),
        })
    }

    fn wait_entered(&self) {
        let deadline = Instant::now() + WAIT;
        let mut state = lock(&self.state);
        while !state.entered {
            let left = deadline.saturating_duration_since(Instant::now());
            assert!(!left.is_zero(), "observation worker never entered the sink");
            state = self
                .changed
                .wait_timeout(state, left)
                .unwrap_or_else(|e| e.into_inner())
                .0;
        }
    }

    fn release(&self) {
        lock(&self.state).released = true;
        self.changed.notify_all();
    }

    fn wait_events(&self, count: usize) -> Vec<RuntimeObservation> {
        let deadline = Instant::now() + WAIT;
        let mut state = lock(&self.state);
        while state.events.len() < count {
            let left = deadline.saturating_duration_since(Instant::now());
            assert!(
                !left.is_zero(),
                "observation worker did not deliver queued events"
            );
            state = self
                .changed
                .wait_timeout(state, left)
                .unwrap_or_else(|e| e.into_inner())
                .0;
        }
        state.events.clone()
    }
}

impl ObservationSink for GatedSink {
    fn record(&self, event: RuntimeObservation) {
        let mut state = lock(&self.state);
        state.entered = true;
        self.changed.notify_all();
        while !state.released {
            state = self.changed.wait(state).unwrap_or_else(|e| e.into_inner());
        }
        state.events.push(event);
        self.changed.notify_all();
    }
}

struct ReleaseOnDrop(Arc<GatedSink>);
impl Drop for ReleaseOnDrop {
    fn drop(&mut self) {
        self.0.release();
    }
}

async fn slow_observation_contract<E: RuntimeEnv>(env: E, sink: Arc<GatedSink>) {
    let config = parse_config("mode: rule\nmixed-port: 0\nrules:\n  - MATCH,DIRECT\n").unwrap();
    let engine = Engine::with_env(config, env.clone());
    let release = ReleaseOnDrop(Arc::clone(&sink));
    let proxy: SocketAddr = engine
        .start()
        .await
        .unwrap()
        .mixed_address
        .unwrap()
        .parse()
        .unwrap();
    sink.wait_entered();
    for completed in 1..=4u64 {
        let response = malformed_session(&env, proxy).await;
        assert!(response.starts_with(b"HTTP/1.1 400 Bad Request\r\n"));
        wait_for(
            &env,
            &engine,
            "malformed session released its lease",
            || {
                let resources = engine.resources();
                let stats = engine.status().stats;
                stats.failed == completed
                    && stats.active == 0
                    && resources.released_total == completed
            },
        )
        .await;
    }
    let paused = engine.observations();
    assert_eq!(paused.capacity, 2);
    assert_eq!(paused.delivered, 0, "blocked sink has not returned");
    assert!(
        paused.dropped >= 2,
        "bounded queue overflow is counted: {paused:?}"
    );
    let stopped = engine.stop().await;
    assert_eq!(stopped.state, "stopped");
    let before_release = engine.observations();
    assert_eq!(before_release.delivered, 0);
    assert_eq!(
        before_release.dropped, 3,
        "four finishes plus stop overflow a capacity-two queue after the in-flight start event"
    );

    release.0.release();
    let events = sink.wait_events(3);
    wait_for(
        &env,
        &engine,
        "queued observations drained after release",
        || {
            let snapshot = engine.observations();
            snapshot.delivered == 3 && snapshot.failed == 0 && snapshot.dropped == 3
        },
    )
    .await;
    assert_eq!(
        events,
        vec![
            RuntimeObservation::RuntimeStarted {
                session_limit: DEFAULT_SESSION_LIMIT
            },
            RuntimeObservation::SessionFinished {
                session: 1,
                outcome: yone_runtime::ObservedOutcome::Failed,
                bytes_up: 0,
                bytes_down: 0
            },
            RuntimeObservation::SessionFinished {
                session: 2,
                outcome: yone_runtime::ObservedOutcome::Failed,
                bytes_up: 0,
                bytes_down: 0
            },
        ]
    );
    assert_eq!(engine.resources().active, 0);
    assert_eq!(engine.status().stats.failed, 4);
}

#[tokio::test]
async fn blocked_observation_sink_is_bounded_and_never_stalls_both_adapters() {
    let tokio_sink = GatedSink::new();
    slow_observation_contract(
        TokioEnv::new().with_observer(tokio_sink.clone(), 2),
        tokio_sink,
    )
    .await;
    let test_sink = GatedSink::new();
    slow_observation_contract(
        TestEnv::new().with_observer(test_sink.clone(), 2),
        test_sink,
    )
    .await;
}

#[derive(Default)]
struct PanicOnceSink {
    events: Mutex<Vec<RuntimeObservation>>,
}

impl ObservationSink for PanicOnceSink {
    fn record(&self, event: RuntimeObservation) {
        if matches!(event, RuntimeObservation::RuntimeStarted { .. }) {
            panic!("intentional sink defect");
        }
        lock(&self.events).push(event);
    }
}

#[tokio::test]
async fn observation_worker_survives_sink_panic_and_still_delivers_later_events() {
    let sink = Arc::new(PanicOnceSink::default());
    let env = TestEnv::new().with_observer(sink.clone(), 4);
    let config = parse_config("mode: rule\nmixed-port: 0\nrules:\n  - MATCH,DIRECT\n").unwrap();
    let engine = Engine::with_env(config, env.clone());
    let proxy: SocketAddr = engine
        .start()
        .await
        .unwrap()
        .mixed_address
        .unwrap()
        .parse()
        .unwrap();
    let response = malformed_session(&env, proxy).await;
    assert!(response.starts_with(b"HTTP/1.1 400 Bad Request\r\n"));
    assert_eq!(engine.stop().await.state, "stopped");
    wait_for(&env, &engine, "panic-isolated observations", || {
        let snapshot = engine.observations();
        snapshot.failed == 1 && snapshot.delivered == 2 && snapshot.dropped == 0
    })
    .await;
    let events = lock(&sink.events).clone();
    assert_eq!(events.len(), 2);
    assert_eq!(
        events[0],
        RuntimeObservation::SessionFinished {
            session: 1,
            outcome: yone_runtime::ObservedOutcome::Failed,
            bytes_up: 0,
            bytes_down: 0
        }
    );
    assert_eq!(events[1], RuntimeObservation::RuntimeStopped);
    assert_eq!(engine.status().stats.failed, 1);
    assert_eq!(engine.resources().active, 0);
}

async fn stop_while_waiting_contract<E: RuntimeEnv>(env: E) {
    let config = parse_config("mode: rule\nmixed-port: 0\nrules:\n  - MATCH,DIRECT\n").unwrap();
    let engine = Engine::with_env(config, env.clone());
    let proxy: SocketAddr = engine
        .start()
        .await
        .unwrap()
        .mixed_address
        .unwrap()
        .parse()
        .unwrap();
    let first = env.connect(proxy).await.unwrap();
    wait_for(&env, &engine, "held slot before stop", || {
        let resources = engine.resources();
        resources.active == 1 && resources.acquired_total == 1
    })
    .await;
    let mut second = env.connect(proxy).await.unwrap();
    second.write_all(b"BROKEN\r\n\r\n").await.unwrap();
    wait_for(&env, &engine, "waiter queued before stop", || {
        engine.resources().waiting == 1
    })
    .await;
    let stopped = engine.stop().await;
    assert_eq!(stopped.state, "stopped");
    assert_eq!(stopped.stats.accepted, 1);
    assert_eq!(stopped.stats.active, 0);
    let resources = engine.resources();
    assert_eq!(resources.limit, 1);
    assert_eq!(resources.active, 0);
    assert_eq!(resources.peak, 1);
    assert_eq!(resources.waiting, 0);
    assert_eq!(resources.acquired_total, 1);
    assert_eq!(resources.released_total, 1);
    drop(first);
    assert!(env.connect(proxy).await.is_err());
}

#[tokio::test]
async fn stop_releases_held_slot_and_cancels_a_waiting_reservation_on_both_adapters() {
    stop_while_waiting_contract(TokioEnv::new().with_session_limit(1)).await;
    stop_while_waiting_contract(TestEnv::new().with_session_limit(1)).await;
}

#[derive(Default)]
struct RecordingSink {
    events: Mutex<Vec<RuntimeObservation>>,
}

impl ObservationSink for RecordingSink {
    fn record(&self, event: RuntimeObservation) {
        lock(&self.events).push(event);
    }
}

#[tokio::test]
async fn emitted_observations_exclude_rejected_request_secrets_in_debug_and_json() {
    let secret = "q0-observation-secret-4b72a0c9";
    let host = format!("{secret}.example");
    let sink = Arc::new(RecordingSink::default());
    let env = TestEnv::new().with_observer(sink.clone(), 8);
    let config = parse_config(&format!(
        "mode: rule\nmixed-port: 0\nrules:\n  - DOMAIN,{host},REJECT\n  - MATCH,DIRECT\n"
    ))
    .unwrap();
    let engine = Engine::with_env(config, env.clone());
    let proxy: SocketAddr = engine
        .start()
        .await
        .unwrap()
        .mixed_address
        .unwrap()
        .parse()
        .unwrap();
    let mut stream = env.connect(proxy).await.unwrap();
    let request = format!(
        "CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\nProxy-Authorization: Basic {secret}\r\n\r\n"
    );
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut response = Vec::new();
    stream.read_to_end(&mut response).await.unwrap();
    assert!(response.starts_with(b"HTTP/1.1 403 Forbidden\r\n"));
    assert_eq!(engine.stop().await.state, "stopped");
    wait_for(&env, &engine, "all observation events delivered", || {
        let snapshot = engine.observations();
        snapshot.delivered == 3 && snapshot.dropped == 0 && snapshot.failed == 0
    })
    .await;
    let events = lock(&sink.events).clone();
    assert_eq!(
        events,
        vec![
            RuntimeObservation::RuntimeStarted {
                session_limit: DEFAULT_SESSION_LIMIT
            },
            RuntimeObservation::SessionFinished {
                session: 1,
                outcome: ObservedOutcome::Rejected,
                bytes_up: 0,
                bytes_down: 0
            },
            RuntimeObservation::RuntimeStopped
        ]
    );
    for event in &events {
        let debug = format!("{event:?}");
        let json = serde_json::to_string(event).unwrap();
        assert!(
            !debug.contains(secret),
            "Debug leaked a request secret: {debug}"
        );
        assert!(
            !json.contains(secret),
            "JSON leaked a request secret: {json}"
        );
        assert!(!json.contains(&host), "JSON leaked a blocked host: {json}");
    }
}
