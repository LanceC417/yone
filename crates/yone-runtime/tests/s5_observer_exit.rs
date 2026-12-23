//! B-candidate observer exit regressions (ADR-0026, Proposed).
//!
//! These scenarios use only the pre-existing public surface so the same file
//! can be run against the accepted baseline to reproduce the synchronous
//! worker join. Gates are channels/condition variables; the bounded waits are
//! deadlock guards, not synchronization or performance measurements.

use std::net::SocketAddr;
use std::sync::{mpsc, Arc, Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use yone_core::parse_config;
use yone_runtime::{
    Engine, ObservationSink, ObservedOutcome, RuntimeObservation, TokioEnv, DEFAULT_SESSION_LIMIT,
};

const WAIT: Duration = Duration::from_secs(5);

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|error| error.into_inner())
}

fn config() -> yone_core::Config {
    parse_config("mode: rule\nmixed-port: 0\nbind-address: 127.0.0.1\nrules:\n  - MATCH,DIRECT\n")
        .expect("test configuration must parse")
}

async fn wait_until(what: &str, mut ready: impl FnMut() -> bool) {
    let deadline = Instant::now() + WAIT;
    loop {
        if ready() {
            return;
        }
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        tokio::task::yield_now().await;
    }
}

async fn malformed_session(engine: &Engine) {
    let proxy: SocketAddr = engine
        .status()
        .mixed_address
        .expect("running engine publishes a mixed address")
        .parse()
        .expect("numeric loopback address");
    let mut stream = tokio::time::timeout(WAIT, tokio::net::TcpStream::connect(proxy))
        .await
        .expect("loopback connect timed out")
        .expect("loopback connect failed");
    tokio::time::timeout(WAIT, stream.write_all(b"BROKEN\r\n\r\n"))
        .await
        .expect("request write timed out")
        .expect("request write failed");
    let mut response = Vec::new();
    tokio::time::timeout(WAIT, stream.read_to_end(&mut response))
        .await
        .expect("response read timed out")
        .expect("response read failed");
    assert!(
        response.starts_with(b"HTTP/1.1 400 Bad Request\r\n"),
        "unexpected malformed-request response: {:?}",
        String::from_utf8_lossy(&response)
    );
}

/// A sink that invokes every callback serially but parks the selected call
/// (1-based) on a condition variable until the test opens the gate.
struct GateState {
    calls: usize,
    released: bool,
    completed: Vec<RuntimeObservation>,
}

struct GateSink {
    gate_call: usize,
    state: Mutex<GateState>,
    changed: Condvar,
}

impl GateSink {
    fn new(gate_call: usize) -> Arc<Self> {
        assert!(gate_call > 0);
        Arc::new(Self {
            gate_call,
            state: Mutex::new(GateState {
                calls: 0,
                released: false,
                completed: Vec::new(),
            }),
            changed: Condvar::new(),
        })
    }

    fn release(&self) {
        lock(&self.state).released = true;
        self.changed.notify_all();
    }

    fn wait_calls(&self, count: usize) {
        let deadline = Instant::now() + WAIT;
        let mut state = lock(&self.state);
        while state.calls < count {
            let left = deadline.saturating_duration_since(Instant::now());
            assert!(
                !left.is_zero(),
                "observation worker never reached callback {count} (calls={})",
                state.calls
            );
            state = self
                .changed
                .wait_timeout(state, left)
                .unwrap_or_else(|error| error.into_inner())
                .0;
        }
    }

    fn wait_completed(&self, count: usize) -> Vec<RuntimeObservation> {
        let deadline = Instant::now() + WAIT;
        let mut state = lock(&self.state);
        while state.completed.len() < count {
            let left = deadline.saturating_duration_since(Instant::now());
            assert!(
                !left.is_zero(),
                "observer did not complete {count} callbacks (completed={})",
                state.completed.len()
            );
            state = self
                .changed
                .wait_timeout(state, left)
                .unwrap_or_else(|error| error.into_inner())
                .0;
        }
        state.completed.clone()
    }

    fn completed(&self) -> Vec<RuntimeObservation> {
        lock(&self.state).completed.clone()
    }
}

impl ObservationSink for GateSink {
    fn record(&self, event: RuntimeObservation) {
        let mut state = lock(&self.state);
        state.calls += 1;
        let call = state.calls;
        self.changed.notify_all();
        if call == self.gate_call {
            while !state.released {
                state = self
                    .changed
                    .wait(state)
                    .unwrap_or_else(|error| error.into_inner());
            }
        }
        state.completed.push(event);
        self.changed.notify_all();
    }
}

/// A sink that returns immediately, optionally panicking after entering its
/// first RuntimeStarted callback.
struct RecordingSink {
    panic_on_started: bool,
    events: Mutex<Vec<RuntimeObservation>>,
    changed: Condvar,
}

impl RecordingSink {
    fn new(panic_on_started: bool) -> Arc<Self> {
        Arc::new(Self {
            panic_on_started,
            events: Mutex::new(Vec::new()),
            changed: Condvar::new(),
        })
    }

    fn wait_events(&self, count: usize) -> Vec<RuntimeObservation> {
        let deadline = Instant::now() + WAIT;
        let mut events = lock(&self.events);
        while events.len() < count {
            let left = deadline.saturating_duration_since(Instant::now());
            assert!(
                !left.is_zero(),
                "observer did not record {count} events (recorded={})",
                events.len()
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

impl ObservationSink for RecordingSink {
    fn record(&self, event: RuntimeObservation) {
        if self.panic_on_started && matches!(event, RuntimeObservation::RuntimeStarted { .. }) {
            panic!("intentional observer sink defect");
        }
        lock(&self.events).push(event);
        self.changed.notify_all();
    }
}

/// Drop the final engine handle on a helper thread while the sink gate is
/// closed. The baseline joins the worker and never signals completion; the
/// timeout only keeps that reproduced defect from hanging the test process.
fn drop_while_gated(engine: Engine, sink: &GateSink, description: &str) {
    let (done_tx, done_rx) = mpsc::sync_channel::<()>(1);
    let dropper = std::thread::Builder::new()
        .name("s5-final-engine-drop".to_owned())
        .spawn(move || {
            drop(engine);
            let _ = done_tx.send(());
        })
        .expect("start engine drop probe");
    if done_rx.recv_timeout(WAIT).is_err() {
        // Release the sink so the baseline's joined worker can drain, exit and
        // let the helper thread finish before reporting the failed guarantee.
        sink.release();
        let _ = dropper.join();
        panic!("{description}: final Engine drop blocked on the observation worker");
    }
    dropper.join().expect("engine drop probe panicked");
}

#[tokio::test]
async fn final_engine_drop_is_nonblocking_and_preserves_observer_delivery_rules() {
    // 1. RuntimeStarted is stuck inside the sink. Explicit stop still reaches
    //    status=stopped, and releasing the final Engine handle must not wait
    //    for that callback. Once released, the worker drains and exits.
    let started_gate = GateSink::new(1);
    let engine = Engine::with_env(
        config(),
        TokioEnv::new().with_observer(started_gate.clone(), 4),
    );
    assert_eq!(engine.start().await.expect("start").state, "running");
    started_gate.wait_calls(1);
    assert!(started_gate.completed().is_empty());
    let stopped = engine.stop().await;
    assert_eq!(stopped.state, "stopped");
    assert!(
        started_gate.completed().is_empty(),
        "status=stopped must not be reported as observer-worker exit"
    );
    let paused = engine.observations();
    assert_eq!((paused.delivered, paused.dropped, paused.failed), (0, 0, 0));
    drop_while_gated(
        engine,
        &started_gate,
        "RuntimeStarted sink blocked final Engine drop",
    );
    assert!(started_gate.completed().is_empty());
    started_gate.release();
    assert_eq!(
        started_gate.wait_completed(2),
        vec![
            RuntimeObservation::RuntimeStarted {
                session_limit: DEFAULT_SESSION_LIMIT
            },
            RuntimeObservation::RuntimeStopped,
        ],
        "dropping the hub closes ingress but a returning sink drains accepted events in order"
    );

    // 2. A normal, immediately returning sink still receives the complete
    //    lifecycle without the destructor doing a synchronous worker join.
    let normal_sink = RecordingSink::new(false);
    let engine = Engine::with_env(
        config(),
        TokioEnv::new().with_observer(normal_sink.clone(), 4),
    );
    assert_eq!(engine.start().await.expect("start").state, "running");
    assert_eq!(engine.stop().await.state, "stopped");
    drop(engine);
    assert_eq!(
        normal_sink.wait_events(2),
        vec![
            RuntimeObservation::RuntimeStarted {
                session_limit: DEFAULT_SESSION_LIMIT
            },
            RuntimeObservation::RuntimeStopped,
        ]
    );

    // 3. A slow SessionFinished callback is still blocked when final Engine
    //    drop runs. RuntimeStopped is already accepted in the bounded queue
    //    and must be delivered only after the slow callback returns.
    let slow_session = GateSink::new(2);
    let engine = Engine::with_env(
        config(),
        TokioEnv::new().with_observer(slow_session.clone(), 2),
    );
    assert_eq!(engine.start().await.expect("start").state, "running");
    assert_eq!(
        slow_session.wait_completed(1),
        vec![RuntimeObservation::RuntimeStarted {
            session_limit: DEFAULT_SESSION_LIMIT
        }]
    );
    malformed_session(&engine).await;
    slow_session.wait_calls(2);
    assert_eq!(slow_session.completed().len(), 1);
    let stopped = engine.stop().await;
    assert_eq!(stopped.state, "stopped");
    assert_eq!(stopped.stats.failed, 1);
    assert_eq!(stopped.stats.active, 0);
    let paused = engine.observations();
    assert_eq!(
        paused.delivered, 1,
        "the slow callback has not returned yet"
    );
    assert_eq!(paused.failed, 0);
    drop_while_gated(
        engine,
        &slow_session,
        "slow SessionFinished callback blocked final Engine drop",
    );
    assert_eq!(
        slow_session.completed(),
        vec![RuntimeObservation::RuntimeStarted {
            session_limit: DEFAULT_SESSION_LIMIT
        }],
        "the worker must remain inside the slow callback after drop returns"
    );
    slow_session.release();
    assert_eq!(
        slow_session.wait_completed(3),
        vec![
            RuntimeObservation::RuntimeStarted {
                session_limit: DEFAULT_SESSION_LIMIT
            },
            RuntimeObservation::SessionFinished {
                session: 1,
                outcome: ObservedOutcome::Failed,
                bytes_up: 0,
                bytes_down: 0,
            },
            RuntimeObservation::RuntimeStopped,
        ]
    );

    // 4. A capacity-one queue is bounded while RuntimeStarted is stuck: one
    //    session event is accepted, later session events and RuntimeStopped
    //    overflow and are counted as dropped. Drop returns before release;
    //    releasing the sink then delivers only the accepted events in order.
    let full_queue = GateSink::new(1);
    let engine = Engine::with_env(
        config(),
        TokioEnv::new().with_observer(full_queue.clone(), 1),
    );
    assert_eq!(engine.start().await.expect("start").state, "running");
    full_queue.wait_calls(1);
    for _ in 0..3 {
        malformed_session(&engine).await;
    }
    wait_until("two session events dropped by the full queue", || {
        let snapshot = engine.observations();
        snapshot.capacity == 1
            && snapshot.delivered == 0
            && snapshot.dropped == 2
            && snapshot.failed == 0
    })
    .await;
    let stopped = engine.stop().await;
    assert_eq!(stopped.state, "stopped");
    assert_eq!(stopped.stats.failed, 3);
    wait_until("RuntimeStopped dropped by the full queue", || {
        let snapshot = engine.observations();
        snapshot.capacity == 1
            && snapshot.delivered == 0
            && snapshot.dropped == 3
            && snapshot.failed == 0
    })
    .await;
    drop_while_gated(
        engine,
        &full_queue,
        "full observation queue blocked final Engine drop",
    );
    assert!(full_queue.completed().is_empty());
    full_queue.release();
    assert_eq!(
        full_queue.wait_completed(2),
        vec![
            RuntimeObservation::RuntimeStarted {
                session_limit: DEFAULT_SESSION_LIMIT
            },
            RuntimeObservation::SessionFinished {
                session: 1,
                outcome: ObservedOutcome::Failed,
                bytes_up: 0,
                bytes_down: 0,
            },
        ],
        "the drained backlog is bounded to the accepted prefix; overflow stays dropped"
    );

    // 5. Sink panic isolation is unchanged: RuntimeStarted fails, the worker
    //    survives, delivers RuntimeStopped, and can exit normally afterwards.
    let panic_sink = RecordingSink::new(true);
    let engine = Engine::with_env(
        config(),
        TokioEnv::new().with_observer(panic_sink.clone(), 4),
    );
    assert_eq!(engine.start().await.expect("start").state, "running");
    assert_eq!(engine.stop().await.state, "stopped");
    wait_until("panic-isolated RuntimeStopped delivery", || {
        let snapshot = engine.observations();
        snapshot.capacity == 4
            && snapshot.delivered == 1
            && snapshot.dropped == 0
            && snapshot.failed == 1
    })
    .await;
    assert_eq!(
        panic_sink.wait_events(1),
        vec![RuntimeObservation::RuntimeStopped],
        "a panicking RuntimeStarted callback must not stop later delivery"
    );
    drop(engine);
}
