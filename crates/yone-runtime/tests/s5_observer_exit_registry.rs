//! Candidate-only checks for ADR-0026 (Proposed): retired-worker accounting,
//! independent engines, explicit wait behavior, and normal worker cleanup.
//!
//! Gates use condition variables. Bounded waits are deadlock guards only and
//! never serve as synchronization or as an inter-callback delay.

use std::sync::{mpsc, Arc, Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use yone_core::parse_config;
use yone_runtime::{
    observation_workers, wait_for_retired_observation_workers, Engine, ObservationSink,
    ObservationWorkers, RuntimeObservation, TokioEnv, DEFAULT_SESSION_LIMIT,
};

const WAIT: Duration = Duration::from_secs(10);

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn config() -> yone_core::Config {
    parse_config("mode: rule\nmixed-port: 0\nbind-address: 127.0.0.1\nrules:\n  - MATCH,DIRECT\n")
        .expect("test configuration must parse")
}

struct ProbeState {
    calls: usize,
    released: bool,
    dropped: bool,
    completed: Vec<RuntimeObservation>,
}

/// Shared between the test and its sink so the test can inspect deliveries
/// after its own strong reference to the sink has been dropped.
struct ProbeShared {
    state: Mutex<ProbeState>,
    changed: Condvar,
}

impl ProbeShared {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(ProbeState {
                calls: 0,
                released: false,
                dropped: false,
                completed: Vec::new(),
            }),
            changed: Condvar::new(),
        })
    }

    fn release(&self) {
        lock(&self.state).released = true;
        self.changed.notify_all();
    }

    fn wait_until(&self, what: &str, mut ready: impl FnMut(&ProbeState) -> bool) -> ProbeState {
        let deadline = Instant::now() + WAIT;
        let mut state = lock(&self.state);
        while !ready(&state) {
            let left = deadline.saturating_duration_since(Instant::now());
            assert!(
                !left.is_zero(),
                "timed out waiting for {what} (calls={}, completed={}, dropped={})",
                state.calls,
                state.completed.len(),
                state.dropped
            );
            state = self
                .changed
                .wait_timeout(state, left)
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .0;
        }
        ProbeState {
            calls: state.calls,
            released: state.released,
            dropped: state.dropped,
            completed: state.completed.clone(),
        }
    }

    fn wait_calls(&self, count: usize) -> ProbeState {
        self.wait_until("sink callback entry", |state| state.calls >= count)
    }

    fn wait_completed(&self, count: usize) -> Vec<RuntimeObservation> {
        self.wait_until("sink callback return", |state| {
            state.completed.len() >= count
        })
        .completed
    }

    fn wait_dropped(&self) -> ProbeState {
        self.wait_until("sink Arc destruction", |state| state.dropped)
    }

    fn completed(&self) -> Vec<RuntimeObservation> {
        lock(&self.state).completed.clone()
    }

    fn is_dropped(&self) -> bool {
        lock(&self.state).dropped
    }
}

struct ProbeSink {
    gate_call: Option<usize>,
    panic_on_started: bool,
    shared: Arc<ProbeShared>,
}

impl ProbeSink {
    fn new(gate_call: Option<usize>, shared: Arc<ProbeShared>) -> Arc<Self> {
        Arc::new(Self {
            gate_call,
            panic_on_started: false,
            shared,
        })
    }

    fn panicking(shared: Arc<ProbeShared>) -> Arc<Self> {
        Arc::new(Self {
            gate_call: None,
            panic_on_started: true,
            shared,
        })
    }
}

impl ObservationSink for ProbeSink {
    fn record(&self, event: RuntimeObservation) {
        let call = {
            let mut state = lock(&self.shared.state);
            state.calls += 1;
            let call = state.calls;
            self.shared.changed.notify_all();
            call
        };
        if self.panic_on_started && matches!(event, RuntimeObservation::RuntimeStarted { .. }) {
            panic!("intentional observer sink defect for registry cleanup");
        }
        let mut state = lock(&self.shared.state);
        if self.gate_call == Some(call) {
            while !state.released {
                state = self
                    .shared
                    .changed
                    .wait(state)
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
            }
        }
        state.completed.push(event);
        self.shared.changed.notify_all();
    }
}

impl Drop for ProbeSink {
    fn drop(&mut self) {
        lock(&self.shared.state).dropped = true;
        self.shared.changed.notify_all();
    }
}

fn enabled_engine(shared: &Arc<ProbeShared>, sink: Arc<ProbeSink>) -> Engine {
    let _ = shared;
    Engine::with_env(config(), TokioEnv::new().with_observer(sink, 4))
}

#[tokio::test]
async fn retired_workers_are_accounted_independently_and_reclaimed() {
    assert_eq!(
        observation_workers(),
        ObservationWorkers {
            active: 0,
            retired: 0
        },
        "a fresh test process starts without observation workers"
    );

    // A stays live and its worker parks inside RuntimeStarted. This models an
    // external synchronous sink that has not been released by its host yet.
    let shared_a = ProbeShared::new();
    let sink_a = ProbeSink::new(Some(1), shared_a.clone());
    let weak_a = Arc::downgrade(&sink_a);
    let engine_a = enabled_engine(&shared_a, sink_a);
    assert_eq!(engine_a.start().await.expect("start A").state, "running");
    shared_a.wait_calls(1);
    assert!(shared_a.completed().is_empty());
    assert_eq!(engine_a.stop().await.state, "stopped");
    assert!(shared_a.completed().is_empty());
    let paused_a = engine_a.observations();
    assert_eq!(paused_a.capacity, 4);
    assert_eq!(
        (paused_a.delivered, paused_a.dropped, paused_a.failed),
        (0, 0, 0)
    );
    assert_eq!(
        observation_workers(),
        ObservationWorkers {
            active: 1,
            retired: 0
        }
    );

    // B is a second, fully independent instance. Its normal worker delivers
    // both events, exits, drops the sink and removes its record even though
    // A's worker is still stuck in user code.
    let shared_b = ProbeShared::new();
    let sink_b = ProbeSink::new(None, shared_b.clone());
    let weak_b = Arc::downgrade(&sink_b);
    let engine_b = enabled_engine(&shared_b, sink_b);
    assert_eq!(engine_b.start().await.expect("start B").state, "running");
    assert_eq!(engine_b.stop().await.state, "stopped");
    drop(engine_b);
    assert_eq!(
        shared_b.wait_completed(2),
        vec![
            RuntimeObservation::RuntimeStarted {
                session_limit: DEFAULT_SESSION_LIMIT
            },
            RuntimeObservation::RuntimeStopped,
        ]
    );
    // B is retired by its drop and then removed by its exiting worker. The
    // explicit wait ignores A because A is still active, not retired.
    let after_b = wait_for_retired_observation_workers();
    assert_eq!(
        after_b,
        ObservationWorkers {
            active: 1,
            retired: 0
        }
    );
    assert!(
        shared_b.wait_dropped().dropped,
        "worker must release its sink before removing its registry record"
    );
    assert!(
        weak_b.upgrade().is_none(),
        "no extra strong reference to B's sink may survive worker cleanup"
    );
    assert!(shared_a.completed().is_empty());
    assert!(!shared_a.is_dropped());
    assert!(weak_a.upgrade().is_some());

    // Final drop of A returns without waiting. The worker is now detached from
    // the hub but remains charged as retired until its callback returns.
    let (done_tx, done_rx) = mpsc::sync_channel::<()>(1);
    let dropper = std::thread::Builder::new()
        .name("s5-registry-drop-a".to_owned())
        .spawn(move || {
            drop(engine_a);
            let _ = done_tx.send(());
        })
        .expect("spawn final-drop probe");
    done_rx
        .recv_timeout(WAIT)
        .expect("final Engine drop blocked on the gated worker");
    dropper.join().expect("final-drop probe panicked");
    assert_eq!(
        observation_workers(),
        ObservationWorkers {
            active: 0,
            retired: 1
        },
        "blocked sink work remains accounted after the hub is gone"
    );
    assert!(!shared_a.is_dropped());
    assert!(shared_a.completed().is_empty());
    assert!(weak_a.upgrade().is_some());

    // The explicit wait is serviced by worker exit. It returns only after the
    // gate opens and the worker has drained, released the sink and unregistered.
    let (waiting_tx, waiting_rx) = mpsc::channel::<()>();
    let (waited_tx, waited_rx) = mpsc::sync_channel::<ObservationWorkers>(1);
    let waiter = std::thread::Builder::new()
        .name("s5-registry-wait-a".to_owned())
        .spawn(move || {
            let _ = waiting_tx.send(());
            let snapshot = wait_for_retired_observation_workers();
            let _ = waited_tx.send(snapshot);
        })
        .expect("spawn retired-worker waiter");
    waiting_rx.recv_timeout(WAIT).expect("waiter did not start");
    assert_eq!(
        observation_workers(),
        ObservationWorkers {
            active: 0,
            retired: 1
        }
    );
    shared_a.release();
    let drained = waited_rx
        .recv_timeout(WAIT)
        .expect("retired worker did not release its accounting on exit");
    assert_eq!(
        drained,
        ObservationWorkers {
            active: 0,
            retired: 0
        }
    );
    waiter.join().expect("waiter panicked");
    assert_eq!(
        shared_a.wait_completed(2),
        vec![
            RuntimeObservation::RuntimeStarted {
                session_limit: DEFAULT_SESSION_LIMIT
            },
            RuntimeObservation::RuntimeStopped,
        ],
        "closing ingress on drop preserves accepted-event order once the sink returns"
    );
    assert!(shared_a.wait_dropped().dropped);
    assert!(
        weak_a.upgrade().is_none(),
        "the retired worker must release its sink after returning from the gate"
    );
    assert_eq!(
        observation_workers(),
        ObservationWorkers {
            active: 0,
            retired: 0
        }
    );

    // A caught sink panic still leaves a reclaimable worker: the accepted
    // RuntimeStopped event is delivered after RuntimeStarted panics, and the
    // worker unregisters when its queue closes.
    let shared_c = ProbeShared::new();
    let sink_c = ProbeSink::panicking(shared_c.clone());
    let weak_c = Arc::downgrade(&sink_c);
    let engine_c = enabled_engine(&shared_c, sink_c);
    assert_eq!(engine_c.start().await.expect("start C").state, "running");
    assert_eq!(engine_c.stop().await.state, "stopped");
    assert_eq!(
        shared_c.wait_completed(1),
        vec![RuntimeObservation::RuntimeStopped],
        "the panicking RuntimeStarted callback must not prevent later delivery"
    );
    assert_eq!(
        shared_c.wait_calls(2).calls,
        2,
        "both callbacks entered the sink"
    );
    drop(engine_c);
    assert_eq!(
        wait_for_retired_observation_workers(),
        ObservationWorkers {
            active: 0,
            retired: 0
        }
    );
    assert!(shared_c.wait_dropped().dropped);
    assert!(weak_c.upgrade().is_none());
    assert_eq!(
        observation_workers(),
        ObservationWorkers {
            active: 0,
            retired: 0
        }
    );
}
