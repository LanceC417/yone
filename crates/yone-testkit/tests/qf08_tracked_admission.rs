//! Deterministic bounds on the real engine-owned tracked collection.
//!
//! A session lease ends when the handler future drops it; the tracked task
//! ends only when the accept loop reaps it. These tests delay reaping with a
//! barrier and prove that the tracked collection never exceeds the session
//! limit, that admission resumes once reaping resumes, that stop never needs
//! the barrier to open, that a blocked admission does not start a second
//! accept, that both decorator orders forward reap notifications, and that
//! every admission still reaches exactly one terminal state. Scheduling is
//! cooperative; wall-clock timeouts are only fail-safe bounds.

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::{mpsc, Semaphore};
use tokio::task::{JoinHandle, JoinSet};
use yone_runtime::{
    Elapsed, Engine, ObservationSink, ObservationTarget, RuntimeEnv, RuntimeObservation,
};
use yone_testkit::{
    FaultDirection, FaultEnv, FaultPlan, FaultRole, FaultRule, MemoryListener, MemoryStream,
    ProbeEnv, ProbeSnapshot, TestEnv,
};

const SAFETY: Duration = Duration::from_secs(10);

fn config() -> yone_core::Config {
    yone_core::parse_config("mode: direct\nmixed-port: 0\nbind-address: 127.0.0.1").unwrap()
}

async fn settle(label: &str, mut ready: impl FnMut() -> bool) {
    let deadline = tokio::time::Instant::now() + SAFETY;
    loop {
        if ready() {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "cooperative condition did not settle: {label}"
        );
        tokio::task::yield_now().await;
    }
}

fn conserved(s: &yone_runtime::StatsSnapshot) -> bool {
    s.accepted
        == s.active + s.direct + s.proxied + s.rejected + s.unsupported + s.failed + s.cancelled
}

/// Delays only the wrapper return of a tracked task: the handler has already
/// released its session lease, but the task stays in the engine-owned set.
#[derive(Clone)]
struct ReapGate {
    inner: TestEnv,
    gate: Arc<Semaphore>,
    accepts: Arc<AtomicUsize>,
}

impl ReapGate {
    fn new(inner: TestEnv, gate: Arc<Semaphore>, accepts: Arc<AtomicUsize>) -> Self {
        Self {
            inner,
            gate,
            accepts,
        }
    }
}

impl RuntimeEnv for ReapGate {
    type Stream = MemoryStream;
    type Listener = MemoryListener;

    fn now(&self) -> Duration {
        self.inner.now()
    }
    fn timeout<F>(
        &self,
        duration: Duration,
        future: F,
    ) -> impl Future<Output = Result<F::Output, Elapsed>> + Send
    where
        F: Future + Send,
    {
        self.inner.timeout(duration, future)
    }
    fn bind(
        &self,
        addr: SocketAddr,
    ) -> impl Future<Output = io::Result<(Self::Listener, SocketAddr)>> + Send {
        self.inner.bind(addr)
    }
    fn accept(
        &self,
        listener: &Self::Listener,
    ) -> impl Future<Output = io::Result<(Self::Stream, SocketAddr)>> + Send {
        self.accepts.fetch_add(1, Ordering::SeqCst);
        self.inner.accept(listener)
    }
    fn connect(&self, addr: SocketAddr) -> impl Future<Output = io::Result<Self::Stream>> + Send {
        self.inner.connect(addr)
    }
    fn resolve(
        &self,
        host: &str,
        port: u16,
    ) -> impl Future<Output = io::Result<Vec<SocketAddr>>> + Send {
        self.inner.resolve(host, port)
    }
    fn yield_now(&self) -> impl Future<Output = ()> + Send {
        self.inner.yield_now()
    }
    fn spawn<F>(&self, future: F) -> JoinHandle<F::Output>
    where
        F: Future + Send + 'static,
        F::Output: Send + 'static,
    {
        self.inner.spawn(future)
    }
    fn spawn_tracked<F>(&self, tasks: &mut JoinSet<()>, future: F)
    where
        F: Future<Output = ()> + Send + 'static,
    {
        let gate = self.gate.clone();
        self.inner.spawn_tracked(tasks, async move {
            future.await;
            gate.acquire_owned().await.unwrap().forget();
        });
    }
    fn observe_tracked_len(&self, len: usize) {
        self.inner.observe_tracked_len(len)
    }
    fn session_limit(&self) -> usize {
        self.inner.session_limit()
    }
    fn observation_target(&self) -> Option<ObservationTarget> {
        self.inner.observation_target()
    }
}

struct ChannelSink(mpsc::UnboundedSender<RuntimeObservation>);
impl ObservationSink for ChannelSink {
    fn record(&self, observation: RuntimeObservation) {
        let _ = self.0.send(observation);
    }
}

#[tokio::test(flavor = "current_thread")]
async fn blocked_reaping_keeps_the_tracked_set_within_limit_and_stop_needs_no_gate() {
    tokio::time::timeout(SAFETY, async {
        let base = TestEnv::new().with_session_limit(1);
        let gate = Arc::new(Semaphore::new(0));
        let accepts = Arc::new(AtomicUsize::new(0));
        let probe = ProbeEnv::new(ReapGate::new(base.clone(), gate.clone(), accepts.clone()));
        let engine = Engine::with_env(config(), probe.clone());
        let addr = engine
            .start()
            .await
            .unwrap()
            .mixed_address
            .unwrap()
            .parse()
            .unwrap();
        for _ in 0..8 {
            drop(base.connect(addr).await.unwrap());
        }
        // The first handler finished and released its lease, but its task is
        // still inserted, so admission must be blocked on the tracked gate.
        // The state is observed, not counted in yields.
        settle("admission blocked on the tracked gate", || {
            let tracked = engine.tracked();
            let resources = engine.resources();
            resources.active == 0
                && tracked.inserted == 1
                && tracked.waiting == 1
                && engine.status().stats.accepted == 1
        })
        .await;

        assert_eq!(engine.status().stats.accepted, 1);
        let tracked = engine.tracked();
        assert_eq!((tracked.limit, tracked.inserted, tracked.peak), (1, 1, 1));
        let resources = engine.resources();
        assert_eq!((resources.active, resources.released_total), (0, 1));
        // No second accept may start while a tracked permit is unavailable.
        assert_eq!(accepts.load(Ordering::SeqCst), 1);
        assert!(probe.snapshot().tracked_len <= 1);

        // Stop must not depend on the barrier ever opening.
        let stopped = engine.stop().await;
        assert_eq!(stopped.state, "stopped");
        assert_eq!((stopped.stats.accepted, stopped.stats.active), (1, 0));
        assert!(conserved(&stopped.stats), "{:?}", stopped.stats);
        let after = engine.tracked();
        assert_eq!(after.inserted, 0);
        assert_eq!(after.peak, 1, "historical peak is retained");
        let snapshot = probe.snapshot();
        assert_eq!((snapshot.tracked_len, snapshot.tasks_active), (0, 0));
        assert_eq!(engine.resources().active, 0);
    })
    .await
    .expect("stop must not need the gate");
}

#[tokio::test(flavor = "current_thread")]
async fn limit_four_bounds_the_tracked_set_and_opening_the_gate_resumes_admission() {
    tokio::time::timeout(SAFETY, async {
        let base = TestEnv::new().with_session_limit(4);
        let gate = Arc::new(Semaphore::new(0));
        let accepts = Arc::new(AtomicUsize::new(0));
        let probe = ProbeEnv::new(ReapGate::new(base.clone(), gate.clone(), accepts.clone()));
        let engine = Engine::with_env(config(), probe.clone());
        let addr = engine
            .start()
            .await
            .unwrap()
            .mixed_address
            .unwrap()
            .parse()
            .unwrap();
        for _ in 0..12 {
            drop(base.connect(addr).await.unwrap());
        }
        // Four handlers finished and released their leases, but their tasks
        // are still inserted, so admission must be blocked on the tracked
        // gate. The state is observed, not counted in yields.
        settle("admission blocked on the tracked gate", || {
            let tracked = engine.tracked();
            let resources = engine.resources();
            resources.active == 0
                && tracked.inserted == 4
                && tracked.peak == 4
                && tracked.waiting == 1
                && engine.status().stats.accepted == 4
        })
        .await;

        assert_eq!(engine.status().stats.accepted, 4);
        let tracked = engine.tracked();
        assert_eq!((tracked.limit, tracked.inserted, tracked.peak), (4, 4, 4));
        assert_eq!(accepts.load(Ordering::SeqCst), 4);
        assert!(engine.resources().peak <= 4);

        gate.add_permits(12);
        settle("all sessions admitted and reaped", || {
            engine.status().stats.accepted == 12
                && engine.tracked().inserted == 0
                && engine.resources().released_total == 12
        })
        .await;
        let stopped = engine.stop().await;
        assert_eq!((stopped.stats.accepted, stopped.stats.active), (12, 0));
        assert!(conserved(&stopped.stats), "{:?}", stopped.stats);
        let after = engine.tracked();
        assert_eq!((after.inserted, after.peak), (0, 4));
        assert_eq!(probe.snapshot().tracked_peak, 4);
    })
    .await
    .expect("admission must resume once reaping resumes");
}

async fn single_session_drains<E: RuntimeEnv>(
    env: E,
    raw: TestEnv,
    snapshot: impl Fn() -> ProbeSnapshot,
) {
    let engine = Engine::with_env(config(), env);
    let addr = engine
        .start()
        .await
        .unwrap()
        .mixed_address
        .unwrap()
        .parse()
        .unwrap();
    drop(raw.connect(addr).await.unwrap());
    settle("session released", || {
        engine.resources().released_total == 1
    })
    .await;
    let stopped = engine.stop().await;
    assert_eq!(stopped.stats.accepted, 1);
    let observed = snapshot();
    assert_eq!(
        (
            observed.tasks_active,
            observed.tracked_len,
            observed.tracked_peak
        ),
        (0, 0, 1),
        "{observed:?}"
    );
    assert_eq!(engine.tracked().inserted, 0);
}

#[tokio::test(flavor = "current_thread")]
async fn fault_over_probe_forwards_reap_notifications() {
    let raw = TestEnv::new().with_session_limit(1);
    let probe = ProbeEnv::new(raw.clone());
    let env = FaultEnv::with_plan(probe.clone(), FaultPlan::new());
    let reader = probe.clone();
    single_session_drains(env, raw, move || reader.snapshot()).await;
}

#[tokio::test(flavor = "current_thread")]
async fn probe_over_fault_forwards_reap_notifications() {
    let raw = TestEnv::new().with_session_limit(1);
    let fault = FaultEnv::with_plan(raw.clone(), FaultPlan::new());
    let probe = ProbeEnv::new(fault);
    let reader = probe.clone();
    single_session_drains(probe, raw, move || reader.snapshot()).await;
}

#[tokio::test(flavor = "current_thread")]
async fn every_admission_reaches_one_terminal_state_and_fault_hits_are_unchanged() {
    tokio::time::timeout(SAFETY, async {
        let (tx, mut rx) = mpsc::unbounded_channel();
        let sink = Arc::new(ChannelSink(tx));
        let base = TestEnv::new().with_session_limit(2).with_observer(sink, 64);
        let plan = FaultPlan::new().with(FaultRule::reset(
            FaultRole::Accepted,
            FaultDirection::Read,
            0,
        ));
        let probe = ProbeEnv::new(base.clone());
        let env = FaultEnv::with_plan(probe.clone(), plan.clone());
        let engine = Engine::with_env(config(), env);
        let addr = engine
            .start()
            .await
            .unwrap()
            .mixed_address
            .unwrap()
            .parse()
            .unwrap();
        for _ in 0..6 {
            drop(base.connect(addr).await.unwrap());
        }
        settle("all six sessions finished", || {
            engine.status().stats.accepted == 6 && engine.status().stats.active == 0
        })
        .await;
        let stopped = engine.stop().await;
        assert_eq!((stopped.stats.accepted, stopped.stats.active), (6, 0));
        assert!(conserved(&stopped.stats), "{:?}", stopped.stats);

        // stop joins handlers, but the FIFO observer runs on its own thread.
        // Wait for its stop marker under the enclosing timeout so we also
        // catch duplicate finishes queued after the sixth session.
        let mut finished = Vec::new();
        loop {
            match rx.recv().await.expect("observer closed before stop") {
                RuntimeObservation::SessionFinished { session, .. } => finished.push(session),
                RuntimeObservation::RuntimeStopped => break,
                RuntimeObservation::RuntimeStarted { .. } => {}
            }
        }
        let observations = engine.observations();
        assert_eq!((observations.dropped, observations.failed), (0, 0));
        finished.sort_unstable();
        assert_eq!(
            finished,
            vec![1, 2, 3, 4, 5, 6],
            "one terminal state per admission"
        );
        assert_eq!(plan.hits().len(), 1, "planned fault fired exactly once");
        assert_eq!(engine.tracked().inserted, 0);
        assert!(engine.tracked().peak <= 2);
    })
    .await
    .expect("sessions must drain");
}
