//! Review regressions recorded at 8fc12cc, kept as permanent bounds.
//!
//! Both cases failed on the pre-fix engine: the real tracked collection peaked
//! at 8 with a session limit of 1 while reaping was delayed, and a
//! `FaultEnv<ProbeEnv<TestEnv>>` stack reported a tracked collection that never
//! drained. No networking outside the in-memory `TestEnv`.
use std::{future::Future, io, net::SocketAddr, sync::Arc, time::Duration};
use tokio::{
    sync::Semaphore,
    task::{JoinHandle, JoinSet},
};
use yone_runtime::{Elapsed, Engine, ObservationTarget, RuntimeEnv};
use yone_testkit::{FaultEnv, FaultPlan, MemoryListener, MemoryStream, ProbeEnv, TestEnv};
fn config() -> yone_core::Config {
    yone_core::parse_config("mode: direct\nmixed-port: 0").unwrap()
}

/// Wait for an observable state. The condition is the only gate; the bound is
/// a fail-safe, not part of the assertion.
async fn settle(label: &str, mut ready: impl FnMut() -> bool) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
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

#[derive(Clone)]
struct FinishGate {
    inner: TestEnv,
    gate: Arc<Semaphore>,
}
impl RuntimeEnv for FinishGate {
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
            // The handler has released its lease. Delay only the wrapper return.
            gate.acquire_owned().await.unwrap().forget();
        })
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

#[tokio::test(flavor = "current_thread")]
async fn tracked_set_bound_while_join_completion_is_delayed() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let base = TestEnv::new().with_session_limit(1);
        let gate = Arc::new(Semaphore::new(0));
        let probe = ProbeEnv::new(FinishGate {
            inner: base.clone(),
            gate: gate.clone(),
        });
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
        // The first handler ends and releases its session lease, but its task
        // stays in the engine-owned collection until the accept loop reaps it.
        // Admission is then blocked on the tracked gate, so exactly one
        // session was admitted. The state is observed, not counted in yields.
        settle("admission blocked on the tracked gate", || {
            let tracked = engine.tracked();
            let resources = engine.resources();
            resources.active == 0
                && tracked.inserted == 1
                && tracked.waiting == 1
                && engine.status().stats.accepted == 1
        })
        .await;
        let before = probe.snapshot();
        gate.add_permits(8);
        settle("all eight sessions admitted and reaped", || {
            engine.status().stats.accepted == 8
                && engine.resources().released_total == 8
                && probe.snapshot().tracked_len == 0
        })
        .await;
        let s = engine.stop().await;
        let after = probe.snapshot();
        let r = engine.resources();
        assert_eq!(
            (s.stats.accepted, s.stats.failed, r.released_total),
            (8, 8, 8)
        );
        assert_eq!((r.peak, r.active, after.tracked_len), (1, 0, 0));
        assert!(
            after.tracked_peak <= 1,
            "before release {before:?}, after stop {after:?}"
        );
    })
    .await
    .expect("admission must resume and stop must finish");
}

#[tokio::test(flavor = "current_thread")]
async fn fault_decorator_forwards_reaps_and_drain() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let base = TestEnv::new().with_session_limit(1);
        let probe = ProbeEnv::new(base.clone());
        let env = FaultEnv::with_plan(probe.clone(), FaultPlan::new());
        let engine = Engine::with_env(config(), env);
        let addr = engine
            .start()
            .await
            .unwrap()
            .mixed_address
            .unwrap()
            .parse()
            .unwrap();
        drop(base.connect(addr).await.unwrap());
        while engine.resources().released_total < 1 {
            tokio::task::yield_now().await;
        }
        let s = engine.stop().await;
        let p = probe.snapshot();
        assert_eq!(s.stats.accepted, 1);
        assert_eq!((p.tasks_active, p.tracked_peak), (0, 1));
        assert_eq!(p.tracked_len, 0, "{p:?}");
    })
    .await
    .expect("single session must finish");
}
