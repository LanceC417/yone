//! Real tracked-collection, lifecycle-completion and last-owner regressions.
//! Scheduling is cooperative over a manual clock; wall-clock timeouts are only
//! fail-safe bounds for tests that would otherwise hang on a broken engine.

use std::any::Any;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Wake, Waker};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::mpsc::{self, UnboundedReceiver, UnboundedSender};
use tokio::task::{JoinHandle, JoinSet};
use yone_core::parse_config;
use yone_runtime::{
    Elapsed, Engine, ObservationSink, ObservationTarget, ObservedOutcome, RuntimeEnv,
    RuntimeObservation, Status,
};
use yone_testkit::{MemoryListener, MemoryStream, ProbeEnv, TestEnv};

const SAFETY: Duration = Duration::from_secs(5);

fn config(port: u16) -> yone_core::Config {
    parse_config(&format!(
        "mode: rule\nbind-address: 127.0.0.1\nmixed-port: {port}\nrules:\n  - MATCH,DIRECT\n"
    ))
    .expect("valid test config")
}

fn proxy(status: &Status) -> SocketAddr {
    status
        .mixed_address
        .as_deref()
        .expect("running address")
        .parse()
        .expect("socket address")
}

async fn wait_until(label: &str, mut ready: impl FnMut() -> bool) {
    for _ in 0..200_000 {
        if ready() {
            return;
        }
        tokio::task::yield_now().await;
    }
    panic!("cooperative condition did not settle: {label}");
}

async fn finish_with_bad_http(env: &TestEnv, address: SocketAddr) {
    let mut client = tokio::time::timeout(SAFETY, env.connect(address))
        .await
        .expect("client connect bounded")
        .expect("connect accepted");
    client
        .write_all(b"BAD\r\n\r\n")
        .await
        .expect("write request");
    let mut response = Vec::new();
    tokio::time::timeout(SAFETY, client.read_to_end(&mut response))
        .await
        .expect("response bounded")
        .expect("read response");
    assert!(
        response.starts_with(b"HTTP/1.1 400"),
        "malformed request expected deterministic 400, got {:?}",
        String::from_utf8_lossy(&response)
    );
}

struct ChannelSink(UnboundedSender<RuntimeObservation>);
impl ObservationSink for ChannelSink {
    fn record(&self, observation: RuntimeObservation) {
        let _ = self.0.send(observation);
    }
}
fn recorder() -> (Arc<ChannelSink>, UnboundedReceiver<RuntimeObservation>) {
    let (tx, rx) = mpsc::unbounded_channel();
    (Arc::new(ChannelSink(tx)), rx)
}
async fn next_event(rx: &mut UnboundedReceiver<RuntimeObservation>) -> RuntimeObservation {
    tokio::time::timeout(SAFETY, rx.recv())
        .await
        .expect("observation delivery bounded")
        .expect("observation channel open")
}

/// Serial traffic with a real ProbeEnv over the development adapter. The old
/// exit-only JoinSet grew 32/64/96/128 here despite an active limit of one.
#[tokio::test(flavor = "current_thread")]
async fn serial_sessions_reap_the_real_tracked_set_at_limit_one() {
    let raw = TestEnv::new().with_session_limit(1);
    let probe = ProbeEnv::new(raw.clone());
    let engine = Engine::with_env(config(0), probe.clone());
    let started = tokio::time::timeout(SAFETY, engine.start())
        .await
        .expect("start bounded")
        .expect("start");
    let address = proxy(&started);
    let rounds = 160_u64;
    for round in 1..=rounds {
        finish_with_bad_http(&raw, address).await;
        wait_until("settled serial session", || {
            let status = engine.status();
            let snapshot = probe.snapshot();
            snapshot.tracked_len == 0
                && status.stats.accepted == round
                && status.stats.active == 0
                && engine.resources().active == 0
        })
        .await;
        let snapshot = probe.snapshot();
        assert_eq!(
            snapshot.tracked_len, 0,
            "idle tail left after round {round}"
        );
        assert!(
            snapshot.tracked_peak <= 1,
            "tracked set exceeded session limit at round {round}: {snapshot:?}"
        );
        let resources = engine.resources();
        assert_eq!(resources.acquired_total, round);
        assert_eq!(resources.released_total, round);
        assert_eq!(resources.peak, 1);
    }
    let snapshot = probe.snapshot();
    assert_eq!(snapshot.tracked_peak, 1);
    assert_eq!(snapshot.tasks_spawned, rounds + 1);

    let stopped = tokio::time::timeout(SAFETY, engine.stop())
        .await
        .expect("stop bounded");
    assert_eq!(stopped.state, "stopped");
    assert_eq!(stopped.mixed_address, None);
    assert_eq!(stopped.stats.accepted, rounds);
    assert_eq!(probe.snapshot().tracked_len, 0);
    assert_eq!(probe.snapshot().tasks_active, 0);
    let resources = engine.resources();
    assert_eq!(
        (resources.active, resources.peak, resources.waiting),
        (0, 1, 0)
    );
    assert_eq!(
        (resources.acquired_total, resources.released_total),
        (rounds, rounds)
    );
}

#[tokio::test(flavor = "current_thread")]
async fn serial_sessions_bound_the_set_by_the_actual_concurrency_limit() {
    let raw = TestEnv::new().with_session_limit(4);
    let probe = ProbeEnv::new(raw.clone());
    let engine = Engine::with_env(config(0), probe.clone());
    let address = proxy(&engine.start().await.expect("start"));
    for round in 1..=132_u64 {
        finish_with_bad_http(&raw, address).await;
        wait_until("settled small-limit session", || {
            probe.snapshot().tracked_len == 0
                && engine.status().stats.accepted == round
                && engine.status().stats.active == 0
        })
        .await;
        assert!(
            probe.snapshot().tracked_peak <= 4,
            "serial tracked peak crossed limit 4: {:?}",
            probe.snapshot()
        );
    }
    assert_eq!(
        probe.snapshot().tracked_peak,
        1,
        "serial work never needs >1 slot"
    );
    let stopped = tokio::time::timeout(SAFETY, engine.stop())
        .await
        .expect("stop bounded");
    assert_eq!(stopped.state, "stopped");
    assert_eq!(probe.snapshot().tracked_len, 0);
    let resources = engine.resources();
    assert_eq!(resources.peak, 1);
    assert_eq!(resources.acquired_total, 132);
    assert_eq!(resources.released_total, 132);
}

#[tokio::test(flavor = "current_thread")]
async fn held_sessions_reach_limit_peak_then_stop_cancels_and_releases_every_lease() {
    let raw = TestEnv::new().with_session_limit(4);
    let probe = ProbeEnv::new(raw.clone());
    let engine = Engine::with_env(config(0), probe.clone());
    let started = tokio::time::timeout(SAFETY, engine.start())
        .await
        .expect("start bounded")
        .expect("start");
    let address = proxy(&started);
    let mut clients = Vec::new();
    for count in 1..=4_u64 {
        clients.push(
            tokio::time::timeout(SAFETY, raw.connect(address))
                .await
                .expect("connect bounded")
                .expect("connect"),
        );
        wait_until("session admitted", || {
            let status = engine.status();
            probe.snapshot().tracked_len == count
                && status.stats.accepted == count
                && status.stats.active == count
                && engine.resources().active == count as usize
        })
        .await;
    }
    let resources = engine.resources();
    assert_eq!(resources.limit, 4);
    assert_eq!(
        (resources.active, resources.peak, resources.waiting),
        (4, 4, 1)
    );
    assert_eq!((resources.acquired_total, resources.released_total), (4, 0));
    let before = probe.snapshot();
    assert_eq!((before.tracked_len, before.tracked_peak), (4, 4));
    let stopped = tokio::time::timeout(SAFETY, engine.stop())
        .await
        .expect("stop bounded with held sessions");
    assert_eq!(stopped.state, "stopped");
    assert_eq!(stopped.mixed_address, None);
    assert_eq!(stopped.stats.accepted, 4);
    assert_eq!(stopped.stats.active, 0);
    assert_eq!(stopped.stats.cancelled, 4);
    assert_eq!((stopped.stats.failed, stopped.stats.direct), (0, 0));
    assert_eq!((stopped.stats.bytes_up, stopped.stats.bytes_down), (0, 0));
    let resources = engine.resources();
    assert_eq!(
        (resources.active, resources.peak, resources.waiting),
        (0, 4, 0)
    );
    assert_eq!((resources.acquired_total, resources.released_total), (4, 4));
    let after = probe.snapshot();
    assert_eq!((after.tracked_len, after.tracked_peak), (0, 4));
    assert_eq!(after.tasks_active, 0);
    drop(clients);
}

struct DeferredState {
    defer: AtomicBool,
    held: Mutex<Vec<Box<dyn Any + Send>>>,
}

/// Host adapter that accepts spawned futures into a held collection without
/// polling them. Releasing the collection drops a submitted accept loop before
/// its first poll; later spawns run normally.
#[derive(Clone)]
struct DeferredSpawnEnv {
    inner: TestEnv,
    state: Arc<DeferredState>,
}

impl DeferredSpawnEnv {
    fn new(inner: TestEnv) -> Self {
        Self {
            inner,
            state: Arc::new(DeferredState {
                defer: AtomicBool::new(true),
                held: Mutex::new(Vec::new()),
            }),
        }
    }

    fn release_unpolled(&self) {
        self.state.defer.store(false, Ordering::SeqCst);
        let held = std::mem::take(&mut *self.state.held.lock().unwrap_or_else(|e| e.into_inner()));
        drop(held);
    }
}

impl RuntimeEnv for DeferredSpawnEnv {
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
        if self.state.defer.load(Ordering::SeqCst) {
            self.state
                .held
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push(Box::new(future));
            tokio::spawn(async { std::future::pending::<F::Output>().await })
        } else {
            tokio::spawn(future)
        }
    }
    fn spawn_tracked<F>(&self, tasks: &mut JoinSet<()>, future: F)
    where
        F: Future<Output = ()> + Send + 'static,
    {
        self.inner.spawn_tracked(tasks, future)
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
async fn unpolled_accept_future_released_after_start_clears_generation_without_ghost() {
    let raw = TestEnv::new();
    let (listener, bound) = raw
        .network()
        .bind("127.0.0.1:0".parse().unwrap())
        .expect("reserve port");
    drop(listener);
    let (sink, mut events) = recorder();
    let raw = raw.with_observer(sink, 8);
    let env = DeferredSpawnEnv::new(raw.clone());
    let engine = Engine::with_env(config(bound.port()), env.clone());

    let started = tokio::time::timeout(SAFETY, engine.start())
        .await
        .expect("start bounded")
        .expect("held task has not been released before start returns");
    assert_eq!(started.state, "running");
    assert_eq!(
        started.mixed_address.as_deref(),
        Some(bound.to_string().as_str())
    );
    assert_eq!(
        next_event(&mut events).await,
        RuntimeObservation::RuntimeStarted {
            session_limit: DEFAULT_SESSION_LIMIT
        }
    );

    // Drop the accept-loop future before its first poll. Its completion guard
    // was constructed at submission and must retract this generation.
    env.release_unpolled();
    let observed = engine.status();
    assert_eq!(observed.state, "stopped");
    assert_eq!(observed.mixed_address, None);
    assert_eq!(observed.stats.accepted, 0);
    let immediate_stop = tokio::time::timeout(SAFETY, engine.stop())
        .await
        .expect("stop after unpolled release returned promptly");
    assert_eq!(immediate_stop.state, "stopped");
    assert_eq!(immediate_stop.mixed_address, None);
    assert_eq!(
        next_event(&mut events).await,
        RuntimeObservation::RuntimeStopped
    );

    // The old address is genuinely free and a later generation runs normally.
    let rebound = raw
        .network()
        .bind(bound)
        .expect("old address must be reusable");
    drop(rebound.0);
    let restarted = tokio::time::timeout(SAFETY, engine.start())
        .await
        .expect("real restart bounded")
        .expect("restart after unpolled generation");
    assert_eq!(restarted.state, "running");
    assert_eq!(
        restarted.mixed_address.as_deref(),
        Some(bound.to_string().as_str())
    );
    let stopped = tokio::time::timeout(SAFETY, engine.stop())
        .await
        .expect("real stop bounded");
    assert_eq!(stopped.state, "stopped");
    assert_eq!(stopped.mixed_address, None);
    assert_eq!(stopped.stats.accepted, 0);
    let expected = [
        RuntimeObservation::RuntimeStarted {
            session_limit: DEFAULT_SESSION_LIMIT,
        },
        RuntimeObservation::RuntimeStopped,
    ];
    for event in expected {
        assert_eq!(next_event(&mut events).await, event);
    }
}

use yone_runtime::DEFAULT_SESSION_LIMIT;

#[tokio::test(flavor = "current_thread")]
async fn cancelled_stop_is_visibly_stopped_while_concurrent_status_and_start_wait_cleanly() {
    let raw = TestEnv::new().with_session_limit(1);
    let probe = ProbeEnv::new(raw.clone());
    let engine = Engine::with_env(config(0), probe.clone());
    let started = engine.start().await.expect("start");
    let address = proxy(&started);
    let client = raw.connect(address).await.expect("connect");
    wait_until("session active before cancellation", || {
        probe.snapshot().tracked_len == 1
            && engine.status().stats.active == 1
            && engine.resources().active == 1
    })
    .await;

    let mut stopping = Box::pin(engine.stop());
    std::future::poll_fn(|cx| match stopping.as_mut().poll(cx) {
        Poll::Pending => Poll::Ready(()),
        Poll::Ready(status) => panic!("stop completed in one poll: {status:?}"),
    })
    .await;
    drop(stopping);

    // Status never advertises the stopping generation as running.
    let mid = engine.status();
    assert_eq!(mid.state, "stopped");
    assert_eq!(mid.mixed_address, None);
    let mut starting = Box::pin(engine.start());
    std::future::poll_fn(|cx| {
        assert!(starting.as_mut().poll(cx).is_pending());
        assert_eq!(engine.status().state, "stopped");
        assert_eq!(engine.status().mixed_address, None);
        Poll::Ready(())
    })
    .await;
    let restarted = tokio::time::timeout(SAFETY, starting)
        .await
        .expect("start waited for cancelled stop cleanup")
        .expect("restart");
    assert_eq!(restarted.state, "running");
    assert!(restarted.mixed_address.is_some());
    assert_ne!(
        restarted.mixed_address.as_deref(),
        Some(address.to_string().as_str())
    );
    assert_eq!(restarted.stats.accepted, 1);
    assert_eq!(restarted.stats.cancelled, 1);
    assert_eq!(restarted.stats.active, 0);
    let stopped = tokio::time::timeout(SAFETY, engine.stop())
        .await
        .expect("final stop bounded");
    assert_eq!(stopped.state, "stopped");
    assert_eq!(stopped.stats.accepted, 1);
    assert_eq!(probe.snapshot().tracked_len, 0);
    assert_eq!(probe.snapshot().tasks_active, 0);
    let resources = engine.resources();
    assert_eq!((resources.active, resources.peak), (0, 1));
    assert_eq!((resources.acquired_total, resources.released_total), (1, 1));
    drop(client);
}

#[tokio::test(flavor = "current_thread")]
async fn dropping_one_clone_keeps_running_while_final_owner_requests_nonblocking_cleanup() {
    let raw = TestEnv::new().with_session_limit(1);
    let probe = ProbeEnv::new(raw.clone());
    let engine = Engine::with_env(config(0), probe.clone());
    let survivor = engine.clone();
    let started = engine.start().await.expect("start");
    let address = proxy(&started);

    drop(engine);
    for _ in 0..32 {
        tokio::task::yield_now().await;
    }
    let alive = survivor.status();
    assert_eq!(alive.state, "running");
    assert_eq!(
        alive.mixed_address.as_deref(),
        Some(address.to_string().as_str())
    );
    assert_eq!(probe.snapshot().tracked_len, 0);
    assert_eq!(probe.snapshot().tasks_active, 1);

    finish_with_bad_http(&raw, address).await;
    wait_until("normal session before final owner drop", || {
        survivor.status().stats.accepted == 1
            && survivor.status().stats.active == 0
            && probe.snapshot().tracked_len == 0
    })
    .await;

    // Final owner drop happens inside an async context. A destructor that
    // blocks on shutdown would panic or deadlock here; cleanup is cooperative.
    drop(survivor);
    wait_until("final owner drop releases listener and tracked set", || {
        let snapshot = probe.snapshot();
        snapshot.tracked_len == 0 && snapshot.tasks_active == 0
    })
    .await;
    let (rebound, rebound_addr) = raw
        .network()
        .bind(address)
        .expect("last-owner fallback must release the listening address");
    assert_eq!(rebound_addr, address);
    drop(rebound);
    let snapshot = probe.snapshot();
    assert_eq!(snapshot.tracked_peak, 1);
    assert_eq!(snapshot.tracked_len, 0);
}

struct PanicEnv(TestEnv);
struct PanicListener(MemoryListener);
struct PanicStream(MemoryStream);

impl AsyncRead for PanicStream {
    fn poll_read(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        _buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        panic!("synthetic handler failure for abnormal terminal classification");
    }
}
impl AsyncWrite for PanicStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}
impl Clone for PanicEnv {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}
impl RuntimeEnv for PanicEnv {
    type Stream = PanicStream;
    type Listener = PanicListener;
    fn now(&self) -> Duration {
        self.0.now()
    }
    fn timeout<F>(
        &self,
        duration: Duration,
        future: F,
    ) -> impl Future<Output = Result<F::Output, Elapsed>> + Send
    where
        F: Future + Send,
    {
        self.0.timeout(duration, future)
    }
    fn bind(
        &self,
        addr: SocketAddr,
    ) -> impl Future<Output = io::Result<(Self::Listener, SocketAddr)>> + Send {
        let inner = self.0.clone();
        async move {
            let (listener, bound) = inner.bind(addr).await?;
            Ok((PanicListener(listener), bound))
        }
    }
    fn accept(
        &self,
        listener: &Self::Listener,
    ) -> impl Future<Output = io::Result<(Self::Stream, SocketAddr)>> + Send {
        let inner = self.0.clone();
        let listener = &listener.0;
        async move {
            let (stream, peer) = inner.accept(listener).await?;
            Ok((PanicStream(stream), peer))
        }
    }
    fn connect(&self, addr: SocketAddr) -> impl Future<Output = io::Result<Self::Stream>> + Send {
        let inner = self.0.clone();
        async move { inner.connect(addr).await.map(PanicStream) }
    }
    fn resolve(
        &self,
        host: &str,
        port: u16,
    ) -> impl Future<Output = io::Result<Vec<SocketAddr>>> + Send {
        self.0.resolve(host, port)
    }
    fn yield_now(&self) -> impl Future<Output = ()> + Send {
        self.0.yield_now()
    }
    fn spawn<F>(&self, future: F) -> JoinHandle<F::Output>
    where
        F: Future + Send + 'static,
        F::Output: Send + 'static,
    {
        self.0.spawn(future)
    }
    fn spawn_tracked<F>(&self, tasks: &mut JoinSet<()>, future: F)
    where
        F: Future<Output = ()> + Send + 'static,
    {
        self.0.spawn_tracked(tasks, future)
    }
    fn observe_tracked_len(&self, len: usize) {
        self.0.observe_tracked_len(len)
    }
    fn session_limit(&self) -> usize {
        self.0.session_limit()
    }
    fn observation_target(&self) -> Option<ObservationTarget> {
        self.0.observation_target()
    }
}
struct NoopWake;
impl Wake for NoopWake {
    fn wake(self: Arc<Self>) {}
}
#[tokio::test(flavor = "current_thread")]
async fn panicking_handler_is_abnormal_failed_not_cancelled_and_releases_lease() {
    let (sink, mut events) = recorder();
    let raw = TestEnv::new().with_observer(sink, 8);
    let probe = ProbeEnv::new(PanicEnv(raw.clone()));
    let engine = Engine::with_env(config(0), probe.clone());
    let started = engine.start().await.expect("start");
    let address = proxy(&started);
    let client = raw.connect(address).await.expect("connect");
    // Quiet a harmless unused-waker helper import check by constructing the
    // same standard waker type other lifecycle tests use for manual polling.
    let _waker = Waker::from(Arc::new(NoopWake));
    wait_until("handler panic observed by JoinSet", || {
        let status = engine.status();
        status.stats.accepted == 1 && status.stats.active == 0 && probe.snapshot().tracked_len == 0
    })
    .await;
    let stopped = tokio::time::timeout(SAFETY, engine.stop())
        .await
        .expect("stop bounded after panic");
    assert_eq!(stopped.state, "stopped");
    assert_eq!(stopped.stats.accepted, 1);
    assert_eq!(stopped.stats.failed, 1);
    assert_eq!(stopped.stats.cancelled, 0);
    assert_eq!(stopped.stats.direct, 0);
    assert_eq!((stopped.stats.bytes_up, stopped.stats.bytes_down), (0, 0));
    let resources = engine.resources();
    assert_eq!((resources.active, resources.peak), (0, 1));
    assert_eq!((resources.acquired_total, resources.released_total), (1, 1));
    assert_eq!(probe.snapshot().tasks_active, 0);
    let expected = [
        RuntimeObservation::RuntimeStarted {
            session_limit: DEFAULT_SESSION_LIMIT,
        },
        RuntimeObservation::SessionFinished {
            session: 1,
            outcome: ObservedOutcome::Failed,
            bytes_up: 0,
            bytes_down: 0,
        },
        RuntimeObservation::RuntimeStopped,
    ];
    for event in expected {
        assert_eq!(next_event(&mut events).await, event);
    }
    drop(client);
}
