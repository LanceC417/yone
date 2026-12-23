//! Lifecycle failure/cancellation boundaries shared by the real Tokio adapter
//! and the development-only memory adapter.

use std::future::Future;
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use tokio::sync::oneshot;
use tokio::task::{JoinHandle, JoinSet};
use yone_core::parse_config;
use yone_runtime::{
    Elapsed, Engine, ObservationSink, ObservationTarget, RuntimeEnv, RuntimeObservation, TokioEnv,
    DEFAULT_SESSION_LIMIT,
};
use yone_testkit::TestEnv;

const WAIT: Duration = Duration::from_secs(5);

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|error| error.into_inner())
}

fn loopback(port: u16) -> SocketAddr {
    SocketAddr::from((Ipv4Addr::LOCALHOST, port))
}

fn config_for_port(port: u16) -> yone_core::Config {
    parse_config(&format!(
        "mode: rule\nbind-address: 127.0.0.1\nmixed-port: {port}\nrules:\n  - MATCH,DIRECT\n"
    ))
    .unwrap()
}

fn poll_once<F: Future>(future: Pin<&mut F>) -> Poll<F::Output> {
    let waker = Waker::noop();
    let mut context = Context::from_waker(waker);
    future.poll(&mut context)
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

async fn wait_for_delivery<E: RuntimeEnv>(
    env: &E,
    engine: &Engine<E>,
    expected: u64,
    sink: &RecordingSink,
) {
    for _ in 0..100_000 {
        let snapshot = engine.observations();
        if snapshot.delivered == expected {
            assert_eq!(snapshot.dropped, 0);
            assert_eq!(snapshot.failed, 0);
            assert_eq!(lock(&sink.events).len(), expected as usize);
            return;
        }
        env.yield_now().await;
    }
    panic!(
        "observation worker did not deliver {expected} events; snapshot={:?} events={:?}",
        engine.observations(),
        lock(&sink.events)
    );
}

fn assert_idle_resources<E: RuntimeEnv>(engine: &Engine<E>) {
    let resources = engine.resources();
    assert_eq!(resources.limit, DEFAULT_SESSION_LIMIT);
    assert_eq!(resources.active, 0);
    assert_eq!(resources.peak, 0);
    assert_eq!(resources.waiting, 0);
    assert_eq!(resources.acquired_total, 0);
    assert_eq!(resources.released_total, 0);
    let stats = engine.status().stats;
    assert_eq!(stats.accepted, 0);
    assert_eq!(stats.active, 0);
    assert_eq!(stats.direct, 0);
    assert_eq!(stats.failed, 0);
    assert_eq!(stats.rejected, 0);
    assert_eq!(stats.unsupported, 0);
    assert_eq!(stats.bytes_up, 0);
    assert_eq!(stats.bytes_down, 0);
}

async fn bind_failure_contract<E: RuntimeEnv>(env: E, sink: Arc<RecordingSink>) {
    let (blocker, occupied) = env.bind(loopback(0)).await.unwrap();
    assert_eq!(occupied.ip(), Ipv4Addr::LOCALHOST);
    assert_ne!(occupied.port(), 0);
    let engine = Engine::with_env(config_for_port(occupied.port()), env.clone());
    assert_eq!(engine.observations().capacity, 4);

    let error = engine.start().await.expect_err("occupied port must fail");
    assert_eq!(error.code, "BIND_FAILED");
    assert!(error.message.contains("cannot bind"));
    assert_eq!(engine.status().state, "stopped");
    assert_eq!(engine.status().mixed_address, None);
    assert_idle_resources(&engine);
    assert_eq!(engine.observations().delivered, 0);
    assert_eq!(engine.observations().dropped, 0);
    assert_eq!(engine.observations().failed, 0);
    assert!(
        lock(&sink.events).is_empty(),
        "failed bind must not emit RuntimeStarted"
    );
    drop(blocker);
    let started = env.timeout(WAIT, engine.start()).await.unwrap().unwrap();
    assert_eq!(started.state, "running");
    let proxy: SocketAddr = started.mixed_address.unwrap().parse().unwrap();
    assert_eq!(
        proxy, occupied,
        "retry must use the validated configuration"
    );
    let stopped = env.timeout(WAIT, engine.stop()).await.unwrap();
    assert_eq!(stopped.state, "stopped");
    assert_eq!(stopped.mixed_address, None);
    assert_idle_resources(&engine);
    assert!(matches!(
        env.timeout(WAIT, env.connect(proxy)).await,
        Ok(Err(_)) | Err(Elapsed)
    ));
    wait_for_delivery(&env, &engine, 2, &sink).await;
    assert_eq!(
        *lock(&sink.events),
        vec![
            RuntimeObservation::RuntimeStarted {
                session_limit: DEFAULT_SESSION_LIMIT,
            },
            RuntimeObservation::RuntimeStopped,
        ]
    );
    assert_eq!(engine.observations().delivered, 2);
    assert_eq!(engine.observations().dropped, 0);
    assert_eq!(engine.observations().failed, 0);
}

#[derive(Clone)]
struct BindGate<E> {
    inner: E,
    state: Arc<Mutex<BindGateState>>,
}

struct BindGateState {
    entered: Option<oneshot::Sender<()>>,
    release: Option<oneshot::Receiver<()>>,
}

impl<E: RuntimeEnv> BindGate<E> {
    fn new(inner: E) -> (Self, oneshot::Receiver<()>, oneshot::Sender<()>) {
        let (entered_tx, entered_rx) = oneshot::channel();
        let (release_tx, release_rx) = oneshot::channel();
        (
            Self {
                inner,
                state: Arc::new(Mutex::new(BindGateState {
                    entered: Some(entered_tx),
                    release: Some(release_rx),
                })),
            },
            entered_rx,
            release_tx,
        )
    }
}

impl<E: RuntimeEnv> RuntimeEnv for BindGate<E>
where
    E::Listener: Sync,
{
    type Stream = E::Stream;
    type Listener = E::Listener;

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
        let inner = self.inner.clone();
        async move { inner.timeout(duration, future).await }
    }

    fn bind(
        &self,
        addr: SocketAddr,
    ) -> impl Future<Output = io::Result<(Self::Listener, SocketAddr)>> + Send {
        let inner = self.inner.clone();
        let state = self.state.clone();
        async move {
            let (entered, release) = {
                let mut state = lock(&state);
                (state.entered.take(), state.release.take())
            };
            if let Some(entered) = entered {
                let _ = entered.send(());
            }
            if let Some(release) = release {
                release.await.map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::ConnectionAborted,
                        "bind gate closed before release",
                    )
                })?;
            }
            inner.bind(addr).await
        }
    }

    fn accept(
        &self,
        listener: &Self::Listener,
    ) -> impl Future<Output = io::Result<(Self::Stream, SocketAddr)>> + Send {
        let inner = self.inner.clone();
        async move { inner.accept(listener).await }
    }

    fn connect(&self, addr: SocketAddr) -> impl Future<Output = io::Result<Self::Stream>> + Send {
        let inner = self.inner.clone();
        async move { inner.connect(addr).await }
    }

    fn resolve(
        &self,
        host: &str,
        port: u16,
    ) -> impl Future<Output = io::Result<Vec<SocketAddr>>> + Send {
        let inner = self.inner.clone();
        let host = host.to_owned();
        async move { inner.resolve(&host, port).await }
    }

    fn yield_now(&self) -> impl Future<Output = ()> + Send {
        let inner = self.inner.clone();
        async move { inner.yield_now().await }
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
        self.inner.spawn_tracked(tasks, future);
    }

    fn session_limit(&self) -> usize {
        self.inner.session_limit()
    }

    fn observation_target(&self) -> Option<ObservationTarget> {
        self.inner.observation_target()
    }
}

async fn stop_during_bind_contract<E: RuntimeEnv>(inner: E)
where
    E::Listener: Sync,
{
    let (env, mut entered, release) = BindGate::new(inner);
    assert!(env.observation_target().is_none());
    let engine = Engine::with_env(config_for_port(0), env.clone());
    let mut starting = Box::pin(engine.start());
    assert!(poll_once(starting.as_mut()).is_pending());
    assert_eq!(
        entered.try_recv(),
        Ok(()),
        "start must poll bind while holding the gate"
    );
    assert_eq!(engine.status().state, "stopped");
    assert_eq!(engine.status().mixed_address, None);
    assert_idle_resources(&engine);

    let mut stopping = Box::pin(engine.stop());
    assert!(
        poll_once(stopping.as_mut()).is_pending(),
        "stop must wait for the in-progress bind"
    );
    assert_eq!(engine.status().state, "stopped");
    assert_idle_resources(&engine);

    release.send(()).expect("bind gate must still be armed");
    let started = env.timeout(WAIT, starting).await.unwrap().unwrap();
    assert_eq!(started.state, "running");
    let proxy: SocketAddr = started.mixed_address.unwrap().parse().unwrap();
    assert_eq!(proxy.ip(), Ipv4Addr::LOCALHOST);
    assert_ne!(proxy.port(), 0);
    let stopped = env.timeout(WAIT, stopping).await.unwrap();
    assert_eq!(stopped.state, "stopped");
    assert_eq!(stopped.mixed_address, None);
    assert_idle_resources(&engine);
    assert!(matches!(
        env.timeout(WAIT, env.connect(proxy)).await,
        Ok(Err(_)) | Err(Elapsed)
    ));
    assert_eq!(engine.stop().await.state, "stopped");
}

async fn cancelled_bind_contract<E: RuntimeEnv>(inner: E)
where
    E::Listener: Sync,
{
    let (env, mut entered, release) = BindGate::new(inner);
    let engine = Engine::with_env(config_for_port(0), env.clone());
    let mut starting = Box::pin(engine.start());
    assert!(poll_once(starting.as_mut()).is_pending());
    assert_eq!(entered.try_recv(), Ok(()));
    drop(starting);
    assert_eq!(engine.status().state, "stopped");
    assert_eq!(engine.status().mixed_address, None);
    assert_idle_resources(&engine);
    assert!(
        release.send(()).is_err(),
        "cancelling start must drop the pending bind"
    );

    let stopped = env.timeout(WAIT, engine.stop()).await.unwrap();
    assert_eq!(stopped.state, "stopped");
    assert_eq!(stopped.mixed_address, None);
    assert_idle_resources(&engine);

    let started = env.timeout(WAIT, engine.start()).await.unwrap().unwrap();
    assert_eq!(started.state, "running");
    let proxy: SocketAddr = started.mixed_address.unwrap().parse().unwrap();
    assert_ne!(proxy.port(), 0);
    assert_eq!(
        env.timeout(WAIT, engine.stop()).await.unwrap().state,
        "stopped"
    );
    assert!(matches!(
        env.timeout(WAIT, env.connect(proxy)).await,
        Ok(Err(_)) | Err(Elapsed)
    ));
    assert_idle_resources(&engine);
}

#[tokio::test]
async fn failed_bind_leaves_no_listener_or_event_and_retry_is_clean_on_both_adapters() {
    let tokio_sink = Arc::new(RecordingSink::default());
    bind_failure_contract(
        TokioEnv::new().with_observer(tokio_sink.clone(), 4),
        tokio_sink,
    )
    .await;
    let test_sink = Arc::new(RecordingSink::default());
    bind_failure_contract(
        TestEnv::new().with_observer(test_sink.clone(), 4),
        test_sink,
    )
    .await;
}

#[tokio::test]
async fn stop_waits_for_pending_bind_then_tears_down_the_new_listener_on_both_adapters() {
    stop_during_bind_contract(TokioEnv::new()).await;
    stop_during_bind_contract(TestEnv::new()).await;
}

#[tokio::test]
async fn cancelled_bind_releases_serialization_and_allows_a_fresh_start_on_both_adapters() {
    cancelled_bind_contract(TokioEnv::new()).await;
    cancelled_bind_contract(TestEnv::new()).await;
}
