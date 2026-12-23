//! Explicit capability boundary between the engine and its host runtime.
//!
//! The engine never chooses sockets, timers, a resolver, or task spawning
//! through process-global state. Production uses [`TokioEnv`]; tests may
//! supply an independent implementation without changing transport logic.

use std::fmt;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{lookup_host, TcpListener, TcpStream};
use tokio::task::{JoinHandle, JoinSet};

use crate::{ObservationSink, ObservationTarget, DEFAULT_SESSION_LIMIT};

/// A bounded wait reached its deadline.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Elapsed;

impl fmt::Display for Elapsed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("deadline elapsed")
    }
}

impl std::error::Error for Elapsed {}

/// All host capabilities the engine may use. Implementations own real or
/// simulated resources; transport handlers contain no test-specific branch.
///
/// Deadline precedence when both the future and the deadline are ready is
/// implementation-defined at the boundary, so production and manual
/// adapters document their own tie behavior and tests cover it explicitly.
pub trait RuntimeEnv: Clone + Send + Sync + 'static {
    /// Full-duplex stream used for accepted and dialed connections.
    type Stream: AsyncRead + AsyncWrite + Unpin + Send + 'static;
    /// Listening endpoint created by [`RuntimeEnv::bind`].
    type Listener: Send + 'static;

    /// Monotonic time since an environment-chosen epoch.
    fn now(&self) -> Duration;

    /// Run `future` under a deadline. Cancellation drops the future at an
    /// await point when the deadline wins.
    fn timeout<F>(
        &self,
        duration: Duration,
        future: F,
    ) -> impl Future<Output = Result<F::Output, Elapsed>> + Send
    where
        F: Future + Send;

    /// Bind `addr`; port zero asks the environment to choose a free port.
    fn bind(
        &self,
        addr: SocketAddr,
    ) -> impl Future<Output = io::Result<(Self::Listener, SocketAddr)>> + Send;

    /// Wait for one inbound stream and its peer address.
    fn accept(
        &self,
        listener: &Self::Listener,
    ) -> impl Future<Output = io::Result<(Self::Stream, SocketAddr)>> + Send;

    /// Connect to an already numeric socket address.
    fn connect(&self, addr: SocketAddr) -> impl Future<Output = io::Result<Self::Stream>> + Send;

    /// Resolve `host` for `port`. Literal addresses are handled by the caller
    /// before reaching this method.
    fn resolve(
        &self,
        host: &str,
        port: u16,
    ) -> impl Future<Output = io::Result<Vec<SocketAddr>>> + Send;

    /// Cooperatively yield the current task to the host scheduler.
    fn yield_now(&self) -> impl Future<Output = ()> + Send;

    /// Spawn an independently owned task on the host scheduler.
    fn spawn<F>(&self, future: F) -> JoinHandle<F::Output>
    where
        F: Future + Send + 'static,
        F::Output: Send + 'static;

    /// Spawn an engine-owned task into `tasks` so aborting the set cancels
    /// the actual task rather than detaching it.
    fn spawn_tracked<F>(&self, tasks: &mut JoinSet<()>, future: F)
    where
        F: Future<Output = ()> + Send + 'static;

    /// Development instrumentation for the real engine-owned tracked set.
    /// `len` is sampled after engine-owned insertion, reaping or final drain;
    /// production adapters intentionally ignore it. Decorators that forward
    /// tracked tasks should forward this observation to the inner adapter.
    fn observe_tracked_len(&self, _len: usize) {}

    /// Maximum concurrently attached engine sessions owned by this adapter.
    /// Decorators should forward their inner environment's setting.
    fn session_limit(&self) -> usize {
        DEFAULT_SESSION_LIMIT
    }

    /// Optional observer sink and bounded queue for this environment.
    /// Decorators that preserve observation should forward this target.
    fn observation_target(&self) -> Option<ObservationTarget> {
        None
    }
}

/// Production adapter backed by the current Tokio runtime and real OS resources.
///
/// Construct it inside a Tokio runtime context: `TokioEnv::new` captures
/// `tokio::time::Instant::now()`, which needs the runtime clock, and every
/// timeout, TCP bind/accept/connect/lookup and spawned task uses that runtime.
/// Both `current_thread` and `multi_thread` runtimes are supported, with the
/// Tokio IO and time drivers enabled. Clones share the same epoch and settings.
/// An engine does not create or outlive a replacement runtime: explicit
/// `Engine::stop` must be awaited on the runtime that owns its tasks, while
/// dropping the last engine handle only requests cancellation and is
/// non-blocking. Keep the runtime alive to let that fallback finish.
#[derive(Clone)]
pub struct TokioEnv {
    epoch: tokio::time::Instant,
    session_limit: usize,
    observation: Option<ObservationTarget>,
}

impl fmt::Debug for TokioEnv {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TokioEnv")
            .field("session_limit", &self.session_limit)
            .field("observation", &self.observation)
            .finish()
    }
}

impl TokioEnv {
    /// Capture the current Tokio runtime clock for resource age fields.
    ///
    /// # Panics
    ///
    /// Panics when called outside a Tokio runtime context (or if the runtime
    /// clock is unavailable). Use `Engine::with_env` with a test environment
    /// for executor-independent deterministic tests.
    pub fn new() -> Self {
        Self {
            epoch: tokio::time::Instant::now(),
            session_limit: DEFAULT_SESSION_LIMIT,
            observation: None,
        }
    }

    /// Override the per-engine active session limit.
    pub fn with_session_limit(mut self, limit: usize) -> Self {
        assert!(limit > 0, "session limit must be positive");
        self.session_limit = limit;
        self
    }

    /// Install a non-blocking bounded observation pipeline for this adapter.
    ///
    /// The queue holds `capacity` events; zero is rejected when an engine is
    /// constructed, and a full queue drops and counts events instead of
    /// blocking proxy traffic. A dedicated `yone-observer` OS thread invokes
    /// the sink serially. Dropping the final owner is non-blocking: it closes
    /// the queue and accounts the worker as retired. A normally returning
    /// worker drains accepted observations and exits on its own; a permanently
    /// blocked sink keeps its worker and resources counted as retired until
    /// the callback returns, including when that callback drops the final
    /// owner. Use the explicit retired-worker wait when the host needs a
    /// completion barrier. Explicit `Engine::stop` waits for the accept loop
    /// and handlers, not for delivery of all queued observations.
    pub fn with_observer(mut self, sink: Arc<dyn ObservationSink>, capacity: usize) -> Self {
        self.observation = Some(ObservationTarget::new(sink, capacity));
        self
    }
}

impl Default for TokioEnv {
    fn default() -> Self {
        Self::new()
    }
}

impl RuntimeEnv for TokioEnv {
    type Stream = TcpStream;
    type Listener = TcpListener;

    fn now(&self) -> Duration {
        self.epoch.elapsed()
    }

    async fn timeout<F>(&self, duration: Duration, future: F) -> Result<F::Output, Elapsed>
    where
        F: Future + Send,
    {
        tokio::time::timeout(duration, future)
            .await
            .map_err(|_| Elapsed)
    }

    async fn bind(&self, addr: SocketAddr) -> io::Result<(Self::Listener, SocketAddr)> {
        let listener = TcpListener::bind(addr).await?;
        let local = listener.local_addr()?;
        Ok((listener, local))
    }

    async fn accept(&self, listener: &Self::Listener) -> io::Result<(Self::Stream, SocketAddr)> {
        let (stream, peer) = listener.accept().await?;
        stream.set_nodelay(true)?;
        Ok((stream, peer))
    }

    async fn connect(&self, addr: SocketAddr) -> io::Result<Self::Stream> {
        TcpStream::connect(addr).await
    }

    async fn resolve(&self, host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
        lookup_host((host, port)).await.map(Iterator::collect)
    }

    async fn yield_now(&self) {
        tokio::task::yield_now().await;
    }

    fn spawn<F>(&self, future: F) -> JoinHandle<F::Output>
    where
        F: Future + Send + 'static,
        F::Output: Send + 'static,
    {
        tokio::spawn(future)
    }

    fn spawn_tracked<F>(&self, tasks: &mut JoinSet<()>, future: F)
    where
        F: Future<Output = ()> + Send + 'static,
    {
        tasks.spawn(future);
    }

    fn session_limit(&self) -> usize {
        self.session_limit
    }

    fn observation_target(&self) -> Option<ObservationTarget> {
        self.observation.clone()
    }
}
