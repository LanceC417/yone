//! Deterministic, dev-only facilities for exercising Yone without real sockets,
//! operating-system timers, DNS resolution, or host-global state.
//!
//! [`TestEnv`] implements `yone_runtime::RuntimeEnv` using a [`ManualClock`],
//! [`MemoryNetwork`], and [`DnsStub`]. Time never advances on its own. When an
//! inner future and its deadline are both ready during `TestEnv::timeout`, the
//! deadline is polled first and wins; production `TokioEnv` keeps Tokio's tie
//! behavior. `yone-testkit` is not a dependency of the production engine.

mod clock;
mod dns;
mod fault;
mod network;
mod peer;
mod probe;
mod stream;

pub use clock::{AdvanceReport, ManualClock, ReleasedTimer, Sleep};
pub use dns::{DnsFailure, DnsQuery, DnsStub, MAX_CNAME_DEPTH};
pub use fault::{
    FaultDirection, FaultEnv, FaultExhaustion, FaultHit, FaultKind, FaultPlan, FaultRole,
    FaultRule, FaultStream, OperationFault, OperationFaultHit, OperationFaultKind,
    OperationFaultRule, OperationTarget,
};
pub use network::{Accept, Connect, MemoryListener, MemoryNetwork};
pub use peer::{run_scripted_peer, PeerStep, PeerTranscript, MAX_SCRIPTED_PEER_BYTES};
pub use probe::{ProbeEnv, ProbeSnapshot};
pub use stream::MemoryStream;
pub use yone_runtime::test_support::TrackedBarrier;

use std::future::{poll_fn, Future};
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;
use tokio::task::{JoinHandle, JoinSet};
use yone_runtime::{
    Elapsed, ObservationSink, ObservationTarget, RuntimeEnv, DEFAULT_SESSION_LIMIT,
};

/// A deterministic environment for one test scenario.
#[derive(Clone, Debug)]
pub struct TestEnv {
    clock: ManualClock,
    network: MemoryNetwork,
    dns: DnsStub,
    session_limit: usize,
    observation: Option<ObservationTarget>,
}

impl TestEnv {
    /// Default per-direction stream buffer bound.
    pub const DEFAULT_BUFFER_CAPACITY: usize = 64 * 1024;

    /// Creates an isolated environment starting at logical time zero.
    pub fn new() -> Self {
        Self {
            clock: ManualClock::new(),
            network: MemoryNetwork::with_buffer_capacity(Self::DEFAULT_BUFFER_CAPACITY),
            dns: DnsStub::new(),
            session_limit: DEFAULT_SESSION_LIMIT,
            observation: None,
        }
    }

    /// Creates an isolated environment with a custom stream buffer bound.
    pub fn with_buffer_capacity(capacity: usize) -> Self {
        Self {
            clock: ManualClock::new(),
            network: MemoryNetwork::with_buffer_capacity(capacity),
            dns: DnsStub::new(),
            session_limit: DEFAULT_SESSION_LIMIT,
            observation: None,
        }
    }

    /// Override the per-engine active session limit for engines using this env.
    pub fn with_session_limit(mut self, limit: usize) -> Self {
        assert!(limit > 0, "session limit must be positive");
        self.session_limit = limit;
        self
    }

    /// Install a bounded asynchronous observation pipeline for this env.
    pub fn with_observer(mut self, sink: Arc<dyn ObservationSink>, capacity: usize) -> Self {
        self.observation = Some(ObservationTarget::new(sink, capacity));
        self
    }

    /// The manually advanced clock for this environment.
    pub fn clock(&self) -> &ManualClock {
        &self.clock
    }

    /// The isolated in-memory network for this environment.
    pub fn network(&self) -> &MemoryNetwork {
        &self.network
    }

    /// The rule-driven DNS stub and its query log.
    pub fn dns(&self) -> &DnsStub {
        &self.dns
    }
}

impl Default for TestEnv {
    fn default() -> Self {
        Self::new()
    }
}

impl RuntimeEnv for TestEnv {
    type Stream = MemoryStream;
    type Listener = MemoryListener;

    fn now(&self) -> Duration {
        self.clock.now()
    }

    /// Polls the timer before the inner future, so at an exact deadline the
    /// timeout wins and the inner future is not polled again.
    fn timeout<F>(
        &self,
        duration: Duration,
        future: F,
    ) -> impl Future<Output = Result<F::Output, Elapsed>> + Send
    where
        F: Future + Send,
    {
        let clock = self.clock.clone();
        async move {
            let mut future = Box::pin(future);
            let mut sleep = Box::pin(clock.sleep(duration));
            poll_fn(|cx| {
                if sleep.as_mut().poll(cx).is_ready() {
                    return Poll::Ready(Err(Elapsed));
                }
                future.as_mut().poll(cx).map(Ok)
            })
            .await
        }
    }

    fn bind(
        &self,
        addr: SocketAddr,
    ) -> impl Future<Output = io::Result<(Self::Listener, SocketAddr)>> + Send {
        let network = self.network.clone();
        async move { network.bind(addr) }
    }

    fn accept(
        &self,
        listener: &Self::Listener,
    ) -> impl Future<Output = io::Result<(Self::Stream, SocketAddr)>> + Send {
        listener.accept()
    }

    fn connect(&self, addr: SocketAddr) -> impl Future<Output = io::Result<Self::Stream>> + Send {
        let network = self.network.clone();
        async move { network.connect(addr).await }
    }

    fn resolve(
        &self,
        host: &str,
        port: u16,
    ) -> impl Future<Output = io::Result<Vec<SocketAddr>>> + Send {
        let dns = self.dns.clone();
        let host = host.to_owned();
        async move { dns.resolve(&host, port).await }
    }

    async fn yield_now(&self) {
        tokio::task::yield_now().await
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
