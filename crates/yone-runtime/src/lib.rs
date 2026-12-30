//! Yone async runtime: lifecycle, accounting, and the v0.1 mixed TCP listener.
//!
//! Supported executables: legacy DIRECT/REJECT HTTP CONNECT, plain HTTP
//! GET/HEAD forwarding, and SOCKS5 CONNECT. With the opt-in named outbound
//! config, an explicitly matched `Action::NamedProxy` dials only the configured
//! upstream node (HTTP CONNECT or SOCKS5) and never falls back to DIRECT.

mod budget;
mod env;
mod full;
mod host;
mod observer;
mod outbound;
#[cfg(test)]
mod protection_experiment;

/// Test-only instrumentation for the engine-owned tracked collection.
///
/// This module is compiled only when the "test-support" cargo feature is
/// enabled, which no production build does. It provides a per-engine barrier
/// that parks a finished session task before it returns to the accept loop.
#[cfg(feature = "test-support")]
pub mod test_support;

pub use budget::{ResourceSnapshot, TrackedSnapshot, DEFAULT_SESSION_LIMIT};
pub use env::{Elapsed, RuntimeEnv, TokioEnv};
pub use full::{
    compatibility_matrix, migrate_legacy_config, migrate_legacy_config_with_trust_anchors,
    review_config, review_import, review_input, CompatibilityMatrix, ConnectionPage,
    ConnectionSnapshot, FullDnsCacheSnapshot, FullEngine, FullGroupHealthSnapshot, FullGroupStats,
    FullHealthSnapshot, FullNodeHealthSnapshot, FullNodeStats, FullProtocolStats,
    FullStatsSnapshot, FullStatus, GroupSelectionReceipt, HostGroupSnapshot, HostGroupsPage,
    HostResources, HostSnapshot, ImportApplyReceipt, ImportCollisionPolicy, MatrixFeature,
    MatrixLimit, MatrixProtocol, ReviewCounts, ReviewDiff, ReviewDisposition, ReviewFeature,
    ReviewFinding, ReviewNode, ReviewReport, COMPATIBILITY_MATRIX_SCHEMA, DEFAULT_CONNECTION_PAGE,
    DEFAULT_HOST_PAGE, HOST_SNAPSHOT_SCHEMA, IMPORT_REVIEW_SCHEMA, MAX_CONNECTION_PAGE,
    MAX_HOST_PAGE, MAX_ON_DEMAND_PROBES_PER_GROUP, TERMINAL_CONNECTION_HISTORY,
};
pub use host::{RuntimeEngine, RuntimeStatus};
pub use observer::{
    observation_workers, wait_for_retired_observation_workers, ObservationSink,
    ObservationSnapshot, ObservationTarget, ObservationWorkers, ObservedOutcome,
    RuntimeObservation,
};
/// Offline subscription import options accepted by [`FullEngine::apply_import`].
pub use yone_import::{ImportOptions, ItemErrorPolicy};
#[cfg(feature = "controlled-egress")]
pub use yone_transport::controlled_egress::{
    connect_tcp_addr as controlled_connect_tcp_addr,
    connect_tcp_host as controlled_connect_tcp_host,
    connect_udp_addr as controlled_connect_udp_addr,
    connect_udp_host as controlled_connect_udp_host, scope as controlled_scope, ControlledNetwork,
    ControlledRequest, ControlledStats, EgressPurpose as ControlledEgressPurpose,
    ProtectionError as ControlledProtectionError,
    DEFAULT_CONFIRM_TIMEOUT as CONTROLLED_DEFAULT_CONFIRM_TIMEOUT,
    DEFAULT_MAX_PENDING as CONTROLLED_DEFAULT_MAX_PENDING,
};
/// Caller-selected trust source for strict [`FullEngine::with_trust_anchors`].
pub use yone_transport::TrustAnchors;

use serde::Serialize;
use std::fmt;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::Poll;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::oneshot;
use tokio::task::JoinSet;
use tokio::time::Duration;
use yone_core::{Action, Config, Decision, RouteError, RoutePlan, RuleView};

use budget::{SessionBudget, TrackedLease};
use observer::ObservationHub;
use outbound::HandshakeMeter;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const DIAL_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_HTTP_HEAD: usize = 32 * 1024;
const MAX_DISCARDED_HTTP_CLIENT_BYTES: usize = 64 * 1024;
const ESTABLISHED_REPLY: &[u8] =
    b"HTTP/1.1 200 Connection Established\r\nProxy-Agent: Yone\r\n\r\n";

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RuntimeError {
    pub code: String,
    pub message: String,
}
impl RuntimeError {
    fn new(code: &str, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
        }
    }
}
impl fmt::Display for RuntimeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}
impl std::error::Error for RuntimeError {}

#[derive(Debug, Default)]
struct Stats {
    accepted: AtomicU64,
    active: AtomicU64,
    direct: AtomicU64,
    proxied: AtomicU64,
    rejected: AtomicU64,
    unsupported: AtomicU64,
    failed: AtomicU64,
    named_failed: AtomicU64,
    cancelled: AtomicU64,
    bytes_up: AtomicU64,
    bytes_down: AtomicU64,
    handshake_bytes_up: AtomicU64,
    handshake_bytes_down: AtomicU64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct StatsSnapshot {
    /// Accepted sessions (admission happened). Terminal conservation is
    /// `accepted = active + direct + proxied + rejected + unsupported + failed + cancelled`.
    pub accepted: u64,
    pub active: u64,
    /// Completed legacy DIRECT sessions only.
    pub direct: u64,
    /// Completed named-outbound sessions (HTTP CONNECT or SOCKS5). A named
    /// success never increments `direct`.
    #[serde(skip_serializing_if = "is_zero_u64")]
    pub proxied: u64,
    pub rejected: u64,
    pub unsupported: u64,
    /// All failed sessions. Includes `named_failed` as a subset; the subset is
    /// a diagnostic breakdown, not an additional terminal state.
    pub failed: u64,
    /// Failed sessions whose selected route was a named upstream (including
    /// node dial/handshake failures and post-establishment relay failures).
    /// This is a subset of `failed`, never added to it twice.
    #[serde(skip_serializing_if = "is_zero_u64")]
    pub named_failed: u64,
    pub cancelled: u64,
    /// Business bytes forwarded upstream: client bytes tunneled after CONNECT
    /// or SOCKS5 success, plus rewritten ordinary HTTP request headers sent
    /// through a named (or legacy) tunnel. Handshake bytes are excluded.
    pub bytes_up: u64,
    /// Business bytes forwarded downstream: tunnel bytes delivered to the
    /// client (including any bytes prefetched with an upstream CONNECT reply)
    /// and ordinary HTTP response bytes. Handshake bytes are excluded.
    pub bytes_down: u64,
    /// Additive named-route handshake bytes sent on the wire: client HTTP/SOCKS5
    /// handshake request bytes plus proxy-to-upstream CONNECT/SOCKS5 request,
    /// authentication and command bytes. Never includes tunnel payload.
    #[serde(skip_serializing_if = "is_zero_u64")]
    pub handshake_bytes_up: u64,
    /// Additive named-route handshake bytes received or written on the wire:
    /// upstream CONNECT response head / SOCKS5 method, auth and reply frames,
    /// plus proxy-to-client success or generic failure replies. Bytes after an
    /// upstream HTTP CONNECT head are tunnel payload, not handshake bytes.
    #[serde(skip_serializing_if = "is_zero_u64")]
    pub handshake_bytes_down: u64,
}

fn is_zero_u64(value: &u64) -> bool {
    *value == 0
}
impl Stats {
    fn snapshot(&self) -> StatsSnapshot {
        StatsSnapshot {
            accepted: self.accepted.load(Ordering::Relaxed),
            active: self.active.load(Ordering::Relaxed),
            direct: self.direct.load(Ordering::Relaxed),
            proxied: self.proxied.load(Ordering::Relaxed),
            rejected: self.rejected.load(Ordering::Relaxed),
            unsupported: self.unsupported.load(Ordering::Relaxed),
            failed: self.failed.load(Ordering::Relaxed),
            named_failed: self.named_failed.load(Ordering::Relaxed),
            cancelled: self.cancelled.load(Ordering::Relaxed),
            bytes_up: self.bytes_up.load(Ordering::Relaxed),
            bytes_down: self.bytes_down.load(Ordering::Relaxed),
            handshake_bytes_up: self.handshake_bytes_up.load(Ordering::Relaxed),
            handshake_bytes_down: self.handshake_bytes_down.load(Ordering::Relaxed),
        }
    }
}

#[derive(Clone, Copy)]
enum Outcome {
    Direct {
        up: u64,
        down: u64,
    },
    Named {
        up: u64,
        down: u64,
        /// Upstream-prefetched bytes already included in `down` and still
        /// counted in `handshake_bytes_down`; only this successful Named
        /// terminal reclassifies them into business `bytes_down`.
        reclassified_down: u64,
    },
    Rejected,
    Unsupported,
    Failed,
    NamedFailed,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RouteKind {
    Legacy,
    Named,
}
impl RouteKind {
    fn failure(self) -> Outcome {
        match self {
            Self::Legacy => Outcome::Failed,
            Self::Named => Outcome::NamedFailed,
        }
    }
}

struct ActiveGuard<'a>(&'a Stats);
impl Drop for ActiveGuard<'_> {
    fn drop(&mut self) {
        self.0.active.fetch_sub(1, Ordering::Relaxed);
    }
}

// Created after admission and before the handler is spawned. Even a task
// aborted before its first poll has this guard dropped, so every accepted
// session gets exactly one terminal accounting event: either the handler
// calls finish(), or Drop attributes it to cancellation.
struct SessionTerminal<E: RuntimeEnv> {
    inner: Arc<Inner<E>>,
    session: u64,
    finished: bool,
    // Set once the session commits to a named upstream route. A handler panic
    // after that decision is still a named failure, not a legacy failure.
    named_route: Arc<AtomicBool>,
}

impl<E: RuntimeEnv> SessionTerminal<E> {
    fn new(inner: Arc<Inner<E>>, session: u64) -> Self {
        Self {
            inner,
            session,
            finished: false,
            named_route: Arc::new(AtomicBool::new(false)),
        }
    }

    fn finish(&mut self) {
        self.finished = true;
    }
}

impl<E: RuntimeEnv> Drop for SessionTerminal<E> {
    fn drop(&mut self) {
        if self.finished {
            return;
        }
        // A panic while polling the handler is an abnormal terminal outcome,
        // not a lifecycle cancellation. The JoinSet still reaps its JoinError.
        let outcome = if std::thread::panicking() {
            self.inner.stats.failed.fetch_add(1, Ordering::Relaxed);
            if self.named_route.load(Ordering::Relaxed) {
                self.inner
                    .stats
                    .named_failed
                    .fetch_add(1, Ordering::Relaxed);
            }
            ObservedOutcome::Failed
        } else {
            self.inner.stats.cancelled.fetch_add(1, Ordering::Relaxed);
            ObservedOutcome::Cancelled
        };
        self.inner.observe(RuntimeObservation::SessionFinished {
            session: self.session,
            outcome,
            bytes_up: 0,
            bytes_down: 0,
        });
    }
}

fn record(stats: &Stats, outcome: Outcome) {
    match outcome {
        Outcome::Direct { up, down } => {
            stats.direct.fetch_add(1, Ordering::Relaxed);
            stats.bytes_up.fetch_add(up, Ordering::Relaxed);
            stats.bytes_down.fetch_add(down, Ordering::Relaxed);
        }
        Outcome::Named {
            up,
            down,
            reclassified_down,
        } => {
            if reclassified_down != 0 {
                stats
                    .handshake_bytes_down
                    .fetch_sub(reclassified_down, Ordering::Relaxed);
            }
            stats.proxied.fetch_add(1, Ordering::Relaxed);
            stats.bytes_up.fetch_add(up, Ordering::Relaxed);
            stats.bytes_down.fetch_add(down, Ordering::Relaxed);
        }
        Outcome::Rejected => {
            stats.rejected.fetch_add(1, Ordering::Relaxed);
        }
        Outcome::Unsupported => {
            stats.unsupported.fetch_add(1, Ordering::Relaxed);
        }
        Outcome::Failed => {
            stats.failed.fetch_add(1, Ordering::Relaxed);
        }
        Outcome::NamedFailed => {
            stats.failed.fetch_add(1, Ordering::Relaxed);
            stats.named_failed.fetch_add(1, Ordering::Relaxed);
        }
    }
}

fn observed_outcome(outcome: Outcome) -> ObservedOutcome {
    match outcome {
        Outcome::Direct { .. } => ObservedOutcome::Direct,
        Outcome::Named { .. } => ObservedOutcome::NamedProxy,
        Outcome::Rejected => ObservedOutcome::Rejected,
        Outcome::Unsupported => ObservedOutcome::Unsupported,
        Outcome::Failed | Outcome::NamedFailed => ObservedOutcome::Failed,
    }
}

struct Running {
    generation: u64,
    addr: SocketAddr,
    shutdown: Option<oneshot::Sender<()>>,
    stopping: bool,
}
struct Lifecycle {
    running: Option<Running>,
    next_generation: u64,
    /// Complete immutable routing configuration currently published. The
    /// generation starts at 1 and advances only on a successful candidate
    /// reload; lifecycle start generations are a separate counter.
    active: Arc<Config>,
    config_generation: u64,
}
struct Inner<E: RuntimeEnv> {
    env: E,
    lifecycle: Mutex<Lifecycle>,
    start_gate: tokio::sync::Mutex<()>,
    stats: Stats,
    sessions: SessionBudget,
    observation: ObservationHub,
    next_session: AtomicU64,
    stopped: tokio::sync::Notify,
    // External Engine handles only; tasks and session guards borrow the inner
    // Arc independently but must not delay the last-owner fallback.
    owners: AtomicUsize,
}
impl<E: RuntimeEnv> Inner<E> {
    fn lock(&self) -> MutexGuard<'_, Lifecycle> {
        self.lifecycle.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn snapshot(&self) -> Arc<Config> {
        self.lock().active.clone()
    }

    fn observe(&self, event: RuntimeObservation) {
        self.observation.record(event);
    }
}

/// Receipt for one successful atomic configuration publication (ADR-0030
/// candidate, Proposed). It is diagnostic identity only, not authorization.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ReloadReceipt {
    /// Generation active immediately before this publication.
    pub previous_generation: u64,
    /// Newly published immutable snapshot generation.
    pub generation: u64,
}

/// Completes lifecycle state even if an awaiting `stop()` future is cancelled.
/// The guard is dropped only after the accept loop has rejoined every handler.
struct LifecycleCompletion<E: RuntimeEnv> {
    inner: Arc<Inner<E>>,
    generation: u64,
}

impl<E: RuntimeEnv> LifecycleCompletion<E> {
    fn new(inner: Arc<Inner<E>>, generation: u64) -> Self {
        Self { inner, generation }
    }
}

impl<E: RuntimeEnv> Drop for LifecycleCompletion<E> {
    fn drop(&mut self) {
        let completed = {
            let mut lifecycle = self.inner.lock();
            if lifecycle
                .running
                .as_ref()
                .is_some_and(|running| running.generation == self.generation)
            {
                lifecycle.running = None;
                true
            } else {
                false
            }
        };
        if completed {
            self.inner.observe(RuntimeObservation::RuntimeStopped);
            self.inner.stopped.notify_one();
            self.inner.stopped.notify_waiters();
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Status {
    pub state: String,
    pub mixed_address: Option<String>,
    pub stats: StatsSnapshot,
}

/// A clonable engine handle. Cloning shares lifecycle and counters.
///
/// Dropping the final handle is a non-blocking fallback: it requests the same
/// shutdown as an explicit stop and lets the spawned accept loop cancel and
/// reap its tracked tasks. It never blocks a destructor on an executor. Use
/// asynchronous `Engine::stop` when completion must be waited for.
pub struct Engine<E: RuntimeEnv = TokioEnv> {
    inner: Arc<Inner<E>>,
}

impl<E: RuntimeEnv> Clone for Engine<E> {
    fn clone(&self) -> Self {
        self.inner.owners.fetch_add(1, Ordering::Relaxed);
        Self {
            inner: self.inner.clone(),
        }
    }
}

impl<E: RuntimeEnv> Drop for Engine<E> {
    fn drop(&mut self) {
        if self.inner.owners.fetch_sub(1, Ordering::AcqRel) != 1 {
            return;
        }
        let mut lifecycle = self.inner.lock();
        if let Some(running) = lifecycle.running.as_mut() {
            running.stopping = true;
            if let Some(shutdown) = running.shutdown.take() {
                let _ = shutdown.send(());
            }
        }
    }
}

impl<E: RuntimeEnv> fmt::Debug for Engine<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Diagnostics expose only control/resource metadata. Never format the
        // captured configuration or environment internals.
        let state = match &self.inner.lock().running {
            Some(running) if !running.stopping => "running",
            _ => "stopped",
        };
        f.debug_struct("Engine")
            .field("state", &state)
            .field("resources", &self.resources())
            .field("observations", &self.observations())
            .finish_non_exhaustive()
    }
}

impl Engine<TokioEnv> {
    /// Construct a production engine over real Tokio resources.
    pub fn new(config: Config) -> Self {
        Self::with_env(config, TokioEnv::new())
    }
}

impl<E: RuntimeEnv> Engine<E> {
    /// Construct an engine whose timer, network, resolver, and task behavior
    /// come exclusively from `env`.
    pub fn with_env(config: Config, env: E) -> Self {
        let sessions = SessionBudget::new(env.session_limit());
        let observation = ObservationHub::new(env.observation_target());
        Self {
            inner: Arc::new(Inner {
                env,
                lifecycle: Mutex::new(Lifecycle {
                    running: None,
                    next_generation: 0,
                    active: Arc::new(config),
                    config_generation: 1,
                }),
                start_gate: tokio::sync::Mutex::new(()),
                stats: Stats::default(),
                sessions,
                observation,
                next_session: AtomicU64::new(0),
                stopped: tokio::sync::Notify::new(),
                owners: AtomicUsize::new(1),
            }),
        }
    }
    pub fn summary(&self) -> yone_core::ConfigSummary {
        self.inner.snapshot().summary()
    }
    pub fn rules(&self) -> Vec<RuleView> {
        let snapshot = self.inner.snapshot();
        snapshot.rules().iter().map(|r| r.view()).collect()
    }
    pub fn explain(&self, host: &str, port: u16) -> Result<Decision, RouteError> {
        self.inner.snapshot().decide(host, port)
    }

    /// Currently published routing snapshot generation (ADR-0030 candidate).
    /// Starts at 1 and advances only on successful Engine::reload_config.
    pub fn config_generation(&self) -> u64 {
        self.inner.lock().config_generation
    }

    /// Prepare, validate and atomically publish one complete configuration
    /// replacement for subsequently accepted connections (ADR-0030 candidate,
    /// Proposed; not part of ABI v1 or accepted Q0 behavior).
    ///
    /// Existing connections retain the immutable snapshot they selected at
    /// acceptance until their handler exits or is cancelled. A successful
    /// call always consumes the next generation, including for identical text;
    /// failed calls consume none and leave routing, credentials, stats and
    /// the listener unchanged. Only while this engine is running and not
    /// stopping may a reload commit. Candidate errors are sanitized to stable
    /// categories and never include configuration values or parser messages.
    ///
    /// The hot-swappable routing data is mode, rules, named outbounds and
    /// manual select groups. bind-address, mixed-port and log-level are
    /// immutable for this candidate and changing any of them rejects the
    /// whole reload. No file watching, signals, FFI operation, rebind or
    /// session migration is provided.
    pub fn reload_config(&self, source: &str) -> Result<ReloadReceipt, RuntimeError> {
        let candidate = yone_core::parse_config(source).map_err(|error| {
            let suffix = error
                .rule_index
                .map(|index| format!(" at rule {index}"))
                .unwrap_or_default();
            RuntimeError::new(
                "RELOAD_INVALID_CONFIG",
                format!("candidate configuration rejected: {}{suffix}", error.code),
            )
        })?;
        if candidate.is_full_v2() {
            return Err(RuntimeError::new(
                "RELOAD_INVALID_CONFIG",
                "candidate configuration rejected: FULL_V2_REQUIRES_FULL_ENGINE",
            ));
        }
        let mut lifecycle = self.inner.lock();
        match lifecycle.running.as_ref() {
            None => {
                return Err(RuntimeError::new(
                    "RELOAD_NOT_RUNNING",
                    "configuration reload requires a running engine",
                ))
            }
            Some(running) if running.stopping => {
                return Err(RuntimeError::new(
                    "RELOAD_STOPPING",
                    "engine stop or destroy has begun; candidate was not published",
                ))
            }
            Some(_) => {}
        }
        let current = Arc::clone(&lifecycle.active);
        if candidate.bind_address() != current.bind_address() {
            return Err(RuntimeError::new(
                "RELOAD_IMMUTABLE_FIELD",
                "bind-address cannot change while this engine is running",
            ));
        }
        if candidate.mixed_port() != current.mixed_port() {
            return Err(RuntimeError::new(
                "RELOAD_IMMUTABLE_FIELD",
                "mixed-port cannot change while this engine is running",
            ));
        }
        if candidate.log_level() != current.log_level() {
            return Err(RuntimeError::new(
                "RELOAD_IMMUTABLE_FIELD",
                "log-level cannot change through the snapshot candidate",
            ));
        }
        let previous_generation = lifecycle.config_generation;
        let generation = previous_generation.checked_add(1).ok_or_else(|| {
            RuntimeError::new(
                "RELOAD_GENERATION_EXHAUSTED",
                "configuration generation cannot advance; previous snapshot retained",
            )
        })?;
        // No fallible operation or await remains after this single assignment:
        // readers see either the complete old Arc or the complete new Arc.
        lifecycle.active = Arc::new(candidate);
        lifecycle.config_generation = generation;
        Ok(ReloadReceipt {
            previous_generation,
            generation,
        })
    }

    /// Read the engine's real admission/lease probe, not a configured target.
    pub fn resources(&self) -> ResourceSnapshot {
        self.inner.sessions.snapshot()
    }

    /// Development instrumentation for the engine-owned tracked collection:
    /// configured limit, currently inserted-and-not-yet-reaped tasks, peak,
    /// waiters and inserted/reaped totals. This is the real collection length
    /// gate, not an inferred count of live handlers.
    pub fn tracked(&self) -> TrackedSnapshot {
        self.inner.sessions.tracked()
    }

    /// Read delivered/dropped/failed observation counts. With no observer the
    /// capacity is zero and events take no queue slot.
    pub fn observations(&self) -> ObservationSnapshot {
        self.inner.observation.snapshot()
    }

    /// Bind through the environment and start accepting. Idempotent while
    /// running; startup and stop are serialized so a stop racing a bind waits
    /// for that bind and then tears down the resulting listener.
    pub async fn start(&self) -> Result<Status, RuntimeError> {
        let _start_gate = self.inner.start_gate.lock().await;
        loop {
            let (already_running, cleanup_pending) = {
                let lifecycle = self.inner.lock();
                match &lifecycle.running {
                    Some(running) => (!running.stopping, running.stopping),
                    None => (false, false),
                }
            };
            if already_running {
                return Ok(self.status());
            }
            if !cleanup_pending {
                break;
            }
            // A cancelled stop still owns cleanup in its completion guard.
            // Wait for that generation to release its listener and handlers.
            self.inner.stopped.notified().await;
        }
        let requested_config = self.inner.snapshot();
        let requested = SocketAddr::new(
            requested_config.bind_address(),
            requested_config.mixed_port(),
        );
        let (listener, addr) = self.inner.env.bind(requested).await.map_err(|e| {
            RuntimeError::new("BIND_FAILED", format!("cannot bind {requested}: {e}"))
        })?;
        let generation = {
            let mut lifecycle = self.inner.lock();
            let generation = lifecycle.next_generation.wrapping_add(1);
            lifecycle.next_generation = generation;
            generation
        };
        let (shutdown, rx) = oneshot::channel::<()>();
        let (armed, armed_rx) = oneshot::channel::<()>();
        let task_inner = self.inner.clone();
        // Construct the completion before submission so even a task released
        // before its first poll (or never polled) releases this generation.
        let completion = LifecycleCompletion::new(self.inner.clone(), generation);
        drop(self.inner.env.spawn(async move {
            let _completion = completion;
            if armed_rx.await.is_err() {
                return;
            }
            accept_loop(listener, rx, task_inner).await;
        }));
        let armed = {
            let mut lifecycle = self.inner.lock();
            lifecycle.running = Some(Running {
                generation,
                addr,
                shutdown: Some(shutdown),
                stopping: false,
            });
            let armed = armed.send(()).is_ok();
            if armed {
                // Keep the lifecycle lock until the start event is queued so
                // the completion guard cannot publish a stop event before it.
                self.inner.observe(RuntimeObservation::RuntimeStarted {
                    session_limit: self.inner.sessions.limit(),
                });
            } else {
                lifecycle.running = None;
            }
            armed
        };
        if !armed {
            return Err(RuntimeError::new(
                "START_FAILED",
                "accept loop ended before startup completed",
            ));
        }
        // Read the returned snapshot while the serialized lifecycle cannot
        // race a concurrent stop/start that has just acquired the gate.
        let status = self.status();
        drop(_start_gate);
        Ok(status)
    }

    /// Stop accepting, cancel all in-flight connections and wait for the
    /// listener and handlers to finish. Idempotent when already stopped.
    pub async fn stop(&self) -> Status {
        let _start_gate = self.inner.start_gate.lock().await;
        let waiting = {
            let mut lifecycle = self.inner.lock();
            if let Some(running) = lifecycle.running.as_mut() {
                if !running.stopping {
                    running.stopping = true;
                    if let Some(shutdown) = running.shutdown.take() {
                        let _ = shutdown.send(());
                    }
                }
                true
            } else {
                false
            }
        };
        if waiting {
            loop {
                if self.inner.lock().running.is_none() {
                    break;
                }
                // notify_one stores a permit if cleanup already finished, so
                // there is no lost wake between the state check and this wait.
                self.inner.stopped.notified().await;
            }
        }
        let status = self.status();
        drop(_start_gate);
        status
    }

    pub fn status(&self) -> Status {
        let life = self.inner.lock();
        let (state, mixed_address) = match &life.running {
            Some(running) if !running.stopping => {
                ("running".to_owned(), Some(running.addr.to_string()))
            }
            _ => ("stopped".to_owned(), None),
        };
        Status {
            state,
            mixed_address,
            stats: self.inner.stats.snapshot(),
        }
    }
}

async fn accept_loop<E: RuntimeEnv>(
    listener: E::Listener,
    shutdown: oneshot::Receiver<()>,
    inner: Arc<Inner<E>>,
) {
    let env = inner.env.clone();
    let mut shutdown = Box::pin(shutdown);
    let mut tasks = JoinSet::new();
    // One gate lease per task that is inserted into `tasks` and not yet
    // reaped. A task keeps its lease until it actually leaves the collection,
    // which is a strictly longer lifetime than its session lease.
    let mut tracked: Vec<TrackedLease> = Vec::new();
    'lifecycle: loop {
        // Reserve only after capacity is available, but count the reservation
        // as active only once an accepted stream attaches to it. Reap completed
        // tracked tasks both while waiting for a permit and while accept is
        // pending, so the set tracks live work rather than cumulative sessions.
        let slot = loop {
            tokio::select! {
                biased;
                _ = &mut shutdown => break 'lifecycle,
                completed = tasks.join_next(), if !tasks.is_empty() => {
                    observe_reaped(&env, completed, &tasks, &mut tracked);
                }
                slot = inner.sessions.reserve() => break slot,
            }
        };
        // Bound the second lifetime as well. A handler that has already dropped
        // its session lease still occupies the tracked collection until it is
        // reaped, so admission also waits for a tracked permit and keeps
        // reaping while it waits. Both permits are held before a stream is
        // accepted, so no accepted socket is ever stranded outside accounting.
        let tracked_slot = loop {
            tokio::select! {
                biased;
                _ = &mut shutdown => break 'lifecycle,
                completed = tasks.join_next(), if !tasks.is_empty() => {
                    observe_reaped(&env, completed, &tasks, &mut tracked);
                }
                tracked_slot = inner.sessions.reserve_tracked() => break tracked_slot,
            }
        };
        // Keep this accept future pinned across reaping branches; only a ready
        // stream, shutdown, or an accept error ends this particular wait.
        let accept = env.accept(&listener);
        tokio::pin!(accept);
        let accepted = loop {
            tokio::select! {
                biased;
                _ = &mut shutdown => break 'lifecycle,
                completed = tasks.join_next(), if !tasks.is_empty() => {
                    observe_reaped(&env, completed, &tasks, &mut tracked);
                }
                accepted = &mut accept => break accepted,
            }
        };
        match accepted {
            Ok((stream, _peer)) => {
                inner.stats.accepted.fetch_add(1, Ordering::Relaxed);
                let lease = slot.attach();
                let session = inner.next_session.fetch_add(1, Ordering::Relaxed) + 1;
                let task_inner = inner.clone();
                let task_env = env.clone();
                // Pin one complete routing snapshot for this connection's
                // lifetime before any bytes are parsed or policy is evaluated.
                // Reload publication replaces only the active Arc under the
                // lifecycle lock; this task never re-reads that pointer.
                let route_snapshot = task_inner.snapshot();
                let terminal = SessionTerminal::new(inner.clone(), session);
                let named_route = terminal.named_route.clone();
                let tracked_lease = tracked_slot.insert();
                env.spawn_tracked(&mut tasks, async move {
                    // Lease moves into the task and drops only after the
                    // handler future has been dropped on completion/abort.
                    let _lease = lease;
                    let mut terminal = terminal;
                    task_inner.stats.active.fetch_add(1, Ordering::Relaxed);
                    let _guard = ActiveGuard(&task_inner.stats);
                    let outcome = handle_connection(
                        stream,
                        &task_env,
                        &route_snapshot,
                        &task_inner.stats,
                        &named_route,
                    )
                    .await;
                    record(&task_inner.stats, outcome);
                    terminal.finish();
                    task_inner.observe(RuntimeObservation::SessionFinished {
                        session,
                        outcome: observed_outcome(outcome),
                        bytes_up: match outcome {
                            Outcome::Direct { up, .. } | Outcome::Named { up, .. } => up,
                            _ => 0,
                        },
                        bytes_down: match outcome {
                            Outcome::Direct { down, .. } | Outcome::Named { down, .. } => down,
                            _ => 0,
                        },
                    });
                });
                tracked.push(tracked_lease);
                env.observe_tracked_len(tasks.len());
            }
            Err(_) => {
                drop(slot);
                drop(tracked_slot);
                env.yield_now().await;
            }
        }
    }
    tasks.abort_all();
    while let Some(completed) = tasks.join_next().await {
        observe_reaped(&env, Some(completed), &tasks, &mut tracked);
        if tasks.is_empty() {
            break;
        }
    }
    env.observe_tracked_len(tasks.len());
    // Every inserted task has been reaped, so no gate lease may remain.
    debug_assert!(tracked.is_empty(), "unreaped tracked leases at shutdown");
    tracked.clear();
}

/// Observe a reaped task result without detaching it, and return exactly one
/// tracked gate lease for the task that just left the collection. A handler
/// panic has already been accounted by `SessionTerminal` during unwinding;
/// task cancellation is attributed by the terminal guard when the task is
/// dropped.
fn observe_reaped<E: RuntimeEnv>(
    env: &E,
    completed: Option<Result<(), tokio::task::JoinError>>,
    tasks: &JoinSet<()>,
    tracked: &mut Vec<TrackedLease>,
) {
    let reaped = completed.is_some();
    if let Some(Err(error)) = completed {
        debug_assert!(error.is_panic() || error.is_cancelled());
    }
    if reaped {
        // Dropping the lease returns one tracked permit and one inserted count.
        tracked.pop();
    }
    env.observe_tracked_len(tasks.len());
}

enum ConnectionPhase<S> {
    Complete(Outcome),
    Relay {
        upstream: S,
        initial_up: u64,
    },
    /// A plain-HTTP request was fully submitted to the origin. Only response
    /// bytes may flow back; the client write half is never piped upstream.
    HttpResponse {
        upstream: S,
        initial_up: u64,
    },
    /// Named upstream tunnel for inbound HTTP CONNECT or SOCKS5. Both
    /// prefetched buffers hold business candidates: deliver upstream bytes to
    /// the client, client bytes to the upstream, then continue full duplex.
    /// Upstream prefetch is reclassified out of handshake-down only when the
    /// relay reaches the successful Named terminal.
    NamedRelay {
        upstream: S,
        client_prefetched: Vec<u8>,
        upstream_prefetched: Vec<u8>,
    },
    /// Named upstream for a plain HTTP GET/HEAD/OPTIONS rewrite. `prefetched` came
    /// after the upstream CONNECT response head and is delivered downstream
    /// before reading the tunnel again.
    NamedHttpResponse {
        upstream: S,
        initial_up: u64,
        prefetched: Vec<u8>,
    },
}

async fn handle_connection<E: RuntimeEnv>(
    mut stream: E::Stream,
    env: &E,
    config: &Config,
    stats: &Stats,
    named_route: &AtomicBool,
) -> Outcome {
    let meter = HandshakeMeter::new(&stats.handshake_bytes_up, &stats.handshake_bytes_down);
    let mut first = [0u8; 1];
    match env
        .timeout(HANDSHAKE_TIMEOUT, stream.read_exact(&mut first))
        .await
    {
        Ok(Ok(_)) => {}
        _ => return Outcome::Failed,
    }
    let mut route = RouteKind::Legacy;
    // Negotiation and dialing share one handshake deadline. Once a relay is
    // established, that timer is dropped and only the next relay operation
    // (or an explicit lifecycle stop) may cancel the connection.
    let phase = env
        .timeout(HANDSHAKE_TIMEOUT, async {
            if first[0] == 0x05 {
                handle_socks5(
                    &mut stream,
                    &first,
                    env,
                    config,
                    &mut route,
                    named_route,
                    &meter,
                )
                .await
                .ok()
            } else {
                Some(
                    handle_http_head(
                        &mut stream,
                        &first,
                        env,
                        config,
                        &mut route,
                        named_route,
                        &meter,
                    )
                    .await,
                )
            }
        })
        .await;
    let phase = match phase {
        Ok(Some(phase)) => phase,
        // A named decision survives cancellation of the negotiation future so
        // its terminal failure is attributed to the named route, not DIRECT.
        _ => return route.failure(),
    };
    match phase {
        ConnectionPhase::Complete(outcome) => outcome,
        ConnectionPhase::HttpResponse {
            upstream,
            initial_up,
        } => relay_http_response(stream, upstream, initial_up, RouteKind::Legacy, Vec::new()).await,
        ConnectionPhase::NamedHttpResponse {
            upstream,
            initial_up,
            prefetched,
        } => relay_http_response(stream, upstream, initial_up, RouteKind::Named, prefetched).await,
        ConnectionPhase::Relay {
            upstream,
            initial_up,
        } => {
            let mut upstream = upstream;
            match tokio::io::copy_bidirectional(&mut stream, &mut upstream).await {
                Ok((up, down)) => Outcome::Direct {
                    up: up + initial_up,
                    down,
                },
                Err(_) => Outcome::Failed,
            }
        }
        ConnectionPhase::NamedRelay {
            upstream,
            client_prefetched,
            upstream_prefetched,
        } => run_named_relay(stream, upstream, client_prefetched, upstream_prefetched).await,
    }
}

/// Established named tunnel forwarding. Prefetched buffers carry bytes read
/// alongside a handshake (client bytes after an inbound CONNECT head, target
/// bytes after an upstream HTTP CONNECT 200) and are forwarded exactly once,
/// in order, before full-duplex copying. No handshake timer wraps this phase.
/// `upstream_prefetched` remains in `handshake_bytes_down` through every
/// earlier exit; only the final Ok arm reclassifies it into business
/// `bytes_down`. Failed writes, relay errors, cancellation and panic keep it
/// conserved in handshake-down, and commit no business bytes.
async fn run_named_relay<S: AsyncRead + AsyncWrite + Unpin>(
    mut client: S,
    mut upstream: S,
    client_prefetched: Vec<u8>,
    upstream_prefetched: Vec<u8>,
) -> Outcome {
    if !upstream_prefetched.is_empty() && client.write_all(&upstream_prefetched).await.is_err() {
        return Outcome::NamedFailed;
    }
    if !client_prefetched.is_empty() && upstream.write_all(&client_prefetched).await.is_err() {
        return Outcome::NamedFailed;
    }
    let initial_up = client_prefetched.len() as u64;
    let initial_down = upstream_prefetched.len() as u64;
    match tokio::io::copy_bidirectional(&mut client, &mut upstream).await {
        Ok((up, down)) => Outcome::Named {
            up: up + initial_up,
            down: down + initial_down,
            reclassified_down: initial_down,
        },
        Err(_) => Outcome::NamedFailed,
    }
}

/// Plain HTTP forwards exactly one validated, bodyless GET or HEAD request.
/// The rewritten head was already written before this phase began. Never copy
/// client bytes again: bytes prefetched with the head and bytes arriving later
/// are both outside the one request this proxy admitted. Upstream EOF is the
/// normal end of the response even if the client keeps its write half open.
async fn relay_http_response<S: AsyncRead + AsyncWrite + Unpin + 'static>(
    mut client: S,
    mut upstream: S,
    initial_up: u64,
    route: RouteKind,
    prefetched: Vec<u8>,
) -> Outcome {
    let mut buffer = [0u8; 8192];
    let mut down = 0u64;
    if !prefetched.is_empty() {
        if client.write_all(&prefetched).await.is_err() {
            return route.failure();
        }
        down += prefetched.len() as u64;
    }
    loop {
        let read = match upstream.read(&mut buffer).await {
            Ok(0) => break,
            Ok(n) => n,
            Err(_) => return route.failure(),
        };
        if client.write_all(&buffer[..read]).await.is_err() {
            return route.failure();
        }
        down += read as u64;
    }
    if client.flush().await.is_err() || client.shutdown().await.is_err() {
        return route.failure();
    }
    // shutdown() sent the response's FIN, so a conforming client can finish
    // reading even while its write half remains open. Discard only input that
    // is already ready without awaiting more: closing a socket that still has
    // unread inbound bytes resets the connection and can destroy the response
    // the peer has not read yet. This is bounded so surplus input cannot hold
    // a session open forever. Nothing discarded here reaches the upstream.
    if discard_ready_client_bytes(&mut client).await.is_err() {
        return route.failure();
    }
    match route {
        RouteKind::Legacy => Outcome::Direct {
            up: initial_up,
            down,
        },
        RouteKind::Named => Outcome::Named {
            up: initial_up,
            down,
            reclassified_down: prefetched.len() as u64,
        },
    }
}

pub(crate) async fn discard_ready_client_bytes<S: AsyncRead + Unpin + 'static>(
    client: &mut S,
) -> std::io::Result<()> {
    let mut buffer = [0u8; 8192];
    let mut discarded = 0usize;
    // Tokio's readiness cache is not a queue of bytes. After a read observes
    // WouldBlock, new inbound bytes can already be in the kernel queue while
    // Tokio still reports Pending until its driver consumes the edge event.
    // Reading through that cache here would misclassify queued input as no
    // input and close with unread data (an RST). For the real TCP client,
    // query the nonblocking socket directly; a mock stream keeps the async
    // fallback below.
    #[cfg(unix)]
    if let Some(tcp) =
        (&mut *client as &mut dyn std::any::Any).downcast_mut::<tokio::net::TcpStream>()
    {
        use std::os::fd::AsRawFd as _;
        return discard_ready_unix_fd(tcp.as_raw_fd(), &mut buffer);
    }
    // Tokio may report Pending after a busy task exhausts its cooperative
    // budget even when bytes are already queued. Do not mistake that Pending
    // for an empty socket before closing it. This future is bounded and ends
    // on the first real Pending/WouldBlock, so opting out of the budget here
    // cannot yield indefinitely; ordinary socket I/O still registers its
    // waker as usual.
    tokio::task::coop::unconstrained(std::future::poll_fn(|cx| loop {
        if discarded >= MAX_DISCARDED_HTTP_CLIENT_BYTES {
            return Poll::Ready(Ok(()));
        }
        let limit = buffer
            .len()
            .min(MAX_DISCARDED_HTTP_CLIENT_BYTES - discarded);
        let mut incoming = tokio::io::ReadBuf::new(&mut buffer[..limit]);
        match Pin::new(&mut *client).poll_read(cx, &mut incoming) {
            Poll::Ready(Ok(())) if incoming.filled().is_empty() => return Poll::Ready(Ok(())),
            Poll::Ready(Ok(())) => discarded += incoming.filled().len(),
            Poll::Ready(Err(error)) if error.kind() == std::io::ErrorKind::WouldBlock => {
                return Poll::Ready(Ok(()));
            }
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            // No queued input is ready now. Returning is deliberate: waiting
            // for the peer's FIN here would deadlock a client that keeps its
            // write half open until it has read our FIN and terminal stats.
            Poll::Pending => return Poll::Ready(Ok(())),
        }
    }))
    .await
}

/// Drain bytes already queued on one nonblocking socket, without consulting
/// Tokio's task-budget or readiness cache. Bounded in both bytes and syscalls.
#[cfg(unix)]
fn discard_ready_unix_fd(fd: std::os::raw::c_int, buffer: &mut [u8]) -> std::io::Result<()> {
    unsafe extern "C" {
        fn recv(
            socket: std::os::raw::c_int,
            buffer: *mut std::os::raw::c_void,
            length: usize,
            flags: std::os::raw::c_int,
        ) -> isize;
    }
    let mut discarded = 0usize;
    let mut calls = 0usize;
    const MAX_DRAIN_CALLS: usize = 16;
    while discarded < MAX_DISCARDED_HTTP_CLIENT_BYTES && calls < MAX_DRAIN_CALLS {
        calls += 1;
        let limit = buffer
            .len()
            .min(MAX_DISCARDED_HTTP_CLIENT_BYTES - discarded);
        // SAFETY: `fd` is a live nonblocking Tokio TCP socket for this call;
        // `buffer` is writable for exactly `limit` bytes and is not aliased.
        let read = unsafe { recv(fd, buffer.as_mut_ptr().cast(), limit, 0) };
        if read > 0 {
            discarded += read as usize;
            continue;
        }
        if read == 0 {
            return Ok(());
        }
        let error = std::io::Error::last_os_error();
        match error.kind() {
            std::io::ErrorKind::WouldBlock => return Ok(()),
            std::io::ErrorKind::Interrupted if calls < MAX_DRAIN_CALLS => continue,
            _ => return Err(error),
        }
    }
    Ok(())
}

async fn io_timed<E: RuntimeEnv, T>(
    env: &E,
    future: impl Future<Output = std::io::Result<T>> + Send,
) -> std::io::Result<T> {
    match env.timeout(HANDSHAKE_TIMEOUT, future).await {
        Ok(result) => result,
        Err(_) => Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "handshake timed out",
        )),
    }
}

pub(crate) fn socks_reply(code: u8) -> [u8; 10] {
    [5, code, 0, 1, 0, 0, 0, 0, 0, 0]
}

async fn handle_socks5<E: RuntimeEnv>(
    stream: &mut E::Stream,
    first: &[u8; 1],
    env: &E,
    config: &Config,
    route: &mut RouteKind,
    named_route: &AtomicBool,
    meter: &HandshakeMeter<'_>,
) -> std::io::Result<ConnectionPhase<E::Stream>> {
    if first[0] != 5 {
        return Ok(ConnectionPhase::Complete(Outcome::Failed));
    }
    let mut client_in = 1u64;
    let mut method_count = [0u8; 1];
    io_timed(env, stream.read_exact(&mut method_count)).await?;
    client_in += 1;
    let mut methods = vec![0u8; method_count[0] as usize];
    io_timed(env, stream.read_exact(&mut methods)).await?;
    client_in += methods.len() as u64;
    if !methods.contains(&0u8) {
        io_timed(env, stream.write_all(&[5, 0xff])).await?;
        return Ok(ConnectionPhase::Complete(Outcome::Failed));
    }
    io_timed(env, stream.write_all(&[5, 0])).await?;
    let mut request = [0u8; 4];
    io_timed(env, stream.read_exact(&mut request)).await?;
    client_in += 4;
    if request[0] != 5 {
        return Ok(ConnectionPhase::Complete(Outcome::Failed));
    }
    // RFC 1928 section 4 reserves RSV as X'00'. Reject any other value with
    // a general SOCKS failure before looking up the target or dialing.
    if request[2] != 0 {
        io_timed(env, stream.write_all(&socks_reply(1))).await?;
        return Ok(ConnectionPhase::Complete(Outcome::Failed));
    }
    if request[1] != 1 {
        io_timed(env, stream.write_all(&socks_reply(7))).await?;
        return Ok(ConnectionPhase::Complete(Outcome::Failed));
    }
    let host = match request[3] {
        1 => {
            let mut octets = [0u8; 4];
            io_timed(env, stream.read_exact(&mut octets)).await?;
            client_in += 4;
            IpAddr::V4(Ipv4Addr::from(octets)).to_string()
        }
        3 => {
            let mut length = [0u8; 1];
            io_timed(env, stream.read_exact(&mut length)).await?;
            client_in += 1;
            if length[0] == 0 {
                io_timed(env, stream.write_all(&socks_reply(8))).await?;
                return Ok(ConnectionPhase::Complete(Outcome::Failed));
            }
            let mut domain = vec![0u8; length[0] as usize];
            io_timed(env, stream.read_exact(&mut domain)).await?;
            client_in += domain.len() as u64;
            match String::from_utf8(domain) {
                Ok(d) => d,
                Err(_) => {
                    io_timed(env, stream.write_all(&socks_reply(8))).await?;
                    return Ok(ConnectionPhase::Complete(Outcome::Failed));
                }
            }
        }
        4 => {
            let mut octets = [0u8; 16];
            io_timed(env, stream.read_exact(&mut octets)).await?;
            client_in += 16;
            IpAddr::V6(Ipv6Addr::from(octets)).to_string()
        }
        _ => {
            io_timed(env, stream.write_all(&socks_reply(8))).await?;
            return Ok(ConnectionPhase::Complete(Outcome::Failed));
        }
    };
    let mut port_bytes = [0u8; 2];
    io_timed(env, stream.read_exact(&mut port_bytes)).await?;
    client_in += 2;
    let port = u16::from_be_bytes(port_bytes);
    let decision = match config.decide(&host, port) {
        Ok(d) => d,
        Err(_) => {
            io_timed(env, stream.write_all(&socks_reply(1))).await?;
            return Ok(ConnectionPhase::Complete(Outcome::Failed));
        }
    };
    match decision.action {
        Action::Reject => {
            io_timed(env, stream.write_all(&socks_reply(2))).await?;
            return Ok(ConnectionPhase::Complete(Outcome::Rejected));
        }
        Action::UnsupportedTarget => {
            io_timed(env, stream.write_all(&socks_reply(2))).await?;
            return Ok(ConnectionPhase::Complete(Outcome::Unsupported));
        }
        Action::Direct => {}
        Action::NamedProxy => {
            *route = RouteKind::Named;
            named_route.store(true, Ordering::Relaxed);
            meter.add_client_handshake_up(client_in);
            let endpoint = match config.resolve_plan(&decision) {
                Ok(RoutePlan::NamedProxy(endpoint)) => endpoint,
                _ => {
                    io_timed(env, stream.write_all(&socks_reply(1))).await?;
                    meter.add_client_handshake_down(10);
                    return Ok(ConnectionPhase::Complete(Outcome::NamedFailed));
                }
            };
            let tunnel = match outbound::connect_named(env, &endpoint, &host, port, meter).await {
                Ok(tunnel) => tunnel,
                Err(error) => {
                    let _sanitized_code = error.code();
                    io_timed(env, stream.write_all(&socks_reply(1))).await?;
                    meter.add_client_handshake_down(10);
                    return Ok(ConnectionPhase::Complete(Outcome::NamedFailed));
                }
            };
            io_timed(env, stream.write_all(&socks_reply(0))).await?;
            meter.add_client_handshake_down(10);
            return Ok(ConnectionPhase::NamedRelay {
                upstream: tunnel.stream,
                client_prefetched: Vec::new(),
                upstream_prefetched: tunnel.prefetched,
            });
        }
    }
    let upstream = match dial_direct(env, &decision).await {
        Some(s) => s,
        None => {
            io_timed(env, stream.write_all(&socks_reply(5))).await?;
            return Ok(ConnectionPhase::Complete(Outcome::Failed));
        }
    };
    io_timed(env, stream.write_all(&socks_reply(0))).await?;
    Ok(ConnectionPhase::Relay {
        upstream,
        initial_up: 0,
    })
}

async fn connect_direct<E: RuntimeEnv>(
    env: &E,
    host: &str,
    port: u16,
) -> std::io::Result<E::Stream> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return env.connect(SocketAddr::new(ip, port)).await;
    }
    let addresses = env.resolve(host, port).await?;
    let mut last_error = None;
    for address in addresses {
        match env.connect(address).await {
            Ok(stream) => return Ok(stream),
            Err(error) => last_error = Some(error),
        }
    }
    Err(last_error.unwrap_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "resolver returned no addresses",
        )
    }))
}

async fn dial_direct<E: RuntimeEnv>(env: &E, decision: &Decision) -> Option<E::Stream> {
    match env
        .timeout(
            DIAL_TIMEOUT,
            connect_direct(env, &decision.host, decision.port),
        )
        .await
    {
        Ok(Ok(stream)) => Some(stream),
        _ => None,
    }
}

pub(crate) async fn read_http_head<S: AsyncRead + Unpin + ?Sized>(
    stream: &mut S,
    prefix: &[u8],
) -> Result<(Vec<u8>, Vec<u8>), ()> {
    let mut buffer = Vec::with_capacity(1024.max(prefix.len()));
    buffer.extend_from_slice(prefix);
    let mut chunk = [0u8; 1024];
    loop {
        if let Some(pos) = buffer.windows(4).position(|w| w == b"\r\n\r\n") {
            if pos + 4 > MAX_HTTP_HEAD {
                return Err(());
            }
            let rest = buffer.split_off(pos + 4);
            return Ok((buffer, rest));
        }
        if buffer.len() >= MAX_HTTP_HEAD {
            return Err(());
        }
        let n = stream.read(&mut chunk).await.map_err(|_| ())?;
        if n == 0 {
            return Err(());
        }
        buffer.extend_from_slice(&chunk[..n]);
    }
}

pub(crate) struct HttpRequest {
    pub(crate) method: String,
    pub(crate) target: String,
    pub(crate) version: String,
    pub(crate) headers: Vec<(String, String)>,
    /// Lowercase field names nominated as connection-specific by Connection.
    /// These must not be forwarded to the next hop even when they are not one
    /// of the proxy's fixed hop-by-hop removals.
    pub(crate) connection_options: Vec<String>,
}
impl HttpRequest {
    pub(crate) fn find(&self, lower_name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k == lower_name)
            .map(|(_, v)| v.as_str())
    }

    pub(crate) fn is_hop_by_hop(&self, lower_name: &str) -> bool {
        matches!(
            lower_name,
            "connection"
                | "keep-alive"
                | "proxy-connection"
                | "proxy-authorization"
                | "proxy-authenticate"
                | "te"
                | "trailer"
                | "transfer-encoding"
                | "upgrade"
        ) || self
            .connection_options
            .iter()
            .any(|option| option == lower_name)
    }
}

fn is_http_token_byte(byte: u8) -> bool {
    matches!(
        byte,
        b'!' | b'#' | b'$' | b'%' | b'&' | b'*' | b'+' | b'-' | b'.' | b'^' | b'_' | b'|' | b'~'
            | b'0'..=b'9' | b'A'..=b'Z' | b'a'..=b'z' | 0x27 | 0x60
    )
}

fn is_http_target_byte(byte: u8) -> bool {
    byte > b' ' && byte != 0x7f
}

// RFC 9110 Connection options are a comma-separated list of field-name
// tokens. The proxy must remove each nominated field before forwarding.
// Refuse invalid options and nominations of fields the forwarder itself uses
// for routing or framing instead of silently forwarding or dropping them.
fn parse_connection_options(value: &str, options: &mut Vec<String>) -> Result<(), ()> {
    for raw in value.split(',') {
        let option = raw.trim_matches([' ', '\t']).to_ascii_lowercase();
        if option.is_empty() {
            continue;
        }
        if !option.bytes().all(is_http_token_byte)
            || matches!(option.as_str(), "host" | "content-length")
        {
            return Err(());
        }
        if !options.contains(&option) {
            options.push(option);
        }
    }
    Ok(())
}

pub(crate) fn parse_http_request(head: &[u8]) -> Result<HttpRequest, ()> {
    let text = std::str::from_utf8(head).map_err(|_| ())?;
    let mut lines = text.split("\r\n");
    let request_line = lines.next().ok_or(())?;
    // RFC 9112 request-line uses exactly one SP between its fields. Do not
    // normalize tabs or repeated spaces into a request the peer reads differently.
    let mut parts = request_line.split(' ');
    let method = parts.next().ok_or(())?;
    let target = parts.next().ok_or(())?;
    let version = parts.next().ok_or(())?;
    if method.is_empty()
        || !method.bytes().all(is_http_token_byte)
        || target.is_empty()
        // CONNECT has its own authority validator, which keeps the specific
        // host:port diagnostic for a control character in that authority.
        || (method != "CONNECT" && !target.bytes().all(is_http_target_byte))
        || parts.next().is_some()
        || (version != "HTTP/1.1" && version != "HTTP/1.0")
    {
        return Err(());
    }
    let mut headers: Vec<(String, String)> = Vec::new();
    let mut connection_options: Vec<String> = Vec::new();
    for line in lines {
        if line.is_empty() {
            break;
        }
        let (name, value) = line.split_once(':').ok_or(())?;
        if name.is_empty() || !name.bytes().all(is_http_token_byte) {
            return Err(());
        }
        // A field value may contain HTAB and visible bytes (including UTF-8
        // above ASCII). Bare CR/LF, NUL, DEL and other controls could become
        // new lines at a raw upstream and are rejected before dialing.
        if value.bytes().any(|b| (b < b' ' && b != b'\t') || b == 0x7f) {
            return Err(());
        }
        let name = name.to_ascii_lowercase();
        // Only HTTP SP/HTAB are optional field-value whitespace here. In
        // particular, never use Unicode trim: NBSP or other characters would
        // disappear for validation but not from the bytes on the wire.
        let value = value.trim_matches([' ', '\t']).to_owned();
        if name == "content-length"
            && (value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()))
        {
            return Err(());
        }
        if name == "connection" {
            parse_connection_options(&value, &mut connection_options)?;
        }
        // Conflicting Host or Content-Length copies invite destination or
        // framing disagreement between this proxy and its upstream. Even
        // two zero lengths are rejected rather than selecting the first.
        if matches!(name.as_str(), "host" | "content-length")
            && headers.iter().any(|(existing, _)| *existing == name)
        {
            return Err(());
        }
        headers.push((name, value));
    }
    Ok(HttpRequest {
        method: method.to_owned(),
        target: target.to_owned(),
        version: version[5..].to_owned(),
        headers,
        connection_options,
    })
}

fn parse_port(raw: &str) -> Option<u16> {
    // Authority ports are decimal digits only. In particular Rust integer
    // parsing accepts a leading "+", which is not a valid URI port.
    if raw.is_empty() || !raw.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    raw.parse::<u16>().ok().filter(|p| *p > 0)
}

fn parse_authority_with_default(raw: &str, default_port: Option<u16>) -> Option<(String, u16)> {
    if raw.starts_with('[') {
        let end = raw.find(']')?;
        let host = &raw[1..end];
        host.parse::<Ipv6Addr>().ok()?;
        let suffix = &raw[end + 1..];
        let port = if let Some(explicit) = suffix.strip_prefix(':') {
            parse_port(explicit)?
        } else if suffix.is_empty() {
            default_port?
        } else {
            return None;
        };
        Some((host.to_owned(), port))
    } else {
        let (host, port) = if let Some((host, explicit)) = raw.rsplit_once(':') {
            if host.contains(':') {
                return None;
            }
            (host, parse_port(explicit)?)
        } else {
            (raw, default_port?)
        };
        if host.is_empty()
            || host.contains('@')
            || host.contains('/')
            || host
                .bytes()
                .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
        {
            return None;
        }
        Some((host.to_owned(), port))
    }
}

/// CONNECT targets require an explicit port.
pub(crate) fn parse_authority(raw: &str) -> Option<(String, u16)> {
    parse_authority_with_default(raw, None)
}

fn forwarded_host_value(host: &str, port: u16) -> String {
    let host = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_owned()
    };
    if port == 80 {
        host
    } else {
        format!("{host}:{port}")
    }
}

pub(crate) fn target_from_http(
    request: &HttpRequest,
) -> Result<(String, u16, Option<String>, Option<String>), ()> {
    let lower = request.target.to_ascii_lowercase();
    if lower.starts_with("http://") {
        let rest = &request.target[7..];
        let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        // Absolute http:// URLs without an explicit port default to 80, like RFC 9110 origin servers.
        let (host, port) = parse_authority_with_default(&rest[..end], Some(80)).ok_or(())?;
        // A forward proxy replaces a received Host with the authority of the
        // absolute request target it validated and dialed. The two must not
        // describe different origins to policy and the upstream server.
        let forwarded_host = Some(forwarded_host_value(&host, port));
        let suffix = &rest[end..];
        let path = if suffix.starts_with('/') {
            suffix.split('#').next().unwrap_or("/").to_owned()
        } else if suffix.starts_with('?') {
            format!("/{}", suffix.split('#').next().unwrap_or(""))
        } else {
            "/".to_owned()
        };
        Ok((host, port, Some(path), forwarded_host))
    } else if request.target.starts_with('/') {
        let host_header = request.find("host").ok_or(())?;
        let (host, port) = parse_authority_with_default(host_header, Some(80)).ok_or(())?;
        Ok((host, port, Some(request.target.clone()), None))
    } else {
        Err(())
    }
}

pub(crate) async fn send_http_error<S: AsyncWrite + Unpin + ?Sized>(
    stream: &mut S,
    status: u16,
    reason: &str,
    detail: &str,
) -> bool {
    let body = format!("Yone: {detail}\n");
    let head = format!("HTTP/1.1 {status} {reason}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
    stream.write_all(head.as_bytes()).await.is_ok()
        && stream.write_all(body.as_bytes()).await.is_ok()
}

/// Named-route generic client error. Only this fixed local text is sent; no
/// upstream status/header/body, credentials or remote bytes are included. The
/// bytes written are client-facing handshake overhead.
async fn send_named_http_error<S: AsyncWrite + Unpin + ?Sized>(
    stream: &mut S,
    status: u16,
    reason: &str,
    detail: &str,
    meter: &HandshakeMeter<'_>,
) -> bool {
    let body = format!("Yone: {detail}\n");
    let head = format!("HTTP/1.1 {status} {reason}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
    let head_ok = stream.write_all(head.as_bytes()).await.is_ok();
    let body_ok = head_ok && stream.write_all(body.as_bytes()).await.is_ok();
    if body_ok {
        meter.add_client_handshake_down((head.len() + body.len()) as u64);
    }
    body_ok
}

async fn handle_http_head<E: RuntimeEnv>(
    stream: &mut E::Stream,
    first: &[u8],
    env: &E,
    config: &Config,
    route: &mut RouteKind,
    named_route: &AtomicBool,
    meter: &HandshakeMeter<'_>,
) -> ConnectionPhase<E::Stream> {
    let (head, leftover) = match read_http_head(stream, first).await {
        Ok(v) => v,
        Err(_) => return ConnectionPhase::Complete(Outcome::Failed),
    };
    let request = match parse_http_request(&head) {
        Ok(r) => r,
        Err(_) => {
            let _ = send_http_error(stream, 400, "Bad Request", "malformed proxy request").await;
            return ConnectionPhase::Complete(Outcome::Failed);
        }
    };
    if request.method == "CONNECT" {
        let Some((host, port)) = parse_authority(&request.target) else {
            let _ = send_http_error(
                stream,
                400,
                "Bad Request",
                "CONNECT target must be host:port",
            )
            .await;
            return ConnectionPhase::Complete(Outcome::Failed);
        };
        let decision = match config.decide(&host, port) {
            Ok(d) => d,
            Err(_) => {
                let _ = send_http_error(stream, 400, "Bad Request", "invalid CONNECT destination")
                    .await;
                return ConnectionPhase::Complete(Outcome::Failed);
            }
        };
        match decision.action {
            Action::Reject => {
                let _ = send_http_error(stream, 403, "Forbidden", "blocked by REJECT rule").await;
                return ConnectionPhase::Complete(Outcome::Rejected);
            }
            Action::UnsupportedTarget => {
                let _ = send_http_error(
                    stream,
                    502,
                    "Bad Gateway",
                    "selected proxy target is not implemented in this build",
                )
                .await;
                return ConnectionPhase::Complete(Outcome::Unsupported);
            }
            Action::NamedProxy => {
                *route = RouteKind::Named;
                named_route.store(true, Ordering::Relaxed);
                meter.add_client_handshake_up(head.len() as u64);
                let endpoint = match config.resolve_plan(&decision) {
                    Ok(RoutePlan::NamedProxy(endpoint)) => endpoint,
                    _ => {
                        let _ = send_named_http_error(
                            stream,
                            502,
                            "Bad Gateway",
                            "named upstream route is unavailable",
                            meter,
                        )
                        .await;
                        return ConnectionPhase::Complete(Outcome::NamedFailed);
                    }
                };
                let tunnel = match outbound::connect_named(env, &endpoint, &host, port, meter).await
                {
                    Ok(tunnel) => tunnel,
                    Err(error) => {
                        let _sanitized_code = error.code();
                        let _ = send_named_http_error(
                            stream,
                            502,
                            "Bad Gateway",
                            "named upstream handshake failed",
                            meter,
                        )
                        .await;
                        return ConnectionPhase::Complete(Outcome::NamedFailed);
                    }
                };
                if stream.write_all(ESTABLISHED_REPLY).await.is_err() {
                    return ConnectionPhase::Complete(Outcome::NamedFailed);
                }
                meter.add_client_handshake_down(ESTABLISHED_REPLY.len() as u64);
                return ConnectionPhase::NamedRelay {
                    upstream: tunnel.stream,
                    client_prefetched: leftover,
                    upstream_prefetched: tunnel.prefetched,
                };
            }
            Action::Direct => {}
        }
        let mut upstream = match dial_direct(env, &decision).await {
            Some(s) => s,
            None => {
                let _ = send_http_error(stream, 502, "Bad Gateway", "direct dial failed").await;
                return ConnectionPhase::Complete(Outcome::Failed);
            }
        };
        if stream.write_all(ESTABLISHED_REPLY).await.is_err() {
            return ConnectionPhase::Complete(Outcome::Failed);
        }
        let mut initial_up = 0u64;
        let mut leftover = leftover;
        if !leftover.is_empty() {
            if upstream.write_all(&leftover).await.is_err() {
                return ConnectionPhase::Complete(Outcome::Failed);
            }
            initial_up = leftover.len() as u64;
            leftover.clear();
        }
        return ConnectionPhase::Relay {
            upstream,
            initial_up,
        };
    }
    if !matches!(request.method.as_str(), "GET" | "HEAD") {
        let _ = send_http_error(
            stream,
            501,
            "Not Implemented",
            "plain HTTP forwarding currently supports GET and HEAD only",
        )
        .await;
        return ConnectionPhase::Complete(Outcome::Failed);
    }
    // TE is request-hop metadata and is stripped; only the message-framing
    // Transfer-Encoding field indicates a request body. Content-Length was
    // validated as ASCII digits with only SP/HTAB already trimmed; retain the
    // existing noncanonical "00"/nonzero 501 behavior.
    let has_body = request.find("transfer-encoding").is_some()
        || request
            .find("content-length")
            .map(|v| v != "0")
            .unwrap_or(false);
    if has_body {
        let _ = send_http_error(
            stream,
            501,
            "Not Implemented",
            "request bodies are not supported by the plain HTTP forwarder",
        )
        .await;
        return ConnectionPhase::Complete(Outcome::Failed);
    }
    let (host, port, path, replacement_host) = match target_from_http(&request) {
        Ok(v) => v,
        Err(_) => {
            let _ = send_http_error(
                stream,
                400,
                "Bad Request",
                "expected an absolute http:// URL or origin-form with Host",
            )
            .await;
            return ConnectionPhase::Complete(Outcome::Failed);
        }
    };
    let decision = match config.decide(&host, port) {
        Ok(d) => d,
        Err(_) => {
            let _ = send_http_error(stream, 400, "Bad Request", "invalid HTTP destination").await;
            return ConnectionPhase::Complete(Outcome::Failed);
        }
    };
    match decision.action {
        Action::Reject => {
            let _ = send_http_error(stream, 403, "Forbidden", "blocked by REJECT rule").await;
            return ConnectionPhase::Complete(Outcome::Rejected);
        }
        Action::UnsupportedTarget => {
            let _ = send_http_error(
                stream,
                502,
                "Bad Gateway",
                "selected proxy target is not implemented in this build",
            )
            .await;
            return ConnectionPhase::Complete(Outcome::Unsupported);
        }
        Action::Direct => {}
        Action::NamedProxy => {
            *route = RouteKind::Named;
            named_route.store(true, Ordering::Relaxed);
        }
    }
    let named = matches!(decision.action, Action::NamedProxy);
    let Some(path) = path else {
        return ConnectionPhase::Complete(route.failure());
    };
    let mut prefetched = Vec::new();
    let mut upstream = if named {
        meter.add_client_handshake_up(head.len() as u64);
        let endpoint = match config.resolve_plan(&decision) {
            Ok(RoutePlan::NamedProxy(endpoint)) => endpoint,
            _ => {
                let _ = send_named_http_error(
                    stream,
                    502,
                    "Bad Gateway",
                    "named upstream route is unavailable",
                    meter,
                )
                .await;
                return ConnectionPhase::Complete(Outcome::NamedFailed);
            }
        };
        match outbound::connect_named(env, &endpoint, &host, port, meter).await {
            Ok(tunnel) => {
                prefetched = tunnel.prefetched;
                tunnel.stream
            }
            Err(error) => {
                let _sanitized_code = error.code();
                let _ = send_named_http_error(
                    stream,
                    502,
                    "Bad Gateway",
                    "named upstream handshake failed",
                    meter,
                )
                .await;
                return ConnectionPhase::Complete(Outcome::NamedFailed);
            }
        }
    } else {
        match dial_direct(env, &decision).await {
            Some(s) => s,
            None => {
                let _ = send_http_error(stream, 502, "Bad Gateway", "direct dial failed").await;
                return ConnectionPhase::Complete(Outcome::Failed);
            }
        }
    };
    let mut forwarded =
        format!("{} {} HTTP/{}\r\n", request.method, path, request.version).into_bytes();
    let replacement_host = replacement_host.as_deref();
    if let Some(host) = replacement_host {
        if !request.headers.iter().any(|(name, _)| name == "host") {
            forwarded.extend_from_slice(format!("host: {host}\r\n").as_bytes());
        }
    }
    for (name, value) in &request.headers {
        if request.is_hop_by_hop(name) {
            continue;
        }
        if name == "host" && replacement_host.is_some() {
            if let Some(host) = replacement_host {
                forwarded.extend_from_slice(format!("host: {host}\r\n").as_bytes());
            }
            continue;
        }
        forwarded.extend_from_slice(format!("{name}: {value}\r\n").as_bytes());
    }
    forwarded.extend_from_slice(b"Connection: close\r\n\r\n");
    drop(leftover);
    if upstream.write_all(&forwarded).await.is_err() {
        if named {
            let _ = send_named_http_error(
                stream,
                502,
                "Bad Gateway",
                "named upstream tunnel write failed",
                meter,
            )
            .await;
            return ConnectionPhase::Complete(Outcome::NamedFailed);
        }
        return ConnectionPhase::Complete(Outcome::Failed);
    }
    let header_up = forwarded.len() as u64;
    if named {
        ConnectionPhase::NamedHttpResponse {
            upstream,
            initial_up: header_up,
            prefetched,
        }
    } else {
        ConnectionPhase::HttpResponse {
            upstream,
            initial_up: header_up,
        }
    }
}

#[cfg(test)]
mod snapshot_tests;

#[cfg(test)]
mod tests {
    use super::{forwarded_host_value, parse_connection_options, parse_http_request, parse_port};

    #[cfg(unix)]
    #[tokio::test(flavor = "current_thread")]
    async fn ready_client_drain_sees_kernel_bytes_before_readiness_driver_runs() {
        use super::discard_ready_client_bytes;
        use std::io::Write as _;
        use std::net::TcpStream as StdTcpStream;
        use tokio::io::AsyncReadExt;
        use tokio::net::TcpListener;

        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let mut peer = StdTcpStream::connect(listener.local_addr().unwrap()).unwrap();
        peer.set_nodelay(true).unwrap();
        let (mut server, _) = listener.accept().await.unwrap();
        // Observing an empty socket clears Tokio's cached read readiness.
        assert_eq!(
            server.try_read(&mut [0u8; 1]).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        let queued = b"queued-after-wouldblock";
        peer.write_all(queued).unwrap();
        // Wait for loopback delivery with a kernel-only MSG_PEEK. Sleeping on
        // the test thread does not run the Tokio driver, so its stale readiness
        // cache is not refreshed and the bytes stay queued for the drain.
        unsafe extern "C" {
            fn recv(
                socket: std::os::raw::c_int,
                buffer: *mut std::os::raw::c_void,
                length: usize,
                flags: std::os::raw::c_int,
            ) -> isize;
        }
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        let mut peeked = [0u8; 64];
        loop {
            // SAFETY: the live socket belongs to `server`, `peeked` is writable
            // for its full length, and MSG_PEEK (2 on Unix targets here) leaves
            // the queued bytes in the kernel.
            let observed = unsafe {
                recv(
                    std::os::fd::AsRawFd::as_raw_fd(&server),
                    peeked.as_mut_ptr().cast(),
                    peeked.len(),
                    2,
                )
            };
            if observed > 0 {
                assert_eq!(&peeked[..observed as usize], queued);
                break;
            }
            if observed < 0 {
                let error = std::io::Error::last_os_error();
                assert!(
                    matches!(
                        error.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
                    ),
                    "{error}"
                );
            }
            assert!(
                std::time::Instant::now() < deadline,
                "loopback data was not delivered"
            );
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        // No runtime await has run since `try_read` cleared readiness. Only
        // the kernel queue now knows the bytes exist, so the direct drain must
        // remove them instead of trusting the stale Tokio readiness cache.
        discard_ready_client_bytes(&mut server).await.unwrap();
        drop(peer);
        let mut remainder = Vec::new();
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            server.read_to_end(&mut remainder),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(remainder.is_empty(), "queued bytes were not drained");
    }

    #[test]
    fn forwarded_host_value_formats_domains_ipv4_and_bracketed_ipv6() {
        assert_eq!(forwarded_host_value("example.test", 80), "example.test");
        assert_eq!(
            forwarded_host_value("example.test", 8080),
            "example.test:8080"
        );
        assert_eq!(forwarded_host_value("127.0.0.1", 80), "127.0.0.1");
        assert_eq!(forwarded_host_value("127.0.0.1", 8080), "127.0.0.1:8080");
        assert_eq!(forwarded_host_value("2001:db8::1", 80), "[2001:db8::1]");
        assert_eq!(
            forwarded_host_value("2001:db8::1", 8443),
            "[2001:db8::1]:8443"
        );
    }

    #[test]
    fn connection_options_are_normalized_deduplicated_and_bounded_to_field_names() {
        let mut options = Vec::new();
        parse_connection_options(" Keep-Alive, X-Hop\t, x-hop,, X-Second ", &mut options)
            .expect("valid comma-separated tokens");
        assert_eq!(options, ["keep-alive", "x-hop", "x-second"]);

        let mut empty = Vec::new();
        parse_connection_options("", &mut empty).expect("empty list has no options");
        assert!(empty.is_empty());

        for invalid in ["X Hop", "X@Hop", "Host", "content-length", "x-hop,\u{00e9}"] {
            let mut rejected = Vec::new();
            assert!(
                parse_connection_options(invalid, &mut rejected).is_err(),
                "{invalid:?} must be rejected"
            );
        }
    }
    #[test]
    fn authority_ports_accept_only_decimal_digits_in_u16_range() {
        for (raw, expected) in [("1", 1), ("80", 80), ("0080", 80), ("65535", 65535)] {
            assert_eq!(parse_port(raw), Some(expected), "{raw:?}");
        }
        for raw in [
            "",
            "0",
            "00000",
            "+80",
            "-80",
            " 80",
            "80 ",
            "8_0",
            "8\u{00a0}0",
            "\u{0668}\u{0660}",
            "\u{ff18}\u{ff10}",
            "65536",
            "0x50",
            "80:80",
        ] {
            assert_eq!(parse_port(raw), None, "{raw:?}");
        }
    }

    #[test]
    fn content_length_accepts_only_ascii_digits_after_http_whitespace() {
        for (raw, expected) in [
            ("Content-Length: 0", "0"),
            ("Content-Length:\t 0 \t", "0"),
            ("content-length: 000", "000"),
        ] {
            let head = format!("GET / HTTP/1.1\r\nHost: example.test\r\n{raw}\r\n\r\n");
            let request = parse_http_request(head.as_bytes()).expect("valid Content-Length field");
            assert_eq!(request.find("content-length"), Some(expected), "{raw:?}");
        }
        for raw in [
            "Content-Length:",
            "Content-Length: \t",
            "Content-Length: +0",
            "Content-Length: -0",
            "Content-Length: 0 0",
            "Content-Length: 0, 0",
            "Content-Length: 0x0",
            "Content-Length: 1e0",
            "Content-Length: \u{00a0}0",
            "Content-Length: 0\u{00a0}",
            "Content-Length: \u{2003}0",
            "Content-Length: \u{ff10}",
            "Content-Length: \u{0660}",
        ] {
            let head = format!("GET / HTTP/1.1\r\nHost: example.test\r\n{raw}\r\n\r\n");
            assert!(parse_http_request(head.as_bytes()).is_err(), "{raw:?}");
        }
    }

    #[test]
    fn te_trailer_upgrade_and_proxy_credentials_are_hop_metadata_not_framing() {
        let head = b"GET / HTTP/1.1\r\nHost: example.test\r\nTE: trailers\r\nTrailer: X-Sum\r\nUpgrade: synthetic/1\r\nProxy-Authorization: Basic synthetic\r\nProxy-Authenticate: Basic realm=synthetic\r\nX-Keep: visible\r\n\r\n";
        let request = parse_http_request(head).expect("valid metadata fields");
        assert_eq!(request.find("te"), Some("trailers"));
        assert_eq!(request.find("trailer"), Some("X-Sum"));
        assert_eq!(request.find("transfer-encoding"), None);
        for stripped in [
            "te",
            "trailer",
            "upgrade",
            "proxy-authorization",
            "proxy-authenticate",
        ] {
            assert!(request.is_hop_by_hop(stripped), "{stripped}");
        }
        assert!(!request.is_hop_by_hop("host"));
        assert!(!request.is_hop_by_hop("x-keep"));

        let framed = b"GET / HTTP/1.1\r\nHost: example.test\r\nTransfer-Encoding: chunked\r\n\r\n";
        assert_eq!(
            parse_http_request(framed)
                .unwrap()
                .find("transfer-encoding"),
            Some("chunked")
        );
    }
}
