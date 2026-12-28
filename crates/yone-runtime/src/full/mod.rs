//! Opt-in full-v2 runtime.
//!
//! The legacy Engine is unchanged. FullEngine executes strict full-v2 routes
//! from an immutable published snapshot per accepted connection:
//! DIRECT, REJECT, REJECT-DROP, and manually selected single-hop named HTTP,
//! SOCKS5, Shadowsocks, Trojan or VLESS nodes. It never falls back to DIRECT
//! for an unsupported route or transport.
mod context;
mod dns;
mod dns_control;
mod health;
mod import_apply;
mod import_review;
mod migrate;
mod session;
mod stats;
mod upstream;

pub use dns_control::FullDnsCacheSnapshot;
pub(crate) use dns_control::{
    validated_cache_invalidation_name, validated_typed_cache_invalidation,
};
pub use health::{
    FullGroupHealthSnapshot, FullHealthSnapshot, FullNodeHealthSnapshot,
    MAX_ON_DEMAND_PROBES_PER_GROUP,
};
pub use import_apply::{ImportApplyReceipt, ImportCollisionPolicy};
pub use import_review::{
    compatibility_matrix, review_config, review_import, review_input, CompatibilityMatrix,
    MatrixFeature, MatrixLimit, MatrixProtocol, ReviewCounts, ReviewDiff, ReviewDisposition,
    ReviewFeature, ReviewFinding, ReviewNode, ReviewReport, COMPATIBILITY_MATRIX_SCHEMA,
    IMPORT_REVIEW_SCHEMA,
};
pub use migrate::{migrate_legacy_config, migrate_legacy_config_with_trust_anchors};
pub use stats::{FullGroupStats, FullNodeStats, FullProtocolStats, FullStatsSnapshot};

use crate::budget::{SessionBudget, TrackedLease, DEFAULT_SESSION_LIMIT};
#[cfg(feature = "test-support")]
use crate::test_support::TrackedBarrier;
use crate::{ReloadReceipt, ResourceSnapshot, RuntimeError};
use health::{HealthRuntime, HealthScheduler};
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fmt;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use tokio::sync::oneshot;
use tokio::task::{JoinHandle, JoinSet};
use yone_core::{
    Config, GroupInput, GroupKind, GroupPlan, Network, ProfileAction, ProfileRoutePlan,
    RouteContext,
};
use yone_transport::TrustAnchors;

use context::first_context_gap;
use stats::FullStats;
use upstream::preflight_named;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FullStatus {
    /// "running" while accepting, "stopping" while shutdown drains tracked
    /// sessions, and "stopped" only after every tracked session has exited.
    pub state: String,
    /// Actual bound listener address while accepting; None when stopping or stopped.
    pub mixed_address: Option<String>,
    /// Routing snapshot generation currently published for new accepts.
    pub generation: u64,
    /// Full accounting: flattened legacy counters plus node/protocol/group.
    pub stats: FullStatsSnapshot,
}

/// Receipt for one manual group selection publication. Selection does not
/// advance the configuration generation; existing sessions retain the
/// snapshot and selection they were accepted with.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GroupSelectionReceipt {
    pub group: String,
    pub previous: Option<String>,
    pub selected: String,
    pub generation: u64,
}

struct Published {
    config: Arc<Config>,
    selections: BTreeMap<String, String>,
    generation: u64,
    /// Resolver and cache pinned together with the configuration snapshot.
    /// Built before publication and replaced atomically on reload.
    resolver: Option<Arc<yone_dns::DnsResolver>>,
    /// Live probe state for this generation (None when there are no
    /// automatic groups). Replaced atomically and never merged across
    /// generations.
    health: Option<Arc<HealthRuntime>>,
    /// Round-robin counters for manual selections and automatic groups in
    /// this generation. Dropped and recreated on each publication/run.
    load_balance: Option<Arc<LoadBalanceState>>,
}

/// Round-robin position for automatic load-balance groups, reset with each
/// run or published generation. A session consumes one position per attempt.
#[derive(Default)]
pub(crate) struct LoadBalanceState {
    counters: Mutex<BTreeMap<String, u64>>,
}

impl LoadBalanceState {
    pub(crate) fn next_index(&self, group: &str, len: usize) -> usize {
        if len == 0 {
            return 0;
        }
        let mut counters = self.counters.lock().unwrap_or_else(|e| e.into_inner());
        let counter = counters.entry(group.to_owned()).or_insert(0);
        let index = (*counter % len as u64) as usize;
        *counter = counter.wrapping_add(1);
        index
    }
}

struct RunningTask {
    run_id: u64,
    addr: SocketAddr,
    stopping: bool,
    shutdown: Option<tokio::sync::watch::Sender<bool>>,
    done_tx: tokio::sync::watch::Sender<bool>,
    done_rx: tokio::sync::watch::Receiver<bool>,
    handle: Option<JoinHandle<()>>,
    health_tx: Option<tokio::sync::mpsc::UnboundedSender<Arc<HealthRuntime>>>,
}

struct Control {
    running: Option<RunningTask>,
    next_run_id: u64,
    published: Published,
}

struct Inner {
    control: Mutex<Control>,
    gate: tokio::sync::Mutex<()>,
    stats: Arc<FullStats>,
    owners: AtomicUsize,
    /// Caller-selected certificate trust source, fixed for this engine and
    /// every clone. Configuration files cannot override it.
    trust: TrustAnchors,
    /// Optional embedding-only DNS transport injection. YAML, CLI and FFI
    /// cannot select this; None uses yone-dns's strict built-in transport.
    dns_transport: Option<Arc<dyn yone_dns::DnsTransport>>,
    /// One admission and lease counter shared by all clones of this engine.
    /// Reservations are acquired before accepting a socket; attached leases
    /// are owned by the spawned session future and released when it exits.
    sessions: SessionBudget,
    /// Test-only instrumentation installed per engine instance. It is absent
    /// from every production build and from every engine that did not ask for
    /// it, so the accept loop behaves exactly as it did before.
    #[cfg(feature = "test-support")]
    dev: Option<Arc<TrackedBarrier>>,
}

impl Inner {
    fn lock(&self) -> MutexGuard<'_, Control> {
        self.control.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn finish_run(&self, run_id: u64) {
        let mut control = self.lock();
        if control
            .running
            .as_ref()
            .is_some_and(|running| running.run_id == run_id)
        {
            if let Some(done) = control.running.take() {
                // A finished run owns no resolver/cache. The next start builds
                // a fresh resolver and cache from its published configuration.
                control.published.resolver = None;
                let _ = done.done_tx.send(true);
            }
        }
    }
}

/// A stop waiter owns only a handle to the accept/drain task. Dropping this
/// waiter (for example by cancelling an enclosing request) detaches that
/// handle without aborting the task: the task itself always aborts and drains
/// every session before publishing the stopped state.
struct StopCleanup {
    inner: Arc<Inner>,
    run_id: u64,
    handle: Option<JoinHandle<()>>,
    completed: bool,
}

impl StopCleanup {
    async fn wait(mut self) {
        if let Some(handle) = self.handle.as_mut() {
            let _ = handle.await;
        }
        self.handle = None;
        self.inner.finish_run(self.run_id);
        self.completed = true;
    }
}

impl Drop for StopCleanup {
    fn drop(&mut self) {
        // Dropping a JoinHandle detaches the task without cancelling it.
        // The owning task keeps the listener shutdown sender already notified,
        // aborts and awaits every tracked session, then calls finish_run. No
        // executor context or detached reaper is needed here, so cancellation
        // can never publish stopped early or strand the run in stopping.
        debug_assert!(!self.completed || self.handle.is_none());
    }
}

/// Clonable full-v2 engine handle. Clones share lifecycle and accounting.
/// Dropping the final handle non-blockingly requests accept-loop shutdown;
/// explicit asynchronous stop waits for cancellation and cleanup.
pub struct FullEngine {
    inner: Arc<Inner>,
}

impl Clone for FullEngine {
    fn clone(&self) -> Self {
        self.inner.owners.fetch_add(1, Ordering::Relaxed);
        Self {
            inner: self.inner.clone(),
        }
    }
}

impl Drop for FullEngine {
    fn drop(&mut self) {
        if self.inner.owners.fetch_sub(1, Ordering::AcqRel) != 1 {
            return;
        }
        let control = self.inner.lock();
        if let Some(running) = control.running.as_ref() {
            if let Some(shutdown) = running.shutdown.as_ref() {
                let _ = shutdown.send(true);
            }
        }
    }
}

impl fmt::Debug for FullEngine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let status = self.status();
        f.debug_struct("FullEngine")
            .field("state", &status.state)
            .field("generation", &status.generation)
            .finish_non_exhaustive()
    }
}

fn validate_runtime_config(config: &Config) -> Result<(), RuntimeError> {
    if !config.is_full_v2() {
        return Err(RuntimeError::new(
            "FULL_PROFILE_REQUIRED",
            "FullEngine requires a configuration with yone-profile: full-v2",
        ));
    }
    let Some(profile) = config.profile() else {
        return Err(RuntimeError::new(
            "FULL_PROFILE_REQUIRED",
            "FullEngine requires a configuration with yone-profile: full-v2",
        ));
    };
    if !profile.bind_address().is_loopback() || profile.allow_lan() {
        return Err(RuntimeError::new(
            "UNSUPPORTED_PROFILE_FEATURE",
            "the mixed inbound accepts only loopback bind addresses with allow-lan disabled",
        ));
    }
    if !profile.rule_providers().is_empty() || !profile.proxy_providers().is_empty() {
        return Err(RuntimeError::new(
            "UNSUPPORTED_PROFILE_FEATURE",
            "rule-providers and proxy-providers are configuration models only in this runtime",
        ));
    }
    if profile.tun().enable || !profile.listeners().is_empty() {
        return Err(RuntimeError::new(
            "UNSUPPORTED_PROFILE_FEATURE",
            "TUN and extra inbound listeners are not executable in this runtime",
        ));
    }
    Ok(())
}

fn validate_selection(
    config: &Config,
    group: &str,
    member: &str,
    trust: &TrustAnchors,
) -> Result<(), RuntimeError> {
    let Some(configured) = config.proxy_group(group) else {
        return Err(RuntimeError::new(
            "GROUP_NOT_FOUND",
            "proxy group is not configured",
        ));
    };
    if configured.kind() != GroupKind::Select {
        return Err(RuntimeError::new(
            "GROUP_KIND_UNSUPPORTED",
            "only select groups support manual runtime selection",
        ));
    }
    if !configured
        .proxies()
        .iter()
        .any(|candidate| candidate == member)
    {
        return Err(RuntimeError::new(
            "UNKNOWN_GROUP_MEMBER",
            "selected member is not declared by this select group",
        ));
    }
    let Some(node) = config.proxy_node(member) else {
        return Err(RuntimeError::new(
            "GROUP_NESTING_UNSUPPORTED",
            "nested groups are not executable by this runtime; select a direct node",
        ));
    };
    if !node.is_executable() {
        return Err(RuntimeError::new(
            "UNSUPPORTED_OUTBOUND_TYPE",
            "selected node protocol is not executable by this runtime",
        ));
    }
    preflight_named(node, trust).map_err(|error| {
        RuntimeError::new(
            error.code(),
            "selected node transport or credentials are not executable by this runtime",
        )
    })
}

impl FullEngine {
    /// Create a stopped engine over a configuration candidate. Validation is
    /// performed by start (and candidates by reload_config), so legacy
    /// configs are rejected explicitly rather than silently treated as full.
    /// TLS verification defaults to the bundled Mozilla roots.
    pub fn new(config: Config) -> Self {
        Self::with_trust_anchors(config, TrustAnchors::Webpki)
    }

    /// Create a stopped engine with an explicit certificate trust source for
    /// all TLS upstreams (HTTP, SOCKS5, Trojan and VLESS). Verification and
    /// hostname checks remain mandatory. This is an embedding API: YAML
    /// configuration, CLI and FFI cannot select trust anchors.
    pub fn with_trust_anchors(config: Config, trust: TrustAnchors) -> Self {
        Self::with_dns_transport(config, trust, None)
    }

    /// Create a stopped engine with an explicit DNS transport for the
    /// built-in resolver. This is an embedding API only: YAML, CLI and FFI
    /// cannot inject a transport. None uses strict WebPKI DoT/DoH from
    /// yone-dns; a supplied transport is used verbatim by yone-dns for every
    /// lookup. The target is still parsed, validated and mapped from the
    /// published YAML configuration; a disabled DNS section ignores the
    /// supplied transport. Reload and restart rebuild the resolver and cache
    /// from the new snapshot without replacing this transport.
    pub fn with_dns_transport(
        config: Config,
        trust: TrustAnchors,
        dns_transport: Option<Arc<dyn yone_dns::DnsTransport>>,
    ) -> Self {
        Self::with_runtime_state(config, trust, dns_transport, BTreeMap::new())
    }

    /// Set this engine's maximum concurrently attached sessions (default
    /// 1024). Only the stream accepted for an attached lease consumes a slot;
    /// queued listeners and completed handlers do not. Stop cancels both the
    /// reservation wait and every attached session, then waits for each lease
    /// to be returned. Call before cloning or starting the engine.
    ///
    /// # Panics
    /// Panics when `limit` is zero or when called on an already shared clone.
    pub fn with_session_limit(mut self, limit: usize) -> Self {
        assert!(limit > 0, "session limit must be positive");
        let inner = Arc::get_mut(&mut self.inner)
            .expect("with_session_limit must be called before cloning the engine");
        inner.sessions = SessionBudget::new(limit);
        self
    }

    /// Test-only instrumentation: install a per-instance barrier that parks a
    /// session task after its handler ended and its session lease was
    /// released, but before the task returns to the accept loop. The engine's
    /// tracked collection then holds a task that is no longer an active
    /// session, which is the state a bounded admission claim must survive.
    ///
    /// This method exists only in builds that enable the "test-support" cargo
    /// feature; no production build contains it. The barrier belongs to this
    /// engine instance alone: it never affects another engine, and an engine
    /// without a barrier is unchanged. Call it before cloning or starting the
    /// engine.
    ///
    /// # Panics
    /// Panics when called on an already shared clone.
    #[cfg(feature = "test-support")]
    pub fn with_tracked_barrier(mut self, barrier: TrackedBarrier) -> Self {
        let inner = Arc::get_mut(&mut self.inner)
            .expect("with_tracked_barrier must be called before cloning the engine");
        inner.dev = Some(Arc::new(barrier));
        self
    }

    fn with_trust_anchors_and_selections(
        config: Config,
        trust: TrustAnchors,
        selections: BTreeMap<String, String>,
    ) -> Self {
        Self::with_runtime_state(config, trust, None, selections)
    }

    fn with_runtime_state(
        config: Config,
        trust: TrustAnchors,
        dns_transport: Option<Arc<dyn yone_dns::DnsTransport>>,
        selections: BTreeMap<String, String>,
    ) -> Self {
        Self {
            inner: Arc::new(Inner {
                control: Mutex::new(Control {
                    running: None,
                    next_run_id: 0,
                    published: Published {
                        config: Arc::new(config),
                        selections,
                        generation: 1,
                        resolver: None,
                        health: None,
                        load_balance: None,
                    },
                }),
                gate: tokio::sync::Mutex::new(()),
                stats: Arc::new(FullStats::default()),
                owners: AtomicUsize::new(1),
                trust,
                dns_transport,
                sessions: SessionBudget::new(DEFAULT_SESSION_LIMIT),
                #[cfg(feature = "test-support")]
                dev: None,
            }),
        }
    }

    /// Published routing configuration generation. Starts at 1 and advances
    /// only on a successful reload.
    pub fn config_generation(&self) -> u64 {
        self.inner.lock().published.generation
    }

    pub fn stats(&self) -> FullStatsSnapshot {
        self.inner.stats.snapshot()
    }

    /// Live admission counters for this engine: configured limit, attached
    /// sessions, peak, waiters and returned/acquired lease totals.
    pub fn resources(&self) -> ResourceSnapshot {
        self.inner.sessions.snapshot()
    }

    /// Development instrumentation for the engine-owned tracked collection:
    /// configured limit, currently inserted-and-not-yet-reaped sessions, peak,
    /// waiters and inserted/reaped totals.
    pub fn tracked(&self) -> crate::TrackedSnapshot {
        self.inner.sessions.tracked()
    }

    /// Read-only, desensitized health observations for automatic groups of
    /// the current generation. Contains no health URL, headers or credentials.
    /// Never starts a probe. Unprobed nodes are reported dead.
    pub fn health(&self) -> FullHealthSnapshot {
        let control = self.inner.lock();
        match control.published.health.as_ref() {
            Some(health) => health.snapshot(),
            None => FullHealthSnapshot {
                generation: control.published.generation,
                groups: BTreeMap::new(),
            },
        }
    }

    /// Explicitly request one immediate probe round for one automatic group
    /// of the running published generation. The returned snapshot is from the
    /// single owning group task after a committed round; concurrent requests
    /// are coalesced with an in-flight or newly started round and never run
    /// overlapping probes for that group. The wait holds no engine lock.
    /// At most 16 requests are outstanding per group, including a request
    /// that woke the current round; callers release their slot on completion,
    /// cancellation or losing the generation. An accepted wakeup runs now and
    /// measures the next scheduled wait from that round's commit.
    /// Stopped engines, unknown or non-automatic groups and a full per-group
    /// queue are rejected without resetting the periodic schedule. Calls made
    /// just before reload or stop may fail with `GROUP_HEALTH_UNAVAILABLE`
    /// when that generation is cancelled before committing. A committed round
    /// containing failed probes is still a successful refresh with those
    /// failures represented in the snapshot. Rust embedders can call this
    /// operation directly and FFI hosts through `runtime.probe_group_now`.
    /// It is not exposed through YAML, CLI or loopback control.
    pub async fn probe_group_now(
        &self,
        group: &str,
    ) -> Result<FullGroupHealthSnapshot, RuntimeError> {
        let runtime = {
            let control = self.inner.lock();
            control.published.health.clone()
        };
        let Some(runtime) = runtime else {
            return Err(health::probe_generation_unavailable());
        };
        runtime.probe_group_now(group).await
    }

    pub fn status(&self) -> FullStatus {
        let control = self.inner.lock();
        let (state, mixed_address) = match control.running.as_ref() {
            Some(running) if !running.stopping => {
                ("running".to_owned(), Some(running.addr.to_string()))
            }
            Some(_) => ("stopping".to_owned(), None),
            None => ("stopped".to_owned(), None),
        };
        FullStatus {
            state,
            mixed_address,
            generation: control.published.generation,
            stats: self.inner.stats.snapshot(),
        }
    }

    /// Currently pinned manual selections, keyed by group name.
    pub fn group_selections(&self) -> BTreeMap<String, String> {
        self.inner.lock().published.selections.clone()
    }

    /// Manual selection currently effective for a group, if explicitly set.
    pub fn group_selection(&self, group: &str) -> Option<String> {
        self.inner.lock().published.selections.get(group).cloned()
    }

    /// Atomically switch a select group to one directly declared executable
    /// node. The candidate is validated before a single map insertion; on
    /// any error selections and generation stay unchanged. Already accepted
    /// sessions continue with their pinned old selection.
    pub fn set_group_selection(
        &self,
        group: &str,
        member: &str,
    ) -> Result<GroupSelectionReceipt, RuntimeError> {
        let mut control = self.inner.lock();
        validate_selection(&control.published.config, group, member, &self.inner.trust)?;
        let previous = control.published.selections.get(group).cloned();
        control
            .published
            .selections
            .insert(group.to_owned(), member.to_owned());
        Ok(GroupSelectionReceipt {
            group: group.to_owned(),
            previous,
            selected: member.to_owned(),
            generation: control.published.generation,
        })
    }

    /// Bind the loopback mixed listener and begin accepting. Idempotent while
    /// running. Concurrent start/stop are serialized; a cancelled stop is
    /// reaped in the background and a subsequent start waits for it.
    pub async fn start(&self) -> Result<FullStatus, RuntimeError> {
        let _gate = self.inner.gate.lock().await;
        loop {
            let pending = {
                let control = self.inner.lock();
                match control.running.as_ref() {
                    Some(running) if !running.stopping => {
                        // Never re-enter status() (which locks control) while
                        // the guard is held by this same thread.
                        drop(control);
                        return Ok(self.status());
                    }
                    Some(running) => Some(running.done_rx.clone()),
                    None => None,
                }
            };
            let Some(mut done) = pending else {
                break;
            };
            let _ = done.wait_for(|finished| *finished).await;
        }
        let (config, generation) = {
            let control = self.inner.lock();
            (
                control.published.config.clone(),
                control.published.generation,
            )
        };
        validate_runtime_config(&config)?;
        let resolver = dns::build_dns_runtime(&config, self.inner.dns_transport.clone())?;
        let initial_health = HealthRuntime::prepare(&config, &self.inner.trust, generation)?;
        let published_health = initial_health.clone();
        let requested = SocketAddr::new(config.bind_address(), config.mixed_port());
        let listener = tokio::net::TcpListener::bind(requested)
            .await
            .map_err(|error| {
                RuntimeError::new(
                    "BIND_FAILED",
                    format!(
                        "cannot bind configured loopback mixed listener: {:?}",
                        error.kind()
                    ),
                )
            })?;
        let addr = listener.local_addr().map_err(|error| {
            RuntimeError::new(
                "BIND_FAILED",
                format!(
                    "cannot read bound mixed listener address: {:?}",
                    error.kind()
                ),
            )
        })?;
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let (done_tx, done_rx) = tokio::sync::watch::channel(false);
        let (armed_tx, armed_rx) = oneshot::channel::<()>();
        let (health_tx, health_rx) = tokio::sync::mpsc::unbounded_channel::<Arc<HealthRuntime>>();
        let run_id = {
            let mut control = self.inner.lock();
            let id = control.next_run_id;
            control.next_run_id = control.next_run_id.wrapping_add(1);
            id
        };
        {
            // start holds the lifecycle gate and has observed no running task;
            // publish the freshly built resolver for the accept loop before
            // arming it. If startup fails below, finish_run clears it.
            let mut control = self.inner.lock();
            control.published.resolver = resolver;
        }
        let task_inner = self.inner.clone();
        let scheduler_shutdown = shutdown_rx.clone();
        let scheduler_trust = self.inner.trust.clone();
        let handle = tokio::spawn(async move {
            if armed_rx.await.is_err() {
                return;
            }
            let health_handle = tokio::spawn(
                HealthScheduler::new(
                    initial_health,
                    scheduler_trust,
                    health_rx,
                    scheduler_shutdown,
                )
                .run(),
            );
            accept_loop(
                listener,
                shutdown_rx,
                task_inner.clone(),
                task_inner.sessions.clone(),
            )
            .await;
            let _ = health_handle.await;
            task_inner.finish_run(run_id);
        });
        let armed = {
            let mut control = self.inner.lock();
            control.published.health = Some(published_health);
            control.published.load_balance = Some(Arc::new(LoadBalanceState::default()));
            control.running = Some(RunningTask {
                run_id,
                addr,
                stopping: false,
                shutdown: Some(shutdown_tx),
                done_tx,
                done_rx,
                handle: Some(handle),
                health_tx: Some(health_tx),
            });
            armed_tx.send(()).is_ok()
        };
        if !armed {
            self.inner.finish_run(run_id);
            return Err(RuntimeError::new(
                "START_FAILED",
                "accept loop ended before startup completed",
            ));
        }
        Ok(self.status())
    }

    /// Stop accepting, abort all in-flight sessions, reap their tasks so
    /// every accepted session is accounted as cancelled or terminal, and wait
    /// until the listener is released. Safe to call concurrently/repeatedly.
    pub async fn stop(&self) -> FullStatus {
        let _gate = self.inner.gate.lock().await;
        loop {
            enum Action {
                Stop {
                    run_id: u64,
                    shutdown: Option<tokio::sync::watch::Sender<bool>>,
                    handle: Option<JoinHandle<()>>,
                },
                Wait(tokio::sync::watch::Receiver<bool>),
            }
            let action = {
                let mut control = self.inner.lock();
                match control.running.as_mut() {
                    None => {
                        // status() takes the control mutex; release ours first.
                        drop(control);
                        return self.status();
                    }
                    Some(running) if !running.stopping => {
                        running.stopping = true;
                        Action::Stop {
                            run_id: running.run_id,
                            shutdown: running.shutdown.take(),
                            handle: running.handle.take(),
                        }
                    }
                    Some(running) => Action::Wait(running.done_rx.clone()),
                }
            };
            match action {
                Action::Stop {
                    run_id,
                    shutdown,
                    handle,
                } => {
                    if let Some(shutdown) = shutdown {
                        let _ = shutdown.send(true);
                    }
                    if let Some(handle) = handle {
                        StopCleanup {
                            inner: self.inner.clone(),
                            run_id,
                            handle: Some(handle),
                            completed: false,
                        }
                        .wait()
                        .await;
                    } else {
                        // Only a task that already finished can lack a handle.
                        // It published its completion itself after draining.
                    }
                }
                Action::Wait(mut done) => {
                    let _ = done.wait_for(|finished| *finished).await;
                }
            }
        }
    }

    /// Side-effect-free explanation of how the currently published snapshot
    /// routes one TCP destination on the loopback mixed inbound. Takes only a
    /// momentary locked clone; performs no DNS, socket I/O, health probes or
    /// logging. The mixed listener admits two concrete session protocols,
    /// HTTP and SOCKS5, so both candidate contexts are evaluated. If they
    /// produce the same decision, plan and executability, that common result
    /// is returned with `inbound: "http|socks5"` and
    /// `inbound_candidates: ["http", "socks5"]`; it never claims the session
    /// context was literally "mixed". If IN-TYPE (or any consequence of it)
    /// makes the outcomes differ, result fields are withheld and an explicit
    /// ROUTE_CONTEXT_UNAVAILABLE explanation with `unavailable_fields:
    /// ["inbound"]` is returned instead. Other absent facts such as source
    /// address/port, username, uid,
    /// process and resolved_ips are intentionally absent. Core evaluation
    /// errors (invalid host/port, no matching rule) are returned as structured
    /// RouteError values. A rule that needs absent facts, automatic/relay or
    /// nested groups, unsupported protocols and unsupported transport options
    /// return Ok with executable=false and a stable reason code.
    ///
    /// When outbound DNS is enabled, this method still performs no DNS I/O
    /// and never fabricates resolved_ips. A rule needing them therefore
    /// remains ROUTE_CONTEXT_UNAVAILABLE here. A direct plan for a domain
    /// describes the supported routing plan, not a successful lookup or dial;
    /// actual sessions resolve through the pinned yone-dns snapshot first and
    /// fail closed if resolution fails.
    pub fn explain(
        &self,
        host: &str,
        port: u16,
    ) -> Result<serde_json::Value, yone_core::RouteError> {
        let (config, selections, generation, health) = {
            let control = self.inner.lock();
            (
                control.published.config.clone(),
                control.published.selections.clone(),
                control.published.generation,
                control.published.health.clone(),
            )
        };
        let trust = &self.inner.trust;
        let http = explain_candidate(
            &config,
            &selections,
            generation,
            host,
            port,
            "http",
            trust,
            health.as_deref(),
        );
        let socks5 = explain_candidate(
            &config,
            &selections,
            generation,
            host,
            port,
            "socks5",
            trust,
            health.as_deref(),
        );
        match (http, socks5) {
            (Ok(mut http), Ok(socks5)) => {
                let mut comparable_http = http.clone();
                let mut comparable_socks5 = socks5.clone();
                for candidate in [&mut comparable_http, &mut comparable_socks5] {
                    candidate
                        .as_object_mut()
                        .expect("structured explanation")
                        .remove("inbound");
                }
                if comparable_http == comparable_socks5 {
                    http["inbound"] = json!("http|socks5");
                    http["inbound_candidates"] = json!(["http", "socks5"]);
                    Ok(http)
                } else {
                    Ok(unavailable_inbound(generation, &http))
                }
            }
            // A plan can fail on one protocol and succeed on the other even
            // for otherwise valid input. Inbound determines the outcome.
            (Ok(explanation), Err(_)) | (Err(_), Ok(explanation)) => {
                Ok(unavailable_inbound(generation, &explanation))
            }
            // Context validation and no-match errors are inbound-independent.
            (Err(error), Err(_)) => Err(error),
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn explain_candidate(
    config: &Config,
    selections: &BTreeMap<String, String>,
    generation: u64,
    host: &str,
    port: u16,
    inbound: &str,
    trust: &TrustAnchors,
    health: Option<&HealthRuntime>,
) -> Result<serde_json::Value, yone_core::RouteError> {
    let ctx = RouteContext::new(host, port)
        .with_network(Network::Tcp)
        .with_inbound(inbound);
    let decision = config.decide_context(&ctx)?;
    let mut out = json!({
        "generation": generation,
        "host": decision.host,
        "port": decision.port,
        "network": "tcp",
        "inbound": inbound,
        "action": decision.action.as_str(),
        "target": decision.target,
        "rule_index": decision.rule_index,
        "passed_rules": decision.passed_rules,
        "executable": false,
        "reason": Value::Null,
        "message": Value::Null,
        "plan": Value::Null,
        "group": Value::Null,
        "group_kind": Value::Null,
        "selection": Value::Null,
        "node": Value::Null,
        "protocol": Value::Null,
    });

    if let Some((rule_index, fields)) = first_context_gap(config, &ctx, &decision.host) {
        out["message"] = json!(format!(
            "rule {rule_index} depends on unavailable route context: {}",
            fields.join(", ")
        ));
        out["context_rule_index"] = json!(rule_index);
        out["unavailable_fields"] = json!(fields);
        return Ok(finish_explanation(out, "ROUTE_CONTEXT_UNAVAILABLE"));
    }
    if decision.action == ProfileAction::Pass {
        return Ok(finish_explanation(out, "PROFILE_ACTION_PASS_UNSUPPORTED"));
    }
    if decision.action == ProfileAction::NamedProxy {
        if let Some(group) = config.proxy_group(&decision.target) {
            out["group"] = json!(group.name());
            out["group_kind"] = json!(group.kind().as_str());
            if group.kind() != GroupKind::Select && !group.kind().is_automatic() {
                out["plan"] = json!({
                    "kind": "group",
                    "group": group.name(),
                    "group_kind": group.kind().as_str(),
                    "dial_upstream": false,
                });
                return Ok(finish_explanation(out, "GROUP_KIND_UNSUPPORTED"));
            }
        }
    }
    let mut observed = if decision.action == ProfileAction::NamedProxy {
        health
            .map(|runtime| runtime.group_input(&decision.target))
            .unwrap_or_default()
    } else {
        GroupInput::new()
    };
    observed.selections = selections.clone();
    let plan = match config.resolve_context_plan(&ctx, &decision, &observed) {
        Ok(plan) => plan,
        Err(error) => {
            out["plan"] = json!({"kind": "unavailable", "dial_upstream": false});
            out["message"] = json!(error.message);
            out["reason"] = json!(error.code);
            return Ok(out);
        }
    };
    match plan {
        ProfileRoutePlan::Direct => {
            out["plan"] = json!({"kind": "direct", "dial_upstream": true});
            out["executable"] = json!(true);
            Ok(out)
        }
        ProfileRoutePlan::Reject => {
            out["plan"] = json!({"kind": "reject", "drops": false, "dial_upstream": false});
            out["executable"] = json!(true);
            Ok(out)
        }
        ProfileRoutePlan::RejectDrop => {
            out["plan"] = json!({"kind": "reject_drop", "drops": true, "dial_upstream": false});
            out["executable"] = json!(true);
            Ok(out)
        }
        ProfileRoutePlan::NamedProxy(node) => {
            out["node"] = json!(node.name());
            out["protocol"] = json!(node.kind());
            out["plan"] = json!({
                "kind": "named_proxy",
                "node": node.name(),
                "protocol": node.kind(),
                "dial_upstream": true,
            });
            if !node.is_executable() {
                return Ok(finish_explanation(out, "UNSUPPORTED_OUTBOUND_TYPE"));
            }
            match preflight_named(&node, trust) {
                Ok(()) => {
                    out["executable"] = json!(true);
                    Ok(out)
                }
                Err(error) => Ok(finish_explanation(out, error.code())),
            }
        }
        ProfileRoutePlan::Group(group_plan) => {
            explain_group(out, config, &observed, &group_plan, trust)
        }
    }
}

fn unavailable_inbound(generation: u64, known: &Value) -> Value {
    let mut out = json!({
        "generation": generation,
        "host": known["host"],
        "port": known["port"],
        "network": "tcp",
        "inbound": "http|socks5",
        "inbound_candidates": ["http", "socks5"],
        "action": Value::Null,
        "target": Value::Null,
        "rule_index": Value::Null,
        "passed_rules": Value::Null,
        "executable": false,
        "reason": Value::Null,
        "message": "the HTTP and SOCKS5 mixed-listener contexts produce different route decisions; IN-TYPE facts are not available to this two-argument explanation",
        "plan": Value::Null,
        "group": Value::Null,
        "group_kind": Value::Null,
        "selection": Value::Null,
        "node": Value::Null,
        "protocol": Value::Null,
        "unavailable_fields": ["inbound"],
    });
    out = finish_explanation(out, "ROUTE_CONTEXT_UNAVAILABLE");
    out
}

impl FullEngine {
    /// Atomically parse, validate and publish a complete replacement config.
    /// Existing sessions keep their pinned snapshot and selections. Bind
    /// address, mixed port and log level are immutable while running. Stale
    /// manual selections are pruned only if the candidate remains valid.
    /// Every error leaves published routing, generation, listener and stats
    /// unchanged. No await or fallible operation occurs after publication.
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
        if !candidate.is_full_v2() {
            return Err(RuntimeError::new(
                "RELOAD_INVALID_CONFIG",
                "candidate configuration rejected: FULL_PROFILE_REQUIRED",
            ));
        }
        let mut control = self.inner.lock();
        let health_tx = match control.running.as_ref() {
            None => {
                return Err(RuntimeError::new(
                    "RELOAD_NOT_RUNNING",
                    "configuration reload requires a running engine",
                ))
            }
            Some(running) if running.stopping => {
                return Err(RuntimeError::new(
                    "RELOAD_STOPPING",
                    "engine stop has begun; candidate was not published",
                ))
            }
            Some(running) => running.health_tx.clone().ok_or_else(|| {
                RuntimeError::new(
                    "RELOAD_NOT_RUNNING",
                    "configuration reload requires an active health runtime",
                )
            })?,
        };
        let current = control.published.config.clone();
        if candidate.bind_address() != current.bind_address()
            || candidate.mixed_port() != current.mixed_port()
            || candidate.log_level() != current.log_level()
        {
            return Err(RuntimeError::new(
                "RELOAD_IMMUTABLE_FIELD",
                "bind-address, mixed-port and log-level cannot change while running",
            ));
        }
        validate_runtime_config(&candidate).map_err(|error| {
            RuntimeError::new(
                "RELOAD_INVALID_CONFIG",
                format!("candidate configuration rejected: {}", error.code),
            )
        })?;
        let resolver = dns::build_dns_runtime(&candidate, self.inner.dns_transport.clone())
            .map_err(|error| {
                RuntimeError::new(
                    "RELOAD_INVALID_CONFIG",
                    format!("candidate configuration rejected: {}", error.code),
                )
            })?;
        let previous_generation = control.published.generation;
        let generation = previous_generation.checked_add(1).ok_or_else(|| {
            RuntimeError::new(
                "RELOAD_GENERATION_EXHAUSTED",
                "configuration generation cannot advance; previous snapshot retained",
            )
        })?;
        // Validate and prepare the complete candidate health runtime before
        // any publication. Failure leaves the old snapshot and probes intact.
        let next_health = HealthRuntime::prepare(&candidate, &self.inner.trust, generation)
            .map_err(|error| {
                RuntimeError::new(
                    "RELOAD_INVALID_CONFIG",
                    format!(
                        "candidate configuration rejected: {}: {}",
                        error.code, error.message
                    ),
                )
            })?;
        let next_load_balance = Arc::new(LoadBalanceState::default());
        let selections = control
            .published
            .selections
            .iter()
            .filter(|(group, member)| {
                validate_selection(&candidate, group, member, &self.inner.trust).is_ok()
            })
            .map(|(group, member)| (group.clone(), member.clone()))
            .collect();
        if health_tx.send(next_health.clone()).is_err() {
            return Err(RuntimeError::new(
                "RELOAD_NOT_RUNNING",
                "health scheduler is no longer active; candidate was not published",
            ));
        }
        // New accepts/sessions immediately pin the new generation. The old
        // generation is cancelled and its probes drain in the scheduler.
        if let Some(old_health) = control.published.health.take() {
            old_health.cancel();
        }
        control.published = Published {
            config: Arc::new(candidate),
            selections,
            generation,
            resolver,
            health: Some(next_health),
            load_balance: Some(next_load_balance),
        };
        Ok(ReloadReceipt {
            previous_generation,
            generation,
        })
    }
}

fn finish_explanation(mut out: Value, reason: &str) -> Value {
    out["reason"] = json!(reason);
    out["executable"] = json!(false);
    if out["message"].is_null() {
        let message = match reason {
            "ROUTE_CONTEXT_UNAVAILABLE" =>
                "a matching rule depends on route facts that cannot be established for this request",
            "PROFILE_ACTION_PASS_UNSUPPORTED" =>
                "a terminal PASS decision has no executable outbound",
            "GROUP_KIND_UNSUPPORTED" =>
                "only select and flat health-tested automatic groups are executable; relay and chained plans are refused",
            "GROUP_NESTING_UNSUPPORTED" =>
                "nested group selection is not executable by this runtime",
            "GROUP_PLAN_UNSUPPORTED" =>
                "the resolved group plan does not select one directly declared member",
            "UNSUPPORTED_OUTBOUND_TYPE" =>
                "the selected outbound protocol is not executable by this runtime",
            _ => "the resolved named outbound is not executable by this runtime",
        };
        out["message"] = json!(message);
    }
    out
}

fn explain_group(
    mut out: Value,
    config: &Config,
    input: &GroupInput,
    plan: &GroupPlan,
    trust: &TrustAnchors,
) -> Result<Value, yone_core::RouteError> {
    let group_name = plan.group.clone();
    let configured = config.proxy_group(&group_name);
    let explicit_selection = input.selections.get(&group_name).cloned();
    let chosen = explicit_selection
        .clone()
        .or_else(|| configured.and_then(|group| group.proxies().first().cloned()));
    let planned_node = plan.selected().map(|node| node.name().to_owned());
    let nodes: Vec<&str> = plan.nodes.iter().map(|node| node.name()).collect();
    out["group"] = json!(group_name);
    out["group_kind"] = json!(plan.kind.as_str());
    out["selection"] = chosen.as_ref().map(|s| json!(s)).unwrap_or(Value::Null);
    out["plan"] = json!({
        "kind": "group",
        "group": group_name,
        "group_kind": plan.kind.as_str(),
        "nodes": nodes,
        "planned_node": planned_node,
        "dial_upstream": false,
    });
    if plan.kind != GroupKind::Select && !plan.kind.is_automatic() {
        return Ok(finish_explanation(out, "GROUP_KIND_UNSUPPORTED"));
    }
    if plan.kind.is_automatic() {
        return explain_automatic_group(out, config, plan, trust);
    }
    let Some(chosen) = chosen.as_deref() else {
        return Ok(finish_explanation(out, "GROUP_NESTING_UNSUPPORTED"));
    };
    let Some(node) = config.proxy_node(chosen) else {
        return Ok(finish_explanation(out, "GROUP_NESTING_UNSUPPORTED"));
    };
    out["node"] = json!(node.name());
    out["protocol"] = json!(node.kind());
    let Some(planned) = plan.selected() else {
        return Ok(finish_explanation(out, "GROUP_PLAN_UNSUPPORTED"));
    };
    if plan.nodes.len() != 1 || planned.name() != node.name() {
        return Ok(finish_explanation(out, "GROUP_PLAN_UNSUPPORTED"));
    }
    out["plan"]["planned_node"] = json!(node.name());
    out["plan"]["dial_upstream"] = json!(true);
    if !node.is_executable() {
        return Ok(finish_explanation(out, "UNSUPPORTED_OUTBOUND_TYPE"));
    }
    match preflight_named(node, trust) {
        Ok(()) => {
            out["executable"] = json!(true);
            Ok(out)
        }
        Err(error) => Ok(finish_explanation(out, error.code())),
    }
}

/// Explain a core automatic plan using only already-observed health. This
/// performs no probe and never consumes a load-balance round-robin position.
fn explain_automatic_group(
    mut out: Value,
    config: &Config,
    plan: &GroupPlan,
    trust: &TrustAnchors,
) -> Result<Value, yone_core::RouteError> {
    out["selection"] = Value::Null;
    let mut planned_nodes = Vec::new();
    let mut first: Option<(String, &'static str)> = None;
    for planned in &plan.nodes {
        let Some(node) = config.proxy_node(planned.name()) else {
            return Ok(finish_explanation(out, "GROUP_NESTING_UNSUPPORTED"));
        };
        if !node.is_executable() {
            return Ok(finish_explanation(out, "UNSUPPORTED_OUTBOUND_TYPE"));
        }
        if let Err(error) = preflight_named(node, trust) {
            return Ok(finish_explanation(out, error.code()));
        }
        planned_nodes.push(node.name().to_owned());
        if first.is_none() {
            first = Some((node.name().to_owned(), node.kind()));
        }
    }
    if planned_nodes.is_empty() {
        return Ok(finish_explanation(out, "GROUP_PLAN_UNSUPPORTED"));
    }
    let single = planned_nodes.len() == 1;
    out["plan"] = json!({
        "kind": "group",
        "group": plan.group,
        "group_kind": plan.kind.as_str(),
        "nodes": planned_nodes,
        "planned_node": if single { first.as_ref().map(|(name, _)| json!(name)).unwrap_or(Value::Null) } else { Value::Null },
        "dial_upstream": true,
    });
    if let Some((name, protocol)) = first {
        out["node"] = if single { json!(name) } else { Value::Null };
        out["protocol"] = if single { json!(protocol) } else { Value::Null };
    }
    out["executable"] = json!(true);
    Ok(out)
}

async fn accept_loop(
    listener: tokio::net::TcpListener,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
    inner: Arc<Inner>,
    budget: SessionBudget,
) {
    // The accept task owns its session set. Each permit is reserved before
    // accepting a stream, and each lease is owned by its session future.
    let mut sessions: JoinSet<()> = JoinSet::new();
    // One gate lease per session inserted into `sessions` and not yet reaped.
    // A session future can drop its session lease long before the accept task
    // reaps it, so this second lifetime is bounded separately.
    let mut tracked: Vec<TrackedLease> = Vec::new();
    loop {
        // Do not accept without capacity (which would strand an accepted
        // socket outside accounting). Reap finished handlers while waiting for
        // either capacity or shutdown so retired handles stay bounded.
        let slot = loop {
            tokio::select! {
                biased;
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        break None;
                    }
                }
                completed = sessions.join_next(), if !sessions.is_empty() => {
                    reap_tracked(completed, &mut tracked);
                    #[cfg(feature = "test-support")]
                    observe_tracked_set_len(&inner, sessions.len());
                }
                slot = budget.reserve() => break Some(slot),
            }
        };
        let Some(slot) = slot else { break };
        // Wait for tracked capacity too, still reaping: a session that has
        // already released its lease keeps occupying the tracked collection
        // until it is reaped here.
        let tracked_slot = loop {
            tokio::select! {
                biased;
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        break None;
                    }
                }
                completed = sessions.join_next(), if !sessions.is_empty() => {
                    reap_tracked(completed, &mut tracked);
                    #[cfg(feature = "test-support")]
                    observe_tracked_set_len(&inner, sessions.len());
                }
                tracked_slot = budget.reserve_tracked() => break Some(tracked_slot),
            }
        };
        let Some(tracked_slot) = tracked_slot else {
            break;
        };
        // Pin the permit alongside the accept: if shutdown arrives while a
        // client is connected but has not sent a first byte yet, drop both.
        let accepted = {
            let accept = listener.accept();
            tokio::pin!(accept);
            loop {
                tokio::select! {
                    biased;
                    changed = shutdown.changed() => {
                        if changed.is_err() || *shutdown.borrow() {
                            break None;
                        }
                    }
                    completed = sessions.join_next(), if !sessions.is_empty() => {
                        reap_tracked(completed, &mut tracked);
                        #[cfg(feature = "test-support")]
                        observe_tracked_set_len(&inner, sessions.len());
                    }
                    accepted = &mut accept => break Some(accepted),
                }
            }
        };
        let Some(accepted) = accepted else { break };
        match accepted {
            Ok((stream, peer)) => {
                // Pin current immutable published config and manual
                // selections at accept. Old sessions keep their Arc
                // and map across any later reload or selection switch.
                let (config, selections, resolver, health, load_balance) = {
                    let control = inner.lock();
                    (
                        control.published.config.clone(),
                        control.published.selections.clone(),
                        control.published.resolver.clone(),
                        control.published.health.clone(),
                        control.published.load_balance.clone(),
                    )
                };
                let trust = inner.trust.clone();
                let stats = inner.stats.clone();
                let lease = slot.attach();
                let tracked_lease = tracked_slot.insert();
                // Test-only instrumentation: the barrier parks this task
                // after the handler ended and the session lease was released,
                // but before the task returns to the accept loop. Without the
                // feature the task returns as soon as the handler ends.
                #[cfg(feature = "test-support")]
                let barrier = inner.dev.clone();
                sessions.spawn(async move {
                    {
                        let _lease = lease;
                        session::handle_session(
                            stream,
                            peer,
                            config,
                            selections,
                            health,
                            load_balance,
                            stats,
                            trust,
                            resolver,
                        )
                        .await;
                    }
                    #[cfg(feature = "test-support")]
                    if let Some(barrier) = &barrier {
                        barrier.hold().await;
                    }
                });
                tracked.push(tracked_lease);
                #[cfg(feature = "test-support")]
                observe_tracked_set_len(&inner, sessions.len());
            }
            Err(_) => {
                // Drop the unused reservations before retrying.
                drop(slot);
                drop(tracked_slot);
                // Transient accept failure (e.g. descriptor pressure)
                // must not tear down the listener. Yield to avoid a
                // tight loop if the condition persists.
                tokio::task::yield_now().await;
            }
        }
    }
    // Dropping an unaccepted reservation releases its permit. Cancel every
    // attached handler and await all of them before the lifecycle task
    // publishes stopped or releases health state.
    sessions.abort_all();
    while let Some(completed) = sessions.join_next().await {
        reap_tracked(Some(completed), &mut tracked);
        #[cfg(feature = "test-support")]
        observe_tracked_set_len(&inner, sessions.len());
    }
    #[cfg(feature = "test-support")]
    observe_tracked_set_len(&inner, sessions.len());
    debug_assert!(tracked.is_empty(), "unreaped tracked leases at shutdown");
    tracked.clear();
    drop(listener);
    drop(shutdown);
}

/// Record the real length of the engine-owned tracked collection. The
/// admission gate counts the same collection from its own side, so a test can
/// compare the two without trusting either one.
#[cfg(feature = "test-support")]
fn observe_tracked_set_len(inner: &Inner, len: usize) {
    if let Some(barrier) = &inner.dev {
        barrier.observe_set_len(len);
    }
}

/// Return exactly one tracked gate lease for a session that just left the
/// engine-owned collection. Reaping, not handler completion, is what ends a
/// tracked task's second lifetime.
fn reap_tracked(
    completed: Option<Result<(), tokio::task::JoinError>>,
    tracked: &mut Vec<TrackedLease>,
) {
    let reaped = completed.is_some();
    if let Some(Err(error)) = completed {
        debug_assert!(error.is_panic() || error.is_cancelled());
    }
    if reaped {
        tracked.pop();
    }
}
