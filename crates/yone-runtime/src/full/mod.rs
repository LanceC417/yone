//! Opt-in full-v2 runtime.
//!
//! The legacy Engine is unchanged. FullEngine executes strict full-v2 routes
//! from an immutable published snapshot per accepted connection:
//! DIRECT, REJECT, REJECT-DROP, and manually selected single-hop named HTTP,
//! SOCKS5, Shadowsocks, Trojan or VLESS nodes. It never falls back to DIRECT
//! for an unsupported route or transport.
mod session;
mod stats;
mod upstream;

pub use stats::{FullGroupStats, FullNodeStats, FullProtocolStats, FullStatsSnapshot};

use crate::{ReloadReceipt, RuntimeError};
use serde::Serialize;
use std::collections::BTreeMap;
use std::fmt;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use tokio::sync::oneshot;
use tokio::task::{JoinHandle, JoinSet};
use yone_core::{Config, GroupKind};

use stats::FullStats;
use upstream::preflight_named;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FullStatus {
    /// "running" while accepting, otherwise "stopped".
    pub state: String,
    /// Actual bound listener address while accepting; None when stopped.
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
}

struct RunningTask {
    run_id: u64,
    addr: SocketAddr,
    stopping: bool,
    shutdown: Option<tokio::sync::watch::Sender<bool>>,
    done_tx: tokio::sync::watch::Sender<bool>,
    done_rx: tokio::sync::watch::Receiver<bool>,
    handle: Option<JoinHandle<()>>,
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
                let _ = done.done_tx.send(true);
            }
        }
    }
}

/// Owns an in-flight stop cleanup. Normal completion awaits the accept task;
/// cancellation aborts it and delegates reaping/final state publication to a
/// small spawned finalizer so lifecycle state cannot remain stuck stopping.
struct StopCleanup {
    inner: Arc<Inner>,
    run_id: u64,
    handle: Option<JoinHandle<()>>,
}

impl StopCleanup {
    async fn wait(mut self) {
        if let Some(handle) = self.handle.as_mut() {
            let _ = handle.await;
        }
        self.handle = None;
        self.inner.finish_run(self.run_id);
    }
}

impl Drop for StopCleanup {
    fn drop(&mut self) {
        let Some(handle) = self.handle.take() else {
            return;
        };
        handle.abort();
        let inner = self.inner.clone();
        let run_id = self.run_id;
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            runtime.spawn(async move {
                let mut handle = handle;
                let _ = (&mut handle).await;
                inner.finish_run(run_id);
            });
        } else {
            inner.finish_run(run_id);
        }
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
    if profile.dns().enable {
        return Err(RuntimeError::new(
            "UNSUPPORTED_PROFILE_FEATURE",
            "full-v2 DNS is not wired into this runtime; set dns.enable: false or use system resolution",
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

fn validate_selection(config: &Config, group: &str, member: &str) -> Result<(), RuntimeError> {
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
    preflight_named(node).map_err(|error| {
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
    pub fn new(config: Config) -> Self {
        Self {
            inner: Arc::new(Inner {
                control: Mutex::new(Control {
                    running: None,
                    next_run_id: 0,
                    published: Published {
                        config: Arc::new(config),
                        selections: BTreeMap::new(),
                        generation: 1,
                    },
                }),
                gate: tokio::sync::Mutex::new(()),
                stats: Arc::new(FullStats::default()),
                owners: AtomicUsize::new(1),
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

    pub fn status(&self) -> FullStatus {
        let control = self.inner.lock();
        let (state, mixed_address) = match control.running.as_ref() {
            Some(running) if !running.stopping => {
                ("running".to_owned(), Some(running.addr.to_string()))
            }
            _ => ("stopped".to_owned(), None),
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
        validate_selection(&control.published.config, group, member)?;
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
        let (config, _generation) = {
            let control = self.inner.lock();
            (
                control.published.config.clone(),
                control.published.generation,
            )
        };
        validate_runtime_config(&config)?;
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
        let run_id = {
            let mut control = self.inner.lock();
            let id = control.next_run_id;
            control.next_run_id = control.next_run_id.wrapping_add(1);
            id
        };
        let task_inner = self.inner.clone();
        let handle = tokio::spawn(async move {
            if armed_rx.await.is_err() {
                return;
            }
            accept_loop(listener, shutdown_rx, task_inner.clone()).await;
            task_inner.finish_run(run_id);
        });
        let armed = {
            let mut control = self.inner.lock();
            control.running = Some(RunningTask {
                run_id,
                addr,
                stopping: false,
                shutdown: Some(shutdown_tx),
                done_tx,
                done_rx,
                handle: Some(handle),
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
                        }
                        .wait()
                        .await;
                    } else {
                        self.inner.finish_run(run_id);
                    }
                }
                Action::Wait(mut done) => {
                    let _ = done.wait_for(|finished| *finished).await;
                }
            }
        }
    }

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
        match control.running.as_ref() {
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
            Some(_) => {}
        }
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
        let previous_generation = control.published.generation;
        let generation = previous_generation.checked_add(1).ok_or_else(|| {
            RuntimeError::new(
                "RELOAD_GENERATION_EXHAUSTED",
                "configuration generation cannot advance; previous snapshot retained",
            )
        })?;
        let selections = control
            .published
            .selections
            .iter()
            .filter(|(group, member)| validate_selection(&candidate, group, member).is_ok())
            .map(|(group, member)| (group.clone(), member.clone()))
            .collect();
        control.published = Published {
            config: Arc::new(candidate),
            selections,
            generation,
        };
        Ok(ReloadReceipt {
            previous_generation,
            generation,
        })
    }
}

async fn accept_loop(
    listener: tokio::net::TcpListener,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
    inner: Arc<Inner>,
) {
    let mut sessions: JoinSet<()> = JoinSet::new();
    loop {
        tokio::select! {
            biased;
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }
            completed = sessions.join_next(), if !sessions.is_empty() => {
                drop(completed);
            }
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, _peer)) => {
                        // Pin current immutable published config and manual
                        // selections at accept. Old sessions keep their Arc
                        // and map across any later reload or selection switch.
                        let (config, selections) = {
                            let control = inner.lock();
                            (
                                control.published.config.clone(),
                                control.published.selections.clone(),
                            )
                        };
                        sessions.spawn(session::handle_session(
                            stream,
                            config,
                            selections,
                            inner.stats.clone(),
                        ));
                    }
                    Err(_) => {
                        // Transient accept failure (e.g. descriptor pressure)
                        // must not tear down the listener. Yield to avoid a
                        // tight loop if the condition persists.
                        tokio::task::yield_now().await;
                    }
                }
            }
        }
    }
    drop(listener);
    drop(shutdown);
    // Cancellation is the terminal lifetime event for in-flight sessions;
    // SessionGuard::drop accounts exactly one cancelled outcome per task.
    sessions.abort_all();
    while sessions.join_next().await.is_some() {}
}
