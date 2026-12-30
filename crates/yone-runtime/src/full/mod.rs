//! Opt-in full-v2 runtime.
//!
//! The legacy Engine is unchanged. FullEngine executes strict full-v2 routes
//! from an immutable published snapshot per accepted connection:
//! DIRECT, REJECT, REJECT-DROP, and manually selected single-hop named HTTP,
//! SOCKS5, Shadowsocks, Trojan or VLESS nodes. It never falls back to DIRECT
//! for an unsupported route or transport.
mod connections;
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

pub use connections::{
    ConnectionPage, ConnectionSnapshot, DEFAULT_CONNECTION_PAGE, MAX_CONNECTION_PAGE,
    TERMINAL_CONNECTION_HISTORY,
};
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
use connections::ConnectionRegistry;
use health::{HealthRuntime, HealthScheduler};
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use tokio::sync::oneshot;
use tokio::task::{JoinHandle, JoinSet};
use yone_core::{
    Config, GroupInput, GroupKind, GroupPlan, Network, ProfileAction, ProfileRoutePlan,
    RouteContext,
};
use yone_transport::EgressPolicy;
use yone_transport::TrustAnchors;

use context::first_context_gap;
use stats::{FullStats, SessionGuard};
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

/// Schema identifier for the bounded host control snapshot.
pub const HOST_SNAPSHOT_SCHEMA: &str = "yone.host-snapshot.v1";
/// Default number of groups or members returned per snapshot page.
pub const DEFAULT_HOST_PAGE: usize = 32;
/// Maximum number of groups or members returned per snapshot page.
pub const MAX_HOST_PAGE: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HostResources {
    pub limit: usize,
    pub active: usize,
    pub peak: usize,
    pub waiting: usize,
    pub acquired_total: u64,
    pub released_total: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HostGroupSnapshot {
    pub name: String,
    pub kind: &'static str,
    pub default_first_member: Option<String>,
    pub explicit_selection: Option<String>,
    pub effective_member: Option<String>,
    pub decision: &'static str,
    pub available: bool,
    pub reason: Option<&'static str>,
    pub candidate_count: usize,
    pub members_total: usize,
    pub members_offset: usize,
    pub members_limit: usize,
    pub members_next_offset: Option<usize>,
    /// Opaque continuation cursor bound to the instance, generation, health
    /// decision view, selection revision and pagination parameters.
    pub members_next_cursor: Option<String>,
    pub members: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HostGroupsPage {
    pub total: usize,
    pub offset: usize,
    pub limit: usize,
    pub next_offset: Option<usize>,
    pub next_cursor: Option<String>,
    pub items: Vec<HostGroupSnapshot>,
}

struct SafeCatalog {
    generation: u64,
    nodes: BTreeMap<String, String>,
    groups: BTreeMap<String, String>,
    /// Every display name already promised to a normal configured name or to
    /// an earlier redacted label. Redacted labels are allocated against this
    /// set so an unsafe raw name can never shadow a normal name (or another
    /// redacted name) and silently redirect selection or display.
    reserved: BTreeSet<String>,
}

impl SafeCatalog {
    fn new(config: &Config, generation: u64) -> Self {
        let mut reserved = BTreeSet::new();
        for node in config.proxy_nodes() {
            if !import_review::exposes_uri_credentials(node.name()) {
                reserved.insert(node.name().to_owned());
            }
        }
        for group in config.proxy_groups() {
            if !import_review::exposes_uri_credentials(group.name()) {
                reserved.insert(group.name().to_owned());
            }
        }
        let mut nodes = BTreeMap::new();
        for (index, node) in config.proxy_nodes().iter().enumerate() {
            let raw = node.name();
            let label = if import_review::exposes_uri_credentials(raw) {
                allocate_label(
                    &mut reserved,
                    safe_host_label(raw, "node", generation, index),
                )
            } else {
                raw.to_owned()
            };
            nodes.insert(raw.to_owned(), label);
        }
        let mut groups = BTreeMap::new();
        for (index, group) in config.proxy_groups().iter().enumerate() {
            let raw = group.name();
            let label = if import_review::exposes_uri_credentials(raw) {
                allocate_label(
                    &mut reserved,
                    safe_host_label(raw, "group", generation, index),
                )
            } else {
                raw.to_owned()
            };
            groups.insert(raw.to_owned(), label);
        }
        Self {
            generation,
            nodes,
            groups,
            reserved,
        }
    }

    /// Deterministically choose a label that is absent from the reserved
    /// display namespace without mutating it. Used for historical or unknown
    /// names that are not part of the pinned configuration.
    fn unique_label(&self, base: &str) -> String {
        if !self.reserved.contains(base) {
            return base.to_owned();
        }
        let mut suffix = 2u64;
        loop {
            let candidate = format!("{base}-{suffix}");
            if !self.reserved.contains(&candidate) {
                return candidate;
            }
            suffix = suffix
                .checked_add(1)
                .expect("display label namespace exhausted");
        }
    }

    fn node(&self, raw: &str, fallback_ordinal: usize) -> String {
        self.nodes.get(raw).cloned().unwrap_or_else(|| {
            if import_review::exposes_uri_credentials(raw) {
                self.unique_label(&format!(
                    "[redacted node g{}-unknown-{fallback_ordinal}]",
                    self.generation
                ))
            } else {
                raw.to_owned()
            }
        })
    }

    fn group(&self, raw: &str, fallback_ordinal: usize) -> String {
        self.groups.get(raw).cloned().unwrap_or_else(|| {
            if import_review::exposes_uri_credentials(raw) {
                self.unique_label(&format!(
                    "[redacted group g{}-unknown-{fallback_ordinal}]",
                    self.generation
                ))
            } else {
                raw.to_owned()
            }
        })
    }

    fn member(&self, raw: &str, fallback_ordinal: usize) -> String {
        if let Some(label) = self.nodes.get(raw) {
            label.clone()
        } else if let Some(label) = self.groups.get(raw) {
            label.clone()
        } else {
            self.node(raw, fallback_ordinal)
        }
    }

    fn redact_stats(&self, stats: &FullStatsSnapshot) -> FullStatsSnapshot {
        let mut redacted = stats.clone();
        redacted.by_node = redact_key_map(self, &stats.by_node, |catalog, name, index| {
            catalog.node(name, index)
        });
        redacted.by_group = redact_key_map(self, &stats.by_group, |catalog, name, index| {
            catalog.group(name, index)
        });
        redacted
    }
}

fn allocate_label(reserved: &mut BTreeSet<String>, base: String) -> String {
    if reserved.insert(base.clone()) {
        return base;
    }
    let mut suffix = 2u64;
    loop {
        let candidate = format!("{base}-{suffix}");
        if reserved.insert(candidate.clone()) {
            return candidate;
        }
        suffix = suffix
            .checked_add(1)
            .expect("display label namespace exhausted");
    }
}

/// Redact map keys while keeping every normal raw key unchanged. If a
/// historical normal key occupies the label a redacted key would use, the
/// redacted key is suffixed instead of overwriting the normal entry.
fn redact_key_map<T: Clone>(
    catalog: &SafeCatalog,
    entries: &BTreeMap<String, T>,
    lookup: impl Fn(&SafeCatalog, &str, usize) -> String,
) -> BTreeMap<String, T> {
    let mut reserved: BTreeSet<String> = entries
        .keys()
        .filter(|name| !import_review::exposes_uri_credentials(name))
        .cloned()
        .collect();
    let mut redacted = BTreeMap::new();
    for (index, (name, value)) in entries.iter().enumerate() {
        let display = if import_review::exposes_uri_credentials(name) {
            allocate_label(&mut reserved, lookup(catalog, name, index))
        } else {
            name.clone()
        };
        redacted.insert(display, T::clone(value));
    }
    redacted
}

pub(crate) fn safe_host_label(raw: &str, kind: &str, generation: u64, index: usize) -> String {
    if import_review::exposes_uri_credentials(raw) {
        format!("[redacted {kind} g{generation}-{index}]")
    } else {
        raw.to_owned()
    }
}

/// Project a legacy `ConfigSummary` onto the same safe display namespace as
/// the host control plane. Field names, types and ordinary names are kept
/// unchanged; only credential-bearing declared names, rule targets and free
/// text are replaced. The input summary keeps its routing identity and is
/// never fed back into selection or parsing.
fn safe_config_summary_impl(
    summary: &yone_core::ConfigSummary,
    generation: u64,
) -> yone_core::ConfigSummary {
    // Derive the display catalog from the summary's own declared outbounds.
    // Legacy profiles do not populate the full-v2 node/group tables used by
    // SafeCatalog, but their summaries expose the same declaration order.
    let mut reserved: BTreeSet<String> = summary
        .declared_outbounds
        .iter()
        .filter(|outbound| !import_review::exposes_uri_credentials(&outbound.name))
        .map(|outbound| outbound.name.clone())
        .collect();
    let mut nodes: BTreeMap<String, String> = BTreeMap::new();
    let mut groups: BTreeMap<String, String> = BTreeMap::new();
    let mut node_index = 0usize;
    let mut group_index = 0usize;
    for outbound in &summary.declared_outbounds {
        let raw = outbound.name.clone();
        let (kind, index, table) = if outbound.group {
            let index = group_index;
            group_index += 1;
            ("group", index, &mut groups)
        } else {
            let index = node_index;
            node_index += 1;
            ("node", index, &mut nodes)
        };
        let display = if import_review::exposes_uri_credentials(&raw) {
            allocate_label(
                &mut reserved,
                safe_host_label(&raw, kind, generation, index),
            )
        } else {
            raw.clone()
        };
        table.insert(raw, display);
    }
    let mut redacted = summary.clone();
    for outbound in &mut redacted.declared_outbounds {
        let raw = outbound.name.clone();
        let display = if outbound.group {
            groups.get(&raw)
        } else {
            nodes.get(&raw)
        };
        if let Some(display) = display {
            outbound.name = display.clone();
        }
    }
    for (index, rule) in redacted.rules.iter_mut().enumerate() {
        let raw = rule.target.clone();
        if let Some(display) = nodes.get(&raw).or_else(|| groups.get(&raw)) {
            rule.target = display.clone();
        } else if import_review::exposes_uri_credentials(&raw) {
            let display = if let Some(display) = nodes.get(&raw) {
                display.clone()
            } else {
                let display = allocate_label(
                    &mut reserved,
                    format!("[redacted node g{generation}-unknown-{index}]"),
                );
                nodes.insert(raw, display.clone());
                display
            };
            rule.target = display;
        }
        rule.kind = scrub_summary_text(&rule.kind);
        rule.value = rule.value.as_deref().map(scrub_summary_text);
    }
    redacted.ignored_sections = summary
        .ignored_sections
        .iter()
        .map(|section| scrub_summary_text(section))
        .collect();
    redacted.warnings = summary
        .warnings
        .iter()
        .map(|warning| scrub_summary_text(warning))
        .collect();
    redacted
}

impl FullEngine {
    /// Safe display projection of a legacy configuration summary, with the
    /// same label allocation as this engine's generation-bound host views.
    pub fn safe_config_summary(
        summary: &yone_core::ConfigSummary,
        generation: u64,
    ) -> yone_core::ConfigSummary {
        safe_config_summary_impl(summary, generation)
    }

    /// Project a legacy decision explanation onto the same safe display
    /// namespace as the configuration summary and host views. The legacy JSON
    /// shape and ordinary values are preserved; credential-bearing declared
    /// names and free text are replaced only at this presentation boundary.
    pub fn safe_explain_output(
        summary: &yone_core::ConfigSummary,
        generation: u64,
        mut value: serde_json::Value,
    ) -> serde_json::Value {
        let redacted = safe_config_summary_impl(summary, generation);
        let labels: BTreeMap<String, String> = summary
            .declared_outbounds
            .iter()
            .zip(redacted.declared_outbounds.iter())
            .filter(|(raw, safe)| raw.name != safe.name)
            .map(|(raw, safe)| (raw.name.clone(), safe.name.clone()))
            .collect();
        scrub_explain_value(&mut value, &labels);
        value
    }
}

fn scrub_explain_value(value: &mut serde_json::Value, labels: &BTreeMap<String, String>) {
    match value {
        serde_json::Value::String(text) => {
            if let Some(label) = labels.get(text) {
                *text = label.clone();
            } else if import_review::exposes_uri_credentials(text) {
                *text = "[redacted]".to_owned();
            }
        }
        serde_json::Value::Array(items) => {
            for item in items {
                scrub_explain_value(item, labels);
            }
        }
        serde_json::Value::Object(object) => {
            for item in object.values_mut() {
                scrub_explain_value(item, labels);
            }
        }
        _ => {}
    }
}

fn scrub_summary_text(text: &str) -> String {
    if import_review::exposes_uri_credentials(text) {
        "[redacted]".to_owned()
    } else {
        text.to_owned()
    }
}

fn redacted_health_snapshot(
    snapshot: &FullHealthSnapshot,
    catalog: &SafeCatalog,
) -> FullHealthSnapshot {
    let mut groups = BTreeMap::new();
    let mut reserved: BTreeSet<String> = snapshot
        .groups
        .keys()
        .filter(|name| !import_review::exposes_uri_credentials(name))
        .cloned()
        .collect();
    for (index, (name, group)) in snapshot.groups.iter().enumerate() {
        let nodes = redact_key_map(catalog, &group.nodes, |catalog, node_name, node_index| {
            catalog.node(node_name, node_index)
        });
        let mut redacted_group = group.clone();
        redacted_group.nodes = nodes;
        let display = if import_review::exposes_uri_credentials(name) {
            allocate_label(&mut reserved, catalog.group(name, index))
        } else {
            name.clone()
        };
        groups.insert(display, redacted_group);
    }
    FullHealthSnapshot {
        generation: snapshot.generation,
        groups,
    }
}

struct PreparedHostGroup {
    raw_name: String,
    raw_members: Vec<String>,
    safe_members: Vec<String>,
    core: HostGroupSnapshot,
    planned: bool,
}

/// One read-only, generation-consistent view of host-visible control state.
/// No connection target, URL, request or credential is included.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HostSnapshot {
    pub schema: &'static str,
    pub snapshot_version: u32,
    pub profile: &'static str,
    pub config_enabled: bool,
    pub business_probe: &'static str,
    pub state: String,
    pub ready: bool,
    pub mixed_address: Option<String>,
    pub generation: u64,
    pub selection_revision: u64,
    pub resources: HostResources,
    pub groups: HostGroupsPage,
    pub connections_active: usize,
    pub stats: FullStatsSnapshot,
}

struct Published {
    config: Arc<Config>,
    selections: BTreeMap<String, String>,
    generation: u64,
    selection_revision: u64,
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
    /// Explicit egress policy pinned to this publication epoch. An ordinary
    /// engine always stays Ordinary even when the controlled feature is
    /// compiled in; a controlled engine captures one immutable epoch here and
    /// passes it to every task and approval created for this publication.
    egress: yone_transport::EgressPolicy,
}

/// Round-robin position for automatic load-balance groups, reset with each
/// run or published generation. A session consumes one position per attempt.
#[derive(Default)]
pub(crate) struct LoadBalanceState {
    counters: Mutex<BTreeMap<String, u64>>,
}

impl LoadBalanceState {
    fn snapshot_counters(&self) -> BTreeMap<String, u64> {
        self.counters
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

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

type HealthCommand = (
    Arc<HealthRuntime>,
    EgressPolicy,
    Option<tokio::sync::oneshot::Receiver<()>>,
);

struct RunningTask {
    run_id: u64,
    addr: SocketAddr,
    stopping: bool,
    shutdown: Option<tokio::sync::watch::Sender<bool>>,
    done_tx: tokio::sync::watch::Sender<bool>,
    done_rx: tokio::sync::watch::Receiver<bool>,
    handle: Option<JoinHandle<()>>,
    health_tx: Option<tokio::sync::mpsc::UnboundedSender<HealthCommand>>,
}

struct Control {
    running: Option<RunningTask>,
    next_run_id: u64,
    published: Published,
}

static NEXT_ENGINE_ID: AtomicU64 = AtomicU64::new(1);

struct Inner {
    instance_id: u64,
    control: Mutex<Control>,
    gate: tokio::sync::Mutex<()>,
    stats: Arc<FullStats>,
    owners: AtomicUsize,
    connections: Arc<ConnectionRegistry>,
    #[cfg(feature = "controlled-egress")]
    controlled: Option<Arc<yone_transport::controlled_egress::ControlledNetwork>>,
    /// Set when an approval network already bound to another engine was
    /// attached here. Such an engine fails closed and never dials through it.
    controlled_conflict: bool,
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

    /// Attach a default-off controlled egress network for the approved
    /// in-process test host. All full-v2 dials and DNS sockets then require
    /// explicit per-socket confirmation; legacy and ordinary engines do not
    /// enter this mode. Available only with the non-default `controlled-egress`
    /// feature and never exposed through YAML, CLI or the C ABI.
    #[cfg(feature = "controlled-egress")]
    pub fn with_controlled_network(
        config: Config,
        trust: TrustAnchors,
        network: Arc<yone_transport::controlled_egress::ControlledNetwork>,
    ) -> Self {
        let mut engine = Self::with_trust_anchors(config, trust);
        let inner = Arc::get_mut(&mut engine.inner)
            .expect("controlled network must be attached before cloning");
        let instance_id = inner.instance_id;
        if network.try_bind_engine(instance_id) {
            let initial_generation = inner
                .control
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .published
                .generation;
            match network.try_allocate_generation(instance_id, initial_generation) {
                Ok(context) => {
                    inner
                        .control
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .published
                        .egress = yone_transport::EgressPolicy::controlled(context);
                    inner.controlled = Some(network);
                }
                Err(_) => {
                    inner.controlled_conflict = true;
                }
            }
        } else {
            // The same approval network cannot be shared by a second engine:
            // reusing the Arc fails closed instead of borrowing its
            // approvals or revoking the owning instance's live leases.
            inner.controlled_conflict = true;
        }
        engine
    }

    /// Reserve the next immutable egress epoch for a candidate publication.
    /// Ordinary instances always return Ordinary. A failed or rejected
    /// candidate simply leaves this reserved epoch unactivated.
    fn allocate_egress_policy(
        &self,
        generation: u64,
    ) -> Result<yone_transport::EgressPolicy, RuntimeError> {
        if self.inner.controlled_conflict {
            return Err(RuntimeError::new(
                "CONTROLLED_NETWORK_CONFLICT",
                "this approval network already belongs to another engine instance",
            ));
        }
        #[cfg(feature = "controlled-egress")]
        if let Some(network) = &self.inner.controlled {
            let context = network
                .try_allocate_generation(self.inner.instance_id, generation)
                .map_err(|_| {
                    RuntimeError::new(
                        "CONTROLLED_NETWORK_CONFLICT",
                        "this approval network already belongs to another engine instance",
                    )
                })?;
            return Ok(yone_transport::EgressPolicy::controlled(context));
        }
        let _ = generation;
        Ok(yone_transport::EgressPolicy::ordinary())
    }

    /// Activate a reserved epoch exactly at publication. Until this point the
    /// candidate's policy cannot pass any lease check.
    fn activate_egress_policy(
        &self,
        policy: &yone_transport::EgressPolicy,
        clear_stopped: bool,
    ) -> Result<(), RuntimeError> {
        #[cfg(feature = "controlled-egress")]
        if let Some(context) = policy.controlled_context() {
            context
                .network()
                .activate_epoch(context, clear_stopped)
                .map_err(|_| {
                    RuntimeError::new(
                        "CONTROLLED_NETWORK_CONFLICT",
                        "candidate approval epoch does not belong to this instance",
                    )
                })?;
        }
        #[cfg(not(feature = "controlled-egress"))]
        {
            let _ = (policy, clear_stopped);
        }
        Ok(())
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
                instance_id: NEXT_ENGINE_ID.fetch_add(1, Ordering::Relaxed),
                control: Mutex::new(Control {
                    running: None,
                    next_run_id: 0,
                    published: Published {
                        config: Arc::new(config),
                        selections,
                        generation: 1,
                        selection_revision: 0,
                        resolver: None,
                        health: None,
                        load_balance: None,
                        egress: yone_transport::EgressPolicy::ordinary(),
                    },
                }),
                gate: tokio::sync::Mutex::new(()),
                stats: Arc::new(FullStats::default()),
                owners: AtomicUsize::new(1),
                connections: Arc::new(ConnectionRegistry::new()),
                #[cfg(feature = "controlled-egress")]
                controlled: None,
                controlled_conflict: false,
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
        let (config, generation) = {
            let control = self.inner.lock();
            (
                control.published.config.clone(),
                control.published.generation,
            )
        };
        let raw = self.inner.stats.snapshot();
        SafeCatalog::new(&config, generation).redact_stats(&raw)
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
        let catalog = SafeCatalog::new(&control.published.config, control.published.generation);
        match control.published.health.as_ref() {
            Some(health) => redacted_health_snapshot(&health.snapshot(), &catalog),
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
        let snapshot = runtime.probe_group_now(group).await?;
        let (config, generation) = {
            let control = self.inner.lock();
            (
                control.published.config.clone(),
                control.published.generation,
            )
        };
        let catalog = SafeCatalog::new(&config, generation);
        let mut nodes = BTreeMap::new();
        for (index, (name, value)) in snapshot.nodes.iter().enumerate() {
            nodes.insert(catalog.node(name, index), value.clone());
        }
        Ok(FullGroupHealthSnapshot {
            kind: snapshot.kind,
            completed_rounds: snapshot.completed_rounds,
            nodes,
        })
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
        let catalog = SafeCatalog::new(&control.published.config, control.published.generation);
        FullStatus {
            state,
            mixed_address,
            generation: control.published.generation,
            stats: catalog.redact_stats(&self.inner.stats.snapshot()),
        }
    }

    /// Currently pinned manual selections, keyed by group name.
    pub fn group_selections(&self) -> BTreeMap<String, String> {
        let control = self.inner.lock();
        let catalog = SafeCatalog::new(&control.published.config, control.published.generation);
        control
            .published
            .selections
            .iter()
            .enumerate()
            .map(|(index, (group, member))| {
                (catalog.group(group, index), catalog.member(member, index))
            })
            .collect()
    }

    /// Manual selection currently effective for a group, if explicitly set.
    pub fn group_selection(&self, group: &str) -> Option<String> {
        let control = self.inner.lock();
        let catalog = SafeCatalog::new(&control.published.config, control.published.generation);
        control
            .published
            .selections
            .get(group)
            .map(|member| catalog.member(member, 0))
    }

    /// Current selection revision. It advances on every successful manual
    /// selection change even when the configuration generation does not.
    pub fn selection_revision(&self) -> u64 {
        self.inner.lock().published.selection_revision
    }

    /// Initial page convenience wrapper. Non-zero raw offsets are rejected as
    /// bare offsets are not safe continuation cursors; use the cursor method.
    pub fn host_snapshot(
        &self,
        group_offset: usize,
        group_limit: usize,
        member_offset: usize,
        member_limit: usize,
    ) -> Result<HostSnapshot, RuntimeError> {
        self.host_snapshot_page(
            group_offset,
            group_limit,
            member_offset,
            member_limit,
            None,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn host_snapshot_page(
        &self,
        group_offset: usize,
        group_limit: usize,
        member_offset: usize,
        member_limit: usize,
        group_cursor: Option<&str>,
        member_cursor: Option<&str>,
    ) -> Result<HostSnapshot, RuntimeError> {
        connections::validate_page(group_limit, MAX_HOST_PAGE)?;
        connections::validate_page(member_limit, MAX_HOST_PAGE)?;
        let (
            config,
            selections,
            generation,
            selection_revision,
            state,
            mixed_address,
            health,
            load_balance,
            instance_id,
        ) = {
            let control = self.inner.lock();
            let (state, mixed_address) = match control.running.as_ref() {
                Some(running) if !running.stopping => {
                    ("running".to_owned(), Some(running.addr.to_string()))
                }
                Some(_) => ("stopping".to_owned(), None),
                None => ("stopped".to_owned(), None),
            };
            (
                control.published.config.clone(),
                control.published.selections.clone(),
                control.published.generation,
                control.published.selection_revision,
                state,
                mixed_address,
                control.published.health.clone(),
                control.published.load_balance.clone(),
                self.inner.instance_id,
            )
        };
        let catalog = SafeCatalog::new(&config, generation);
        let groups_all = config.proxy_groups();
        let group_total = groups_all.len();
        let mut evaluated: Vec<PreparedHostGroup> = Vec::with_capacity(group_total);
        for (group_index, group) in groups_all.iter().enumerate() {
            let mut input = health
                .as_ref()
                .map(|runtime| runtime.group_input(group.name()))
                .unwrap_or_default();
            input.selections = selections.clone();
            let explicit_real = selections.get(group.name()).cloned();
            let default_real = group.proxies().first().cloned();
            let (planned, available, effective_real, decision, reason, candidate_count) =
                match config.plan_group(group.name(), &input) {
                    Ok(plan) => {
                        let count = plan.nodes.len();
                        let selected = plan.selected();
                        match group.kind() {
                            GroupKind::Relay => (
                                true,
                                false,
                                None,
                                "unsupported",
                                Some("GROUP_KIND_UNSUPPORTED"),
                                count,
                            ),
                            GroupKind::Select => {
                                let decision = if explicit_real.is_some() {
                                    "explicit_selection"
                                } else {
                                    "default_first_member"
                                };
                                let chosen_raw = explicit_real
                                    .clone()
                                    .or_else(|| group.proxies().first().cloned());
                                match chosen_raw.as_deref().and_then(|raw| config.proxy_node(raw)) {
                                    None => (
                                        true,
                                        false,
                                        None,
                                        "unsupported",
                                        Some("GROUP_NESTING_UNSUPPORTED"),
                                        count,
                                    ),
                                    Some(node) => {
                                        if !node.is_executable() {
                                            (
                                                true,
                                                false,
                                                None,
                                                "unsupported",
                                                Some("UNSUPPORTED_OUTBOUND_TYPE"),
                                                count,
                                            )
                                        } else if count != 1
                                            || selected.map(|chosen| chosen.name())
                                                != Some(node.name())
                                        {
                                            (
                                                true,
                                                false,
                                                None,
                                                "unsupported",
                                                Some("GROUP_PLAN_UNSUPPORTED"),
                                                count,
                                            )
                                        } else if let Err(error) =
                                            preflight_named(node, &self.inner.trust)
                                        {
                                            (
                                                true,
                                                false,
                                                None,
                                                "unsupported",
                                                Some(error.code()),
                                                count,
                                            )
                                        } else {
                                            (
                                                true,
                                                true,
                                                Some(node.name().to_owned()),
                                                decision,
                                                None,
                                                count,
                                            )
                                        }
                                    }
                                }
                            }
                            kind if kind.is_automatic() => {
                                if plan.nodes.is_empty() {
                                    (
                                        true,
                                        false,
                                        None,
                                        "no_available_node",
                                        Some("NO_AVAILABLE_PROXY"),
                                        count,
                                    )
                                } else {
                                    let mut failure = None;
                                    for node in &plan.nodes {
                                        if !node.is_executable() {
                                            failure = Some("UNSUPPORTED_OUTBOUND_TYPE");
                                            break;
                                        }
                                        if let Err(error) = preflight_named(node, &self.inner.trust)
                                        {
                                            failure = Some(error.code());
                                            break;
                                        }
                                    }
                                    if let Some(code) = failure {
                                        (true, false, None, "unsupported", Some(code), count)
                                    } else {
                                        let multi = count > 1;
                                        let decision = if kind == GroupKind::LoadBalance && multi {
                                            "rotating_load_balance"
                                        } else {
                                            "automatic_decision"
                                        };
                                        let effective = if kind == GroupKind::LoadBalance && multi {
                                            None
                                        } else {
                                            plan.selected().map(|node| node.name().to_owned())
                                        };
                                        (true, true, effective, decision, None, count)
                                    }
                                }
                            }
                            _ => (
                                true,
                                false,
                                None,
                                "unsupported",
                                Some("GROUP_KIND_UNSUPPORTED"),
                                count,
                            ),
                        }
                    }
                    Err(error) => {
                        if error.code == "NO_AVAILABLE_PROXY" {
                            (
                                false,
                                false,
                                None,
                                "no_available_node",
                                Some("NO_AVAILABLE_PROXY"),
                                0,
                            )
                        } else {
                            (
                                false,
                                false,
                                None,
                                "unsupported",
                                Some("GROUP_KIND_UNSUPPORTED"),
                                0,
                            )
                        }
                    }
                };
            let members_all: Vec<String> = group
                .proxies()
                .iter()
                .enumerate()
                .map(|(index, member)| catalog.member(member, index))
                .collect();
            let core = HostGroupSnapshot {
                name: catalog.group(group.name(), group_index),
                kind: group.kind().as_str(),
                default_first_member: default_real
                    .as_deref()
                    .map(|name| catalog.member(name, group_index)),
                explicit_selection: explicit_real
                    .as_deref()
                    .map(|name| catalog.member(name, group_index)),
                effective_member: effective_real
                    .as_deref()
                    .map(|name| catalog.member(name, group_index)),
                decision,
                available,
                reason,
                candidate_count,
                members_total: members_all.len(),
                members_offset: 0,
                members_limit: 0,
                members_next_offset: None,
                members_next_cursor: None,
                members: Vec::new(),
            };
            evaluated.push(PreparedHostGroup {
                raw_name: group.name().to_owned(),
                raw_members: group.proxies().to_vec(),
                safe_members: members_all,
                core,
                planned,
            });
        }
        // Stable snapshot-view hash: instance, generation, selection revision,
        // all group decision inputs/outputs, and round-robin positions.
        let mut view_hash = connections::FNV_OFFSET;
        for value in [
            instance_id.to_le_bytes(),
            generation.to_le_bytes(),
            selection_revision.to_le_bytes(),
        ] {
            view_hash = connections::fnv_field(view_hash, &value);
        }
        if let Some(load) = &load_balance {
            for (name, count) in load.snapshot_counters() {
                view_hash = connections::fnv_text(view_hash, &name);
                view_hash = connections::fnv_field(view_hash, &count.to_le_bytes());
            }
        }
        for prepared in &evaluated {
            view_hash = connections::fnv_text(view_hash, &prepared.raw_name);
            view_hash = connections::fnv_text(view_hash, prepared.core.kind);
            view_hash = connections::fnv_text(view_hash, prepared.core.decision);
            view_hash = connections::fnv_text(view_hash, prepared.core.reason.unwrap_or(""));
            view_hash =
                connections::fnv_field(view_hash, &(prepared.core.available as u64).to_le_bytes());
            view_hash = connections::fnv_field(
                view_hash,
                &(prepared.core.candidate_count as u64).to_le_bytes(),
            );
            view_hash = connections::fnv_text(
                view_hash,
                prepared.core.effective_member.as_deref().unwrap_or(""),
            );
            view_hash = connections::fnv_text(
                view_hash,
                prepared.core.explicit_selection.as_deref().unwrap_or(""),
            );
            view_hash = connections::fnv_text(
                view_hash,
                prepared.core.default_first_member.as_deref().unwrap_or(""),
            );
            for member in &prepared.raw_members {
                view_hash = connections::fnv_text(view_hash, member);
            }
        }
        // Resolve cursors only after the complete view is known, rejecting
        // malformed, cross-view, cross-generation and cross-instance tokens.
        if group_cursor.is_some() && member_cursor.is_some() {
            return Err(RuntimeError::new(
                "INVALID_CURSOR",
                "group_cursor and member_cursor cannot be combined",
            ));
        }
        let mut effective_group_limit = group_limit;
        let mut effective_member_limit = member_limit;
        let effective_group_offset;
        let effective_member_offset;
        if let Some(token) = group_cursor {
            if group_offset != 0 || member_offset != 0 {
                return Err(RuntimeError::new(
                    "INVALID_CURSOR",
                    "a cursor cannot be combined with raw offsets",
                ));
            }
            let decoded = connections::decode_cursor(token, "g", 3)?;
            if decoded.view != view_hash {
                return Err(RuntimeError::new(
                    "STALE_CURSOR",
                    "cursor no longer matches this runtime instance, generation, selection, health view or round-robin state",
                ));
            }
            effective_group_offset = decoded.offset;
            effective_group_limit = decoded.params[0];
            effective_member_limit = decoded.params[1];
            effective_member_offset = decoded.params[2];
        } else if let Some(token) = member_cursor {
            if group_offset != 0 || member_offset != 0 {
                return Err(RuntimeError::new(
                    "INVALID_CURSOR",
                    "a cursor cannot be combined with raw offsets",
                ));
            }
            let decoded = connections::decode_cursor(token, "m", 3)?;
            if decoded.view != view_hash {
                return Err(RuntimeError::new(
                    "STALE_CURSOR",
                    "cursor no longer matches this runtime instance, generation, selection, health view or round-robin state",
                ));
            }
            effective_group_offset = decoded.params[2];
            effective_group_limit = decoded.params[0];
            effective_member_limit = decoded.params[1];
            effective_member_offset = decoded.offset;
        } else {
            if group_offset != 0 || member_offset != 0 {
                return Err(RuntimeError::new(
                    "INVALID_CURSOR",
                    "bare non-zero offsets are not continuation cursors; use next_cursor",
                ));
            }
            effective_group_offset = 0;
            effective_member_offset = 0;
        }
        connections::validate_page(effective_group_limit, MAX_HOST_PAGE)?;
        connections::validate_page(effective_member_limit, MAX_HOST_PAGE)?;
        let mut groups = Vec::new();
        for prepared in evaluated
            .iter()
            .skip(effective_group_offset)
            .take(effective_group_limit)
        {
            let mut item = prepared.core.clone();
            let members_total = prepared.safe_members.len();
            item.members_offset = effective_member_offset;
            item.members_limit = effective_member_limit;
            let page_members: Vec<String> = prepared
                .safe_members
                .iter()
                .skip(effective_member_offset)
                .take(effective_member_limit)
                .cloned()
                .collect();
            let next_member = effective_member_offset
                .checked_add(page_members.len())
                .filter(|next| *next < members_total);
            item.members_next_offset = next_member;
            item.members_next_cursor = next_member.map(|next| {
                connections::encode_cursor(
                    "m",
                    next,
                    &[
                        effective_group_limit,
                        effective_member_limit,
                        effective_group_offset,
                    ],
                    view_hash,
                )
            });
            item.members = page_members;
            let _ = &prepared.planned;
            groups.push(item);
        }
        let next_offset = effective_group_offset
            .checked_add(groups.len())
            .filter(|next| *next < group_total);
        let next_cursor = next_offset.map(|next| {
            connections::encode_cursor(
                "g",
                next,
                &[
                    effective_group_limit,
                    effective_member_limit,
                    // Advancing to the next group page starts that group at
                    // its first member; a member offset owned the previous
                    // group page and must not leak across group pages.
                    0,
                ],
                view_hash,
            )
        });
        let resources = self.resources();
        let connections_active = self.inner.connections.snapshot(0, 1).active;
        let raw_stats = self.inner.stats.snapshot();
        Ok(HostSnapshot {
            schema: HOST_SNAPSHOT_SCHEMA,
            snapshot_version: 1,
            profile: "full-v2",
            config_enabled: true,
            business_probe: "not_performed",
            state: state.clone(),
            ready: state == "running" && mixed_address.is_some(),
            mixed_address,
            generation,
            selection_revision,
            resources: HostResources {
                limit: resources.limit,
                active: resources.active,
                peak: resources.peak,
                waiting: resources.waiting,
                acquired_total: resources.acquired_total,
                released_total: resources.released_total,
            },
            groups: HostGroupsPage {
                total: group_total,
                offset: effective_group_offset,
                limit: effective_group_limit,
                next_offset,
                next_cursor,
                items: groups,
            },
            connections_active,
            stats: catalog.redact_stats(&raw_stats),
        })
    }

    /// Bounded read-only connection page. Non-zero raw offsets are rejected;
    /// use next_cursor from a previous page.
    pub fn connection_page(
        &self,
        offset: usize,
        limit: usize,
    ) -> Result<ConnectionPage, RuntimeError> {
        self.connection_page_cursor(offset, limit, None)
    }

    pub fn connection_page_cursor(
        &self,
        offset: usize,
        limit: usize,
        cursor: Option<&str>,
    ) -> Result<ConnectionPage, RuntimeError> {
        connections::validate_page(limit, MAX_CONNECTION_PAGE)?;
        // Keep the published generation/revision pinned while the connection
        // registry produces the slice and view hash from one lock-bounded
        // view. The registry never calls back into control, so this lock
        // order is acyclic, and the cursor binds the seed to the exact page
        // observation the caller receives.
        let (mut page, view_hash, effective_limit) = {
            let control = self.inner.lock();
            let mut seed = connections::FNV_OFFSET;
            for value in [
                self.inner.instance_id.to_le_bytes(),
                control.published.generation.to_le_bytes(),
                control.published.selection_revision.to_le_bytes(),
            ] {
                seed = connections::fnv_field(seed, &value);
            }
            let (effective_offset, effective_limit, expected_view) = if let Some(token) = cursor {
                if offset != 0 {
                    return Err(RuntimeError::new(
                        "INVALID_CURSOR",
                        "a cursor cannot be combined with a raw offset",
                    ));
                }
                let decoded = connections::decode_cursor(token, "c", 1)?;
                (decoded.offset, decoded.params[0], Some(decoded.view))
            } else {
                if offset != 0 {
                    return Err(RuntimeError::new(
                        "INVALID_CURSOR",
                        "bare non-zero offsets are not continuation cursors; use next_cursor",
                    ));
                }
                (0, limit, None)
            };
            connections::validate_page(effective_limit, MAX_CONNECTION_PAGE)?;
            let (page, view_hash) = self.inner.connections.snapshot_with_view_hash(
                seed,
                effective_offset,
                effective_limit,
            );
            if let Some(expected) = expected_view {
                if expected != view_hash {
                    return Err(RuntimeError::new(
                        "STALE_CURSOR",
                        "connection cursor no longer matches this instance's current connection view",
                    ));
                }
            }
            (page, view_hash, effective_limit)
        };
        if let Some(next) = page.next_offset {
            page.next_cursor = Some(connections::encode_cursor(
                "c",
                next,
                &[effective_limit],
                view_hash,
            ));
        }
        Ok(page)
    }

    /// Request cancellation of one active connection in this engine instance.
    /// The command is scoped to the owning registry; ids are never reused.
    pub fn close_connection(&self, connection_id: u64) -> Result<ConnectionSnapshot, RuntimeError> {
        self.inner.connections.cancel(connection_id)
    }

    /// Atomically switch a select group to one directly declared executable
    /// node. The candidate is validated before a single map insertion; on
    /// any error selections and generation stay unchanged. Already accepted
    /// sessions continue with their pinned old selection.
    ///
    /// Selection accepts exact raw configuration identity only. Display
    /// labels are output-only and contain an internal ASCII space, which the
    /// strict configured-name grammar excludes; no label can therefore be
    /// declared as a raw name, in this generation or any other.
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
        control.published.selection_revision =
            control.published.selection_revision.saturating_add(1);
        let catalog = SafeCatalog::new(&control.published.config, control.published.generation);
        Ok(GroupSelectionReceipt {
            group: catalog.group(group, 0),
            previous: previous.map(|name| catalog.member(&name, 0)),
            selected: catalog.member(member, 0),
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
        let egress = self.allocate_egress_policy(generation)?;
        let resolver = dns::build_dns_runtime_with_policy(
            &config,
            self.inner.dns_transport.clone(),
            egress.clone(),
        )?;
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
        let (health_tx, health_rx) = tokio::sync::mpsc::unbounded_channel::<HealthCommand>();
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
        let scheduler_egress = egress.clone();
        let handle = tokio::spawn(async move {
            if armed_rx.await.is_err() {
                return;
            }
            let scheduler_future = HealthScheduler::new(
                initial_health,
                scheduler_egress,
                scheduler_trust,
                health_rx,
                scheduler_shutdown,
            )
            .run();
            let health_handle = tokio::spawn(scheduler_future);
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
            if let Err(error) = self.activate_egress_policy(&egress, true) {
                drop(control);
                self.inner.finish_run(run_id);
                return Err(error);
            }
            control.published.egress = egress;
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
        #[cfg(feature = "controlled-egress")]
        if let Some(network) = &self.inner.controlled {
            network.stop();
        }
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
        let catalog = SafeCatalog::new(&config, generation);
        let result = match (http, socks5) {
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
        };
        result.map(|mut explanation| {
            sanitize_explanation(&mut explanation, &catalog);
            explanation
        })
    }
}

fn remap_explanation_field(
    object: &mut serde_json::Map<String, Value>,
    key: &str,
    lookup: impl FnOnce(&str) -> String,
) {
    let Some(raw) = object.get(key).and_then(Value::as_str).map(str::to_owned) else {
        return;
    };
    let safe = lookup(&raw);
    if let Some(slot) = object.get_mut(key) {
        *slot = Value::String(safe);
    }
}

/// Explanation is a presentation surface. Plan selection, rule evaluation and
/// the HTTP/SOCKS5 equivalence comparison all use raw names; only after the
/// result is settled do we rewrite config-derived names through the same
/// collision-free catalog used by snapshots, selections, status and stats.
fn sanitize_explanation(explanation: &mut Value, catalog: &SafeCatalog) {
    let Some(object) = explanation.as_object_mut() else {
        return;
    };
    remap_explanation_field(object, "target", |raw| catalog.member(raw, 0));
    remap_explanation_field(object, "group", |raw| catalog.group(raw, 0));
    remap_explanation_field(object, "selection", |raw| catalog.member(raw, 0));
    remap_explanation_field(object, "node", |raw| catalog.node(raw, 0));
    if let Some(plan) = object.get_mut("plan").and_then(Value::as_object_mut) {
        remap_explanation_field(plan, "group", |raw| catalog.group(raw, 0));
        remap_explanation_field(plan, "node", |raw| catalog.node(raw, 0));
        remap_explanation_field(plan, "planned_node", |raw| catalog.member(raw, 0));
        if let Some(nodes) = plan.get_mut("nodes").and_then(Value::as_array_mut) {
            for (index, node) in nodes.iter_mut().enumerate() {
                if let Some(raw) = node.as_str() {
                    *node = Value::String(catalog.member(raw, index));
                }
            }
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
        let previous_generation = control.published.generation;
        let generation = previous_generation.checked_add(1).ok_or_else(|| {
            RuntimeError::new(
                "RELOAD_GENERATION_EXHAUSTED",
                "configuration generation cannot advance; previous snapshot retained",
            )
        })?;
        let egress = self.allocate_egress_policy(generation)?;
        let resolver = dns::build_dns_runtime_with_policy(
            &candidate,
            self.inner.dns_transport.clone(),
            egress.clone(),
        )
        .map_err(|error| {
            RuntimeError::new(
                "RELOAD_INVALID_CONFIG",
                format!("candidate configuration rejected: {}", error.code),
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
        if health_tx.is_closed() {
            return Err(RuntimeError::new(
                "RELOAD_NOT_RUNNING",
                "health scheduler is no longer active; candidate was not published",
            ));
        }
        // Publish the reserved epoch only after every candidate check passed.
        // Old pending requests are cancelled; old uncommitted sockets become
        // stale; already-committed streams keep published survival semantics.
        let (ready_tx, ready_rx) = tokio::sync::oneshot::channel::<()>();
        if health_tx
            .send((next_health.clone(), egress.clone(), Some(ready_rx)))
            .is_err()
        {
            return Err(RuntimeError::new(
                "RELOAD_NOT_RUNNING",
                "health scheduler is no longer active; candidate was not published",
            ));
        }
        // On failure `?` drops ready_tx, telling the scheduler to discard this
        // candidate; the old epoch was never invalidated.
        self.activate_egress_policy(&egress, false)?;
        let _ = ready_tx.send(());
        // New accepts/sessions immediately pin the new generation. The old
        // generation is cancelled and its probes drain in the scheduler.
        if let Some(old_health) = control.published.health.take() {
            old_health.cancel();
        }
        let selection_revision = control.published.selection_revision;
        control.published = Published {
            config: Arc::new(candidate),
            selections,
            generation,
            selection_revision,
            resolver,
            health: Some(next_health),
            load_balance: Some(next_load_balance),
            egress,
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
                let (config, selections, generation, resolver, health, load_balance, egress) = {
                    let control = inner.lock();
                    (
                        control.published.config.clone(),
                        control.published.selections.clone(),
                        control.published.generation,
                        control.published.resolver.clone(),
                        control.published.health.clone(),
                        control.published.load_balance.clone(),
                        control.published.egress.clone(),
                    )
                };
                let trust = inner.trust.clone();
                let stats = inner.stats.clone();
                let (connection, mut cancel_rx) = match inner.connections.register(generation) {
                    Ok(pair) => pair,
                    Err(_) => {
                        drop(stream);
                        drop(slot);
                        drop(tracked_slot);
                        continue;
                    }
                };
                let guard = SessionGuard::new(stats, Some(connection));
                let lease = slot.attach();
                let tracked_lease = tracked_slot.insert();
                // Test-only instrumentation: the barrier parks this task
                // after the handler ended and the session lease was released,
                // but before the task returns to the accept loop. Without the
                // feature the task returns as soon as the handler ends.
                #[cfg(feature = "test-support")]
                let barrier = inner.dev.clone();
                sessions.spawn(async move {
                    let run_session = async move {
                        let _lease = lease;
                        let mut guard = guard;
                        let session_future = session::handle_session(
                            stream,
                            peer,
                            config,
                            selections,
                            health,
                            load_balance,
                            trust,
                            resolver,
                            egress,
                            &mut guard,
                        );
                        tokio::pin!(session_future);
                        tokio::select! {
                            biased;
                            _ = cancel_rx.changed() => {}
                            _ = session_future.as_mut() => {}
                        }
                    };
                    run_session.await;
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
