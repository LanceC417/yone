//! Full-v2 runtime accounting.
//!
//! The legacy fields keep their original meaning. The full-only breakdowns
//! are additive diagnostics keyed by configured node/group name or by the
//! protocol kind from the core model; no addresses, headers or secrets are
//! recorded. Every update and every snapshot is committed under one mutex, so
//! accepted == active + terminal outcomes is a stable invariant of a snapshot,
//! not an accident of atomic ordering.
use super::connections::ConnectionBinding;
use crate::StatsSnapshot;
use serde::Serialize;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard};

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct FullNodeStats {
    pub sessions: u64,
    pub succeeded: u64,
    pub failed: u64,
    pub unsupported: u64,
    pub cancelled: u64,
    pub bytes_up: u64,
    pub bytes_down: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct FullProtocolStats {
    pub sessions: u64,
    pub succeeded: u64,
    pub failed: u64,
    pub unsupported: u64,
    pub cancelled: u64,
    pub bytes_up: u64,
    pub bytes_down: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct FullGroupStats {
    pub sessions: u64,
    pub succeeded: u64,
    pub failed: u64,
    pub unsupported: u64,
    pub cancelled: u64,
    pub bytes_up: u64,
    pub bytes_down: u64,
}

/// Serialized legacy fields are flattened at the top level; Rust callers can
/// read the unchanged legacy record through stats.legacy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FullStatsSnapshot {
    #[serde(flatten)]
    pub legacy: StatsSnapshot,
    /// Subset of rejected: REJECT-DROP sessions (always closed silently).
    pub reject_drop: u64,
    pub by_node: BTreeMap<String, FullNodeStats>,
    pub by_protocol: BTreeMap<String, FullProtocolStats>,
    pub by_group: BTreeMap<String, FullGroupStats>,
}

impl FullStatsSnapshot {
    /// Accepted sessions equal active plus every terminal outcome, including
    /// REJECT-DROP (which is a subset of rejected, not another terminal).
    pub fn is_conserved(&self) -> bool {
        let l = &self.legacy;
        l.accepted
            == l.active
                .saturating_add(l.direct)
                .saturating_add(l.proxied)
                .saturating_add(l.rejected)
                .saturating_add(l.unsupported)
                .saturating_add(l.failed)
                .saturating_add(l.cancelled)
    }
}

#[derive(Debug, Default)]
struct StatsState {
    accepted: u64,
    active: u64,
    direct: u64,
    proxied: u64,
    rejected: u64,
    reject_drop: u64,
    unsupported: u64,
    failed: u64,
    named_failed: u64,
    cancelled: u64,
    bytes_up: u64,
    bytes_down: u64,
    handshake_bytes_up: u64,
    handshake_bytes_down: u64,
    nodes: BTreeMap<String, FullNodeStats>,
    protocols: BTreeMap<String, FullProtocolStats>,
    groups: BTreeMap<String, FullGroupStats>,
}

#[derive(Debug, Default)]
pub(crate) struct FullStats {
    state: Mutex<StatsState>,
}

impl FullStats {
    fn lock(&self) -> MutexGuard<'_, StatsState> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub(crate) fn accept(&self) {
        let mut state = self.lock();
        state.accepted = state.accepted.saturating_add(1);
        state.active = state.active.saturating_add(1);
    }

    pub(crate) fn snapshot(&self) -> FullStatsSnapshot {
        let state = self.lock();
        FullStatsSnapshot {
            legacy: StatsSnapshot {
                accepted: state.accepted,
                active: state.active,
                direct: state.direct,
                proxied: state.proxied,
                rejected: state.rejected,
                unsupported: state.unsupported,
                failed: state.failed,
                named_failed: state.named_failed,
                cancelled: state.cancelled,
                bytes_up: state.bytes_up,
                bytes_down: state.bytes_down,
                handshake_bytes_up: state.handshake_bytes_up,
                handshake_bytes_down: state.handshake_bytes_down,
            },
            reject_drop: state.reject_drop,
            by_node: state.nodes.clone(),
            by_protocol: state.protocols.clone(),
            by_group: state.groups.clone(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SessionEnd {
    Direct { up: u64, down: u64 },
    Proxied { up: u64, down: u64 },
    Rejected { drop: bool },
    Unsupported,
    Failed,
    NamedFailed,
}

/// One per admitted session. Whichever way the connection task goes away, it
/// records exactly one terminal outcome; an unfinished future dropped during
/// stop/abort is a cancellation, never a success.
pub(crate) struct SessionGuard {
    stats: Arc<FullStats>,
    end: Option<SessionEnd>,
    node: Option<String>,
    protocol: Option<&'static str>,
    group: Option<String>,
    handshake_up: u64,
    handshake_down: u64,
    connection: Option<ConnectionBinding>,
}

impl SessionGuard {
    pub(crate) fn new(stats: Arc<FullStats>, connection: Option<ConnectionBinding>) -> Self {
        stats.accept();
        Self {
            stats,
            end: None,
            node: None,
            protocol: None,
            group: None,
            handshake_up: 0,
            handshake_down: 0,
            connection,
        }
    }

    pub(crate) fn set_stage(&mut self, stage: &'static str) {
        if let Some(connection) = &self.connection {
            connection.registry.stage(connection.id, stage);
        }
    }

    pub(crate) fn meter(&self) -> Option<ConnectionBinding> {
        self.connection.clone()
    }

    pub(crate) fn set_group(&mut self, group: &str) {
        self.group = Some(group.to_owned());
    }

    pub(crate) fn set_node(&mut self, node: &str, protocol: &'static str) {
        self.node = Some(node.to_owned());
        self.protocol = Some(protocol);
    }

    pub(crate) fn handshake_up(&mut self, bytes: usize) {
        self.handshake_up = self.handshake_up.saturating_add(bytes as u64);
        if let Some(connection) = &self.connection {
            connection.add_handshake_up(bytes);
        }
    }

    pub(crate) fn handshake_down(&mut self, bytes: usize) {
        self.handshake_down = self.handshake_down.saturating_add(bytes as u64);
        if let Some(connection) = &self.connection {
            connection.add_handshake_down(bytes);
        }
    }

    /// Finalize normally. The commit happens in Drop so no early return can
    /// bypass accounting.
    pub(crate) fn finish(&mut self, end: SessionEnd) {
        self.end = Some(end);
    }
}

impl Drop for SessionGuard {
    fn drop(&mut self) {
        let connection_outcome: (&'static str, Option<String>) = match self.end {
            Some(SessionEnd::Direct { .. }) | Some(SessionEnd::Proxied { .. }) => {
                ("completed", None)
            }
            Some(SessionEnd::Rejected { .. }) => ("rejected", Some("REJECTED".to_owned())),
            Some(SessionEnd::Unsupported) => (
                "unsupported",
                Some("UNSUPPORTED_PROFILE_FEATURE".to_owned()),
            ),
            Some(SessionEnd::Failed) => ("failed", Some("SESSION_FAILED".to_owned())),
            Some(SessionEnd::NamedFailed) => ("failed", Some("UPSTREAM_FAILED".to_owned())),
            None if std::thread::panicking() => ("failed", Some("SESSION_FAILED".to_owned())),
            None => ("cancelled", None),
        };
        if let Some(connection) = &self.connection {
            connection
                .registry
                .finish(connection.id, connection_outcome.0, connection_outcome.1);
        }
        let mut state = self.stats.lock();
        state.handshake_bytes_up = state.handshake_bytes_up.saturating_add(self.handshake_up);
        state.handshake_bytes_down = state
            .handshake_bytes_down
            .saturating_add(self.handshake_down);
        let end = match self.end {
            Some(end) => end,
            None if std::thread::panicking() => {
                if self.node.is_some() {
                    SessionEnd::NamedFailed
                } else {
                    SessionEnd::Failed
                }
            }
            None => {
                state.cancelled = state.cancelled.saturating_add(1);
                attribute(&mut state, self, "cancelled", 0, 0);
                state.active = state.active.saturating_sub(1);
                return;
            }
        };
        match end {
            SessionEnd::Direct { up, down } => {
                state.direct = state.direct.saturating_add(1);
                state.bytes_up = state.bytes_up.saturating_add(up);
                state.bytes_down = state.bytes_down.saturating_add(down);
                attribute(&mut state, self, "direct", up, down);
            }
            SessionEnd::Proxied { up, down } => {
                state.proxied = state.proxied.saturating_add(1);
                state.bytes_up = state.bytes_up.saturating_add(up);
                state.bytes_down = state.bytes_down.saturating_add(down);
                attribute(&mut state, self, "succeeded", up, down);
            }
            SessionEnd::Rejected { drop } => {
                state.rejected = state.rejected.saturating_add(1);
                if drop {
                    state.reject_drop = state.reject_drop.saturating_add(1);
                }
            }
            SessionEnd::Unsupported => {
                state.unsupported = state.unsupported.saturating_add(1);
                attribute(&mut state, self, "unsupported", 0, 0);
            }
            SessionEnd::Failed => {
                state.failed = state.failed.saturating_add(1);
                attribute(&mut state, self, "failed", 0, 0);
            }
            SessionEnd::NamedFailed => {
                state.failed = state.failed.saturating_add(1);
                state.named_failed = state.named_failed.saturating_add(1);
                attribute(&mut state, self, "failed", 0, 0);
            }
        }
        // Publish every terminal counter and breakdown before releasing the
        // single state lock. Observers therefore never see partial commits.
        state.active = state.active.saturating_sub(1);
    }
}

trait Bucket {
    fn counters(
        &mut self,
    ) -> (
        &mut u64,
        &mut u64,
        &mut u64,
        &mut u64,
        &mut u64,
        &mut u64,
        &mut u64,
    );
}

impl Bucket for FullNodeStats {
    fn counters(
        &mut self,
    ) -> (
        &mut u64,
        &mut u64,
        &mut u64,
        &mut u64,
        &mut u64,
        &mut u64,
        &mut u64,
    ) {
        (
            &mut self.sessions,
            &mut self.succeeded,
            &mut self.failed,
            &mut self.unsupported,
            &mut self.cancelled,
            &mut self.bytes_up,
            &mut self.bytes_down,
        )
    }
}

impl Bucket for FullProtocolStats {
    fn counters(
        &mut self,
    ) -> (
        &mut u64,
        &mut u64,
        &mut u64,
        &mut u64,
        &mut u64,
        &mut u64,
        &mut u64,
    ) {
        (
            &mut self.sessions,
            &mut self.succeeded,
            &mut self.failed,
            &mut self.unsupported,
            &mut self.cancelled,
            &mut self.bytes_up,
            &mut self.bytes_down,
        )
    }
}

impl Bucket for FullGroupStats {
    fn counters(
        &mut self,
    ) -> (
        &mut u64,
        &mut u64,
        &mut u64,
        &mut u64,
        &mut u64,
        &mut u64,
        &mut u64,
    ) {
        (
            &mut self.sessions,
            &mut self.succeeded,
            &mut self.failed,
            &mut self.unsupported,
            &mut self.cancelled,
            &mut self.bytes_up,
            &mut self.bytes_down,
        )
    }
}

fn bump<B: Bucket + Default>(
    map: &mut BTreeMap<String, B>,
    key: &str,
    field: &str,
    up: u64,
    down: u64,
) {
    let entry = map.entry(key.to_owned()).or_default();
    let (sessions, succeeded, failed, unsupported, cancelled, bytes_up, bytes_down) =
        entry.counters();
    *sessions = sessions.saturating_add(1);
    match field {
        "failed" => *failed = failed.saturating_add(1),
        "unsupported" => *unsupported = unsupported.saturating_add(1),
        "cancelled" => *cancelled = cancelled.saturating_add(1),
        _ => {
            *succeeded = succeeded.saturating_add(1);
            *bytes_up = bytes_up.saturating_add(up);
            *bytes_down = bytes_down.saturating_add(down);
        }
    }
}

fn attribute(state: &mut StatsState, guard: &SessionGuard, field: &str, up: u64, down: u64) {
    if let Some(name) = &guard.node {
        bump(&mut state.nodes, name, field, up, down);
    }
    if let Some(proto) = guard.protocol {
        bump(&mut state.protocols, proto, field, up, down);
    }
    if let Some(group) = &guard.group {
        bump(&mut state.groups, group, field, up, down);
    }
}
