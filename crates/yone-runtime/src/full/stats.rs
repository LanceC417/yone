//! Full-v2 runtime accounting.
//!
//! The legacy fields keep their original meaning. The full-only breakdowns
//! are additive diagnostics keyed by configured node/group name or by the
//! protocol kind from the core model; no addresses, headers or secrets are
//! recorded.
use crate::StatsSnapshot;
use serde::Serialize;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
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
/// read the unchanged legacy record through `stats.legacy`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FullStatsSnapshot {
    #[serde(flatten)]
    pub legacy: StatsSnapshot,
    /// Subset of `rejected`: REJECT-DROP sessions (always closed silently).
    pub reject_drop: u64,
    pub by_node: BTreeMap<String, FullNodeStats>,
    pub by_protocol: BTreeMap<String, FullProtocolStats>,
    pub by_group: BTreeMap<String, FullGroupStats>,
}

impl FullStatsSnapshot {
    /// Accepted sessions equal active plus every terminal outcome, including
    /// REJECT-DROP (which is a subset of `rejected`, not another terminal).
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
pub(crate) struct FullStats {
    accepted: AtomicU64,
    active: AtomicU64,
    direct: AtomicU64,
    proxied: AtomicU64,
    rejected: AtomicU64,
    reject_drop: AtomicU64,
    unsupported: AtomicU64,
    failed: AtomicU64,
    named_failed: AtomicU64,
    cancelled: AtomicU64,
    bytes_up: AtomicU64,
    bytes_down: AtomicU64,
    handshake_bytes_up: AtomicU64,
    handshake_bytes_down: AtomicU64,
    nodes: Mutex<BTreeMap<String, FullNodeStats>>,
    protocols: Mutex<BTreeMap<String, FullProtocolStats>>,
    groups: Mutex<BTreeMap<String, FullGroupStats>>,
}

impl FullStats {
    fn map<'a, T>(m: &'a Mutex<BTreeMap<String, T>>) -> MutexGuard<'a, BTreeMap<String, T>> {
        m.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub(crate) fn accept(&self) {
        self.accepted.fetch_add(1, Ordering::Relaxed);
        self.active.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn snapshot(&self) -> FullStatsSnapshot {
        let g = |a: &AtomicU64| a.load(Ordering::Relaxed);
        FullStatsSnapshot {
            legacy: StatsSnapshot {
                accepted: g(&self.accepted),
                active: g(&self.active),
                direct: g(&self.direct),
                proxied: g(&self.proxied),
                rejected: g(&self.rejected),
                unsupported: g(&self.unsupported),
                failed: g(&self.failed),
                named_failed: g(&self.named_failed),
                cancelled: g(&self.cancelled),
                bytes_up: g(&self.bytes_up),
                bytes_down: g(&self.bytes_down),
                handshake_bytes_up: g(&self.handshake_bytes_up),
                handshake_bytes_down: g(&self.handshake_bytes_down),
            },
            reject_drop: g(&self.reject_drop),
            by_node: Self::map(&self.nodes).clone(),
            by_protocol: Self::map(&self.protocols).clone(),
            by_group: Self::map(&self.groups).clone(),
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
}

impl SessionGuard {
    pub(crate) fn new(stats: Arc<FullStats>) -> Self {
        stats.accept();
        Self {
            stats,
            end: None,
            node: None,
            protocol: None,
            group: None,
            handshake_up: 0,
            handshake_down: 0,
        }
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
    }

    pub(crate) fn handshake_down(&mut self, bytes: usize) {
        self.handshake_down = self.handshake_down.saturating_add(bytes as u64);
    }

    /// Finalize normally. The commit happens in Drop so no early return can
    /// bypass accounting.
    pub(crate) fn finish(&mut self, end: SessionEnd) {
        self.end = Some(end);
    }
}

impl Drop for SessionGuard {
    fn drop(&mut self) {
        let s = &self.stats;
        s.handshake_bytes_up
            .fetch_add(self.handshake_up, Ordering::Relaxed);
        s.handshake_bytes_down
            .fetch_add(self.handshake_down, Ordering::Relaxed);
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
                s.cancelled.fetch_add(1, Ordering::Relaxed);
                self.attribute_cancelled();
                // Public active is the quiescence signal: publish all terminal
                // attribution for this session before decrementing it.
                s.active.fetch_sub(1, Ordering::Release);
                return;
            }
        };
        let (end_name, bytes) = match end {
            SessionEnd::Direct { up, down } => {
                s.direct.fetch_add(1, Ordering::Relaxed);
                s.bytes_up.fetch_add(up, Ordering::Relaxed);
                s.bytes_down.fetch_add(down, Ordering::Relaxed);
                ("direct", (up, down))
            }
            SessionEnd::Proxied { up, down } => {
                s.proxied.fetch_add(1, Ordering::Relaxed);
                s.bytes_up.fetch_add(up, Ordering::Relaxed);
                s.bytes_down.fetch_add(down, Ordering::Relaxed);
                ("succeeded", (up, down))
            }
            SessionEnd::Rejected { drop } => {
                s.rejected.fetch_add(1, Ordering::Relaxed);
                if drop {
                    s.reject_drop.fetch_add(1, Ordering::Relaxed);
                }
                s.active.fetch_sub(1, Ordering::Release);
                return;
            }
            SessionEnd::Unsupported => {
                s.unsupported.fetch_add(1, Ordering::Relaxed);
                ("unsupported", (0, 0))
            }
            SessionEnd::Failed => {
                s.failed.fetch_add(1, Ordering::Relaxed);
                ("failed", (0, 0))
            }
            SessionEnd::NamedFailed => {
                s.failed.fetch_add(1, Ordering::Relaxed);
                s.named_failed.fetch_add(1, Ordering::Relaxed);
                ("failed", (0, 0))
            }
        };
        self.attribute(end_name, bytes);
        s.active.fetch_sub(1, Ordering::Release);
    }
}

impl SessionGuard {
    fn attribute_cancelled(&self) {
        self.attribute("cancelled", (0, 0));
    }
    fn attribute(&self, field: &str, (up, down): (u64, u64)) {
        if let Some(name) = &self.node {
            let mut map = FullStats::map(&self.stats.nodes);
            let e = map.entry(name.clone()).or_default();
            Self::bump(e, field, up, down);
        }
        if let Some(proto) = self.protocol {
            let mut map = FullStats::map(&self.stats.protocols);
            let e = map.entry(proto.to_owned()).or_default();
            match field {
                "failed" => {
                    e.sessions += 1;
                    e.failed += 1;
                }
                "unsupported" => {
                    e.sessions += 1;
                    e.unsupported += 1;
                }
                "cancelled" => {
                    e.sessions += 1;
                    e.cancelled += 1;
                }
                _ => {
                    e.sessions += 1;
                    e.succeeded += 1;
                    e.bytes_up += up;
                    e.bytes_down += down;
                }
            }
        }
        if let Some(group) = &self.group {
            let mut map = FullStats::map(&self.stats.groups);
            let e = map.entry(group.clone()).or_default();
            match field {
                "failed" => {
                    e.sessions += 1;
                    e.failed += 1;
                }
                "unsupported" => {
                    e.sessions += 1;
                    e.unsupported += 1;
                }
                "cancelled" => {
                    e.sessions += 1;
                    e.cancelled += 1;
                }
                _ => {
                    e.sessions += 1;
                    e.succeeded += 1;
                    e.bytes_up += up;
                    e.bytes_down += down;
                }
            }
        }
    }
    fn bump(e: &mut FullNodeStats, field: &str, up: u64, down: u64) {
        match field {
            "failed" => {
                e.sessions += 1;
                e.failed += 1;
            }
            "unsupported" => {
                e.sessions += 1;
                e.unsupported += 1;
            }
            "cancelled" => {
                e.sessions += 1;
                e.cancelled += 1;
            }
            _ => {
                e.sessions += 1;
                e.succeeded += 1;
                e.bytes_up += up;
                e.bytes_down += down;
            }
        }
    }
}
