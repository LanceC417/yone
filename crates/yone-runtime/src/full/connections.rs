//! Bounded, secret-free connection observation and per-instance close.
//!
//! Connection identifiers are monotonic per engine instance, never reused and
//! explicitly refuse exhaustion. Only stages, states, byte counters and
//! terminal classification are retained: no peer address, host, request, URL,
//! header or credential enters the registry.
use crate::RuntimeError;
use serde::Serialize;
use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard};
use tokio::sync::watch;

pub const MAX_CONNECTION_PAGE: usize = 64;
pub const DEFAULT_CONNECTION_PAGE: usize = 32;
pub const TERMINAL_CONNECTION_HISTORY: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ConnectionSnapshot {
    pub connection_id: u64,
    pub generation: u64,
    pub stage: String,
    pub state: String,
    pub bytes_up: u64,
    pub bytes_down: u64,
    pub handshake_bytes_up: u64,
    pub handshake_bytes_down: u64,
    pub cancel_requested: bool,
    pub failure_code: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ConnectionPage {
    pub total: usize,
    pub active: usize,
    pub offset: usize,
    pub limit: usize,
    pub next_offset: Option<usize>,
    /// Opaque continuation cursor bound to this instance's current generation
    /// and complete connection view. Clients must not treat raw offsets as a
    /// safe cross-view cursor.
    pub next_cursor: Option<String>,
    pub items: Vec<ConnectionSnapshot>,
}

struct ActiveConnection {
    generation: u64,
    stage: &'static str,
    cancel: watch::Sender<bool>,
    cancel_requested: bool,
    bytes_up: u64,
    bytes_down: u64,
    handshake_up: u64,
    handshake_down: u64,
}

#[derive(Default)]
struct RegistryState {
    next_id: u64,
    active: BTreeMap<u64, ActiveConnection>,
    terminal: VecDeque<ConnectionSnapshot>,
}

pub(crate) struct ConnectionRegistry {
    state: Mutex<RegistryState>,
}

/// Cloneable live accounting handle for one registered connection. It only
/// increments counters on the same registry/id; it does not own finalization.
#[derive(Clone)]
pub(crate) struct ConnectionBinding {
    pub(crate) registry: Arc<ConnectionRegistry>,
    pub(crate) id: u64,
}

impl ConnectionBinding {
    pub(crate) fn add_business_up(&self, bytes: usize) {
        self.registry.add_counters(self.id, bytes as u64, 0, 0, 0);
    }
    pub(crate) fn add_business_down(&self, bytes: usize) {
        self.registry.add_counters(self.id, 0, bytes as u64, 0, 0);
    }
    pub(crate) fn add_handshake_up(&self, bytes: usize) {
        self.registry.add_counters(self.id, 0, 0, bytes as u64, 0);
    }
    pub(crate) fn add_handshake_down(&self, bytes: usize) {
        self.registry.add_counters(self.id, 0, 0, 0, bytes as u64);
    }
}

impl ConnectionRegistry {
    pub(crate) fn new() -> Self {
        Self {
            state: Mutex::new(RegistryState {
                next_id: 1,
                ..RegistryState::default()
            }),
        }
    }

    fn lock(&self) -> MutexGuard<'_, RegistryState> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub(crate) fn register(
        self: &Arc<Self>,
        generation: u64,
    ) -> Result<(ConnectionBinding, watch::Receiver<bool>), RuntimeError> {
        let mut state = self.lock();
        let id = state.next_id;
        let Some(next_id) = id.checked_add(1) else {
            return Err(RuntimeError::new(
                "CONNECTION_ID_EXHAUSTED",
                "connection identifier space is exhausted; refusing to reuse an identifier",
            ));
        };
        state.next_id = next_id;
        let (cancel, receiver) = watch::channel(false);
        state.active.insert(
            id,
            ActiveConnection {
                generation,
                stage: "admitted",
                cancel,
                cancel_requested: false,
                bytes_up: 0,
                bytes_down: 0,
                handshake_up: 0,
                handshake_down: 0,
            },
        );
        Ok((
            ConnectionBinding {
                registry: Arc::clone(self),
                id,
            },
            receiver,
        ))
    }

    fn add_counters(
        &self,
        id: u64,
        bytes_up: u64,
        bytes_down: u64,
        handshake_up: u64,
        handshake_down: u64,
    ) {
        let mut state = self.lock();
        if let Some(active) = state.active.get_mut(&id) {
            active.bytes_up = active.bytes_up.saturating_add(bytes_up);
            active.bytes_down = active.bytes_down.saturating_add(bytes_down);
            active.handshake_up = active.handshake_up.saturating_add(handshake_up);
            active.handshake_down = active.handshake_down.saturating_add(handshake_down);
        }
    }

    pub(crate) fn stage(&self, id: u64, stage: &'static str) {
        let mut state = self.lock();
        if let Some(active) = state.active.get_mut(&id) {
            active.stage = stage;
        }
    }

    pub(crate) fn cancel(&self, id: u64) -> Result<ConnectionSnapshot, RuntimeError> {
        let mut state = self.lock();
        if let Some(active) = state.active.get_mut(&id) {
            active.cancel_requested = true;
            let _ = active.cancel.send(true);
            return Ok(ConnectionSnapshot {
                connection_id: id,
                generation: active.generation,
                stage: active.stage.to_owned(),
                state: "active".to_owned(),
                bytes_up: active.bytes_up,
                bytes_down: active.bytes_down,
                handshake_bytes_up: active.handshake_up,
                handshake_bytes_down: active.handshake_down,
                cancel_requested: true,
                failure_code: None,
            });
        }
        if state.terminal.iter().any(|entry| entry.connection_id == id) {
            return Err(RuntimeError::new(
                "CONNECTION_NOT_ACTIVE",
                "connection is no longer active",
            ));
        }
        Err(RuntimeError::new(
            "CONNECTION_NOT_FOUND",
            "no connection with this identifier exists in this runtime",
        ))
    }

    pub(crate) fn finish(&self, id: u64, state_name: &'static str, failure_code: Option<String>) {
        let mut state = self.lock();
        let Some(active) = state.active.remove(&id) else {
            return;
        };
        let snapshot = ConnectionSnapshot {
            connection_id: id,
            generation: active.generation,
            stage: state_name.to_owned(),
            state: state_name.to_owned(),
            bytes_up: active.bytes_up,
            bytes_down: active.bytes_down,
            handshake_bytes_up: active.handshake_up,
            handshake_bytes_down: active.handshake_down,
            cancel_requested: active.cancel_requested,
            failure_code,
        };
        state.terminal.push_back(snapshot);
        while state.terminal.len() > TERMINAL_CONNECTION_HISTORY {
            state.terminal.pop_front();
        }
    }

    fn all_entries(state: &RegistryState) -> Vec<ConnectionSnapshot> {
        let mut all: Vec<ConnectionSnapshot> = state
            .active
            .iter()
            .map(|(id, entry)| ConnectionSnapshot {
                connection_id: *id,
                generation: entry.generation,
                stage: entry.stage.to_owned(),
                state: "active".to_owned(),
                bytes_up: entry.bytes_up,
                bytes_down: entry.bytes_down,
                handshake_bytes_up: entry.handshake_up,
                handshake_bytes_down: entry.handshake_down,
                cancel_requested: entry.cancel_requested,
                failure_code: None,
            })
            .chain(state.terminal.iter().cloned())
            .collect();
        all.sort_by_key(|entry| entry.connection_id);
        all
    }

    pub(crate) fn snapshot(&self, offset: usize, limit: usize) -> ConnectionPage {
        let state = self.lock();
        let active = state.active.len();
        let all = Self::all_entries(&state);
        let total = all.len();
        let items: Vec<ConnectionSnapshot> = all.into_iter().skip(offset).take(limit).collect();
        let next_offset = offset.checked_add(items.len()).filter(|next| *next < total);
        ConnectionPage {
            total,
            active,
            offset,
            limit,
            next_offset,
            next_cursor: None,
            items,
        }
    }

    /// One lock-bounded view used for cursor pagination: derive the complete
    /// ordered entry list once, then compute both the view hash and the page
    /// slice from that same immutable list and the same active/terminal
    /// counts. A concurrent byte update, stage change, join, cancellation,
    /// finish or terminal-history eviction cannot tear the page from the hash
    /// that the caller embeds in `next_cursor`.
    pub(crate) fn snapshot_with_view_hash(
        &self,
        seed: u64,
        offset: usize,
        limit: usize,
    ) -> (ConnectionPage, u64) {
        let state = self.lock();
        let active = state.active.len();
        let terminal = state.terminal.len();
        let all = Self::all_entries(&state);
        let total = all.len();
        let view_hash = Self::entries_view_hash(seed, &all, active, terminal);
        let items: Vec<ConnectionSnapshot> = all.into_iter().skip(offset).take(limit).collect();
        let next_offset = offset.checked_add(items.len()).filter(|next| *next < total);
        (
            ConnectionPage {
                total,
                active,
                offset,
                limit,
                next_offset,
                next_cursor: None,
                items,
            },
            view_hash,
        )
    }

    fn entries_view_hash(
        seed: u64,
        all: &[ConnectionSnapshot],
        active: usize,
        terminal: usize,
    ) -> u64 {
        let mut hash = seed;
        for entry in all {
            hash = fnv_field(hash, &entry.connection_id.to_le_bytes());
            hash = fnv_field(hash, &entry.generation.to_le_bytes());
            hash = fnv_field(hash, entry.stage.as_bytes());
            hash = fnv_field(hash, entry.state.as_bytes());
            hash = fnv_field(hash, &entry.bytes_up.to_le_bytes());
            hash = fnv_field(hash, &entry.bytes_down.to_le_bytes());
            hash = fnv_field(hash, &entry.handshake_bytes_up.to_le_bytes());
            hash = fnv_field(hash, &entry.handshake_bytes_down.to_le_bytes());
            hash = fnv_field(hash, &[entry.cancel_requested as u8]);
            if let Some(code) = entry.failure_code.as_deref() {
                hash = fnv_field(hash, code.as_bytes());
            }
        }
        hash = fnv_field(hash, &(active as u64).to_le_bytes());
        hash = fnv_field(hash, &(terminal as u64).to_le_bytes());
        hash
    }

    /// Stable hash of the complete active + retained-terminal connection view.
    /// Any join, byte change, stage change, removal, terminal history eviction
    /// or cancellation changes it, invalidating pagination cursors.
    #[cfg(test)]
    pub(crate) fn view_hash(&self, seed: u64) -> u64 {
        let state = self.lock();
        let all = Self::all_entries(&state);
        Self::entries_view_hash(seed, &all, state.active.len(), state.terminal.len())
    }

    #[cfg(test)]
    pub(crate) fn force_next_id_for_test(&self, next_id: u64) {
        self.lock().next_id = next_id;
    }
}

pub(crate) fn validate_page(limit: usize, max: usize) -> Result<usize, RuntimeError> {
    if limit == 0 || limit > max {
        return Err(RuntimeError::new(
            "INVALID_PAGINATION",
            format!("page limit must be between 1 and {max}"),
        ));
    }
    Ok(limit)
}

pub(crate) const FNV_OFFSET: u64 = 0xcbf29ce484222325;
pub(crate) const FNV_PRIME: u64 = 0x100000001b3;

pub(crate) fn fnv_field(mut hash: u64, bytes: &[u8]) -> u64 {
    for byte in bytes {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(FNV_PRIME);
    }
    hash = fnv_field_sep(hash);
    hash
}
fn fnv_field_sep(hash: u64) -> u64 {
    hash.rotate_left(7) ^ 0x9e3779b97f4a7c15
}
pub(crate) fn fnv_text(seed: u64, text: &str) -> u64 {
    fnv_field(seed, text.as_bytes())
}
pub(crate) fn encode_cursor(kind: &str, offset: usize, params: &[usize], view: u64) -> String {
    let mut token = format!("v1:{kind}:{offset}");
    for param in params {
        token.push(':');
        token.push_str(&param.to_string());
    }
    token.push(':');
    token.push_str(&format!("{view:016x}"));
    token
}
pub(crate) struct DecodedCursor {
    pub(crate) offset: usize,
    pub(crate) params: Vec<usize>,
    pub(crate) view: u64,
}
pub(crate) fn decode_cursor(
    token: &str,
    kind: &str,
    param_count: usize,
) -> Result<DecodedCursor, RuntimeError> {
    let parts: Vec<&str> = token.split(':').collect();
    if parts.len() != 4 + param_count || parts[0] != "v1" || parts[1] != kind {
        return Err(RuntimeError::new(
            "INVALID_CURSOR",
            "continuation cursor is malformed",
        ));
    }
    let offset = parts[2]
        .parse::<usize>()
        .map_err(|_| RuntimeError::new("INVALID_CURSOR", "continuation cursor is malformed"))?;
    let mut params = Vec::with_capacity(param_count);
    for part in &parts[3..3 + param_count] {
        params.push(part.parse::<usize>().map_err(|_| {
            RuntimeError::new("INVALID_CURSOR", "continuation cursor is malformed")
        })?);
    }
    let view = u64::from_str_radix(parts[3 + param_count], 16)
        .map_err(|_| RuntimeError::new("INVALID_CURSOR", "continuation cursor is malformed"))?;
    Ok(DecodedCursor {
        offset,
        params,
        view,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn identifier_exhaustion_is_explicit_and_never_wraps() {
        let registry = Arc::new(ConnectionRegistry::new());
        registry.force_next_id_for_test(u64::MAX);
        assert_eq!(
            registry.register(1).err().unwrap().code,
            "CONNECTION_ID_EXHAUSTED"
        );
        assert_eq!(registry.snapshot(0, 32).total, 0);
        assert_eq!(
            registry.register(1).err().unwrap().code,
            "CONNECTION_ID_EXHAUSTED"
        );
    }
    #[test]
    fn cursor_round_trip_and_rejections() {
        let token = encode_cursor("m", 32, &[64, 64, 0], 0x123);
        let decoded = decode_cursor(&token, "m", 3).unwrap();
        assert_eq!(
            (decoded.offset, decoded.params.as_slice(), decoded.view),
            (32, &[64usize, 64, 0][..], 0x123)
        );
        assert_eq!(
            decode_cursor("v1:g:1:2:3:4:5", "m", 3).err().unwrap().code,
            "INVALID_CURSOR"
        );
        assert_eq!(
            decode_cursor("junk", "g", 3).err().unwrap().code,
            "INVALID_CURSOR"
        );
    }

    #[test]
    fn unpolled_session_guard_drop_is_one_cancelled_terminal_outcome() {
        use crate::full::stats::{FullStats, SessionEnd, SessionGuard};
        let stats = Arc::new(FullStats::default());
        let registry = Arc::new(ConnectionRegistry::new());
        for _ in 0..3 {
            let (binding, _cancel) = registry.register(1).unwrap();
            // Constructing the guard reserves active accounting, as a task
            // future would before its first poll. Dropping without polling must
            // still finish both the registry row and business accounting.
            let guard = SessionGuard::new(Arc::clone(&stats), Some(binding));
            drop(guard);
            let snapshot = stats.snapshot();
            assert!(snapshot.is_conserved());
            assert_eq!(snapshot.legacy.active, 0);
            assert_eq!(snapshot.legacy.cancelled, snapshot.legacy.accepted);
            assert!(snapshot.by_node.is_empty());
        }
        let final_stats = stats.snapshot();
        assert_eq!(final_stats.legacy.accepted, 3);
        assert_eq!(final_stats.legacy.cancelled, 3);
        assert_eq!(final_stats.legacy.proxied, 0);
        assert_eq!(final_stats.legacy.direct, 0);
        let page = registry.snapshot(0, MAX_CONNECTION_PAGE);
        assert_eq!(page.total, 3);
        assert_eq!(page.active, 0);
        for entry in &page.items {
            assert_eq!(entry.state, "cancelled");
            assert_eq!(entry.failure_code, None);
            assert!(!entry.cancel_requested);
        }

        // Explicit finish followed by drop is idempotent, not a second outcome.
        let (binding, _cancel) = registry.register(1).unwrap();
        let mut guard = SessionGuard::new(Arc::clone(&stats), Some(binding));
        guard.finish(SessionEnd::Direct { up: 4, down: 6 });
        drop(guard);
        let after_finish = stats.snapshot();
        assert!(after_finish.is_conserved());
        assert_eq!(after_finish.legacy.accepted, 4);
        assert_eq!(after_finish.legacy.active, 0);
        assert_eq!(after_finish.legacy.cancelled, 3);
        assert_eq!(after_finish.legacy.direct, 1);
        assert_eq!(after_finish.legacy.bytes_up, 4);
        assert_eq!(after_finish.legacy.bytes_down, 6);
        let completed = registry.snapshot(0, MAX_CONNECTION_PAGE);
        assert_eq!(completed.total, 4);
        assert_eq!(completed.items.last().unwrap().state, "completed");
    }

    #[test]
    fn view_hash_tracks_whole_view_while_slices_share_one_hash() {
        let registry = Arc::new(ConnectionRegistry::new());
        let seed = 0x5eed;
        let (binding, _cancel) = registry.register(1).unwrap();
        let (_, h0) = registry.snapshot_with_view_hash(seed, 0, MAX_CONNECTION_PAGE);
        assert_eq!(h0, registry.view_hash(seed));
        let (_, other_seed) = registry.snapshot_with_view_hash(seed + 1, 0, MAX_CONNECTION_PAGE);
        assert_ne!(h0, other_seed);

        binding.add_business_up(3);
        let (_, h1) = registry.snapshot_with_view_hash(seed, 0, MAX_CONNECTION_PAGE);
        assert_ne!(h0, h1);
        binding.add_handshake_down(5);
        let (_, h2) = registry.snapshot_with_view_hash(seed, 0, MAX_CONNECTION_PAGE);
        assert_ne!(h1, h2);
        registry.stage(binding.id, "connecting");
        let (_, h3) = registry.snapshot_with_view_hash(seed, 0, MAX_CONNECTION_PAGE);
        assert_ne!(h2, h3);
        registry.cancel(binding.id).unwrap();
        let (cancelled_page, h4) = registry.snapshot_with_view_hash(seed, 0, MAX_CONNECTION_PAGE);
        assert_ne!(h3, h4);
        assert!(cancelled_page.items[0].cancel_requested);
        registry.finish(binding.id, "cancelled", None);
        let (_, h5) = registry.snapshot_with_view_hash(seed, 0, MAX_CONNECTION_PAGE);
        assert_ne!(h4, h5);

        let (_second, _other_cancel) = registry.register(2).unwrap();
        let (full, h6) = registry.snapshot_with_view_hash(seed, 0, MAX_CONNECTION_PAGE);
        assert_eq!(full.total, 2);
        let (first_slice, h6_first) = registry.snapshot_with_view_hash(seed, 0, 1);
        let (second_slice, h6_second) = registry.snapshot_with_view_hash(seed, 1, 1);
        assert_eq!(h6_first, h6_second);
        assert_eq!(h6_first, h6);
        assert_eq!(first_slice.items.len(), 1);
        assert_eq!(second_slice.items.len(), 1);
        assert_ne!(
            first_slice.items[0].connection_id,
            second_slice.items[0].connection_id
        );
        assert_eq!(first_slice.next_offset, Some(1));
        assert_eq!(second_slice.next_offset, None);
        // Registry-level slices intentionally do not mint cursors; the engine
        // binds seed+view+offset into its opaque continuation token.
        assert_eq!(first_slice.next_cursor, None);
        assert_eq!(second_slice.next_cursor, None);
    }

    #[test]
    fn terminal_history_bounds_rows_and_never_reuses_ids() {
        let registry = Arc::new(ConnectionRegistry::new());
        for _ in 0..(TERMINAL_CONNECTION_HISTORY + 2) {
            let (binding, _cancel) = registry.register(1).unwrap();
            registry.finish(binding.id, "cancelled", None);
        }
        let page = registry.snapshot(0, MAX_CONNECTION_PAGE);
        assert_eq!(page.total, TERMINAL_CONNECTION_HISTORY);
        assert_eq!(page.items.len(), TERMINAL_CONNECTION_HISTORY);
        assert_eq!(page.items.first().unwrap().connection_id, 3);
        assert_eq!(
            page.items.last().unwrap().connection_id,
            (TERMINAL_CONNECTION_HISTORY + 2) as u64
        );
        assert_eq!(page.next_offset, None);
        let partial = registry.snapshot(0, 10);
        assert_eq!(partial.next_offset, Some(10));
        assert_eq!(partial.items.len(), 10);
        let tail = registry.snapshot(TERMINAL_CONNECTION_HISTORY, MAX_CONNECTION_PAGE);
        assert_eq!(tail.items.len(), 0);
        assert_eq!(tail.next_offset, None);
        let (_, empty_view) = registry.snapshot_with_view_hash(9, 0, MAX_CONNECTION_PAGE);
        let (_new_binding, _cancel) = registry.register(1).unwrap();
        let (_, with_active) = registry.snapshot_with_view_hash(9, 0, MAX_CONNECTION_PAGE);
        assert_ne!(empty_view, with_active);
    }
}
