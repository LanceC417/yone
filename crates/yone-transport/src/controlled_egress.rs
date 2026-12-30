//! Default-off controlled egress policy and per-socket approval for the
//! approved in-process host. Ordinary instances never enter this module; a
//! compiled feature only enables the API and never changes ordinary dialing.
//!
//! Ownership model. Every request first takes a bounded reservation, then the
//! single owning task prepares one real, still unconnected OS socket, and only
//! then does the request become visible to the host. Registration and approval
//! are bound to exactly that object: the host decides on its identity, peer,
//! instance, purpose and generation, and never receives the descriptor, so it
//! can never send through the object itself. An approval carries a monotonic
//! absolute deadline that is validated under the state lock both when the host
//! approves and when the owner consumes the approval, so a late approval can
//! never take effect even when the scheduler never polled the timeout. The
//! deadline governs approval only; an established session has no approval
//! deadline and is governed by revoke, revoke_all, stop and rollover.

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpSocket, TcpStream, UdpSocket};
use tokio::sync::{oneshot, Notify};

/// Maximum pending requests per controlled network instance.
pub const DEFAULT_MAX_PENDING: usize = 64;
/// Default approval confirmation timeout.
pub const DEFAULT_CONFIRM_TIMEOUT: Duration = Duration::from_secs(2);
/// Upper bound accepted by `with_limits`.
pub const MAX_CONFIRM_TIMEOUT: Duration = Duration::from_secs(2);

static NEXT_INSTANCE: AtomicU64 = AtomicU64::new(1);
static NEXT_SOCKET_ID: AtomicU64 = AtomicU64::new(1);
static NEXT_OBJECT_SERIAL: AtomicU64 = AtomicU64::new(1);

/// Explicit purpose reported to the approval host. A purpose is evidence for
/// the host policy; it does not grant capabilities by itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EgressPurpose {
    /// Direct outbound TCP dial.
    DirectTcp,
    /// TCP dial towards a named proxy node.
    NamedTcp,
    /// TLS dial towards a named proxy node.
    NamedTls,
    /// WebSocket or secure WebSocket upgrade dial.
    WebSocket,
    /// UDP datagram towards a DNS resolver.
    DnsUdp,
    /// TCP dial towards a DNS resolver.
    DnsTcp,
    /// TLS dial towards a DNS resolver.
    DnsTls,
    /// HTTPS dial towards a DNS resolver.
    DnsHttps,
    /// Health or bootstrap probe dial.
    HealthProbe,
}

/// Stable failure reasons for host decisions and driver validation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProtectionError {
    /// The bounded in-flight capacity is exhausted.
    QueueFull,
    /// The epoch or engine identity does not belong to this network.
    InvalidGeneration,
    /// The epoch is not the currently published one, or was already consumed.
    StaleGeneration,
    /// No pending, approved or live socket carries this identifier.
    UnknownSocket,
    /// The decision arrived for a request that is no longer decidable.
    StaleConfirmation,
    /// The host rejected the request.
    Rejected,
    /// The approval deadline elapsed before the approval took effect.
    TimedOut,
    /// The request was cancelled before any session existed.
    Cancelled,
    /// The socket was explicitly revoked.
    Revoked,
    /// The network is stopped.
    Stopped,
    /// The socket identifier space is exhausted.
    IdExhausted,
}

/// Request visible to the in-process approval host.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ControlledRequest {
    /// Identifier of the approval network instance that owns the request.
    pub instance_id: u64,
    /// Identifier of this request and of the real socket bound to it.
    pub socket_id: u64,
    /// Configuration generation captured when the request was registered.
    pub config_generation: u64,
    /// Network generation captured when the request was registered.
    pub network_generation: u64,
    /// Declared purpose of the dial.
    pub purpose: EgressPurpose,
    /// Peer address the owner intends to reach.
    pub peer: Option<SocketAddr>,
    /// Monotonic identity of the real, still unconnected OS socket object that
    /// this request is bound to. The descriptor is never exposed.
    pub object_serial: u64,
    /// Local address of the bound socket object before connect, when the
    /// platform reports one.
    pub object_local_addr: Option<SocketAddr>,
}

/// Cumulative per-instance accounting. `pending == 0` does not prove that an
/// approved socket was released: `held_sockets` counts real OS socket objects
/// from preparation until their owner is dropped, `active` counts committed
/// streams still alive, and `released_sockets` counts objects that were
/// promoted to a live lease and then released.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ControlledStats {
    /// Requests that took a bounded reservation.
    pub created: u64,
    /// Approvals that took effect.
    pub approved: u64,
    /// Requests rejected by the host.
    pub rejected: u64,
    /// Requests whose approval deadline elapsed.
    pub timed_out: u64,
    /// Requests cancelled before any session existed.
    pub cancelled: u64,
    /// Explicit revocations.
    pub revoked: u64,
    /// Sockets whose connect completed.
    pub connected: u64,
    /// Requests reclaimed exactly once.
    pub reclaimed: u64,
    /// Host-visible requests awaiting a decision.
    pub pending: usize,
    /// Reservations whose object is still being prepared.
    pub reserved: usize,
    /// Approvals whose owner has not consumed them yet.
    pub approved_unleased: usize,
    /// Highest observed in-flight count against the bounded capacity.
    pub max_observed_pending: usize,
    /// Real OS socket objects currently held by their owner.
    pub held_sockets: usize,
    /// Committed streams still alive.
    pub active: usize,
    /// Objects released after having been promoted to a live lease.
    pub released_sockets: u64,
    /// Epoch checks that refused a stale epoch.
    pub invalidated: u64,
    /// I/O pollers currently parked on a revocation or stop.
    pub io_waiters: usize,
    /// Currently published network generation.
    pub network_generation: u64,
    /// Currently published configuration generation.
    pub config_generation: u64,
}

/// Host-visible request awaiting a decision.
struct PendingEntry {
    request: ControlledRequest,
    decision: oneshot::Sender<Result<(), ProtectionError>>,
    deadline: Instant,
    object: OwnedObject,
}

/// Approval whose owner has not consumed it yet.
struct ApprovedEntry {
    request: ControlledRequest,
    deadline: Instant,
    object: OwnedObject,
}

/// Bounded reservation taken before any OS object exists.
struct ReservedEntry {
    purpose: EgressPurpose,
    peer: SocketAddr,
    config_generation: u64,
    network_generation: u64,
    deadline: Instant,
}

/// One reserved publication candidate. A candidate may be published at most
/// once, only by the engine that reserved it, and never across a stop.
#[derive(Clone, Copy)]
struct Candidate {
    config_generation: u64,
    network_generation: u64,
    stop_sequence: u64,
    engine_id: Option<u64>,
    holders: usize,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum WaitKind {
    Read,
    Write,
}

#[derive(Default)]
struct WaiterSlots {
    read: Option<Waker>,
    write: Option<Waker>,
}

enum ObjectKind {
    Tcp(TcpSocket),
    Udp(UdpSocket),
}

/// One real, still unconnected OS socket prepared by its single owner. The
/// object is private and unforgeable: no public constructor accepts an address
/// or caller-supplied metadata. It carries the reservation identity, epoch,
/// purpose and peer through approval into the live lease, and keeps the OS
/// object alive from preparation until the owned stream or datagram handle is
/// dropped.
struct OwnedObject {
    network: Arc<ControlledNetwork>,
    serial: u64,
    socket_id: u64,
    config_generation: u64,
    network_generation: u64,
    purpose: EgressPurpose,
    peer: SocketAddr,
    local_addr: Option<SocketAddr>,
    kind: Option<ObjectKind>,
    leased: bool,
}

impl OwnedObject {
    #[allow(clippy::too_many_arguments)]
    fn new(
        network: &Arc<ControlledNetwork>,
        serial: u64,
        socket_id: u64,
        config_generation: u64,
        network_generation: u64,
        purpose: EgressPurpose,
        peer: SocketAddr,
        kind: ObjectKind,
        local_addr: Option<SocketAddr>,
    ) -> Self {
        network.held_sockets.fetch_add(1, Ordering::SeqCst);
        Self {
            network: network.clone(),
            serial,
            socket_id,
            config_generation,
            network_generation,
            purpose,
            peer,
            local_addr,
            kind: Some(kind),
            leased: false,
        }
    }
}

impl Drop for OwnedObject {
    fn drop(&mut self) {
        self.network.held_sockets.fetch_sub(1, Ordering::SeqCst);
        if self.leased {
            self.network.released_sockets.fetch_add(1, Ordering::SeqCst);
        }
    }
}

struct State {
    config_generation: u64,
    network_generation: u64,
    next_generation: u64,
    initialized: bool,
    stopped: bool,
    stop_sequence: u64,
    revocations: u64,
    reserved: BTreeMap<u64, ReservedEntry>,
    pending: BTreeMap<u64, PendingEntry>,
    live_leases: BTreeSet<u64>,
    revoked_sockets: BTreeSet<u64>,
    approved_unleased: BTreeMap<u64, ApprovedEntry>,
    candidates: BTreeMap<u64, Candidate>,
    next_token: u64,
    waiters: BTreeMap<u64, WaiterSlots>,
    created: u64,
    approved: u64,
    rejected: u64,
    timed_out: u64,
    cancelled: u64,
    revoked: u64,
    connected: u64,
    reclaimed: u64,
    active: usize,
    invalidated: u64,
    max_observed_pending: usize,
}

impl State {
    /// Every request that still consumes one unit of the bounded capacity:
    /// objects being prepared, host-visible requests, and approvals that were
    /// never consumed.
    fn in_flight(&self) -> usize {
        self.reserved.len() + self.pending.len() + self.approved_unleased.len()
    }

    fn register_waiter(&mut self, socket_id: u64, kind: WaitKind, waker: &Waker) {
        if !self.live_leases.contains(&socket_id) {
            return;
        }
        let slots = self.waiters.entry(socket_id).or_default();
        let slot = match kind {
            WaitKind::Read => &mut slots.read,
            WaitKind::Write => &mut slots.write,
        };
        if !slot.as_ref().is_some_and(|known| known.will_wake(waker)) {
            *slot = Some(waker.clone());
        }
    }

    fn clear_waiter(&mut self, socket_id: u64, kind: WaitKind, waker: &Waker) {
        let mut remove = false;
        if let Some(slots) = self.waiters.get_mut(&socket_id) {
            match kind {
                WaitKind::Read => {
                    if slots
                        .read
                        .as_ref()
                        .is_some_and(|known| known.will_wake(waker))
                    {
                        slots.read = None;
                    }
                }
                WaitKind::Write => {
                    if slots
                        .write
                        .as_ref()
                        .is_some_and(|known| known.will_wake(waker))
                    {
                        slots.write = None;
                    }
                }
            }
            remove = slots.read.is_none() && slots.write.is_none();
        }
        if remove {
            self.waiters.remove(&socket_id);
        }
    }

    fn take_waiters_for(&mut self, socket_id: u64) -> Vec<Waker> {
        let mut wakers = Vec::new();
        if let Some(slots) = self.waiters.remove(&socket_id) {
            if let Some(waker) = slots.read {
                wakers.push(waker);
            }
            if let Some(waker) = slots.write {
                wakers.push(waker);
            }
        }
        wakers
    }

    fn take_all_waiters(&mut self) -> Vec<Waker> {
        let mut wakers = Vec::new();
        for (_, slots) in std::mem::take(&mut self.waiters) {
            if let Some(waker) = slots.read {
                wakers.push(waker);
            }
            if let Some(waker) = slots.write {
                wakers.push(waker);
            }
        }
        wakers
    }

    fn waiter_count(&self) -> usize {
        self.waiters
            .values()
            .map(|slots| usize::from(slots.read.is_some()) + usize::from(slots.write.is_some()))
            .sum()
    }
}

/// Immutable publication epoch captured when a controlled session, resolver,
/// probe, retry, or bootstrap is created. A task can only register and consume
/// under its own epoch; it can never borrow a newer generation implicitly.
pub struct ControlledEgressContext {
    network: Arc<ControlledNetwork>,
    instance_id: u64,
    config_generation: u64,
    network_generation: u64,
    token: u64,
    stop_sequence: u64,
    engine_id: Option<u64>,
}

impl Clone for ControlledEgressContext {
    fn clone(&self) -> Self {
        if self.token != 0 {
            let mut state = self.network.lock();
            if let Some(candidate) = state.candidates.get_mut(&self.token) {
                candidate.holders = candidate.holders.saturating_add(1);
            }
        }
        Self {
            network: self.network.clone(),
            instance_id: self.instance_id,
            config_generation: self.config_generation,
            network_generation: self.network_generation,
            token: self.token,
            stop_sequence: self.stop_sequence,
            engine_id: self.engine_id,
        }
    }
}

impl Drop for ControlledEgressContext {
    fn drop(&mut self) {
        if self.token == 0 {
            return;
        }
        let mut state = self.network.lock();
        let remove = match state.candidates.get_mut(&self.token) {
            Some(candidate) => {
                candidate.holders = candidate.holders.saturating_sub(1);
                candidate.holders == 0
            }
            None => false,
        };
        if remove {
            state.candidates.remove(&self.token);
        }
    }
}

impl std::fmt::Debug for ControlledEgressContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ControlledEgressContext")
            .field("instance_id", &self.instance_id)
            .field("config_generation", &self.config_generation)
            .field("network_generation", &self.network_generation)
            .field("token", &self.token)
            .finish()
    }
}

impl ControlledEgressContext {
    /// The approval network that issued this epoch.
    pub fn network(&self) -> &Arc<ControlledNetwork> {
        &self.network
    }
    /// Identifier of the issuing approval network instance.
    pub fn instance_id(&self) -> u64 {
        self.instance_id
    }
    /// Configuration generation this epoch publishes.
    pub fn config_generation(&self) -> u64 {
        self.config_generation
    }
    /// Network generation this epoch publishes.
    pub fn network_generation(&self) -> u64 {
        self.network_generation
    }
}

/// Deterministic test seam invoked after an approval has been consumed and its
/// lease allocated, but before the owner takes the single right to execute
/// connect. The default is `None`.
pub type ConnectHook = Arc<dyn Fn(u64) -> Pin<Box<dyn Future<Output = ()> + Send>> + Send + Sync>;

/// One approval network bound to at most one engine instance.
pub struct ControlledNetwork {
    instance_id: u64,
    max_pending: usize,
    timeout: Duration,
    held_sockets: AtomicUsize,
    released_sockets: AtomicU64,
    state: Mutex<State>,
    changed: Notify,
    owner: Mutex<Option<u64>>,
    connect_hook: Mutex<Option<ConnectHook>>,
    connected_hook: Mutex<Option<ConnectHook>>,
}

impl std::fmt::Debug for ControlledNetwork {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ControlledNetwork")
            .field("instance_id", &self.instance_id)
            .field("max_pending", &self.max_pending)
            .finish_non_exhaustive()
    }
}

impl ControlledNetwork {
    /// Create an approval network with the default bounded capacity and
    /// approval timeout.
    pub fn new() -> Self {
        Self::with_limits(DEFAULT_MAX_PENDING, DEFAULT_CONFIRM_TIMEOUT)
    }

    /// Create an approval network with an explicit bounded in-flight capacity
    /// and approval timeout. The capacity covers objects being prepared,
    /// host-visible requests and approvals that were never consumed.
    ///
    /// # Panics
    /// Panics when `max_pending` is zero or `timeout` is zero or above
    /// [`MAX_CONFIRM_TIMEOUT`].
    pub fn with_limits(max_pending: usize, timeout: Duration) -> Self {
        assert!(max_pending > 0, "max_pending must be positive");
        assert!(
            !timeout.is_zero() && timeout <= MAX_CONFIRM_TIMEOUT,
            "confirmation timeout must be > 0 and <= 2s"
        );
        Self {
            instance_id: NEXT_INSTANCE.fetch_add(1, Ordering::Relaxed),
            max_pending,
            timeout,
            held_sockets: AtomicUsize::new(0),
            released_sockets: AtomicU64::new(0),
            state: Mutex::new(State {
                config_generation: 0,
                network_generation: 1,
                next_generation: 1,
                initialized: false,
                stopped: false,
                stop_sequence: 0,
                revocations: 0,
                reserved: BTreeMap::new(),
                pending: BTreeMap::new(),
                live_leases: BTreeSet::new(),
                revoked_sockets: BTreeSet::new(),
                approved_unleased: BTreeMap::new(),
                candidates: BTreeMap::new(),
                next_token: 0,
                waiters: BTreeMap::new(),
                created: 0,
                approved: 0,
                rejected: 0,
                timed_out: 0,
                cancelled: 0,
                revoked: 0,
                connected: 0,
                reclaimed: 0,
                active: 0,
                invalidated: 0,
                max_observed_pending: 0,
            }),
            changed: Notify::new(),
            owner: Mutex::new(None),
            connect_hook: Mutex::new(None),
            connected_hook: Mutex::new(None),
        }
    }

    /// Identifier of this approval network instance.
    pub fn instance_id(&self) -> u64 {
        self.instance_id
    }

    /// Bind this approval network to one engine instance for its lifetime.
    /// Re-using the same Arc in a different engine is refused; the same
    /// engine may restart.
    pub fn try_bind_engine(&self, engine_id: u64) -> bool {
        let mut owner = self.owner.lock().unwrap_or_else(|e| e.into_inner());
        match *owner {
            None => {
                *owner = Some(engine_id);
                true
            }
            Some(current) => current == engine_id,
        }
    }

    /// Install or clear the deterministic connect barrier used by tests. The
    /// hook runs after an approval was consumed and before the owner takes
    /// the single right to execute connect.
    pub fn set_connect_hook(&self, hook: Option<ConnectHook>) {
        *self.connect_hook.lock().unwrap_or_else(|e| e.into_inner()) = hook;
    }

    /// Install or clear the deterministic test barrier invoked after the real
    /// socket has connected and before the protocol layer can write its first
    /// byte. The default is None.
    pub fn set_connected_hook(&self, hook: Option<ConnectHook>) {
        *self
            .connected_hook
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = hook;
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn wake(&self, wakers: Vec<Waker>) {
        for waker in wakers {
            waker.wake();
        }
    }

    /// Snapshot the current cumulative accounting.
    pub fn stats(&self) -> ControlledStats {
        let state = self.lock();
        ControlledStats {
            created: state.created,
            approved: state.approved,
            rejected: state.rejected,
            timed_out: state.timed_out,
            cancelled: state.cancelled,
            revoked: state.revoked,
            connected: state.connected,
            reclaimed: state.reclaimed,
            pending: state.pending.len(),
            reserved: state.reserved.len(),
            approved_unleased: state.approved_unleased.len(),
            max_observed_pending: state.max_observed_pending,
            held_sockets: self.held_sockets.load(Ordering::SeqCst),
            active: state.active,
            released_sockets: self.released_sockets.load(Ordering::SeqCst),
            invalidated: state.invalidated,
            io_waiters: state.waiter_count(),
            network_generation: state.network_generation,
            config_generation: state.config_generation,
        }
    }

    /// Number of host-visible requests awaiting a decision.
    pub fn pending_count(&self) -> usize {
        self.lock().pending.len()
    }

    /// Every host-visible request awaiting a decision, in identifier order.
    pub fn pending_requests(&self) -> Vec<ControlledRequest> {
        self.lock()
            .pending
            .values()
            .map(|entry| entry.request.clone())
            .collect()
    }

    /// Wait until at least `count` host-visible requests exist.
    pub async fn wait_for_pending(&self, count: usize) {
        loop {
            {
                let notified = self.changed.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                if self.pending_count() >= count {
                    return;
                }
                notified.await;
            }
        }
    }

    /// Set the initial configuration generation before any candidate, request
    /// or lease exists. Once the network holds state this call is a no-op, so
    /// it can never write a generation back over a live epoch.
    pub fn set_initial_config_generation(&self, config_generation: u64) {
        let mut state = self.lock();
        if !state.initialized
            && state.candidates.is_empty()
            && state.reserved.is_empty()
            && state.pending.is_empty()
            && state.approved_unleased.is_empty()
            && state.live_leases.is_empty()
        {
            state.config_generation = config_generation;
            state.initialized = true;
        }
    }

    fn reserve_candidate(
        self: &Arc<Self>,
        engine_id: Option<u64>,
        config_generation: u64,
    ) -> ControlledEgressContext {
        let mut state = self.lock();
        let stale: Vec<u64> = state
            .candidates
            .iter()
            .filter(|(_, candidate)| candidate.network_generation <= state.network_generation)
            .map(|(token, _)| *token)
            .collect();
        for token in stale {
            state.candidates.remove(&token);
        }
        state.initialized = true;
        state.next_generation = state.next_generation.saturating_add(1);
        state.next_token = state.next_token.saturating_add(1);
        let token = state.next_token;
        let network_generation = state.next_generation;
        let stop_sequence = state.stop_sequence;
        state.candidates.insert(
            token,
            Candidate {
                config_generation,
                network_generation,
                stop_sequence,
                engine_id,
                holders: 1,
            },
        );
        ControlledEgressContext {
            network: self.clone(),
            instance_id: self.instance_id,
            config_generation,
            network_generation,
            token,
            stop_sequence,
            engine_id,
        }
    }

    /// Reserve a fresh immutable epoch for a candidate publication without
    /// activating it yet. Building a resolver or preparing health state for
    /// the candidate pins this epoch; if the candidate is rejected the active
    /// epoch and its leases remain untouched.
    pub fn allocate_generation(
        self: &Arc<Self>,
        config_generation: u64,
    ) -> ControlledEgressContext {
        let bound = *self.owner.lock().unwrap_or_else(|e| e.into_inner());
        self.reserve_candidate(bound, config_generation)
    }

    /// Reserve a publication epoch for the engine that owns this network.
    /// A network bound to another engine never hands out another epoch.
    pub fn try_allocate_generation(
        self: &Arc<Self>,
        engine_id: u64,
        config_generation: u64,
    ) -> Result<ControlledEgressContext, ProtectionError> {
        let bound = *self.owner.lock().unwrap_or_else(|e| e.into_inner());
        if bound != Some(engine_id) {
            return Err(ProtectionError::InvalidGeneration);
        }
        Ok(self.reserve_candidate(Some(engine_id), config_generation))
    }

    /// Snapshot the currently active publication epoch for a legacy scoped
    /// task (the public probe API). Engine tasks use explicit epochs. A
    /// snapshot is never a candidate and can never be published.
    pub fn context_snapshot(self: &Arc<Self>) -> ControlledEgressContext {
        let bound = *self.owner.lock().unwrap_or_else(|e| e.into_inner());
        let state = self.lock();
        ControlledEgressContext {
            network: self.clone(),
            instance_id: self.instance_id,
            config_generation: state.config_generation,
            network_generation: state.network_generation,
            token: 0,
            stop_sequence: state.stop_sequence,
            engine_id: bound,
        }
    }

    /// Publish a reserved epoch. Only the current owner may publish its own
    /// unconsumed candidate, only once, only forward, and never across a stop.
    /// A refusal leaves the current epoch, its pending requests and its leases
    /// completely untouched. On success pending requests from older epochs are
    /// cancelled; uncommitted approved sockets become stale because their
    /// captured network generation no longer matches. Committed streams keep
    /// the published reload survival semantics unless `stop` or `revoke_all`
    /// force revocation.
    pub fn activate_epoch(
        &self,
        epoch: &ControlledEgressContext,
        clear_stopped: bool,
    ) -> Result<(), ProtectionError> {
        if epoch.instance_id != self.instance_id
            || !std::ptr::eq(Arc::as_ptr(&epoch.network), self as *const Self)
        {
            return Err(ProtectionError::InvalidGeneration);
        }
        let bound = *self.owner.lock().unwrap_or_else(|e| e.into_inner());
        let (pending, wakers) = {
            let mut state = self.lock();
            if epoch.token == 0 || epoch.engine_id != bound {
                return Err(ProtectionError::InvalidGeneration);
            }
            let Some(candidate) = state.candidates.get(&epoch.token).copied() else {
                return Err(ProtectionError::StaleGeneration);
            };
            if candidate.config_generation != epoch.config_generation
                || candidate.network_generation != epoch.network_generation
                || candidate.stop_sequence != epoch.stop_sequence
                || candidate.engine_id != epoch.engine_id
            {
                return Err(ProtectionError::InvalidGeneration);
            }
            if epoch.network_generation <= state.network_generation {
                return Err(ProtectionError::StaleGeneration);
            }
            if state.stopped && (!clear_stopped || epoch.stop_sequence != state.stop_sequence) {
                return Err(ProtectionError::Stopped);
            }
            state.candidates.remove(&epoch.token);
            state
                .candidates
                .retain(|_, candidate| candidate.network_generation > epoch.network_generation);
            if clear_stopped {
                state.stopped = false;
            }
            state.initialized = true;
            state.config_generation = epoch.config_generation;
            state.network_generation = epoch.network_generation;
            if epoch.network_generation > state.next_generation {
                state.next_generation = epoch.network_generation;
            }
            let pending = std::mem::take(&mut state.pending);
            let approved = std::mem::take(&mut state.approved_unleased);
            let reserved = std::mem::take(&mut state.reserved);
            for id in approved.keys() {
                state.revoked_sockets.remove(id);
            }
            let count = (pending.len() + approved.len() + reserved.len()) as u64;
            state.cancelled = state.cancelled.saturating_add(count);
            state.reclaimed = state.reclaimed.saturating_add(count);
            (pending, state.take_all_waiters())
        };
        for (_, entry) in pending {
            let _ = entry.decision.send(Err(ProtectionError::Cancelled));
        }
        self.wake(wakers);
        self.changed.notify_waiters();
        Ok(())
    }

    /// Advance config/network generation, cancel every pending request, and
    /// invalidate uncommitted approvals. Active committed streams from an
    /// earlier config survive a reload; `stop`/`revoke_all` are the explicit
    /// forced-revocation operations.
    pub fn advance_generation(&self, config_generation: u64) -> u64 {
        let (next, pending, wakers) = {
            let mut state = self.lock();
            state.initialized = true;
            state.next_generation = state.next_generation.saturating_add(1);
            state.network_generation = state.next_generation;
            state.config_generation = config_generation;
            let pending = std::mem::take(&mut state.pending);
            let approved = std::mem::take(&mut state.approved_unleased);
            let reserved = std::mem::take(&mut state.reserved);
            for id in approved.keys() {
                state.revoked_sockets.remove(id);
            }
            let count = (pending.len() + approved.len() + reserved.len()) as u64;
            state.cancelled = state.cancelled.saturating_add(count);
            state.reclaimed = state.reclaimed.saturating_add(count);
            state.candidates.clear();
            (state.network_generation, pending, state.take_all_waiters())
        };
        for (_, entry) in pending {
            let _ = entry.decision.send(Err(ProtectionError::Cancelled));
        }
        self.wake(wakers);
        self.changed.notify_waiters();
        next
    }

    /// Stop/force-revoke every pending, approved, and active socket. Pending
    /// waiters are cancelled; existing controlled handles deny further I/O
    /// with CONTROLLED_EGRESS_STOPPED until dropped and their socket released.
    /// A stop invalidates every candidate reserved before it.
    pub fn stop(&self) -> u64 {
        let (next, pending, wakers) = {
            let mut state = self.lock();
            state.initialized = true;
            state.stopped = true;
            state.stop_sequence = state.stop_sequence.saturating_add(1);
            state.revocations = state.revocations.saturating_add(1);
            state.next_generation = state.next_generation.saturating_add(1);
            state.network_generation = state.next_generation;
            let pending = std::mem::take(&mut state.pending);
            let approved = std::mem::take(&mut state.approved_unleased);
            let reserved = std::mem::take(&mut state.reserved);
            for id in approved.keys() {
                state.revoked_sockets.remove(id);
            }
            let count = (pending.len() + approved.len() + reserved.len()) as u64;
            let live_unrevoked = state
                .live_leases
                .iter()
                .filter(|id| !state.revoked_sockets.contains(id))
                .count() as u64;
            state.revoked = state.revoked.saturating_add(live_unrevoked);
            let live: Vec<u64> = state.live_leases.iter().copied().collect();
            for id in live {
                state.revoked_sockets.insert(id);
            }
            state.cancelled = state.cancelled.saturating_add(count);
            state.reclaimed = state.reclaimed.saturating_add(count);
            state.candidates.clear();
            (state.network_generation, pending, state.take_all_waiters())
        };
        for (_, entry) in pending {
            let _ = entry.decision.send(Err(ProtectionError::Cancelled));
        }
        self.wake(wakers);
        self.changed.notify_waiters();
        next
    }

    /// Explicitly revoke one pending, approved or live socket without touching
    /// other sockets or advancing the generation. Every parked I/O poller is
    /// woken and re-decides under the state lock.
    pub fn revoke(&self, socket_id: u64) -> Result<(), ProtectionError> {
        let (pending, wakers) = {
            let mut state = self.lock();
            let pending = state.pending.remove(&socket_id);
            let live = state.live_leases.contains(&socket_id);
            let approved = state.approved_unleased.contains_key(&socket_id);
            if pending.is_none() && !live && !approved {
                return Err(ProtectionError::UnknownSocket);
            }
            if (!live && !approved) || !state.revoked_sockets.contains(&socket_id) {
                state.revoked = state.revoked.saturating_add(1);
            }
            if pending.is_some() {
                state.reclaimed = state.reclaimed.saturating_add(1);
            }
            if live || approved {
                state.revoked_sockets.insert(socket_id);
            }
            (
                pending,
                if live || approved {
                    state.take_waiters_for(socket_id)
                } else {
                    Vec::new()
                },
            )
        };
        if let Some(entry) = pending {
            let _ = entry.decision.send(Err(ProtectionError::Revoked));
        }
        self.wake(wakers);
        self.changed.notify_waiters();
        Ok(())
    }

    /// Force-revoke every live lease (including committed forwarded streams)
    /// without stopping the instance or accepting new approvals under a new
    /// epoch. Used for an explicit network switch forced-revocation step.
    pub fn revoke_all(&self) {
        let (pending, wakers) = {
            let mut state = self.lock();
            state.revocations = state.revocations.saturating_add(1);
            let pending = std::mem::take(&mut state.pending);
            let reserved = std::mem::take(&mut state.reserved);
            // An approval that was never consumed stays owned by its request
            // until the owner consumes it or its guard drops, so that the
            // request is reclaimed exactly once by whichever of the two wins.
            let approved_ids: Vec<u64> = state.approved_unleased.keys().copied().collect();
            let count = (pending.len() + reserved.len()) as u64;
            let live_unrevoked = state
                .live_leases
                .iter()
                .filter(|id| !state.revoked_sockets.contains(id))
                .count() as u64;
            let live: Vec<u64> = state.live_leases.iter().copied().collect();
            for id in live {
                state.revoked_sockets.insert(id);
            }
            let approved_unrevoked = approved_ids
                .iter()
                .filter(|id| !state.revoked_sockets.contains(*id))
                .count() as u64;
            for id in approved_ids {
                state.revoked_sockets.insert(id);
            }
            state.revoked = state
                .revoked
                .saturating_add(count + live_unrevoked + approved_unrevoked);
            state.reclaimed = state.reclaimed.saturating_add(count);
            (pending, state.take_all_waiters())
        };
        for (_, entry) in pending {
            let _ = entry.decision.send(Err(ProtectionError::Revoked));
        }
        self.wake(wakers);
        self.changed.notify_waiters();
    }

    /// Approve one host-visible request. The approval only takes effect while
    /// its absolute deadline has not elapsed; a late approval is refused under
    /// the state lock even when no task polled the timeout.
    pub fn approve(&self, socket_id: u64) -> Result<(), ProtectionError> {
        let mut state = self.lock();
        let Some(entry) = state.pending.remove(&socket_id) else {
            return Err(ProtectionError::StaleConfirmation);
        };
        if Instant::now() > entry.deadline {
            state.timed_out = state.timed_out.saturating_add(1);
            state.reclaimed = state.reclaimed.saturating_add(1);
            let _ = entry.decision.send(Err(ProtectionError::TimedOut));
            return Err(ProtectionError::TimedOut);
        }
        if entry.request.instance_id != self.instance_id
            || entry.request.network_generation != state.network_generation
            || entry.request.config_generation != state.config_generation
            || state.stopped
        {
            state.cancelled = state.cancelled.saturating_add(1);
            state.reclaimed = state.reclaimed.saturating_add(1);
            let _ = entry.decision.send(Err(ProtectionError::StaleConfirmation));
            return Err(ProtectionError::StaleConfirmation);
        }
        state.approved = state.approved.saturating_add(1);
        let request = entry.request.clone();
        let deadline = entry.deadline;
        let object = entry.object;
        state.approved_unleased.insert(
            socket_id,
            ApprovedEntry {
                request,
                deadline,
                object,
            },
        );
        if entry.decision.send(Ok(())).is_err() {
            state.approved = state.approved.saturating_sub(1);
            state.approved_unleased.remove(&socket_id);
            state.cancelled = state.cancelled.saturating_add(1);
            state.reclaimed = state.reclaimed.saturating_add(1);
            return Err(ProtectionError::Cancelled);
        }
        Ok(())
    }

    /// Reject one host-visible request.
    pub fn reject(&self, socket_id: u64) -> Result<(), ProtectionError> {
        let mut state = self.lock();
        let Some(entry) = state.pending.remove(&socket_id) else {
            return Err(ProtectionError::StaleConfirmation);
        };
        state.rejected = state.rejected.saturating_add(1);
        state.reclaimed = state.reclaimed.saturating_add(1);
        let _ = entry.decision.send(Err(ProtectionError::Rejected));
        Ok(())
    }

    /// Declare one host-visible request timed out.
    pub fn timeout(&self, socket_id: u64) -> Result<(), ProtectionError> {
        let mut state = self.lock();
        let Some(entry) = state.pending.remove(&socket_id) else {
            return Err(ProtectionError::StaleConfirmation);
        };
        state.timed_out = state.timed_out.saturating_add(1);
        state.reclaimed = state.reclaimed.saturating_add(1);
        let _ = entry.decision.send(Err(ProtectionError::TimedOut));
        Ok(())
    }

    /// Idempotently expire one request whose approval deadline elapsed. Returns
    /// whether anything was still outstanding.
    fn expire_request(&self, socket_id: u64) -> bool {
        let pending = {
            let mut state = self.lock();
            let pending = state.pending.remove(&socket_id);
            let approved = state.approved_unleased.remove(&socket_id).is_some();
            let reserved = state.reserved.remove(&socket_id).is_some();
            if pending.is_none() && !approved && !reserved {
                return false;
            }
            state.timed_out = state.timed_out.saturating_add(1);
            state.reclaimed = state.reclaimed.saturating_add(1);
            if approved {
                state.revoked_sockets.remove(&socket_id);
            }
            pending
        };
        if let Some(entry) = pending {
            let _ = entry.decision.send(Err(ProtectionError::TimedOut));
        }
        self.changed.notify_waiters();
        true
    }

    /// Idempotently reclaim one request that never became a session. Every
    /// request is reclaimed exactly once regardless of which of cancel,
    /// rollover, revoke or stop won the race.
    fn reclaim_request(&self, socket_id: u64) {
        {
            let mut state = self.lock();
            let pending = state.pending.remove(&socket_id).is_some();
            let approved = state.approved_unleased.remove(&socket_id).is_some();
            let reserved = state.reserved.remove(&socket_id).is_some();
            if !pending && !approved && !reserved {
                return;
            }
            state.cancelled = state.cancelled.saturating_add(1);
            state.reclaimed = state.reclaimed.saturating_add(1);
            if approved {
                state.revoked_sockets.remove(&socket_id);
            }
        }
        self.changed.notify_waiters();
    }

    fn abandon_reserved(&self, socket_id: u64) {
        {
            let mut state = self.lock();
            if state.reserved.remove(&socket_id).is_none() {
                return;
            }
            state.cancelled = state.cancelled.saturating_add(1);
            state.reclaimed = state.reclaimed.saturating_add(1);
        }
        self.changed.notify_waiters();
    }

    fn connected(&self) {
        let mut state = self.lock();
        state.connected = state.connected.saturating_add(1);
    }

    /// Take one bounded reservation before any OS object exists. The
    /// reservation holds capacity for the object that is about to be prepared
    /// and captures the monotonic absolute approval deadline as the shortest of
    /// the protection ceiling, the configured timeout and the caller's
    /// remaining request deadline.
    fn reserve(
        self: &Arc<Self>,
        epoch: &ControlledEgressContext,
        purpose: EgressPurpose,
        peer: SocketAddr,
        request_deadline: Option<Instant>,
    ) -> Result<Reservation, ProtectionError> {
        if !Arc::ptr_eq(&epoch.network, self) || epoch.instance_id != self.instance_id {
            return Err(ProtectionError::InvalidGeneration);
        }
        let mut state = self.lock();
        if state.stopped {
            return Err(ProtectionError::Stopped);
        }
        if epoch.network_generation != state.network_generation
            || epoch.config_generation != state.config_generation
        {
            state.invalidated = state.invalidated.saturating_add(1);
            return Err(ProtectionError::StaleGeneration);
        }
        if state.in_flight() >= self.max_pending {
            return Err(ProtectionError::QueueFull);
        }
        let id = NEXT_SOCKET_ID
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |id| id.checked_add(1))
            .map_err(|_| ProtectionError::IdExhausted)?;
        let now = Instant::now();
        let mut span = self.timeout.min(MAX_CONFIRM_TIMEOUT);
        if let Some(limit) = request_deadline {
            span = span.min(limit.saturating_duration_since(now));
        }
        let deadline = now.checked_add(span).unwrap_or(now);
        state.reserved.insert(
            id,
            ReservedEntry {
                purpose,
                peer,
                config_generation: epoch.config_generation,
                network_generation: epoch.network_generation,
                deadline,
            },
        );
        state.created = state.created.saturating_add(1);
        state.max_observed_pending = state.max_observed_pending.max(state.in_flight());
        drop(state);
        self.changed.notify_waiters();
        Ok(Reservation {
            network: self.clone(),
            socket_id: id,
        })
    }

    /// Bind one prepared real socket object to its reservation and make the
    /// request visible to the host. The object identity is part of the request
    /// the host decides on; the descriptor itself never leaves the owner.
    fn attach_prepared(
        self: &Arc<Self>,
        reservation: Reservation,
        object: OwnedObject,
    ) -> Result<(PendingGuard, oneshot::Receiver<Result<(), ProtectionError>>), ProtectionError>
    {
        if !Arc::ptr_eq(&reservation.network, self) {
            return Err(ProtectionError::InvalidGeneration);
        }
        let socket_id = reservation.socket_id;
        let mut state = self.lock();
        let Some(entry) = state.reserved.remove(&socket_id) else {
            return Err(ProtectionError::StaleConfirmation);
        };
        if object.socket_id != socket_id
            || !Arc::ptr_eq(&object.network, self)
            || object.config_generation != entry.config_generation
            || object.network_generation != entry.network_generation
            || object.purpose != entry.purpose
            || object.peer != entry.peer
        {
            state.cancelled = state.cancelled.saturating_add(1);
            state.reclaimed = state.reclaimed.saturating_add(1);
            return Err(ProtectionError::InvalidGeneration);
        }
        if state.stopped
            || entry.network_generation != state.network_generation
            || entry.config_generation != state.config_generation
        {
            if entry.network_generation != state.network_generation
                || entry.config_generation != state.config_generation
            {
                state.invalidated = state.invalidated.saturating_add(1);
            }
            state.cancelled = state.cancelled.saturating_add(1);
            state.reclaimed = state.reclaimed.saturating_add(1);
            return Err(if state.stopped {
                ProtectionError::Stopped
            } else {
                ProtectionError::StaleGeneration
            });
        }
        let request = ControlledRequest {
            instance_id: self.instance_id,
            socket_id,
            config_generation: entry.config_generation,
            network_generation: entry.network_generation,
            purpose: entry.purpose,
            peer: Some(entry.peer),
            object_serial: object.serial,
            object_local_addr: object.local_addr,
        };
        let (sender, receiver) = oneshot::channel();
        state.pending.insert(
            socket_id,
            PendingEntry {
                request,
                decision: sender,
                deadline: entry.deadline,
                object,
            },
        );
        state.max_observed_pending = state.max_observed_pending.max(state.in_flight());
        drop(state);
        self.changed.notify_waiters();
        Ok((
            PendingGuard {
                network: self.clone(),
                socket_id,
                deadline: entry.deadline,
                leased: false,
            },
            receiver,
        ))
    }

    /// Consume one approval and take ownership of its prepared object. The
    /// approval deadline is validated again here, so an approval that was
    /// granted in time but never consumed in time can never take effect.
    fn lease_from_approval(
        self: &Arc<Self>,
        epoch: &ControlledEgressContext,
        socket_id: u64,
    ) -> Result<Lease, ProtectionError> {
        // Cloning the epoch touches the candidate table under the same state
        // lock, so take the clone before acquiring that lock.
        let ctx = epoch.clone();
        let mut state = self.lock();
        if state.stopped {
            return Err(ProtectionError::Stopped);
        }
        if !Arc::ptr_eq(&epoch.network, self)
            || epoch.instance_id != self.instance_id
            || epoch.network_generation != state.network_generation
            || epoch.config_generation != state.config_generation
        {
            state.invalidated = state.invalidated.saturating_add(1);
            return Err(ProtectionError::StaleGeneration);
        }
        let Some(entry) = state.approved_unleased.get(&socket_id) else {
            if state.revoked_sockets.remove(&socket_id) {
                // Whoever removed the approval entry already accounted for
                // this request; a late consumer must not count it twice.
                return Err(ProtectionError::Revoked);
            }
            return Err(ProtectionError::StaleConfirmation);
        };
        // Validate the binding before touching the approval. A mismatched
        // consumer must not be able to steal or reclaim a valid approval.
        if entry.request.instance_id != self.instance_id
            || entry.request.socket_id != socket_id
            || entry.request.config_generation != epoch.config_generation
            || entry.request.network_generation != epoch.network_generation
            || entry.object.socket_id != socket_id
            || !Arc::ptr_eq(&entry.object.network, self)
            || entry.object.config_generation != entry.request.config_generation
            || entry.object.network_generation != entry.request.network_generation
            || entry.object.purpose != entry.request.purpose
            || Some(entry.object.peer) != entry.request.peer
            || Some(entry.object.serial) != Some(entry.request.object_serial)
        {
            state.invalidated = state.invalidated.saturating_add(1);
            return Err(ProtectionError::InvalidGeneration);
        }
        if Instant::now() > entry.deadline {
            state.approved_unleased.remove(&socket_id);
            state.timed_out = state.timed_out.saturating_add(1);
            state.reclaimed = state.reclaimed.saturating_add(1);
            state.revoked_sockets.remove(&socket_id);
            return Err(ProtectionError::TimedOut);
        }
        if state.revoked_sockets.remove(&socket_id) {
            state.approved_unleased.remove(&socket_id);
            state.reclaimed = state.reclaimed.saturating_add(1);
            return Err(ProtectionError::Revoked);
        }
        let Some(entry) = state.approved_unleased.remove(&socket_id) else {
            return Err(ProtectionError::StaleConfirmation);
        };
        state.live_leases.insert(socket_id);
        let revocations = state.revocations;
        let mut object = entry.object;
        object.leased = true;
        Ok(Lease {
            network: self.clone(),
            ctx,
            socket_id,
            revocations,
            committed: AtomicBool::new(false),
            connect_right: false,
            object,
        })
    }

    async fn run_connect_hook(&self, socket_id: u64) {
        let hook = self
            .connect_hook
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if let Some(hook) = hook {
            hook(socket_id).await;
        }
    }

    async fn run_connected_hook(&self, socket_id: u64) {
        let hook = self
            .connected_hook
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if let Some(hook) = hook {
            hook(socket_id).await;
        }
    }
}

impl Default for ControlledNetwork {
    fn default() -> Self {
        Self::new()
    }
}

/// Bounded reservation for one request whose real object is being prepared.
/// Dropping it before the request is attached reclaims the reservation.
pub struct Reservation {
    network: Arc<ControlledNetwork>,
    socket_id: u64,
}

impl Reservation {
    /// Identifier reserved for this request and its future object.
    pub fn socket_id(&self) -> u64 {
        self.socket_id
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        self.network.abandon_reserved(self.socket_id);
    }
}

/// Guard for one host-visible request. Dropping it before the approval was
/// consumed reclaims the request exactly once.
pub struct PendingGuard {
    network: Arc<ControlledNetwork>,
    socket_id: u64,
    deadline: Instant,
    leased: bool,
}

impl PendingGuard {
    /// Identifier of the guarded request.
    pub fn socket_id(&self) -> u64 {
        self.socket_id
    }

    /// Absolute approval deadline captured at registration.
    pub fn deadline(&self) -> Instant {
        self.deadline
    }

    fn mark_leased(&mut self) {
        self.leased = true;
    }
}

impl Drop for PendingGuard {
    fn drop(&mut self) {
        if !self.leased {
            self.network.reclaim_request(self.socket_id);
        }
    }
}

tokio::task_local! {
    static CURRENT: Option<ControlledEgressContext>;
}

/// Enter a controlled egress scope for one runtime task. The epoch is
/// snapshotted when the scope future is polled; ordinary tasks have no scope.
pub async fn scope<F: Future>(network: Arc<ControlledNetwork>, future: F) -> F::Output {
    let context = network.context_snapshot();
    CURRENT.scope(Some(context), future).await
}

/// The approval network of the current controlled scope, if any.
pub fn current() -> Option<Arc<ControlledNetwork>> {
    current_context().map(|context| context.network.clone())
}

/// The epoch of the current controlled scope, if any.
pub fn current_context() -> Option<ControlledEgressContext> {
    CURRENT.try_with(|current| current.clone()).ok().flatten()
}

fn denied(code: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        format!("CONTROLLED_EGRESS_{code}"),
    )
}

fn denied_for(error: ProtectionError) -> io::Error {
    match error {
        ProtectionError::QueueFull => denied("QueueFull"),
        ProtectionError::InvalidGeneration | ProtectionError::StaleGeneration => {
            denied("STALE_GENERATION")
        }
        ProtectionError::Stopped => denied("STOPPED"),
        ProtectionError::Revoked => denied("REVOKED"),
        ProtectionError::IdExhausted => denied("IdExhausted"),
        ProtectionError::UnknownSocket => denied("UNKNOWN_SOCKET"),
        ProtectionError::StaleConfirmation => denied("STALE_CONFIRMATION"),
        ProtectionError::Rejected => denied("REJECTED"),
        ProtectionError::TimedOut => denied("TIMEOUT"),
        ProtectionError::Cancelled => denied("CANCELLED"),
    }
}

fn ip_from_host(host: &str) -> io::Result<IpAddr> {
    host.parse::<IpAddr>()
        .map_err(|_| denied("UNRESOLVED_HOST_REJECTED_NO_SYSTEM_DNS"))
}

async fn wait_decision(
    network: &Arc<ControlledNetwork>,
    guard: &mut PendingGuard,
    receiver: oneshot::Receiver<Result<(), ProtectionError>>,
) -> io::Result<()> {
    match tokio::time::timeout_at(tokio::time::Instant::from_std(guard.deadline), receiver).await {
        Err(_) => {
            network.expire_request(guard.socket_id);
            Err(denied("TIMEOUT"))
        }
        Ok(Ok(Ok(()))) => Ok(()),
        Ok(Ok(Err(error))) => Err(denied_for(error)),
        Ok(Err(_)) => Err(denied("CANCELLED")),
    }
}

/// Live ownership of one approved socket object.
pub struct Lease {
    network: Arc<ControlledNetwork>,
    ctx: ControlledEgressContext,
    socket_id: u64,
    revocations: u64,
    committed: AtomicBool,
    connect_right: bool,
    object: OwnedObject,
}

impl Lease {
    /// Atomically take the single right to execute connect for this socket.
    /// A revocation, stop or rollover that acquired the state lock first wins,
    /// and the owner never dials.
    fn acquire_connect_right(&mut self) -> io::Result<()> {
        let mut state = self.network.lock();
        self.check_locked(&mut state)?;
        if self.connect_right {
            return Err(denied("CONNECT_RIGHT_ALREADY_USED"));
        }
        self.connect_right = true;
        Ok(())
    }

    fn take_tcp_socket(&mut self) -> io::Result<TcpSocket> {
        self.acquire_connect_right()?;
        match self.object.kind.take() {
            Some(ObjectKind::Tcp(socket)) => Ok(socket),
            Some(other) => {
                self.object.kind = Some(other);
                Err(denied("OBJECT_KIND_MISMATCH"))
            }
            None => Err(denied("OBJECT_ALREADY_TAKEN")),
        }
    }

    fn take_udp_socket(&mut self) -> io::Result<UdpSocket> {
        self.acquire_connect_right()?;
        match self.object.kind.take() {
            Some(ObjectKind::Udp(socket)) => Ok(socket),
            Some(other) => {
                self.object.kind = Some(other);
                Err(denied("OBJECT_KIND_MISMATCH"))
            }
            None => Err(denied("OBJECT_ALREADY_TAKEN")),
        }
    }

    /// Identifier of the leased socket.
    pub fn socket_id(&self) -> u64 {
        self.socket_id
    }

    /// Monotonic identity of the real object this lease owns.
    pub fn object_serial(&self) -> u64 {
        self.object.serial
    }

    fn check_locked(&self, state: &mut State) -> io::Result<()> {
        if state.stopped {
            return Err(denied("STOPPED"));
        }
        if state.revocations != self.revocations || state.revoked_sockets.contains(&self.socket_id)
        {
            return Err(denied("REVOKED"));
        }
        if !self.committed.load(Ordering::Acquire)
            && (self.ctx.instance_id != self.network.instance_id
                || self.ctx.network_generation != state.network_generation
                || self.ctx.config_generation != state.config_generation)
        {
            state.invalidated = state.invalidated.saturating_add(1);
            return Err(denied("STALE_GENERATION"));
        }
        Ok(())
    }

    fn authorize_write_locked(&self, state: &mut State) -> io::Result<()> {
        self.check_locked(state)
    }

    fn mark_committed_locked(&self, state: &mut State) {
        if !self.committed.swap(true, Ordering::AcqRel) {
            state.active = state.active.saturating_add(1);
        }
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        let wakers = {
            let mut state = self.network.lock();
            if state.live_leases.remove(&self.socket_id) {
                if self.committed.load(Ordering::Acquire) {
                    state.active = state.active.saturating_sub(1);
                }
                state.revoked_sockets.remove(&self.socket_id);
            }
            state.take_waiters_for(self.socket_id)
        };
        self.network.wake(wakers);
        self.network.changed.notify_waiters();
    }
}

/// Owned constrained TCP stream carrying a single socket approval. The first
/// write that actually reaches the underlying socket atomically checks its
/// captured epoch and commits the lease; a rollover, revoke, or stop that
/// acquires the network state lock first makes that write fail with zero
/// business bytes sent. Every read and write that can park registers a waker,
/// so an applicable revoke or stop always wakes it and re-decides. Bytes that
/// arrive after a revocation are never delivered to the caller. Committed
/// streams survive config reload but remain subject to explicit
/// revoke/revoke_all and stop.
pub struct ControlledTcpStream {
    inner: TcpStream,
    lease: Lease,
}

impl std::fmt::Debug for ControlledTcpStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ControlledTcpStream")
            .field("socket_id", &self.lease.socket_id)
            .field("committed", &self.is_committed())
            .finish_non_exhaustive()
    }
}

impl ControlledTcpStream {
    /// Peer address of the connected socket.
    pub fn peer_addr(&self) -> io::Result<SocketAddr> {
        self.inner.peer_addr()
    }
    /// Local address of the connected socket.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }
    /// Identifier of the approval that authorized this stream.
    pub fn socket_id(&self) -> u64 {
        self.lease.socket_id
    }
    /// Monotonic identity of the real socket object this stream owns.
    pub fn object_serial(&self) -> u64 {
        self.lease.object_serial()
    }
    /// Whether a business byte has already reached the peer.
    pub fn is_committed(&self) -> bool {
        self.lease.committed.load(Ordering::Acquire)
    }
}

impl AsyncRead for ControlledTcpStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let socket_id = this.lease.socket_id;
        let filled = buf.filled().len();
        let polled = {
            let mut state = this.lease.network.lock();
            if let Err(error) = this.lease.check_locked(&mut state) {
                state.clear_waiter(socket_id, WaitKind::Read, cx.waker());
                return Poll::Ready(Err(error));
            }
            state.register_waiter(socket_id, WaitKind::Read, cx.waker());
            match Pin::new(&mut this.inner).poll_read(cx, buf) {
                Poll::Ready(Ok(())) => {
                    if let Err(error) = this.lease.check_locked(&mut state) {
                        buf.set_filled(filled);
                        Poll::Ready(Err(error))
                    } else {
                        Poll::Ready(Ok(()))
                    }
                }
                Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
                Poll::Pending => Poll::Pending,
            }
        };
        if !polled.is_pending() {
            let mut state = this.lease.network.lock();
            state.clear_waiter(socket_id, WaitKind::Read, cx.waker());
        }
        polled
    }
}

impl AsyncWrite for ControlledTcpStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let mut state = this.lease.network.lock();
        if let Err(error) = this.lease.authorize_write_locked(&mut state) {
            return Poll::Ready(Err(error));
        }
        let socket_id = this.lease.socket_id;
        if buf.is_empty() {
            state.clear_waiter(socket_id, WaitKind::Write, cx.waker());
            return Poll::Ready(Ok(0));
        }
        state.register_waiter(socket_id, WaitKind::Write, cx.waker());
        let polled = match Pin::new(&mut this.inner).poll_write(cx, buf) {
            Poll::Ready(Ok(n)) => {
                if n > 0 {
                    this.lease.mark_committed_locked(&mut state);
                }
                Poll::Ready(Ok(n))
            }
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Pending => Poll::Pending,
        };
        if !polled.is_pending() {
            state.clear_waiter(socket_id, WaitKind::Write, cx.waker());
        }
        polled
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let mut state = this.lease.network.lock();
        if let Err(error) = this.lease.authorize_write_locked(&mut state) {
            return Poll::Ready(Err(error));
        }
        let socket_id = this.lease.socket_id;
        if bufs.iter().all(|buf| buf.is_empty()) {
            state.clear_waiter(socket_id, WaitKind::Write, cx.waker());
            return Poll::Ready(Ok(0));
        }
        state.register_waiter(socket_id, WaitKind::Write, cx.waker());
        let polled = match Pin::new(&mut this.inner).poll_write_vectored(cx, bufs) {
            Poll::Ready(Ok(n)) => {
                if n > 0 {
                    this.lease.mark_committed_locked(&mut state);
                }
                Poll::Ready(Ok(n))
            }
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Pending => Poll::Pending,
        };
        if !polled.is_pending() {
            state.clear_waiter(socket_id, WaitKind::Write, cx.waker());
        }
        polled
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let socket_id = this.lease.socket_id;
        {
            let mut state = this.lease.network.lock();
            if let Err(error) = this.lease.check_locked(&mut state) {
                state.clear_waiter(socket_id, WaitKind::Write, cx.waker());
                return Poll::Ready(Err(error));
            }
            state.register_waiter(socket_id, WaitKind::Write, cx.waker());
        }
        let polled = Pin::new(&mut this.inner).poll_flush(cx);
        if polled.is_ready() {
            let mut state = this.lease.network.lock();
            state.clear_waiter(socket_id, WaitKind::Write, cx.waker());
            if let Err(error) = this.lease.check_locked(&mut state) {
                return Poll::Ready(Err(error));
            }
        }
        polled
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let socket_id = this.lease.socket_id;
        {
            let mut state = this.lease.network.lock();
            if let Err(error) = this.lease.check_locked(&mut state) {
                state.clear_waiter(socket_id, WaitKind::Write, cx.waker());
                return Poll::Ready(Err(error));
            }
            state.register_waiter(socket_id, WaitKind::Write, cx.waker());
        }
        let polled = Pin::new(&mut this.inner).poll_shutdown(cx);
        if polled.is_ready() {
            let mut state = this.lease.network.lock();
            state.clear_waiter(socket_id, WaitKind::Write, cx.waker());
            if let Err(error) = this.lease.check_locked(&mut state) {
                return Poll::Ready(Err(error));
            }
        }
        polled
    }
}

/// Owned constrained connected UDP socket. A single approval authorizes only
/// the first successful datagram syscall; `send` validates and performs the
/// syscall under the network state lock so rollover/revoke/stop cannot race
/// between authorization and first-packet emission. `recv` re-decides after
/// every wake, so a datagram that arrives after a revocation is never
/// delivered to the caller.
pub struct ControlledUdpSocket {
    inner: UdpSocket,
    lease: Lease,
}

impl std::fmt::Debug for ControlledUdpSocket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ControlledUdpSocket")
            .field("socket_id", &self.lease.socket_id)
            .field("committed", &self.is_committed())
            .finish_non_exhaustive()
    }
}

impl ControlledUdpSocket {
    /// Peer address of the connected socket.
    pub fn peer_addr(&self) -> io::Result<SocketAddr> {
        self.inner.peer_addr()
    }
    /// Local address of the connected socket.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }
    /// Identifier of the approval that authorized this socket.
    pub fn socket_id(&self) -> u64 {
        self.lease.socket_id
    }
    /// Monotonic identity of the real socket object this socket owns.
    pub fn object_serial(&self) -> u64 {
        self.lease.object_serial()
    }
    /// Whether a datagram has already reached the peer.
    pub fn is_committed(&self) -> bool {
        self.lease.committed.load(Ordering::Acquire)
    }

    /// Send one datagram under the single approval.
    pub async fn send(&self, buf: &[u8]) -> io::Result<usize> {
        std::future::poll_fn(|cx| {
            let mut state = self.lease.network.lock();
            let socket_id = self.lease.socket_id;
            if let Err(error) = self.lease.authorize_write_locked(&mut state) {
                state.clear_waiter(socket_id, WaitKind::Write, cx.waker());
                return Poll::Ready(Err(error));
            }
            match self.inner.poll_send(cx, buf) {
                Poll::Ready(Ok(n)) => {
                    state.clear_waiter(socket_id, WaitKind::Write, cx.waker());
                    if n > 0 {
                        self.lease.mark_committed_locked(&mut state);
                    }
                    Poll::Ready(Ok(n))
                }
                Poll::Ready(Err(error)) => {
                    state.clear_waiter(socket_id, WaitKind::Write, cx.waker());
                    Poll::Ready(Err(error))
                }
                Poll::Pending => {
                    state.register_waiter(socket_id, WaitKind::Write, cx.waker());
                    Poll::Pending
                }
            }
        })
        .await
    }

    /// Receive one datagram. The approval is re-decided after every wake, so a
    /// revocation or stop always ends the wait without an outer timeout and a
    /// late datagram is never delivered.
    pub async fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        std::future::poll_fn(|cx| {
            let mut state = self.lease.network.lock();
            let socket_id = self.lease.socket_id;
            if let Err(error) = self.lease.check_locked(&mut state) {
                state.clear_waiter(socket_id, WaitKind::Read, cx.waker());
                return Poll::Ready(Err(error));
            }
            let mut read_buf = tokio::io::ReadBuf::new(buf);
            match self.inner.poll_recv(cx, &mut read_buf) {
                Poll::Ready(Ok(())) => {
                    let n = read_buf.filled().len();
                    state.clear_waiter(socket_id, WaitKind::Read, cx.waker());
                    if n > 0 {
                        if let Err(error) = self.lease.check_locked(&mut state) {
                            return Poll::Ready(Err(error));
                        }
                    }
                    Poll::Ready(Ok(n))
                }
                Poll::Ready(Err(error)) => {
                    state.clear_waiter(socket_id, WaitKind::Read, cx.waker());
                    Poll::Ready(Err(error))
                }
                Poll::Pending => {
                    state.register_waiter(socket_id, WaitKind::Read, cx.waker());
                    Poll::Pending
                }
            }
        })
        .await
    }
}

/// Create and connect one constrained TCP stream under an explicit epoch. The
/// real socket object is prepared by this owner before the request becomes
/// visible, and registration and approval are bound to exactly that object.
pub async fn connect_tcp_addr_with_context_by(
    epoch: &ControlledEgressContext,
    peer: SocketAddr,
    purpose: EgressPurpose,
    request_deadline: Option<Instant>,
) -> io::Result<ControlledTcpStream> {
    let network = epoch.network.clone();
    let reservation = network
        .reserve(epoch, purpose, peer, request_deadline)
        .map_err(denied_for)?;
    let socket = match peer {
        SocketAddr::V4(_) => TcpSocket::new_v4(),
        SocketAddr::V6(_) => TcpSocket::new_v6(),
    }
    .map_err(|_| denied("SOCKET_CREATE_FAILED"))?;
    let bind: SocketAddr = if peer.is_ipv4() {
        SocketAddr::from(([127, 0, 0, 1], 0))
    } else {
        SocketAddr::from(([0, 0, 0, 0, 0, 0, 0, 1], 0))
    };
    socket
        .bind(bind)
        .map_err(|_| denied("SOCKET_CREATE_FAILED"))?;
    let local_addr = socket.local_addr().ok();
    let serial = NEXT_OBJECT_SERIAL.fetch_add(1, Ordering::Relaxed);
    let object = OwnedObject::new(
        &network,
        serial,
        reservation.socket_id,
        epoch.config_generation,
        epoch.network_generation,
        purpose,
        peer,
        ObjectKind::Tcp(socket),
        local_addr,
    );
    let (mut guard, receiver) = network
        .attach_prepared(reservation, object)
        .map_err(denied_for)?;
    wait_decision(&network, &mut guard, receiver).await?;
    let mut lease = network
        .lease_from_approval(epoch, guard.socket_id())
        .map_err(denied_for)?;
    guard.mark_leased();
    network.run_connect_hook(lease.socket_id()).await;
    let socket = lease.take_tcp_socket()?;
    let stream = socket.connect(peer).await?;
    network.connected();
    network.run_connected_hook(lease.socket_id()).await;
    Ok(ControlledTcpStream {
        inner: stream,
        lease,
    })
}

/// Create and connect one constrained TCP stream under an explicit epoch.
pub async fn connect_tcp_addr_with_context(
    epoch: &ControlledEgressContext,
    peer: SocketAddr,
    purpose: EgressPurpose,
) -> io::Result<ControlledTcpStream> {
    connect_tcp_addr_with_context_by(epoch, peer, purpose, None).await
}

/// Create and connect one constrained TCP stream towards a literal address
/// host under an explicit epoch. No system resolver is consulted.
pub async fn connect_tcp_host_with_context(
    epoch: &ControlledEgressContext,
    host: &str,
    port: u16,
    purpose: EgressPurpose,
) -> io::Result<ControlledTcpStream> {
    let ip = ip_from_host(host)?;
    connect_tcp_addr_with_context(epoch, SocketAddr::new(ip, port), purpose).await
}

/// Create and connect one constrained UDP socket under an explicit epoch. The
/// real bound socket object is prepared by this owner before the request
/// becomes visible, and registration and approval are bound to that object.
pub async fn connect_udp_addr_with_context_by(
    epoch: &ControlledEgressContext,
    peer: SocketAddr,
    purpose: EgressPurpose,
    request_deadline: Option<Instant>,
) -> io::Result<ControlledUdpSocket> {
    let network = epoch.network.clone();
    let reservation = network
        .reserve(epoch, purpose, peer, request_deadline)
        .map_err(denied_for)?;
    let bind: SocketAddr = if peer.is_ipv4() {
        SocketAddr::from(([127, 0, 0, 1], 0))
    } else {
        SocketAddr::from(([0, 0, 0, 0, 0, 0, 0, 1], 0))
    };
    let socket = UdpSocket::bind(bind)
        .await
        .map_err(|_| denied("SOCKET_CREATE_FAILED"))?;
    let local_addr = socket.local_addr().ok();
    let serial = NEXT_OBJECT_SERIAL.fetch_add(1, Ordering::Relaxed);
    let object = OwnedObject::new(
        &network,
        serial,
        reservation.socket_id,
        epoch.config_generation,
        epoch.network_generation,
        purpose,
        peer,
        ObjectKind::Udp(socket),
        local_addr,
    );
    let (mut guard, receiver) = network
        .attach_prepared(reservation, object)
        .map_err(denied_for)?;
    wait_decision(&network, &mut guard, receiver).await?;
    let mut lease = network
        .lease_from_approval(epoch, guard.socket_id())
        .map_err(denied_for)?;
    guard.mark_leased();
    network.run_connect_hook(lease.socket_id()).await;
    let socket = lease.take_udp_socket()?;
    socket.connect(peer).await?;
    network.connected();
    network.run_connected_hook(lease.socket_id()).await;
    Ok(ControlledUdpSocket {
        inner: socket,
        lease,
    })
}

/// Create and connect one constrained UDP socket under an explicit epoch.
pub async fn connect_udp_addr_with_context(
    epoch: &ControlledEgressContext,
    peer: SocketAddr,
    purpose: EgressPurpose,
) -> io::Result<ControlledUdpSocket> {
    connect_udp_addr_with_context_by(epoch, peer, purpose, None).await
}

/// Create and connect one constrained UDP socket towards a literal address
/// host under an explicit epoch. No system resolver is consulted.
pub async fn connect_udp_host_with_context(
    epoch: &ControlledEgressContext,
    host: &str,
    port: u16,
    purpose: EgressPurpose,
) -> io::Result<ControlledUdpSocket> {
    let ip = ip_from_host(host)?;
    connect_udp_addr_with_context(epoch, SocketAddr::new(ip, port), purpose).await
}

/// Scoped legacy helper used by the public probe API. Engine paths pass an
/// explicit epoch instead. Missing scope fails closed with NO_SCOPE.
pub async fn connect_tcp_addr(
    peer: SocketAddr,
    purpose: EgressPurpose,
) -> io::Result<ControlledTcpStream> {
    let Some(epoch) = current_context() else {
        return Err(denied("NO_SCOPE"));
    };
    connect_tcp_addr_with_context(&epoch, peer, purpose).await
}

/// Scoped legacy helper used by the public probe API.
pub async fn connect_tcp_host(
    host: &str,
    port: u16,
    purpose: EgressPurpose,
) -> io::Result<ControlledTcpStream> {
    let Some(epoch) = current_context() else {
        return Err(denied("NO_SCOPE"));
    };
    connect_tcp_host_with_context(&epoch, host, port, purpose).await
}

/// Scoped legacy helper used by the public probe API.
pub async fn connect_udp_addr(
    peer: SocketAddr,
    purpose: EgressPurpose,
) -> io::Result<ControlledUdpSocket> {
    let Some(epoch) = current_context() else {
        return Err(denied("NO_SCOPE"));
    };
    connect_udp_addr_with_context(&epoch, peer, purpose).await
}

/// Scoped legacy helper used by the public probe API.
pub async fn connect_udp_host(
    host: &str,
    port: u16,
    purpose: EgressPurpose,
) -> io::Result<ControlledUdpSocket> {
    let Some(epoch) = current_context() else {
        return Err(denied("NO_SCOPE"));
    };
    connect_udp_host_with_context(&epoch, host, port, purpose).await
}

#[cfg(test)]
mod candidate_lifecycle_tests {
    use super::*;

    /// A reserved candidate is owned by its context clones, not by the
    /// network. Dropping the last clone releases it immediately; it never
    /// waits for a later successful publication or a stop, and a refused
    /// activation leaves the refused candidate owned only by its caller.
    #[test]
    fn dropped_candidates_release_with_the_last_holder_and_never_accumulate() {
        let network = Arc::new(ControlledNetwork::new());
        let candidate = network.allocate_generation(1);
        let held = candidate.clone();
        assert_eq!(network.lock().candidates.len(), 1);
        drop(candidate);
        assert_eq!(
            network.lock().candidates.len(),
            1,
            "a live clone keeps the candidate reserved"
        );
        drop(held);
        assert!(
            network.lock().candidates.is_empty(),
            "the last holder releases the candidate without a publication"
        );

        for _ in 0..100 {
            drop(network.allocate_generation(1));
        }
        assert!(
            network.lock().candidates.is_empty(),
            "dropped candidates must not accumulate"
        );

        // A candidate reserved after a stop can never publish while stopped;
        // the refused candidate stays owned by its caller until dropped.
        network.stop();
        let refused = network.allocate_generation(2);
        assert!(matches!(
            network.activate_epoch(&refused, false),
            Err(ProtectionError::Stopped)
        ));
        assert_eq!(
            network.lock().candidates.len(),
            1,
            "the refused candidate is still held by its caller"
        );
        drop(refused);
        assert!(
            network.lock().candidates.is_empty(),
            "the refused candidate is released with its caller"
        );
    }
}
