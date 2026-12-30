//! Experimental packet-device boundary for a future host-owned tunnel.
//!
//! This crate is an optional, standalone contract library. It is not linked by
//! `yone-runtime`, `yone-ffi`, the CLI or the existing protocol stack, and it
//! does not add a C ABI symbol or enable UDP/TUN capability. The only adapter
//! supplied here is a deterministic, allocating in-memory link for contract
//! tests. No method creates, duplicates, protects or accepts an OS file
//! descriptor.
//!
//! The data boundary is one raw IPv4 packet per call: no transport header,
//! no leading length word, no packet-information header, no JSON and no
//! concatenation of packets. The host supplies the MTU and retains all OS
//! authorization, device creation/destruction and platform protection work.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(feature = "controlled-nonblocking")]
pub mod controlled;

use std::collections::VecDeque;
use std::fmt;
use std::sync::{Arc, Condvar, Mutex};

/// Version of this experimental Rust contract (not a C ABI or JSON schema).
pub const PACKET_CONTRACT_VERSION: u32 = 1;

/// Smallest accepted host-supplied IPv4 MTU, in bytes.
pub const MIN_MTU: usize = 68;

/// Largest accepted host-supplied IPv4 MTU, in bytes.
pub const MAX_MTU: usize = 65_535;

/// Non-zero tunnel generation identity.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Generation(u64);

impl Generation {
    /// Creates a non-zero generation identity.
    pub const fn new(value: u64) -> Result<Self, PacketError> {
        if value == 0 {
            Err(PacketError::InvalidGeneration)
        } else {
            Ok(Self(value))
        }
    }

    /// Returns the numeric identity for diagnostics.
    pub const fn get(self) -> u64 {
        self.0
    }
}

/// Host-supplied IPv4 MTU. The value is never fixed by this crate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Mtu(usize);

impl Mtu {
    /// Validates an inclusive MTU in `MIN_MTU..=MAX_MTU`.
    pub const fn new(bytes: usize) -> Result<Self, PacketError> {
        if bytes < MIN_MTU || bytes > MAX_MTU {
            Err(PacketError::InvalidMtu)
        } else {
            Ok(Self(bytes))
        }
    }

    /// Returns the configured MTU in bytes.
    pub const fn bytes(self) -> usize {
        self.0
    }
}

/// Address families a device can currently accept.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AddressFamily {
    /// Raw IPv4 packets.
    Ipv4,
    /// Raw IPv6 packets; not supported by this contract revision.
    Ipv6,
}

/// Explicit address-family coverage reported to the host.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Coverage {
    pub(crate) ipv4: bool,
    pub(crate) ipv6: bool,
}

impl Coverage {
    /// The only coverage supplied by this contract revision: IPv4 accepted,
    /// IPv6 explicitly reported absent. The host decides whether that scope is
    /// acceptable before starting a session.
    pub const IPV4_ONLY: Self = Self {
        ipv4: true,
        ipv6: false,
    };

    /// Whether IPv4 packets are accepted.
    pub const fn has_ipv4(self) -> bool {
        self.ipv4
    }

    /// Whether IPv6 packets are accepted.
    pub const fn has_ipv6(self) -> bool {
        self.ipv6
    }

    /// Reports support for one family.
    pub const fn supports(self, family: AddressFamily) -> bool {
        match family {
            AddressFamily::Ipv4 => self.ipv4,
            AddressFamily::Ipv6 => self.ipv6,
        }
    }
}

/// Fixed, non-reflecting device errors.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PacketError {
    /// A zero generation identity was supplied.
    InvalidGeneration,
    /// A malformed or out-of-range host MTU was supplied.
    InvalidMtu,
    /// A zero queue capacity was supplied to the in-memory adapter.
    InvalidCapacity,
    /// Bytes do not form one complete, structurally valid raw IPv4 packet.
    InvalidPacket,
    /// Packet length exceeds the configured MTU.
    PacketTooLarge,
    /// The receive buffer is shorter than the configured MTU; no packet was consumed.
    BufferTooSmall,
    /// A non-IPv4 packet (including IPv6) was offered where coverage is IPv4-only.
    UnsupportedAddressFamily,
    /// The generation has been closed; queued packets were discarded.
    QueueClosed,
    /// Pending and subsequent operations for the generation were cancelled.
    Cancelled,
    /// No host-authorized packet device was supplied; nothing was opened or read.
    NoAuthorizedDevice,
    /// A result belongs to a generation that is not the active consumer generation.
    StaleGeneration,
    /// A replacement generation is not strictly newer than the previous one.
    GenerationNotNewer,
}

impl PacketError {
    /// Stable machine-readable code for diagnostics; never contains input bytes.
    pub const fn code(self) -> &'static str {
        match self {
            Self::InvalidGeneration => "PACKET_INVALID_GENERATION",
            Self::InvalidMtu => "PACKET_INVALID_MTU",
            Self::InvalidCapacity => "PACKET_INVALID_CAPACITY",
            Self::InvalidPacket => "PACKET_INVALID_PACKET",
            Self::PacketTooLarge => "PACKET_TOO_LARGE",
            Self::BufferTooSmall => "PACKET_BUFFER_TOO_SMALL",
            Self::UnsupportedAddressFamily => "PACKET_UNSUPPORTED_ADDRESS_FAMILY",
            Self::QueueClosed => "PACKET_QUEUE_CLOSED",
            Self::Cancelled => "PACKET_CANCELLED",
            Self::NoAuthorizedDevice => "PACKET_NO_AUTHORIZED_DEVICE",
            Self::StaleGeneration => "PACKET_STALE_GENERATION",
            Self::GenerationNotNewer => "PACKET_GENERATION_NOT_NEWER",
        }
    }
}

impl fmt::Display for PacketError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.code())
    }
}

impl std::error::Error for PacketError {}

/// Identity and bounds of one attached generation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeviceInfo {
    /// Generation of this device attachment.
    pub generation: Generation,
    /// Host-supplied MTU; every packet and receive buffer must fit it.
    pub mtu: Mtu,
    /// Explicit accepted address families.
    pub coverage: Coverage,
}

/// One complete packet borrowed from the caller's receive buffer.
///
/// `Debug` reports only the generation and packet length, never the packet
/// bytes, so formatting a result cannot copy payload data into diagnostics.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ReceivedPacket<'a> {
    /// Exact raw IPv4 packet bytes, with no added header or trailer.
    pub bytes: &'a [u8],
    /// Generation that produced this result; late results remain attributable.
    pub generation: Generation,
}

impl fmt::Debug for ReceivedPacket<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ReceivedPacket")
            .field("generation", &self.generation)
            .field("len", &self.bytes.len())
            .finish_non_exhaustive()
    }
}

impl ReceivedPacket<'_> {
    /// Packet length in bytes.
    pub const fn len(&self) -> usize {
        self.bytes.len()
    }

    /// Whether the packet is empty; valid received packets never are.
    pub const fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }
}

/// Result of a repeated-safe close call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CloseOutcome {
    /// This call transitioned the link to closed and woke all waiters.
    Closed,
    /// The link was already closed; nothing was changed or double-freed.
    AlreadyClosed,
}

/// Cancel handle for blocked calls of one device generation.
///
/// It is cloneable, `Send + Sync` and independent of any raw descriptor. The
/// handle only cancels its own generation and cannot reach a replacement.
pub trait PacketControl: Clone + Send + Sync {
    /// Wakes blocked calls and marks this generation cancelled. Idempotent.
    fn cancel_generation(&self);
}

/// Synchronous, per-packet device boundary.
///
/// `read_packet` blocks until one packet, cancellation or close. `write_packet`
/// blocks while the bounded output path has no room, until cancellation or
/// close. Both take `&mut self`, so one endpoint cannot have two concurrent
/// calls; a separate cloneable control handle performs cancellation. All
/// packet bytes are borrowed only for the call; an adapter must copy or hand
/// ownership to the OS before returning. `read_packet` places bytes into the
/// caller's buffer and releases any adapter-owned allocation before returning.
///
/// Cleanup ownership: the type implementing this trait owns its OS resources
/// and must release them exactly once when closed or dropped, including during
/// unwinding. A platform adapter must route explicit `close` and `Drop` through
/// one idempotent teardown path; it must not close an OS descriptor twice or
/// close a descriptor it does not own. Consumers never substitute a second
/// close for adapter-owned cleanup. Dropping a device is a terminal event for
/// its generation; replacement devices must not be reachable from it.
pub trait PacketDevice: Send {
    /// Cancellation handle belonging to this device generation.
    type Control: PacketControl;

    /// Returns immutable identity, MTU and coverage.
    fn info(&self) -> DeviceInfo;

    /// Creates another handle to the same generation's cancellation state.
    fn control(&self) -> Self::Control;

    /// Reads one complete raw IPv4 packet into `out`.
    ///
    /// `out.len()` must be at least `info().mtu.bytes()`; otherwise
    /// `BufferTooSmall` is returned before consuming a packet. On success the
    /// returned slice borrows exactly the received packet within `out`.
    fn read_packet<'a>(&mut self, out: &'a mut [u8]) -> Result<ReceivedPacket<'a>, PacketError>;

    /// Writes one complete raw IPv4 packet, blocking under backpressure.
    ///
    /// The call returns only after the whole packet was accepted or an error
    /// occurred; partial writes are never reported as success.
    fn write_packet(&mut self, packet: &[u8]) -> Result<(), PacketError>;

    /// Closes the generation, discards queued packets and wakes waiters.
    /// Repeated calls are safe and report `AlreadyClosed`.
    fn close(&mut self) -> CloseOutcome;
}

/// Proof that the host supplied an already-authorized packet device.
///
/// This wrapper is an explicit structural boundary, not a cryptographic
/// capability: a real platform adapter constructs it only after the host has
/// obtained OS authorization and created the device. Yone never constructs a
/// platform grant itself.
pub struct DeviceGrant<D: PacketDevice> {
    device: D,
}

impl<D: PacketDevice> DeviceGrant<D> {
    /// Wraps a host-authorized device. Only a host adapter calls this after
    /// platform authorization and device creation succeed.
    pub fn from_host(device: D) -> Self {
        Self { device }
    }

    /// Reports the granted device's identity without opening anything.
    pub fn info(&self) -> DeviceInfo {
        self.device.info()
    }

    /// Transfers ownership of the device into the consumer boundary.
    pub fn into_device(self) -> D {
        self.device
    }
}

/// Minimal consumer attachment that fails closed without a host grant.
///
/// The attachment borrows no cleanup duty from the device implementor:
/// dropping the session drops its device exactly once, and explicit
/// [`PacketSession::close`] forwards to the device's idempotent teardown path.
/// An attached platform device therefore releases its resources on either
/// path without this wrapper closing an OS descriptor itself. A session
/// `Debug` implementation reports only its generation and never formats the
/// wrapped device or its diagnostics.
pub struct PacketSession<D: PacketDevice> {
    device: D,
    generation: Generation,
}

impl<D: PacketDevice> fmt::Debug for PacketSession<D> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PacketSession")
            .field("generation", &self.generation)
            .finish_non_exhaustive()
    }
}

impl<D: PacketDevice> PacketSession<D> {
    /// Attaches an authorized device or rejects with `NoAuthorizedDevice`.
    pub fn attach(grant: Option<DeviceGrant<D>>) -> Result<Self, PacketError> {
        let grant = grant.ok_or(PacketError::NoAuthorizedDevice)?;
        let generation = grant.info().generation;
        Ok(Self {
            device: grant.into_device(),
            generation,
        })
    }

    /// Reports device identity and coverage.
    pub fn info(&self) -> DeviceInfo {
        self.device.info()
    }

    /// Attached generation.
    pub const fn generation(&self) -> Generation {
        self.generation
    }

    /// Reads and checks that the device result belongs to this attachment.
    pub fn read_packet<'a>(&mut self, out: &'a mut [u8]) -> Result<&'a [u8], PacketError> {
        let packet = self.device.read_packet(out)?;
        if packet.generation != self.generation {
            return Err(PacketError::StaleGeneration);
        }
        Ok(packet.bytes)
    }

    /// Writes one packet through the attached device.
    pub fn write_packet(&mut self, packet: &[u8]) -> Result<(), PacketError> {
        self.device.write_packet(packet)
    }

    /// Closes the attachment; repeated calls are safe.
    pub fn close(&mut self) -> CloseOutcome {
        self.device.close()
    }
}

/// Filter that admits results only from the currently installed generation.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GenerationGate {
    current: Option<Generation>,
    highest: Option<Generation>,
    accepted: u64,
    stale_rejected: u64,
}

impl GenerationGate {
    /// Creates a gate with no active generation.
    pub const fn new() -> Self {
        Self {
            current: None,
            highest: None,
            accepted: 0,
            stale_rejected: 0,
        }
    }

    /// Installs a strictly newer generation as current.
    pub fn activate(&mut self, generation: Generation) -> Result<(), PacketError> {
        if let Some(highest) = self.highest {
            if generation <= highest {
                return Err(PacketError::GenerationNotNewer);
            }
        }
        self.highest = Some(generation);
        self.current = Some(generation);
        Ok(())
    }

    /// Retires a generation if it is the current one, leaving no active generation.
    pub fn retire(&mut self, generation: Generation) -> bool {
        if self.current == Some(generation) {
            self.current = None;
            true
        } else {
            false
        }
    }

    /// Admits a packet only for the current generation; late old results are
    /// counted and rejected without exposing their bytes to the consumer.
    pub fn admit<'a>(&mut self, packet: ReceivedPacket<'a>) -> Result<&'a [u8], PacketError> {
        if self.current == Some(packet.generation) {
            self.accepted += 1;
            Ok(packet.bytes)
        } else {
            self.stale_rejected += 1;
            Err(PacketError::StaleGeneration)
        }
    }

    /// Currently admitted generation, if any.
    pub const fn current(&self) -> Option<Generation> {
        self.current
    }

    /// Number of packets admitted for the matching generation.
    pub const fn accepted(&self) -> u64 {
        self.accepted
    }

    /// Number of late results rejected as belonging to another generation.
    pub const fn stale_rejected(&self) -> u64 {
        self.stale_rejected
    }
}

/// Snapshot of the deterministic in-memory link for tests and diagnostics.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MemorySnapshot {
    /// Generation of the link.
    pub generation: Generation,
    /// Packets waiting for the host endpoint to read them.
    pub host_inbound: usize,
    /// Packets waiting for the kernel endpoint to read them.
    pub kernel_inbound: usize,
    /// Calls currently blocked in `read_packet` on either endpoint.
    pub blocked_readers: usize,
    /// Calls currently blocked in `write_packet` on either endpoint.
    pub blocked_writers: usize,
    /// Whether the link was closed.
    pub closed: bool,
    /// Whether the generation was cancelled.
    pub cancelled: bool,
}

struct LinkState {
    info: DeviceInfo,
    capacity: usize,
    inner: Mutex<LinkInner>,
    changed: Condvar,
}

struct LinkInner {
    /// index 0: host endpoint reads packets sent by kernel.
    /// index 1: kernel endpoint reads packets sent by host.
    inbound: [VecDeque<Vec<u8>>; 2],
    blocked_readers: usize,
    blocked_writers: usize,
    closed: bool,
    cancelled: bool,
}

impl LinkInner {
    fn state_error(&self) -> Result<(), PacketError> {
        if self.closed {
            Err(PacketError::QueueClosed)
        } else if self.cancelled {
            Err(PacketError::Cancelled)
        } else {
            Ok(())
        }
    }
}

/// Deterministic in-memory link carrying raw IPv4 packets in both directions.
///
/// [`MemoryLink::pair`] returns `(host_endpoint, kernel_endpoint)`. The first endpoint stands
/// in for the host side of a TUN-like device; the second stands in for Yone's
/// authorized data plane. Each write enqueues one copied packet for the other
/// endpoint's bounded inbound queue; each read copies it into the caller's
/// buffer and frees the queue allocation. No OS descriptor, thread, timer,
/// socket or random source is involved.
pub struct MemoryLink;

impl MemoryLink {
    /// Creates a link with a host-supplied generation, MTU and queue capacity
    /// in packets per direction.
    pub fn pair(
        generation: Generation,
        mtu: Mtu,
        capacity: usize,
    ) -> Result<(MemoryEndpoint, MemoryEndpoint), PacketError> {
        if capacity == 0 {
            return Err(PacketError::InvalidCapacity);
        }
        let state = Arc::new(LinkState {
            info: DeviceInfo {
                generation,
                mtu,
                coverage: Coverage::IPV4_ONLY,
            },
            capacity,
            inner: Mutex::new(LinkInner {
                inbound: [VecDeque::new(), VecDeque::new()],
                blocked_readers: 0,
                blocked_writers: 0,
                closed: false,
                cancelled: false,
            }),
            changed: Condvar::new(),
        });
        Ok((
            MemoryEndpoint {
                role: 0,
                state: Arc::clone(&state),
            },
            MemoryEndpoint { role: 1, state },
        ))
    }
}

/// One endpoint of a [`MemoryLink`].
///
/// The endpoint owns its attachment to the link. Dropping either endpoint is a
/// terminal owner departure: it runs the same idempotent teardown path as
/// [`PacketDevice::close`], marks the shared link closed, discards both queued
/// directions and wakes every blocked reader and writer with
/// [`PacketError::QueueClosed`]. Explicit `close` followed by `Drop` therefore
/// performs teardown once and reports `AlreadyClosed` on the later call.
/// Dropping a [`MemoryControl`] handle never closes or cancels the link; only
/// its explicit `cancel_generation` call changes cancellation state, and only
/// for the generation that owns the handle.
pub struct MemoryEndpoint {
    role: usize,
    state: Arc<LinkState>,
}

impl fmt::Debug for MemoryEndpoint {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("MemoryEndpoint")
            .field("role", &self.role)
            .field("info", &self.state.info)
            .finish_non_exhaustive()
    }
}

/// Cloneable cancellation and observation handle for one [`MemoryLink`].
///
/// Cloning or dropping a handle does not own or close the link. Its `Debug`
/// output reports only the immutable generation and never inspects queues,
/// payloads or locks.
#[derive(Clone)]
pub struct MemoryControl {
    state: Arc<LinkState>,
}

impl fmt::Debug for MemoryControl {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("MemoryControl")
            .field("generation", &self.state.info.generation)
            .finish_non_exhaustive()
    }
}

impl MemoryControl {
    /// Returns a consistent snapshot of queue occupancy and waiter counts.
    pub fn snapshot(&self) -> MemorySnapshot {
        let inner = self.state.inner.lock().expect("packet link lock poisoned");
        MemorySnapshot {
            generation: self.state.info.generation,
            host_inbound: inner.inbound[0].len(),
            kernel_inbound: inner.inbound[1].len(),
            blocked_readers: inner.blocked_readers,
            blocked_writers: inner.blocked_writers,
            closed: inner.closed,
            cancelled: inner.cancelled,
        }
    }

    /// Waits deterministically until at least `count` calls are blocked in
    /// `read_packet`. This observation waits on the same condition variable as
    /// I/O wakeups and uses no sleep.
    ///
    /// `count` must be at most 2 because each endpoint allows at most one
    /// in-flight blocking read. Panics if `count` is unreachable, or if the
    /// link is closed or cancelled before the requested count is observed, so
    /// a test barrier can never wait forever in a terminal state.
    pub fn wait_for_blocked_readers(&self, count: usize) {
        self.wait_for_blocked_io(count, true);
    }

    /// Waits deterministically until at least `count` calls are blocked in
    /// `write_packet` because their destination queue is full.
    ///
    /// `count` must be at most 2 because each endpoint allows at most one
    /// in-flight blocking write. Panics if `count` is unreachable, or if the
    /// link is closed or cancelled before the requested count is observed, so
    /// a test barrier can never wait forever in a terminal state.
    pub fn wait_for_blocked_writers(&self, count: usize) {
        self.wait_for_blocked_io(count, false);
    }

    fn wait_for_blocked_io(&self, count: usize, readers: bool) {
        assert!(
            count <= 2,
            "at most two transient blocking I/O calls are possible on a memory link"
        );
        let mut inner = self.state.inner.lock().expect("packet link lock poisoned");
        loop {
            let blocked = if readers {
                inner.blocked_readers
            } else {
                inner.blocked_writers
            };
            if blocked >= count {
                return;
            }
            if inner.closed || inner.cancelled {
                drop(inner);
                panic!("packet link terminated before blocked I/O barrier was reached");
            }
            inner = self
                .state
                .changed
                .wait(inner)
                .expect("packet link lock poisoned");
        }
    }
}

impl PacketControl for MemoryControl {
    fn cancel_generation(&self) {
        let mut inner = self.state.inner.lock().expect("packet link lock poisoned");
        if !inner.closed {
            inner.cancelled = true;
            inner.inbound[0].clear();
            inner.inbound[1].clear();
        }
        self.state.changed.notify_all();
    }
}

impl MemoryEndpoint {
    /// Returns a cancellation/observation handle for this link.
    pub fn control(&self) -> MemoryControl {
        MemoryControl {
            state: Arc::clone(&self.state),
        }
    }

    /// Returns the identity, MTU and explicit coverage of this link.
    pub fn info(&self) -> DeviceInfo {
        self.state.info
    }

    fn terminate(&self) -> CloseOutcome {
        let mut inner = self
            .state
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if inner.closed {
            return CloseOutcome::AlreadyClosed;
        }
        inner.closed = true;
        inner.inbound[0].clear();
        inner.inbound[1].clear();
        self.state.changed.notify_all();
        CloseOutcome::Closed
    }
}

impl Drop for MemoryEndpoint {
    fn drop(&mut self) {
        let _ = self.terminate();
    }
}

pub(crate) fn validate_ipv4_packet(packet: &[u8], mtu: Mtu) -> Result<(), PacketError> {
    if packet.len() > mtu.bytes() {
        return Err(PacketError::PacketTooLarge);
    }
    let Some(first) = packet.first() else {
        return Err(PacketError::InvalidPacket);
    };
    let version = first >> 4;
    if version == 6 {
        return Err(PacketError::UnsupportedAddressFamily);
    }
    if version != 4 || packet.len() < 20 {
        return Err(PacketError::InvalidPacket);
    }
    let header_len = usize::from(first & 0x0f) * 4;
    if header_len < 20 || header_len > packet.len() {
        return Err(PacketError::InvalidPacket);
    }
    let total_len = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
    if total_len != packet.len() {
        return Err(PacketError::InvalidPacket);
    }
    Ok(())
}

impl PacketDevice for MemoryEndpoint {
    type Control = MemoryControl;

    fn info(&self) -> DeviceInfo {
        self.state.info
    }

    fn control(&self) -> Self::Control {
        MemoryEndpoint::control(self)
    }

    fn read_packet<'a>(&mut self, out: &'a mut [u8]) -> Result<ReceivedPacket<'a>, PacketError> {
        let mut inner = self.state.inner.lock().expect("packet link lock poisoned");
        let mut counted = false;
        loop {
            let result = inner.state_error();
            if let Err(error) = result {
                if counted {
                    inner.blocked_readers -= 1;
                }
                return Err(error);
            }
            if out.len() < self.state.info.mtu.bytes() {
                if counted {
                    inner.blocked_readers -= 1;
                }
                return Err(PacketError::BufferTooSmall);
            }
            if let Some(packet) = inner.inbound[self.role].pop_front() {
                if counted {
                    inner.blocked_readers -= 1;
                }
                let len = packet.len();
                out[..len].copy_from_slice(&packet);
                self.state.changed.notify_all();
                return Ok(ReceivedPacket {
                    bytes: &out[..len],
                    generation: self.state.info.generation,
                });
            }
            if !counted {
                counted = true;
                inner.blocked_readers += 1;
                self.state.changed.notify_all();
            }
            inner = self
                .state
                .changed
                .wait(inner)
                .expect("packet link lock poisoned");
        }
    }

    fn write_packet(&mut self, packet: &[u8]) -> Result<(), PacketError> {
        let mut inner = self.state.inner.lock().expect("packet link lock poisoned");
        let mut counted = false;
        loop {
            let result = inner.state_error();
            if let Err(error) = result {
                if counted {
                    inner.blocked_writers -= 1;
                }
                return Err(error);
            }
            if let Err(error) = validate_ipv4_packet(packet, self.state.info.mtu) {
                if counted {
                    inner.blocked_writers -= 1;
                }
                return Err(error);
            }
            let destination = 1 - self.role;
            if inner.inbound[destination].len() < self.state.capacity {
                inner.inbound[destination].push_back(packet.to_vec());
                if counted {
                    inner.blocked_writers -= 1;
                }
                self.state.changed.notify_all();
                return Ok(());
            }
            if !counted {
                counted = true;
                inner.blocked_writers += 1;
                self.state.changed.notify_all();
            }
            inner = self
                .state
                .changed
                .wait(inner)
                .expect("packet link lock poisoned");
        }
    }

    fn close(&mut self) -> CloseOutcome {
        self.terminate()
    }
}

/// Compile-time-checked helper showing the generic consumer boundary accepts
/// any `PacketDevice` implementor without knowing about memory internals.
/// Returns the admitted payload copy for the caller to use or drop.
pub fn consume_one_packet<D: PacketDevice>(
    device: &mut D,
    gate: &mut GenerationGate,
) -> Result<Vec<u8>, PacketError> {
    let info = device.info();
    let mut buffer = vec![0u8; info.mtu.bytes()];
    let packet = device.read_packet(&mut buffer)?;
    let admitted = gate.admit(packet)?;
    Ok(admitted.to_vec())
}
