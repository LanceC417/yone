//! Default-off controlled non-blocking packet device experiment (card 06-R2).
//!
//! This module is compiled only with the non-default controlled-nonblocking
//! feature. It adds no OS TUN, no raw descriptor, no unsafe code and no
//! production runtime wiring. It offers single-owner non-blocking endpoints
//! with explicit readiness notification, bounded per-generation and shared
//! instance budgets, OS error classification and a running single-owner
//! non-blocking event loop over a safe in-memory fabric or standard-library
//! UnixDatagram::pair frame channels.
#![allow(missing_docs)]

use crate::{
    validate_ipv4_packet, CloseOutcome, Coverage, DeviceInfo, Generation, Mtu, PacketError,
};
use std::collections::VecDeque;
use std::fmt;
use std::io;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{self, SyncSender};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};

/// Default per-generation, per-direction frame limit (both channels).
pub const MAX_FRAMES_PER_DIRECTION: usize = 128;
/// Default per-generation combined (both directions) byte limit for memory.
pub const MAX_BYTES_PER_GENERATION: usize = 512 * 1024;
/// Maximum frames one direction may move in a single event-loop round.
pub const MAX_FRAMES_PER_ROUND: usize = 32;
/// Backward-compatible alias for the single-owner loop round cap.
pub const MAX_FRAMES_PER_ROUND_HINT: usize = MAX_FRAMES_PER_ROUND;
/// Maximum number of packet generations coexisting in one loop/instance.
pub const MAX_COEXISTING_GENERATIONS: usize = 2;
/// Smallest complete raw IPv4 packet accepted by the frozen v1 validator.
pub const MIN_IPV4_PACKET: usize = 20;
/// Maximum internal retries for an interrupted OS syscall.
const MAX_INTERRUPT_RETRIES: usize = 8;
/// Maximum time a control request waits for a running loop to answer.
const CONTROL_TIMEOUT: Duration = Duration::from_secs(5);

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|poison| poison.into_inner())
}

fn wait_timeout<'a, T>(
    condvar: &Condvar,
    guard: MutexGuard<'a, T>,
    timeout: Duration,
) -> (MutexGuard<'a, T>, bool) {
    let (guard, result) = condvar
        .wait_timeout(guard, timeout)
        .unwrap_or_else(|poison| poison.into_inner());
    (guard, result.timed_out())
}

fn sat_add_u64(value: u64, add: u64) -> u64 {
    value.saturating_add(add)
}

// ---------------------------------------------------------------------------
// Errors and OS classification
// ---------------------------------------------------------------------------

#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "dragonfly",
    target_os = "openbsd",
    target_os = "netbsd"
))]
const OS_ENOBUFS: i32 = 55;
#[cfg(any(target_os = "linux", target_os = "android"))]
const OS_ENOBUFS: i32 = 105;
#[cfg(not(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "dragonfly",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "linux",
    target_os = "android"
)))]
const OS_ENOBUFS: i32 = -1;

const OS_ENOMEM: i32 = 12;
const OS_EBADF: i32 = 9;

#[cfg(any(target_os = "macos", target_os = "ios"))]
const OS_ECANCELED: i32 = 89;
#[cfg(any(target_os = "linux", target_os = "android"))]
const OS_ECANCELED: i32 = 125;
#[cfg(not(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "linux",
    target_os = "android"
)))]
const OS_ECANCELED: i32 = -1;

/// Direction of a native socket operation that reported an OS error.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NativeOperation {
    Receive,
    Send,
}

/// Reviewable classification of a native socket error.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NativeErrorClass {
    /// Transient pressure: try again later after the peer drains or wakes.
    TemporaryPressure,
    /// The peer or descriptor is closed; no retry will succeed.
    Closed,
    /// The operation was cancelled.
    Cancelled,
    /// A recognized permanent error; retrying the same operation cannot succeed.
    Unrecoverable,
    /// Not recognized by this revision; surfaced, never swallowed.
    Unknown,
}

/// Concrete classified OS error; contains no packet bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NativeError {
    pub operation: NativeOperation,
    pub class: NativeErrorClass,
    pub kind: io::ErrorKind,
    pub raw_os_error: Option<i32>,
}

impl NativeError {
    /// Maps a classified error to the controlled try surface.
    ///
    /// Pressure becomes WouldBlock; closed and cancelled map to the frozen
    /// v1 packet errors; unrecoverable and unknown errors are returned as
    /// TryError::Native without being swallowed.
    pub fn to_try_error(self) -> TryError {
        match self.class {
            NativeErrorClass::TemporaryPressure => TryError::WouldBlock,
            NativeErrorClass::Closed => TryError::Packet(PacketError::QueueClosed),
            NativeErrorClass::Cancelled => TryError::Packet(PacketError::Cancelled),
            NativeErrorClass::Unrecoverable | NativeErrorClass::Unknown => TryError::Native(self),
        }
    }

    /// Whether this error is a known terminal channel state.
    pub fn is_terminal(self) -> bool {
        matches!(
            self.class,
            NativeErrorClass::Closed | NativeErrorClass::Cancelled
        )
    }
}

/// Verifiable classification of a standard-library OS error.
///
/// On macOS an AF_UNIX SOCK_DGRAM send to a full peer returns ENOBUFS
/// (raw 55) rather than EAGAIN. Both are temporary pressure. Linux uses
/// ENOBUFS 105. ENOMEM (12) is treated as temporary resource pressure.
/// ECANCELED maps to cancelled, EBADF and the broken-pipe/reset family map
/// to closed, known permanent kinds map to unrecoverable, and everything else
/// stays Unknown and is surfaced to the caller.
pub fn classify_native_error(operation: NativeOperation, error: &io::Error) -> NativeError {
    let kind = error.kind();
    let raw = error.raw_os_error();
    let class = if raw == Some(OS_ENOBUFS)
        || raw == Some(OS_ENOMEM)
        || matches!(
            kind,
            io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted | io::ErrorKind::TimedOut
        ) {
        NativeErrorClass::TemporaryPressure
    } else if raw == Some(OS_ECANCELED) {
        NativeErrorClass::Cancelled
    } else if raw == Some(OS_EBADF)
        || matches!(
            kind,
            io::ErrorKind::BrokenPipe
                | io::ErrorKind::ConnectionReset
                | io::ErrorKind::ConnectionAborted
                | io::ErrorKind::NotConnected
                | io::ErrorKind::UnexpectedEof
        )
    {
        NativeErrorClass::Closed
    } else if matches!(
        kind,
        io::ErrorKind::PermissionDenied
            | io::ErrorKind::InvalidInput
            | io::ErrorKind::InvalidData
            | io::ErrorKind::AddrNotAvailable
            | io::ErrorKind::AddrInUse
            | io::ErrorKind::Unsupported
            | io::ErrorKind::WriteZero
    ) {
        NativeErrorClass::Unrecoverable
    } else {
        NativeErrorClass::Unknown
    };
    NativeError {
        operation,
        class,
        kind,
        raw_os_error: raw,
    }
}

/// Result of one non-blocking endpoint operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TryError {
    /// Backpressure or temporary OS pressure; retry after readiness/timer.
    WouldBlock,
    /// A frozen v1 packet contract error.
    Packet(PacketError),
    /// A classified unrecoverable or unknown OS error, never swallowed.
    Native(NativeError),
}

impl TryError {
    /// Returns the classification for a native error, if this is one.
    pub fn native(self) -> Option<NativeError> {
        match self {
            Self::Native(error) => Some(error),
            _ => None,
        }
    }

    /// Whether the operation ended because the generation is closed/cancelled.
    pub fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Packet(PacketError::QueueClosed | PacketError::Cancelled)
        )
    }
}

impl From<PacketError> for TryError {
    fn from(error: PacketError) -> Self {
        Self::Packet(error)
    }
}

impl fmt::Display for TryError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WouldBlock => formatter.write_str("WOULD_BLOCK"),
            Self::Packet(error) => write!(formatter, "{}", error.code()),
            Self::Native(error) => write!(
                formatter,
                "NATIVE_{:?}_{:?}_RAW_{:?}",
                error.operation, error.class, error.raw_os_error
            ),
        }
    }
}

impl std::error::Error for TryError {}

impl fmt::Display for NativeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "native {:?} {:?} kind={:?} raw={:?}",
            self.operation, self.class, self.kind, self.raw_os_error
        )
    }
}

impl std::error::Error for NativeError {}

// ---------------------------------------------------------------------------
// Device statistics
// ---------------------------------------------------------------------------

/// Measured queue observation for the in-memory channel only.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QueueObservation {
    pub queued_frames_a: usize,
    pub queued_frames_b: usize,
    pub queued_bytes: usize,
    pub peak_frames_a: usize,
    pub peak_frames_b: usize,
    pub peak_bytes: usize,
}

impl QueueObservation {
    pub const ZERO: Self = Self {
        queued_frames_a: 0,
        queued_frames_b: 0,
        queued_bytes: 0,
        peak_frames_a: 0,
        peak_frames_b: 0,
        peak_bytes: 0,
    };
}

/// Measured counters for the native Unix datagram channel only.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct NativeObservation {
    pub pressure_reads: u64,
    pub pressure_writes: u64,
    pub closed_errors: u64,
    pub cancelled_errors: u64,
    pub unrecoverable_errors: u64,
    pub unknown_errors: u64,
    pub last_error: Option<NativeError>,
}

/// Per-endpoint counters. Channel-specific observations are optional: a
/// native channel reports queue: None and never fills unmeasured queue or
/// byte fields with default zero; a memory channel reports native: None.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NonBlockingStats {
    pub generation: u64,
    pub accepted_frames: u64,
    pub read_frames: u64,
    pub would_block_reads: u64,
    pub would_block_writes: u64,
    pub rejected_oversized: u64,
    pub rejected_invalid: u64,
    pub cancelled: bool,
    pub closed: bool,
    /// Measured only by the memory channel; None for native (unmeasured).
    pub dropped_frames: Option<u64>,
    /// Present only for the memory channel.
    pub queue: Option<QueueObservation>,
    /// Present only for the native channel.
    pub native: Option<NativeObservation>,
}

pub trait NonBlockingPacketDevice: Send {
    fn info(&self) -> DeviceInfo;
    fn try_read(&mut self, out: &mut [u8]) -> Result<usize, TryError>;
    fn try_write(&mut self, packet: &[u8]) -> Result<(), TryError>;
    fn wait_ready(&self, timeout: Duration) -> bool;
    fn cancel(&self);
    fn close(&mut self) -> CloseOutcome;
    fn stats(&self) -> NonBlockingStats;
}

// ---------------------------------------------------------------------------
// In-memory fabric with per-generation and shared instance budgets
// ---------------------------------------------------------------------------

/// Fabric attach rejection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AttachError {
    /// A frame or byte limit of zero was requested.
    ZeroCapacity,
    /// The same live generation is already attached.
    DuplicateGeneration,
    /// Generations must be strictly newer than every previously attached one.
    StaleGeneration,
    /// The fabric already holds the maximum number of live generations.
    GenerationLimit,
}

impl fmt::Display for AttachError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{self:?}")
    }
}

impl std::error::Error for AttachError {}

/// Instance-wide recorded peaks and live totals of one memory fabric.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FabricStats {
    pub live_generations: usize,
    pub max_generation: u64,
    pub queued_frames: usize,
    pub queued_bytes: usize,
    pub peak_frames: usize,
    pub peak_bytes: usize,
    pub max_frames_per_direction: usize,
    pub max_bytes_per_generation: usize,
    pub max_instance_frames: usize,
    pub max_instance_bytes: usize,
    pub would_block_writes: u64,
    pub instance_frame_limit_blocks: u64,
    pub instance_byte_limit_blocks: u64,
    pub retired_generations: u64,
}

struct MemoryGeneration {
    generation: u64,
    mtu: Mtu,
    queues: [VecDeque<Vec<u8>>; 2],
    bytes: usize,
    closed: bool,
    cancelled: bool,
    handles: usize,
    peak_frames: [usize; 2],
    peak_bytes: usize,
    accepted_frames: [u64; 2],
    read_frames: [u64; 2],
    would_block_reads: [u64; 2],
    would_block_writes: [u64; 2],
    rejected_oversized: [u64; 2],
    rejected_invalid: [u64; 2],
    dropped_frames: u64,
}

impl MemoryGeneration {
    fn new(generation: u64, mtu: Mtu) -> Self {
        Self {
            generation,
            mtu,
            queues: [VecDeque::new(), VecDeque::new()],
            bytes: 0,
            closed: false,
            cancelled: false,
            handles: 2,
            peak_frames: [0, 0],
            peak_bytes: 0,
            accepted_frames: [0; 2],
            read_frames: [0; 2],
            would_block_reads: [0; 2],
            would_block_writes: [0; 2],
            rejected_oversized: [0; 2],
            rejected_invalid: [0; 2],
            dropped_frames: 0,
        }
    }
}

struct MemoryFabricInner {
    generations: Vec<MemoryGeneration>,
    highest_generation: u64,
    max_generations: usize,
    max_frames_per_direction: usize,
    max_bytes_per_generation: usize,
    max_instance_frames: usize,
    max_instance_bytes: usize,
    total_frames: usize,
    total_bytes: usize,
    peak_total_frames: usize,
    peak_total_bytes: usize,
    would_block_writes: u64,
    instance_frame_limit_blocks: u64,
    instance_byte_limit_blocks: u64,
    retired_generations: u64,
}

struct MemoryFabricShared {
    inner: Mutex<MemoryFabricInner>,
    ready: Condvar,
}

/// Instance-level in-memory packet fabric. Two generations attached to one
/// fabric share its instance totals while each keeps the per-generation
/// limits (128 frames per direction and 512 KiB combined bytes by default).
#[derive(Clone)]
pub struct MemoryFabric {
    shared: Arc<MemoryFabricShared>,
}

impl MemoryFabric {
    /// Creates a fabric sized for two generations: per-generation limits are
    /// the supplied pair and instance totals are twice the byte budget and
    /// four times the per-direction frame budget (two generations x two
    /// directions).
    pub fn new(
        max_frames_per_direction: usize,
        max_bytes_per_generation: usize,
    ) -> Result<Self, AttachError> {
        let instance_frames = max_frames_per_direction
            .checked_mul(MAX_COEXISTING_GENERATIONS)
            .and_then(|value| value.checked_mul(2))
            .ok_or(AttachError::ZeroCapacity)?;
        let instance_bytes = max_bytes_per_generation
            .checked_mul(MAX_COEXISTING_GENERATIONS)
            .ok_or(AttachError::ZeroCapacity)?;
        Self::with_instance_limits(
            max_frames_per_direction,
            max_bytes_per_generation,
            instance_frames,
            instance_bytes,
        )
    }

    /// Creates a fabric with explicit per-generation and instance totals.
    pub fn with_instance_limits(
        max_frames_per_direction: usize,
        max_bytes_per_generation: usize,
        max_instance_frames: usize,
        max_instance_bytes: usize,
    ) -> Result<Self, AttachError> {
        if max_frames_per_direction == 0
            || max_bytes_per_generation == 0
            || max_instance_frames == 0
            || max_instance_bytes == 0
        {
            return Err(AttachError::ZeroCapacity);
        }
        Ok(Self {
            shared: Arc::new(MemoryFabricShared {
                inner: Mutex::new(MemoryFabricInner {
                    generations: Vec::new(),
                    highest_generation: 0,
                    max_generations: MAX_COEXISTING_GENERATIONS,
                    max_frames_per_direction,
                    max_bytes_per_generation,
                    max_instance_frames,
                    max_instance_bytes,
                    total_frames: 0,
                    total_bytes: 0,
                    peak_total_frames: 0,
                    peak_total_bytes: 0,
                    would_block_writes: 0,
                    instance_frame_limit_blocks: 0,
                    instance_byte_limit_blocks: 0,
                    retired_generations: 0,
                }),
                ready: Condvar::new(),
            }),
        })
    }

    /// Creates the default two-generation fabric.
    pub fn default_budget() -> Self {
        Self::new(MAX_FRAMES_PER_DIRECTION, MAX_BYTES_PER_GENERATION)
            .expect("nonzero default budget")
    }

    /// Attaches a new generation. Generations must be strictly newer than the
    /// highest attached generation; a live duplicate is rejected separately.
    pub fn attach(
        &self,
        generation: Generation,
        mtu: Mtu,
    ) -> Result<(MemoryEndpointNB, MemoryEndpointNB), AttachError> {
        let mut inner = lock(&self.shared.inner);
        let id = generation.get();
        if inner
            .generations
            .iter()
            .any(|entry| entry.generation == id && !entry.closed && !entry.cancelled)
        {
            return Err(AttachError::DuplicateGeneration);
        }
        if id <= inner.highest_generation {
            return Err(AttachError::StaleGeneration);
        }
        let live = inner
            .generations
            .iter()
            .filter(|entry| !entry.closed && !entry.cancelled)
            .count();
        if live >= inner.max_generations {
            return Err(AttachError::GenerationLimit);
        }
        inner.highest_generation = id;
        inner.generations.push(MemoryGeneration::new(id, mtu));
        drop(inner);
        let zero = MemoryEndpointNB {
            role: 0,
            generation: id,
            shared: Arc::clone(&self.shared),
            blocked_write_len: AtomicUsize::new(0),
        };
        let one = MemoryEndpointNB {
            role: 1,
            generation: id,
            shared: Arc::clone(&self.shared),
            blocked_write_len: AtomicUsize::new(0),
        };
        Ok((zero, one))
    }

    /// Returns recorded instance peaks and live totals.
    pub fn stats(&self) -> FabricStats {
        let inner = lock(&self.shared.inner);
        FabricStats {
            live_generations: inner
                .generations
                .iter()
                .filter(|entry| !entry.closed && !entry.cancelled)
                .count(),
            max_generation: inner.highest_generation,
            queued_frames: inner.total_frames,
            queued_bytes: inner.total_bytes,
            peak_frames: inner.peak_total_frames,
            peak_bytes: inner.peak_total_bytes,
            max_frames_per_direction: inner.max_frames_per_direction,
            max_bytes_per_generation: inner.max_bytes_per_generation,
            max_instance_frames: inner.max_instance_frames,
            max_instance_bytes: inner.max_instance_bytes,
            would_block_writes: inner.would_block_writes,
            instance_frame_limit_blocks: inner.instance_frame_limit_blocks,
            instance_byte_limit_blocks: inner.instance_byte_limit_blocks,
            retired_generations: inner.retired_generations,
        }
    }
}

/// One endpoint of an in-memory packet generation. Single-owner
/// try_read/try_write with condition-based readiness (no queued tokens, no
/// lost wakeup, no stale notification).
pub struct MemoryEndpointNB {
    role: usize,
    generation: u64,
    shared: Arc<MemoryFabricShared>,
    /// Length of the last write blocked by capacity; zero when not blocked.
    blocked_write_len: AtomicUsize,
}

impl MemoryEndpointNB {
    fn endpoint_ready(
        inner: &MemoryFabricInner,
        generation: u64,
        role: usize,
        blocked_write_len: usize,
    ) -> bool {
        let Some(entry) = inner
            .generations
            .iter()
            .find(|entry| entry.generation == generation)
        else {
            return true;
        };
        if entry.cancelled || entry.closed {
            return true;
        }
        if !entry.queues[role].is_empty() {
            return true;
        }
        // A writer that has not been blocked is not made ready merely because
        // spare capacity exists; readiness reports inbound data or reclaimed
        // capacity for a previously blocked writer (condition, not token).
        if blocked_write_len == 0 {
            return false;
        }
        let destination = 1 - role;
        entry.queues[destination].len() < inner.max_frames_per_direction
            && entry.bytes.saturating_add(blocked_write_len) <= inner.max_bytes_per_generation
            && inner.total_frames.saturating_add(1) <= inner.max_instance_frames
            && inner.total_bytes.saturating_add(blocked_write_len) <= inner.max_instance_bytes
    }

    fn clear_queues(inner: &mut MemoryFabricInner, index: usize) -> (usize, usize) {
        let frames =
            inner.generations[index].queues[0].len() + inner.generations[index].queues[1].len();
        let bytes = inner.generations[index].bytes;
        inner.generations[index].queues[0].clear();
        inner.generations[index].queues[1].clear();
        inner.generations[index].bytes = 0;
        inner.total_frames = inner.total_frames.saturating_sub(frames);
        inner.total_bytes = inner.total_bytes.saturating_sub(bytes);
        (frames, bytes)
    }
}

impl NonBlockingPacketDevice for MemoryEndpointNB {
    fn info(&self) -> DeviceInfo {
        let inner = lock(&self.shared.inner);
        let entry = inner
            .generations
            .iter()
            .find(|entry| entry.generation == self.generation);
        let (mtu, coverage) = entry
            .map(|entry| (entry.mtu, Coverage::IPV4_ONLY))
            .unwrap_or((
                Mtu::new(crate::MIN_MTU).expect("valid minimum MTU"),
                Coverage::IPV4_ONLY,
            ));
        DeviceInfo {
            generation: Generation::new(self.generation).expect("nonzero generation"),
            mtu,
            coverage,
        }
    }

    fn try_read(&mut self, out: &mut [u8]) -> Result<usize, TryError> {
        let mut inner = lock(&self.shared.inner);
        let Some(index) = inner
            .generations
            .iter()
            .position(|entry| entry.generation == self.generation)
        else {
            return Err(TryError::Packet(PacketError::QueueClosed));
        };
        let entry = &mut inner.generations[index];
        if entry.cancelled {
            return Err(TryError::Packet(PacketError::Cancelled));
        }
        if entry.closed {
            return Err(TryError::Packet(PacketError::QueueClosed));
        }
        if out.len() < entry.mtu.bytes() {
            return Err(TryError::Packet(PacketError::BufferTooSmall));
        }
        let Some(packet) = entry.queues[self.role].pop_front() else {
            entry.would_block_reads[self.role] =
                entry.would_block_reads[self.role].saturating_add(1);
            return Err(TryError::WouldBlock);
        };
        let len = packet.len();
        let dropped = len > entry.mtu.bytes() || len > out.len();
        if dropped {
            entry.dropped_frames = entry.dropped_frames.saturating_add(1);
            entry.rejected_oversized[self.role] =
                entry.rejected_oversized[self.role].saturating_add(1);
            entry.bytes = entry.bytes.saturating_sub(len);
            inner.total_bytes = inner.total_bytes.saturating_sub(len);
            inner.total_frames = inner.total_frames.saturating_sub(1);
            self.shared.ready.notify_all();
            return Err(TryError::Packet(PacketError::PacketTooLarge));
        }
        entry.bytes = entry.bytes.saturating_sub(len);
        entry.read_frames[self.role] = entry.read_frames[self.role].saturating_add(1);
        inner.total_bytes = inner.total_bytes.saturating_sub(len);
        inner.total_frames = inner.total_frames.saturating_sub(1);
        out[..len].copy_from_slice(&packet);
        self.shared.ready.notify_all();
        Ok(len)
    }

    fn try_write(&mut self, packet: &[u8]) -> Result<(), TryError> {
        let mut inner = lock(&self.shared.inner);
        let Some(index) = inner
            .generations
            .iter()
            .position(|entry| entry.generation == self.generation)
        else {
            return Err(TryError::Packet(PacketError::QueueClosed));
        };
        let mtu = inner.generations[index].mtu;
        if inner.generations[index].cancelled {
            return Err(TryError::Packet(PacketError::Cancelled));
        }
        if inner.generations[index].closed {
            return Err(TryError::Packet(PacketError::QueueClosed));
        }
        if packet.len() > mtu.bytes() {
            inner.generations[index].rejected_oversized[self.role] =
                sat_add_u64(inner.generations[index].rejected_oversized[self.role], 1);
            return Err(TryError::Packet(PacketError::PacketTooLarge));
        }
        if let Err(error) = validate_ipv4_packet(packet, mtu) {
            if error == PacketError::PacketTooLarge {
                inner.generations[index].rejected_oversized[self.role] =
                    sat_add_u64(inner.generations[index].rejected_oversized[self.role], 1);
            } else {
                inner.generations[index].rejected_invalid[self.role] =
                    sat_add_u64(inner.generations[index].rejected_invalid[self.role], 1);
            }
            return Err(TryError::Packet(error));
        }
        let destination = 1 - self.role;
        let frame_limited =
            inner.generations[index].queues[destination].len() >= inner.max_frames_per_direction;
        let generation_byte_limited = inner.generations[index].bytes.saturating_add(packet.len())
            > inner.max_bytes_per_generation;
        let instance_frame_limited =
            inner.total_frames.saturating_add(1) > inner.max_instance_frames;
        let instance_byte_limited =
            inner.total_bytes.saturating_add(packet.len()) > inner.max_instance_bytes;
        if frame_limited
            || generation_byte_limited
            || instance_frame_limited
            || instance_byte_limited
        {
            let entry = &mut inner.generations[index];
            entry.would_block_writes[self.role] =
                entry.would_block_writes[self.role].saturating_add(1);
            inner.would_block_writes = inner.would_block_writes.saturating_add(1);
            if instance_frame_limited {
                inner.instance_frame_limit_blocks =
                    inner.instance_frame_limit_blocks.saturating_add(1);
            }
            if instance_byte_limited {
                inner.instance_byte_limit_blocks =
                    inner.instance_byte_limit_blocks.saturating_add(1);
            }
            self.blocked_write_len
                .store(packet.len(), Ordering::Release);
            return Err(TryError::WouldBlock);
        }
        let len = packet.len();
        let entry = &mut inner.generations[index];
        entry.queues[destination].push_back(packet.to_vec());
        entry.bytes = entry.bytes.saturating_add(len);
        entry.peak_frames[destination] =
            entry.peak_frames[destination].max(entry.queues[destination].len());
        entry.peak_bytes = entry.peak_bytes.max(entry.bytes);
        entry.accepted_frames[self.role] = entry.accepted_frames[self.role].saturating_add(1);
        inner.total_frames = inner.total_frames.saturating_add(1);
        inner.total_bytes = inner.total_bytes.saturating_add(len);
        inner.peak_total_frames = inner.peak_total_frames.max(inner.total_frames);
        inner.peak_total_bytes = inner.peak_total_bytes.max(inner.total_bytes);
        self.blocked_write_len.store(0, Ordering::Release);
        self.shared.ready.notify_all();
        Ok(())
    }

    fn wait_ready(&self, timeout: Duration) -> bool {
        let start = Instant::now();
        let mut inner = lock(&self.shared.inner);
        loop {
            let blocked_len = self.blocked_write_len.load(Ordering::Acquire);
            if Self::endpoint_ready(&inner, self.generation, self.role, blocked_len) {
                return true;
            }
            let elapsed = start.elapsed();
            if elapsed >= timeout {
                return false;
            }
            let remaining = timeout - elapsed;
            let (guard, timed_out) = wait_timeout(&self.shared.ready, inner, remaining);
            inner = guard;
            if timed_out {
                let blocked_len = self.blocked_write_len.load(Ordering::Acquire);
                return Self::endpoint_ready(&inner, self.generation, self.role, blocked_len);
            }
        }
    }

    fn cancel(&self) {
        let mut inner = lock(&self.shared.inner);
        let Some(index) = inner
            .generations
            .iter()
            .position(|entry| entry.generation == self.generation)
        else {
            return;
        };
        if !inner.generations[index].cancelled {
            inner.generations[index].cancelled = true;
            let (frames, _) = Self::clear_queues(&mut inner, index);
            inner.generations[index].dropped_frames = inner.generations[index]
                .dropped_frames
                .saturating_add(frames as u64);
        }
        self.blocked_write_len.store(0, Ordering::Release);
        self.shared.ready.notify_all();
    }

    fn close(&mut self) -> CloseOutcome {
        let mut inner = lock(&self.shared.inner);
        let Some(index) = inner
            .generations
            .iter()
            .position(|entry| entry.generation == self.generation)
        else {
            return CloseOutcome::AlreadyClosed;
        };
        if inner.generations[index].closed {
            return CloseOutcome::AlreadyClosed;
        }
        inner.generations[index].closed = true;
        let (frames, _) = Self::clear_queues(&mut inner, index);
        inner.generations[index].dropped_frames = inner.generations[index]
            .dropped_frames
            .saturating_add(frames as u64);
        self.blocked_write_len.store(0, Ordering::Release);
        self.shared.ready.notify_all();
        CloseOutcome::Closed
    }

    fn stats(&self) -> NonBlockingStats {
        let inner = lock(&self.shared.inner);
        let Some(entry) = inner
            .generations
            .iter()
            .find(|entry| entry.generation == self.generation)
        else {
            return NonBlockingStats {
                generation: self.generation,
                accepted_frames: 0,
                read_frames: 0,
                would_block_reads: 0,
                would_block_writes: 0,
                rejected_oversized: 0,
                rejected_invalid: 0,
                cancelled: false,
                closed: true,
                dropped_frames: Some(0),
                queue: Some(QueueObservation::ZERO),
                native: None,
            };
        };
        NonBlockingStats {
            generation: entry.generation,
            accepted_frames: entry.accepted_frames[self.role],
            read_frames: entry.read_frames[self.role],
            would_block_reads: entry.would_block_reads[self.role],
            would_block_writes: entry.would_block_writes[self.role],
            rejected_oversized: entry.rejected_oversized[self.role],
            rejected_invalid: entry.rejected_invalid[self.role],
            cancelled: entry.cancelled,
            closed: entry.closed,
            dropped_frames: Some(entry.dropped_frames),
            queue: Some(QueueObservation {
                queued_frames_a: entry.queues[0].len(),
                queued_frames_b: entry.queues[1].len(),
                queued_bytes: entry.bytes,
                peak_frames_a: entry.peak_frames[0],
                peak_frames_b: entry.peak_frames[1],
                peak_bytes: entry.peak_bytes,
            }),
            native: None,
        }
    }
}

impl Drop for MemoryEndpointNB {
    fn drop(&mut self) {
        let _ = self.close();
        let mut inner = lock(&self.shared.inner);
        let Some(index) = inner
            .generations
            .iter()
            .position(|entry| entry.generation == self.generation)
        else {
            return;
        };
        if inner.generations[index].handles > 0 {
            inner.generations[index].handles -= 1;
        }
        if inner.generations[index].handles == 0 {
            let removed = inner.generations.remove(index);
            inner.total_frames = inner
                .total_frames
                .saturating_sub(removed.queues[0].len() + removed.queues[1].len());
            inner.total_bytes = inner.total_bytes.saturating_sub(removed.bytes);
            inner.retired_generations = inner.retired_generations.saturating_add(1);
        }
    }
}

/// Creates a standalone memory pair with a fresh fabric whose instance budget
/// is sized for two full generations.
pub fn memory_pair(
    generation: Generation,
    mtu: Mtu,
    max_frames_per_direction: usize,
    max_bytes: usize,
) -> (MemoryEndpointNB, MemoryEndpointNB) {
    assert!(max_frames_per_direction > 0 && max_bytes > 0);
    let fabric =
        MemoryFabric::new(max_frames_per_direction, max_bytes).expect("nonzero memory pair budget");
    fabric
        .attach(generation, mtu)
        .expect("fresh memory fabric accepts its first generation")
}

// ---------------------------------------------------------------------------
// Native standard-library Unix datagram channel
// ---------------------------------------------------------------------------

#[cfg(unix)]
mod native {
    use super::*;
    use std::os::unix::net::UnixDatagram;

    struct NativeState {
        cancelled: bool,
        closed: [bool; 2],
        write_events: u64,
        read_events: u64,
        accepted_frames: [u64; 2],
        read_frames: [u64; 2],
        would_block_reads: [u64; 2],
        would_block_writes: [u64; 2],
        rejected_oversized: [u64; 2],
        rejected_invalid: [u64; 2],
        observation: [NativeObservation; 2],
    }

    struct NativeShared {
        state: Mutex<NativeState>,
        ready: Condvar,
    }

    pub struct UnixDatagramEndpointNB {
        role: usize,
        info: DeviceInfo,
        socket: Option<UnixDatagram>,
        shared: Arc<NativeShared>,
        last_read_epoch: AtomicU64,
        last_write_epoch: AtomicU64,
        scratch: Vec<u8>,
    }

    pub fn unix_datagram_pair(
        generation: Generation,
        mtu: Mtu,
    ) -> io::Result<(UnixDatagramEndpointNB, UnixDatagramEndpointNB)> {
        let (a, b) = UnixDatagram::pair()?;
        a.set_nonblocking(true)?;
        b.set_nonblocking(true)?;
        let shared = Arc::new(NativeShared {
            state: Mutex::new(NativeState {
                cancelled: false,
                closed: [false, false],
                write_events: 0,
                read_events: 0,
                accepted_frames: [0; 2],
                read_frames: [0; 2],
                would_block_reads: [0; 2],
                would_block_writes: [0; 2],
                rejected_oversized: [0; 2],
                rejected_invalid: [0; 2],
                observation: [NativeObservation::default(); 2],
            }),
            ready: Condvar::new(),
        });
        let info = DeviceInfo {
            generation,
            mtu,
            coverage: Coverage::IPV4_ONLY,
        };
        Ok((
            UnixDatagramEndpointNB {
                role: 0,
                info,
                socket: Some(a),
                shared: Arc::clone(&shared),
                last_read_epoch: AtomicU64::new(0),
                last_write_epoch: AtomicU64::new(0),
                scratch: vec![0u8; mtu.bytes() + 1],
            },
            UnixDatagramEndpointNB {
                role: 1,
                info,
                socket: Some(b),
                shared,
                last_read_epoch: AtomicU64::new(0),
                last_write_epoch: AtomicU64::new(0),
                scratch: vec![0u8; mtu.bytes() + 1],
            },
        ))
    }

    impl UnixDatagramEndpointNB {
        fn terminal(state: &NativeState, role: usize) -> Option<PacketError> {
            if state.cancelled {
                return Some(PacketError::Cancelled);
            }
            if state.closed[role] || state.closed[1 - role] {
                return Some(PacketError::QueueClosed);
            }
            None
        }

        fn record_os_error(&self, operation: NativeOperation, error: &io::Error) -> TryError {
            let classified = classify_native_error(operation, error);
            let mut state = lock(&self.shared.state);
            let role = self.role;
            state.observation[role].last_error = Some(classified);
            let mut notify = false;
            match classified.class {
                NativeErrorClass::TemporaryPressure => match operation {
                    NativeOperation::Receive => {
                        state.would_block_reads[role] =
                            state.would_block_reads[role].saturating_add(1);
                        state.observation[role].pressure_reads =
                            state.observation[role].pressure_reads.saturating_add(1);
                    }
                    NativeOperation::Send => {
                        state.would_block_writes[role] =
                            state.would_block_writes[role].saturating_add(1);
                        state.observation[role].pressure_writes =
                            state.observation[role].pressure_writes.saturating_add(1);
                    }
                },
                NativeErrorClass::Closed => {
                    state.observation[role].closed_errors =
                        state.observation[role].closed_errors.saturating_add(1);
                    state.closed[role] = true;
                    notify = true;
                }
                NativeErrorClass::Cancelled => {
                    state.observation[role].cancelled_errors =
                        state.observation[role].cancelled_errors.saturating_add(1);
                    state.cancelled = true;
                    notify = true;
                }
                NativeErrorClass::Unrecoverable => {
                    state.observation[role].unrecoverable_errors = state.observation[role]
                        .unrecoverable_errors
                        .saturating_add(1);
                }
                NativeErrorClass::Unknown => {
                    state.observation[role].unknown_errors =
                        state.observation[role].unknown_errors.saturating_add(1);
                }
            }
            if notify {
                self.shared.ready.notify_all();
            }
            drop(state);
            classified.to_try_error()
        }

        fn bump_rejection(&self, error: PacketError) {
            let mut state = lock(&self.shared.state);
            let role = self.role;
            if error == PacketError::PacketTooLarge {
                state.rejected_oversized[role] = state.rejected_oversized[role].saturating_add(1);
            } else {
                state.rejected_invalid[role] = state.rejected_invalid[role].saturating_add(1);
            }
        }
    }

    impl NonBlockingPacketDevice for UnixDatagramEndpointNB {
        fn info(&self) -> DeviceInfo {
            self.info
        }

        fn try_read(&mut self, out: &mut [u8]) -> Result<usize, TryError> {
            let seen = {
                let state = lock(&self.shared.state);
                if let Some(error) = Self::terminal(&state, self.role) {
                    drop(state);
                    return Err(error.into());
                }
                state.write_events
            };
            if out.len() < self.info.mtu.bytes() {
                return Err(TryError::Packet(PacketError::BufferTooSmall));
            }
            let mut retries = 0usize;
            let received = loop {
                let result = {
                    let Some(socket) = self.socket.as_ref() else {
                        return Err(TryError::Packet(PacketError::QueueClosed));
                    };
                    socket.recv(&mut self.scratch)
                };
                match result {
                    Err(error)
                        if error.kind() == io::ErrorKind::Interrupted
                            && retries < MAX_INTERRUPT_RETRIES =>
                    {
                        retries += 1;
                    }
                    other => break other,
                }
            };
            match received {
                Ok(len) => {
                    self.last_read_epoch.store(seen, Ordering::Release);
                    let mut state = lock(&self.shared.state);
                    state.read_events = state.read_events.saturating_add(1);
                    self.shared.ready.notify_all();
                    if len == 0 {
                        state.rejected_invalid[self.role] =
                            state.rejected_invalid[self.role].saturating_add(1);
                        return Err(TryError::Packet(PacketError::InvalidPacket));
                    }
                    if len > self.info.mtu.bytes() {
                        state.rejected_oversized[self.role] =
                            state.rejected_oversized[self.role].saturating_add(1);
                        return Err(TryError::Packet(PacketError::PacketTooLarge));
                    }
                    if let Err(error) = validate_ipv4_packet(&self.scratch[..len], self.info.mtu) {
                        if error == PacketError::PacketTooLarge {
                            state.rejected_oversized[self.role] =
                                state.rejected_oversized[self.role].saturating_add(1);
                        } else {
                            state.rejected_invalid[self.role] =
                                state.rejected_invalid[self.role].saturating_add(1);
                        }
                        return Err(TryError::Packet(error));
                    }
                    out[..len].copy_from_slice(&self.scratch[..len]);
                    state.read_frames[self.role] = state.read_frames[self.role].saturating_add(1);
                    Ok(len)
                }
                Err(error) => {
                    let mapped = self.record_os_error(NativeOperation::Receive, &error);
                    if mapped == TryError::WouldBlock {
                        self.last_read_epoch.store(seen, Ordering::Release);
                    }
                    Err(mapped)
                }
            }
        }

        fn try_write(&mut self, packet: &[u8]) -> Result<(), TryError> {
            let seen = {
                let state = lock(&self.shared.state);
                if let Some(error) = Self::terminal(&state, self.role) {
                    drop(state);
                    return Err(error.into());
                }
                state.read_events
            };
            if packet.len() > self.info.mtu.bytes() {
                self.bump_rejection(PacketError::PacketTooLarge);
                return Err(TryError::Packet(PacketError::PacketTooLarge));
            }
            if let Err(error) = validate_ipv4_packet(packet, self.info.mtu) {
                if error == PacketError::PacketTooLarge {
                    self.bump_rejection(PacketError::PacketTooLarge);
                } else {
                    self.bump_rejection(error);
                }
                return Err(TryError::Packet(error));
            }
            let mut retries = 0usize;
            let sent = loop {
                let result = {
                    let Some(socket) = self.socket.as_ref() else {
                        return Err(TryError::Packet(PacketError::QueueClosed));
                    };
                    socket.send(packet)
                };
                match result {
                    Err(error)
                        if error.kind() == io::ErrorKind::Interrupted
                            && retries < MAX_INTERRUPT_RETRIES =>
                    {
                        retries += 1;
                    }
                    other => break other,
                }
            };
            match sent {
                Ok(len) => {
                    self.last_write_epoch.store(seen, Ordering::Release);
                    if len != packet.len() {
                        let error =
                            io::Error::new(io::ErrorKind::WriteZero, "short Unix datagram write");
                        return Err(self.record_os_error(NativeOperation::Send, &error));
                    }
                    let mut state = lock(&self.shared.state);
                    state.accepted_frames[self.role] =
                        state.accepted_frames[self.role].saturating_add(1);
                    state.write_events = state.write_events.saturating_add(1);
                    self.shared.ready.notify_all();
                    Ok(())
                }
                Err(error) => {
                    let mapped = self.record_os_error(NativeOperation::Send, &error);
                    if mapped == TryError::WouldBlock {
                        self.last_write_epoch.store(seen, Ordering::Release);
                    }
                    Err(mapped)
                }
            }
        }

        fn wait_ready(&self, timeout: Duration) -> bool {
            let start = Instant::now();
            let mut state = lock(&self.shared.state);
            loop {
                if Self::terminal(&state, self.role).is_some() {
                    return true;
                }
                let read_epoch = self.last_read_epoch.load(Ordering::Acquire);
                if state.write_events > read_epoch {
                    self.last_read_epoch
                        .store(state.write_events, Ordering::Release);
                    return true;
                }
                let write_epoch = self.last_write_epoch.load(Ordering::Acquire);
                if state.read_events > write_epoch {
                    self.last_write_epoch
                        .store(state.read_events, Ordering::Release);
                    return true;
                }
                let elapsed = start.elapsed();
                if elapsed >= timeout {
                    return false;
                }
                let remaining = timeout - elapsed;
                let (guard, timed_out) = wait_timeout(&self.shared.ready, state, remaining);
                state = guard;
                if timed_out {
                    if Self::terminal(&state, self.role).is_some() {
                        return true;
                    }
                    let read_epoch = self.last_read_epoch.load(Ordering::Acquire);
                    if state.write_events > read_epoch {
                        self.last_read_epoch
                            .store(state.write_events, Ordering::Release);
                        return true;
                    }
                    let write_epoch = self.last_write_epoch.load(Ordering::Acquire);
                    if state.read_events > write_epoch {
                        self.last_write_epoch
                            .store(state.read_events, Ordering::Release);
                        return true;
                    }
                    return false;
                }
            }
        }

        fn cancel(&self) {
            let mut state = lock(&self.shared.state);
            state.cancelled = true;
            self.shared.ready.notify_all();
        }

        fn close(&mut self) -> CloseOutcome {
            let mut state = lock(&self.shared.state);
            if state.closed[self.role] {
                return CloseOutcome::AlreadyClosed;
            }
            state.closed[self.role] = true;
            self.socket.take();
            self.shared.ready.notify_all();
            CloseOutcome::Closed
        }

        fn stats(&self) -> NonBlockingStats {
            let state = lock(&self.shared.state);
            NonBlockingStats {
                generation: self.info.generation.get(),
                accepted_frames: state.accepted_frames[self.role],
                read_frames: state.read_frames[self.role],
                would_block_reads: state.would_block_reads[self.role],
                would_block_writes: state.would_block_writes[self.role],
                rejected_oversized: state.rejected_oversized[self.role],
                rejected_invalid: state.rejected_invalid[self.role],
                cancelled: state.cancelled,
                closed: state.closed[self.role] || state.closed[1 - self.role],
                dropped_frames: None,
                queue: None,
                native: Some(state.observation[self.role]),
            }
        }
    }

    impl Drop for UnixDatagramEndpointNB {
        fn drop(&mut self) {
            let _ = self.close();
        }
    }
}

#[cfg(unix)]
pub use native::{unix_datagram_pair, UnixDatagramEndpointNB};

// ---------------------------------------------------------------------------
// Single-owner non-blocking event loop
// ---------------------------------------------------------------------------

/// Which queue limit rejected a downlink push.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QueueLimit {
    Frames,
    Bytes,
}

/// Downlink queue push error; backpressure never drops a frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QueuePushError {
    Backpressure(QueueLimit),
    Closed,
    Cancelled,
    Packet(PacketError),
}

impl From<PacketError> for QueuePushError {
    fn from(error: PacketError) -> Self {
        Self::Packet(error)
    }
}

impl fmt::Display for QueuePushError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{self:?}")
    }
}

impl std::error::Error for QueuePushError {}

/// Uplink queue pop error.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QueuePopError {
    Empty,
    Timeout,
    BufferTooSmall,
    Closed,
    Cancelled,
}

impl fmt::Display for QueuePopError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{self:?}")
    }
}

impl std::error::Error for QueuePopError {}

/// Observation of one loop-owned direction queue and its generation budget.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QueueStats {
    /// Frames queued in this direction.
    pub frames: usize,
    /// Bytes queued in this direction.
    pub bytes: usize,
    /// Bytes queued across both directions of the generation.
    pub combined_bytes: usize,
    pub peak_frames: usize,
    pub peak_bytes: usize,
    pub peak_combined_bytes: usize,
    pub max_frames: usize,
    pub max_bytes: usize,
    pub pushed: u64,
    pub popped: u64,
    pub dropped: u64,
    pub blocked_waiters: usize,
    pub closed: bool,
    pub cancelled: bool,
}

#[derive(Clone, Copy)]
enum QueueDirection {
    Downlink,
    Uplink,
}

struct InstanceBudget {
    frames: usize,
    bytes: usize,
    // Committed bytes/frames reserved by an in-flight device read. They count
    // against the shared instance capacity but are not queued frames yet.
    inflight_frames: usize,
    inflight_bytes: usize,
    peak_frames: usize,
    peak_bytes: usize,
    frame_limit_blocks: u64,
    byte_limit_blocks: u64,
    // Monotonic counter bumped by every shared-capacity release that a blocked
    // producer could act on. It is read inside the same critical section as the
    // capacity decision, so a release that lands after a failed check either
    // moves the epoch before the waiter re-locks the budget or wakes it while it
    // waits: no lost wakeup and no stale notification.
    release_epoch: u64,
}

impl InstanceBudget {
    fn queued_frames(&self) -> usize {
        self.frames.saturating_sub(self.inflight_frames)
    }

    fn queued_bytes(&self) -> usize {
        self.bytes.saturating_sub(self.inflight_bytes)
    }

    fn refresh_peak(&mut self) {
        self.peak_frames = self.peak_frames.max(self.queued_frames());
        self.peak_bytes = self.peak_bytes.max(self.queued_bytes());
    }

    /// Frees shared instance capacity and reports whether anything was freed.
    fn release(&mut self, frames: usize, bytes: usize) -> bool {
        let before_frames = self.frames;
        let before_bytes = self.bytes;
        self.frames = self.frames.saturating_sub(frames);
        self.bytes = self.bytes.saturating_sub(bytes);
        self.frames < before_frames || self.bytes < before_bytes
    }

    /// Marks a shared-capacity change that a blocked producer may act on. The
    /// caller must hold the instance mutex.
    fn note_release(&mut self) {
        self.release_epoch = self.release_epoch.saturating_add(1);
    }
}

struct SharedMetrics {
    instance: Mutex<InstanceBudget>,
    // Wakes every producer blocked on the shared instance budget, in any
    // generation and any direction. Waiters re-read `release_epoch` so a
    // notification that no longer helps cannot make them spin.
    budget_cv: Condvar,
    max_instance_frames: usize,
    max_instance_bytes: usize,
    peak_generation_direction_frames: AtomicUsize,
    peak_generation_bytes: AtomicUsize,
    downlink_pushed: AtomicU64,
    downlink_written: AtomicU64,
    uplink_received: AtomicU64,
    uplink_popped: AtomicU64,
    frames_dropped: AtomicU64,
}

impl SharedMetrics {
    fn new(max_instance_frames: usize, max_instance_bytes: usize) -> Self {
        Self {
            instance: Mutex::new(InstanceBudget {
                frames: 0,
                bytes: 0,
                inflight_frames: 0,
                inflight_bytes: 0,
                peak_frames: 0,
                peak_bytes: 0,
                frame_limit_blocks: 0,
                byte_limit_blocks: 0,
                release_epoch: 0,
            }),
            budget_cv: Condvar::new(),
            max_instance_frames,
            max_instance_bytes,
            peak_generation_direction_frames: AtomicUsize::new(0),
            peak_generation_bytes: AtomicUsize::new(0),
            downlink_pushed: AtomicU64::new(0),
            downlink_written: AtomicU64::new(0),
            uplink_received: AtomicU64::new(0),
            uplink_popped: AtomicU64::new(0),
            frames_dropped: AtomicU64::new(0),
        }
    }

    /// Frees shared instance capacity and wakes every producer blocked on it,
    /// in any generation and any direction. The epoch is bumped while the
    /// instance mutex is held so a waiter that observed the previous epoch
    /// either sees the change or is already waiting when the notify lands.
    fn release_capacity(&self, frames: usize, bytes: usize) {
        let mut budget = lock(&self.instance);
        if budget.release(frames, bytes) {
            budget.note_release();
            self.budget_cv.notify_all();
        }
    }

    /// Same as `release_capacity`, but always wakes: used when the queue state
    /// itself changed (close/cancel) so a waiter must re-evaluate even if no
    /// shared capacity was freed.
    fn release_capacity_and_wake(&self, frames: usize, bytes: usize) {
        let mut budget = lock(&self.instance);
        budget.release(frames, bytes);
        budget.note_release();
        self.budget_cv.notify_all();
    }

    /// Converts an in-flight read reservation into `len` queued bytes. The
    /// reservation is released, so any producer blocked on the shared budget is
    /// woken.
    fn commit_inflight(&self, reservation: usize, len: usize) {
        let mut budget = lock(&self.instance);
        let before_bytes = budget.bytes;
        budget.bytes = budget.bytes.saturating_sub(reservation).saturating_add(len);
        budget.inflight_frames = budget.inflight_frames.saturating_sub(1);
        budget.inflight_bytes = budget.inflight_bytes.saturating_sub(reservation);
        budget.refresh_peak();
        if budget.bytes < before_bytes {
            budget.note_release();
            self.budget_cv.notify_all();
        }
    }

    /// Rolls an in-flight read reservation back when the device read did not
    /// yield a frame. The reserved capacity is returned to the shared budget.
    fn rollback_inflight(&self, reservation: usize) {
        let mut budget = lock(&self.instance);
        let freed = budget.release(1, reservation);
        budget.inflight_frames = budget.inflight_frames.saturating_sub(1);
        budget.inflight_bytes = budget.inflight_bytes.saturating_sub(reservation);
        if freed {
            budget.note_release();
            self.budget_cv.notify_all();
        }
    }

    /// Blocks until the shared budget changes or `timeout` elapses. Returns
    /// immediately when the epoch already moved past `observed_epoch`, so a
    /// release that landed between the failed capacity check and this call is
    /// never lost. The instance guard is dropped before returning, keeping the
    /// lock order at state -> budget.
    fn wait_for_release(&self, observed_epoch: u64, timeout: Duration) {
        let budget = lock(&self.instance);
        if budget.release_epoch != observed_epoch {
            return;
        }
        let _ = wait_timeout(&self.budget_cv, budget, timeout);
    }
}

struct GenQueueState {
    downlink: VecDeque<Vec<u8>>,
    uplink: VecDeque<Vec<u8>>,
    downlink_bytes: usize,
    uplink_bytes: usize,
    max_frames_per_direction: usize,
    max_bytes_combined: usize,
    peak_down_frames: usize,
    peak_up_frames: usize,
    peak_down_bytes: usize,
    peak_up_bytes: usize,
    peak_combined_bytes: usize,
    pushed_down: u64,
    popped_down: u64,
    pushed_up: u64,
    popped_up: u64,
    dropped_down: u64,
    dropped_up: u64,
    down_waiters: usize,
    up_waiters: usize,
    closed: bool,
    cancelled: bool,
}

struct GenQueues {
    generation: u64,
    state: Mutex<GenQueueState>,
    producer_cv: Condvar,
    consumer_cv: Condvar,
    mtu: Mtu,
    mtu_bytes: usize,
    max_frames: usize,
    max_bytes: usize,
    metrics: Arc<SharedMetrics>,
    wake: Arc<LoopShared>,
}

impl GenQueues {
    fn new(
        generation: u64,
        max_frames: usize,
        max_bytes: usize,
        mtu: Mtu,
        metrics: Arc<SharedMetrics>,
        wake: Arc<LoopShared>,
    ) -> Arc<Self> {
        let mtu_bytes = mtu.bytes();
        Arc::new(Self {
            generation,
            state: Mutex::new(GenQueueState {
                downlink: VecDeque::new(),
                uplink: VecDeque::new(),
                downlink_bytes: 0,
                uplink_bytes: 0,
                max_frames_per_direction: max_frames,
                max_bytes_combined: max_bytes,
                peak_down_frames: 0,
                peak_up_frames: 0,
                peak_down_bytes: 0,
                peak_up_bytes: 0,
                peak_combined_bytes: 0,
                pushed_down: 0,
                popped_down: 0,
                pushed_up: 0,
                popped_up: 0,
                dropped_down: 0,
                dropped_up: 0,
                down_waiters: 0,
                up_waiters: 0,
                closed: false,
                cancelled: false,
            }),
            producer_cv: Condvar::new(),
            consumer_cv: Condvar::new(),
            mtu,
            mtu_bytes,
            max_frames,
            max_bytes,
            metrics,
            wake,
        })
    }

    fn combined_bytes(state: &GenQueueState) -> usize {
        state.downlink_bytes.saturating_add(state.uplink_bytes)
    }

    fn validate(&self, packet: &[u8]) -> Result<(), QueuePushError> {
        validate_ipv4_packet(packet, self.mtu).map_err(QueuePushError::Packet)
    }

    fn record_push_metrics(&self, gen_direction_frames: usize, gen_combined_bytes: usize) {
        self.metrics
            .peak_generation_direction_frames
            .fetch_max(gen_direction_frames, Ordering::Relaxed);
        self.metrics
            .peak_generation_bytes
            .fetch_max(gen_combined_bytes, Ordering::Relaxed);
    }

    fn enqueue_downlink_locked(
        &self,
        state: &mut GenQueueState,
        packet: &[u8],
        observed_epoch: &mut u64,
    ) -> Result<(), QueuePushError> {
        if state.cancelled {
            return Err(QueuePushError::Cancelled);
        }
        if state.closed {
            return Err(QueuePushError::Closed);
        }
        let len = packet.len();
        {
            let mut budget = lock(&self.metrics.instance);
            // The release epoch is read inside the same critical section as
            // every capacity decision. A release that lands after this check
            // therefore either moved the epoch before a blocked producer
            // re-locks the budget, or it notifies that producer while it waits.
            *observed_epoch = budget.release_epoch;
            if state.downlink.len() >= state.max_frames_per_direction {
                return Err(QueuePushError::Backpressure(QueueLimit::Frames));
            }
            if Self::combined_bytes(state).saturating_add(len) > state.max_bytes_combined {
                return Err(QueuePushError::Backpressure(QueueLimit::Bytes));
            }
            if budget.frames >= self.metrics.max_instance_frames {
                budget.frame_limit_blocks = budget.frame_limit_blocks.saturating_add(1);
                return Err(QueuePushError::Backpressure(QueueLimit::Frames));
            }
            if budget.bytes.saturating_add(len) > self.metrics.max_instance_bytes {
                budget.byte_limit_blocks = budget.byte_limit_blocks.saturating_add(1);
                return Err(QueuePushError::Backpressure(QueueLimit::Bytes));
            }
            budget.frames = budget.frames.saturating_add(1);
            budget.bytes = budget.bytes.saturating_add(len);
            budget.refresh_peak();
        }
        state.downlink.push_back(packet.to_vec());
        state.downlink_bytes = state.downlink_bytes.saturating_add(len);
        state.pushed_down = state.pushed_down.saturating_add(1);
        state.peak_down_frames = state.peak_down_frames.max(state.downlink.len());
        state.peak_down_bytes = state.peak_down_bytes.max(state.downlink_bytes);
        let combined = Self::combined_bytes(state);
        state.peak_combined_bytes = state.peak_combined_bytes.max(combined);
        self.metrics.downlink_pushed.fetch_add(1, Ordering::Relaxed);
        self.record_push_metrics(state.downlink.len(), combined);
        Ok(())
    }

    fn clear_locked(&self, state: &mut GenQueueState, cancelled: bool) -> (usize, usize) {
        if state.closed || state.cancelled {
            return (0, 0);
        }
        let down_frames = state.downlink.len();
        let up_frames = state.uplink.len();
        let frames = down_frames + up_frames;
        let bytes = Self::combined_bytes(state);
        // Closing or cancelling changes the answer for every blocked producer,
        // even when this generation held no shared capacity at all.
        self.metrics.release_capacity_and_wake(frames, bytes);
        if frames > 0 {
            self.metrics
                .frames_dropped
                .fetch_add(frames as u64, Ordering::Relaxed);
        }
        state.dropped_down = state.dropped_down.saturating_add(down_frames as u64);
        state.dropped_up = state.dropped_up.saturating_add(up_frames as u64);
        state.downlink.clear();
        state.uplink.clear();
        state.downlink_bytes = 0;
        state.uplink_bytes = 0;
        state.closed = true;
        state.cancelled = cancelled;
        (frames, bytes)
    }

    fn close(&self, cancelled: bool) -> (usize, usize) {
        let (frames, bytes) = {
            let mut state = lock(&self.state);
            self.clear_locked(&mut state, cancelled)
        };
        self.producer_cv.notify_all();
        self.consumer_cv.notify_all();
        (frames, bytes)
    }

    fn stats(&self, direction: QueueDirection) -> QueueStats {
        let state = lock(&self.state);
        let combined = Self::combined_bytes(&state);
        match direction {
            QueueDirection::Downlink => QueueStats {
                frames: state.downlink.len(),
                bytes: state.downlink_bytes,
                combined_bytes: combined,
                peak_frames: state.peak_down_frames,
                peak_bytes: state.peak_down_bytes,
                peak_combined_bytes: state.peak_combined_bytes,
                max_frames: self.max_frames,
                max_bytes: self.max_bytes,
                pushed: state.pushed_down,
                popped: state.popped_down,
                dropped: state.dropped_down,
                blocked_waiters: state.down_waiters,
                closed: state.closed,
                cancelled: state.cancelled,
            },
            QueueDirection::Uplink => QueueStats {
                frames: state.uplink.len(),
                bytes: state.uplink_bytes,
                combined_bytes: combined,
                peak_frames: state.peak_up_frames,
                peak_bytes: state.peak_up_bytes,
                peak_combined_bytes: state.peak_combined_bytes,
                max_frames: self.max_frames,
                max_bytes: self.max_bytes,
                pushed: state.pushed_up,
                popped: state.popped_up,
                dropped: state.dropped_up,
                blocked_waiters: state.up_waiters,
                closed: state.closed,
                cancelled: state.cancelled,
            },
        }
    }

    fn pop_uplink_locked(
        &self,
        state: &mut GenQueueState,
        out: &mut [u8],
    ) -> Result<usize, QueuePopError> {
        if state.uplink.is_empty() {
            if state.cancelled {
                return Err(QueuePopError::Cancelled);
            }
            if state.closed {
                return Err(QueuePopError::Closed);
            }
            return Err(QueuePopError::Empty);
        }
        let front_len = state.uplink.front().map(Vec::len).unwrap_or(0);
        if out.len() < front_len {
            return Err(QueuePopError::BufferTooSmall);
        }
        let packet = state.uplink.pop_front().expect("nonempty");
        let len = packet.len();
        state.uplink_bytes = state.uplink_bytes.saturating_sub(len);
        state.popped_up = state.popped_up.saturating_add(1);
        self.metrics.release_capacity(1, len);
        self.metrics.uplink_popped.fetch_add(1, Ordering::Relaxed);
        out[..len].copy_from_slice(&packet);
        self.producer_cv.notify_all();
        Ok(len)
    }
}

/// Bounded per-generation downlink queue handle. Producers call
/// try_push/push_timeout; the running loop drains it into the device.
#[derive(Clone)]
pub struct DownlinkQueue {
    shared: Arc<GenQueues>,
}

impl fmt::Debug for DownlinkQueue {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DownlinkQueue")
            .field("generation", &self.shared.generation)
            .finish()
    }
}

impl DownlinkQueue {
    /// Generation served by this queue handle.
    pub fn generation(&self) -> u64 {
        self.shared.generation
    }

    /// Attempts to enqueue one complete raw IPv4 packet without blocking.
    /// Returns Backpressure with the first limit hit; never drops a frame.
    pub fn try_push(&self, packet: &[u8]) -> Result<(), QueuePushError> {
        self.shared.validate(packet)?;
        let result = {
            let mut state = lock(&self.shared.state);
            let mut observed_epoch = 0u64;
            self.shared
                .enqueue_downlink_locked(&mut state, packet, &mut observed_epoch)
        };
        if result.is_ok() {
            self.shared.wake.notify();
        }
        result
    }

    /// Waits up to timeout for queue space, waking when any generation in any
    /// direction frees shared instance capacity, when this generation's own
    /// queue drains, or when the generation stops/cancels. Returns the first
    /// limit that is still full at the deadline.
    pub fn push_timeout(&self, packet: &[u8], timeout: Duration) -> Result<(), QueuePushError> {
        self.shared.validate(packet)?;
        let start = Instant::now();
        let mut observed_epoch = 0u64;
        let mut state = lock(&self.shared.state);
        loop {
            match self
                .shared
                .enqueue_downlink_locked(&mut state, packet, &mut observed_epoch)
            {
                Ok(()) => {
                    drop(state);
                    self.shared.wake.notify();
                    return Ok(());
                }
                Err(QueuePushError::Backpressure(limit)) => {
                    let elapsed = start.elapsed();
                    if elapsed >= timeout {
                        return Err(QueuePushError::Backpressure(limit));
                    }
                    let remaining = timeout - elapsed;
                    state.down_waiters = state.down_waiters.saturating_add(1);
                    // Every queued frame holds a shared instance reservation,
                    // so any local space release also frees shared capacity.
                    // Waiting on the shared budget therefore covers both this
                    // generation's own limit and the instance-wide limit, for
                    // every generation and every direction: a downlink write,
                    // an uplink pop, a rolled-back read reservation, a cancel
                    // or a retire all wake this producer.
                    //
                    // The state lock is released before taking the budget lock
                    // and the budget guard is dropped before the state lock is
                    // retaken, so the lock order stays state -> budget and the
                    // device callback never runs under the shared budget lock.
                    drop(state);
                    self.shared
                        .metrics
                        .wait_for_release(observed_epoch, remaining);
                    state = lock(&self.shared.state);
                    state.down_waiters = state.down_waiters.saturating_sub(1);
                }
                Err(error) => return Err(error),
            }
        }
    }

    /// Queue observation for diagnostics.
    pub fn stats(&self) -> QueueStats {
        self.shared.stats(QueueDirection::Downlink)
    }
}

/// Bounded per-generation uplink queue handle filled by the running loop from
/// the device receive path and consumed by the owner/host test.
#[derive(Clone)]
pub struct UplinkQueue {
    shared: Arc<GenQueues>,
}

impl fmt::Debug for UplinkQueue {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("UplinkQueue")
            .field("generation", &self.shared.generation)
            .finish()
    }
}

impl UplinkQueue {
    /// Generation served by this queue handle.
    pub fn generation(&self) -> u64 {
        self.shared.generation
    }

    /// Pops one packet without blocking.
    pub fn try_pop(&self, out: &mut [u8]) -> Result<usize, QueuePopError> {
        let mut state = lock(&self.shared.state);
        self.shared.pop_uplink_locked(&mut state, out)
    }

    /// Waits up to timeout for an uplink packet.
    pub fn pop_timeout(&self, out: &mut [u8], timeout: Duration) -> Result<usize, QueuePopError> {
        let start = Instant::now();
        let mut state = lock(&self.shared.state);
        loop {
            match self.shared.pop_uplink_locked(&mut state, out) {
                Err(QueuePopError::Empty) => {
                    let elapsed = start.elapsed();
                    if elapsed >= timeout {
                        return Err(QueuePopError::Timeout);
                    }
                    let remaining = timeout - elapsed;
                    state.up_waiters = state.up_waiters.saturating_add(1);
                    let (guard, _) = self
                        .shared
                        .consumer_cv
                        .wait_timeout(state, remaining)
                        .unwrap_or_else(|poison| poison.into_inner());
                    state = guard;
                    state.up_waiters = state.up_waiters.saturating_sub(1);
                }
                other => return other,
            }
        }
    }

    /// Queue observation for diagnostics.
    pub fn stats(&self) -> QueueStats {
        self.shared.stats(QueueDirection::Uplink)
    }
}

/// Timer identifier unique within one loop instance.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TimerId(u64);

impl TimerId {
    pub fn get(self) -> u64 {
        self.0
    }
}

/// Loop-level timer callback. Runs on the loop thread after a batch of at most
/// 32 frames per direction has moved, so timers and control are serviced
/// between bounded batches under sustained load.
pub type TimerCallback = Box<dyn FnMut(&TimerContext<'_>) + Send + 'static>;

/// Timer registration spec.
pub struct TimerSpec {
    pub first_after: Duration,
    pub interval: Option<Duration>,
    pub callback: TimerCallback,
}

impl TimerSpec {
    /// One-shot timer firing after delay.
    pub fn once(
        delay: Duration,
        mut callback: impl FnMut(&TimerContext<'_>) + Send + 'static,
    ) -> Self {
        Self {
            first_after: delay,
            interval: None,
            callback: Box::new(move |ctx| callback(ctx)),
        }
    }

    /// Periodic timer firing every interval, first after one interval.
    pub fn periodic(
        interval: Duration,
        mut callback: impl FnMut(&TimerContext<'_>) + Send + 'static,
    ) -> Self {
        Self {
            first_after: interval,
            interval: Some(interval),
            callback: Box::new(move |ctx| callback(ctx)),
        }
    }
}

/// Context passed to a timer callback. Exposes the generation downlink queue
/// handles so a bridge/control task can produce replies from the loop itself.
pub struct TimerContext<'a> {
    pub timer_id: TimerId,
    pub ticks: u64,
    pub now: Instant,
    queues: &'a [(u64, DownlinkQueue)],
}

impl TimerContext<'_> {
    /// Current generation identifiers attached to the loop.
    pub fn generations(&self) -> Vec<u64> {
        self.queues
            .iter()
            .map(|(generation, _)| *generation)
            .collect()
    }

    /// Cloneable downlink queue handle for one generation.
    pub fn downlink(&self, generation: u64) -> Option<DownlinkQueue> {
        self.queues
            .iter()
            .find(|(candidate, _)| *candidate == generation)
            .map(|(_, queue)| queue.clone())
    }
}

struct TimerEntry {
    id: TimerId,
    next_at: Instant,
    interval: Option<Duration>,
    callback: TimerCallback,
    ticks: u64,
}

/// Configuration of a single-owner non-blocking loop. Defaults are the
/// card-06 budgets: 128 frames per direction per generation, 512 KiB combined
/// bytes per generation, 32 frames per direction per round, two coexisting
/// generations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LoopConfig {
    pub max_frames_per_direction: usize,
    pub max_bytes_per_generation: usize,
    /// Instance-wide queued frame cap shared by every generation in the loop.
    pub max_instance_frames: usize,
    /// Instance-wide queued byte cap shared by every generation in the loop.
    pub max_instance_bytes: usize,
    pub max_frames_per_round_per_direction: usize,
    pub max_generations: usize,
    pub max_commands_per_round: usize,
    pub max_timers_per_round: usize,
    pub idle_wait: Duration,
}

impl Default for LoopConfig {
    fn default() -> Self {
        Self {
            max_frames_per_direction: MAX_FRAMES_PER_DIRECTION,
            max_bytes_per_generation: MAX_BYTES_PER_GENERATION,
            max_instance_frames: MAX_COEXISTING_GENERATIONS * 2 * MAX_FRAMES_PER_DIRECTION,
            max_instance_bytes: MAX_COEXISTING_GENERATIONS * MAX_BYTES_PER_GENERATION,
            max_frames_per_round_per_direction: MAX_FRAMES_PER_ROUND,
            max_generations: MAX_COEXISTING_GENERATIONS,
            max_commands_per_round: 16,
            max_timers_per_round: 16,
            idle_wait: Duration::from_micros(200),
        }
    }
}

impl LoopConfig {
    fn validate(&self) -> Result<(), LoopError> {
        if self.max_frames_per_direction == 0
            || self.max_bytes_per_generation == 0
            || self.max_instance_frames == 0
            || self.max_instance_bytes == 0
            || self.max_frames_per_round_per_direction == 0
            || self.max_frames_per_round_per_direction > MAX_FRAMES_PER_ROUND
            || self.max_generations == 0
            || self.max_generations > MAX_COEXISTING_GENERATIONS
            || self.max_commands_per_round == 0
            || self.max_timers_per_round == 0
            || self.idle_wait.is_zero()
        {
            return Err(LoopError::InvalidConfig);
        }
        Ok(())
    }
}

/// Loop control / attach / timer error.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LoopError {
    InvalidConfig,
    InvalidTimer,
    DuplicateGeneration(u64),
    StaleGeneration(u64),
    GenerationLimit { limit: usize },
    UnknownGeneration(u64),
    UnknownTimer(TimerId),
    Stopped,
    ControlTimeout,
}

impl fmt::Display for LoopError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{self:?}")
    }
}

impl std::error::Error for LoopError {}

/// Handles returned by a successful attach: the generation plus its two
/// bounded queue endpoints.
#[derive(Clone)]
pub struct AttachedGeneration {
    pub generation: u64,
    pub downlink: DownlinkQueue,
    pub uplink: UplinkQueue,
}

impl fmt::Debug for AttachedGeneration {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AttachedGeneration")
            .field("generation", &self.generation)
            .finish()
    }
}

/// Result of cancelling one generation in the loop.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CancelOutcome {
    pub generation: u64,
    /// Whether an active generation was retired by this call. False for an
    /// already-retired generation (idempotent late cancel).
    pub retired: bool,
    pub dropped_frames: usize,
    pub dropped_bytes: usize,
    pub latency: Duration,
}

/// Final or live loop metrics. All fields are measured by the loop/queues;
/// queue peaks are recorded by the queue operations themselves.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoopStats {
    pub rounds: u64,
    pub active_generations: usize,
    pub endpoint_handles: usize,
    pub queue_handles: usize,
    pub tasks: usize,
    pub peak_generations: usize,
    pub peak_endpoint_handles: usize,
    pub peak_queue_handles: usize,
    pub peak_tasks: usize,
    pub endpoint_handles_created: u64,
    pub endpoint_handles_released: u64,
    pub queue_handles_created: u64,
    pub queue_handles_released: u64,
    pub timers_registered: u64,
    pub timers_removed: u64,
    pub queued_frames: usize,
    pub queued_bytes: usize,
    pub peak_queued_frames: usize,
    pub peak_queued_bytes: usize,
    pub peak_frames_per_generation_direction: usize,
    pub peak_bytes_per_generation: usize,
    pub max_instance_frames: usize,
    pub max_instance_bytes: usize,
    pub instance_frame_limit_blocks: u64,
    pub instance_byte_limit_blocks: u64,
    pub downlink_pushed: u64,
    pub downlink_written: u64,
    pub uplink_received: u64,
    pub uplink_popped: u64,
    pub frames_dropped: u64,
    pub device_would_block_writes: u64,
    pub device_would_block_reads: u64,
    pub writes_per_round_max: usize,
    pub reads_per_round_max: usize,
    pub generations_attached: u64,
    pub generations_retired: u64,
    pub generations_cancelled: u64,
    pub generations_closed: u64,
    pub generations_failed: u64,
    pub rejected_attaches: u64,
    pub commands_processed: u64,
    pub timers_fired: u64,
    pub max_timer_latency: Duration,
    pub cancel_commands: u64,
    pub max_cancel_latency: Duration,
    pub max_stop_latency: Duration,
    pub native_errors: u64,
    pub last_native_error: Option<NativeError>,
    pub stop_requested: bool,
}

impl Default for LoopStats {
    fn default() -> Self {
        Self {
            rounds: 0,
            active_generations: 0,
            endpoint_handles: 0,
            queue_handles: 0,
            tasks: 0,
            peak_generations: 0,
            peak_endpoint_handles: 0,
            peak_queue_handles: 0,
            peak_tasks: 0,
            endpoint_handles_created: 0,
            endpoint_handles_released: 0,
            queue_handles_created: 0,
            queue_handles_released: 0,
            timers_registered: 0,
            timers_removed: 0,
            queued_frames: 0,
            queued_bytes: 0,
            peak_queued_frames: 0,
            peak_queued_bytes: 0,
            peak_frames_per_generation_direction: 0,
            peak_bytes_per_generation: 0,
            max_instance_frames: 0,
            max_instance_bytes: 0,
            instance_frame_limit_blocks: 0,
            instance_byte_limit_blocks: 0,
            downlink_pushed: 0,
            downlink_written: 0,
            uplink_received: 0,
            uplink_popped: 0,
            frames_dropped: 0,
            device_would_block_writes: 0,
            device_would_block_reads: 0,
            writes_per_round_max: 0,
            reads_per_round_max: 0,
            generations_attached: 0,
            generations_retired: 0,
            generations_cancelled: 0,
            generations_closed: 0,
            generations_failed: 0,
            rejected_attaches: 0,
            commands_processed: 0,
            timers_fired: 0,
            max_timer_latency: Duration::ZERO,
            cancel_commands: 0,
            max_cancel_latency: Duration::ZERO,
            max_stop_latency: Duration::ZERO,
            native_errors: 0,
            last_native_error: None,
            stop_requested: false,
        }
    }
}

enum LoopCommand {
    Attach {
        endpoint: Box<dyn NonBlockingPacketDevice>,
        reply: SyncSender<Result<AttachedGeneration, LoopError>>,
    },
    Cancel {
        generation: u64,
        issued_at: Instant,
        reply: SyncSender<Result<CancelOutcome, LoopError>>,
    },
    Stop {
        issued_at: Instant,
    },
    AddTimer {
        spec: TimerSpec,
        reply: SyncSender<Result<TimerId, LoopError>>,
    },
    RemoveTimer {
        id: TimerId,
        reply: SyncSender<Result<(), LoopError>>,
    },
}

struct CommandQueue {
    pending: VecDeque<LoopCommand>,
    stop_requested: bool,
    stopped: bool,
}

struct LoopShared {
    commands: Mutex<CommandQueue>,
    cv: Condvar,
}

impl LoopShared {
    fn notify(&self) {
        let _guard = lock(&self.commands);
        self.cv.notify_all();
    }
}

/// Cloneable control handle for a running loop. Control requests are queued
/// to the single owner thread and acknowledged; stop is fire-and-forget and
/// wakes idle waits and blocked queue producers/consumers.
#[derive(Clone)]
pub struct LoopControl {
    shared: Arc<LoopShared>,
}

impl LoopControl {
    fn request<T>(
        &self,
        build: impl FnOnce(SyncSender<Result<T, LoopError>>) -> LoopCommand,
    ) -> Result<T, LoopError> {
        let (sender, receiver) = mpsc::sync_channel(1);
        {
            let mut queue = lock(&self.shared.commands);
            if queue.stopped {
                return Err(LoopError::Stopped);
            }
            queue.pending.push_back(build(sender));
            self.shared.cv.notify_all();
        }
        match receiver.recv_timeout(CONTROL_TIMEOUT) {
            Ok(result) => result,
            Err(mpsc::RecvTimeoutError::Timeout) => Err(LoopError::ControlTimeout),
            Err(mpsc::RecvTimeoutError::Disconnected) => Err(LoopError::Stopped),
        }
    }

    /// Attaches a device endpoint to the running loop and returns its bounded
    /// downlink/uplink queue handles. Fails cleanly without leaking handles if
    /// the generation is duplicate, stale, over capacity or the loop is
    /// stopping.
    pub fn attach(
        &self,
        endpoint: Box<dyn NonBlockingPacketDevice>,
    ) -> Result<AttachedGeneration, LoopError> {
        self.request(|reply| LoopCommand::Attach { endpoint, reply })
    }

    /// Cancels and retires one generation; wakes its blocked producers and
    /// consumers. Idempotent for an already-retired generation.
    pub fn cancel_generation(&self, generation: u64) -> Result<CancelOutcome, LoopError> {
        self.request(|reply| LoopCommand::Cancel {
            generation,
            issued_at: Instant::now(),
            reply,
        })
    }

    /// Registers a one-shot or periodic timer executed on the loop thread.
    pub fn add_timer(&self, spec: TimerSpec) -> Result<TimerId, LoopError> {
        self.request(|reply| LoopCommand::AddTimer { spec, reply })
    }

    /// Removes a timer.
    pub fn remove_timer(&self, id: TimerId) -> Result<(), LoopError> {
        self.request(|reply| LoopCommand::RemoveTimer { id, reply })
    }

    /// Requests the loop to stop, release all handles/queues/timers and wake
    /// blocked producers/consumers.
    pub fn stop(&self) {
        let mut queue = lock(&self.shared.commands);
        if queue.stopped || queue.stop_requested {
            return;
        }
        queue.stop_requested = true;
        queue.pending.push_back(LoopCommand::Stop {
            issued_at: Instant::now(),
        });
        self.shared.cv.notify_all();
    }

    /// Waits until the loop has completed stop cleanup.
    pub fn wait_stopped(&self, timeout: Duration) -> bool {
        let start = Instant::now();
        let mut queue = lock(&self.shared.commands);
        loop {
            if queue.stopped {
                return true;
            }
            let elapsed = start.elapsed();
            if elapsed >= timeout {
                return false;
            }
            let remaining = timeout - elapsed;
            let (guard, _) = wait_timeout(&self.shared.cv, queue, remaining);
            queue = guard;
        }
    }

    /// Requests stop and waits for final cleanup.
    pub fn stop_and_wait(&self, timeout: Duration) -> bool {
        self.stop();
        self.wait_stopped(timeout)
    }
}

enum PumpStep {
    Progress,
    Idle,
    Retired,
}

enum RetireReason {
    Cancelled,
    PeerClosed,
    Stopped,
    Failed,
}

struct LoopGeneration {
    generation: u64,
    endpoint: Box<dyn NonBlockingPacketDevice>,
    queues: Arc<GenQueues>,
    scratch: Vec<u8>,
}

/// Single-owner non-blocking event loop. It owns one endpoint plus a bounded
/// downlink and uplink queue per generation, polls endpoints without blocking,
/// moves at most max_frames_per_round_per_direction frames per direction per
/// round and then services timers, control commands and cancellations. Run it
/// on one thread via run and drive attach/cancel/timers/stop through
/// LoopControl from any thread.
pub struct ControlledLoop {
    config: LoopConfig,
    shared: Arc<LoopShared>,
    metrics: Arc<SharedMetrics>,
    generations: Vec<LoopGeneration>,
    timers: Vec<TimerEntry>,
    next_timer_id: u64,
    highest_attached: u64,
    stats: LoopStats,
    stopping: bool,
    stop_issued_at: Option<Instant>,
    rr_cursor: usize,
}

impl ControlledLoop {
    /// Validates the configuration and creates an idle loop.
    pub fn new(config: LoopConfig) -> Result<Self, LoopError> {
        config.validate()?;
        Ok(Self {
            config,
            shared: Arc::new(LoopShared {
                commands: Mutex::new(CommandQueue {
                    pending: VecDeque::new(),
                    stop_requested: false,
                    stopped: false,
                }),
                cv: Condvar::new(),
            }),
            metrics: Arc::new(SharedMetrics::new(
                config.max_instance_frames,
                config.max_instance_bytes,
            )),
            generations: Vec::new(),
            timers: Vec::new(),
            next_timer_id: 0,
            highest_attached: 0,
            stats: LoopStats::default(),
            stopping: false,
            stop_issued_at: None,
            rr_cursor: 0,
        })
    }

    /// Creates a loop with the default card-06 configuration.
    pub fn with_default_config() -> Self {
        Self::new(LoopConfig::default()).expect("default loop config is valid")
    }

    /// Cloneable control handle; keep it before moving the loop to a thread.
    pub fn control(&self) -> LoopControl {
        LoopControl {
            shared: Arc::clone(&self.shared),
        }
    }

    fn process_commands(&mut self) -> usize {
        let mut processed = 0usize;
        while processed < self.config.max_commands_per_round {
            let command = {
                let mut queue = lock(&self.shared.commands);
                queue.pending.pop_front()
            };
            let Some(command) = command else {
                break;
            };
            processed += 1;
            self.stats.commands_processed = self.stats.commands_processed.saturating_add(1);
            match command {
                LoopCommand::Attach { endpoint, reply } => {
                    let result = self.try_attach(endpoint);
                    if result.is_err() {
                        self.stats.rejected_attaches =
                            self.stats.rejected_attaches.saturating_add(1);
                    }
                    let _ = reply.send(result);
                }
                LoopCommand::Cancel {
                    generation,
                    issued_at,
                    reply,
                } => {
                    let result = self.cancel_generation_internal(generation, issued_at);
                    let _ = reply.send(result);
                }
                LoopCommand::Stop { issued_at } => {
                    self.stopping = true;
                    if self.stop_issued_at.is_none() {
                        self.stop_issued_at = Some(issued_at);
                    }
                    break;
                }
                LoopCommand::AddTimer { spec, reply } => {
                    let result = self.add_timer_internal(spec);
                    let _ = reply.send(result);
                }
                LoopCommand::RemoveTimer { id, reply } => {
                    let result = self.remove_timer_internal(id);
                    let _ = reply.send(result);
                }
            }
        }
        processed
    }

    fn try_attach(
        &mut self,
        endpoint: Box<dyn NonBlockingPacketDevice>,
    ) -> Result<AttachedGeneration, LoopError> {
        if self.stopping {
            return Err(LoopError::Stopped);
        }
        let info = endpoint.info();
        let generation = info.generation.get();
        if self
            .generations
            .iter()
            .any(|entry| entry.generation == generation)
        {
            return Err(LoopError::DuplicateGeneration(generation));
        }
        if generation <= self.highest_attached {
            return Err(LoopError::StaleGeneration(generation));
        }
        if self.generations.len() >= self.config.max_generations {
            return Err(LoopError::GenerationLimit {
                limit: self.config.max_generations,
            });
        }
        let queues = GenQueues::new(
            generation,
            self.config.max_frames_per_direction,
            self.config.max_bytes_per_generation,
            info.mtu,
            Arc::clone(&self.metrics),
            Arc::clone(&self.shared),
        );
        let downlink = DownlinkQueue {
            shared: Arc::clone(&queues),
        };
        let uplink = UplinkQueue {
            shared: Arc::clone(&queues),
        };
        let scratch = vec![0u8; info.mtu.bytes() + 1];
        self.highest_attached = generation;
        self.generations.push(LoopGeneration {
            generation,
            endpoint,
            queues,
            scratch,
        });
        self.stats.generations_attached = self.stats.generations_attached.saturating_add(1);
        self.stats.active_generations = self.generations.len();
        self.stats.endpoint_handles = self.generations.len();
        self.stats.endpoint_handles_created = self.stats.endpoint_handles_created.saturating_add(1);
        self.stats.peak_endpoint_handles = self
            .stats
            .peak_endpoint_handles
            .max(self.stats.endpoint_handles);
        self.stats.peak_generations = self
            .stats
            .peak_generations
            .max(self.stats.active_generations);
        self.stats.queue_handles = self.stats.queue_handles.saturating_add(2);
        self.stats.queue_handles_created = self.stats.queue_handles_created.saturating_add(2);
        self.stats.peak_queue_handles = self.stats.peak_queue_handles.max(self.stats.queue_handles);
        Ok(AttachedGeneration {
            generation,
            downlink,
            uplink,
        })
    }

    fn retire_generation(&mut self, index: usize, reason: RetireReason) -> (usize, usize) {
        if index >= self.generations.len() {
            return (0, 0);
        }
        let mut generation = self.generations.remove(index);
        let cancelled = matches!(reason, RetireReason::Cancelled);
        if cancelled {
            generation.endpoint.cancel();
        }
        let (dropped_frames, dropped_bytes) = generation.queues.close(cancelled);
        let _ = generation.endpoint.close();
        drop(generation);
        self.stats.active_generations = self.generations.len();
        self.stats.endpoint_handles = self.generations.len();
        self.stats.endpoint_handles_released =
            self.stats.endpoint_handles_released.saturating_add(1);
        self.stats.queue_handles = self.stats.queue_handles.saturating_sub(2);
        self.stats.queue_handles_released = self.stats.queue_handles_released.saturating_add(2);
        self.stats.generations_retired = self.stats.generations_retired.saturating_add(1);
        match reason {
            RetireReason::Cancelled => {
                self.stats.generations_cancelled =
                    self.stats.generations_cancelled.saturating_add(1);
            }
            RetireReason::PeerClosed => {
                self.stats.generations_closed = self.stats.generations_closed.saturating_add(1);
            }
            RetireReason::Failed => {
                self.stats.generations_failed = self.stats.generations_failed.saturating_add(1);
            }
            RetireReason::Stopped => {}
        }
        if self.generations.is_empty() {
            self.rr_cursor = 0;
        } else {
            self.rr_cursor %= self.generations.len();
        }
        (dropped_frames, dropped_bytes)
    }

    fn cancel_generation_internal(
        &mut self,
        generation: u64,
        issued_at: Instant,
    ) -> Result<CancelOutcome, LoopError> {
        let Some(index) = self
            .generations
            .iter()
            .position(|entry| entry.generation == generation)
        else {
            if generation <= self.highest_attached {
                self.stats.cancel_commands = self.stats.cancel_commands.saturating_add(1);
                let latency = issued_at.elapsed();
                self.stats.max_cancel_latency = self.stats.max_cancel_latency.max(latency);
                return Ok(CancelOutcome {
                    generation,
                    retired: false,
                    dropped_frames: 0,
                    dropped_bytes: 0,
                    latency,
                });
            }
            return Err(LoopError::UnknownGeneration(generation));
        };
        let (dropped_frames, dropped_bytes) =
            self.retire_generation(index, RetireReason::Cancelled);
        let latency = issued_at.elapsed();
        self.stats.cancel_commands = self.stats.cancel_commands.saturating_add(1);
        self.stats.max_cancel_latency = self.stats.max_cancel_latency.max(latency);
        Ok(CancelOutcome {
            generation,
            retired: true,
            dropped_frames,
            dropped_bytes,
            latency,
        })
    }

    fn add_timer_internal(&mut self, spec: TimerSpec) -> Result<TimerId, LoopError> {
        if matches!(spec.interval, Some(interval) if interval.is_zero()) {
            return Err(LoopError::InvalidTimer);
        }
        self.next_timer_id = self
            .next_timer_id
            .checked_add(1)
            .ok_or(LoopError::InvalidTimer)?;
        let id = TimerId(self.next_timer_id);
        let now = Instant::now();
        let next_at = now.checked_add(spec.first_after).unwrap_or(now);
        self.timers.push(TimerEntry {
            id,
            next_at,
            interval: spec.interval,
            callback: spec.callback,
            ticks: 0,
        });
        self.stats.tasks = self.timers.len();
        self.stats.peak_tasks = self.stats.peak_tasks.max(self.stats.tasks);
        self.stats.timers_registered = self.stats.timers_registered.saturating_add(1);
        Ok(id)
    }

    fn remove_timer_internal(&mut self, id: TimerId) -> Result<(), LoopError> {
        let Some(index) = self.timers.iter().position(|entry| entry.id == id) else {
            return Err(LoopError::UnknownTimer(id));
        };
        self.timers.remove(index);
        self.stats.tasks = self.timers.len();
        self.stats.timers_removed = self.stats.timers_removed.saturating_add(1);
        Ok(())
    }

    fn fire_due_timers(&mut self, now: Instant) -> usize {
        let mut due: Vec<(Instant, TimerId)> = self
            .timers
            .iter()
            .filter(|entry| entry.next_at <= now)
            .map(|entry| (entry.next_at, entry.id))
            .collect();
        due.sort();
        let due: Vec<TimerId> = due
            .into_iter()
            .take(self.config.max_timers_per_round)
            .map(|(_, id)| id)
            .collect();
        let mut fired = 0usize;
        for id in due {
            let Some(index) = self.timers.iter().position(|entry| entry.id == id) else {
                continue;
            };
            let scheduled = self.timers[index].next_at;
            let ticks = self.timers[index].ticks.saturating_add(1);
            let queues: Vec<(u64, DownlinkQueue)> = self
                .generations
                .iter()
                .map(|entry| {
                    (
                        entry.generation,
                        DownlinkQueue {
                            shared: Arc::clone(&entry.queues),
                        },
                    )
                })
                .collect();
            let started = Instant::now();
            let context = TimerContext {
                timer_id: id,
                ticks,
                now: started,
                queues: &queues,
            };
            {
                let entry = &mut self.timers[index];
                (entry.callback)(&context);
            }
            let finished = Instant::now();
            let entry = &mut self.timers[index];
            entry.ticks = ticks;
            if let Some(interval) = entry.interval {
                entry.next_at = finished.checked_add(interval).unwrap_or(finished);
            } else {
                self.timers.remove(index);
                self.stats.timers_removed = self.stats.timers_removed.saturating_add(1);
            }
            self.stats.tasks = self.timers.len();
            self.stats.timers_fired = self.stats.timers_fired.saturating_add(1);
            let latency = finished.saturating_duration_since(scheduled);
            self.stats.max_timer_latency = self.stats.max_timer_latency.max(latency);
            fired += 1;
        }
        fired
    }

    fn try_pump_downlink_at(&mut self, index: usize) -> PumpStep {
        let outcome: Result<Option<usize>, TryError> = {
            let LoopGeneration {
                endpoint, queues, ..
            } = &mut self.generations[index];
            let mut state = lock(&queues.state);
            if state.cancelled {
                Err(TryError::Packet(PacketError::Cancelled))
            } else if state.closed {
                Err(TryError::Packet(PacketError::QueueClosed))
            } else if let Some(packet) = state.downlink.front() {
                // A pending write keeps its shared instance reservation for as
                // long as the write is undecided. A failed write leaves the frame
                // queued and its reservation untouched, so no other generation can
                // enqueue into capacity that this pending write still owns. The
                // shared budget lock is never held while the device runs, so a
                // device callback may re-enter another generation's queue.
                match endpoint.try_write(packet) {
                    Ok(()) => {
                        let removed = state.downlink.pop_front().expect("front exists");
                        let len = removed.len();
                        state.downlink_bytes = state.downlink_bytes.saturating_sub(len);
                        state.popped_down = state.popped_down.saturating_add(1);
                        queues
                            .metrics
                            .downlink_written
                            .fetch_add(1, Ordering::Relaxed);
                        queues.metrics.release_capacity(1, len);
                        queues.producer_cv.notify_all();
                        Ok(Some(len))
                    }
                    Err(error) => Err(error),
                }
            } else {
                Ok(None)
            }
        };
        match outcome {
            Ok(Some(_)) => PumpStep::Progress,
            Ok(None) => PumpStep::Idle,
            Err(TryError::WouldBlock) => {
                self.stats.device_would_block_writes =
                    self.stats.device_would_block_writes.saturating_add(1);
                PumpStep::Idle
            }
            Err(TryError::Packet(PacketError::QueueClosed)) => {
                self.retire_generation(index, RetireReason::PeerClosed);
                PumpStep::Retired
            }
            Err(TryError::Packet(PacketError::Cancelled)) => {
                self.retire_generation(index, RetireReason::Cancelled);
                PumpStep::Retired
            }
            Err(TryError::Native(error)) => {
                self.stats.native_errors = self.stats.native_errors.saturating_add(1);
                self.stats.last_native_error = Some(error);
                self.retire_generation(index, RetireReason::Failed);
                PumpStep::Retired
            }
            Err(TryError::Packet(_)) => {
                self.retire_generation(index, RetireReason::Failed);
                PumpStep::Retired
            }
        }
    }

    fn try_pump_uplink_at(&mut self, index: usize) -> PumpStep {
        let outcome: Result<Option<usize>, TryError> = {
            let LoopGeneration {
                endpoint,
                queues,
                scratch,
                ..
            } = &mut self.generations[index];
            let mut state = lock(&queues.state);
            if state.cancelled {
                Err(TryError::Packet(PacketError::Cancelled))
            } else if state.closed {
                Err(TryError::Packet(PacketError::QueueClosed))
            } else if state.uplink.len() >= state.max_frames_per_direction
                || GenQueues::combined_bytes(&state).saturating_add(queues.mtu_bytes)
                    > state.max_bytes_combined
            {
                Ok(None)
            } else {
                let reservation = queues.mtu_bytes;
                let reserved = {
                    let mut budget = lock(&queues.metrics.instance);
                    if budget.frames >= queues.metrics.max_instance_frames
                        || budget.bytes.saturating_add(reservation)
                            > queues.metrics.max_instance_bytes
                    {
                        false
                    } else {
                        budget.frames = budget.frames.saturating_add(1);
                        budget.bytes = budget.bytes.saturating_add(reservation);
                        budget.inflight_frames = budget.inflight_frames.saturating_add(1);
                        budget.inflight_bytes = budget.inflight_bytes.saturating_add(reservation);
                        true
                    }
                };
                if !reserved {
                    Ok(None)
                } else {
                    match endpoint.try_read(scratch) {
                        Ok(len) => {
                            let len = len.min(scratch.len());
                            queues.metrics.commit_inflight(reservation, len);
                            state.uplink.push_back(scratch[..len].to_vec());
                            state.uplink_bytes = state.uplink_bytes.saturating_add(len);
                            state.pushed_up = state.pushed_up.saturating_add(1);
                            state.peak_up_frames = state.peak_up_frames.max(state.uplink.len());
                            state.peak_up_bytes = state.peak_up_bytes.max(state.uplink_bytes);
                            let combined = GenQueues::combined_bytes(&state);
                            state.peak_combined_bytes = state.peak_combined_bytes.max(combined);
                            queues
                                .metrics
                                .uplink_received
                                .fetch_add(1, Ordering::Relaxed);
                            queues.record_push_metrics(state.uplink.len(), combined);
                            queues.consumer_cv.notify_all();
                            Ok(Some(len))
                        }
                        Err(error) => {
                            // The read reservation is returned to the shared
                            // budget and every producer blocked on it is woken,
                            // including producers of other generations.
                            queues.metrics.rollback_inflight(reservation);
                            Err(error)
                        }
                    }
                }
            }
        };
        match outcome {
            Ok(Some(_)) => PumpStep::Progress,
            Ok(None) => PumpStep::Idle,
            Err(TryError::WouldBlock) => {
                self.stats.device_would_block_reads =
                    self.stats.device_would_block_reads.saturating_add(1);
                PumpStep::Idle
            }
            Err(TryError::Packet(PacketError::QueueClosed)) => {
                self.retire_generation(index, RetireReason::PeerClosed);
                PumpStep::Retired
            }
            Err(TryError::Packet(PacketError::Cancelled)) => {
                self.retire_generation(index, RetireReason::Cancelled);
                PumpStep::Retired
            }
            Err(TryError::Native(error)) => {
                self.stats.native_errors = self.stats.native_errors.saturating_add(1);
                self.stats.last_native_error = Some(error);
                self.retire_generation(index, RetireReason::Failed);
                PumpStep::Retired
            }
            Err(TryError::Packet(_)) => {
                self.retire_generation(index, RetireReason::Failed);
                PumpStep::Retired
            }
        }
    }

    fn pump_data(&mut self) -> (usize, usize) {
        let max = self.config.max_frames_per_round_per_direction;
        let mut writes = 0usize;
        let mut reads = 0usize;
        while (writes < max || reads < max) && !self.generations.is_empty() {
            let mut progressed = false;
            let count = self.generations.len();
            for step in 0..count {
                if self.generations.is_empty() {
                    break;
                }
                let index = (self.rr_cursor + step) % self.generations.len();
                if writes < max {
                    match self.try_pump_downlink_at(index) {
                        PumpStep::Progress => {
                            writes += 1;
                            progressed = true;
                        }
                        PumpStep::Retired => {
                            progressed = true;
                        }
                        PumpStep::Idle => {}
                    }
                }
                if reads < max && !self.generations.is_empty() {
                    let index = if index < self.generations.len() {
                        index
                    } else {
                        index % self.generations.len()
                    };
                    match self.try_pump_uplink_at(index) {
                        PumpStep::Progress => {
                            reads += 1;
                            progressed = true;
                        }
                        PumpStep::Retired => {
                            progressed = true;
                        }
                        PumpStep::Idle => {}
                    }
                }
                if writes >= max && reads >= max {
                    break;
                }
            }
            if self.generations.is_empty() {
                break;
            }
            self.rr_cursor = (self.rr_cursor + 1) % self.generations.len();
            if !progressed {
                break;
            }
        }
        if self.generations.is_empty() {
            self.rr_cursor = 0;
        }
        self.stats.writes_per_round_max = self.stats.writes_per_round_max.max(writes);
        self.stats.reads_per_round_max = self.stats.reads_per_round_max.max(reads);
        (writes, reads)
    }

    fn wait_idle(&self, now: Instant) {
        let queue = lock(&self.shared.commands);
        if queue.stopped || queue.stop_requested || !queue.pending.is_empty() {
            return;
        }
        let mut wait = self.config.idle_wait;
        for timer in &self.timers {
            let due = timer.next_at.saturating_duration_since(now);
            if due < wait {
                wait = due;
            }
        }
        if wait.is_zero() {
            return;
        }
        let _ = self.shared.cv.wait_timeout(queue, wait);
    }

    /// Runs the single-owner loop on this thread until a stop request is
    /// processed, then releases every endpoint, queue and timer and returns
    /// measured final statistics.
    pub fn run(mut self) -> LoopStats {
        loop {
            let _ = self.process_commands();
            if self.stopping {
                break;
            }
            let now = Instant::now();
            let timers_before = self.fire_due_timers(now);
            let _ = self.process_commands();
            if self.stopping {
                break;
            }
            let (writes, reads) = self.pump_data();
            self.stats.rounds = self.stats.rounds.saturating_add(1);
            let after = Instant::now();
            let timers_after = self.fire_due_timers(after);
            let commands_after = self.process_commands();
            if self.stopping {
                break;
            }
            if writes == 0
                && reads == 0
                && timers_before == 0
                && timers_after == 0
                && commands_after == 0
            {
                self.wait_idle(Instant::now());
            }
        }
        self.finalize()
    }

    fn finalize(mut self) -> LoopStats {
        let stop_latency = self.stop_issued_at.map(|issued| issued.elapsed());
        if let Some(latency) = stop_latency {
            self.stats.max_stop_latency = self.stats.max_stop_latency.max(latency);
        }
        self.stats.stop_requested = self.stopping;
        while !self.generations.is_empty() {
            let last = self.generations.len() - 1;
            self.retire_generation(last, RetireReason::Stopped);
        }
        let remaining_timers = self.timers.len() as u64;
        self.timers.clear();
        self.stats.timers_removed = self.stats.timers_removed.saturating_add(remaining_timers);
        self.stats.tasks = 0;
        {
            let mut queue = lock(&self.shared.commands);
            queue.stopped = true;
            queue.stop_requested = true;
            while let Some(command) = queue.pending.pop_front() {
                match command {
                    LoopCommand::Attach { reply, .. } => {
                        let _ = reply.send(Err(LoopError::Stopped));
                    }
                    LoopCommand::Cancel { reply, .. } => {
                        let _ = reply.send(Err(LoopError::Stopped));
                    }
                    LoopCommand::AddTimer { reply, .. } => {
                        let _ = reply.send(Err(LoopError::Stopped));
                    }
                    LoopCommand::RemoveTimer { reply, .. } => {
                        let _ = reply.send(Err(LoopError::Stopped));
                    }
                    LoopCommand::Stop { .. } => {}
                }
            }
            self.shared.cv.notify_all();
        }
        let metrics = &self.metrics;
        self.stats.active_generations = 0;
        self.stats.endpoint_handles = 0;
        self.stats.queue_handles = 0;
        self.stats.tasks = 0;
        {
            let budget = lock(&metrics.instance);
            self.stats.queued_frames = budget.queued_frames();
            self.stats.queued_bytes = budget.queued_bytes();
            self.stats.peak_queued_frames = budget.peak_frames;
            self.stats.peak_queued_bytes = budget.peak_bytes;
            self.stats.instance_frame_limit_blocks = budget.frame_limit_blocks;
            self.stats.instance_byte_limit_blocks = budget.byte_limit_blocks;
        }
        self.stats.max_instance_frames = self.config.max_instance_frames;
        self.stats.max_instance_bytes = self.config.max_instance_bytes;
        self.stats.peak_frames_per_generation_direction = metrics
            .peak_generation_direction_frames
            .load(Ordering::Relaxed);
        self.stats.peak_bytes_per_generation =
            metrics.peak_generation_bytes.load(Ordering::Relaxed);
        self.stats.downlink_pushed = metrics.downlink_pushed.load(Ordering::Relaxed);
        self.stats.downlink_written = metrics.downlink_written.load(Ordering::Relaxed);
        self.stats.uplink_received = metrics.uplink_received.load(Ordering::Relaxed);
        self.stats.uplink_popped = metrics.uplink_popped.load(Ordering::Relaxed);
        self.stats.frames_dropped = metrics.frames_dropped.load(Ordering::Relaxed);
        self.stats
    }
}

impl fmt::Debug for ControlledLoop {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ControlledLoop")
            .field("config", &self.config)
            .field("generations", &self.generations.len())
            .field("timers", &self.timers.len())
            .finish()
    }
}

/// Spawn a loop on a dedicated thread. Returns its control handle and the
/// join handle yielding final stats. Callers must stop the loop and join.
pub fn spawn_controlled_loop(
    config: LoopConfig,
) -> Result<(LoopControl, std::thread::JoinHandle<LoopStats>), LoopError> {
    let controlled = ControlledLoop::new(config)?;
    let control = controlled.control();
    let join = std::thread::Builder::new()
        .name(String::from("yone-controlled-loop"))
        .spawn(move || controlled.run())
        .map_err(|_| LoopError::Stopped)?;
    Ok((control, join))
}

#[cfg(test)]
mod classification_tests {
    use super::*;

    #[test]
    fn native_error_classification_covers_all_classes() {
        let pressure = classify_native_error(
            NativeOperation::Send,
            &io::Error::from(io::ErrorKind::WouldBlock),
        );
        assert_eq!(pressure.class, NativeErrorClass::TemporaryPressure);
        assert_eq!(pressure.to_try_error(), TryError::WouldBlock);

        let enobufs = classify_native_error(
            NativeOperation::Send,
            &io::Error::from_raw_os_error(OS_ENOBUFS),
        );
        assert_eq!(enobufs.class, NativeErrorClass::TemporaryPressure);
        assert_eq!(enobufs.raw_os_error, Some(OS_ENOBUFS));
        assert_eq!(enobufs.to_try_error(), TryError::WouldBlock);

        let cancelled = classify_native_error(
            NativeOperation::Receive,
            &io::Error::from_raw_os_error(OS_ECANCELED),
        );
        assert_eq!(cancelled.class, NativeErrorClass::Cancelled);
        assert_eq!(
            cancelled.to_try_error(),
            TryError::Packet(PacketError::Cancelled)
        );

        let badfd = classify_native_error(
            NativeOperation::Receive,
            &io::Error::from_raw_os_error(OS_EBADF),
        );
        assert_eq!(badfd.class, NativeErrorClass::Closed);
        assert_eq!(
            badfd.to_try_error(),
            TryError::Packet(PacketError::QueueClosed)
        );

        let broken = classify_native_error(
            NativeOperation::Send,
            &io::Error::new(io::ErrorKind::BrokenPipe, "synthetic"),
        );
        assert_eq!(broken.class, NativeErrorClass::Closed);

        let permission = classify_native_error(
            NativeOperation::Send,
            &io::Error::new(io::ErrorKind::PermissionDenied, "synthetic"),
        );
        assert_eq!(permission.class, NativeErrorClass::Unrecoverable);
        assert_eq!(permission.to_try_error(), TryError::Native(permission));

        let unknown = classify_native_error(
            NativeOperation::Receive,
            &io::Error::from_raw_os_error(4242),
        );
        assert_eq!(unknown.class, NativeErrorClass::Unknown);
        assert_eq!(unknown.raw_os_error, Some(4242));
        assert_eq!(unknown.to_try_error(), TryError::Native(unknown));
    }
}
