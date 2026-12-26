//! Test-only instrumentation for the engine-owned tracked collection.
//!
//! This module exists only in builds that enable the "test-support" cargo
//! feature. It is never compiled into a production artifact: the engine's
//! release archive is built with "-p yone-ffi --lib", which does not enable
//! the feature, so no shipping binary contains this code.
//!
//! A session lease and a tracked task have different lifetimes. The lease
//! ends when the handler future drops it; the tracked task ends only when the
//! accept loop reaps it. The window between the two is normally a handful of
//! instructions wide, so "the tracked collection still holds a finished
//! session" cannot be observed without either sleeping or counting scheduler
//! yields. A barrier closes that window on purpose: it parks a session task
//! after its handler ended and its lease was released, but before the task
//! returns to the accept loop.
//!
//! The barrier is injected per engine instance. It is not a global switch:
//! an engine without a barrier behaves exactly as before, and YAML, the CLI
//! and the FFI surface cannot install one.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use tokio::sync::Semaphore;

/// Permits handed out when the barrier opens. One permit is enough to let a
/// later arrival pass through; the surplus releases every parked task at
/// once and keeps the count stable while later tasks come and go.
const RELEASE_PERMITS: usize = 1 << 16;

/// A per-instance barrier in front of the accept loop's reaping step.
///
/// Install it with FullEngine::with_tracked_barrier. Every method reads one
/// engine's own state; no counter here is shared between engines.
#[derive(Clone, Debug)]
pub struct TrackedBarrier {
    inner: Arc<BarrierInner>,
}

#[derive(Debug)]
struct BarrierInner {
    /// Closed while the barrier holds. Opening it hands out permits.
    gate: Arc<Semaphore>,
    /// Set once the barrier has been opened.
    opened: AtomicBool,
    /// Session tasks that reached the barrier.
    arrivals: AtomicUsize,
    /// Session tasks currently parked at the barrier.
    held: AtomicUsize,
    /// Real length of the engine-owned tracked collection, as reported by the
    /// accept loop that owns it.
    set_len: AtomicUsize,
}

/// Decrements the parked count even when the parked task is cancelled.
struct ParkedGuard<'a> {
    inner: &'a BarrierInner,
}

impl Drop for ParkedGuard<'_> {
    fn drop(&mut self) {
        self.inner.held.fetch_sub(1, Ordering::AcqRel);
    }
}

impl TrackedBarrier {
    /// Create a closed barrier. No session task is parked until it is
    /// installed on an engine.
    pub fn new() -> Self {
        Self {
            inner: Arc::new(BarrierInner {
                gate: Arc::new(Semaphore::new(0)),
                opened: AtomicBool::new(false),
                arrivals: AtomicUsize::new(0),
                held: AtomicUsize::new(0),
                set_len: AtomicUsize::new(0),
            }),
        }
    }

    /// Park the calling session task until the barrier is opened.
    ///
    /// The caller has already ended its handler and released its session
    /// lease, so the engine's tracked collection still holds a task that is no
    /// longer an active session.
    pub(crate) async fn hold(&self) {
        let inner = &self.inner;
        inner.arrivals.fetch_add(1, Ordering::AcqRel);
        if inner.opened.load(Ordering::Acquire) {
            return;
        }
        let parked = ParkedGuard { inner };
        inner.held.fetch_add(1, Ordering::AcqRel);
        // Wait for the barrier to open. The permit is returned when this
        // call ends, so the semaphore never leaks a permit.
        let permit = inner
            .gate
            .clone()
            .acquire_owned()
            .await
            .expect("the tracked barrier is never closed");
        drop(permit);
        drop(parked);
    }

    /// Open the barrier: release every parked task and let every later
    /// arrival pass straight through. Opening twice is a no-op.
    pub fn open(&self) {
        if self.inner.opened.swap(true, Ordering::AcqRel) {
            // Permits are handed out only once. Adding them twice could
            // exceed the semaphore capacity, because a parked task keeps its
            // permit until it resumes.
            return;
        }
        self.inner.gate.add_permits(RELEASE_PERMITS);
    }

    /// Whether the barrier has been opened.
    pub fn is_open(&self) -> bool {
        self.inner.opened.load(Ordering::Acquire)
    }

    /// Session tasks that reached the barrier since construction.
    pub fn arrivals(&self) -> usize {
        self.inner.arrivals.load(Ordering::Acquire)
    }

    /// Session tasks currently parked at the barrier.
    pub fn held(&self) -> usize {
        self.inner.held.load(Ordering::Acquire)
    }

    /// Real length of the engine-owned tracked collection: tasks inserted and
    /// not yet reaped. This is the collection itself, not the admission gate's
    /// view of it.
    pub fn set_len(&self) -> usize {
        self.inner.set_len.load(Ordering::Acquire)
    }

    /// Record the real length of the engine-owned tracked collection.
    pub(crate) fn observe_set_len(&self, len: usize) {
        self.inner.set_len.store(len, Ordering::Release);
    }
}

impl Default for TrackedBarrier {
    fn default() -> Self {
        Self::new()
    }
}
