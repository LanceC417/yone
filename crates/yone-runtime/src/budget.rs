//! Real in-flight session accounting and bounded admission.
//!
//! A reservation waits for capacity without counting as an active session.
//! Only attaching an accepted stream consumes an active lease. Dropping a
//! waiter or lease returns capacity; stop observes the quiescent invariant.
//!
//! The counts are scheduler-level probes, not proxy policy: admission uses
//! the same Tokio semaphore under both production and deterministic tasks.

use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

/// Default maximum concurrently attached sessions for each engine.
pub const DEFAULT_SESSION_LIMIT: usize = 1024;

/// Point-in-time resource probe from the engine's own admission state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResourceSnapshot {
    /// Configured maximum active sessions.
    pub limit: usize,
    /// Attached sessions whose handler future has not yet dropped its lease.
    pub active: usize,
    /// Highest observed `active` since this engine was constructed.
    pub peak: usize,
    /// Reservation futures waiting for capacity, including queued acceptors.
    pub waiting: usize,
    /// Total attached leases since construction.
    pub acquired_total: u64,
    /// Total leases dropped since construction.
    pub released_total: u64,
}

#[derive(Clone, Debug)]
pub(crate) struct SessionBudget {
    inner: Arc<BudgetInner>,
}

#[derive(Debug)]
struct BudgetInner {
    limit: usize,
    semaphore: Arc<Semaphore>,
    active: AtomicUsize,
    peak: AtomicUsize,
    waiting: AtomicUsize,
    acquired_total: AtomicU64,
    released_total: AtomicU64,
}

impl SessionBudget {
    pub(crate) fn new(limit: usize) -> Self {
        assert!(limit > 0, "session limit must be positive");
        Self {
            inner: Arc::new(BudgetInner {
                limit,
                semaphore: Arc::new(Semaphore::new(limit)),
                active: AtomicUsize::new(0),
                peak: AtomicUsize::new(0),
                waiting: AtomicUsize::new(0),
                acquired_total: AtomicU64::new(0),
                released_total: AtomicU64::new(0),
            }),
        }
    }

    pub(crate) fn limit(&self) -> usize {
        self.inner.limit
    }

    pub(crate) fn snapshot(&self) -> ResourceSnapshot {
        let inner = &self.inner;
        ResourceSnapshot {
            limit: inner.limit,
            active: inner.active.load(Ordering::Acquire),
            peak: inner.peak.load(Ordering::Acquire),
            waiting: inner.waiting.load(Ordering::Acquire),
            acquired_total: inner.acquired_total.load(Ordering::Acquire),
            released_total: inner.released_total.load(Ordering::Acquire),
        }
    }

    /// Wait for a session permit. The returned slot is a reservation only;
    /// `attach` converts it into a counted lease when a stream arrives.
    pub(crate) async fn reserve(&self) -> SessionSlot {
        let budget = self.clone();
        let waiting = WaitingGuard::new(&budget.inner.waiting);
        let permit = Arc::clone(&budget.inner.semaphore)
            .acquire_owned()
            .await
            .expect("session semaphore is never closed");
        drop(waiting);
        SessionSlot {
            budget,
            permit: Some(permit),
        }
    }
}

struct WaitingGuard<'a>(&'a AtomicUsize);
impl<'a> WaitingGuard<'a> {
    fn new(waiting: &'a AtomicUsize) -> Self {
        waiting.fetch_add(1, Ordering::AcqRel);
        Self(waiting)
    }
}
impl Drop for WaitingGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// One reserved permit awaiting an accepted stream.
pub(crate) struct SessionSlot {
    budget: SessionBudget,
    permit: Option<OwnedSemaphorePermit>,
}

impl SessionSlot {
    /// Count this reservation as an attached session until the returned
    /// lease is dropped.
    pub(crate) fn attach(mut self) -> SessionLease {
        let now = self.budget.inner.active.fetch_add(1, Ordering::AcqRel) + 1;
        self.budget.inner.peak.fetch_max(now, Ordering::AcqRel);
        self.budget
            .inner
            .acquired_total
            .fetch_add(1, Ordering::AcqRel);
        SessionLease {
            budget: self.budget,
            permit: self.permit.take(),
        }
    }
}

/// An attached session lease. Dropping it returns both the count and permit.
pub(crate) struct SessionLease {
    budget: SessionBudget,
    permit: Option<OwnedSemaphorePermit>,
}

impl Drop for SessionLease {
    fn drop(&mut self) {
        // Decrement before releasing the semaphore so a waiting session
        // cannot observe `active` above its configured limit.
        self.budget.inner.active.fetch_sub(1, Ordering::AcqRel);
        self.budget
            .inner
            .released_total
            .fetch_add(1, Ordering::AcqRel);
        drop(self.permit.take());
    }
}
