//! Real in-flight session accounting and bounded admission.
//!
//! A reservation waits for capacity without counting as an active session.
//! Only attaching an accepted stream consumes an active lease. Dropping a
//! waiter or lease returns capacity; stop observes the quiescent invariant.
//!
//! Two different lifetimes are bounded separately. `SessionBudget` bounds
//! *active leases*: a lease ends when the handler future drops it. `TrackedBudget`
//! bounds *inserted-but-not-yet-reaped tasks*: a task stays in the engine-owned
//! tracked collection until the accept loop reaps it, which can lag arbitrarily
//! far behind handler completion. Bounding only the first lifetime lets the real
//! tracked collection grow without limit while reaping is delayed; both engines
//! therefore gate admission on both permits before accepting a stream.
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
    tracked: TrackedBudget,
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
            tracked: TrackedBudget::new(limit),
        }
    }

    pub(crate) fn limit(&self) -> usize {
        self.inner.limit
    }

    /// Wait for a tracked-task permit. The returned slot is a reservation
    /// only; `insert` converts it into a counted lease once the engine has
    /// spawned the task into its own tracked collection.
    pub(crate) async fn reserve_tracked(&self) -> TrackedSlot {
        self.tracked.reserve().await
    }

    /// Point-in-time probe of the engine-owned tracked collection gate.
    pub(crate) fn tracked(&self) -> TrackedSnapshot {
        self.tracked.snapshot()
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
/// Point-in-time probe of the engine-owned tracked collection gate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TrackedSnapshot {
    /// Configured maximum tracked tasks inserted and not yet reaped.
    pub limit: usize,
    /// Tracked tasks currently inserted into the engine-owned set and not
    /// yet reaped by the accept loop.
    pub inserted: usize,
    /// Highest observed `inserted` since this engine was constructed.
    pub peak: usize,
    /// Reservations waiting for tracked capacity, including queued acceptors.
    pub waiting: usize,
    /// Total tracked tasks inserted since construction.
    pub inserted_total: u64,
    /// Total tracked tasks reaped since construction.
    pub reaped_total: u64,
}

/// Admission gate for the engine-owned tracked collection.
///
/// A session lease and a tracked task have different lifetimes. The lease ends
/// when the handler future drops it, but the task stays in the engine-owned set
/// until the accept loop reaps it, which can lag arbitrarily far behind
/// completion. This gate bounds that second lifetime with the same configured
/// limit, so the real tracked collection can never exceed the session limit no
/// matter how far reaping lags. Permits are returned only when a task is
/// actually reaped, never when it merely completes.
#[derive(Clone, Debug)]
pub(crate) struct TrackedBudget {
    inner: Arc<TrackedInner>,
}

#[derive(Debug)]
struct TrackedInner {
    limit: usize,
    semaphore: Arc<Semaphore>,
    inserted: AtomicUsize,
    peak: AtomicUsize,
    waiting: AtomicUsize,
    inserted_total: AtomicU64,
    reaped_total: AtomicU64,
}

impl TrackedBudget {
    pub(crate) fn new(limit: usize) -> Self {
        assert!(limit > 0, "tracked limit must be positive");
        Self {
            inner: Arc::new(TrackedInner {
                limit,
                semaphore: Arc::new(Semaphore::new(limit)),
                inserted: AtomicUsize::new(0),
                peak: AtomicUsize::new(0),
                waiting: AtomicUsize::new(0),
                inserted_total: AtomicU64::new(0),
                reaped_total: AtomicU64::new(0),
            }),
        }
    }

    pub(crate) fn snapshot(&self) -> TrackedSnapshot {
        let inner = &self.inner;
        TrackedSnapshot {
            limit: inner.limit,
            inserted: inner.inserted.load(Ordering::Acquire),
            peak: inner.peak.load(Ordering::Acquire),
            waiting: inner.waiting.load(Ordering::Acquire),
            inserted_total: inner.inserted_total.load(Ordering::Acquire),
            reaped_total: inner.reaped_total.load(Ordering::Acquire),
        }
    }

    /// Wait for tracked capacity. The returned slot is a reservation only;
    /// `insert` counts it as an inserted tracked task.
    pub(crate) async fn reserve(&self) -> TrackedSlot {
        let budget = self.clone();
        let waiting = WaitingGuard::new(&budget.inner.waiting);
        let permit = Arc::clone(&budget.inner.semaphore)
            .acquire_owned()
            .await
            .expect("tracked semaphore is never closed");
        drop(waiting);
        TrackedSlot {
            budget,
            permit: Some(permit),
        }
    }
}

/// One reserved tracked permit awaiting an engine-owned insertion.
pub(crate) struct TrackedSlot {
    budget: TrackedBudget,
    permit: Option<OwnedSemaphorePermit>,
}

impl TrackedSlot {
    /// Count this reservation as a tracked task inserted into the engine-owned
    /// collection. The returned lease must be dropped exactly when that task is
    /// reaped from the collection.
    pub(crate) fn insert(mut self) -> TrackedLease {
        let now = self.budget.inner.inserted.fetch_add(1, Ordering::AcqRel) + 1;
        self.budget.inner.peak.fetch_max(now, Ordering::AcqRel);
        self.budget
            .inner
            .inserted_total
            .fetch_add(1, Ordering::AcqRel);
        TrackedLease {
            budget: self.budget,
            permit: self.permit.take(),
        }
    }
}

/// A tracked task that is inserted and not yet reaped. Dropping it returns both
/// the count and the permit; the accept loop drops one lease per reaped task.
pub(crate) struct TrackedLease {
    budget: TrackedBudget,
    permit: Option<OwnedSemaphorePermit>,
}

impl Drop for TrackedLease {
    fn drop(&mut self) {
        // Decrement before releasing the semaphore so a waiting acceptor can
        // never observe `inserted` above the configured limit.
        self.budget.inner.inserted.fetch_sub(1, Ordering::AcqRel);
        self.budget
            .inner
            .reaped_total
            .fetch_add(1, Ordering::AcqRel);
        drop(self.permit.take());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::future::Future;
    use std::pin::Pin;
    use std::sync::Arc;
    use std::task::{Context, Poll, Wake, Waker};

    struct NoopWake;
    impl Wake for NoopWake {
        fn wake(self: Arc<Self>) {}
    }

    fn poll_once<F: Future>(future: Pin<&mut F>) -> Poll<F::Output> {
        let waker = Waker::from(Arc::new(NoopWake));
        let mut cx = Context::from_waker(&waker);
        future.poll(&mut cx)
    }

    fn ready<F: Future>(future: F) -> F::Output {
        let mut future = Box::pin(future);
        match poll_once(future.as_mut()) {
            Poll::Ready(value) => value,
            Poll::Pending => panic!("expected immediately available capacity"),
        }
    }

    #[test]
    fn tracked_gate_blocks_until_reap_not_until_handler_completion() {
        let budget = SessionBudget::new(1);
        let session_lease = ready(budget.reserve()).attach();
        let tracked_lease = ready(budget.reserve_tracked()).insert();
        assert_eq!(budget.tracked().inserted, 1);

        // The handler has completed: its session lease is gone, but its task is
        // still inserted into the engine-owned collection.
        drop(session_lease);
        assert_eq!(budget.snapshot().active, 0);
        assert_eq!(budget.tracked().inserted, 1);

        // Admission for the next tracked task must therefore wait.
        let mut second = Box::pin(budget.reserve_tracked());
        assert!(poll_once(second.as_mut()).is_pending());
        let waiting = budget.tracked();
        assert_eq!((waiting.inserted, waiting.peak, waiting.waiting), (1, 1, 1));

        // Reaping the first task returns exactly one permit.
        drop(tracked_lease);
        assert!(poll_once(second.as_mut()).is_ready());
        assert_eq!(budget.tracked().waiting, 0);
        assert_eq!(budget.tracked().reaped_total, 1);
    }

    #[test]
    fn a_reservation_that_never_inserts_returns_capacity_without_counting() {
        let budget = SessionBudget::new(1);
        let slot = ready(budget.reserve_tracked());
        assert_eq!(budget.tracked().inserted, 0);
        drop(slot);
        let tracked = budget.tracked();
        assert_eq!(
            (tracked.inserted, tracked.peak, tracked.reaped_total),
            (0, 0, 0)
        );
        let mut again = Box::pin(budget.reserve_tracked());
        assert!(poll_once(again.as_mut()).is_ready());
    }

    #[test]
    fn tracked_peak_is_retained_and_never_exceeds_the_limit() {
        let budget = SessionBudget::new(2);
        let first = ready(budget.reserve_tracked()).insert();
        let second = ready(budget.reserve_tracked()).insert();
        let mut third = Box::pin(budget.reserve_tracked());
        assert!(poll_once(third.as_mut()).is_pending());
        assert_eq!(budget.tracked().peak, 2);

        drop(first);
        let third_slot = match poll_once(third.as_mut()) {
            Poll::Ready(slot) => slot,
            Poll::Pending => panic!("reaping must return capacity"),
        };
        let third_lease = third_slot.insert();
        assert_eq!(budget.tracked().inserted, 2);
        assert_eq!(budget.tracked().peak, 2, "peak is retained after reaping");
        drop((second, third_lease));
        assert_eq!(budget.tracked().inserted, 0);
        assert_eq!(budget.tracked().reaped_total, 3);
    }
}
