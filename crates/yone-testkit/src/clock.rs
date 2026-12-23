//! A manual, monotonic clock for deterministic timer and timeout tests.

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

/// A monotonic clock that only moves when a test advances it explicitly.
#[derive(Clone, Debug, Default)]
pub struct ManualClock {
    inner: Arc<Mutex<ClockState>>,
}

#[derive(Debug, Default)]
struct ClockState {
    now: Duration,
    next_sequence: u64,
    timers: BTreeMap<(Duration, u64), Waker>,
}

/// One timer released by [`ManualClock::advance`] or [`ManualClock::advance_to_next`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReleasedTimer {
    pub deadline: Duration,
    pub sequence: u64,
    pub woken_at: Duration,
}

/// The result of advancing a clock by a fixed amount or to its next deadline.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdvanceReport {
    pub from: Duration,
    pub to: Duration,
    pub released: Vec<ReleasedTimer>,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn store_waker(slot: &mut Waker, waker: &Waker) {
    if !slot.will_wake(waker) {
        *slot = waker.clone();
    }
}

impl ManualClock {
    /// Creates a clock at time zero with no pending timers.
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the current logical time.
    pub fn now(&self) -> Duration {
        lock(&self.inner).now
    }

    /// Returns the number of registered timers that have not fired or been cancelled.
    pub fn pending_timers(&self) -> usize {
        lock(&self.inner).timers.len()
    }

    /// Returns the earliest registered deadline without moving time.
    pub fn next_deadline(&self) -> Option<Duration> {
        lock(&self.inner)
            .timers
            .keys()
            .next()
            .map(|(deadline, _)| *deadline)
    }

    /// Creates a sleep future relative to the current logical time.
    pub fn sleep(&self, duration: Duration) -> Sleep {
        let state = lock(&self.inner);
        let deadline = state.now.saturating_add(duration);
        Sleep {
            clock: self.clone(),
            deadline,
            sequence: None,
        }
    }

    /// Creates a sleep future for an absolute logical deadline.
    pub fn sleep_until(&self, deadline: Duration) -> Sleep {
        Sleep {
            clock: self.clone(),
            deadline,
            sequence: None,
        }
    }

    /// Advances by `delta`, waking only timers whose deadline is now reached.
    ///
    /// Timers with the same deadline are woken in registration order, and every
    /// waker runs after the clock lock has been released.
    pub fn advance(&self, delta: Duration) -> AdvanceReport {
        let mut state = lock(&self.inner);
        let from = state.now;
        let to = from.saturating_add(delta);
        state.now = to;
        let (released, wakers) = collect_due(&mut state, to);
        drop(state);
        wake_all(wakers);
        AdvanceReport { from, to, released }
    }

    /// Advances exactly to the earliest registered deadline and releases it.
    ///
    /// Returns `None` without moving time when no timers are pending.
    pub fn advance_to_next(&self) -> Option<AdvanceReport> {
        let mut state = lock(&self.inner);
        let next = state.timers.keys().next().copied()?;
        let from = state.now;
        let to = next.0.max(from);
        state.now = to;
        let (released, wakers) = collect_due(&mut state, to);
        drop(state);
        wake_all(wakers);
        Some(AdvanceReport { from, to, released })
    }
}

fn collect_due(state: &mut ClockState, through: Duration) -> (Vec<ReleasedTimer>, Vec<Waker>) {
    let mut released = Vec::new();
    let mut wakers = Vec::new();
    while let Some(&(deadline, sequence)) = state.timers.keys().next() {
        if deadline > through {
            break;
        }
        if let Some(waker) = state.timers.remove(&(deadline, sequence)) {
            released.push(ReleasedTimer {
                deadline,
                sequence,
                woken_at: state.now,
            });
            wakers.push(waker);
        }
    }
    (released, wakers)
}

fn wake_all(wakers: Vec<Waker>) {
    for waker in wakers {
        waker.wake();
    }
}

/// A sleep future driven by a [`ManualClock`]. Dropping it cancels its timer.
#[must_use = "sleep futures do nothing unless polled"]
pub struct Sleep {
    clock: ManualClock,
    deadline: Duration,
    sequence: Option<u64>,
}

impl Sleep {
    /// The logical deadline at which this future becomes ready.
    pub fn deadline(&self) -> Duration {
        self.deadline
    }
}

impl Future for Sleep {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let this = &mut *self;
        let mut state = lock(&this.clock.inner);
        if state.now >= this.deadline {
            if let Some(sequence) = this.sequence.take() {
                state.timers.remove(&(this.deadline, sequence));
            }
            return Poll::Ready(());
        }
        if let Some(sequence) = this.sequence {
            if let Some(waker) = state.timers.get_mut(&(this.deadline, sequence)) {
                store_waker(waker, cx.waker());
                return Poll::Pending;
            }
        }
        let sequence = state.next_sequence;
        state.next_sequence = state.next_sequence.wrapping_add(1);
        state
            .timers
            .insert((this.deadline, sequence), cx.waker().clone());
        this.sequence = Some(sequence);
        Poll::Pending
    }
}

impl Drop for Sleep {
    fn drop(&mut self) {
        if let Some(sequence) = self.sequence.take() {
            lock(&self.clock.inner)
                .timers
                .remove(&(self.deadline, sequence));
        }
    }
}
