//! Development-only observation of runtime resource lifetimes.
//!
//! [`ProbeEnv`] wraps a [`RuntimeEnv`] and counts task and timeout lifetimes
//! from the futures and guards handed to the wrapped adapter. It never alters
//! scheduling, cancellation, deadlines, quotas, or observation delivery: every
//! method delegates to the inner environment and only observes when its own
//! wrappers are polled or dropped.

use std::future::{poll_fn, Future};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::task::{JoinHandle, JoinSet};
use yone_runtime::{Elapsed, RuntimeEnv};

/// Counts of task and timeout lifetimes since construction of a [`ProbeEnv`].
///
/// Values are a point-in-time observation, not a transactional snapshot: each
/// field is an independent atomic load, so a concurrent update can land
/// between fields. A cloned probe shares the same counters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ProbeSnapshot {
    /// Futures passed to `spawn` and `spawn_tracked`.
    pub tasks_spawned: u64,
    /// Spawned futures whose guards have not yet observed completion or drop.
    pub tasks_active: u64,
    /// High-water mark of `tasks_active`.
    pub tasks_peak: u64,
    /// Spawned futures that returned `Poll::Ready`.
    pub tasks_completed: u64,
    /// Spawned futures dropped while still live, including before first poll
    /// and while unwinding from a panic.
    pub tasks_cancelled: u64,
    /// Timeout futures created by `timeout`.
    pub timeouts_armed: u64,
    /// Armed timeouts whose guards have not yet observed an outcome or drop.
    pub timeouts_active: u64,
    /// High-water mark of `timeouts_active`.
    pub timeouts_peak: u64,
    /// Timeouts that finished within their deadline with `Ok`.
    pub timeouts_completed: u64,
    /// Timeouts that finished with the inner adapter's `Elapsed` error.
    pub timeouts_elapsed: u64,
    /// Timeouts dropped before observing a result, including outer
    /// cancellation and drops before the first poll.
    pub timeouts_cancelled: u64,
    /// Latest real engine-owned tracked collection length reported by the
    /// runtime, not an inferred count of active probe futures.
    pub tracked_len: u64,
    /// High-water mark of the real engine-owned tracked collection length.
    pub tracked_peak: u64,
}

#[derive(Debug)]
struct ProbeCounters {
    tasks_spawned: AtomicU64,
    tasks_active: AtomicU64,
    tasks_peak: AtomicU64,
    tasks_completed: AtomicU64,
    tasks_cancelled: AtomicU64,
    timeouts_armed: AtomicU64,
    timeouts_active: AtomicU64,
    timeouts_peak: AtomicU64,
    timeouts_completed: AtomicU64,
    timeouts_elapsed: AtomicU64,
    timeouts_cancelled: AtomicU64,
    tracked_len: AtomicU64,
    tracked_peak: AtomicU64,
}

impl ProbeCounters {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            tasks_spawned: AtomicU64::new(0),
            tasks_active: AtomicU64::new(0),
            tasks_peak: AtomicU64::new(0),
            tasks_completed: AtomicU64::new(0),
            tasks_cancelled: AtomicU64::new(0),
            timeouts_armed: AtomicU64::new(0),
            timeouts_active: AtomicU64::new(0),
            timeouts_peak: AtomicU64::new(0),
            timeouts_completed: AtomicU64::new(0),
            timeouts_elapsed: AtomicU64::new(0),
            timeouts_cancelled: AtomicU64::new(0),
            tracked_len: AtomicU64::new(0),
            tracked_peak: AtomicU64::new(0),
        })
    }

    fn snapshot(&self) -> ProbeSnapshot {
        ProbeSnapshot {
            tasks_spawned: self.tasks_spawned.load(Ordering::Acquire),
            tasks_active: self.tasks_active.load(Ordering::Acquire),
            tasks_peak: self.tasks_peak.load(Ordering::Acquire),
            tasks_completed: self.tasks_completed.load(Ordering::Acquire),
            tasks_cancelled: self.tasks_cancelled.load(Ordering::Acquire),
            timeouts_armed: self.timeouts_armed.load(Ordering::Acquire),
            timeouts_active: self.timeouts_active.load(Ordering::Acquire),
            timeouts_peak: self.timeouts_peak.load(Ordering::Acquire),
            timeouts_completed: self.timeouts_completed.load(Ordering::Acquire),
            timeouts_elapsed: self.timeouts_elapsed.load(Ordering::Acquire),
            timeouts_cancelled: self.timeouts_cancelled.load(Ordering::Acquire),
            tracked_len: self.tracked_len.load(Ordering::Acquire),
            tracked_peak: self.tracked_peak.load(Ordering::Acquire),
        }
    }

    fn note_tracked_len(&self, len: usize) {
        let len = len as u64;
        // The latest observation can fall as the tail is reaped; the peak
        // only grows. Store then fetch_max so an older larger sample is never
        // mistaken for the current length.
        self.tracked_len.store(len, Ordering::Release);
        self.tracked_peak.fetch_max(len, Ordering::AcqRel);
    }
}

/// A transparent [`RuntimeEnv`] decorator that observes task and timeout
/// lifetimes without adding production hooks or changing inner behavior.
///
/// Clones share one set of counters. Counting is independent per guard: a task
/// or timeout is armed when its wrapper is created and released on its first
/// `Ready` result or when the wrapper is dropped. Active and peak updates use
/// `AcqRel` read-modify-write operations; snapshots use `Acquire` loads.
#[derive(Clone, Debug)]
pub struct ProbeEnv<E> {
    inner: E,
    counters: Arc<ProbeCounters>,
}

impl<E> ProbeEnv<E> {
    /// Wraps `inner` with fresh task and timeout counters.
    pub fn new(inner: E) -> Self {
        Self {
            inner,
            counters: ProbeCounters::new(),
        }
    }

    /// Returns a point-in-time observation of the shared counters.
    pub fn snapshot(&self) -> ProbeSnapshot {
        self.counters.snapshot()
    }
}

struct TaskGuard {
    counters: Arc<ProbeCounters>,
    live: bool,
}

impl TaskGuard {
    fn spawned(counters: Arc<ProbeCounters>) -> Self {
        counters.tasks_spawned.fetch_add(1, Ordering::AcqRel);
        let previous = counters.tasks_active.fetch_add(1, Ordering::AcqRel);
        counters
            .tasks_peak
            .fetch_max(previous.saturating_add(1), Ordering::AcqRel);
        Self {
            counters,
            live: true,
        }
    }

    fn complete(&mut self) {
        if !self.live {
            return;
        }
        self.live = false;
        self.counters.tasks_completed.fetch_add(1, Ordering::AcqRel);
        self.counters.tasks_active.fetch_sub(1, Ordering::AcqRel);
    }
}

impl Drop for TaskGuard {
    fn drop(&mut self) {
        if !self.live {
            return;
        }
        self.live = false;
        self.counters.tasks_cancelled.fetch_add(1, Ordering::AcqRel);
        self.counters.tasks_active.fetch_sub(1, Ordering::AcqRel);
    }
}

struct TaskFuture<F> {
    inner: Pin<Box<F>>,
    guard: TaskGuard,
}

impl<F: Future> Future for TaskFuture<F> {
    type Output = F::Output;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        match this.inner.as_mut().poll(cx) {
            Poll::Ready(output) => {
                this.guard.complete();
                Poll::Ready(output)
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

struct TimeoutGuard {
    counters: Arc<ProbeCounters>,
    live: bool,
}

impl TimeoutGuard {
    fn armed(counters: Arc<ProbeCounters>) -> Self {
        counters.timeouts_armed.fetch_add(1, Ordering::AcqRel);
        let previous = counters.timeouts_active.fetch_add(1, Ordering::AcqRel);
        counters
            .timeouts_peak
            .fetch_max(previous.saturating_add(1), Ordering::AcqRel);
        Self {
            counters,
            live: true,
        }
    }

    fn finish(&mut self, completed: bool) {
        if !self.live {
            return;
        }
        self.live = false;
        if completed {
            self.counters
                .timeouts_completed
                .fetch_add(1, Ordering::AcqRel);
        } else {
            self.counters
                .timeouts_elapsed
                .fetch_add(1, Ordering::AcqRel);
        }
        self.counters.timeouts_active.fetch_sub(1, Ordering::AcqRel);
    }
}

impl Drop for TimeoutGuard {
    fn drop(&mut self) {
        if !self.live {
            return;
        }
        self.live = false;
        self.counters
            .timeouts_cancelled
            .fetch_add(1, Ordering::AcqRel);
        self.counters.timeouts_active.fetch_sub(1, Ordering::AcqRel);
    }
}

impl<E: RuntimeEnv> RuntimeEnv for ProbeEnv<E> {
    type Stream = E::Stream;
    type Listener = E::Listener;

    fn now(&self) -> Duration {
        self.inner.now()
    }

    fn timeout<F>(
        &self,
        duration: Duration,
        future: F,
    ) -> impl Future<Output = Result<F::Output, Elapsed>> + Send
    where
        F: Future + Send,
    {
        // Invoke the adapter now, just as a direct caller would: any eager
        // setup an adapter performs in `timeout` still happens at creation,
        // while timer registration and polling remain entirely the adapter's.
        let timed = self.inner.timeout(duration, future);
        let guard = TimeoutGuard::armed(self.counters.clone());
        async move {
            let mut guard = guard;
            tokio::pin!(timed);
            poll_fn(move |cx| {
                let polled = timed.as_mut().poll(cx);
                if let Poll::Ready(result) = &polled {
                    guard.finish(result.is_ok());
                }
                polled
            })
            .await
        }
    }

    fn bind(
        &self,
        addr: std::net::SocketAddr,
    ) -> impl Future<Output = std::io::Result<(Self::Listener, std::net::SocketAddr)>> + Send {
        self.inner.bind(addr)
    }

    fn accept(
        &self,
        listener: &Self::Listener,
    ) -> impl Future<Output = std::io::Result<(Self::Stream, std::net::SocketAddr)>> + Send {
        self.inner.accept(listener)
    }

    fn connect(
        &self,
        addr: std::net::SocketAddr,
    ) -> impl Future<Output = std::io::Result<Self::Stream>> + Send {
        self.inner.connect(addr)
    }

    fn resolve(
        &self,
        host: &str,
        port: u16,
    ) -> impl Future<Output = std::io::Result<Vec<std::net::SocketAddr>>> + Send {
        self.inner.resolve(host, port)
    }

    fn yield_now(&self) -> impl Future<Output = ()> + Send {
        self.inner.yield_now()
    }

    fn spawn<F>(&self, future: F) -> JoinHandle<F::Output>
    where
        F: Future + Send + 'static,
        F::Output: Send + 'static,
    {
        let wrapped = TaskFuture {
            inner: Box::pin(future),
            guard: TaskGuard::spawned(self.counters.clone()),
        };
        self.inner.spawn(wrapped)
    }

    fn spawn_tracked<F>(&self, tasks: &mut JoinSet<()>, future: F)
    where
        F: Future<Output = ()> + Send + 'static,
    {
        let wrapped = TaskFuture {
            inner: Box::pin(future),
            guard: TaskGuard::spawned(self.counters.clone()),
        };
        self.inner.spawn_tracked(tasks, wrapped);
        self.counters.note_tracked_len(tasks.len());
    }

    fn observe_tracked_len(&self, len: usize) {
        self.counters.note_tracked_len(len);
        self.inner.observe_tracked_len(len);
    }

    fn session_limit(&self) -> usize {
        self.inner.session_limit()
    }

    fn observation_target(&self) -> Option<yone_runtime::ObservationTarget> {
        self.inner.observation_target()
    }
}
