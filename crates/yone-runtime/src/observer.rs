//! Bounded, non-blocking observation delivery.
//!
//! Runtime code only attempts a bounded queue insertion. A dedicated worker
//! calls the user sink off the data path. When the queue is full, an event is
//! dropped and counted; proxy decisions and traffic accounting never wait for
//! observation. Dropping the hub closes ingress without waiting for the sink
//! or joining its worker. A permanently blocking sink cannot be preempted:
//! its single worker remains accounted as retired until the callback returns.
//! Returning sinks drain accepted messages in order and their workers then
//! unregister themselves. See the proposed ADR-0026 for the teardown policy.

use serde::Serialize;
use std::collections::BTreeMap;
use std::fmt;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{sync_channel, SyncSender, TrySendError};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock};
use std::thread::JoinHandle;

/// Terminal outcome carried by a finished-session observation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ObservedOutcome {
    /// Completed over DIRECT with the reported relayed bytes.
    Direct,
    /// Explicitly refused by policy.
    Rejected,
    /// Recognized but unsupported path or terminal result.
    Unsupported,
    /// Handshake, relay, timeout, or inbound transport failure.
    Failed,
    /// The accepted session was cancelled before it reached a terminal outcome.
    Cancelled,
    /// Completed successfully over an explicitly configured named upstream proxy.
    NamedProxy,
}

/// Secret-free runtime events suitable for observation sinks.
///
/// These values intentionally carry no host, headers, authorization,
/// configuration, or payload bytes. Session ordinals are per engine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RuntimeObservation {
    /// A fresh listener was started (not emitted for an idempotent start).
    RuntimeStarted { session_limit: usize },
    /// One handler reached its terminal outcome.
    SessionFinished {
        session: u64,
        outcome: ObservedOutcome,
        bytes_up: u64,
        bytes_down: u64,
    },
    /// A running engine finished stopping and rejoined its handlers.
    RuntimeStopped,
}

/// Consumer invoked serially on the observation worker thread.
///
/// Implementations may be slow or panic; neither affects the data path.
pub trait ObservationSink: Send + Sync + 'static {
    fn record(&self, observation: RuntimeObservation);
}

/// Shared sink configuration returned by a [`crate::RuntimeEnv`].
#[derive(Clone)]
pub struct ObservationTarget {
    pub sink: Arc<dyn ObservationSink>,
    pub capacity: usize,
}

impl ObservationTarget {
    /// `capacity` bounds queued events and must be positive.
    pub fn new(sink: Arc<dyn ObservationSink>, capacity: usize) -> Self {
        assert!(capacity > 0, "observation queue capacity must be positive");
        Self { sink, capacity }
    }
}

impl fmt::Debug for ObservationTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ObservationTarget")
            .field("capacity", &self.capacity)
            .finish_non_exhaustive()
    }
}

/// Probe of the bounded observation pipeline.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ObservationSnapshot {
    /// Bounded queue capacity; zero means observation is disabled.
    pub capacity: usize,
    /// Events for which the sink returned normally.
    pub delivered: u64,
    /// Events discarded because the queue was full or disconnected.
    pub dropped: u64,
    /// Events whose sink panicked (the worker recovered for later events).
    pub failed: u64,
}

#[derive(Debug, Default)]
struct HubCounters {
    delivered: AtomicU64,
    dropped: AtomicU64,
    failed: AtomicU64,
}

/// Process-wide accounting for observation workers.
///
/// `active` workers belong to hubs whose final handle has not been dropped.
/// `retired` workers belong to dropped hubs but have not yet finished their
/// callback loop and released sink resources. This is candidate API for the
/// proposed ADR-0026 teardown contract, not a guarantee that a synchronous
/// user callback can be interrupted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ObservationWorkers {
    /// Workers whose hub has not retired them yet.
    pub active: usize,
    /// Workers whose hub was dropped and whose loop has not finished yet.
    pub retired: usize,
}

struct WorkerRecord {
    retired: bool,
    handle: Option<JoinHandle<()>>,
}

struct WorkerRegistryState {
    next_id: u64,
    workers: BTreeMap<u64, WorkerRecord>,
}

struct WorkerRegistry {
    state: Mutex<WorkerRegistryState>,
    changed: Condvar,
}

/// Accounts for every observation worker without running user code under
/// the registry lock. Entries exist only while a worker is active or retired
/// but not yet finished; there is deliberately no global worker limit.
fn worker_registry() -> &'static WorkerRegistry {
    static REGISTRY: OnceLock<WorkerRegistry> = OnceLock::new();
    REGISTRY.get_or_init(|| WorkerRegistry {
        state: Mutex::new(WorkerRegistryState {
            next_id: 1,
            workers: BTreeMap::new(),
        }),
        changed: Condvar::new(),
    })
}

fn lock_registry(state: &Mutex<WorkerRegistryState>) -> MutexGuard<'_, WorkerRegistryState> {
    state
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn register_worker() -> u64 {
    let registry = worker_registry();
    let mut state = lock_registry(&registry.state);
    let id = state.next_id;
    state.next_id = state.next_id.wrapping_add(1);
    let replaced = state.workers.insert(
        id,
        WorkerRecord {
            retired: false,
            handle: None,
        },
    );
    debug_assert!(replaced.is_none(), "observation worker id space exhausted");
    id
}

fn attach_worker_handle(id: u64, handle: JoinHandle<()>) {
    let registry = worker_registry();
    let mut state = lock_registry(&registry.state);
    // A very short-lived worker may already have unregistered itself before
    // its spawner acquires the lock. In that case the already-finished handle
    // is dropped (detached) outside the lock; no record is resurrected.
    let orphan = match state.workers.get_mut(&id) {
        Some(record) => record.handle.replace(handle),
        None => Some(handle),
    };
    drop(state);
    drop(orphan);
}

fn discard_worker_registration(id: u64) {
    let registry = worker_registry();
    let mut state = lock_registry(&registry.state);
    state.workers.remove(&id);
    registry.changed.notify_all();
}

fn retire_worker(id: u64) {
    let registry = worker_registry();
    let mut state = lock_registry(&registry.state);
    if let Some(record) = state.workers.get_mut(&id) {
        record.retired = true;
        registry.changed.notify_all();
    }
}

fn take_worker_handle(id: u64) -> Option<JoinHandle<()>> {
    let registry = worker_registry();
    let mut state = lock_registry(&registry.state);
    let handle = state.workers.remove(&id).and_then(|record| record.handle);
    registry.changed.notify_all();
    handle
}

/// Snapshot of observation workers currently accounted for by the process.
///
/// Reading the snapshot does not wait for any worker. See
/// [`wait_for_retired_observation_workers`] for the explicit wait primitive.
pub fn observation_workers() -> ObservationWorkers {
    let registry = worker_registry();
    let state = lock_registry(&registry.state);
    workers_snapshot(&state)
}

fn workers_snapshot(state: &WorkerRegistryState) -> ObservationWorkers {
    let retired = state
        .workers
        .values()
        .filter(|record| record.retired)
        .count();
    ObservationWorkers {
        active: state.workers.len() - retired,
        retired,
    }
}

/// Wait until every worker retired by a dropped hub has finished its callback
/// loop and released its sink resources.
///
/// This explicit host-side primitive never waits for `active` workers. It can
/// return while other hubs are still live. A retired worker stuck in a
/// non-returning synchronous sink keeps its record and makes this wait block
/// until that callback returns; `Engine::stop` and destructors never call it.
pub fn wait_for_retired_observation_workers() -> ObservationWorkers {
    let registry = worker_registry();
    let mut state = lock_registry(&registry.state);
    loop {
        let snapshot = workers_snapshot(&state);
        if snapshot.retired == 0 {
            return snapshot;
        }
        state = registry
            .changed
            .wait(state)
            .unwrap_or_else(|poisoned| poisoned.into_inner());
    }
}

/// Final worker cleanup. Declared before the callback loop and explicitly
/// dropped only after the loop closure has released the receiver, sink and
/// counters. The worker therefore removes its own finished join handle; it
/// cannot join itself, and the OS thread is at its final return when the
/// detach happens. The handle is dropped outside the registry lock.
struct WorkerExitGuard {
    id: u64,
}

impl Drop for WorkerExitGuard {
    fn drop(&mut self) {
        let handle = take_worker_handle(self.id);
        drop(handle);
    }
}

pub(crate) struct ObservationHub {
    capacity: usize,
    tx: Option<SyncSender<RuntimeObservation>>,
    worker: Option<u64>,
    counters: Arc<HubCounters>,
}

impl fmt::Debug for ObservationHub {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ObservationHub")
            .field("snapshot", &self.snapshot())
            .finish_non_exhaustive()
    }
}

impl ObservationHub {
    pub(crate) fn new(target: Option<ObservationTarget>) -> Self {
        let Some(target) = target else {
            return Self {
                capacity: 0,
                tx: None,
                worker: None,
                counters: Arc::new(HubCounters::default()),
            };
        };
        let ObservationTarget { sink, capacity } = target;
        let (tx, rx) = sync_channel::<RuntimeObservation>(capacity);
        let counters = Arc::new(HubCounters::default());
        let worker_counters = Arc::clone(&counters);
        // Register before spawning so even a worker that finishes immediately
        // has an accountable record. The lock is not held across spawn.
        let worker_id = register_worker();
        let spawned = std::thread::Builder::new()
            .name("yone-observer".to_owned())
            .spawn(move || {
                let exit_guard = WorkerExitGuard { id: worker_id };
                // Keep all loop-owned resources inside this closure. They are
                // dropped when it returns or unwinds, before exit_guard runs.
                let work = move || {
                    for event in rx {
                        let outcome = catch_unwind(AssertUnwindSafe(|| sink.record(event)));
                        match outcome {
                            Ok(()) => {
                                worker_counters.delivered.fetch_add(1, Ordering::Relaxed);
                            }
                            Err(_) => {
                                worker_counters.failed.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                    }
                };
                // The inner catch covers only sink failures and lets the loop
                // continue. This outer boundary is defensive cleanup for an
                // unexpected panic between callbacks; it still preserves the
                // exit guard and therefore the registry accounting.
                let _ = catch_unwind(AssertUnwindSafe(work));
                drop(exit_guard);
            });
        match spawned {
            Ok(worker) => attach_worker_handle(worker_id, worker),
            Err(error) => {
                // Spawn failed before the closure could own a guard. Remove the
                // placeholder so a failed construction leaves no ghost record.
                discard_worker_registration(worker_id);
                panic!("cannot start observation worker thread: {error}");
            }
        }
        Self {
            capacity,
            tx: Some(tx),
            worker: Some(worker_id),
            counters,
        }
    }

    /// Never waits for the sink or the worker.
    pub(crate) fn record(&self, event: RuntimeObservation) {
        let Some(tx) = &self.tx else {
            return;
        };
        match tx.try_send(event) {
            Ok(()) => {}
            Err(TrySendError::Full(_)) | Err(TrySendError::Disconnected(_)) => {
                self.counters.dropped.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    pub(crate) fn snapshot(&self) -> ObservationSnapshot {
        ObservationSnapshot {
            capacity: self.capacity,
            delivered: self.counters.delivered.load(Ordering::Relaxed),
            dropped: self.counters.dropped.load(Ordering::Relaxed),
            failed: self.counters.failed.load(Ordering::Relaxed),
        }
    }
}

impl Drop for ObservationHub {
    fn drop(&mut self) {
        // Never wait for user code in a destructor. Closing the sender lets a
        // normally returning sink drain accepted messages and exit on its own.
        // A worker stuck in a callback stays accounted as retired outside the
        // hub, including when its own callback drops the last Engine handle.
        self.tx.take();
        if let Some(worker_id) = self.worker.take() {
            retire_worker(worker_id);
        }
    }
}
