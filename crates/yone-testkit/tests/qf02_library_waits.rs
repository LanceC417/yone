//! QF-02 boundary tests for waiting on Tokio synchronization libraries through
//! the explicit `RuntimeEnv` timeout seam.
//!
//! The manual-clock cases advance time explicitly; outer wall-clock timeouts
//! below are only failure guards, never the condition under test. ProbeEnv
//! observes instrumented timeout futures, not OS timers or kernel wait queues.

use std::future::Future;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use tokio::sync::{mpsc, oneshot, Mutex as AsyncMutex, Notify, Semaphore};
use yone_runtime::{RuntimeEnv, TokioEnv};
use yone_testkit::{ProbeEnv, ProbeSnapshot, TestEnv};

const BOUNDARY: Duration = Duration::from_secs(10);
const SAFETY: Duration = Duration::from_secs(5);
const YIELD_LIMIT: usize = 100_000;

fn poll_once<F: Future>(future: F) -> Poll<F::Output> {
    let mut future = Box::pin(future);
    let mut context = Context::from_waker(Waker::noop());
    future.as_mut().poll(&mut context)
}

async fn wait_until(label: &str, mut ready: impl FnMut() -> bool) {
    for _ in 0..YIELD_LIMIT {
        if ready() {
            return;
        }
        tokio::task::yield_now().await;
    }
    panic!("condition did not settle within {YIELD_LIMIT} yields: {label}");
}

#[tokio::test]
async fn exact_manual_deadline_cancels_tokio_library_waits_without_consuming_readiness() {
    let base = TestEnv::new();
    let clock = base.clock().clone();
    let env = ProbeEnv::new(base);

    let notify = Arc::new(Notify::new());
    let semaphore = Arc::new(Semaphore::new(1));
    let held_permit = semaphore
        .clone()
        .try_acquire_owned()
        .expect("the only semaphore permit is held by the test");
    let (sender, mut receiver) = mpsc::channel::<u32>(1);
    let (oneshot_sender, oneshot_receiver) = oneshot::channel::<u32>();
    let mutex = Arc::new(AsyncMutex::new(0u32));
    let held_guard = mutex.clone().lock_owned().await;

    let (notify_result, semaphore_result, receive_result, oneshot_result, mutex_result) = {
        let all = async {
            tokio::join!(
                env.timeout(BOUNDARY, notify.notified()),
                env.timeout(BOUNDARY, semaphore.clone().acquire_owned()),
                env.timeout(BOUNDARY, receiver.recv()),
                env.timeout(BOUNDARY, oneshot_receiver),
                env.timeout(BOUNDARY, mutex.clone().lock_owned()),
            )
        };
        let mut all = Box::pin(all);
        let mut context = Context::from_waker(Waker::noop());
        assert!(
            all.as_mut().poll(&mut context).is_pending(),
            "all five library waits must be pending while their resources are unavailable"
        );
        assert_eq!(clock.pending_timers(), 5);
        assert_eq!(clock.next_deadline(), Some(BOUNDARY));
        assert_eq!(
            env.snapshot(),
            ProbeSnapshot {
                timeouts_armed: 5,
                timeouts_active: 5,
                timeouts_peak: 5,
                ..ProbeSnapshot::default()
            }
        );

        let early = clock.advance(Duration::from_secs(9));
        assert!(early.released.is_empty());
        assert_eq!(clock.now(), Duration::from_secs(9));
        assert!(
            all.as_mut().poll(&mut context).is_pending(),
            "one unit before the deadline no library wait may complete"
        );
        assert_eq!(env.snapshot().timeouts_elapsed, 0);
        assert_eq!(env.snapshot().timeouts_active, 5);

        let exact = clock.advance(Duration::from_secs(1));
        assert_eq!(exact.from, Duration::from_secs(9));
        assert_eq!(exact.to, BOUNDARY);
        assert_eq!(exact.released.len(), 5);
        assert!(exact
            .released
            .iter()
            .all(|timer| timer.deadline == BOUNDARY && timer.woken_at == BOUNDARY));
        assert_eq!(clock.pending_timers(), 0);

        let Poll::Ready(results) = all.as_mut().poll(&mut context) else {
            panic!("exactly at the deadline all five waits must expire");
        };
        results
    };

    // On expiry each timeout owns an Elapsed error and drops only the wait.
    assert!(notify_result.is_err());
    assert!(semaphore_result.is_err());
    assert!(receive_result.is_err());
    assert!(oneshot_result.is_err());
    assert!(mutex_result.is_err());
    assert_eq!(
        env.snapshot(),
        ProbeSnapshot {
            timeouts_armed: 5,
            timeouts_peak: 5,
            timeouts_elapsed: 5,
            ..ProbeSnapshot::default()
        }
    );
    assert_eq!(clock.now(), BOUNDARY);
    assert_eq!(clock.pending_timers(), 0);
    assert!(clock.advance(BOUNDARY).released.is_empty());

    // Cancellation did not consume a notification: a fresh waiter gets a stored permit.
    notify.notify_one();
    assert!(matches!(poll_once(notify.notified()), Poll::Ready(())));

    // The timed-out acquire must be removed from the semaphore wait queue.
    assert!(semaphore.clone().try_acquire_owned().is_err());
    drop(held_permit);
    let permit = semaphore
        .clone()
        .try_acquire_owned()
        .expect("releasing the held permit leaves no stale acquire waiter");
    drop(permit);

    // The receiver was not dropped with its timeout, and no value was consumed.
    assert_eq!(sender.try_send(7), Ok(()));
    assert_eq!(receiver.try_recv(), Ok(7));

    // Dropping the timed-out oneshot receiver is observable to the sender.
    assert_eq!(oneshot_sender.send(11), Err(11));

    // A queued mutex waiter is removed on cancellation; ownership stays available.
    assert!(mutex.clone().try_lock_owned().is_err());
    drop(held_guard);
    let guard = mutex
        .clone()
        .try_lock_owned()
        .expect("cancelled mutex waiter must not remain queued");
    assert_eq!(*guard, 0);
}
async fn early_waits_leave_no_timer_on_adapter<E: RuntimeEnv + 'static>(base: E) {
    let env = ProbeEnv::new(base);
    let notify = Arc::new(Notify::new());
    let (started_sender, started_receiver) = oneshot::channel::<()>();
    let task_env = env.clone();
    let task_notify = notify.clone();
    let task = env.spawn(async move {
        let inner = async move {
            let _ = started_sender.send(());
            task_notify.notified().await;
        };
        task_env.timeout(Duration::from_secs(60), inner).await
    });
    tokio::time::timeout(SAFETY, started_receiver)
        .await
        .expect("library wait did not start")
        .expect("start signal channel closed");
    wait_until("timeout guard armed for started library wait", || {
        env.snapshot().timeouts_active == 1
    })
    .await;
    assert!(!task.is_finished(), "notification has not been sent yet");
    notify.notify_one();
    let result = tokio::time::timeout(SAFETY, task)
        .await
        .expect("notified wait did not finish")
        .expect("wait task panicked");
    assert_eq!(result, Ok(()));
    wait_until("completed timeout releases its guard", || {
        env.snapshot().timeouts_active == 0
    })
    .await;
    let snapshot = env.snapshot();
    assert_eq!(snapshot.timeouts_armed, 1);
    assert_eq!(snapshot.timeouts_peak, 1);
    assert_eq!(snapshot.timeouts_completed, 1);
    assert_eq!(snapshot.timeouts_elapsed, 0);
    assert_eq!(snapshot.timeouts_cancelled, 0);
    assert_eq!(snapshot.tasks_spawned, 1);
    assert_eq!(snapshot.tasks_completed, 1);
    assert_eq!(snapshot.tasks_cancelled, 0);
}

#[tokio::test]
async fn early_library_wait_completion_releases_timeout_on_both_adapters() {
    early_waits_leave_no_timer_on_adapter(TokioEnv::new()).await;
    let base = TestEnv::new();
    let clock = base.clock().clone();
    early_waits_leave_no_timer_on_adapter(base).await;
    assert_eq!(clock.now(), Duration::ZERO);
    assert_eq!(clock.pending_timers(), 0);
    assert_eq!(clock.next_deadline(), None);
}
async fn aborted_waits_leave_no_timer_on_adapter<E: RuntimeEnv + 'static>(base: E) {
    let env = ProbeEnv::new(base);
    let notify = Arc::new(Notify::new());
    let (started_sender, started_receiver) = oneshot::channel::<()>();
    let task_env = env.clone();
    let task_notify = notify.clone();
    let task = env.spawn(async move {
        let inner = async move {
            let _ = started_sender.send(());
            task_notify.notified().await;
        };
        task_env.timeout(Duration::from_secs(60), inner).await
    });
    tokio::time::timeout(SAFETY, started_receiver)
        .await
        .expect("library wait did not start")
        .expect("start signal channel closed");
    wait_until("timeout guard armed for started library wait", || {
        env.snapshot().timeouts_active == 1
    })
    .await;
    task.abort();
    let join_error = task
        .await
        .expect_err("aborted task must not report a timeout result");
    assert!(join_error.is_cancelled());
    wait_until("aborted wait releases task and timeout guards", || {
        let snapshot = env.snapshot();
        snapshot.tasks_active == 0 && snapshot.timeouts_active == 0
    })
    .await;
    assert_eq!(
        env.snapshot(),
        ProbeSnapshot {
            tasks_spawned: 1,
            tasks_peak: 1,
            tasks_cancelled: 1,
            timeouts_armed: 1,
            timeouts_peak: 1,
            timeouts_cancelled: 1,
            ..ProbeSnapshot::default()
        }
    );
    // No stale waiter consumed the notification after its timeout was aborted.
    notify.notify_one();
    assert!(matches!(poll_once(notify.notified()), Poll::Ready(())));
}

#[tokio::test]
async fn aborting_library_wait_cancels_timeout_and_waiter_on_both_adapters() {
    aborted_waits_leave_no_timer_on_adapter(TokioEnv::new()).await;
    let base = TestEnv::new();
    let clock = base.clock().clone();
    aborted_waits_leave_no_timer_on_adapter(base).await;
    assert_eq!(clock.now(), Duration::ZERO);
    assert_eq!(clock.pending_timers(), 0);
    assert_eq!(clock.next_deadline(), None);
}
