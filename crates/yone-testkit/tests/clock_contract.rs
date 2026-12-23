mod common;

use std::future::{poll_fn, Future};
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use common::{recorder_waker, wait_until};
use yone_runtime::RuntimeEnv;
use yone_testkit::{ManualClock, Sleep, TestEnv};

fn poll_sleep(sleep: &mut Sleep, waker: &Waker) -> Poll<()> {
    let mut cx = Context::from_waker(waker);
    Pin::new(sleep).poll(&mut cx)
}

#[test]
fn manual_advance_releases_due_timers_by_deadline_then_registration() {
    let clock = ManualClock::new();
    let log = Arc::new(Mutex::new(Vec::new()));
    assert_eq!(clock.now(), Duration::ZERO);
    assert_eq!(clock.pending_timers(), 0);
    assert_eq!(clock.next_deadline(), None);
    assert!(clock.advance_to_next().is_none());
    assert_eq!(clock.now(), Duration::ZERO);

    let mut at_10 = clock.sleep(Duration::from_secs(10));
    let mut at_20_first = clock.sleep(Duration::from_secs(20));
    let mut at_20_second = clock.sleep(Duration::from_secs(20));
    let mut at_30 = clock.sleep(Duration::from_secs(30));
    let wakers = [
        recorder_waker(&log, 10),
        recorder_waker(&log, 201),
        recorder_waker(&log, 202),
        recorder_waker(&log, 30),
    ];
    for (sleep, waker) in [
        (&mut at_10, &wakers[0]),
        (&mut at_20_first, &wakers[1]),
        (&mut at_20_second, &wakers[2]),
        (&mut at_30, &wakers[3]),
    ] {
        assert_eq!(poll_sleep(sleep, waker), Poll::Pending);
    }
    assert_eq!(clock.pending_timers(), 4);
    assert_eq!(clock.next_deadline(), Some(Duration::from_secs(10)));
    assert_eq!(clock.now(), Duration::ZERO);

    let early = clock.advance(Duration::from_secs(9));
    assert_eq!(early.from, Duration::ZERO);
    assert_eq!(early.to, Duration::from_secs(9));
    assert!(early.released.is_empty());
    assert_eq!(*log.lock().unwrap(), Vec::<u64>::new());
    assert_eq!(clock.pending_timers(), 4);

    let exact = clock.advance(Duration::from_secs(1));
    assert_eq!(exact.from, Duration::from_secs(9));
    assert_eq!(exact.to, Duration::from_secs(10));
    assert_eq!(exact.released.len(), 1);
    assert_eq!(exact.released[0].deadline, Duration::from_secs(10));
    assert_eq!(exact.released[0].woken_at, Duration::from_secs(10));
    assert_eq!(*log.lock().unwrap(), vec![10]);
    assert_eq!(poll_sleep(&mut at_10, &wakers[0]), Poll::Ready(()));
    assert_eq!(clock.pending_timers(), 3);

    let tied = clock.advance_to_next().expect("deadline at 20s");
    assert_eq!(tied.from, Duration::from_secs(10));
    assert_eq!(tied.to, Duration::from_secs(20));
    assert_eq!(tied.released.len(), 2);
    assert!(tied
        .released
        .iter()
        .all(|timer| timer.deadline == Duration::from_secs(20)));
    assert!(tied.released[0].sequence < tied.released[1].sequence);
    assert_eq!(tied.released[0].woken_at, Duration::from_secs(20));
    assert_eq!(*log.lock().unwrap(), vec![10, 201, 202]);
    assert_eq!(poll_sleep(&mut at_20_first, &wakers[1]), Poll::Ready(()));
    assert_eq!(poll_sleep(&mut at_20_second, &wakers[2]), Poll::Ready(()));
    assert_eq!(clock.pending_timers(), 1);
    assert_eq!(clock.next_deadline(), Some(Duration::from_secs(30)));

    let late = clock.advance(Duration::from_secs(11));
    assert_eq!(late.from, Duration::from_secs(20));
    assert_eq!(late.to, Duration::from_secs(31));
    assert_eq!(late.released.len(), 1);
    assert_eq!(late.released[0].deadline, Duration::from_secs(30));
    assert_eq!(late.released[0].woken_at, Duration::from_secs(31));
    assert_eq!(*log.lock().unwrap(), vec![10, 201, 202, 30]);
    assert_eq!(clock.pending_timers(), 0);
    assert_eq!(poll_sleep(&mut at_30, &wakers[3]), Poll::Ready(()));
}

#[test]
fn dropping_a_sleep_cancels_only_its_own_timer() {
    let clock = ManualClock::new();
    let log = Arc::new(Mutex::new(Vec::new()));
    let waker_keep = recorder_waker(&log, 1);
    let waker_cancel = recorder_waker(&log, 2);
    let mut keep = clock.sleep(Duration::from_secs(5));
    let mut cancel = clock.sleep(Duration::from_secs(5));
    assert_eq!(poll_sleep(&mut keep, &waker_keep), Poll::Pending);
    assert_eq!(poll_sleep(&mut cancel, &waker_cancel), Poll::Pending);
    assert_eq!(clock.pending_timers(), 2);

    drop(cancel);
    assert_eq!(clock.pending_timers(), 1);
    assert_eq!(clock.next_deadline(), Some(Duration::from_secs(5)));
    let report = clock.advance(Duration::from_secs(5));
    assert_eq!(report.released.len(), 1);
    assert_eq!(report.released[0].sequence, 0);
    assert_eq!(report.released[0].woken_at, Duration::from_secs(5));
    assert_eq!(*log.lock().unwrap(), vec![1]);
    assert_eq!(poll_sleep(&mut keep, &waker_keep), Poll::Ready(()));
    assert_eq!(clock.pending_timers(), 0);

    let mut abandoned = clock.sleep(Duration::from_secs(100));
    assert_eq!(poll_sleep(&mut abandoned, &waker_cancel), Poll::Pending);
    assert_eq!(clock.pending_timers(), 1);
    drop(abandoned);
    assert_eq!(clock.pending_timers(), 0);
    let quiet = clock.advance(Duration::from_secs(1000));
    assert!(quiet.released.is_empty());
    assert_eq!(*log.lock().unwrap(), vec![1]);
    assert!(clock.advance_to_next().is_none());
}

#[tokio::test]
async fn test_env_timeout_has_early_exact_and_late_boundaries_without_wall_sleep() {
    let env = TestEnv::new();
    let clock = env.clock().clone();
    let polls = Arc::new(AtomicUsize::new(0));
    let polls_inner = Arc::clone(&polls);
    let timed_env = env.clone();
    let timed = tokio::spawn(async move {
        timed_env
            .timeout(
                Duration::from_secs(10),
                poll_fn(move |_cx| {
                    polls_inner.fetch_add(1, Ordering::SeqCst);
                    Poll::<()>::Pending
                }),
            )
            .await
    });
    wait_until(|| polls.load(Ordering::SeqCst) > 0, "timeout inner poll").await;
    tokio::task::yield_now().await;
    assert_eq!(polls.load(Ordering::SeqCst), 1);
    assert_eq!(clock.next_deadline(), Some(Duration::from_secs(10)));
    assert_eq!(clock.pending_timers(), 1);

    clock.advance(Duration::from_secs(9));
    tokio::task::yield_now().await;
    assert!(!timed.is_finished());
    assert_eq!(polls.load(Ordering::SeqCst), 1);

    // Exactly on the deadline the timer wins and the inner future is not polled.
    clock.advance(Duration::from_secs(1));
    wait_until(|| timed.is_finished(), "deadline expiry").await;
    assert!(timed.await.unwrap().is_err());
    assert_eq!(polls.load(Ordering::SeqCst), 1);
    assert_eq!(clock.now(), Duration::from_secs(10));
    assert_eq!(clock.pending_timers(), 0);

    // A future that completes before its deadline releases the timer.
    let early_polls = Arc::new(AtomicUsize::new(0));
    let early_polls_inner = Arc::clone(&early_polls);
    let early_env = env.clone();
    let early = tokio::spawn(async move {
        let mut first = true;
        let work = poll_fn(move |cx| {
            early_polls_inner.fetch_add(1, Ordering::SeqCst);
            if first {
                first = false;
                cx.waker().wake_by_ref();
                Poll::Pending
            } else {
                Poll::Ready("completed")
            }
        });
        early_env.timeout(Duration::from_secs(10), work).await
    });
    wait_until(|| early.is_finished(), "early completion").await;
    assert_eq!(early.await.unwrap().unwrap(), "completed");
    assert_eq!(early_polls.load(Ordering::SeqCst), 2);
    assert_eq!(clock.now(), Duration::from_secs(10));
    assert_eq!(clock.pending_timers(), 0);

    // Aborting a blocked operation drops its timeout and cancels its timer.
    let cancel_polls = Arc::new(AtomicUsize::new(0));
    let cancel_polls_inner = Arc::clone(&cancel_polls);
    let cancel_env = env.clone();
    let cancelled = tokio::spawn(async move {
        cancel_env
            .timeout(
                Duration::from_secs(30),
                poll_fn(move |_cx| {
                    cancel_polls_inner.fetch_add(1, Ordering::SeqCst);
                    Poll::<()>::Pending
                }),
            )
            .await
            .expect("must not complete before deadline")
    });
    wait_until(
        || cancel_polls.load(Ordering::SeqCst) > 0,
        "cancelled inner poll",
    )
    .await;
    assert_eq!(clock.pending_timers(), 1);
    cancelled.abort();
    let join = cancelled.await;
    assert!(join.unwrap_err().is_cancelled());
    assert_eq!(clock.pending_timers(), 0);
    assert_eq!(clock.next_deadline(), None);
}
