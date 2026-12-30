#![allow(dead_code)]

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Wake, Waker};

struct CountingWake {
    hits: Arc<AtomicUsize>,
    notify: Option<Arc<tokio::sync::Notify>>,
}

impl Wake for CountingWake {
    fn wake(self: Arc<Self>) {
        self.hits.fetch_add(1, Ordering::SeqCst);
        if let Some(notify) = &self.notify {
            notify.notify_one();
        }
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.hits.fetch_add(1, Ordering::SeqCst);
        if let Some(notify) = &self.notify {
            notify.notify_one();
        }
    }
}

pub fn counting_waker() -> (Waker, Arc<AtomicUsize>) {
    let hits = Arc::new(AtomicUsize::new(0));
    let waker = Waker::from(Arc::new(CountingWake {
        hits: Arc::clone(&hits),
        notify: None,
    }));
    (waker, hits)
}

/// Like [`counting_waker`], but also signals a `Notify` on every wake so a test
/// can wait for the real wake-up instead of guessing a yield count.
pub fn notifying_counting_waker() -> (Waker, Arc<AtomicUsize>, Arc<tokio::sync::Notify>) {
    let hits = Arc::new(AtomicUsize::new(0));
    let notify = Arc::new(tokio::sync::Notify::new());
    let waker = Waker::from(Arc::new(CountingWake {
        hits: Arc::clone(&hits),
        notify: Some(Arc::clone(&notify)),
    }));
    (waker, hits, notify)
}

struct RecordWake {
    log: Arc<Mutex<Vec<u64>>>,
    id: u64,
}

impl Wake for RecordWake {
    fn wake(self: Arc<Self>) {
        self.log.lock().unwrap().push(self.id);
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.log.lock().unwrap().push(self.id);
    }
}

pub fn recorder_waker(log: &Arc<Mutex<Vec<u64>>>, id: u64) -> Waker {
    Waker::from(Arc::new(RecordWake {
        log: Arc::clone(log),
        id,
    }))
}

/// Yields the current task until `done` holds, without wall-clock sleeps.
pub async fn wait_until(mut done: impl FnMut() -> bool, label: &str) {
    for _ in 0..10_000 {
        if done() {
            return;
        }
        tokio::task::yield_now().await;
    }
    panic!("condition did not settle without wall-clock waiting: {label}");
}
