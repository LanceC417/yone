//! Resource-lifetime probe contracts: task and timeout accounting, timeout
//! classification, engine cleanup, quota/observer forwarding, and real-clock
//! expiry. Wall-clock Tokio timeouts below are only outer safety bounds;
//! deterministic timeout assertions are driven by explicit polling or the
//! manual clock.

use std::future::Future;
use std::net::{Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::sync::oneshot;
use tokio::task::JoinSet;
use yone_core::{parse_config, Config};
use yone_runtime::{
    Elapsed, Engine, ObservationSink, ObservationSnapshot, ObservedOutcome, RuntimeEnv,
    RuntimeObservation, TokioEnv,
};
use yone_testkit::{
    FaultEnv, FaultPlan, OperationFaultKind, OperationFaultRule, ProbeEnv, ProbeSnapshot, TestEnv,
};

const WAIT: Duration = Duration::from_secs(5);
const YIELD_LIMIT: usize = 100_000;

fn loopback() -> SocketAddr {
    SocketAddr::from((Ipv4Addr::LOCALHOST, 0))
}

fn config() -> Config {
    parse_config("mode: rule\nmixed-port: 0\nrules:\n  - MATCH,DIRECT\n").unwrap()
}

fn config_with_reject() -> Config {
    parse_config(
        "mode: rule\nmixed-port: 0\nrules:\n  - DOMAIN,blocked.invalid,REJECT\n  - MATCH,DIRECT\n",
    )
    .unwrap()
}

fn poll_once<F: Future + ?Sized>(future: Pin<&mut F>) -> Poll<F::Output> {
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    future.poll(&mut cx)
}

async fn wait_until<E: RuntimeEnv>(env: &E, label: &str, mut ready: impl FnMut() -> bool) {
    for _ in 0..YIELD_LIMIT {
        if ready() {
            return;
        }
        env.yield_now().await;
    }
    panic!("condition did not settle within {YIELD_LIMIT} yields: {label}");
}

async fn bounded<F: Future>(future: F) -> F::Output {
    tokio::time::timeout(WAIT, future)
        .await
        .expect("outer wall-clock safety timeout expired")
}

async fn read_head<S: AsyncRead + Unpin>(stream: &mut S) -> Vec<u8> {
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while head.len() < 8192 {
        stream
            .read_exact(&mut byte)
            .await
            .expect("read response head");
        head.push(byte[0]);
        if head.ends_with(b"\r\n\r\n") {
            return head;
        }
    }
    panic!(
        "response head exceeded bound: {:?}",
        String::from_utf8_lossy(&head)
    );
}

async fn read_all<S: AsyncRead + Unpin>(stream: &mut S) -> Vec<u8> {
    let mut body = Vec::new();
    stream
        .read_to_end(&mut body)
        .await
        .expect("read response body");
    body
}

#[tokio::test]
async fn task_probe_tracks_spawn_spawn_tracked_completion_and_abort_all() {
    let probe = ProbeEnv::new(TestEnv::new());
    assert_eq!(probe.snapshot(), ProbeSnapshot::default());
    assert!(format!("{probe:?}").starts_with("ProbeEnv"));
    let cloned = probe.clone();

    let value = probe.spawn(async { 7u8 }).await.expect("spawn task joins");
    assert_eq!(value, 7);
    assert_eq!(cloned.snapshot(), probe.snapshot());
    assert_eq!(
        probe.snapshot(),
        ProbeSnapshot {
            tasks_spawned: 1,
            tasks_peak: 1,
            tasks_completed: 1,
            ..ProbeSnapshot::default()
        }
    );

    let aborted = probe.spawn(std::future::pending::<()>());
    assert_eq!(
        probe.snapshot(),
        ProbeSnapshot {
            tasks_spawned: 2,
            tasks_active: 1,
            tasks_peak: 1,
            tasks_completed: 1,
            ..ProbeSnapshot::default()
        }
    );
    aborted.abort();
    let error = aborted.await.expect_err("aborted spawn returns JoinError");
    assert!(error.is_cancelled());
    wait_until(&probe, "aborted spawn releases its guard", || {
        probe.snapshot().tasks_active == 0
    })
    .await;
    assert_eq!(
        probe.snapshot(),
        ProbeSnapshot {
            tasks_spawned: 2,
            tasks_peak: 1,
            tasks_completed: 1,
            tasks_cancelled: 1,
            ..ProbeSnapshot::default()
        }
    );

    let mut tasks = JoinSet::new();
    probe.spawn_tracked(&mut tasks, std::future::pending::<()>());
    probe.spawn_tracked(&mut tasks, std::future::pending::<()>());
    assert_eq!(
        probe.snapshot(),
        ProbeSnapshot {
            tasks_spawned: 4,
            tasks_active: 2,
            tasks_peak: 2,
            tasks_completed: 1,
            tasks_cancelled: 1,
            tracked_len: 2,
            tracked_peak: 2,
            ..ProbeSnapshot::default()
        }
    );
    tasks.abort_all();
    let mut joined = 0usize;
    while let Some(result) = tasks.join_next().await {
        let error = result.expect_err("aborted tracked task returns JoinError");
        assert!(error.is_cancelled());
        joined += 1;
    }
    assert_eq!(joined, 2);
    wait_until(&probe, "abort_all releases tracked guards", || {
        probe.snapshot().tasks_active == 0
    })
    .await;
    assert_eq!(
        probe.snapshot(),
        ProbeSnapshot {
            tasks_spawned: 4,
            tasks_peak: 2,
            tasks_completed: 1,
            tasks_cancelled: 3,
            tracked_len: 2,
            tracked_peak: 2,
            ..ProbeSnapshot::default()
        }
    );

    let mut done = JoinSet::new();
    probe.spawn_tracked(&mut done, async {});
    let armed = probe.snapshot();
    assert_eq!(
        (
            armed.tasks_spawned,
            armed.tasks_active,
            armed.tasks_peak,
            armed.tasks_completed,
            armed.tasks_cancelled,
        ),
        (5, 1, 2, 1, 3)
    );
    assert!(done.join_next().await.expect("tracked task joins").is_ok());
    wait_until(&probe, "completed tracked task releases guard", || {
        probe.snapshot().tasks_active == 0
    })
    .await;
    assert_eq!(
        probe.snapshot(),
        ProbeSnapshot {
            tasks_spawned: 5,
            tasks_peak: 2,
            tasks_completed: 2,
            tasks_cancelled: 3,
            tracked_len: 1,
            tracked_peak: 2,
            ..ProbeSnapshot::default()
        }
    );

    // Dropping a JoinHandle detaches rather than cancels: the task stays active
    // until its own future completes, and completion (not the handle) releases it.
    let (tx, rx) = oneshot::channel::<()>();
    let detached = probe.spawn(async move {
        let _ = rx.await;
    });
    assert_eq!(
        (
            probe.snapshot().tasks_spawned,
            probe.snapshot().tasks_active
        ),
        (6, 1)
    );
    drop(detached);
    assert_eq!(probe.snapshot().tasks_active, 1);
    tx.send(()).expect("detached task receiver is alive");
    wait_until(&probe, "detached task completes", || {
        probe.snapshot().tasks_completed == 3 && probe.snapshot().tasks_active == 0
    })
    .await;
    assert_eq!(
        probe.snapshot(),
        ProbeSnapshot {
            tasks_spawned: 6,
            tasks_peak: 2,
            tasks_completed: 3,
            tasks_cancelled: 3,
            tracked_len: 1,
            tracked_peak: 2,
            ..ProbeSnapshot::default()
        }
    );
    assert_eq!(
        probe.snapshot().tasks_completed + probe.snapshot().tasks_cancelled,
        probe.snapshot().tasks_spawned
    );
}

#[tokio::test]
async fn task_probe_releases_guards_aborted_or_dropped_before_first_poll() {
    let probe = ProbeEnv::new(TestEnv::new());

    let ran = Arc::new(AtomicBool::new(false));
    let flag = ran.clone();
    let handle = probe.spawn(async move {
        flag.store(true, Ordering::SeqCst);
        std::future::pending::<()>().await;
    });
    assert_eq!(
        probe.snapshot(),
        ProbeSnapshot {
            tasks_spawned: 1,
            tasks_active: 1,
            tasks_peak: 1,
            ..ProbeSnapshot::default()
        }
    );
    assert!(!ran.load(Ordering::SeqCst));
    handle.abort();
    let error = handle
        .await
        .expect_err("spawn aborted before first poll returns JoinError");
    assert!(error.is_cancelled());
    assert!(
        !ran.load(Ordering::SeqCst),
        "aborted spawn must never be polled"
    );
    wait_until(&probe, "unpolled aborted spawn released", || {
        probe.snapshot().tasks_active == 0
    })
    .await;
    assert_eq!(
        probe.snapshot(),
        ProbeSnapshot {
            tasks_spawned: 1,
            tasks_peak: 1,
            tasks_cancelled: 1,
            ..ProbeSnapshot::default()
        }
    );

    let ran_tracked = Arc::new(AtomicBool::new(false));
    let flag = ran_tracked.clone();
    let mut tasks = JoinSet::new();
    probe.spawn_tracked(&mut tasks, async move {
        flag.store(true, Ordering::SeqCst);
        std::future::pending::<()>().await;
    });
    assert_eq!(
        (
            probe.snapshot().tasks_spawned,
            probe.snapshot().tasks_active,
            probe.snapshot().tasks_cancelled,
        ),
        (2, 1, 1)
    );
    assert!(!ran_tracked.load(Ordering::SeqCst));
    tasks.abort_all();
    let error = tasks
        .join_next()
        .await
        .expect("aborted tracked task remains joinable")
        .expect_err("aborted tracked task returns JoinError");
    assert!(error.is_cancelled());
    assert!(tasks.join_next().await.is_none());
    assert!(
        !ran_tracked.load(Ordering::SeqCst),
        "task aborted before first poll must never be polled"
    );
    wait_until(&probe, "unpolled abort_all task released", || {
        probe.snapshot().tasks_active == 0
    })
    .await;
    assert_eq!(
        probe.snapshot(),
        ProbeSnapshot {
            tasks_spawned: 2,
            tasks_peak: 1,
            tasks_cancelled: 2,
            tracked_len: 1,
            tracked_peak: 1,
            ..ProbeSnapshot::default()
        }
    );

    let ran_drop = Arc::new(AtomicBool::new(false));
    let flag = ran_drop.clone();
    let mut dropped = JoinSet::new();
    probe.spawn_tracked(&mut dropped, async move {
        flag.store(true, Ordering::SeqCst);
        std::future::pending::<()>().await;
    });
    assert_eq!(probe.snapshot().tasks_active, 1);
    assert!(!ran_drop.load(Ordering::SeqCst));
    drop(dropped);
    assert!(
        !ran_drop.load(Ordering::SeqCst),
        "dropping a JoinSet before first poll must not run its futures"
    );
    wait_until(&probe, "dropped JoinSet task released", || {
        probe.snapshot().tasks_active == 0
    })
    .await;
    assert_eq!(
        probe.snapshot(),
        ProbeSnapshot {
            tasks_spawned: 3,
            tasks_peak: 1,
            tasks_cancelled: 3,
            tracked_len: 1,
            tracked_peak: 1,
            ..ProbeSnapshot::default()
        }
    );
}

#[tokio::test]
async fn timeout_probe_classifies_manual_outcomes_and_preserves_deadline_tie() {
    let env = TestEnv::new();
    let probe = ProbeEnv::new(env.clone());
    assert_eq!(probe.snapshot(), ProbeSnapshot::default());

    // Inner ready before any poll or clock movement: Ok/completed.
    let early = probe.timeout(Duration::from_secs(5), async { 11u32 }).await;
    assert_eq!(early, Ok(11));
    assert_eq!(env.clock().pending_timers(), 0);
    assert_eq!(
        probe.snapshot(),
        ProbeSnapshot {
            timeouts_armed: 1,
            timeouts_peak: 1,
            timeouts_completed: 1,
            ..ProbeSnapshot::default()
        }
    );

    // At the exact deadline both the inner sleeper and TestEnv's deadline are
    // ready. TestEnv polls its deadline first, so Elapsed must still win and
    // the inner future must not be polled on the tie.
    let deadline = Duration::from_secs(10);
    let inner_ready = Arc::new(AtomicBool::new(false));
    let flag = inner_ready.clone();
    let sleeper = env.clock().sleep(deadline);
    let tie_inner = async move {
        sleeper.await;
        flag.store(true, Ordering::SeqCst);
        99u32
    };
    let mut tie = Box::pin(probe.timeout(deadline, tie_inner));
    assert!(poll_once(tie.as_mut()).is_pending());
    assert_eq!(env.clock().pending_timers(), 2);
    env.clock().advance(deadline);
    assert_eq!(env.clock().pending_timers(), 0);
    assert_eq!(poll_once(tie.as_mut()), Poll::Ready(Err(Elapsed)));
    assert!(!inner_ready.load(Ordering::SeqCst));
    drop(tie);
    assert_eq!(
        probe.snapshot(),
        ProbeSnapshot {
            timeouts_armed: 2,
            timeouts_peak: 1,
            timeouts_completed: 1,
            timeouts_elapsed: 1,
            ..ProbeSnapshot::default()
        }
    );

    // An inner wakeup before the deadline completes the timeout and removes
    // its manual-clock timer.
    let (tx, rx) = oneshot::channel::<u32>();
    let wake_inner = async move { rx.await.expect("probe keeps the inner future alive") };
    let mut waking = Box::pin(probe.timeout(Duration::from_secs(30), wake_inner));
    assert!(poll_once(waking.as_mut()).is_pending());
    assert_eq!(
        (
            probe.snapshot().timeouts_armed,
            probe.snapshot().timeouts_active,
            probe.snapshot().timeouts_peak,
            probe.snapshot().timeouts_completed,
            probe.snapshot().timeouts_elapsed,
            probe.snapshot().timeouts_cancelled,
        ),
        (3, 1, 1, 1, 1, 0)
    );
    assert_eq!(env.clock().pending_timers(), 1);
    tx.send(42).expect("oneshot receiver is alive");
    assert_eq!(poll_once(waking.as_mut()), Poll::Ready(Ok(42)));
    assert_eq!(env.clock().pending_timers(), 0);
    drop(waking);
    assert_eq!(
        probe.snapshot(),
        ProbeSnapshot {
            timeouts_armed: 3,
            timeouts_peak: 1,
            timeouts_completed: 2,
            timeouts_elapsed: 1,
            ..ProbeSnapshot::default()
        }
    );

    // Polled pending then dropped by the outer caller: cancelled, never
    // elapsed later, and its registered timer is removed.
    {
        let mut pending =
            Box::pin(probe.timeout(Duration::from_secs(30), std::future::pending::<()>()));
        assert!(poll_once(pending.as_mut()).is_pending());
        assert_eq!(env.clock().pending_timers(), 1);
        assert_eq!(probe.snapshot().timeouts_active, 1);
    }
    assert_eq!(env.clock().pending_timers(), 0);
    assert_eq!(
        probe.snapshot(),
        ProbeSnapshot {
            timeouts_armed: 4,
            timeouts_peak: 1,
            timeouts_completed: 2,
            timeouts_elapsed: 1,
            timeouts_cancelled: 1,
            ..ProbeSnapshot::default()
        }
    );

    // Dropped before its first poll: still counted as armed at creation and
    // released as cancelled on drop without registering a manual timer.
    {
        let unpolled = probe.timeout(Duration::from_secs(30), async { 5u8 });
        assert_eq!(
            (
                probe.snapshot().timeouts_armed,
                probe.snapshot().timeouts_active,
            ),
            (5, 1)
        );
        assert_eq!(env.clock().pending_timers(), 0);
        drop(unpolled);
    }
    assert_eq!(
        probe.snapshot(),
        ProbeSnapshot {
            timeouts_armed: 5,
            timeouts_peak: 1,
            timeouts_completed: 2,
            timeouts_elapsed: 1,
            timeouts_cancelled: 2,
            ..ProbeSnapshot::default()
        }
    );

    // Two concurrently pending timeouts raise the peak; dropping their outer
    // join future cancels both and returns active to zero.
    let first = probe.timeout(Duration::from_secs(40), std::future::pending::<()>());
    let second = probe.timeout(Duration::from_secs(40), std::future::pending::<()>());
    let mut pair = Box::pin(async move { tokio::join!(first, second) });
    assert!(poll_once(pair.as_mut()).is_pending());
    assert_eq!(env.clock().pending_timers(), 2);
    assert_eq!(
        probe.snapshot(),
        ProbeSnapshot {
            timeouts_armed: 7,
            timeouts_active: 2,
            timeouts_peak: 2,
            timeouts_completed: 2,
            timeouts_elapsed: 1,
            timeouts_cancelled: 2,
            ..ProbeSnapshot::default()
        }
    );
    drop(pair);
    assert_eq!(env.clock().pending_timers(), 0);
    assert_eq!(
        probe.snapshot(),
        ProbeSnapshot {
            timeouts_armed: 7,
            timeouts_peak: 2,
            timeouts_completed: 2,
            timeouts_elapsed: 1,
            timeouts_cancelled: 4,
            ..ProbeSnapshot::default()
        }
    );
    assert_eq!(
        probe.snapshot().timeouts_completed
            + probe.snapshot().timeouts_elapsed
            + probe.snapshot().timeouts_cancelled,
        probe.snapshot().timeouts_armed
    );
    assert_eq!(probe.snapshot().tasks_spawned, 0);
}

#[tokio::test]
async fn tokio_timeout_probe_cleans_up_real_expiry_completion_and_outer_cancel() {
    let probe = ProbeEnv::new(TokioEnv::new());
    assert_eq!(probe.snapshot(), ProbeSnapshot::default());

    // Real pending timeout expires on its own; the outer bound is only a
    // safety net for the test harness.
    let expired =
        bounded(probe.timeout(Duration::from_millis(20), std::future::pending::<()>())).await;
    assert_eq!(expired, Err(Elapsed));
    assert_eq!(
        probe.snapshot(),
        ProbeSnapshot {
            timeouts_armed: 1,
            timeouts_peak: 1,
            timeouts_elapsed: 1,
            ..ProbeSnapshot::default()
        }
    );

    let early = bounded(probe.timeout(Duration::from_secs(30), async { 9u8 })).await;
    assert_eq!(early, Ok(9));
    assert_eq!(
        probe.snapshot(),
        ProbeSnapshot {
            timeouts_armed: 2,
            timeouts_peak: 1,
            timeouts_completed: 1,
            timeouts_elapsed: 1,
            ..ProbeSnapshot::default()
        }
    );

    // Inner wakeup well before a long real deadline completes normally.
    let (tx, rx) = oneshot::channel::<u16>();
    let wake_inner = async move { rx.await.expect("receiver alive") };
    let mut waking = Box::pin(probe.timeout(Duration::from_secs(30), wake_inner));
    assert!(poll_once(waking.as_mut()).is_pending());
    assert_eq!(probe.snapshot().timeouts_active, 1);
    tx.send(77).expect("oneshot sender succeeds");
    let value = bounded(waking.as_mut()).await;
    assert_eq!(value, Ok(77));
    assert_eq!(
        probe.snapshot(),
        ProbeSnapshot {
            timeouts_armed: 3,
            timeouts_peak: 1,
            timeouts_completed: 2,
            timeouts_elapsed: 1,
            ..ProbeSnapshot::default()
        }
    );

    // Outer cancellation drops two pending probe timeouts before their long
    // deadlines; the real inner timers must not leave probe active counts.
    let first = probe.timeout(Duration::from_secs(30), std::future::pending::<()>());
    let second = probe.timeout(Duration::from_secs(30), std::future::pending::<()>());
    let armed = probe.snapshot();
    assert_eq!(
        (
            armed.timeouts_armed,
            armed.timeouts_active,
            armed.timeouts_peak,
            armed.timeouts_completed,
            armed.timeouts_elapsed,
            armed.timeouts_cancelled,
        ),
        (5, 2, 2, 2, 1, 0)
    );
    let joined = async move { tokio::join!(first, second) };
    let outer = bounded(tokio::time::timeout(Duration::from_millis(25), joined)).await;
    assert!(
        outer.is_err(),
        "outer Tokio timeout must cancel both probe timeouts"
    );
    assert_eq!(
        probe.snapshot(),
        ProbeSnapshot {
            timeouts_armed: 5,
            timeouts_peak: 2,
            timeouts_completed: 2,
            timeouts_elapsed: 1,
            timeouts_cancelled: 2,
            ..ProbeSnapshot::default()
        }
    );
    assert_eq!(probe.snapshot().tasks_spawned, 0);
    assert_eq!(probe.snapshot().tasks_active, 0);
}

async fn engine_lifecycle_contract<E>(base: E)
where
    E: RuntimeEnv,
{
    let raw = base.clone();
    let probe = ProbeEnv::new(base);
    let engine = Engine::with_env(config_with_reject(), probe.clone());
    let started = bounded(engine.start()).await.expect("engine starts");
    assert_eq!(started.state, "running");
    let proxy: SocketAddr = started
        .mixed_address
        .expect("engine reported bound address")
        .parse()
        .expect("bound address is a socket address");
    assert_eq!(probe.session_limit(), raw.session_limit());
    assert_eq!(engine.resources().limit, raw.session_limit());
    assert!(probe.observation_target().is_none());
    assert_eq!(
        probe.snapshot(),
        ProbeSnapshot {
            tasks_spawned: 1,
            tasks_active: 1,
            tasks_peak: 1,
            ..ProbeSnapshot::default()
        }
    );

    let (backend_listener, backend_addr) = bounded(raw.bind(loopback()))
        .await
        .expect("bind raw echo backend");
    let backend_env = raw.clone();
    let backend = raw.spawn(async move {
        let (mut upstream, _) = backend_env
            .accept(&backend_listener)
            .await
            .expect("accept raw echo backend");
        let mut buf = [0u8; 64];
        loop {
            match upstream.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if upstream.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            }
        }
    });

    // Direct HTTP CONNECT relay succeeds and echoes payload through the proxy.
    let mut client = bounded(raw.connect(proxy))
        .await
        .expect("connect proxy client");
    let request = format!("CONNECT {backend_addr} HTTP/1.1\r\nHost: {backend_addr}\r\n\r\n");
    bounded(client.write_all(request.as_bytes()))
        .await
        .expect("write CONNECT request");
    let head = bounded(read_head(&mut client)).await;
    assert!(
        head.starts_with(b"HTTP/1.1 200 Connection Established\r\n"),
        "unexpected CONNECT response: {}",
        String::from_utf8_lossy(&head)
    );
    let payload = b"resource-probe-echo";
    bounded(client.write_all(payload))
        .await
        .expect("write tunnel payload");
    let mut echoed = vec![0u8; payload.len()];
    bounded(client.read_exact(&mut echoed))
        .await
        .expect("read tunnel echo");
    assert_eq!(echoed.as_slice(), payload);

    // While the relay is held open: accept loop + handler task are active.
    // First-byte, outer negotiation and nested dial deadlines all completed;
    // no handshake deadline is allowed to remain armed over active relay I/O.
    assert_eq!(
        probe.snapshot(),
        ProbeSnapshot {
            tasks_spawned: 2,
            tasks_active: 2,
            tasks_peak: 2,
            tasks_completed: 0,
            tasks_cancelled: 0,
            timeouts_armed: 3,
            timeouts_active: 0,
            timeouts_peak: 2,
            timeouts_completed: 3,
            timeouts_elapsed: 0,
            timeouts_cancelled: 0,
            tracked_len: 1,
            tracked_peak: 1,
        }
    );
    let active_resources = engine.resources();
    assert_eq!(active_resources.active, 1);
    assert_eq!(active_resources.acquired_total, 1);
    assert_eq!(active_resources.released_total, 0);
    assert_eq!(engine.status().stats.accepted, 1);
    assert_eq!(engine.status().stats.active, 1);
    assert_eq!(engine.status().stats.direct, 0);

    drop(client);
    wait_until(&raw, "direct relay handler cleanup", || {
        let snap = probe.snapshot();
        let stats = engine.status().stats;
        let resources = engine.resources();
        stats.accepted == 1
            && stats.direct == 1
            && stats.failed == 0
            && stats.active == 0
            && resources.active == 0
            && resources.acquired_total == 1
            && resources.released_total == 1
            && snap.tasks_spawned == 2
            && snap.tasks_active == 1
            && snap.tasks_peak == 2
            && snap.tasks_completed == 1
            && snap.tasks_cancelled == 0
            && snap.timeouts_armed == 3
            && snap.timeouts_active == 0
            && snap.timeouts_peak == 2
            && snap.timeouts_completed == 3
            && snap.timeouts_elapsed == 0
            && snap.timeouts_cancelled == 0
    })
    .await;
    bounded(backend).await.expect("raw echo backend joins");
    let stats = engine.status().stats;
    assert_eq!(stats.bytes_up, payload.len() as u64);
    assert_eq!(stats.bytes_down, payload.len() as u64);

    // Malformed HTTP receives 400 and never arms a dial timeout.
    let mut malformed = bounded(raw.connect(proxy))
        .await
        .expect("connect malformed client");
    bounded(malformed.write_all(b"BROKEN\r\n\r\n"))
        .await
        .expect("write malformed request");
    let response = bounded(read_all(&mut malformed)).await;
    assert!(
        response.starts_with(b"HTTP/1.1 400 Bad Request\r\n"),
        "unexpected malformed response: {}",
        String::from_utf8_lossy(&response)
    );
    wait_until(&raw, "malformed handler cleanup", || {
        let snap = probe.snapshot();
        let stats = engine.status().stats;
        let resources = engine.resources();
        stats.accepted == 2
            && stats.direct == 1
            && stats.failed == 1
            && stats.rejected == 0
            && stats.active == 0
            && resources.active == 0
            && resources.acquired_total == 2
            && resources.released_total == 2
            && snap.tasks_spawned == 3
            && snap.tasks_active == 1
            && snap.tasks_peak == 2
            && snap.tasks_completed == 2
            && snap.tasks_cancelled == 0
            && snap.timeouts_armed == 5
            && snap.timeouts_active == 0
            && snap.timeouts_peak == 2
            && snap.timeouts_completed == 5
            && snap.timeouts_elapsed == 0
            && snap.timeouts_cancelled == 0
    })
    .await;

    // Explicit REJECT returns 403 and never arms a dial timeout.
    let mut rejected = bounded(raw.connect(proxy))
        .await
        .expect("connect rejected client");
    bounded(
        rejected.write_all(
            b"CONNECT blocked.invalid:443 HTTP/1.1\r\nHost: blocked.invalid:443\r\n\r\n",
        ),
    )
    .await
    .expect("write rejected request");
    let response = bounded(read_all(&mut rejected)).await;
    assert!(
        response.starts_with(b"HTTP/1.1 403 Forbidden\r\n"),
        "unexpected rejected response: {}",
        String::from_utf8_lossy(&response)
    );
    wait_until(&raw, "rejected handler cleanup", || {
        let snap = probe.snapshot();
        let stats = engine.status().stats;
        let resources = engine.resources();
        stats.accepted == 3
            && stats.direct == 1
            && stats.failed == 1
            && stats.rejected == 1
            && stats.active == 0
            && resources.active == 0
            && resources.acquired_total == 3
            && resources.released_total == 3
            && snap.tasks_spawned == 4
            && snap.tasks_active == 1
            && snap.tasks_peak == 2
            && snap.tasks_completed == 3
            && snap.tasks_cancelled == 0
            && snap.timeouts_armed == 7
            && snap.timeouts_active == 0
            && snap.timeouts_peak == 2
            && snap.timeouts_completed == 7
            && snap.timeouts_elapsed == 0
            && snap.timeouts_cancelled == 0
    })
    .await;

    // Hold a partial handshake with its first-byte timeout pending, then stop:
    // the accept loop completes and the aborted handler cancels its active
    // timeout instead of leaking active counts or a manual-clock timer.
    let held = bounded(raw.connect(proxy))
        .await
        .expect("connect held client");
    wait_until(&raw, "partial handshake arms probe timeout", || {
        let snap = probe.snapshot();
        let stats = engine.status().stats;
        let resources = engine.resources();
        stats.accepted == 4
            && stats.active == 1
            && resources.active == 1
            && resources.acquired_total == 4
            && resources.released_total == 3
            && snap.tasks_spawned == 5
            && snap.tasks_active == 2
            && snap.tasks_peak == 2
            && snap.tasks_completed == 3
            && snap.tasks_cancelled == 0
            && snap.timeouts_armed == 8
            && snap.timeouts_active == 1
            && snap.timeouts_peak == 2
            && snap.timeouts_completed == 7
            && snap.timeouts_elapsed == 0
            && snap.timeouts_cancelled == 0
    })
    .await;
    let stopped = bounded(engine.stop()).await;
    assert_eq!(stopped.state, "stopped");
    assert_eq!(stopped.mixed_address, None);
    assert_eq!(stopped.stats.accepted, 4);
    assert_eq!(stopped.stats.active, 0);
    assert_eq!(stopped.stats.direct, 1);
    assert_eq!(stopped.stats.failed, 1);
    assert_eq!(stopped.stats.rejected, 1);
    assert_eq!(stopped.stats.cancelled, 1);
    assert_eq!(stopped.stats.unsupported, 0);
    assert_eq!(engine.status(), stopped);
    assert_eq!(
        probe.snapshot(),
        ProbeSnapshot {
            tasks_spawned: 5,
            tasks_active: 0,
            tasks_peak: 2,
            tasks_completed: 4,
            tasks_cancelled: 1,
            timeouts_armed: 8,
            timeouts_active: 0,
            timeouts_peak: 2,
            timeouts_completed: 7,
            timeouts_elapsed: 0,
            timeouts_cancelled: 1,
            tracked_len: 0,
            tracked_peak: 1,
        }
    );
    let resources = engine.resources();
    assert_eq!(resources.limit, raw.session_limit());
    assert_eq!(resources.active, 0);
    assert_eq!(resources.waiting, 0);
    assert_eq!(resources.acquired_total, 4);
    assert_eq!(resources.released_total, 4);
    assert_eq!(resources.peak, 1);
    drop(held);
}

#[tokio::test]
async fn engine_forward_reject_malformed_and_stop_cleanup_on_both_adapters() {
    engine_lifecycle_contract(TokioEnv::new()).await;
    let base = TestEnv::new();
    let clock = base.clock().clone();
    engine_lifecycle_contract(base).await;
    assert_eq!(clock.pending_timers(), 0);
}

async fn stalled_dial_stop_contract<E>(base: E)
where
    E: RuntimeEnv,
    E::Listener: Sync,
{
    let raw = base.clone();
    let target = SocketAddr::from(([127, 0, 0, 1], 9));
    let plan = FaultPlan::new().with_operation(OperationFaultRule::connect(
        target,
        0,
        OperationFaultKind::Stall,
    ));
    let probe = ProbeEnv::new(FaultEnv::with_plan(base, plan.clone()));
    let engine = Engine::with_env(config(), probe.clone());
    let started = bounded(engine.start())
        .await
        .expect("engine starts with stalled dial plan");
    let proxy: SocketAddr = started
        .mixed_address
        .expect("engine reported bound address")
        .parse()
        .expect("bound address is a socket address");
    assert_eq!(
        probe.snapshot(),
        ProbeSnapshot {
            tasks_spawned: 1,
            tasks_active: 1,
            tasks_peak: 1,
            ..ProbeSnapshot::default()
        }
    );

    let mut client = bounded(raw.connect(proxy))
        .await
        .expect("connect proxy client");
    bounded(client.write_all(b"CONNECT 127.0.0.1:9 HTTP/1.1\r\nHost: 127.0.0.1:9\r\n\r\n"))
        .await
        .expect("write CONNECT to stalled target");
    wait_until(&raw, "stalled dial reached and observed", || {
        let snap = probe.snapshot();
        let stats = engine.status().stats;
        let resources = engine.resources();
        plan.operation_hits().len() == 1
            && stats.accepted == 1
            && stats.active == 1
            && resources.active == 1
            && resources.acquired_total == 1
            && resources.released_total == 0
            && snap.tasks_spawned == 2
            && snap.tasks_active == 2
            && snap.tasks_peak == 2
            && snap.tasks_completed == 0
            && snap.tasks_cancelled == 0
            && snap.timeouts_armed == 3
            && snap.timeouts_active == 2
            && snap.timeouts_peak == 2
            && snap.timeouts_completed == 1
            && snap.timeouts_elapsed == 0
            && snap.timeouts_cancelled == 0
    })
    .await;

    let stopped = bounded(engine.stop()).await;
    assert_eq!(stopped.state, "stopped");
    assert_eq!(stopped.stats.accepted, 1);
    assert_eq!(stopped.stats.active, 0);
    assert_eq!(stopped.stats.cancelled, 1);
    assert_eq!(stopped.stats.direct, 0);
    assert_eq!(stopped.stats.failed, 0);
    assert_eq!(stopped.stats.rejected, 0);
    assert_eq!(stopped.stats.unsupported, 0);
    assert_eq!(
        probe.snapshot(),
        ProbeSnapshot {
            tasks_spawned: 2,
            tasks_active: 0,
            tasks_peak: 2,
            tasks_completed: 1,
            tasks_cancelled: 1,
            timeouts_armed: 3,
            timeouts_active: 0,
            timeouts_peak: 2,
            timeouts_completed: 1,
            timeouts_elapsed: 0,
            timeouts_cancelled: 2,
            tracked_len: 0,
            tracked_peak: 1,
        }
    );
    let resources = engine.resources();
    assert_eq!(resources.limit, raw.session_limit());
    assert_eq!(resources.active, 0);
    assert_eq!(resources.waiting, 0);
    assert_eq!(resources.acquired_total, 1);
    assert_eq!(resources.released_total, 1);
    assert_eq!(resources.peak, 1);
    assert_eq!(plan.operation_hits().len(), 1);
    plan.assert_exhausted()
        .expect("only the one stalled connect hit");
    drop(client);
}

#[tokio::test]
async fn engine_stop_cancels_nested_timeouts_with_fault_env_on_both_adapters() {
    stalled_dial_stop_contract(TokioEnv::new()).await;
    let base = TestEnv::new();
    let clock = base.clock().clone();
    stalled_dial_stop_contract(base).await;
    assert_eq!(clock.pending_timers(), 0);
}

struct RecordingSink {
    events: Mutex<Vec<RuntimeObservation>>,
    changed: Condvar,
}

impl RecordingSink {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            events: Mutex::new(Vec::new()),
            changed: Condvar::new(),
        })
    }

    fn wait_count(&self, expected: usize) -> Vec<RuntimeObservation> {
        let deadline = Instant::now() + WAIT;
        let mut events = self
            .events
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        while events.len() < expected {
            let left = deadline.saturating_duration_since(Instant::now());
            assert!(!left.is_zero(), "observation sink received only {events:?}");
            events = self
                .changed
                .wait_timeout(events, left)
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .0;
        }
        events.clone()
    }
}

impl ObservationSink for RecordingSink {
    fn record(&self, event: RuntimeObservation) {
        let mut events = self
            .events
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        events.push(event);
        self.changed.notify_all();
    }
}

async fn quota_observation_contract<E>(
    base: E,
    sink: Arc<RecordingSink>,
    expected_limit: usize,
    expected_capacity: usize,
) where
    E: RuntimeEnv + std::fmt::Debug,
{
    let raw = base.clone();
    let probe = ProbeEnv::new(base);
    assert_eq!(probe.session_limit(), expected_limit);
    assert_eq!(raw.session_limit(), expected_limit);
    assert_eq!(
        probe
            .observation_target()
            .expect("observation target forwarded")
            .capacity,
        expected_capacity
    );
    let cloned = probe.clone();
    assert_eq!(cloned.session_limit(), expected_limit);
    assert_eq!(
        cloned
            .observation_target()
            .expect("clone forwards observation target")
            .capacity,
        expected_capacity
    );
    assert_eq!(cloned.snapshot(), ProbeSnapshot::default());
    assert!(format!("{probe:?}").starts_with("ProbeEnv"));

    let engine = Engine::with_env(config(), probe.clone());
    assert_eq!(engine.resources().limit, expected_limit);
    assert_eq!(engine.observations().capacity, expected_capacity);
    let started = bounded(engine.start()).await.expect("quota engine starts");
    let proxy: SocketAddr = started
        .mixed_address
        .expect("quota engine bound address")
        .parse()
        .expect("bound address is a socket address");
    let initial_events = vec![RuntimeObservation::RuntimeStarted {
        session_limit: expected_limit,
    }];
    assert_eq!(sink.wait_count(1), initial_events);

    // Occupy both configured permits with pending handlers.
    let first = bounded(raw.connect(proxy))
        .await
        .expect("connect first client");
    let second = bounded(raw.connect(proxy))
        .await
        .expect("connect second client");
    wait_until(&raw, "two handlers hold both quota permits", || {
        let resources = engine.resources();
        let stats = engine.status().stats;
        let snap = probe.snapshot();
        resources.active == 2
            && resources.acquired_total == 2
            && resources.released_total == 0
            // The accept loop is already waiting for a third permit.
            && resources.waiting == 1
            && resources.limit == expected_limit
            && stats.accepted == 2
            && stats.active == 2
            && snap.tasks_spawned == 3
            && snap.tasks_active == 3
            && snap.tasks_peak == 3
            && snap.timeouts_armed == 2
            && snap.timeouts_active == 2
            && snap.timeouts_peak == 2
    })
    .await;

    // A third connection queues for admission; its request bytes wait in the
    // transport and no handler task or timeout is armed for it yet. The single
    // waiter is the accept loop's reservation, not a per-connection count.
    let mut third = bounded(raw.connect(proxy))
        .await
        .expect("connect third client");
    bounded(third.write_all(b"BROKEN\r\n\r\n"))
        .await
        .expect("buffer third request");
    wait_until(&raw, "third client queues behind session limit", || {
        let resources = engine.resources();
        let stats = engine.status().stats;
        let snap = probe.snapshot();
        resources.waiting == 1
            && resources.active == 2
            && resources.acquired_total == 2
            && resources.limit == expected_limit
            && stats.accepted == 2
            && stats.active == 2
            && snap.tasks_spawned == 3
            && snap.tasks_active == 3
            && snap.timeouts_active == 2
    })
    .await;

    // Releasing one permit admits the waiter, which completes as malformed.
    drop(first);
    let response = bounded(read_all(&mut third)).await;
    assert!(
        response.starts_with(b"HTTP/1.1 400 Bad Request\r\n"),
        "unexpected third response: {}",
        String::from_utf8_lossy(&response)
    );
    wait_until(&raw, "admitted waiter observed and settled", || {
        let resources = engine.resources();
        let stats = engine.status().stats;
        stats.accepted == 3
            && stats.failed == 2
            && stats.active == 1
            && stats.direct == 0
            && resources.active == 1
            && resources.acquired_total == 3
            && resources.released_total == 2
            // One permit is free again, so the accept loop is parked in
            // `accept`, no longer waiting for a reservation.
            && resources.waiting == 0
            && resources.limit == expected_limit
    })
    .await;
    assert_eq!(
        probe.snapshot(),
        ProbeSnapshot {
            tasks_spawned: 4,
            tasks_active: 2,
            tasks_peak: 3,
            tasks_completed: 2,
            tasks_cancelled: 0,
            timeouts_armed: 4,
            timeouts_active: 1,
            timeouts_peak: 2,
            timeouts_completed: 3,
            timeouts_elapsed: 0,
            timeouts_cancelled: 0,
            tracked_len: 1,
            tracked_peak: 2,
        }
    );

    // Stop while the second admitted client is still active: its handler is
    // cancelled, its pending first-byte timeout is cancelled, and all probe and
    // engine resource counts return to zero/quiescence.
    let stopped = bounded(engine.stop()).await;
    assert_eq!(stopped.state, "stopped");
    assert_eq!(stopped.mixed_address, None);
    assert_eq!(stopped.stats.accepted, 3);
    assert_eq!(stopped.stats.active, 0);
    assert_eq!(stopped.stats.failed, 2);
    assert_eq!(stopped.stats.cancelled, 1);
    assert_eq!(stopped.stats.direct, 0);
    assert_eq!(
        probe.snapshot(),
        ProbeSnapshot {
            tasks_spawned: 4,
            tasks_active: 0,
            tasks_peak: 3,
            tasks_completed: 3,
            tasks_cancelled: 1,
            timeouts_armed: 4,
            timeouts_active: 0,
            timeouts_peak: 2,
            timeouts_completed: 3,
            timeouts_elapsed: 0,
            timeouts_cancelled: 1,
            tracked_len: 0,
            tracked_peak: 2,
        }
    );
    let resources = engine.resources();
    assert_eq!(resources.limit, expected_limit);
    assert_eq!(resources.active, 0);
    assert_eq!(resources.peak, 2);
    assert_eq!(resources.waiting, 0);
    assert_eq!(resources.acquired_total, 3);
    assert_eq!(resources.released_total, 3);

    let expected_events = vec![
        RuntimeObservation::RuntimeStarted {
            session_limit: expected_limit,
        },
        RuntimeObservation::SessionFinished {
            session: 1,
            outcome: ObservedOutcome::Failed,
            bytes_up: 0,
            bytes_down: 0,
        },
        RuntimeObservation::SessionFinished {
            session: 3,
            outcome: ObservedOutcome::Failed,
            bytes_up: 0,
            bytes_down: 0,
        },
        RuntimeObservation::SessionFinished {
            session: 2,
            outcome: ObservedOutcome::Cancelled,
            bytes_up: 0,
            bytes_down: 0,
        },
        RuntimeObservation::RuntimeStopped,
    ];
    assert_eq!(sink.wait_count(expected_events.len()), expected_events);
    let expected_observation = ObservationSnapshot {
        capacity: expected_capacity,
        delivered: expected_events.len() as u64,
        dropped: 0,
        failed: 0,
    };
    wait_until(&raw, "all forwarded observations delivered", || {
        engine.observations() == expected_observation
    })
    .await;
    assert_eq!(engine.observations(), expected_observation);
    drop(second);
    drop(third);
}

#[tokio::test]
async fn probe_forwards_session_limit_and_observation_target_on_both_envs() {
    let tokio_sink = RecordingSink::new();
    let tokio_env = TokioEnv::new()
        .with_session_limit(2)
        .with_observer(tokio_sink.clone(), 8);
    quota_observation_contract(tokio_env, tokio_sink, 2, 8).await;

    let sink = RecordingSink::new();
    let base = TestEnv::new()
        .with_session_limit(2)
        .with_observer(sink.clone(), 8);
    let clock = base.clock().clone();
    quota_observation_contract(base, sink, 2, 8).await;
    assert_eq!(clock.pending_timers(), 0);
}
