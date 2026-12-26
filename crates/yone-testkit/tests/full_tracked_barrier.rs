//! Deterministic full-v2 boundary verification with an instrumented barrier.
//!
//! The full-v2 engine owns its accept loop and its tracked session set. A
//! session lease ends when the handler future drops it; the tracked task ends
//! only when the accept loop reaps it. The window between the two is a few
//! instructions wide, so a claim about "the tracked collection still holds a
//! finished session" could previously only be asserted through sleeps and
//! fixed yield counts.
//!
//! These tests install a per-instance barrier that parks a session task after
//! its handler ended and its session lease was released, but before the task
//! returns to the accept loop. Every assertion below reads an observed
//! counter; none of them depends on how many times the scheduler was asked to
//! yield.
//!
//! Covered combinations: a current-thread runtime, eight EOF connections, a
//! session limit of one and of four, and both stop branches. In the closed
//! branch the barrier is never opened and the engine is stopped while
//! admission is blocked. In the opened branch the barrier is released, all
//! eight connections are served and reaped, and only then is the engine
//! stopped.

use std::net::SocketAddr;
use std::time::Duration;

use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::time::{sleep, timeout, Instant};
use yone_core::parse_config;
use yone_runtime::FullEngine;
use yone_testkit::TrackedBarrier;

/// Bound for one blocking runtime operation.
const IO: Duration = Duration::from_secs(5);
/// Bound for one observable state transition.
const WAIT: Duration = Duration::from_secs(10);
/// Poll interval while waiting for an observable state transition.
const POLL: Duration = Duration::from_millis(1);
/// Connections offered to the engine.
const CLIENTS: usize = 8;

fn yaml() -> String {
    "yone-profile: full-v2\nmode: rule\nmixed-port: 0\nbind-address: 127.0.0.1\nlog-level: info\nrules:\n  - MATCH,DIRECT\n"
        .to_owned()
}

/// Start an engine whose tracked collection is guarded by one barrier.
async fn started(limit: usize, barrier: &TrackedBarrier) -> (FullEngine, SocketAddr) {
    let engine = FullEngine::new(parse_config(&yaml()).unwrap())
        .with_session_limit(limit)
        .with_tracked_barrier(barrier.clone());
    let status = timeout(IO, engine.start()).await.unwrap().unwrap();
    assert_eq!(status.state, "running");
    let address = status.mixed_address.unwrap().parse().unwrap();
    (engine, address)
}

/// Offer connections that end immediately with EOF. Each client half closes
/// and stays connected, so the engine really accepts and serves it.
async fn connect_eof_clients(address: SocketAddr, count: usize) -> Vec<TcpStream> {
    let mut clients = Vec::with_capacity(count);
    for _ in 0..count {
        let mut stream = timeout(IO, TcpStream::connect(address))
            .await
            .unwrap()
            .unwrap();
        stream.shutdown().await.unwrap();
        clients.push(stream);
    }
    clients
}

/// Wait for an observable state. The condition is the only gate; the poll
/// interval and the bound are fail-safes, not part of the assertion.
async fn wait_for(label: &str, mut ready: impl FnMut() -> bool) {
    let deadline = Instant::now() + WAIT;
    loop {
        if ready() {
            return;
        }
        assert!(Instant::now() < deadline, "timed out waiting for {label}");
        sleep(POLL).await;
    }
}

/// Run one combination: the same observation, then either stop with the
/// barrier closed or release it and serve every connection first.
async fn scenario(limit: usize, open_barrier: bool) {
    let barrier = TrackedBarrier::new();
    let (engine, address) = started(limit, &barrier).await;
    let clients = connect_eof_clients(address, CLIENTS).await;

    // The blocked state is reached by observation, never by counting yields:
    // every admitted handler ended, so no session lease is held any more,
    // while the tracked collection still holds the admitted tasks, so the
    // next admission waits on the tracked gate.
    wait_for("admission blocked on the tracked gate", || {
        let tracked = engine.tracked();
        let resources = engine.resources();
        resources.active == 0
            && tracked.waiting == 1
            && tracked.inserted == limit
            && tracked.peak == limit
            && engine.stats().legacy.accepted as usize == limit
    })
    .await;

    // The admission gate and the real collection agree: both hold exactly
    // the admitted tasks, and every one of them is parked at the barrier.
    let tracked = engine.tracked();
    assert_eq!(tracked.limit, limit);
    assert_eq!(tracked.inserted, limit);
    assert_eq!(tracked.peak, limit);
    assert_eq!(tracked.waiting, 1);
    assert_eq!(barrier.set_len(), limit, "real tracked collection length");
    assert_eq!(barrier.held(), limit, "every admitted task is parked");
    assert_eq!(barrier.arrivals(), limit);
    assert_eq!(engine.resources().active, 0);
    assert_eq!(engine.resources().waiting, 0);
    assert_eq!(engine.stats().legacy.accepted as usize, limit);
    assert_eq!(engine.stats().legacy.active, 0);

    let expected_accepted = if open_barrier { CLIENTS } else { limit };

    if open_barrier {
        barrier.open();
        assert!(barrier.is_open());
        wait_for("every connection served and reaped", || {
            let stats = engine.stats();
            stats.legacy.accepted as usize == CLIENTS
                && stats.legacy.active == 0
                && engine.resources().active == 0
                && engine.tracked().inserted == 0
                && barrier.set_len() == 0
        })
        .await;
    }

    let stopped = timeout(IO, engine.stop()).await.unwrap();
    assert_eq!(stopped.state, "stopped");

    // Every admission reached exactly one terminal state.
    let stats = stopped.stats;
    assert_eq!(
        stats.legacy.accepted as usize, expected_accepted,
        "{stats:?}"
    );
    assert!(stats.is_conserved(), "{stats:?}");
    assert_eq!(stats.legacy.active, 0);

    // The idle tail is empty and every insertion was reaped.
    let tracked = engine.tracked();
    assert_eq!(tracked.inserted, 0);
    assert_eq!(tracked.inserted_total, tracked.reaped_total);
    assert_eq!(tracked.inserted_total as usize, expected_accepted);
    assert_eq!(tracked.peak, limit, "the historical peak is retained");
    assert_eq!(barrier.set_len(), 0, "the real collection drained");
    assert_eq!(barrier.held(), 0, "no task is parked any more");
    assert_eq!(engine.resources().active, 0);

    // The engine released its listener, so the original port is free again
    // even though every client connection is still open.
    let rebound = timeout(IO, TcpListener::bind(address)).await.unwrap();
    assert!(
        rebound.is_ok(),
        "the original port must be rebindable after stop"
    );
    drop(rebound);
    drop(clients);
}

#[tokio::test(flavor = "current_thread")]
async fn limit_one_stops_while_admission_is_blocked() {
    scenario(1, false).await;
}

#[tokio::test(flavor = "current_thread")]
async fn limit_one_serves_every_connection_after_the_barrier_opens() {
    scenario(1, true).await;
}

#[tokio::test(flavor = "current_thread")]
async fn limit_four_stops_while_admission_is_blocked() {
    scenario(4, false).await;
}

#[tokio::test(flavor = "current_thread")]
async fn limit_four_serves_every_connection_after_the_barrier_opens() {
    scenario(4, true).await;
}
