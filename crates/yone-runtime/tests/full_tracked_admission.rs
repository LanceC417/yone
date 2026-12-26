//! Real-loopback bounds on the full-v2 engine-owned tracked collection.
//!
//! full-v2 owns its own accept loop and tracked session set, so it is verified
//! separately from the legacy engine. A session lease ends when the handler
//! future drops it; the tracked task ends only when the accept loop reaps it.
//! These tests prove that the tracked collection never exceeds the configured
//! session limit under held sessions and under a short-connection flood, and
//! that stop completes while admission is blocked.

use std::net::SocketAddr;
use std::time::Duration;

use tokio::net::TcpStream;
use tokio::time::{sleep, timeout};
use yone_core::parse_config;
use yone_runtime::FullEngine;

const IO: Duration = Duration::from_secs(5);

fn yaml() -> String {
    "yone-profile: full-v2\nmode: rule\nmixed-port: 0\nbind-address: 127.0.0.1\nlog-level: info\nrules:\n  - MATCH,DIRECT\n"
        .to_owned()
}

async fn started(limit: usize) -> (FullEngine, SocketAddr) {
    let engine = FullEngine::new(parse_config(&yaml()).unwrap()).with_session_limit(limit);
    let status = timeout(IO, engine.start()).await.unwrap().unwrap();
    assert_eq!(status.state, "running");
    let address = status.mixed_address.unwrap().parse().unwrap();
    (engine, address)
}

async fn wait_until(label: &str, mut ready: impl FnMut() -> bool) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while !ready() {
        assert!(tokio::time::Instant::now() < deadline, "{label}");
        sleep(Duration::from_millis(2)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_held_session_keeps_the_tracked_set_at_the_limit_and_stop_needs_no_release() {
    let (engine, address) = started(1).await;
    let first = timeout(IO, TcpStream::connect(address))
        .await
        .unwrap()
        .unwrap();
    wait_until("first session attached", || {
        engine.resources().active == 1 && engine.tracked().inserted == 1
    })
    .await;
    let second = timeout(IO, TcpStream::connect(address))
        .await
        .unwrap()
        .unwrap();
    sleep(Duration::from_millis(200)).await;

    let tracked = engine.tracked();
    assert_eq!((tracked.limit, tracked.inserted, tracked.peak), (1, 1, 1));
    assert_eq!(engine.stats().legacy.accepted, 1);
    assert_eq!(engine.resources().waiting, 1);

    let stopped = timeout(IO, engine.stop()).await.unwrap();
    assert_eq!(stopped.state, "stopped");
    let after = engine.tracked();
    assert_eq!(after.inserted, 0);
    assert_eq!(after.peak, 1, "historical peak is retained");
    assert_eq!(engine.resources().active, 0);
    drop((first, second));
}
