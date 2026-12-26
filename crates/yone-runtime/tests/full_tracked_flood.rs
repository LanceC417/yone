//! Real-loopback short-connection flood against the full-v2 engine.
//!
//! Kept in its own test binary so its TIME_WAIT pressure cannot disturb tests
//! that need a fresh connection. Each client half-closes and then reads to EOF,
//! so every successful connect is admitted and completed exactly once instead
//! of being aborted in the kernel accept queue.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::{sleep, timeout};
use yone_core::parse_config;
use yone_runtime::FullEngine;

const IO: Duration = Duration::from_secs(5);

fn yaml() -> String {
    "yone-profile: full-v2\nmode: rule\nmixed-port: 0\nbind-address: 127.0.0.1\nlog-level: info\nrules:\n  - MATCH,DIRECT\n"
        .to_owned()
}

async fn wait_until(label: &str, mut ready: impl FnMut() -> bool) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(300);
    while !ready() {
        assert!(tokio::time::Instant::now() < deadline, "{label}");
        sleep(Duration::from_millis(2)).await;
    }
}

async fn flood(limit: usize, total: usize) {
    let engine = FullEngine::new(parse_config(&yaml()).unwrap()).with_session_limit(limit);
    let status = timeout(IO, engine.start()).await.unwrap().unwrap();
    let address: SocketAddr = status.mixed_address.unwrap().parse().unwrap();

    let in_flight = 8_usize;
    let per_worker = total / in_flight;
    let connected = Arc::new(AtomicUsize::new(0));
    let mut workers = Vec::new();
    for _ in 0..in_flight {
        let connected = connected.clone();
        workers.push(tokio::spawn(async move {
            for _ in 0..per_worker {
                let mut stream = TcpStream::connect(address)
                    .await
                    .expect("loopback connect must succeed");
                connected.fetch_add(1, Ordering::SeqCst);
                // A malformed request makes the engine answer 400 and close
                // first, so this connection is admitted and completed. The
                // client must not close first: a client-side active close would
                // hold its ephemeral port in TIME_WAIT and starve the next flood.
                let _ = stream.write_all(b"BAD\r\n\r\n").await;
                let mut sink = [0u8; 256];
                while let Ok(read) = stream.read(&mut sink).await {
                    if read == 0 {
                        break;
                    }
                }
                drop(stream);
            }
        }));
    }
    for worker in workers {
        worker.await.unwrap();
    }
    let connected = connected.load(Ordering::SeqCst);
    assert_eq!(
        connected,
        per_worker * in_flight,
        "every connect must succeed"
    );

    wait_until("flood drained", || {
        engine.stats().legacy.active == 0 && engine.tracked().inserted == 0
    })
    .await;
    let tracked = engine.tracked();
    let resources = engine.resources();
    assert!(
        tracked.peak <= limit,
        "tracked peak {} exceeded limit {limit}",
        tracked.peak
    );
    assert!(
        resources.peak <= limit,
        "active peak {} exceeded limit {limit}",
        resources.peak
    );
    let stats = engine.stats();
    assert_eq!(
        stats.legacy.accepted as usize, connected,
        "every connection must be admitted exactly once"
    );
    assert!(stats.is_conserved());
    let stopped = timeout(IO, engine.stop()).await.unwrap();
    assert_eq!(stopped.state, "stopped");
    assert_eq!(engine.tracked().inserted, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn short_connection_flood_stays_within_limit_one_and_four() {
    for limit in [1_usize, 4] {
        timeout(Duration::from_secs(600), flood(limit, 2 * 4096))
            .await
            .unwrap_or_else(|_| panic!("flood at limit {limit} must finish"));
    }
}
