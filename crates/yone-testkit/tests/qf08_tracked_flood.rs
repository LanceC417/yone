//! Real-socket short-connection flood against the legacy engine.
//!
//! Kept in its own test binary: a 2x4096 admission flood holds thousands of
//! loopback ephemeral ports in TIME_WAIT, which must not run concurrently with
//! tests that need a fresh connection. Each client half-closes and then reads
//! to EOF, so every successful connect is admitted and completed exactly once
//! instead of being aborted in the kernel accept queue.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use yone_runtime::{Engine, TokioEnv};

const SAFETY: Duration = Duration::from_secs(600);

fn config() -> yone_core::Config {
    yone_core::parse_config("mode: direct\nmixed-port: 0\nbind-address: 127.0.0.1").unwrap()
}

async fn settle(label: &str, mut ready: impl FnMut() -> bool) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(300);
    while !ready() {
        assert!(tokio::time::Instant::now() < deadline, "{label}");
        tokio::task::yield_now().await;
    }
}

async fn flood(limit: usize, total: usize) {
    let engine = Engine::with_env(config(), TokioEnv::new().with_session_limit(limit));
    let addr: SocketAddr = engine
        .start()
        .await
        .unwrap()
        .mixed_address
        .unwrap()
        .parse()
        .unwrap();
    let in_flight = 8_usize;
    let per_worker = total / in_flight;
    let connected = Arc::new(AtomicUsize::new(0));
    let mut workers = Vec::new();
    for _ in 0..in_flight {
        let connected = connected.clone();
        workers.push(tokio::spawn(async move {
            for _ in 0..per_worker {
                let mut stream = tokio::net::TcpStream::connect(addr)
                    .await
                    .expect("loopback connect must succeed");
                connected.fetch_add(1, Ordering::SeqCst);
                // A malformed request makes the engine answer and close first,
                // so this connection is admitted and completed. The client must
                // not close first: a client-side active close would hold its
                // ephemeral port in TIME_WAIT and starve the next flood.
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

    settle("flood drained", || {
        let status = engine.status();
        status.stats.active == 0 && engine.tracked().inserted == 0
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
    let stopped = engine.stop().await;
    assert_eq!(
        stopped.stats.accepted as usize, connected,
        "every connection must be admitted exactly once"
    );
    let s = stopped.stats;
    assert_eq!(
        s.accepted,
        s.active + s.direct + s.proxied + s.rejected + s.unsupported + s.failed + s.cancelled,
        "{s:?}"
    );
    assert_eq!(engine.tracked().inserted, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn short_connections_stay_within_limit_one_and_four() {
    for limit in [1_usize, 4] {
        tokio::time::timeout(SAFETY, flood(limit, 2 * 4096))
            .await
            .unwrap_or_else(|_| panic!("flood at limit {limit} must finish"));
    }
}
