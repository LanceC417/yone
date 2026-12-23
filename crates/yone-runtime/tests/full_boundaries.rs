//! Regression tests for full-v2 admission, plain HTTP boundaries and the
//! single handshake deadline. Every peer and credential is synthetic loopback.
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio::time::{sleep, timeout};
use yone_core::parse_config;
use yone_runtime::{Engine, FullEngine, FullStatsSnapshot, ResourceSnapshot};
const IO: Duration = Duration::from_secs(5);
const SAFETY: Duration = Duration::from_secs(20);
fn yaml(proxies: &str, rules: &str) -> String {
    format!("yone-profile: full-v2\nmode: rule\nmixed-port: 0\nbind-address: 127.0.0.1\nlog-level: info\n{proxies}rules:\n{rules}")
}
fn engine(source: &str) -> FullEngine {
    FullEngine::new(
        parse_config(source).unwrap_or_else(|e| panic!("fixture {}: {}", e.code, e.message)),
    )
}
async fn started(source: &str) -> (FullEngine, SocketAddr) {
    let engine = engine(source);
    let status = timeout(IO, engine.start()).await.unwrap().unwrap();
    assert_eq!(status.state, "running");
    let address = status.mixed_address.unwrap().parse().unwrap();
    (engine, address)
}
async fn wait_resources(
    engine: &FullEngine,
    label: &str,
    predicate: impl Fn(ResourceSnapshot) -> bool,
) -> ResourceSnapshot {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        let snapshot = engine.resources();
        if predicate(snapshot) {
            return snapshot;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "{label}: resources={snapshot:?}"
        );
        sleep(Duration::from_millis(5)).await;
    }
}
async fn wait_stats(
    engine: &FullEngine,
    label: &str,
    predicate: impl Fn(&FullStatsSnapshot) -> bool,
) -> FullStatsSnapshot {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        let snapshot = engine.stats();
        if predicate(&snapshot) && snapshot.legacy.active == 0 {
            assert!(snapshot.is_conserved(), "{label}: unconserved {snapshot:?}");
            return snapshot;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "{label}: stats={snapshot:?}"
        );
        sleep(Duration::from_millis(5)).await;
    }
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn plain_http_never_forwards_post_header_client_bytes_or_counts_them() {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let origin = listener.local_addr().unwrap();
    let (head_tx, head_rx) = oneshot::channel();
    let captured_head = Arc::new(Mutex::new(Vec::new()));
    let captured_tail = Arc::new(Mutex::new(Vec::new()));
    let head_record = captured_head.clone();
    let tail_record = captured_tail.clone();
    let origin_task = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut head = Vec::new();
        let mut buf = [0u8; 4096];
        while !head.ends_with(b"\r\n\r\n") {
            let n = timeout(IO, stream.read(&mut buf)).await.unwrap().unwrap();
            assert!(n > 0 && head.len() + n < 32 * 1024);
            head.extend_from_slice(&buf[..n]);
        }
        *head_record.lock().unwrap() = head;
        head_tx.send(()).unwrap();
        let mut tail = Vec::new();
        loop {
            match timeout(Duration::from_millis(250), stream.read(&mut buf)).await {
                Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
                Ok(Ok(n)) => tail.extend_from_slice(&buf[..n]),
            }
        }
        *tail_record.lock().unwrap() = tail;
        let body = b"bounded-origin-response";
        let head = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        timeout(IO, stream.write_all(head.as_bytes()))
            .await
            .unwrap()
            .unwrap();
        timeout(IO, stream.write_all(body)).await.unwrap().unwrap();
        let _ = stream.shutdown().await;
    });
    let (engine, proxy) = started(&yaml("", "  - MATCH,DIRECT\n")).await;
    let mut client = timeout(IO, TcpStream::connect(proxy))
        .await
        .unwrap()
        .unwrap();
    let request = format!(
        "GET http://127.0.0.1:{}/plain HTTP/1.1\r\nHost: ignored.invalid\r\nX-Keep: yes\r\n\r\n",
        origin.port()
    );
    timeout(IO, client.write_all(request.as_bytes()))
        .await
        .unwrap()
        .unwrap();
    // Only write the smuggled bytes after the rewritten head is observable at
    // the origin, so they cannot be part of the bounded initial parser read.
    timeout(IO, head_rx).await.unwrap().unwrap();
    let smuggled = b"GET /smuggled HTTP/1.1\r\nHost: forbidden.invalid\r\n\r\n";
    timeout(IO, client.write_all(smuggled))
        .await
        .unwrap()
        .unwrap();
    let mut response = Vec::new();
    timeout(IO, client.read_to_end(&mut response))
        .await
        .unwrap()
        .unwrap();
    assert!(String::from_utf8_lossy(&response).ends_with("bounded-origin-response"));
    timeout(IO, origin_task).await.unwrap().unwrap();
    let seen_head = captured_head.lock().unwrap().clone();
    assert!(String::from_utf8_lossy(&seen_head).starts_with("GET /plain HTTP/1.1\r\n"));
    assert!(
        captured_tail.lock().unwrap().is_empty(),
        "post-header bytes reached upstream"
    );
    let stats = wait_stats(&engine, "plain forwarding", |s| s.legacy.direct == 1).await;
    assert_eq!(stats.legacy.bytes_up, seen_head.len() as u64);
    assert_eq!(stats.legacy.bytes_down, response.len() as u64);
    assert_eq!(stats.legacy.accepted, 1);
    drop(client);
    assert_eq!(timeout(IO, engine.stop()).await.unwrap().state, "stopped");
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn full_session_budget_queues_until_release_and_cancels_waiter_on_stop() {
    let origin = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let origin_addr = origin.local_addr().unwrap();
    let accepted = Arc::new(AtomicUsize::new(0));
    let hit = accepted.clone();
    let echo_task = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = origin.accept().await else {
                break;
            };
            hit.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                loop {
                    let Ok(Ok(n)) = timeout(SAFETY, stream.read(&mut buf)).await else {
                        break;
                    };
                    if n == 0 || stream.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
                let _ = stream.shutdown().await;
            });
        }
    });
    let config = parse_config(&yaml("", "  - MATCH,DIRECT\n")).unwrap();
    let engine = FullEngine::new(config).with_session_limit(2);
    assert_eq!(engine.resources().limit, 2);
    let status = timeout(IO, engine.start()).await.unwrap().unwrap();
    let proxy: SocketAddr = status.mixed_address.unwrap().parse().unwrap();
    let first = timeout(IO, TcpStream::connect(proxy))
        .await
        .unwrap()
        .unwrap();
    let second = timeout(IO, TcpStream::connect(proxy))
        .await
        .unwrap()
        .unwrap();
    let full = wait_resources(&engine, "two attached", |r| {
        r.active == 2 && r.acquired_total == 2
    })
    .await;
    assert_eq!(full.peak, 2);
    let mut third = timeout(IO, TcpStream::connect(proxy))
        .await
        .unwrap()
        .unwrap();
    let queued = wait_resources(&engine, "third queued", |r| r.waiting == 1).await;
    assert_eq!((queued.active, queued.acquired_total), (2, 2));
    drop(first);
    let admitted = wait_resources(&engine, "third attached after release", |r| {
        r.active == 2 && r.acquired_total == 3 && r.released_total == 1
    })
    .await;
    assert_eq!(admitted.peak, 2);
    let request = format!(
        "GET http://127.0.0.1:{}/slot HTTP/1.1\r\nHost: ignored.invalid\r\n\r\n",
        origin_addr.port()
    );
    timeout(IO, third.write_all(request.as_bytes()))
        .await
        .unwrap()
        .unwrap();
    let mut echoed = Vec::new();
    timeout(IO, third.read_to_end(&mut echoed))
        .await
        .unwrap()
        .unwrap();
    let echoed = String::from_utf8_lossy(&echoed);
    assert!(
        echoed.starts_with("GET /slot HTTP/1.1\r\n"),
        "echoed={echoed:?}"
    );
    assert_eq!(accepted.load(Ordering::SeqCst), 1);
    let completed = wait_resources(&engine, "completed lease returned", |r| {
        r.active == 1 && r.released_total == 2 && r.acquired_total == 3
    })
    .await;
    assert_eq!(completed.peak, 2);
    let fourth = timeout(IO, TcpStream::connect(proxy))
        .await
        .unwrap()
        .unwrap();
    wait_resources(&engine, "fourth fills freed capacity", |r| {
        r.active == 2 && r.acquired_total == 4
    })
    .await;
    let fifth = timeout(IO, TcpStream::connect(proxy))
        .await
        .unwrap()
        .unwrap();
    wait_resources(&engine, "fifth waits", |r| r.waiting == 1).await;
    assert_eq!(timeout(IO, engine.stop()).await.unwrap().state, "stopped");
    let final_resources = engine.resources();
    assert_eq!(final_resources.limit, 2);
    assert_eq!(
        (
            final_resources.active,
            final_resources.waiting,
            final_resources.peak
        ),
        (0, 0, 2)
    );
    assert_eq!(final_resources.acquired_total, 4);
    assert_eq!(final_resources.released_total, 4);
    let stats = wait_stats(&engine, "budget stop", |s| s.legacy.accepted == 4).await;
    assert_eq!(stats.legacy.active, 0);
    assert_eq!(stats.legacy.direct, 1);
    drop((second, fourth, fifth, third));
    echo_task.abort();
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn handshake_deadline_is_shared_across_socks_stages_and_named_upstream_wait() {
    let stall = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let stall_addr = stall.local_addr().unwrap();
    let (seen_tx, seen_rx) = oneshot::channel();
    let stall_task = tokio::spawn(async move {
        let Ok((mut stream, _)) = stall.accept().await else {
            return;
        };
        let mut head = Vec::new();
        let mut buf = [0u8; 1024];
        while !head.ends_with(b"\r\n\r\n") {
            let Ok(Ok(n)) = timeout(IO, stream.read(&mut buf)).await else {
                return;
            };
            if n == 0 {
                return;
            }
            head.extend_from_slice(&buf[..n]);
        }
        let _ = seen_tx.send(());
        sleep(Duration::from_secs(20)).await;
    });
    let proxies = format!("proxies:\n  - {{name: stall, type: http, server: 127.0.0.1, port: {}, username: alice, password: synthetic-secret}}\n", stall_addr.port());
    let rules = "  - DOMAIN,stall.invalid,stall\n  - MATCH,REJECT\n";
    let (engine, proxy) = started(&yaml(&proxies, rules)).await;
    let began = Instant::now();
    let stages = async {
        let mut partial = timeout(IO, TcpStream::connect(proxy))
            .await
            .unwrap()
            .unwrap();
        partial.write_all(&[5]).await.unwrap();
        // Each individual read fits the 10 second timeout, but both together
        // exceed it: the second wait must use the remaining shared budget.
        sleep(Duration::from_secs(6)).await;
        partial.write_all(&[1, 0]).await.unwrap();
        let mut greeting = [0u8; 2];
        timeout(Duration::from_secs(2), partial.read_exact(&mut greeting))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(greeting, [5, 0]);
        let mut byte = [0u8; 1];
        let read = timeout(Duration::from_secs(6), partial.read(&mut byte))
            .await
            .expect("partial SOCKS greeting must expire at the shared deadline");
        assert_eq!(read.unwrap(), 0, "handshake timeout closes the client");
    };
    let named = async {
        let mut client = timeout(IO, TcpStream::connect(proxy))
            .await
            .unwrap()
            .unwrap();
        let request = b"CONNECT stall.invalid:443 HTTP/1.1\r\nHost: stall.invalid:443\r\n\r\n";
        timeout(IO, client.write_all(request))
            .await
            .unwrap()
            .unwrap();
        let mut reply = Vec::new();
        timeout(Duration::from_secs(12), client.read_to_end(&mut reply))
            .await
            .expect("stalled upstream negotiation must be cancelled by the shared deadline")
            .unwrap();
        assert!(
            !reply.starts_with(b"HTTP/1.1 200 "),
            "stalled tunnel was never established"
        );
    };
    let (stages, named) = timeout(Duration::from_secs(14), async {
        tokio::join!(stages, named)
    })
    .await
    .expect("overall deadline guard");
    let _ = (stages, named);
    timeout(IO, seen_rx).await.unwrap().unwrap();
    let elapsed = began.elapsed();
    assert!(
        elapsed >= Duration::from_secs(9) && elapsed < Duration::from_secs(14),
        "deadline elapsed={elapsed:?}"
    );
    let stats = wait_stats(&engine, "handshake timeout", |s| {
        s.legacy.accepted == 2 && s.legacy.failed >= 1
    })
    .await;
    assert_eq!(stats.legacy.named_failed, 1);
    assert_eq!(stats.legacy.proxied, 0);
    assert_eq!(stats.legacy.direct, 0);
    assert_eq!(timeout(IO, engine.stop()).await.unwrap().state, "stopped");
    stall_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn legacy_engine_reload_rejects_full_v2_candidate_without_advancing() {
    let legacy = "mode: rule\nmixed-port: 0\nbind-address: 127.0.0.1\nlog-level: info\ns5-outbound: named-tcp-v1\nproxies:\n  - name: reload-node\n    type: http\n    server: 127.0.0.1\n    port: 9\n    username: synthetic\n    password: synthetic-pass\nrules:\n  - MATCH,DIRECT\n";
    let engine = Engine::new(parse_config(legacy).unwrap());
    let before = engine.summary();
    assert_eq!(
        timeout(IO, engine.start()).await.unwrap().unwrap().state,
        "running"
    );
    let error = engine
        .reload_config(&yaml("", "  - MATCH,DIRECT\n"))
        .expect_err("legacy engine must not treat full-v2 as legacy routing");
    assert_eq!(error.code, "RELOAD_INVALID_CONFIG");
    assert!(error.message.contains("FULL_V2_REQUIRES_FULL_ENGINE"));
    assert_eq!(engine.config_generation(), 1);
    assert_eq!(engine.summary(), before);
    assert_eq!(timeout(IO, engine.stop()).await.unwrap().state, "stopped");
}
