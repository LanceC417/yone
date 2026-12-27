//! Real-loopback plain-HTTP regressions over TokioEnv. Origin fixtures are
//! independent TcpListeners on 127.0.0.1:0. Timeouts are deadlock safety guards;
//! ordering is synchronized with OS socket EOF and oneshot/Notify signals.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{oneshot, Notify};
use tokio::time::{timeout, Instant};
use yone_core::parse_config;
use yone_runtime::{Engine, StatsSnapshot};

const SAFETY: Duration = Duration::from_secs(10);
const IO_LIMIT: Duration = Duration::from_secs(5);

fn zero_stats() -> StatsSnapshot {
    StatsSnapshot {
        accepted: 0,
        active: 0,
        direct: 0,
        rejected: 0,
        unsupported: 0,
        failed: 0,
        cancelled: 0,
        bytes_up: 0,
        bytes_down: 0,
        proxied: 0,
        named_failed: 0,
        handshake_bytes_up: 0,
        handshake_bytes_down: 0,
    }
}

fn direct_config() -> yone_core::Config {
    parse_config("mode: direct\nbind-address: 127.0.0.1\nmixed-port: 0\n").unwrap()
}

async fn wait_stats(
    engine: &Engine,
    what: &str,
    predicate: impl Fn(&StatsSnapshot) -> bool,
) -> StatsSnapshot {
    let deadline = Instant::now() + IO_LIMIT;
    loop {
        let status = engine.status();
        // The handler records its outcome before its session lease drops.
        // Require both snapshots to settle within the original deadline.
        let resources = engine.resources();
        if predicate(&status.stats)
            && status.stats.active == 0
            && resources.active == 0
            && resources.released_total == status.stats.accepted
        {
            assert_eq!(
                resources.acquired_total, resources.released_total,
                "{what}: lease accounting mismatch"
            );
            return status.stats;
        }
        assert!(
            Instant::now() < deadline,
            "{what}: sessions did not settle: {:?}, {resources:?}",
            status.stats
        );
        tokio::task::yield_now().await;
    }
}

async fn read_head_exact(stream: &mut TcpStream) -> std::io::Result<Vec<u8>> {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        let mut byte = [0u8; 1];
        stream.read_exact(&mut byte).await?;
        head.push(byte[0]);
        assert!(head.len() <= 16 * 1024, "request head fixture overflow");
    }
    Ok(head)
}

struct OriginResult {
    backend: SocketAddr,
    head: Vec<u8>,
    leaked: Vec<u8>,
}

async fn spawn_origin(response: Vec<u8>) -> (SocketAddr, tokio::task::JoinHandle<OriginResult>) {
    spawn_origin_gated(response, None, None).await
}

async fn spawn_origin_gated(
    response: Vec<u8>,
    head_seen: Option<oneshot::Sender<()>>,
    release_response: Option<oneshot::Receiver<()>>,
) -> (SocketAddr, tokio::task::JoinHandle<OriginResult>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backend = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let (mut stream, _) = timeout(IO_LIMIT, listener.accept()).await.unwrap().unwrap();
        let head = timeout(IO_LIMIT, read_head_exact(&mut stream))
            .await
            .expect("origin head read timed out")
            .expect("origin head read failed");
        if let Some(head_seen) = head_seen {
            let _ = head_seen.send(());
        }
        if let Some(release_response) = release_response {
            timeout(IO_LIMIT, release_response)
                .await
                .expect("origin response release timed out")
                .expect("origin response release dropped");
        }
        timeout(IO_LIMIT, stream.write_all(&response))
            .await
            .unwrap()
            .unwrap();
        timeout(IO_LIMIT, stream.shutdown()).await.unwrap().unwrap();
        let mut leaked = Vec::new();
        timeout(IO_LIMIT, stream.read_to_end(&mut leaked))
            .await
            .expect("origin EOF read timed out")
            .expect("origin EOF read failed");
        OriginResult {
            backend,
            head,
            leaked,
        }
    });
    (backend, task)
}

#[tokio::test]
async fn real_loopback_get_head_http10_http11_rewrite_and_only_head_upstream() {
    let engine = Engine::new(direct_config());
    let proxy: SocketAddr = timeout(SAFETY, engine.start())
        .await
        .expect("start guard")
        .unwrap()
        .mixed_address
        .unwrap()
        .parse()
        .unwrap();
    let responses: [&[u8]; 4] = [
        b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello",
        b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: close\r\n\r\n",
        b"HTTP/1.0 200 OK\r\nContent-Length: 3\r\n\r\nold",
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
    ];
    let mut total_up = 0u64;
    let mut total_down = 0u64;
    timeout(SAFETY, async {
        for (index, response) in responses.iter().enumerate() {
            let (backend, origin) = spawn_origin(response.to_vec()).await;
            let authority = backend.to_string();
            let (request, expected): (Vec<u8>, Vec<u8>) = match index {
                0 => (
                    format!("GET /one HTTP/1.1\r\nHost: {authority}\r\nConnection: keep-alive, X-Hop\r\nX-Hop: remove\r\nProxy-Authorization: Basic c3ludGhldGlj\r\nProxy-Authenticate: Basic realm=synthetic\r\nTE: trailers\r\nTrailer: X-Sum\r\nUpgrade: synthetic/1\r\nX-Keep: one\r\nContent-Length: \t 0 \t\r\n\r\n").into_bytes(),
                    format!("GET /one HTTP/1.1\r\nhost: {authority}\r\nx-keep: one\r\ncontent-length: 0\r\nConnection: close\r\n\r\n").into_bytes(),
                ),
                1 => (
                    format!("HEAD /two HTTP/1.1\r\nHost: {authority}\r\nX-Keep: head\r\n\r\n").into_bytes(),
                    format!("HEAD /two HTTP/1.1\r\nhost: {authority}\r\nx-keep: head\r\nConnection: close\r\n\r\n").into_bytes(),
                ),
                2 => (
                    format!("GET http://{authority}/three?q=1 HTTP/1.0\r\nHost: ignored.invalid\r\nProxy-Authorization: Basic c3ludGhldGlj\r\nConnection: keep-alive\r\nX-Version: old\r\n\r\n").into_bytes(),
                    format!("GET /three?q=1 HTTP/1.0\r\nhost: {authority}\r\nx-version: old\r\nConnection: close\r\n\r\n").into_bytes(),
                ),
                _ => (
                    format!("GET /four HTTP/1.1\r\nHost: {authority}\r\nConnection: keep-alive, TE, Upgrade, Trailer, Proxy-Authenticate\r\nTE: gzip\r\nUpgrade: h2c\r\nTrailer: X-Sum\r\nX-Keep: four\r\n\r\n").into_bytes(),
                    format!("GET /four HTTP/1.1\r\nhost: {authority}\r\nx-keep: four\r\nConnection: close\r\n\r\n").into_bytes(),
                ),
            };
            let mut client = timeout(IO_LIMIT, TcpStream::connect(proxy)).await.unwrap().unwrap();
            client.set_nodelay(true).unwrap();
            if index % 2 == 0 {
                // Coalesced head plus body-like client bytes, including a second request.
                let mut bytes = request.clone();
                bytes.extend_from_slice(b"GET /forbidden-second HTTP/1.1\r\nHost: attribution.invalid\r\n\r\nextra");
                timeout(IO_LIMIT, client.write_all(&bytes)).await.unwrap().unwrap();
            } else {
                timeout(IO_LIMIT, client.write_all(&request)).await.unwrap().unwrap();
                timeout(IO_LIMIT, client.write_all(b"LATE-CLIENT-BYTES")).await.unwrap().unwrap();
            }
            let mut received = Vec::new();
            // Keep the client write side open until upstream EOF closes the response.
            timeout(IO_LIMIT, client.read_to_end(&mut received)).await.unwrap().unwrap();
            assert_eq!(received, *response, "case {index}: response mismatch");
            let result = origin.await.unwrap();
            assert_eq!(result.backend, backend);
            assert_eq!(result.head, expected, "case {index}: rewritten request mismatch");
            assert!(result.leaked.is_empty(), "case {index}: origin saw client payload {:?}", result.leaked);
            total_up += expected.len() as u64;
            total_down += response.len() as u64;
            let stats = wait_stats(&engine, "matrix", |s| s.direct == index as u64 + 1).await;
            assert_eq!(stats, StatsSnapshot { accepted: index as u64 + 1, direct: index as u64 + 1, bytes_up: total_up, bytes_down: total_down, ..zero_stats() });
            let _ = client.shutdown().await;
        }
    }).await.expect("real loopback matrix timed out");
    assert_eq!(
        timeout(SAFETY, engine.stop()).await.unwrap().state,
        "stopped"
    );
}

#[tokio::test]
async fn real_loopback_response_survives_unread_late_client_bytes_before_close() {
    let engine = Engine::new(direct_config());
    let proxy: SocketAddr = timeout(SAFETY, engine.start())
        .await
        .expect("start guard")
        .unwrap()
        .mixed_address
        .unwrap()
        .parse()
        .unwrap();
    let response =
        b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello".to_vec();
    let (head_seen_tx, head_seen_rx) = oneshot::channel();
    let (release_tx, release_rx) = oneshot::channel();
    let (backend, origin) =
        spawn_origin_gated(response.clone(), Some(head_seen_tx), Some(release_rx)).await;
    let authority = backend.to_string();
    let expected = format!(
        "GET /reset-after-eof HTTP/1.1\r\nhost: {authority}\r\nx-keep: queued\r\ncontent-length: 0\r\nConnection: close\r\n\r\n"
    )
    .into_bytes();
    let request = format!(
        "GET /reset-after-eof HTTP/1.1\r\nHost: {authority}\r\nX-Keep: queued\r\nContent-Length: 0\r\n\r\n"
    );
    timeout(IO_LIMIT, async {
        let mut client = TcpStream::connect(proxy).await.unwrap();
        client.set_nodelay(true).unwrap();
        // Send only the admitted head first. The origin confirms the proxy has
        // parsed and forwarded it before additional client bytes are written;
        // those bytes cannot be head-read prefetch and arrive while the proxy
        // is waiting for the response. The origin does not reply until they
        // have been written, and the client keeps its write half open.
        client.write_all(request.as_bytes()).await.unwrap();
        timeout(IO_LIMIT, head_seen_rx)
            .await
            .expect("origin head observation timed out")
            .expect("origin head observation dropped");
        client
            .write_all(b"GET /forbidden-second HTTP/1.1\r\nHost: attribution.invalid\r\n\r\nLATE-CLIENT-BYTES")
            .await
            .unwrap();
        release_tx.send(()).unwrap();
        // The client deliberately waits for terminal accounting before
        // consuming the response, so a close with unread input cannot hide
        // its reset behind client read timing.
        let stats = wait_stats(&engine, "late-client close", |s| s.direct == 1).await;
        assert_eq!(
            stats,
            StatsSnapshot {
                accepted: 1,
                direct: 1,
                bytes_up: expected.len() as u64,
                bytes_down: response.len() as u64,
                ..zero_stats()
            }
        );
        let mut received = Vec::new();
        timeout(IO_LIMIT, client.read_to_end(&mut received))
            .await
            .expect("client response read timed out")
            .expect("response was lost to a reset from unread client bytes");
        assert_eq!(received, response);
        let origin = origin.await.unwrap();
        assert_eq!(origin.head, expected);
        assert!(origin.leaked.is_empty(), "origin saw client payload {:?}", origin.leaked);
        let _ = client.shutdown().await;
    })
    .await
    .expect("late-client regression timed out");
    assert_eq!(
        timeout(SAFETY, engine.stop()).await.unwrap().state,
        "stopped"
    );
}

#[tokio::test]
async fn real_loopback_long_and_slow_response_finishes_with_exact_wire_counts() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backend = listener.local_addr().unwrap();
    let (first_sent_tx, first_sent_rx) = oneshot::channel::<()>();
    let release = Arc::new(Notify::new());
    let origin_release = release.clone();
    let payload: Vec<u8> = (0..196_608usize)
        .map(|i| ((i * 31 + 7) % 251) as u8)
        .collect();
    let head = b"HTTP/1.1 200 OK\r\nContent-Length: 196608\r\nConnection: close\r\n\r\n".to_vec();
    let mut expected = head.clone();
    expected.extend_from_slice(&payload);
    let origin_payload = payload.clone();
    let head_len = head.len();
    let origin = tokio::spawn(async move {
        let (mut stream, _) = timeout(IO_LIMIT, listener.accept()).await.unwrap().unwrap();
        let request_head = timeout(IO_LIMIT, read_head_exact(&mut stream))
            .await
            .unwrap()
            .unwrap();
        timeout(IO_LIMIT, stream.write_all(&head))
            .await
            .unwrap()
            .unwrap();
        timeout(IO_LIMIT, stream.write_all(&origin_payload[..4096]))
            .await
            .unwrap()
            .unwrap();
        first_sent_tx.send(()).unwrap();
        origin_release.notified().await;
        for chunk in origin_payload[4096..].chunks(3001) {
            timeout(IO_LIMIT, stream.write_all(chunk))
                .await
                .unwrap()
                .unwrap();
            // Cooperative yield only; no wall-clock sleep decides ordering.
            tokio::task::yield_now().await;
        }
        timeout(IO_LIMIT, stream.shutdown()).await.unwrap().unwrap();
        request_head
    });
    let engine = Engine::new(direct_config());
    let proxy: SocketAddr = timeout(SAFETY, engine.start())
        .await
        .unwrap()
        .unwrap()
        .mixed_address
        .unwrap()
        .parse()
        .unwrap();
    let authority = backend.to_string();
    let expected_head = format!(
        "GET /large HTTP/1.1\r\nhost: {authority}\r\nx-stream: yes\r\nConnection: close\r\n\r\n"
    )
    .into_bytes();
    timeout(SAFETY, async {
        let mut client = timeout(IO_LIMIT, TcpStream::connect(proxy))
            .await
            .unwrap()
            .unwrap();
        timeout(
            IO_LIMIT,
            client.write_all(
                format!("GET /large HTTP/1.1\r\nHost: {authority}\r\nX-Stream: yes\r\n\r\n")
                    .as_bytes(),
            ),
        )
        .await
        .unwrap()
        .unwrap();
        let mut prefix = vec![0u8; head_len + 4096];
        timeout(IO_LIMIT, client.read_exact(&mut prefix))
            .await
            .unwrap()
            .unwrap();
        first_sent_rx.await.unwrap();
        assert_eq!(prefix, expected[..prefix.len()]);
        release.notify_one();
        let mut rest = Vec::new();
        timeout(IO_LIMIT, client.read_to_end(&mut rest))
            .await
            .unwrap()
            .unwrap();
        let mut received = prefix;
        received.extend_from_slice(&rest);
        assert_eq!(received, expected);
        let seen = origin.await.unwrap();
        assert_eq!(seen, expected_head);
        let stats = wait_stats(&engine, "long response", |s| s.direct == 1).await;
        assert_eq!(
            stats,
            StatsSnapshot {
                accepted: 1,
                direct: 1,
                bytes_up: expected_head.len() as u64,
                bytes_down: expected.len() as u64,
                ..zero_stats()
            }
        );
        let _ = client.shutdown().await;
    })
    .await
    .expect("long/slow response exceeded safety guard");
    assert_eq!(
        timeout(SAFETY, engine.stop()).await.unwrap().state,
        "stopped"
    );
}

#[tokio::test]
async fn real_loopback_cancel_and_origin_reset_have_distinct_terminal_outcomes() {
    // Explicit stop while an established response is in flight: Cancelled, zero bytes.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backend = listener.local_addr().unwrap();
    let (started_tx, started_rx) = oneshot::channel::<()>();
    let origin = tokio::spawn(async move {
        let (mut stream, _) = timeout(IO_LIMIT, listener.accept()).await.unwrap().unwrap();
        let _head = timeout(IO_LIMIT, read_head_exact(&mut stream))
            .await
            .unwrap()
            .unwrap();
        timeout(
            IO_LIMIT,
            stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 9999\r\n\r\npartial"),
        )
        .await
        .unwrap()
        .unwrap();
        started_tx.send(()).unwrap();
        let mut tail = Vec::new();
        timeout(IO_LIMIT, stream.read_to_end(&mut tail))
            .await
            .unwrap()
            .unwrap();
        tail
    });
    let engine = Engine::new(direct_config());
    let proxy: SocketAddr = timeout(SAFETY, engine.start())
        .await
        .unwrap()
        .unwrap()
        .mixed_address
        .unwrap()
        .parse()
        .unwrap();
    let mut client = timeout(IO_LIMIT, TcpStream::connect(proxy))
        .await
        .unwrap()
        .unwrap();
    timeout(
        IO_LIMIT,
        client.write_all(format!("GET /cancel HTTP/1.1\r\nHost: {backend}\r\n\r\n").as_bytes()),
    )
    .await
    .unwrap()
    .unwrap();
    started_rx.await.unwrap();
    let mut partial = [0u8; 13];
    timeout(IO_LIMIT, client.read_exact(&mut partial))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&partial, b"HTTP/1.1 200 ");
    let stopped = timeout(SAFETY, engine.stop()).await.unwrap();
    assert_eq!(stopped.state, "stopped");
    assert_eq!(
        stopped.stats,
        StatsSnapshot {
            accepted: 1,
            cancelled: 1,
            ..zero_stats()
        }
    );
    let tail = timeout(SAFETY, origin).await.unwrap().unwrap();
    assert!(
        tail.is_empty(),
        "proxy must not forward more client bytes after cancellation"
    );
    drop(client);

    // Origin abort after accepting/draining a prefix of the rewritten request:
    // the relay reports abnormal Failure, not Direct-with-zero or Cancelled.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backend = listener.local_addr().unwrap();
    let (reset_tx, reset_rx) = oneshot::channel::<()>();
    let origin = tokio::spawn(async move {
        let (mut stream, _) = timeout(IO_LIMIT, listener.accept()).await.unwrap().unwrap();
        let mut bytes = [0u8; 8];
        timeout(IO_LIMIT, stream.read_exact(&mut bytes))
            .await
            .unwrap()
            .unwrap();
        // Deliberately close with the rest of the rewritten head still unread;
        // the kernel aborts that connection instead of delivering a response.
        reset_tx.send(()).unwrap();
        drop(stream);
    });
    let engine = Engine::new(direct_config());
    let proxy: SocketAddr = timeout(SAFETY, engine.start())
        .await
        .unwrap()
        .unwrap()
        .mixed_address
        .unwrap()
        .parse()
        .unwrap();
    let mut client = timeout(IO_LIMIT, TcpStream::connect(proxy))
        .await
        .unwrap()
        .unwrap();
    timeout(
        IO_LIMIT,
        client.write_all(format!("GET /reset HTTP/1.1\r\nHost: {backend}\r\n\r\n").as_bytes()),
    )
    .await
    .unwrap()
    .unwrap();
    reset_rx.await.unwrap();
    origin.await.unwrap();
    let stats = wait_stats(&engine, "origin reset", |s| s.failed == 1).await;
    assert_eq!(
        stats,
        StatsSnapshot {
            accepted: 1,
            failed: 1,
            ..zero_stats()
        }
    );
    let mut response = Vec::new();
    match timeout(IO_LIMIT, client.read_to_end(&mut response))
        .await
        .unwrap()
    {
        Ok(_) => assert!(
            response.is_empty(),
            "reset origin must not yield a successful response"
        ),
        Err(error) => assert!(
            matches!(
                error.kind(),
                std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionAborted
            ),
            "unexpected client close: {error}"
        ),
    }
    let stopped = timeout(SAFETY, engine.stop()).await.unwrap();
    assert_eq!((stopped.state.as_str(), stopped.stats), ("stopped", stats));
}
