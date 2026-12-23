//! Q0 regression coverage for plain-HTTP relay isolation and SOCKS5 request validation.
//! TestEnv uses only in-memory sockets, synthetic DNS and the manual clock. No wall-clock
//! sleeps are used to decide ordering; the outer timeout is a deadlock safety guard only.

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::task::{JoinHandle, JoinSet};
use yone_core::parse_config;
use yone_runtime::{Elapsed, Engine, RuntimeEnv, StatsSnapshot};
use yone_testkit::{MemoryListener, MemoryStream, TestEnv};

const SAFETY: Duration = Duration::from_secs(5);
const YIELDS: usize = 100_000;
const GET_RESPONSE: &[u8] =
    b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello";
const HEAD_RESPONSE: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\n";
const HTTP10_RESPONSE: &[u8] = b"HTTP/1.0 200 OK\r\nContent-Length: 3\r\n\r\nold";

fn direct_config() -> yone_core::Config {
    parse_config("mode: rule\nbind-address: 127.0.0.1\nmixed-port: 0\nrules:\n  - MATCH,DIRECT\n")
        .unwrap()
}

fn expected_error(status: u16, reason: &str, detail: &str) -> Vec<u8> {
    let body = format!("Yone: {detail}\n");
    format!("HTTP/1.1 {status} {reason}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).into_bytes()
}

async fn guard<F: Future>(future: F) -> F::Output {
    tokio::time::timeout(SAFETY, future)
        .await
        .expect("TestEnv regression exceeded wall-clock safety guard")
}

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

async fn wait_stats<E: RuntimeEnv>(
    engine: &Engine<E>,
    predicate: impl Fn(&StatsSnapshot) -> bool,
) -> StatsSnapshot {
    for _ in 0..YIELDS {
        let status = engine.status();
        if predicate(&status.stats) {
            assert_eq!(
                status.stats.active, 0,
                "terminal stats must not retain an active session"
            );
            assert_eq!(engine.resources().active, 0);
            assert_eq!(
                engine.resources().released_total,
                engine.resources().acquired_total
            );
            return status.stats;
        }
        tokio::task::yield_now().await;
    }
    panic!(
        "session did not reach expected terminal state: {:?}",
        engine.status()
    );
}

async fn wait_direct<E: RuntimeEnv>(engine: &Engine<E>, count: u64) -> StatsSnapshot {
    wait_stats(engine, |s| s.direct == count && s.active == 0).await
}

async fn wait_failed<E: RuntimeEnv>(engine: &Engine<E>, count: u64) -> StatsSnapshot {
    wait_stats(engine, |s| s.failed == count && s.active == 0).await
}

async fn start_with_addr<E: RuntimeEnv>(env: &E) -> (Engine<E>, SocketAddr) {
    let engine = Engine::with_env(direct_config(), env.clone());
    let status = guard(engine.start()).await.expect("start");
    let addr = status
        .mixed_address
        .expect("mixed address")
        .parse()
        .unwrap();
    (engine, addr)
}

/// Reads exactly through the first CRLFCRLF, one byte at a time, so the fixture itself
/// never consumes bytes that a broken relay might forward past the request head.
async fn read_head_exact(stream: &mut MemoryStream) -> Vec<u8> {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        let mut byte = [0u8; 1];
        stream
            .read_exact(&mut byte)
            .await
            .expect("origin reads request head");
        head.push(byte[0]);
        assert!(head.len() <= 16 * 1024, "origin fixture head overflow");
    }
    head
}

#[derive(Clone)]
struct CountingEnv {
    inner: TestEnv,
    connects: Arc<AtomicUsize>,
    resolves: Arc<AtomicUsize>,
}

impl CountingEnv {
    fn new() -> Self {
        Self {
            inner: TestEnv::new(),
            connects: Arc::new(AtomicUsize::new(0)),
            resolves: Arc::new(AtomicUsize::new(0)),
        }
    }
    fn connects(&self) -> usize {
        self.connects.load(Ordering::SeqCst)
    }
    fn resolves(&self) -> usize {
        self.resolves.load(Ordering::SeqCst)
    }
}

impl RuntimeEnv for CountingEnv {
    type Stream = MemoryStream;
    type Listener = MemoryListener;
    fn now(&self) -> Duration {
        self.inner.now()
    }
    fn timeout<F>(
        &self,
        duration: Duration,
        future: F,
    ) -> impl Future<Output = Result<F::Output, Elapsed>> + Send
    where
        F: Future + Send,
    {
        self.inner.timeout(duration, future)
    }
    fn bind(
        &self,
        addr: SocketAddr,
    ) -> impl Future<Output = io::Result<(Self::Listener, SocketAddr)>> + Send {
        self.inner.bind(addr)
    }
    fn accept(
        &self,
        listener: &Self::Listener,
    ) -> impl Future<Output = io::Result<(Self::Stream, SocketAddr)>> + Send {
        self.inner.accept(listener)
    }
    fn connect(&self, addr: SocketAddr) -> impl Future<Output = io::Result<Self::Stream>> + Send {
        self.connects.fetch_add(1, Ordering::SeqCst);
        self.inner.connect(addr)
    }
    fn resolve(
        &self,
        host: &str,
        port: u16,
    ) -> impl Future<Output = io::Result<Vec<SocketAddr>>> + Send {
        self.resolves.fetch_add(1, Ordering::SeqCst);
        self.inner.resolve(host, port)
    }
    fn yield_now(&self) -> impl Future<Output = ()> + Send {
        self.inner.yield_now()
    }
    fn spawn<F>(&self, future: F) -> JoinHandle<F::Output>
    where
        F: Future + Send + 'static,
        F::Output: Send + 'static,
    {
        self.inner.spawn(future)
    }
    fn spawn_tracked<F>(&self, tasks: &mut JoinSet<()>, future: F)
    where
        F: Future<Output = ()> + Send + 'static,
    {
        self.inner.spawn_tracked(tasks, future)
    }
    fn observe_tracked_len(&self, len: usize) {
        self.inner.observe_tracked_len(len)
    }
    fn session_limit(&self) -> usize {
        self.inner.session_limit()
    }
    fn observation_target(&self) -> Option<yone_runtime::ObservationTarget> {
        self.inner.observation_target()
    }
}

#[tokio::test(flavor = "current_thread")]
async fn plain_http_completes_on_upstream_eof_while_client_write_side_stays_open() {
    let env = TestEnv::new();
    let (listener, backend) = env.bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
    let authority = backend.to_string();
    let backend_env = env.clone();
    let origin = env.spawn(async move {
        let (mut stream, _) = backend_env.accept(&listener).await.unwrap();
        let head = read_head_exact(&mut stream).await;
        assert!(head.starts_with(b"GET /open HTTP/1.1\r\n"));
        stream.write_all(GET_RESPONSE).await.unwrap();
        stream.shutdown().await.unwrap();
        head
    });
    let (engine, proxy) = start_with_addr(&env).await;
    let (response, expected_head) = guard(async {
        let mut client = env.connect(proxy).await.unwrap();
        client
            .write_all(format!("GET /open HTTP/1.1\r\nHost: {authority}\r\n\r\n").as_bytes())
            .await
            .unwrap();
        let mut response = Vec::new();
        client.read_to_end(&mut response).await.unwrap();
        // Deliberately keep the client write half open through the terminal check.
        let head = origin.await.unwrap();
        assert_eq!(response, GET_RESPONSE);
        let stats = wait_direct(&engine, 1).await;
        assert_eq!(stats.bytes_up, head.len() as u64);
        assert_eq!(stats.bytes_down, GET_RESPONSE.len() as u64);
        let stopped = engine.stop().await;
        assert_eq!((stopped.state.as_str(), stopped.stats), ("stopped", stats));
        // Explicit shutdown only after the relay already released its lease.
        client.shutdown().await.unwrap();
        (response, head)
    })
    .await;
    assert_eq!(response, GET_RESPONSE);
    assert_eq!(
        expected_head,
        format!("GET /open HTTP/1.1\r\nhost: {authority}\r\nConnection: close\r\n\r\n").as_bytes()
    );
}

#[tokio::test(flavor = "current_thread")]
async fn plain_http_discards_prefetched_and_later_client_bytes_and_never_forwards_them() {
    for coalesced in [false, true] {
        let env = TestEnv::new();
        let (listener, backend) = env.bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let authority = backend.to_string();
        let backend_env = env.clone();
        let origin = env.spawn(async move {
            let (mut stream, _) = backend_env.accept(&listener).await.unwrap();
            let head = read_head_exact(&mut stream).await;
            stream.write_all(GET_RESPONSE).await.unwrap();
            stream.shutdown().await.unwrap();
            let mut leaked = Vec::new();
            stream.read_to_end(&mut leaked).await.unwrap();
            (head, leaked)
        });
        let (engine, proxy) = start_with_addr(&env).await;
        let request_head =
            format!("GET /only-head HTTP/1.1\r\nHost: {authority}\r\n\r\n").into_bytes();
        let prefetched = if coalesced {
            vec![b'P'; 2048]
        } else {
            b"PREFETCHED".to_vec()
        };
        let (head, leaked, stats) = guard(async {
            let mut client = env.connect(proxy).await.unwrap();
            if coalesced {
                client.write_all(&request_head).await.unwrap();
                client.write_all(&prefetched).await.unwrap();
            } else {
                client.write_all(&request_head).await.unwrap();
            }
            let mut response = Vec::new();
            client.read_to_end(&mut response).await.unwrap();
            assert_eq!(response, GET_RESPONSE);
            if !coalesced {
                let mut extra = b"LATE-CLIENT-DATA".to_vec();
                // A conforming relay has already closed its side; a reset pipe is fine.
                if client.write_all(&extra).await.is_ok() {
                    extra.extend_from_slice(b"-more");
                    let _ = client.write_all(b"-more").await;
                }
            }
            let _ = client.shutdown().await;
            let (head, leaked) = origin.await.unwrap();
            let stats = wait_direct(&engine, 1).await;
            (head, leaked, stats)
        })
        .await;
        let expected =
            format!("GET /only-head HTTP/1.1\r\nhost: {authority}\r\nConnection: close\r\n\r\n")
                .into_bytes();
        assert_eq!(
            head, expected,
            "coalesced={coalesced}: origin must see only the rewritten head"
        );
        assert!(
            leaked.is_empty(),
            "coalesced={coalesced}: origin received forbidden client bytes: {leaked:?}"
        );
        assert_eq!(
            stats,
            StatsSnapshot {
                accepted: 1,
                direct: 1,
                bytes_up: expected.len() as u64,
                bytes_down: GET_RESPONSE.len() as u64,
                ..zero_stats()
            }
        );
        assert_eq!(engine.stop().await.state, "stopped");
    }
}

#[tokio::test(flavor = "current_thread")]
async fn plain_http_forwarding_covers_get_head_http10_http11_and_header_subset_exactly() {
    let env = TestEnv::new();
    let (listener, backend) = env.bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
    let authority = backend.to_string();
    let responses: [&[u8]; 4] = [GET_RESPONSE, HEAD_RESPONSE, HTTP10_RESPONSE, GET_RESPONSE];
    let expected_heads: Vec<Vec<u8>> = vec![
        format!("GET /get HTTP/1.1\r\nhost: {authority}\r\nx-keep: visible\r\ncontent-length: 0\r\nConnection: close\r\n\r\n").into_bytes(),
        format!("HEAD /head HTTP/1.1\r\nhost: {authority}\r\nx-keep: head\r\nConnection: close\r\n\r\n").into_bytes(),
        format!("GET /legacy?q=1 HTTP/1.0\r\nhost: {authority}\r\nx-version: legacy\r\nConnection: close\r\n\r\n").into_bytes(),
        format!("GET /nominated HTTP/1.1\r\nhost: {authority}\r\nx-survives: yes\r\nConnection: close\r\n\r\n").into_bytes(),
    ];
    let expected_for_origin = expected_heads.clone();
    let backend_env = env.clone();
    let origin = env.spawn(async move {
        let mut seen = Vec::new();
        for expected in &expected_for_origin {
            let (mut stream, _) = backend_env.accept(&listener).await.unwrap();
            let head = read_head_exact(&mut stream).await;
            stream.write_all(responses[seen.len()]).await.unwrap();
            stream.shutdown().await.unwrap();
            let mut leaked = Vec::new();
            stream.read_to_end(&mut leaked).await.unwrap();
            assert!(
                leaked.is_empty(),
                "origin saw bytes beyond forwarded head: {leaked:?}"
            );
            assert_eq!(&head, expected);
            seen.push(head);
        }
        seen
    });
    let (engine, proxy) = start_with_addr(&env).await;
    let requests: Vec<Vec<u8>> = vec![
        format!("GET /get HTTP/1.1\r\nHost: {authority}\r\nConnection: keep-alive, X-Hop-One, X-Hop-Two\r\nX-Hop-One: remove\r\nConnection: X-Hop-Three\r\nX-Hop-Two: remove\r\nX-Hop-Three: remove\r\nKeep-Alive: timeout=5\r\nProxy-Connection: keep-alive\r\nProxy-Authorization: Basic c2VjcmV0\r\nProxy-Authenticate: Basic realm=origin\r\nTE: trailers\r\nUpgrade: yone-test-protocol/1\r\nTrailer: X-Checksum\r\nX-Keep: visible\r\nContent-Length: \t 0 \t\r\n\r\n").into_bytes(),
        format!("HEAD /head HTTP/1.1\r\nHost: {authority}\r\nX-Keep: head\r\n\r\n").into_bytes(),
        format!("GET http://{authority}/legacy?q=1 HTTP/1.0\r\nHost: ignored.invalid\r\nConnection: keep-alive\r\nProxy-Authorization: Basic c2VjcmV0\r\nX-Version: legacy\r\n\r\n").into_bytes(),
        format!("GET /nominated HTTP/1.1\r\nHost: {authority}\r\nConnection: keep-alive, TE, Upgrade, Trailer, Proxy-Authenticate\r\nX-Survives: yes\r\nTE: gzip\r\nUpgrade: h2c\r\nTrailer: X-Sum\r\n\r\n").into_bytes(),
    ];
    let mut total_up = 0u64;
    let mut total_down = 0u64;
    guard(async {
        for (index, request) in requests.iter().enumerate() {
            let mut client = env.connect(proxy).await.unwrap();
            client.write_all(request).await.unwrap();
            let mut response = Vec::new();
            client.read_to_end(&mut response).await.unwrap();
            assert_eq!(
                response, responses[index],
                "case {index} response bytes must pass through"
            );
            assert_eq!(engine.status().stats.direct, index as u64 + 1);
            total_up += expected_heads[index].len() as u64;
            total_down += responses[index].len() as u64;
            // Old relay waits here for client EOF while the client write side is open.
            let stats = wait_direct(&engine, index as u64 + 1).await;
            assert_eq!((stats.bytes_up, stats.bytes_down), (total_up, total_down));
            // Keep the client alive across the terminal assertion, then drop.
            drop(client);
        }
    })
    .await;
    let seen = origin.await.unwrap();
    assert_eq!(seen, expected_heads);
    let stats = engine.status().stats;
    assert_eq!(
        stats,
        StatsSnapshot {
            accepted: 4,
            direct: 4,
            bytes_up: total_up,
            bytes_down: total_down,
            ..zero_stats()
        }
    );
    assert_eq!(engine.stop().await.stats, stats);
}

#[tokio::test(flavor = "current_thread")]
async fn plain_http_works_with_tiny_segmented_memory_buffers_and_counts_only_wire_bytes() {
    for capacity in [1usize, 3, 17] {
        let env = TestEnv::with_buffer_capacity(capacity);
        let (listener, backend) = env.bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let authority = backend.to_string();
        let backend_env = env.clone();
        let origin = env.spawn(async move {
            let (mut stream, _) = backend_env.accept(&listener).await.unwrap();
            let head = read_head_exact(&mut stream).await;
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: 32\r\nConnection: close\r\n\r\n{}",
                "s".repeat(32)
            );
            stream.write_all(response.as_bytes()).await.unwrap();
            stream.shutdown().await.unwrap();
            (head, response)
        });
        let (engine, proxy) = start_with_addr(&env).await;
        let (expected, (head, response)) = guard(async {
            let mut client = env.connect(proxy).await.unwrap();
            let expected = format!("GET /segmented HTTP/1.1\r\nhost: {authority}\r\nx-segment: yes\r\nConnection: close\r\n\r\n");
            client.write_all(expected.as_bytes()).await.unwrap();
            let mut response = Vec::new();
            client.read_to_end(&mut response).await.unwrap();
            let (head, expected_response) = origin.await.unwrap();
            assert_eq!(response.as_slice(), expected_response.as_bytes());
            let stats = wait_direct(&engine, 1).await;
            assert_eq!(stats.bytes_up, expected.len() as u64);
            assert_eq!(stats.bytes_down, response.len() as u64);
            let _ = client.shutdown().await;
            (expected, (head, response))
        }).await;
        assert_eq!(head.as_slice(), expected.as_bytes(), "capacity {capacity}");
        assert!(response
            .starts_with(b"HTTP/1.1 200 OK\r\nContent-Length: 32\r\nConnection: close\r\n\r\n"));
        assert!(response.ends_with(&[b's'; 32]));
        assert_eq!(engine.stop().await.state, "stopped");
    }
}

#[tokio::test(flavor = "current_thread")]
async fn plain_http_cancellation_keeps_zero_byte_cancelled_accounting_and_releases_session() {
    let env = TestEnv::new();
    let clock = env.clock().clone();
    let (listener, backend) = env.bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
    let authority = backend.to_string();
    let (accepted_tx, accepted_rx) = tokio::sync::oneshot::channel();
    let (partial_tx, partial_rx) = tokio::sync::oneshot::channel::<()>();
    let (continue_tx, continue_rx) = tokio::sync::oneshot::channel::<()>();
    let backend_env = env.clone();
    let origin = env.spawn(async move {
        let (mut stream, _) = backend_env.accept(&listener).await.unwrap();
        let head = read_head_exact(&mut stream).await;
        accepted_tx.send(()).unwrap();
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 999\r\n\r\npartial-")
            .await
            .unwrap();
        partial_tx.send(()).unwrap();
        let _ = continue_rx.await;
        let mut extra = [0u8; 8];
        let _ = stream.read(&mut extra).await;
        head
    });
    let (engine, proxy) = start_with_addr(&env).await;
    let partial = b"HTTP/1.1 200 OK\r\nContent-Length: 999\r\n\r\npartial-";
    let mut client = env.connect(proxy).await.unwrap();
    client
        .write_all(format!("GET /slow HTTP/1.1\r\nHost: {authority}\r\n\r\n").as_bytes())
        .await
        .unwrap();
    let (seen, ()) = guard(async {
        let () = accepted_rx.await.unwrap();
        let () = partial_rx.await.unwrap();
        let mut seen = vec![0u8; partial.len()];
        // Reading these bytes proves the relay already forwarded downstream bytes while pending.
        let mut got = Vec::new();
        while got.len() < seen.len() {
            let mut chunk = [0u8; 64];
            let n = client.read(&mut chunk).await.unwrap();
            assert!(n > 0);
            got.extend_from_slice(&chunk[..n]);
        }
        assert_eq!(got.as_slice(), partial);
        seen.copy_from_slice(&got);
        (seen, ())
    })
    .await;
    assert_eq!(seen.as_slice(), partial);
    assert_eq!(
        clock.pending_timers(),
        0,
        "established slow HTTP response must not retain a handshake timer"
    );
    let stopped = guard(engine.stop()).await;
    assert_eq!(
        stopped.stats,
        StatsSnapshot {
            accepted: 1,
            cancelled: 1,
            ..zero_stats()
        }
    );
    assert_eq!(engine.resources().active, 0);
    let _ = continue_tx.send(());
    let head = guard(origin).await.unwrap();
    assert_eq!(
        head,
        format!("GET /slow HTTP/1.1\r\nhost: {authority}\r\nConnection: close\r\n\r\n").as_bytes()
    );
    drop(client);
    assert_eq!(engine.stop().await.state, "stopped");
}

#[tokio::test(flavor = "current_thread")]
async fn rejected_http_requests_perform_zero_dns_lookups_connects_or_upstream_writes() {
    let env = CountingEnv::new();
    let (listener, backend) = env
        .inner
        .bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let authority = backend.to_string();
    let backend_env = env.inner.clone();
    let origin = backend_env.clone().spawn(async move {
        let (mut stream, _) = backend_env
            .accept(&listener)
            .await
            .expect("rejected request reached origin");
        let head = read_head_exact(&mut stream).await;
        stream.write_all(GET_RESPONSE).await.unwrap();
        stream.shutdown().await.unwrap();
        head
    });
    let (engine, proxy) = start_with_addr(&env).await;
    struct Case {
        request: Vec<u8>,
        response: Vec<u8>,
    }
    let cases = vec![
        Case { request: format!("GET http://127.0.0.1:+{}/plus HTTP/1.1\r\nHost: ignored.invalid\r\n\r\n", backend.port()).into_bytes(), response: expected_error(400, "Bad Request", "expected an absolute http:// URL or origin-form with Host") },
        Case { request: format!("CONNECT 127.0.0.1:+{} HTTP/1.1\r\nHost: ignored.invalid\r\n\r\n", backend.port()).into_bytes(), response: expected_error(400, "Bad Request", "CONNECT target must be host:port") },
        Case { request: "GET /sneaky HTTP/1.1\r\nHost: synthetic.invalid\r\nContent-Length: \u{00a0}0\r\n\r\n".as_bytes().to_vec(), response: expected_error(400, "Bad Request", "malformed proxy request") },
        Case { request: "GET /sneaky HTTP/1.1\r\nHost: synthetic.invalid\r\nContent-Length: \u{2003}0\r\n\r\n".as_bytes().to_vec(), response: expected_error(400, "Bad Request", "malformed proxy request") },
        Case { request: b"GET /sneaky HTTP/1.1\r\nHost: synthetic.invalid\r\nContent-Length: +0\r\n\r\n".to_vec(), response: expected_error(400, "Bad Request", "malformed proxy request") },
        Case { request: "GET /sneaky HTTP/1.1\r\nHost: synthetic.invalid\r\nContent-Length: 0\u{00a0}\r\n\r\n".as_bytes().to_vec(), response: expected_error(400, "Bad Request", "malformed proxy request") },
        Case { request: b"GET /sneaky HTTP/1.1\r\nHost: synthetic.invalid\r\nContent-Length: 0 0\r\n\r\n".to_vec(), response: expected_error(400, "Bad Request", "malformed proxy request") },
        Case { request: b"GET /sneaky HTTP/1.1\r\nHost: synthetic.invalid\r\nContent-Length: 0, 0\r\n\r\n".to_vec(), response: expected_error(400, "Bad Request", "malformed proxy request") },
        Case { request: b"GET /body HTTP/1.1\r\nHost: synthetic.invalid\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec(), response: expected_error(501, "Not Implemented", "request bodies are not supported by the plain HTTP forwarder") },
        Case { request: b"POST /post HTTP/1.1\r\nHost: synthetic.invalid\r\nContent-Length: 0\r\n\r\n".to_vec(), response: expected_error(501, "Not Implemented", "plain HTTP forwarding currently supports GET and HEAD only") },
    ];
    guard(async {
        for (index, case) in cases.iter().enumerate() {
            let mut client = env.inner.connect(proxy).await.unwrap();
            client.write_all(&case.request).await.unwrap();
            let mut response = Vec::new();
            client.read_to_end(&mut response).await.unwrap();
            assert_eq!(response, case.response, "case {index}");
            let stats = wait_failed(&engine, index as u64 + 1).await;
            assert_eq!((stats.bytes_up, stats.bytes_down), (0, 0), "case {index}");
            assert_eq!(
                env.connects(),
                0,
                "case {index} connected before accepting the request"
            );
            assert_eq!(
                env.resolves(),
                0,
                "case {index} resolved before accepting the request"
            );
            assert!(
                env.inner.dns().queries().is_empty(),
                "case {index} queried DNS"
            );
            let _ = client.shutdown().await;
        }
    })
    .await;
    // A boundary probe contains only a zero Content-Length after legal SP/HTAB, so it is
    // admitted and dials exactly once. The rejected cases before it did not consume a lease.
    let (head, stats) = guard(async {
        let request = format!("GET /allowed HTTP/1.1\r\nHost: {authority}\r\nContent-Length: \t 0 \t\r\nTE: trailers\r\n\r\n");
        let mut client = env.inner.connect(proxy).await.unwrap();
        client.write_all(request.as_bytes()).await.unwrap();
        let mut response = Vec::new();
        client.read_to_end(&mut response).await.unwrap();
        assert_eq!(response, GET_RESPONSE);
        let head = origin.await.unwrap();
        let stats = wait_direct(&engine, 1).await;
        let _ = client.shutdown().await;
        (head, stats)
    }).await;
    let expected = format!("GET /allowed HTTP/1.1\r\nhost: {authority}\r\ncontent-length: 0\r\nConnection: close\r\n\r\n").into_bytes();
    assert_eq!(head, expected);
    assert_eq!(
        env.connects(),
        1,
        "only the admitted boundary request may connect"
    );
    assert_eq!(
        env.resolves(),
        0,
        "numeric boundary authority never resolves"
    );
    assert_eq!(
        stats,
        StatsSnapshot {
            accepted: cases.len() as u64 + 1,
            failed: cases.len() as u64,
            direct: 1,
            bytes_up: expected.len() as u64,
            bytes_down: GET_RESPONSE.len() as u64,
            ..zero_stats()
        }
    );
}

#[tokio::test(flavor = "current_thread")]
async fn socks5_nonzero_reserved_byte_is_rejected_before_any_dns_or_dial() {
    for reserved in [1u8, 0x80, 0xff] {
        let env = CountingEnv::new();
        let (engine, proxy) = start_with_addr(&env).await;
        guard(async {
            let mut client = env.inner.connect(proxy).await.unwrap();
            client.write_all(&[5, 1, 0]).await.unwrap();
            let mut method = [0u8; 2];
            client.read_exact(&mut method).await.unwrap();
            assert_eq!(method, [5, 0]);
            let mut request = vec![5, 1, reserved, 1, 127, 0, 0, 1];
            request.extend_from_slice(&9u16.to_be_bytes());
            client.write_all(&request).await.unwrap();
            let mut reply = [0u8; 10];
            client.read_exact(&mut reply).await.unwrap();
            assert_eq!(reply, [5, 1, 0, 1, 0, 0, 0, 0, 0, 0], "RSV={reserved:#x}");
            let mut eof = Vec::new();
            client.read_to_end(&mut eof).await.unwrap();
            assert!(eof.is_empty());
            let stats = wait_failed(&engine, 1).await;
            assert_eq!((stats.bytes_up, stats.bytes_down), (0, 0));
            assert_eq!(
                env.connects(),
                0,
                "RSV={reserved:#x} dialed before validation"
            );
            assert_eq!(env.resolves(), 0);
            assert!(env.inner.dns().queries().is_empty());
            let _ = client.shutdown().await;
        })
        .await;
        assert_eq!(engine.stop().await.state, "stopped");
    }
}
