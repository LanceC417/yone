//! QF-02/QF-04 regression coverage for the lifetime of relay phases relative
//! to the handshake deadline.
//!
//! A deadline that guards negotiation and dialing must not remain armed over
//! the established byte relay. These tests use the explicit manual clock so
//! crossing the ten-second boundary is deterministic and needs no wall sleep.

use std::future::Future;
use std::net::SocketAddr;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::oneshot;
use yone_core::parse_config;
use yone_runtime::{Engine, RuntimeEnv, StatsSnapshot};
use yone_testkit::{MemoryStream, TestEnv};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const SAFETY_TIMEOUT: Duration = Duration::from_secs(5);
const YIELD_LIMIT: usize = 100_000;
const CONNECT_ESTABLISHED: &[u8] =
    b"HTTP/1.1 200 Connection Established\r\nProxy-Agent: Yone\r\n\r\n";

fn config() -> String {
    "mode: rule\nbind-address: 127.0.0.1\nmixed-port: 0\nrules:\n  - MATCH,DIRECT\n".to_owned()
}

async fn guarded<F: Future>(future: F) -> F::Output {
    tokio::time::timeout(SAFETY_TIMEOUT, future)
        .await
        .expect("manual-clock relay regression exceeded the wall-clock safety guard")
}

async fn wait_for_direct<E: RuntimeEnv>(engine: &Engine<E>) -> StatsSnapshot {
    for _ in 0..YIELD_LIMIT {
        let status = engine.status();
        if status.stats.direct == 1 && status.stats.active == 0 {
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
        "relay did not reach its terminal Direct accounting: {:?}",
        engine.status()
    );
}

async fn read_head(stream: &mut MemoryStream) -> Vec<u8> {
    let mut head = Vec::new();
    let mut chunk = [0u8; 128];
    loop {
        let read = stream
            .read(&mut chunk)
            .await
            .expect("read backend request head");
        assert_ne!(read, 0, "client closed before completing its request head");
        head.extend_from_slice(&chunk[..read]);
        if head.windows(4).any(|window| window == b"\r\n\r\n") {
            assert!(head.len() <= 8192);
            return head;
        }
        assert!(
            head.len() < 8192,
            "request head unexpectedly exceeded the fixture bound"
        );
    }
}

#[tokio::test(flavor = "current_thread")]
async fn established_http_connect_tunnel_is_not_owned_by_handshake_deadline() {
    let env = TestEnv::new();
    let clock = env.clock().clone();
    let (listener, backend) = env.bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
    assert!(backend.ip().is_loopback() && backend.port() != 0);
    let backend_env = env.clone();
    let backend_task = env.spawn(async move {
        let (mut stream, _) = backend_env.accept(&listener).await.unwrap();
        let mut payload = [0u8; 4];
        stream.read_exact(&mut payload).await.unwrap();
        stream.write_all(&payload).await.unwrap();
        stream.shutdown().await.unwrap();
    });
    let engine = Engine::with_env(parse_config(&config()).unwrap(), env.clone());
    let started = engine.start().await.unwrap();
    assert_eq!(started.state, "running");
    let proxy: SocketAddr = started.mixed_address.unwrap().parse().unwrap();
    let mut client = env.connect(proxy).await.unwrap();
    guarded(async {
        let request = format!("CONNECT {backend} HTTP/1.1\r\nHost: {backend}\r\n\r\n");
        client.write_all(request.as_bytes()).await.unwrap();
        let mut established = vec![0u8; CONNECT_ESTABLISHED.len()];
        client.read_exact(&mut established).await.unwrap();
        assert_eq!(established, CONNECT_ESTABLISHED);
        assert_eq!(
            clock.pending_timers(),
            0,
            "an established tunnel must not retain the handshake timeout"
        );
        let advanced = clock.advance(HANDSHAKE_TIMEOUT);
        assert_eq!(advanced.from, Duration::ZERO);
        assert_eq!(advanced.to, HANDSHAKE_TIMEOUT);
        assert!(
            advanced.released.is_empty(),
            "the handshake deadline escaped into the active relay: {:?}",
            advanced.released
        );
        client.write_all(b"ping").await.unwrap();
        let mut echo = [0u8; 4];
        client.read_exact(&mut echo).await.unwrap();
        assert_eq!(&echo, b"ping");
        client.shutdown().await.unwrap();
        backend_task.await.unwrap();
    })
    .await;
    let stats = wait_for_direct(&engine).await;
    assert_eq!(
        stats,
        StatsSnapshot {
            accepted: 1,
            active: 0,
            direct: 1,
            rejected: 0,
            unsupported: 0,
            failed: 0,
            cancelled: 0,
            bytes_up: 4,
            bytes_down: 4,
            proxied: 0,
            named_failed: 0,
            handshake_bytes_up: 0,
            handshake_bytes_down: 0,
        }
    );
    let stopped = engine.stop().await;
    assert_eq!(stopped.state, "stopped");
    assert_eq!(stopped.stats, stats);
    assert_eq!(clock.now(), HANDSHAKE_TIMEOUT);
    assert_eq!(clock.pending_timers(), 0);
}

#[tokio::test(flavor = "current_thread")]
async fn established_socks5_tunnel_is_not_owned_by_handshake_deadline() {
    let env = TestEnv::new();
    let clock = env.clock().clone();
    let (listener, backend) = env.bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
    let backend_env = env.clone();
    let backend_task = env.spawn(async move {
        let (mut stream, _) = backend_env.accept(&listener).await.unwrap();
        let mut payload = [0u8; 4];
        stream.read_exact(&mut payload).await.unwrap();
        stream.write_all(&payload).await.unwrap();
    });
    let engine = Engine::with_env(parse_config(&config()).unwrap(), env.clone());
    let started = engine.start().await.unwrap();
    let proxy: SocketAddr = started.mixed_address.unwrap().parse().unwrap();
    let mut client = env.connect(proxy).await.unwrap();
    guarded(async {
        client.write_all(&[5, 1, 0]).await.unwrap();
        let mut method = [0u8; 2];
        client.read_exact(&mut method).await.unwrap();
        assert_eq!(method, [5, 0]);
        let mut request = vec![5, 1, 0, 1];
        match backend.ip() {
            std::net::IpAddr::V4(ip) => request.extend_from_slice(&ip.octets()),
            _ => panic!("fixture backend must be IPv4 loopback"),
        }
        request.extend_from_slice(&backend.port().to_be_bytes());
        client.write_all(&request).await.unwrap();
        let mut reply = [0u8; 10];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply, [5, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
        assert_eq!(
            clock.pending_timers(),
            0,
            "an established SOCKS5 tunnel must not retain the handshake timeout"
        );
        assert!(clock.advance(HANDSHAKE_TIMEOUT).released.is_empty());
        client.write_all(b"pong").await.unwrap();
        let mut echo = [0u8; 4];
        client.read_exact(&mut echo).await.unwrap();
        assert_eq!(&echo, b"pong");
        client.shutdown().await.unwrap();
        backend_task.await.unwrap();
    })
    .await;
    let stats = wait_for_direct(&engine).await;
    assert_eq!(stats.accepted, 1);
    assert_eq!(stats.failed, 0);
    assert_eq!(stats.cancelled, 0);
    assert_eq!((stats.bytes_up, stats.bytes_down), (4, 4));
    assert_eq!(engine.stop().await.state, "stopped");
    assert_eq!(clock.pending_timers(), 0);
}

#[tokio::test(flavor = "current_thread")]
async fn established_plain_http_response_is_not_owned_by_handshake_deadline() {
    let env = TestEnv::new();
    let clock = env.clock().clone();
    let (listener, backend) = env.bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
    let (ready_sender, ready_receiver) = oneshot::channel();
    let (continue_sender, continue_receiver) = oneshot::channel();
    let backend_env = env.clone();
    let backend_task = env.spawn(async move {
        let (mut stream, _) = backend_env.accept(&listener).await.unwrap();
        let head = read_head(&mut stream).await;
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\npar")
            .await
            .unwrap();
        ready_sender.send(()).unwrap();
        continue_receiver.await.unwrap();
        stream.write_all(b"tial").await.unwrap();
        drop(stream);
        head
    });
    let engine = Engine::with_env(parse_config(&config()).unwrap(), env.clone());
    let started = engine.start().await.unwrap();
    let proxy: SocketAddr = started.mixed_address.unwrap().parse().unwrap();
    let mut client = env.connect(proxy).await.unwrap();
    let expected_forwarded =
        format!("GET /slow HTTP/1.1\r\nhost: {backend}\r\nConnection: close\r\n\r\n");
    let request =
        format!("GET /slow HTTP/1.1\r\nHost: {backend}\r\nProxy-Connection: keep-alive\r\n\r\n");
    let backend_head = guarded(async {
        client.write_all(request.as_bytes()).await.unwrap();
        let mut response_head = [0u8; 38];
        client.read_exact(&mut response_head).await.unwrap();
        assert_eq!(
            &response_head,
            b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\n"
        );
        let mut first = [0u8; 3];
        client.read_exact(&mut first).await.unwrap();
        assert_eq!(&first, b"par");
        ready_receiver.await.unwrap();
        assert_eq!(
            clock.pending_timers(),
            0,
            "an established HTTP response relay must not retain the handshake timeout"
        );
        assert!(
            clock.advance(HANDSHAKE_TIMEOUT).released.is_empty(),
            "the handshake deadline cancelled a streaming HTTP response"
        );
        continue_sender.send(()).unwrap();
        let mut rest = [0u8; 4];
        client.read_exact(&mut rest).await.unwrap();
        assert_eq!(&rest, b"tial");
        let mut eof = [0u8; 1];
        assert_eq!(client.read(&mut eof).await.unwrap(), 0);
        client.shutdown().await.unwrap();
        backend_task.await.unwrap()
    })
    .await;
    assert_eq!(String::from_utf8(backend_head).unwrap(), expected_forwarded);
    let stats = wait_for_direct(&engine).await;
    assert_eq!(stats.accepted, 1);
    assert_eq!(stats.failed, 0);
    assert_eq!(stats.cancelled, 0);
    assert_eq!(stats.bytes_up, expected_forwarded.len() as u64);
    assert_eq!(
        stats.bytes_down,
        "HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\npartial".len() as u64
    );
    assert_eq!(engine.stop().await.state, "stopped");
    assert_eq!(clock.pending_timers(), 0);
}
