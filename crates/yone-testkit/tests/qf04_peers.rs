//! Scripted raw, HTTP-origin and CONNECT-proxy fixtures. Expected wire bytes
//! are authored independently of production encoders/parsers.

use std::net::{Ipv4Addr, SocketAddr};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use yone_core::parse_config;
use yone_runtime::{Engine, RuntimeEnv};
use yone_testkit::{run_scripted_peer, MemoryStream, PeerStep, TestEnv, MAX_SCRIPTED_PEER_BYTES};

const BOUNDED_WAIT: Duration = Duration::from_secs(2);

fn loopback() -> SocketAddr {
    SocketAddr::from((Ipv4Addr::LOCALHOST, 0))
}

async fn read_head<S: tokio::io::AsyncRead + Unpin>(stream: &mut S) -> Vec<u8> {
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        stream.read_exact(&mut byte).await.unwrap();
        head.push(byte[0]);
        assert!(head.len() <= 8192);
    }
    head
}

fn engine_for(env: TestEnv) -> Engine<TestEnv> {
    let config = parse_config("mode: rule\nmixed-port: 0\nrules:\n  - MATCH,DIRECT\n").unwrap();
    Engine::with_env(config, env)
}

#[tokio::test]
async fn raw_script_keeps_fragmented_read_bytes_after_head_for_next_step() {
    let env = TestEnv::new();
    let (listener, addr) = env.bind(loopback()).await.unwrap();
    let script = vec![
        PeerStep::ReadHead { max_bytes: 4096 },
        PeerStep::ReadExact { bytes: 5 },
        PeerStep::Send(b"pong".to_vec()),
        PeerStep::ShutdownWrite,
    ];
    let worker = env.clone();
    let peer = env.spawn(async move {
        let (stream, _) = worker.accept(&listener).await.unwrap();
        run_scripted_peer(stream, &script).await.unwrap()
    });
    let mut client = env.connect(addr).await.unwrap();
    client
        .write_all(b"GET /raw HTTP/1.1\r\nHost: fixture\r\n\r\nhe")
        .await
        .unwrap();
    client.write_all(b"llo").await.unwrap();
    let mut reply = [0u8; 4];
    env.timeout(BOUNDED_WAIT, client.read_exact(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&reply, b"pong");
    let mut extra = [0u8; 1];
    assert_eq!(
        env.timeout(BOUNDED_WAIT, client.read(&mut extra))
            .await
            .unwrap()
            .unwrap(),
        0
    );
    let transcript = env.timeout(BOUNDED_WAIT, peer).await.unwrap().unwrap();
    assert_eq!(
        transcript.heads,
        vec![b"GET /raw HTTP/1.1\r\nHost: fixture\r\n\r\n".to_vec()]
    );
    assert_eq!(transcript.exact, vec![b"hello".to_vec()]);
    assert_eq!(transcript.bytes_sent, 4);
}

#[tokio::test]
async fn scripted_proxy_fixture_accepts_connect_then_speaks_raw_tunnel() {
    let env = TestEnv::new();
    let (listener, addr) = env.bind(loopback()).await.unwrap();
    let script = vec![
        PeerStep::ReadHead { max_bytes: 8192 },
        PeerStep::Send(b"HTTP/1.1 200 Connection Established\r\nX-Fixture: proxy\r\n\r\n".to_vec()),
        PeerStep::ReadExact { bytes: 4 },
        PeerStep::Send(b"tunnel-pong".to_vec()),
        PeerStep::ShutdownWrite,
    ];
    let worker = env.clone();
    let peer = env.spawn(async move {
        let (stream, _) = worker.accept(&listener).await.unwrap();
        run_scripted_peer(stream, &script).await.unwrap()
    });
    let mut client = env.connect(addr).await.unwrap();
    let request = b"CONNECT target.invalid:443 HTTP/1.1\r\nHost: target.invalid:443\r\n\r\n";
    client.write_all(request).await.unwrap();
    let head = env
        .timeout(BOUNDED_WAIT, read_head(&mut client))
        .await
        .unwrap();
    assert_eq!(
        head,
        b"HTTP/1.1 200 Connection Established\r\nX-Fixture: proxy\r\n\r\n"
    );
    client.write_all(b"ping").await.unwrap();
    client.shutdown().await.unwrap();
    let mut reply = Vec::new();
    env.timeout(BOUNDED_WAIT, client.read_to_end(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(reply, b"tunnel-pong");
    let transcript = env.timeout(BOUNDED_WAIT, peer).await.unwrap().unwrap();
    assert_eq!(transcript.heads, vec![request.to_vec()]);
    assert_eq!(transcript.exact, vec![b"ping".to_vec()]);
    assert_eq!(
        transcript.bytes_sent,
        b"HTTP/1.1 200 Connection Established\r\nX-Fixture: proxy\r\n\r\n".len()
            + b"tunnel-pong".len()
    );
}

#[tokio::test]
async fn scripted_http_origin_is_driven_offline_by_real_engine_forwarding() {
    let env = TestEnv::new();
    let (listener, backend_addr) = env.bind(loopback()).await.unwrap();
    let response =
        b"HTTP/1.1 200 OK\r\nContent-Length: 12\r\nConnection: close\r\n\r\nhello origin".to_vec();
    let expected_request = format!(
        "GET /probe?q=1 HTTP/1.1\r\nhost: {backend_addr}\r\nx-keep: yes\r\nConnection: close\r\n\r\n"
    );
    let script = vec![
        PeerStep::ReadHead { max_bytes: 8192 },
        PeerStep::Send(response.clone()),
        PeerStep::ShutdownWrite,
    ];
    let worker = env.clone();
    let peer = env.spawn(async move {
        let (stream, _) = worker.accept(&listener).await.unwrap();
        run_scripted_peer(stream, &script).await.unwrap()
    });
    let engine = engine_for(env.clone());
    let started = engine.start().await.unwrap();
    let proxy_addr: SocketAddr = started.mixed_address.as_deref().unwrap().parse().unwrap();
    let mut client = env.connect(proxy_addr).await.unwrap();
    let request = format!("GET http://{backend_addr}/probe?q=1 HTTP/1.1\r\nHost: {backend_addr}\r\nProxy-Connection: keep-alive\r\nProxy-Authorization: Basic c2VjcmV0\r\nConnection: keep-alive\r\nX-Keep: yes\r\n\r\n");
    client.write_all(request.as_bytes()).await.unwrap();
    client.shutdown().await.unwrap();
    let mut observed = Vec::new();
    env.timeout(BOUNDED_WAIT, client.read_to_end(&mut observed))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(observed, response);
    let transcript = env.timeout(BOUNDED_WAIT, peer).await.unwrap().unwrap();
    assert_eq!(transcript.heads, vec![expected_request.as_bytes().to_vec()]);
    assert!(transcript.exact.is_empty());
    assert_eq!(transcript.bytes_sent, response.len());
    for _ in 0..10_000 {
        let status = engine.status();
        if status.stats.active == 0 && status.stats.direct == 1 {
            assert_eq!(status.stats.accepted, 1);
            assert_eq!(status.stats.failed, 0);
            assert_eq!(status.stats.rejected, 0);
            assert_eq!(status.stats.unsupported, 0);
            assert_eq!(status.stats.bytes_up, expected_request.len() as u64);
            assert_eq!(status.stats.bytes_down, response.len() as u64);
            assert_eq!(engine.stop().await.state, "stopped");
            return;
        }
        env.yield_now().await;
    }
    panic!("scripted origin did not reach successful terminal counters");
}

#[tokio::test]
async fn scripted_raw_tunnel_is_driven_offline_by_engine_connect_and_boundaries_hold() {
    let env = TestEnv::new();
    let (listener, backend_addr) = env.bind(loopback()).await.unwrap();
    let script = vec![
        PeerStep::ReadExact { bytes: 8 },
        PeerStep::Send(b"origin-pong".to_vec()),
        PeerStep::ShutdownWrite,
    ];
    let worker = env.clone();
    let peer = env.spawn(async move {
        let (stream, _) = worker.accept(&listener).await.unwrap();
        run_scripted_peer(stream, &script).await.unwrap()
    });
    let engine = engine_for(env.clone());
    let started = engine.start().await.unwrap();
    let proxy_addr: SocketAddr = started.mixed_address.as_deref().unwrap().parse().unwrap();
    let mut client = env.connect(proxy_addr).await.unwrap();
    let request = format!("CONNECT {backend_addr} HTTP/1.1\r\nHost: {backend_addr}\r\n\r\n");
    client.write_all(request.as_bytes()).await.unwrap();
    let head = env
        .timeout(BOUNDED_WAIT, read_head(&mut client))
        .await
        .unwrap();
    assert_eq!(
        head,
        b"HTTP/1.1 200 Connection Established\r\nProxy-Agent: Yone\r\n\r\n"
    );
    client.write_all(b"ping-raw").await.unwrap();
    client.shutdown().await.unwrap();
    let mut reply = Vec::new();
    env.timeout(BOUNDED_WAIT, client.read_to_end(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(reply, b"origin-pong");
    let transcript = env.timeout(BOUNDED_WAIT, peer).await.unwrap().unwrap();
    assert_eq!(transcript.exact, vec![b"ping-raw".to_vec()]);
    assert_eq!(transcript.bytes_sent, b"origin-pong".len());
    for _ in 0..10_000 {
        let status = engine.status();
        if status.stats.active == 0 && status.stats.direct == 1 {
            assert_eq!(status.stats.accepted, 1);
            assert_eq!(status.stats.failed, 0);
            assert_eq!(status.stats.bytes_up, 8);
            assert_eq!(status.stats.bytes_down, b"origin-pong".len() as u64);
            assert_eq!(engine.stop().await.state, "stopped");
            return;
        }
        env.yield_now().await;
    }
    panic!("scripted raw tunnel did not reach successful terminal counters");
}

#[tokio::test]
async fn invalid_scripts_are_rejected_before_any_stream_io_or_allocation() {
    let (client, server) = MemoryStream::pair(64);
    let error = run_scripted_peer(server, &[PeerStep::ReadHead { max_bytes: 0 }])
        .await
        .unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
    assert!(error.to_string().contains("step 0"), "{error}");
    assert_eq!(client.capacity(), 64);
    let error = run_scripted_peer(client, &[PeerStep::ReadExact { bytes: 0 }])
        .await
        .unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
    let (client, server) = MemoryStream::pair(64);
    let too_many = vec![PeerStep::Send(vec![0u8; 65_536]); MAX_SCRIPTED_PEER_BYTES / 65_536 + 1];
    let error = run_scripted_peer(server, &too_many).await.unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
    assert!(error.to_string().contains("total budget"), "{error}");
    assert_eq!(
        client.outbound_buffered(),
        0,
        "validation happens before any bytes are written"
    );
}
