mod common;

use std::future::{poll_fn, Future};
use std::net::{Ipv4Addr, SocketAddr};
use std::task::Poll;
use std::time::Duration;

use common::wait_until;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use yone_core::parse_config;
use yone_runtime::{Engine, RuntimeEnv};
use yone_testkit::{DnsQuery, MemoryStream, TestEnv};

fn loopback(port: u16) -> SocketAddr {
    SocketAddr::from((Ipv4Addr::LOCALHOST, port))
}

/// Polls a future only while yielding to other tasks; never waits on wall time.
async fn drive<F: Future>(label: &str, future: F) -> F::Output {
    let mut future = Box::pin(future);
    for _ in 0..10_000 {
        let outcome = poll_fn(|cx| Poll::Ready(future.as_mut().poll(cx))).await;
        match outcome {
            Poll::Ready(output) => return output,
            Poll::Pending => tokio::task::yield_now().await,
        }
    }
    panic!("operation did not settle after bounded cooperative yields: {label}");
}

async fn read_http_head(stream: &mut MemoryStream) -> String {
    let mut bytes = Vec::new();
    while bytes.len() < 16 * 1024 {
        let mut byte = [0u8; 1];
        let read = drive("read HTTP head byte", stream.read(&mut byte))
            .await
            .unwrap();
        assert_eq!(
            read,
            1,
            "connection ended before a complete HTTP head: {:?}",
            String::from_utf8_lossy(&bytes)
        );
        bytes.push(byte[0]);
        if bytes.ends_with(b"\r\n\r\n") {
            return String::from_utf8(bytes).unwrap();
        }
    }
    panic!("HTTP head exceeded the test bound");
}

async fn start_engine(config: &str, env: &TestEnv) -> Engine<TestEnv> {
    let engine = Engine::with_env(parse_config(config).unwrap(), env.clone());
    let status = drive("engine.start", engine.start()).await.unwrap();
    assert_eq!(status.state, "running");
    assert!(status.mixed_address.is_some());
    engine
}

fn bound_port(engine: &Engine<TestEnv>) -> u16 {
    engine
        .status()
        .mixed_address
        .expect("running engine has an address")
        .rsplit_once(':')
        .unwrap()
        .1
        .parse()
        .unwrap()
}

#[tokio::test]
async fn http_connect_tunnel_relays_through_dns_stub_and_memory_network_without_wall_time() {
    let env = TestEnv::new();
    let (echo_listener, echo_addr) = env.network().bind(loopback(0)).unwrap();
    env.dns()
        .set_a("echo.test", &[Ipv4Addr::LOCALHOST], Duration::from_secs(30));
    let echo_env = env.clone();
    let echo = tokio::spawn(async move {
        let (mut upstream, peer) = drive("echo accept", echo_env.accept(&echo_listener))
            .await
            .unwrap();
        assert_eq!(peer.ip(), Ipv4Addr::LOCALHOST);
        let mut ping = [0u8; 4];
        drive("echo read", upstream.read_exact(&mut ping))
            .await
            .unwrap();
        assert_eq!(&ping, b"ping");
        drive("echo write", upstream.write_all(b"pong"))
            .await
            .unwrap();
        drive("echo shutdown", upstream.shutdown()).await.unwrap();
    });

    let engine = start_engine("mixed-port: 0\nrules:\n  - MATCH,DIRECT\n", &env).await;
    let proxy = loopback(bound_port(&engine));
    let mut client = drive("client connect", env.connect(proxy)).await.unwrap();
    let request = format!(
        "CONNECT echo.test:{} HTTP/1.1\r\nHost: echo.test:{}\r\n\r\n",
        echo_addr.port(),
        echo_addr.port()
    );
    drive("write CONNECT", client.write_all(request.as_bytes()))
        .await
        .unwrap();
    let head = read_http_head(&mut client).await;
    assert_eq!(
        head,
        "HTTP/1.1 200 Connection Established\r\nProxy-Agent: Yone\r\n\r\n"
    );
    assert_eq!(
        env.dns().queries(),
        vec![DnsQuery {
            host: "echo.test".to_owned(),
            port: echo_addr.port()
        }]
    );
    drive("write tunnel payload", client.write_all(b"ping"))
        .await
        .unwrap();
    drive("client half-close", client.shutdown()).await.unwrap();
    let mut pong = [0u8; 4];
    drive("read tunnel reply", client.read_exact(&mut pong))
        .await
        .unwrap();
    assert_eq!(&pong, b"pong");
    let mut eof = [0u8; 1];
    assert_eq!(
        drive("client reads EOF", client.read(&mut eof))
            .await
            .unwrap(),
        0
    );
    drop(client);

    echo.await.unwrap();
    wait_until(
        || {
            let stats = engine.status().stats;
            stats.direct == 1 && stats.active == 0
        },
        "CONNECT tunnel outcome recorded",
    )
    .await;
    let stats = engine.status().stats;
    assert_eq!(stats.accepted, 1);
    assert_eq!(stats.direct, 1);
    assert_eq!(stats.failed, 0);
    assert_eq!(stats.rejected, 0);
    assert_eq!(stats.unsupported, 0);
    assert_eq!(
        stats.bytes_up, 4,
        "CONNECT handshake bytes are not relay bytes"
    );
    assert_eq!(stats.bytes_down, 4);
    assert_eq!(env.clock().now(), Duration::ZERO);
    assert_eq!(env.clock().pending_timers(), 0);
    let stopped = drive("engine.stop", engine.stop()).await;
    assert_eq!(stopped.state, "stopped");
    assert!(stopped.mixed_address.is_none());
    assert_eq!(stopped.stats, stats);
}

const ORIGIN_RESPONSE: &[u8] =
    b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello";

#[tokio::test]
async fn plain_http_forward_rewrites_headers_and_counts_only_forwarded_bytes() {
    let env = TestEnv::new();
    let (origin_listener, origin_addr) = env.network().bind(loopback(0)).unwrap();
    env.dns().set_a(
        "origin.test",
        &[Ipv4Addr::LOCALHOST],
        Duration::from_secs(30),
    );
    let origin_env = env.clone();
    let origin = tokio::spawn(async move {
        let (mut upstream, _) = drive("origin accept", origin_env.accept(&origin_listener))
            .await
            .unwrap();
        let head = read_http_head(&mut upstream).await;
        drive("origin response", upstream.write_all(ORIGIN_RESPONSE))
            .await
            .unwrap();
        drive("origin shutdown", upstream.shutdown()).await.unwrap();
        head
    });

    let engine = start_engine("mixed-port: 0\nrules:\n  - MATCH,DIRECT\n", &env).await;
    let proxy = loopback(bound_port(&engine));
    let mut client = drive("client connect", env.connect(proxy)).await.unwrap();
    let port = origin_addr.port();
    let request = format!(
        "GET http://origin.test:{port}/a/b?q=1 HTTP/1.1\r\nHost: origin.test:{port}\r\nProxy-Connection: keep-alive\r\nProxy-Authorization: Basic c2VjcmV0\r\nX-Trace: keep-me\r\nConnection: keep-alive\r\nKeep-Alive: timeout=5\r\n\r\n"
    );
    drive("client write request", client.write_all(request.as_bytes()))
        .await
        .unwrap();
    drive("client half-close", client.shutdown()).await.unwrap();
    let head = read_http_head(&mut client).await;
    assert_eq!(
        head,
        "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\n"
    );
    let mut body = [0u8; 5];
    drive("client read body", client.read_exact(&mut body))
        .await
        .unwrap();
    assert_eq!(&body, b"hello");
    let mut eof = [0u8; 1];
    assert_eq!(
        drive("client reads EOF", client.read(&mut eof))
            .await
            .unwrap(),
        0
    );
    drop(client);

    let observed = origin.await.unwrap();
    let expected = format!(
        "GET /a/b?q=1 HTTP/1.1\r\nhost: origin.test:{port}\r\nx-trace: keep-me\r\nConnection: close\r\n\r\n"
    );
    assert_eq!(observed, expected);
    assert!(!observed
        .to_ascii_lowercase()
        .contains("proxy-authorization"));
    assert!(!observed.to_ascii_lowercase().contains("keep-alive"));
    assert!(!observed.contains("c2VjcmV0"));

    wait_until(
        || {
            let stats = engine.status().stats;
            stats.direct == 1 && stats.active == 0
        },
        "forwarded request outcome recorded",
    )
    .await;
    let stats = engine.status().stats;
    assert_eq!(stats.accepted, 1);
    assert_eq!(stats.direct, 1);
    assert_eq!(stats.bytes_up, expected.len() as u64);
    assert_eq!(stats.bytes_down, ORIGIN_RESPONSE.len() as u64);
    assert_eq!(
        env.dns().queries(),
        vec![DnsQuery {
            host: "origin.test".to_owned(),
            port
        }]
    );
    assert_eq!(env.clock().pending_timers(), 0);
    let stopped = drive("engine.stop", engine.stop()).await;
    assert_eq!(stopped.state, "stopped");
}

#[tokio::test]
async fn partial_socks_handshake_is_ended_only_by_the_advanced_manual_clock() {
    let env = TestEnv::new();
    let engine = start_engine("mixed-port: 0\nrules:\n  - MATCH,DIRECT\n", &env).await;
    let mut client = drive("client connect", env.connect(loopback(bound_port(&engine))))
        .await
        .unwrap();
    // 0x05 was consumed as the protocol selector; method-count 1 is followed by
    // no method byte, so the SOCKS5 greeting remains incomplete.
    drive("write partial greeting", client.write_all(&[5, 1]))
        .await
        .unwrap();
    wait_until(
        || {
            let stats = engine.status().stats;
            stats.accepted == 1 && stats.active == 1
        },
        "partial handshake accepted",
    )
    .await;
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    assert!(env.clock().pending_timers() >= 1);
    assert_eq!(env.clock().next_deadline(), Some(Duration::from_secs(10)));

    env.clock().advance(Duration::from_secs(9));
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    assert_eq!(engine.status().stats.active, 1, "9s is before the deadline");
    assert_eq!(engine.status().stats.failed, 0);

    env.clock().advance(Duration::from_secs(1));
    wait_until(
        || {
            let stats = engine.status().stats;
            stats.failed == 1 && stats.active == 0
        },
        "manual deadline records failed handshake",
    )
    .await;
    let stats = engine.status().stats;
    assert_eq!(stats.accepted, 1);
    assert_eq!(stats.failed, 1);
    assert_eq!(stats.direct, 0);
    assert_eq!(stats.rejected, 0);
    assert_eq!(stats.unsupported, 0);
    assert_eq!(stats.bytes_up, 0);
    assert_eq!(stats.bytes_down, 0);
    assert_eq!(env.clock().now(), Duration::from_secs(10));
    assert_eq!(env.clock().pending_timers(), 0);
    let mut eof = [0u8; 1];
    assert_eq!(
        drive("client sees closure", client.read(&mut eof))
            .await
            .unwrap(),
        0
    );
    let stopped = drive("engine.stop", engine.stop()).await;
    assert_eq!(stopped.state, "stopped");
    assert_eq!(stopped.stats, stats);
}

#[tokio::test]
async fn pending_dns_wait_is_logged_once_and_cancelled_by_manual_clock() {
    let env = TestEnv::new();
    env.dns().set_pending("slow.test");
    let engine = start_engine("mixed-port: 0\nrules:\n  - MATCH,DIRECT\n", &env).await;
    let mut client = drive("client connect", env.connect(loopback(bound_port(&engine))))
        .await
        .unwrap();
    let request = b"GET http://slow.test/resource HTTP/1.1\r\nHost: slow.test\r\n\r\n";
    drive("client write request", client.write_all(request))
        .await
        .unwrap();
    wait_until(
        || {
            let stats = engine.status().stats;
            !env.dns().queries().is_empty() && stats.accepted == 1 && stats.active == 1
        },
        "DNS lookup observed",
    )
    .await;
    assert_eq!(
        env.dns().queries(),
        vec![DnsQuery {
            host: "slow.test".to_owned(),
            port: 80
        }]
    );
    assert_eq!(env.clock().next_deadline(), Some(Duration::from_secs(10)));
    env.clock().advance(Duration::from_secs(9));
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    assert_eq!(engine.status().stats.active, 1);
    env.clock().advance(Duration::from_secs(1));
    wait_until(
        || {
            let stats = engine.status().stats;
            stats.failed == 1 && stats.active == 0
        },
        "pending DNS request failed at manual deadline",
    )
    .await;
    let stats = engine.status().stats;
    assert_eq!(stats.failed, 1);
    assert_eq!(stats.direct, 0);
    assert_eq!(stats.bytes_up, 0);
    assert_eq!(stats.bytes_down, 0);
    assert_eq!(
        env.dns().queries().len(),
        1,
        "the hung dial must not retry DNS"
    );
    assert_eq!(env.clock().pending_timers(), 0);
    let mut eof = [0u8; 1];
    assert_eq!(
        drive("client sees closure", client.read(&mut eof))
            .await
            .unwrap(),
        0
    );
    let stopped = drive("engine.stop", engine.stop()).await;
    assert_eq!(stopped.state, "stopped");
}

#[tokio::test]
async fn two_engines_have_isolated_namespaces_clocks_dns_and_counters() {
    let env_a = TestEnv::new();
    let env_b = TestEnv::new();
    let config = "mixed-port: 0\nrules:\n  - DOMAIN,blocked.test,REJECT\n  - DOMAIN,named.test,Auto\n  - MATCH,DIRECT\nproxy-groups:\n  - {name: Auto, type: select, proxies: []}\n";
    let engine_a = start_engine(config, &env_a).await;
    let engine_b = start_engine(config, &env_b).await;
    let addr_a = loopback(bound_port(&engine_a));
    let _addr_b = loopback(bound_port(&engine_b));
    env_a.clock().advance(Duration::from_secs(5));
    assert_eq!(env_a.clock().now(), Duration::from_secs(5));
    assert_eq!(
        env_b.clock().now(),
        Duration::ZERO,
        "clocks are per-scenario"
    );

    let mut client = drive("connect to A", env_a.connect(addr_a)).await.unwrap();
    let blocked = b"CONNECT blocked.test:443 HTTP/1.1\r\nHost: blocked.test:443\r\n\r\n";
    drive("write rejected request", client.write_all(blocked))
        .await
        .unwrap();
    let head = read_http_head(&mut client).await;
    assert!(
        head.starts_with("HTTP/1.1 403 Forbidden\r\n"),
        "unexpected head: {head:?}"
    );
    drop(client);
    wait_until(
        || {
            let stats = engine_a.status().stats;
            stats.accepted == 1 && stats.rejected == 1 && stats.active == 0
        },
        "reject counted on A",
    )
    .await;
    assert!(env_a.dns().queries().is_empty(), "REJECT must not resolve");
    assert_eq!(env_a.clock().pending_timers(), 0);

    let mut client = drive("connect to A again", env_a.connect(addr_a))
        .await
        .unwrap();
    let named = b"CONNECT named.test:443 HTTP/1.1\r\nHost: named.test:443\r\n\r\n";
    drive("write unsupported request", client.write_all(named))
        .await
        .unwrap();
    let head = read_http_head(&mut client).await;
    assert!(
        head.starts_with("HTTP/1.1 502 Bad Gateway\r\n"),
        "unexpected head: {head:?}"
    );
    drop(client);
    wait_until(
        || {
            let stats = engine_a.status().stats;
            stats.accepted == 2 && stats.unsupported == 1 && stats.active == 0
        },
        "unsupported target counted on A",
    )
    .await;
    assert!(
        env_a.dns().queries().is_empty(),
        "named outbounds must not fall back to resolution or DIRECT"
    );
    assert_eq!(env_a.clock().pending_timers(), 0);

    let stats_a = engine_a.status().stats;
    assert_eq!(stats_a.direct, 0);
    assert_eq!(stats_a.failed, 0);
    assert_eq!(stats_a.rejected, 1);
    assert_eq!(stats_a.unsupported, 1);
    assert_eq!(stats_a.bytes_up, 0);
    assert_eq!(stats_a.bytes_down, 0);
    assert_eq!(engine_b.status().stats.accepted, 0);
    assert_eq!(engine_b.status().stats.rejected, 0);
    assert_eq!(engine_b.status().stats.unsupported, 0);
    assert_eq!(engine_b.status().stats.active, 0);
    assert_eq!(env_b.clock().now(), Duration::ZERO);
    assert!(env_b.dns().queries().is_empty());

    let stopped_b = drive("stop B", engine_b.stop()).await;
    assert_eq!(stopped_b.state, "stopped");
    env_a.clock().advance(Duration::from_secs(30));
    assert_eq!(env_b.clock().now(), Duration::ZERO);
    assert_eq!(engine_a.status().stats, stats_a);
    let stopped_a = drive("stop A", engine_a.stop()).await;
    assert_eq!(stopped_a.state, "stopped");
    assert!(stopped_a.mixed_address.is_none());
    assert_eq!(stopped_a.stats, stats_a);
}
