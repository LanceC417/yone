//! Real loopback E2E tests for explicit named upstream outbound routes.
//! Every upstream, target and credential is a synthetic loopback fixture.

use std::net::SocketAddr;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::{timeout, Instant};
use yone_core::parse_config;
use yone_runtime::{Engine, StatsSnapshot};

const IO: Duration = Duration::from_secs(5);
const SAFETY: Duration = Duration::from_secs(15);
const CLIENT_PAYLOAD: &[u8] = b"CLIENT-FIRST-PAYLOAD-synthetic";
const UPSTREAM_BANNER: &[u8] = b"UPSTREAM-PREFETCH-BANNER-synthetic";
const TARGET_ACK: &[u8] = b"TARGET-ACK-synthetic";
const ESTABLISHED: &[u8] = b"HTTP/1.1 200 Connection Established\r\nProxy-Agent: Yone\r\n\r\n";

fn named_config(proxy_yaml: &str, rules: &str) -> yone_core::Config {
    let source = format!(
        "mode: rule\nbind-address: 127.0.0.1\nmixed-port: 0\ns5-outbound: named-tcp-v1\nproxies:\n{proxy_yaml}rules:\n{rules}"
    );
    parse_config(&source).unwrap_or_else(|err| panic!("named test config invalid: {err:?}"))
}

async fn start_engine(proxy_yaml: &str, rules: &str) -> (Engine, SocketAddr) {
    let engine = Engine::new(named_config(proxy_yaml, rules));
    let started = timeout(SAFETY, engine.start())
        .await
        .expect("start guard")
        .expect("engine starts");
    let addr = started
        .mixed_address
        .expect("bound address")
        .parse()
        .expect("socket address");
    (engine, addr)
}

async fn read_head_exact(stream: &mut TcpStream) -> Vec<u8> {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        let mut byte = [0u8; 1];
        timeout(IO, stream.read_exact(&mut byte))
            .await
            .expect("head read timed out")
            .expect("head EOF");
        head.push(byte[0]);
        assert!(head.len() <= 16 * 1024, "scripted head bound");
    }
    head
}

async fn wait_stats(
    engine: &Engine,
    what: &str,
    predicate: impl Fn(&StatsSnapshot) -> bool,
) -> StatsSnapshot {
    let deadline = Instant::now() + IO;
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_loopback_http_connect_outbound_for_inbound_connect_preserves_prefetched_both_ways() {
    let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target_listener.local_addr().unwrap();
    let target_task = tokio::spawn(async move {
        let (mut target, _) = timeout(IO, target_listener.accept())
            .await
            .unwrap()
            .unwrap();
        let mut got = vec![0u8; CLIENT_PAYLOAD.len()];
        timeout(IO, target.read_exact(&mut got))
            .await
            .unwrap()
            .unwrap();
        timeout(IO, target.write_all(TARGET_ACK))
            .await
            .unwrap()
            .unwrap();
        timeout(IO, target.shutdown()).await.unwrap().unwrap();
        got
    });

    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream_listener.local_addr().unwrap();
    let upstream_task = tokio::spawn(async move {
        let (mut upstream, _) = timeout(IO, upstream_listener.accept())
            .await
            .unwrap()
            .unwrap();
        let head = read_head_exact(&mut upstream).await;
        let mut response =
            b"HTTP/1.1 200 Connection Established\r\nX-Synthetic-Upstream: yes\r\n\r\n".to_vec();
        response.extend_from_slice(UPSTREAM_BANNER);
        timeout(IO, upstream.write_all(&response))
            .await
            .unwrap()
            .unwrap();
        let mut payload = vec![0u8; CLIENT_PAYLOAD.len()];
        timeout(IO, upstream.read_exact(&mut payload))
            .await
            .unwrap()
            .unwrap();
        let mut target = timeout(IO, TcpStream::connect(target_addr))
            .await
            .unwrap()
            .unwrap();
        timeout(IO, target.write_all(&payload))
            .await
            .unwrap()
            .unwrap();
        let mut ack = vec![0u8; TARGET_ACK.len()];
        timeout(IO, target.read_exact(&mut ack))
            .await
            .unwrap()
            .unwrap();
        timeout(IO, upstream.write_all(&ack))
            .await
            .unwrap()
            .unwrap();
        timeout(IO, upstream.shutdown()).await.unwrap().unwrap();
        let mut extra = Vec::new();
        timeout(IO, upstream.read_to_end(&mut extra))
            .await
            .unwrap()
            .unwrap();
        (upstream_addr, head, payload, ack, extra)
    });

    let (engine, proxy_addr) = start_engine(
        &format!(
            "  - name: scripted-http\n    type: http\n    server: 127.0.0.1\n    port: {}\n",
            upstream_addr.port()
        ),
        "  - MATCH,scripted-http\n",
    )
    .await;
    let authority = target_addr.to_string();
    let inbound = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\nProxy-Authorization: Basic inbound-sentinel\r\n\r\n").into_bytes();
    let inbound_len = inbound.len() as u64;
    let expected_upstream =
        format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n").into_bytes();
    let client_task = tokio::spawn(async move {
        let mut client = timeout(IO, TcpStream::connect(proxy_addr))
            .await
            .unwrap()
            .unwrap();
        let mut first = inbound;
        first.extend_from_slice(CLIENT_PAYLOAD);
        timeout(IO, client.write_all(&first))
            .await
            .unwrap()
            .unwrap();
        let mut response_head = vec![0u8; ESTABLISHED.len()];
        timeout(IO, client.read_exact(&mut response_head))
            .await
            .unwrap()
            .unwrap();
        let mut payload = vec![0u8; UPSTREAM_BANNER.len() + TARGET_ACK.len()];
        timeout(IO, client.read_exact(&mut payload))
            .await
            .unwrap()
            .unwrap();
        timeout(IO, client.shutdown()).await.unwrap().unwrap();
        let mut extra = Vec::new();
        timeout(IO, client.read_to_end(&mut extra))
            .await
            .unwrap()
            .unwrap();
        (response_head, payload, extra)
    });

    let (response_head, response_payload, extra_client) = timeout(SAFETY, client_task)
        .await
        .expect("client safety")
        .unwrap();
    let (addr, head, payload, ack, extra_upstream) = timeout(SAFETY, upstream_task)
        .await
        .expect("upstream safety")
        .unwrap();
    let target_got = timeout(SAFETY, target_task)
        .await
        .expect("target safety")
        .unwrap();
    assert_eq!(addr, upstream_addr);
    assert_eq!(response_head, ESTABLISHED);
    assert_eq!(response_payload, [UPSTREAM_BANNER, TARGET_ACK].concat());
    assert!(
        extra_client.is_empty(),
        "client got duplicate bytes: {extra_client:?}"
    );
    assert_eq!(head, expected_upstream, "upstream CONNECT request mismatch");
    assert!(
        extra_upstream.is_empty(),
        "upstream saw duplicate bytes: {extra_upstream:?}"
    );
    assert_eq!(payload, CLIENT_PAYLOAD);
    assert_eq!(ack, TARGET_ACK);
    assert_eq!(
        target_got, CLIENT_PAYLOAD,
        "target must observe tunnel business bytes only"
    );
    let request_text = String::from_utf8_lossy(&head);
    assert!(
        !request_text.contains("inbound-sentinel"),
        "inbound credentials leaked upstream"
    );
    assert!(
        !request_text.contains("Proxy-Authorization"),
        "inbound credential header leaked upstream"
    );
    let upstream_head_len =
        b"HTTP/1.1 200 Connection Established\r\nX-Synthetic-Upstream: yes\r\n\r\n".len() as u64;
    let stats = wait_stats(&engine, "named HTTP relay", |s| s.proxied == 1).await;
    assert_eq!(
        stats,
        StatsSnapshot {
            accepted: 1,
            active: 0,
            direct: 0,
            rejected: 0,
            unsupported: 0,
            failed: 0,
            cancelled: 0,
            bytes_up: CLIENT_PAYLOAD.len() as u64,
            bytes_down: (UPSTREAM_BANNER.len() + TARGET_ACK.len()) as u64,
            proxied: 1,
            named_failed: 0,
            handshake_bytes_up: inbound_len + expected_upstream.len() as u64,
            handshake_bytes_down: upstream_head_len + ESTABLISHED.len() as u64,
        }
    );
    let stopped = timeout(SAFETY, engine.stop()).await.expect("stop safety");
    assert_eq!(stopped.state, "stopped");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_loopback_socks5_inbound_to_named_socks5_outbound_preserves_initial_payload() {
    // Completes the local SOCKS5-CONNECT ingress × named SOCKS5 egress cell. Every
    // hostname, credential, marker, and reply below is synthetic and loopback-only.
    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream_listener.local_addr().unwrap();
    let upstream_task = tokio::spawn(async move {
        let (mut peer, _) = timeout(IO, upstream_listener.accept())
            .await
            .unwrap()
            .unwrap();
        let mut greeting = [0u8; 3];
        timeout(IO, peer.read_exact(&mut greeting))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            greeting,
            [5, 1, 0],
            "named peer configured without credentials"
        );
        timeout(IO, peer.write_all(&[5, 0])).await.unwrap().unwrap();
        let mut request = [0u8; 4];
        timeout(IO, peer.read_exact(&mut request))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(request[..3], [5, 1, 0], "named SOCKS5 requests TCP CONNECT");
        assert_eq!(
            request[3], 3,
            "named peer receives the configured literal domain without local resolution"
        );
        let mut destination = [0u8; 12];
        timeout(IO, peer.read_exact(&mut destination))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            destination,
            [9, b'l', b'o', b'c', b'a', b'l', b'h', b'o', b's', b't', 0x9c, 0x40],
            "synthetic domain localhost:40000 remains the upstream's DNS responsibility"
        );
        // Banner and successful reply share one write to exercise upstream prefetch.
        let mut success_reply = vec![5, 0, 0, 1, 127, 0, 0, 1, 0x9c, 0x41];
        success_reply.extend_from_slice(UPSTREAM_BANNER);
        timeout(IO, peer.write_all(&success_reply))
            .await
            .unwrap()
            .unwrap();
        let mut received = vec![0u8; CLIENT_PAYLOAD.len()];
        timeout(IO, peer.read_exact(&mut received))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            received, CLIENT_PAYLOAD,
            "initial payload retained exactly once"
        );
        timeout(IO, peer.write_all(TARGET_ACK))
            .await
            .unwrap()
            .unwrap();
        timeout(IO, peer.shutdown()).await.unwrap().unwrap();
        let mut unexpected = Vec::new();
        timeout(IO, peer.read_to_end(&mut unexpected))
            .await
            .unwrap()
            .unwrap();
        assert!(
            unexpected.is_empty(),
            "no extra client bytes or credentials reach origin"
        );
        (greeting, destination, received)
    });
    let (engine, proxy_addr) = start_engine(
        &proxy_entry(
            "synthetic-socks-local",
            "socks5",
            upstream_addr.port(),
            None,
        ),
        "  - DOMAIN,localhost,synthetic-socks-local\n  - MATCH,synthetic-socks-local\n",
    )
    .await;
    let client_task = tokio::spawn(async move {
        let mut stream = timeout(IO, TcpStream::connect(proxy_addr))
            .await
            .unwrap()
            .unwrap();
        timeout(IO, stream.write_all(&[5, 1, 0]))
            .await
            .unwrap()
            .unwrap();
        let mut method = [0u8; 2];
        timeout(IO, stream.read_exact(&mut method))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(method, [5, 0], "local Q0 no-auth inbound method selected");
        let host = b"localhost";
        let mut request_and_payload = vec![5, 1, 0, 3, host.len() as u8];
        request_and_payload.extend_from_slice(host);
        request_and_payload.extend_from_slice(&40000u16.to_be_bytes());
        request_and_payload.extend_from_slice(CLIENT_PAYLOAD);
        timeout(IO, stream.write_all(&request_and_payload))
            .await
            .unwrap()
            .unwrap();
        let mut reply = [0u8; 10];
        timeout(IO, stream.read_exact(&mut reply))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            reply,
            [5, 0, 0, 1, 0, 0, 0, 0, 0, 0],
            "inbound SOCKS5 success response"
        );
        let mut received = vec![0u8; UPSTREAM_BANNER.len() + TARGET_ACK.len()];
        timeout(IO, stream.read_exact(&mut received))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            received,
            [UPSTREAM_BANNER, TARGET_ACK].concat(),
            "exact banner and echo order"
        );
        timeout(IO, stream.shutdown()).await.unwrap().unwrap();
        let mut tail = Vec::new();
        timeout(IO, stream.read_to_end(&mut tail))
            .await
            .unwrap()
            .unwrap();
        assert!(tail.is_empty(), "no second reply or duplicate payload");
        (method, reply, received, tail)
    });
    let (method, reply, received, tail) = timeout(SAFETY, client_task)
        .await
        .expect("client safety")
        .unwrap();
    let (greeting, destination, echoed) = timeout(SAFETY, upstream_task)
        .await
        .expect("upstream safety")
        .unwrap();
    assert_eq!(method, [5, 0]);
    assert_eq!(reply, [5, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    assert_eq!(greeting, [5, 1, 0]);
    assert_eq!(
        destination,
        [9, b'l', b'o', b'c', b'a', b'l', b'h', b'o', b's', b't', 0x9c, 0x40]
    );
    assert_eq!(echoed, CLIENT_PAYLOAD);
    assert_eq!(received, [UPSTREAM_BANNER, TARGET_ACK].concat());
    assert!(tail.is_empty());
    let stats = wait_stats(&engine, "named SOCKS via SOCKS inbound", |s| s.proxied == 1).await;
    let inbound_request_len = 3 + 7 + b"localhost".len();
    let outbound_handshake_len = 3 + 7 + b"localhost".len();
    assert_eq!(
        stats,
        StatsSnapshot {
            accepted: 1,
            active: 0,
            direct: 0,
            rejected: 0,
            unsupported: 0,
            failed: 0,
            cancelled: 0,
            bytes_up: CLIENT_PAYLOAD.len() as u64,
            bytes_down: (UPSTREAM_BANNER.len() + TARGET_ACK.len()) as u64,
            proxied: 1,
            named_failed: 0,
            handshake_bytes_up: (inbound_request_len + outbound_handshake_len) as u64,
            // Outbound method reply, successful upstream reply, and successful ingress reply.
            handshake_bytes_down: 2 + 10 + 10,
        }
    );
    let stopped = timeout(SAFETY, engine.stop()).await.expect("stop safety");
    assert_eq!(stopped.state, "stopped");
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn socks5_outbound_with_rfc1929_auth_for_inbound_http_connect_preserves_both_prefetched_directions(
) {
    let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target_listener.local_addr().unwrap();
    let target_task = tokio::spawn(async move {
        let (mut target, _) = timeout(IO, target_listener.accept())
            .await
            .unwrap()
            .unwrap();
        let mut got = vec![0u8; CLIENT_PAYLOAD.len()];
        timeout(IO, target.read_exact(&mut got))
            .await
            .unwrap()
            .unwrap();
        timeout(IO, target.write_all(TARGET_ACK))
            .await
            .unwrap()
            .unwrap();
        timeout(IO, target.shutdown()).await.unwrap().unwrap();
        got
    });
    let domain = "socks-outbound-target.invalid";
    let port = 8443u16;
    let username = "synthetic-user";
    let password = "synthetic-pass";
    let auth = [
        vec![1, username.len() as u8],
        username.as_bytes().to_vec(),
        vec![password.len() as u8],
        password.as_bytes().to_vec(),
    ]
    .concat();
    let connect_request = [
        vec![5, 1, 0, 3, domain.len() as u8],
        domain.as_bytes().to_vec(),
        port.to_be_bytes().to_vec(),
    ]
    .concat();
    let expected_outbound_handshake =
        [vec![5, 1, 2], auth.clone(), connect_request.clone()].concat();
    let method_reply = [5u8, 2];
    let auth_reply = [1u8, 0];
    let mut success_reply = vec![5u8, 0, 0, 1, 127, 0, 0, 1, 0, 80];
    success_reply.extend_from_slice(UPSTREAM_BANNER);
    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream_listener.local_addr().unwrap();
    let auth_for_task = auth.clone();
    let connect_request_for_task = connect_request.clone();
    let upstream_task = tokio::spawn(async move {
        let (mut upstream, _) = timeout(IO, upstream_listener.accept())
            .await
            .unwrap()
            .unwrap();
        let mut greeting = [0u8; 3];
        timeout(IO, upstream.read_exact(&mut greeting))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(greeting, [5, 1, 2]);
        timeout(IO, upstream.write_all(&method_reply))
            .await
            .unwrap()
            .unwrap();
        let mut got_auth = vec![0u8; auth_for_task.len()];
        timeout(IO, upstream.read_exact(&mut got_auth))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got_auth, auth_for_task);
        timeout(IO, upstream.write_all(&auth_reply))
            .await
            .unwrap()
            .unwrap();
        let mut got_request = vec![0u8; connect_request_for_task.len()];
        timeout(IO, upstream.read_exact(&mut got_request))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got_request, connect_request_for_task);
        timeout(IO, upstream.write_all(&success_reply))
            .await
            .unwrap()
            .unwrap();
        let mut payload = vec![0u8; CLIENT_PAYLOAD.len()];
        timeout(IO, upstream.read_exact(&mut payload))
            .await
            .unwrap()
            .unwrap();
        let mut target = timeout(IO, TcpStream::connect(target_addr))
            .await
            .unwrap()
            .unwrap();
        timeout(IO, target.write_all(&payload))
            .await
            .unwrap()
            .unwrap();
        let mut ack = vec![0u8; TARGET_ACK.len()];
        timeout(IO, target.read_exact(&mut ack))
            .await
            .unwrap()
            .unwrap();
        timeout(IO, upstream.write_all(&ack))
            .await
            .unwrap()
            .unwrap();
        timeout(IO, upstream.shutdown()).await.unwrap().unwrap();
        let mut extra = Vec::new();
        timeout(IO, upstream.read_to_end(&mut extra))
            .await
            .unwrap()
            .unwrap();
        (greeting, got_auth, got_request, payload, ack, extra)
    });
    let (engine, proxy_addr) = start_engine(
        &proxy_entry(
            "scripted-socks",
            "socks5",
            upstream_addr.port(),
            Some((username, password)),
        ),
        "  - MATCH,scripted-socks\n",
    )
    .await;
    let mut inbound_head =
        format!("CONNECT {domain}:{port} HTTP/1.1\r\nHost: {domain}:{port}\r\n").into_bytes();
    inbound_head.extend_from_slice(b"Proxy-Authorization: Basic inbound-client-sentinel\r\n\r\n");
    let inbound_head_for_client = inbound_head.clone();
    let client_task = tokio::spawn(async move {
        let mut client = timeout(IO, TcpStream::connect(proxy_addr))
            .await
            .unwrap()
            .unwrap();
        let mut first = inbound_head_for_client;
        first.extend_from_slice(CLIENT_PAYLOAD);
        timeout(IO, client.write_all(&first))
            .await
            .unwrap()
            .unwrap();
        let mut established = vec![0u8; ESTABLISHED.len()];
        timeout(IO, client.read_exact(&mut established))
            .await
            .unwrap()
            .unwrap();
        let mut rest = vec![0u8; UPSTREAM_BANNER.len() + TARGET_ACK.len()];
        timeout(IO, client.read_exact(&mut rest))
            .await
            .unwrap()
            .unwrap();
        timeout(IO, client.shutdown()).await.unwrap().unwrap();
        let mut extra = Vec::new();
        timeout(IO, client.read_to_end(&mut extra))
            .await
            .unwrap()
            .unwrap();
        (established, rest, extra)
    });
    let (greeting, got_auth, got_request, upstream_payload, ack, extra_upstream) =
        timeout(SAFETY, upstream_task)
            .await
            .expect("upstream safety")
            .unwrap();
    let (established, rest, extra_client) = timeout(SAFETY, client_task)
        .await
        .expect("client safety")
        .unwrap();
    let target_got = timeout(SAFETY, target_task)
        .await
        .expect("target safety")
        .unwrap();
    assert_eq!(greeting, [5, 1, 2]);
    assert_eq!(got_auth, auth);
    assert_eq!(got_request, connect_request);
    assert_eq!(upstream_payload, CLIENT_PAYLOAD);
    assert_eq!(ack, TARGET_ACK);
    assert_eq!(target_got, CLIENT_PAYLOAD);
    assert_eq!(established, ESTABLISHED);
    assert_eq!(rest, [UPSTREAM_BANNER, TARGET_ACK].concat());
    assert!(extra_upstream.is_empty());
    assert!(extra_client.is_empty());
    for marker in [
        username,
        password,
        "inbound-client-sentinel",
        "Proxy-Authorization",
    ] {
        assert!(!String::from_utf8_lossy(&established).contains(marker));
        assert!(!String::from_utf8_lossy(&rest).contains(marker));
        assert!(!String::from_utf8_lossy(&extra_client).contains(marker));
    }
    let stats = wait_stats(&engine, "named SOCKS5 via HTTP CONNECT", |s| s.proxied == 1).await;
    assert_eq!(
        stats,
        StatsSnapshot {
            accepted: 1,
            active: 0,
            direct: 0,
            rejected: 0,
            unsupported: 0,
            failed: 0,
            cancelled: 0,
            bytes_up: CLIENT_PAYLOAD.len() as u64,
            bytes_down: (UPSTREAM_BANNER.len() + TARGET_ACK.len()) as u64,
            proxied: 1,
            named_failed: 0,
            handshake_bytes_up: inbound_head.len() as u64
                + expected_outbound_handshake.len() as u64,
            handshake_bytes_down: ESTABLISHED.len() as u64 + 10 + 2 + 2,
        }
    );
    let stopped = timeout(SAFETY, engine.stop()).await.expect("stop safety");
    assert_eq!(stopped.state, "stopped");
}

fn proxy_entry(name: &str, kind: &str, port: u16, credentials: Option<(&str, &str)>) -> String {
    let mut entry =
        format!("  - name: {name}\n    type: {kind}\n    server: 127.0.0.1\n    port: {port}\n");
    if let Some((username, password)) = credentials {
        entry.push_str(&format!(
            "    username: {username}\n    password: {password}\n"
        ));
    }
    entry
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http_connect_outbound_for_inbound_socks5_domain_forwards_prefetched_and_initial_payload() {
    let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target_listener.local_addr().unwrap();
    let target_task = tokio::spawn(async move {
        let (mut target, _) = timeout(IO, target_listener.accept())
            .await
            .unwrap()
            .unwrap();
        let mut got = vec![0u8; CLIENT_PAYLOAD.len()];
        timeout(IO, target.read_exact(&mut got))
            .await
            .unwrap()
            .unwrap();
        timeout(IO, target.write_all(TARGET_ACK))
            .await
            .unwrap()
            .unwrap();
        timeout(IO, target.shutdown()).await.unwrap().unwrap();
        got
    });
    let domain = "ordinary-socks-target.invalid";
    let port = 443u16;
    let authority = format!("{domain}:{port}");
    let expected_request =
        format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n").into_bytes();
    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream_listener.local_addr().unwrap();
    let upstream_task = tokio::spawn(async move {
        let (mut upstream, _) = timeout(IO, upstream_listener.accept())
            .await
            .unwrap()
            .unwrap();
        let head = read_head_exact(&mut upstream).await;
        let response_head = b"HTTP/1.1 200 OK\r\nX-Synthetic-Upstream: yes\r\n\r\n";
        let mut response = response_head.to_vec();
        response.extend_from_slice(UPSTREAM_BANNER);
        timeout(IO, upstream.write_all(&response))
            .await
            .unwrap()
            .unwrap();
        let mut payload = vec![0u8; CLIENT_PAYLOAD.len()];
        timeout(IO, upstream.read_exact(&mut payload))
            .await
            .unwrap()
            .unwrap();
        let mut target = timeout(IO, TcpStream::connect(target_addr))
            .await
            .unwrap()
            .unwrap();
        timeout(IO, target.write_all(&payload))
            .await
            .unwrap()
            .unwrap();
        let mut ack = vec![0u8; TARGET_ACK.len()];
        timeout(IO, target.read_exact(&mut ack))
            .await
            .unwrap()
            .unwrap();
        timeout(IO, upstream.write_all(&ack))
            .await
            .unwrap()
            .unwrap();
        timeout(IO, upstream.shutdown()).await.unwrap().unwrap();
        let mut extra = Vec::new();
        timeout(IO, upstream.read_to_end(&mut extra))
            .await
            .unwrap()
            .unwrap();
        (head, payload, ack, extra, response_head.len() as u64)
    });
    let (engine, proxy_addr) = start_engine(
        &proxy_entry("scripted-http", "http", upstream_addr.port(), None),
        "  - MATCH,scripted-http\n",
    )
    .await;
    let domain_bytes = domain.as_bytes();
    let mut inbound_request = vec![5, 1, 0, 3, domain_bytes.len() as u8];
    inbound_request.extend_from_slice(domain_bytes);
    inbound_request.extend_from_slice(&port.to_be_bytes());
    let inbound_handshake_len = 3 + inbound_request.len() as u64;
    let client_task = tokio::spawn(async move {
        let mut client = timeout(IO, TcpStream::connect(proxy_addr))
            .await
            .unwrap()
            .unwrap();
        timeout(IO, client.write_all(&[5, 1, 0]))
            .await
            .unwrap()
            .unwrap();
        let mut method = [0u8; 2];
        timeout(IO, client.read_exact(&mut method))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(method, [5, 0]);
        inbound_request.extend_from_slice(CLIENT_PAYLOAD);
        timeout(IO, client.write_all(&inbound_request))
            .await
            .unwrap()
            .unwrap();
        let mut success = [0u8; 10];
        timeout(IO, client.read_exact(&mut success))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(success, [5, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
        let mut payload = vec![0u8; UPSTREAM_BANNER.len() + TARGET_ACK.len()];
        timeout(IO, client.read_exact(&mut payload))
            .await
            .unwrap()
            .unwrap();
        timeout(IO, client.shutdown()).await.unwrap().unwrap();
        let mut extra = Vec::new();
        timeout(IO, client.read_to_end(&mut extra))
            .await
            .unwrap()
            .unwrap();
        (method, success, payload, extra)
    });
    let (method, success, payload, extra_client) = timeout(SAFETY, client_task)
        .await
        .expect("client safety")
        .unwrap();
    let (head, upstream_payload, ack, extra_upstream, response_head_len) =
        timeout(SAFETY, upstream_task)
            .await
            .expect("upstream safety")
            .unwrap();
    let target_got = timeout(SAFETY, target_task)
        .await
        .expect("target safety")
        .unwrap();
    assert_eq!(method, [5, 0]);
    assert_eq!(success, [5, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    assert_eq!(head, expected_request);
    assert_eq!(upstream_payload, CLIENT_PAYLOAD);
    assert_eq!(ack, TARGET_ACK);
    assert_eq!(target_got, CLIENT_PAYLOAD);
    assert_eq!(payload, [UPSTREAM_BANNER, TARGET_ACK].concat());
    assert!(extra_client.is_empty());
    assert!(extra_upstream.is_empty());
    let stats = wait_stats(&engine, "named HTTP via SOCKS inbound", |s| s.proxied == 1).await;
    assert_eq!(
        stats,
        StatsSnapshot {
            accepted: 1,
            active: 0,
            direct: 0,
            rejected: 0,
            unsupported: 0,
            failed: 0,
            cancelled: 0,
            bytes_up: CLIENT_PAYLOAD.len() as u64,
            bytes_down: (UPSTREAM_BANNER.len() + TARGET_ACK.len()) as u64,
            proxied: 1,
            named_failed: 0,
            handshake_bytes_up: inbound_handshake_len + expected_request.len() as u64,
            handshake_bytes_down: response_head_len + 10,
        }
    );
    let stopped = timeout(SAFETY, engine.stop()).await.expect("stop safety");
    assert_eq!(stopped.state, "stopped");
}
