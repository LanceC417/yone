//! Accounting conservation for named-egress bytes at terminal boundaries.
//! Synthetic loopback fixtures only; no real credentials or network targets.

use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio::time::{timeout, Instant};
use yone_core::parse_config;
use yone_runtime::{Engine, StatsSnapshot};

const IO: Duration = Duration::from_secs(5);
const SAFETY: Duration = Duration::from_secs(15);
const ESTABLISHED: &[u8] = b"HTTP/1.1 200 Connection Established\r\nProxy-Agent: Yone\r\n\r\n";
const UPSTREAM_OK_HEAD: &[u8] =
    b"HTTP/1.1 200 Connection Established\r\nX-Accounting: synthetic\r\n\r\n";
const PREFETCH_BANNER: &[u8] = b"ACCOUNTING-PREFETCH-MUST-SURVIVE-TERMINAL-synthetic";

async fn read_head_exact(stream: &mut TcpStream) -> Vec<u8> {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        let mut byte = [0u8; 1];
        timeout(IO, stream.read_exact(&mut byte))
            .await
            .expect("scripted head timeout")
            .expect("scripted head EOF");
        head.push(byte[0]);
        assert!(head.len() <= 16 * 1024);
    }
    head
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn named_http_prefetched_business_bytes_are_retained_as_handshake_down_on_relay_failure() {
    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream_listener.local_addr().unwrap();
    let (observed_tx, observed_rx) = oneshot::channel();
    let upstream_task = tokio::spawn(async move {
        let (mut upstream, _) = timeout(IO, upstream_listener.accept())
            .await
            .expect("upstream accept timeout")
            .expect("upstream accept");
        let head = read_head_exact(&mut upstream).await;
        let mut reply = UPSTREAM_OK_HEAD.to_vec();
        reply.extend_from_slice(PREFETCH_BANNER);
        timeout(IO, upstream.write_all(&reply))
            .await
            .expect("upstream write timeout")
            .expect("upstream write");
        // The client-side receipt below proves the runtime already classified
        // the coalesced banner as upstream prefetch and delivered it once.
        timeout(SAFETY, observed_rx)
            .await
            .expect("upstream release safety")
            .expect("client never observed the prefetched banner");
        // Abort the established tunnel with TCP RST while the client write
        // half remains open. copy_bidirectional then returns an I/O error.
        upstream
            .set_zero_linger()
            .expect("set synthetic RST linger");
        drop(upstream);
        head
    });
    let source = format!(
        "mode: rule\nbind-address: 127.0.0.1\nmixed-port: 0\ns5-outbound: named-tcp-v1\nproxies:\n  - name: accounting-node\n    type: http\n    server: 127.0.0.1\n    port: {}\nrules:\n  - MATCH,accounting-node\n",
        upstream_addr.port()
    );
    let engine = Engine::new(parse_config(&source).expect("accounting config"));
    let started = timeout(SAFETY, engine.start())
        .await
        .expect("start safety")
        .expect("engine start");
    let proxy_addr = started
        .mixed_address
        .expect("bound address")
        .parse::<std::net::SocketAddr>()
        .unwrap();
    let authority = "accounting-failure.invalid:443";
    let inbound_head = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\nProxy-Authorization: Basic inbound-accounting-sentinel\r\n\r\n").into_bytes();
    let expected_wire =
        format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n").into_bytes();
    let inbound_head_len = inbound_head.len() as u64;
    let expected_wire_len = expected_wire.len() as u64;
    let client_task = tokio::spawn(async move {
        let mut client = timeout(IO, TcpStream::connect(proxy_addr))
            .await
            .expect("client connect timeout")
            .expect("client connect");
        timeout(IO, client.write_all(&inbound_head))
            .await
            .expect("client request timeout")
            .expect("client request write");
        let mut success = vec![0u8; ESTABLISHED.len()];
        timeout(IO, client.read_exact(&mut success))
            .await
            .expect("client ESTABLISHED timeout")
            .expect("client ESTABLISHED read");
        let mut banner = vec![0u8; PREFETCH_BANNER.len()];
        timeout(IO, client.read_exact(&mut banner))
            .await
            .expect("client banner timeout")
            .expect("client banner read");
        // The write half intentionally stays open until the runtime closes.
        let _ = observed_tx.send(());
        let mut after_failure = Vec::new();
        let terminal_read = timeout(SAFETY, client.read_to_end(&mut after_failure)).await;
        (success, banner, terminal_read, after_failure)
    });
    let upstream_head = timeout(SAFETY, upstream_task)
        .await
        .expect("upstream task safety")
        .unwrap_or_else(|err| panic!("upstream task failed: {err}"));
    let (success, banner, terminal_read, after_failure) = timeout(SAFETY, client_task)
        .await
        .expect("client task safety")
        .unwrap_or_else(|err| panic!("client task failed: {err}"));
    assert_eq!(
        upstream_head, expected_wire,
        "outer handshake carries no inbound credentials"
    );
    assert_eq!(
        success, ESTABLISHED,
        "client success is written only after outer 2xx"
    );
    assert_eq!(
        banner, PREFETCH_BANNER,
        "coalesced upstream payload delivered exactly once"
    );
    assert!(
        after_failure.is_empty(),
        "RST tunnel must not synthesize extra application bytes: {after_failure:?}"
    );
    if let Ok(inner) = terminal_read {
        inner.unwrap_or_else(|err| panic!("client terminal read failed unexpectedly: {err}"));
    }
    let deadline = Instant::now() + IO;
    let stats = loop {
        let current = engine.status();
        if current.stats.failed == 1 && current.stats.active == 0 {
            break current.stats;
        }
        assert!(
            Instant::now() < deadline,
            "terminal stats timeout: {:?}",
            current.stats
        );
        tokio::task::yield_now().await;
    };
    let resources = engine.resources();
    assert_eq!(resources.active, 0, "named failure must release its permit");
    assert_eq!(resources.acquired_total, resources.released_total);
    assert_eq!(
        stats,
        StatsSnapshot {
            accepted: 1,
            active: 0,
            direct: 0,
            rejected: 0,
            unsupported: 0,
            failed: 1,
            cancelled: 0,
            bytes_up: 0,
            bytes_down: 0,
            proxied: 0,
            named_failed: 1,
            handshake_bytes_up: inbound_head_len + expected_wire_len,
            handshake_bytes_down: (UPSTREAM_OK_HEAD.len() + PREFETCH_BANNER.len() + ESTABLISHED.len()) as u64,
        },
        "NamedFailed commits no business bytes; every upstream byte read must still be conserved in handshake_down"
    );
    let stopped = timeout(SAFETY, engine.stop()).await.expect("stop safety");
    assert_eq!(stopped.state, "stopped");
}

fn accounting_config(upstream_port: u16) -> String {
    format!(
        "mode: rule\nbind-address: 127.0.0.1\nmixed-port: 0\ns5-outbound: named-tcp-v1\nproxies:\n  - name: accounting-node\n    type: http\n    server: 127.0.0.1\n    port: {upstream_port}\nrules:\n  - MATCH,accounting-node\n"
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn named_plain_prefetched_client_write_failure_keeps_upstream_bytes_in_handshake_down() {
    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream_listener.local_addr().unwrap();
    let (reset_tx, reset_rx) = oneshot::channel();
    let (parsed_tx, parsed_rx) = oneshot::channel();
    let (reset_cmd_tx, reset_cmd_rx) = oneshot::channel();
    let upstream_task = tokio::spawn(async move {
        let (mut upstream, _) = timeout(IO, upstream_listener.accept())
            .await
            .expect("upstream accept timeout")
            .expect("upstream accept");
        let outer = read_head_exact(&mut upstream).await;
        let _ = parsed_tx.send(());
        // The client reset must already be visible to the runtime before the
        // upstream success and coalesced payload are sent. Then the relay's
        // first write_all(&prefetched) to the client must fail.
        timeout(SAFETY, reset_rx)
            .await
            .expect("reset barrier safety")
            .expect("client reset signal");
        tokio::time::sleep(Duration::from_millis(25)).await;
        let mut reply = UPSTREAM_OK_HEAD.to_vec();
        reply.extend_from_slice(PREFETCH_BANNER);
        timeout(IO, upstream.write_all(&reply))
            .await
            .expect("upstream write timeout")
            .expect("upstream write");
        // The ordinary request is emitted only after the outer CONNECT
        // succeeds, so it follows the upstream success head on the tunnel.
        let forwarded = read_head_exact(&mut upstream).await;
        (outer, forwarded, reply)
    });
    let engine = Engine::new(
        parse_config(&accounting_config(upstream_addr.port())).expect("accounting config"),
    );
    let started = timeout(SAFETY, engine.start())
        .await
        .expect("start safety")
        .expect("engine start");
    let proxy_addr = started
        .mixed_address
        .expect("bound address")
        .parse::<std::net::SocketAddr>()
        .unwrap();
    let inbound_head = b"GET http://accounting-plain.invalid/path HTTP/1.1\r\nHost: ignored-origin.invalid\r\nProxy-Authorization: Basic inbound-accounting-plain-secret\r\nConnection: close\r\n\r\n".to_vec();
    let inbound_head_len = inbound_head.len() as u64;
    let expected_outer = b"CONNECT accounting-plain.invalid:80 HTTP/1.1\r\nHost: accounting-plain.invalid:80\r\n\r\n".to_vec();
    let expected_forwarded =
        b"GET /path HTTP/1.1\r\nhost: accounting-plain.invalid\r\nConnection: close\r\n\r\n"
            .to_vec();
    let client_task = tokio::spawn(async move {
        let mut client = timeout(IO, TcpStream::connect(proxy_addr))
            .await
            .expect("client connect timeout")
            .expect("client connect");
        timeout(IO, client.write_all(&inbound_head))
            .await
            .expect("client request timeout")
            .expect("client request write");
        // Only reset after the runtime has parsed and forwarded the request;
        // an immediate RST could discard the unread inbound bytes.
        timeout(SAFETY, reset_cmd_rx)
            .await
            .expect("reset command safety")
            .expect("reset command sender");
        // Abort only the client side before the upstream head is available;
        // no client success reply exists on the plain-response path.
        client
            .set_zero_linger()
            .expect("set synthetic client RST linger");
        drop(client);
        let _ = reset_tx.send(());
    });
    timeout(SAFETY, parsed_rx)
        .await
        .expect("parsed barrier safety")
        .expect("upstream never observed forwarded request");
    let _ = reset_cmd_tx.send(());
    timeout(SAFETY, client_task)
        .await
        .expect("client reset safety")
        .expect("client reset task");
    let (outer, forwarded, reply) = timeout(SAFETY, upstream_task)
        .await
        .expect("upstream task safety")
        .expect("upstream task failed");
    assert_eq!(
        outer, expected_outer,
        "plain route only emits rewritten ordinary HTTP inside the named tunnel"
    );
    assert_eq!(
        forwarded, expected_forwarded,
        "only the rewritten ordinary request reaches upstream"
    );
    let deadline = Instant::now() + IO;
    let stats = loop {
        let current = engine.status();
        if current.stats.failed == 1 && current.stats.active == 0 {
            break current.stats;
        }
        assert!(
            Instant::now() < deadline,
            "terminal stats timeout: {:?}",
            current.stats
        );
        tokio::task::yield_now().await;
    };
    let resources = engine.resources();
    assert_eq!(
        resources.active, 0,
        "failed prefetch write releases its permit"
    );
    assert_eq!(resources.acquired_total, resources.released_total);
    assert_eq!(
        stats,
        StatsSnapshot {
            accepted: 1,
            active: 0,
            direct: 0,
            rejected: 0,
            unsupported: 0,
            failed: 1,
            cancelled: 0,
            bytes_up: 0,
            bytes_down: 0,
            proxied: 0,
            named_failed: 1,
            handshake_bytes_up: inbound_head_len + expected_outer.len() as u64,
            handshake_bytes_down: reply.len() as u64,
        },
        "a failed prefetched client write commits neither ordinary headers nor upstream payload"
    );
    let debug = format!("{stats:?}");
    for secret in ["inbound-accounting-plain-secret", "ignored-origin.invalid"] {
        assert!(
            !debug.contains(secret),
            "stats leaked synthetic marker {secret}"
        );
    }
    let stopped = timeout(SAFETY, engine.stop()).await.expect("stop safety");
    assert_eq!(stopped.state, "stopped");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stopping_an_established_named_tunnel_before_terminal_keeps_prefetch_in_handshake_down() {
    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream_listener.local_addr().unwrap();
    let (release_tx, release_rx) = oneshot::channel();
    let upstream_task = tokio::spawn(async move {
        let (mut upstream, _) = timeout(IO, upstream_listener.accept())
            .await
            .expect("upstream accept timeout")
            .expect("upstream accept");
        let head = read_head_exact(&mut upstream).await;
        let mut reply = UPSTREAM_OK_HEAD.to_vec();
        reply.extend_from_slice(PREFETCH_BANNER);
        timeout(IO, upstream.write_all(&reply))
            .await
            .expect("upstream write timeout")
            .expect("upstream write");
        let _ = timeout(SAFETY, release_rx).await;
        let mut after = Vec::new();
        let _ = timeout(IO, upstream.read_to_end(&mut after)).await;
        (head, after)
    });
    let engine = Engine::new(
        parse_config(&accounting_config(upstream_addr.port())).expect("accounting config"),
    );
    let started = timeout(SAFETY, engine.start())
        .await
        .expect("start safety")
        .expect("engine start");
    let proxy_addr = started
        .mixed_address
        .expect("bound address")
        .parse::<std::net::SocketAddr>()
        .unwrap();
    let authority = "accounting-cancel.invalid:443";
    let inbound_head = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\nProxy-Authorization: Basic inbound-accounting-cancel-secret\r\n\r\n").into_bytes();
    let inbound_head_len = inbound_head.len() as u64;
    let expected_wire =
        format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n").into_bytes();
    let (ready_tx, ready_rx) = oneshot::channel();
    let client_task = tokio::spawn(async move {
        let mut client = timeout(IO, TcpStream::connect(proxy_addr))
            .await
            .expect("client connect timeout")
            .expect("client connect");
        timeout(IO, client.write_all(&inbound_head))
            .await
            .expect("client request timeout")
            .expect("client request write");
        let mut expected = vec![0u8; ESTABLISHED.len() + PREFETCH_BANNER.len()];
        timeout(IO, client.read_exact(&mut expected))
            .await
            .expect("client established+banner timeout")
            .expect("client established+banner read");
        let _ = ready_tx.send(());
        let mut after = Vec::new();
        timeout(SAFETY, client.read_to_end(&mut after))
            .await
            .expect("client terminal timeout")
            .expect("client terminal read");
        (expected, after)
    });
    timeout(SAFETY, ready_rx)
        .await
        .expect("client ready safety")
        .expect("client never observed established tunnel");
    // The real tunnel is established and still open; stopping the runtime
    // cancels this active session rather than reporting upstream failure.
    let stopped = timeout(SAFETY, engine.stop()).await.expect("stop safety");
    assert_eq!(stopped.state, "stopped");
    let (observed, after_stop) = timeout(SAFETY, client_task)
        .await
        .expect("client task safety")
        .expect("client task failed");
    let mut expected = ESTABLISHED.to_vec();
    expected.extend_from_slice(PREFETCH_BANNER);
    assert_eq!(
        observed, expected,
        "prefetched banner delivered once before cancellation"
    );
    assert!(
        after_stop.is_empty(),
        "cancellation synthesizes no application bytes"
    );
    let deadline = Instant::now() + IO;
    let stats = loop {
        let current = engine.status();
        if current.stats.cancelled == 1 && current.stats.active == 0 {
            break current.stats;
        }
        assert!(
            Instant::now() < deadline,
            "cancelled stats timeout: {:?}",
            current.stats
        );
        tokio::task::yield_now().await;
    };
    let resources = engine.resources();
    assert_eq!(
        resources.active, 0,
        "cancelled established session releases its permit"
    );
    assert_eq!(resources.acquired_total, resources.released_total);
    assert_eq!(
        stats,
        StatsSnapshot {
            accepted: 1,
            active: 0,
            direct: 0,
            rejected: 0,
            unsupported: 0,
            failed: 0,
            cancelled: 1,
            bytes_up: 0,
            bytes_down: 0,
            proxied: 0,
            named_failed: 0,
            handshake_bytes_up: inbound_head_len + expected_wire.len() as u64,
            handshake_bytes_down: (UPSTREAM_OK_HEAD.len()
                + PREFETCH_BANNER.len()
                + ESTABLISHED.len()) as u64,
        },
        "cancelled session commits no business bytes and never reclassifies upstream prefetch"
    );
    let _ = release_tx.send(());
    let (wire, after_cancel) = timeout(SAFETY, upstream_task)
        .await
        .expect("upstream task safety")
        .expect("upstream task failed");
    assert_eq!(wire, expected_wire);
    assert!(
        after_cancel.is_empty(),
        "client sent nothing beyond its CONNECT handshake"
    );
}
