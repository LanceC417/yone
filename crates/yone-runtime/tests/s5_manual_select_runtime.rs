//! Runtime interop for ADR-0029 manual select groups over real loopback.
//! Uses a temporary pure-data config equivalent to the checked-in synthetic
//! example, with random selected/unselected loopback ports. No checked-in
//! config is modified and no external target is contacted.

use std::net::SocketAddr;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::{timeout, Instant};
use yone_core::parse_config;
use yone_runtime::{Engine, StatsSnapshot};

const IO: Duration = Duration::from_secs(5);
const SAFETY: Duration = Duration::from_secs(15);
const TARGET: &str = "nested-runtime.s5.invalid:443";
const USER: &str = "synthetic-manual-http-user";
const PASS: &str = "synthetic-manual-http-password";
const BASIC: &str = "c3ludGhldGljLW1hbnVhbC1odHRwLXVzZXI6c3ludGhldGljLW1hbnVhbC1odHRwLXBhc3N3b3Jk";
const UNSELECTED_USER: &str = "synthetic-manual-socks-user";
const UNSELECTED_PASS: &str = "synthetic-manual-socks-password";
const INBOUND_SENTINEL: &str = "manual-runtime-inbound-secret-synthetic";
const ESTABLISHED_REPLY: &[u8] =
    b"HTTP/1.1 200 Connection Established\r\nProxy-Agent: Yone\r\n\r\n";
const SELECTED_SUCCESS: &[u8] = b"HTTP/1.1 200 Connection Established\r\nX-Manual-Selected: loopback-http-auth-synthetic\r\n\r\n";
const SELECTED_PREFETCH: &[u8] = b"MANUAL-SELECTED-PREFETCH-SYNTHETIC";
const FAILURE_REPLY: &[u8] = concat!(
    "HTTP/1.1 502 Bad Gateway\r\n",
    "Content-Type: text/plain; charset=utf-8\r\n",
    "Content-Length: 38\r\n",
    "Connection: close\r\n\r\n",
    "Yone: named upstream handshake failed\n"
)
.as_bytes();

fn manual_yaml(selected_port: u16, unselected_port: u16) -> String {
    format!(
        "mode: rule\nmixed-port: 0\nbind-address: 127.0.0.1\ns5-outbound: named-tcp-v1\ns5-select: manual-select-v1\nproxies:\n  - name: loopback-http-auth\n    type: http\n    server: 127.0.0.1\n    port: {selected_port}\n    username: {USER}\n    password: {PASS}\n  - name: loopback-socks-noauth\n    type: socks5\n    server: 127.0.0.1\n    port: {unselected_port}\nproxy-groups:\n  - name: primary-select\n    type: select\n    proxies:\n      - loopback-socks-noauth\n      - loopback-http-auth\n    select: loopback-http-auth\n  - name: nested-select\n    type: select\n    proxies:\n      - primary-select\n      - loopback-socks-noauth\n    select: primary-select\nrules:\n  - DOMAIN,nested-runtime.s5.invalid,nested-select\n  - MATCH,DIRECT\n"
    )
}

async fn start_manual(selected_port: u16, unselected_port: u16) -> (Engine, SocketAddr) {
    let source = manual_yaml(selected_port, unselected_port);
    let config = parse_config(&source)
        .unwrap_or_else(|err| panic!("manual runtime config invalid: {err:?}"));
    let engine = Engine::new(config);
    let started = timeout(SAFETY, engine.start())
        .await
        .expect("manual start safety")
        .expect("manual start");
    (
        engine,
        started
            .mixed_address
            .expect("mixed address")
            .parse()
            .expect("socket address"),
    )
}

async fn connect(addr: SocketAddr) -> TcpStream {
    timeout(IO, TcpStream::connect(addr))
        .await
        .expect("client connect safety")
        .expect("client connect")
}

async fn wait_settled(engine: &Engine, what: &str) -> StatsSnapshot {
    let deadline = Instant::now() + IO;
    loop {
        let status = engine.status();
        // The handler records its outcome before its session lease drops.
        // Require both snapshots to settle within the original deadline.
        let resources = engine.resources();
        if status.stats.accepted == 1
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

async fn read_head_exact(stream: &mut TcpStream) -> Vec<u8> {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        let mut byte = [0u8; 1];
        timeout(IO, stream.read_exact(&mut byte))
            .await
            .expect("scripted head time safety")
            .expect("scripted head EOF");
        head.push(byte[0]);
        assert!(head.len() <= 16 * 1024);
    }
    head
}

fn expected_outer() -> Vec<u8> {
    format!(
        "CONNECT {TARGET} HTTP/1.1\r\nHost: {TARGET}\r\nProxy-Authorization: Basic {BASIC}\r\n\r\n"
    )
    .into_bytes()
}

fn inbound_connect() -> Vec<u8> {
    format!(
        "CONNECT {TARGET} HTTP/1.1\r\nHost: {TARGET}\r\nProxy-Authorization: Basic {INBOUND_SENTINEL}\r\n\r\n"
    ).into_bytes()
}

fn assert_no_manual_secrets(surface: &str, text: &str) {
    for secret in [
        USER,
        PASS,
        BASIC,
        UNSELECTED_USER,
        UNSELECTED_PASS,
        INBOUND_SENTINEL,
    ] {
        assert!(
            !text.contains(secret),
            "manual-selected secret leaked through {surface}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nested_manual_group_selects_http_node_with_auth_over_real_loopback_only() {
    let selected_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let selected_port = selected_listener.local_addr().unwrap().port();
    let unselected_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let unselected_port = unselected_listener.local_addr().unwrap().port();
    let outer = expected_outer();
    let outer_for_upstream = outer.clone();
    let upstream_payload = b"MANUAL-GROUP-CLIENT-PAYLOAD-ONCE-SYNTHETIC";
    let echo = b"MANUAL-GROUP-UPSTREAM-ECHO-SYNTHETIC";
    let upstream_task = tokio::spawn(async move {
        let (mut upstream, _) = timeout(IO, selected_listener.accept())
            .await
            .expect("selected accept safety")
            .expect("selected accept");
        let observed = read_head_exact(&mut upstream).await;
        assert_eq!(
            observed, outer_for_upstream,
            "selected HTTP node and its credentials receive the outer CONNECT"
        );
        let mut initial = SELECTED_SUCCESS.to_vec();
        initial.extend_from_slice(SELECTED_PREFETCH);
        timeout(IO, upstream.write_all(&initial))
            .await
            .expect("selected success write safety")
            .expect("selected success write");
        let mut tunneled = vec![0u8; upstream_payload.len()];
        timeout(IO, upstream.read_exact(&mut tunneled))
            .await
            .expect("selected tunnel read safety")
            .expect("selected tunnel read");
        assert_eq!(
            tunneled, upstream_payload,
            "manual group route carried tunnel payload once"
        );
        timeout(IO, upstream.write_all(echo))
            .await
            .expect("echo write safety")
            .expect("echo write");
        timeout(IO, upstream.shutdown())
            .await
            .expect("echo shutdown safety")
            .expect("echo shutdown");
        observed
    });
    let (engine, proxy_addr) = start_manual(selected_port, unselected_port).await;
    let inbound = inbound_connect();
    let mut client = connect(proxy_addr).await;
    timeout(SAFETY, async {
        client.write_all(&inbound).await?;
        let mut established = vec![0u8; ESTABLISHED_REPLY.len() + SELECTED_PREFETCH.len()];
        client.read_exact(&mut established).await?;
        assert_eq!(&established[..ESTABLISHED_REPLY.len()], ESTABLISHED_REPLY);
        assert_eq!(&established[ESTABLISHED_REPLY.len()..], SELECTED_PREFETCH);
        client.write_all(upstream_payload).await?;
        client.shutdown().await?;
        let mut echoed = vec![0u8; echo.len()];
        client.read_exact(&mut echoed).await?;
        assert_eq!(echoed, echo);
        let mut extra = Vec::new();
        client.read_to_end(&mut extra).await?;
        assert!(
            extra.is_empty(),
            "no duplicate tunnel bytes after EOF: {extra:?}"
        );
        Ok::<(), std::io::Error>(())
    })
    .await
    .expect("manual success client safety")
    .expect("manual success client I/O");

    let observed = timeout(SAFETY, upstream_task)
        .await
        .expect("selected upstream safety")
        .expect("selected upstream join");
    assert_eq!(observed, outer);
    assert!(
        !String::from_utf8_lossy(&observed).contains(INBOUND_SENTINEL),
        "inbound auth never forwarded"
    );
    let stats = wait_settled(&engine, "manual selected success").await;
    assert_eq!(
        stats,
        StatsSnapshot {
            accepted: 1,
            active: 0,
            direct: 0,
            proxied: 1,
            rejected: 0,
            unsupported: 0,
            failed: 0,
            named_failed: 0,
            cancelled: 0,
            bytes_up: upstream_payload.len() as u64,
            bytes_down: (SELECTED_PREFETCH.len() + echo.len()) as u64,
            handshake_bytes_up: (inbound.len() + outer.len()) as u64,
            handshake_bytes_down: (SELECTED_SUCCESS.len() + ESTABLISHED_REPLY.len()) as u64,
        }
    );
    let surfaces = format!(
        "{engine:?}\n{:?}\n{:?}\n{:?}\n{:?}",
        engine.status(),
        engine.resources(),
        engine.observations(),
        stats
    );
    assert_no_manual_secrets("engine/status/stats/events", &surfaces);
    // The first candidate in primary-select is loopback-socks-noauth, but the
    // explicit nested select edges choose loopback-http-auth. Candidate order
    // must not cause any connection to the unselected node.
    let stray = timeout(Duration::from_millis(120), unselected_listener.accept()).await;
    assert!(
        stray.is_err(),
        "unselected SOCKS candidate was dialed: {stray:?}"
    );
    let stopped = timeout(SAFETY, engine.stop())
        .await
        .expect("manual stop safety");
    assert_eq!(stopped.state, "stopped");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn manual_selected_node_failure_is_named_terminal_and_never_falls_back_to_unselected_candidate(
) {
    let selected_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let selected_port = selected_listener.local_addr().unwrap().port();
    let unselected_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let unselected_port = unselected_listener.local_addr().unwrap().port();
    let outer = expected_outer();
    let outer_for_upstream = outer.clone();
    let marker = "MANUAL-UPSTREAM-REJECT-SECRET-MARKER-SYNTHETIC";
    let rejection = format!(
        "HTTP/1.1 403 Forbidden\r\nX-Manual-Upstream-Marker: {marker}\r\nProxy-Authenticate: Basic realm=\"{marker}\"\r\nContent-Length: 9\r\nConnection: close\r\n\r\n"
    ).into_bytes();
    let rejection_len = rejection.len() as u64;
    let upstream_task = tokio::spawn(async move {
        let (mut upstream, _) = timeout(IO, selected_listener.accept())
            .await
            .expect("selected failure accept safety")
            .expect("selected failure accept");
        let observed = read_head_exact(&mut upstream).await;
        assert_eq!(
            observed, outer_for_upstream,
            "selected node exact request before rejection"
        );
        timeout(IO, upstream.write_all(&rejection))
            .await
            .expect("reject write safety")
            .expect("reject write");
        timeout(IO, upstream.shutdown())
            .await
            .expect("reject shutdown safety")
            .expect("reject shutdown");
        observed
    });
    let (engine, proxy_addr) = start_manual(selected_port, unselected_port).await;
    let inbound = inbound_connect();
    let mut client = connect(proxy_addr).await;
    let mut reply = Vec::new();
    timeout(SAFETY, async {
        client.write_all(&inbound).await?;
        client.read_to_end(&mut reply).await?;
        Ok::<(), std::io::Error>(())
    })
    .await
    .expect("manual failure client safety")
    .expect("manual failure client I/O");
    assert_eq!(reply, FAILURE_REPLY, "generic sanitized 502 only");
    let observed = timeout(SAFETY, upstream_task)
        .await
        .expect("selected failure upstream safety")
        .expect("selected failure upstream join");
    assert_eq!(observed, outer);

    let stats = wait_settled(&engine, "manual selected failure").await;
    assert_eq!(
        stats,
        StatsSnapshot {
            accepted: 1,
            active: 0,
            direct: 0,
            proxied: 0,
            rejected: 0,
            unsupported: 0,
            failed: 1,
            named_failed: 1,
            cancelled: 0,
            bytes_up: 0,
            bytes_down: 0,
            handshake_bytes_up: (inbound.len() + outer.len()) as u64,
            handshake_bytes_down: rejection_len + FAILURE_REPLY.len() as u64,
        }
    );
    let reply_text = String::from_utf8_lossy(&reply);
    let surfaces = format!(
        "{reply_text}\n{engine:?}\n{:?}\n{:?}\n{:?}\n{:?}",
        engine.status(),
        engine.resources(),
        engine.observations(),
        stats
    );
    assert_no_manual_secrets("failure client reply/engine/status/stats/events", &surfaces);
    assert!(
        !surfaces.contains(marker),
        "remote rejection details echoed through protected surface"
    );
    let stray = timeout(Duration::from_millis(120), unselected_listener.accept()).await;
    assert!(
        stray.is_err(),
        "selected failure fell back to the unselected group candidate: {stray:?}"
    );
    let stopped = timeout(SAFETY, engine.stop())
        .await
        .expect("manual failure stop safety");
    assert_eq!(stopped.state, "stopped");
}
