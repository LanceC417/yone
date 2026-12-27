//! T04 named-egress matrix: every ingress (plain HTTP GET, HTTP CONNECT,
//! SOCKS5 no-auth) against each named egress authentication mode.
//! Every listener, credential, target name and marker below is synthetic
//! loopback test data. The scripted upstream validates the exact wire, then
//! connects a real local target listener; the runtime never sees its address.

use std::net::SocketAddr;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::{timeout, Instant};
use yone_core::parse_config;
use yone_runtime::{Engine, StatsSnapshot};

const IO: Duration = Duration::from_secs(5);
const SAFETY: Duration = Duration::from_secs(15);

const HTTP_USER: &str = "matrix-http-user";
const HTTP_PASS: &str = "matrix-http-pass";
// base64("matrix-http-user:matrix-http-pass")
const HTTP_BASIC: &str = "bWF0cml4LWh0dHAtdXNlcjptYXRyaXgtaHR0cC1wYXNz";
const SOCKS_USER: &str = "matrix-socks-user";
const SOCKS_PASS: &str = "matrix-socks-pass";

const TARGET_BANNER: &[u8] = b"TARGET-MATRIX-BANNER-synthetic";
const INITIAL_PAYLOAD: &[u8] = b"INITIAL-MATRIX-ONCE";
const LATER_PAYLOAD: &[u8] = b"LATER-MATRIX-ONCE";
const ESTABLISHED: &[u8] = b"HTTP/1.1 200 Connection Established\r\nProxy-Agent: Yone\r\n\r\n";
const HTTP_OK_HEAD: &[u8] =
    b"HTTP/1.1 200 Connection Established\r\nX-Matrix-Upstream: synthetic\r\n\r\n";
const PLAIN_RESPONSE: &[u8] = concat!(
    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n",
    "Content-Length: 11\r\nConnection: close\r\n\r\nmatrix-body"
)
.as_bytes();
const PLAIN_TRAILING: &str = "TRAILING-CLIENT-MATRIX-MUST-NOT-FORWARD";

#[derive(Clone, Copy, Debug)]
enum Inbound {
    Plain,
    HttpConnect,
    Socks5,
}

impl Inbound {
    fn target_host(self) -> &'static str {
        match self {
            Self::Plain => "matrix-plain.invalid",
            Self::HttpConnect => "matrix-connect.invalid",
            Self::Socks5 => "matrix-socks.invalid",
        }
    }

    fn target_port(self) -> u16 {
        match self {
            Self::Plain => 80,
            Self::HttpConnect | Self::Socks5 => 443,
        }
    }

    fn authority(self) -> String {
        format!("{}:{}", self.target_host(), self.target_port())
    }

    fn tunnel(self) -> bool {
        !matches!(self, Self::Plain)
    }
}

#[derive(Clone, Copy, Debug)]
enum Upstream {
    HttpNoAuth,
    HttpBasic,
    SocksNoAuth,
    SocksUserPass,
}

fn proxy_yaml(upstream: Upstream, port: u16) -> String {
    let base = |kind: &str| {
        format!(
            "  - name: matrix-node\n    type: {kind}\n    server: 127.0.0.1\n    port: {port}\n"
        )
    };
    match upstream {
        Upstream::HttpNoAuth => base("http"),
        Upstream::HttpBasic => format!(
            "{}    username: {HTTP_USER}\n    password: {HTTP_PASS}\n",
            base("http")
        ),
        Upstream::SocksNoAuth => base("socks5"),
        Upstream::SocksUserPass => format!(
            "{}    username: {SOCKS_USER}\n    password: {SOCKS_PASS}\n",
            base("socks5")
        ),
    }
}

/// Exact outer CONNECT request the runtime is allowed to emit. Inbound
/// credentials or hop metadata never belong here.
fn expected_http_request(authority: &str, upstream: Upstream) -> Vec<u8> {
    let mut req = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n").into_bytes();
    if matches!(upstream, Upstream::HttpBasic) {
        req.extend_from_slice(format!("Proxy-Authorization: Basic {HTTP_BASIC}\r\n").as_bytes());
    }
    req.extend_from_slice(b"\r\n");
    req
}

fn socks_connect_request(inbound: Inbound) -> Vec<u8> {
    let host = inbound.target_host().as_bytes();
    let mut req = vec![5, 1, 0, 3, host.len() as u8];
    req.extend_from_slice(host);
    req.extend_from_slice(&inbound.target_port().to_be_bytes());
    req
}

fn expected_socks_request_wire(inbound: Inbound, upstream: Upstream) -> Vec<u8> {
    let mut wire = match upstream {
        Upstream::SocksNoAuth => vec![5, 1, 0],
        Upstream::SocksUserPass => vec![5, 1, 2],
        _ => unreachable!(),
    };
    if matches!(upstream, Upstream::SocksUserPass) {
        wire.extend_from_slice(&[1, SOCKS_USER.len() as u8]);
        wire.extend_from_slice(SOCKS_USER.as_bytes());
        wire.push(SOCKS_PASS.len() as u8);
        wire.extend_from_slice(SOCKS_PASS.as_bytes());
    }
    wire.extend_from_slice(&socks_connect_request(inbound));
    wire
}

fn expected_upstream_wire(inbound: Inbound, upstream: Upstream) -> Vec<u8> {
    match upstream {
        Upstream::HttpNoAuth | Upstream::HttpBasic => {
            expected_http_request(&inbound.authority(), upstream)
        }
        Upstream::SocksNoAuth | Upstream::SocksUserPass => {
            expected_socks_request_wire(inbound, upstream)
        }
    }
}

fn socks_success_reply(upstream: Upstream) -> Vec<u8> {
    match upstream {
        Upstream::SocksNoAuth => vec![5, 0, 0, 1, 127, 0, 0, 1, 0x1f, 0x90],
        Upstream::SocksUserPass => {
            let mut reply = vec![5, 0, 0, 4];
            reply.extend_from_slice(&[
                0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01,
            ]);
            reply.extend_from_slice(&[0x01, 0xbb]);
            reply
        }
        _ => unreachable!(),
    }
}

fn expected_handshake_down_len(inbound: Inbound, upstream: Upstream) -> u64 {
    let inbound_reply = if inbound.tunnel() {
        match inbound {
            Inbound::HttpConnect => ESTABLISHED.len(),
            Inbound::Socks5 => 10,
            Inbound::Plain => 0,
        }
    } else {
        0
    };
    let upstream_frames: usize = match upstream {
        Upstream::HttpNoAuth | Upstream::HttpBasic => HTTP_OK_HEAD.len(),
        Upstream::SocksNoAuth => 2 + socks_success_reply(upstream).len(),
        Upstream::SocksUserPass => 2 + 2 + socks_success_reply(upstream).len(),
    };
    (inbound_reply + upstream_frames) as u64
}

fn plain_inbound_head() -> Vec<u8> {
    let mut head = concat!(
        "GET http://matrix-plain.invalid/path?x=1 HTTP/1.1\r\n",
        "Host: ignored-origin.invalid\r\n",
        "Proxy-Authorization: Basic inbound-plain-secret-sentinel\r\n",
        "Proxy-Connection: keep-alive\r\n",
        "X-Matrix-Keep: one\r\n",
        "Connection: keep-alive, X-Matrix-Remove\r\n",
        "X-Matrix-Remove: drop\r\n\r\n"
    )
    .as_bytes()
    .to_vec();
    head.extend_from_slice(PLAIN_TRAILING.as_bytes());
    head
}

fn expected_forwarded_plain_head() -> Vec<u8> {
    b"GET /path?x=1 HTTP/1.1\r\nhost: matrix-plain.invalid\r\nx-matrix-keep: one\r\nConnection: close\r\n\r\n".to_vec()
}

fn connect_inbound_head() -> Vec<u8> {
    let authority = Inbound::HttpConnect.authority();
    format!(
        "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\
         Proxy-Authorization: Basic inbound-connect-secret-sentinel\r\n\
         Proxy-Connection: keep-alive\r\n\r\n"
    )
    .into_bytes()
}

async fn read_exact_bounded(stream: &mut TcpStream, bytes: &mut [u8], what: &str) {
    timeout(IO, stream.read_exact(bytes))
        .await
        .unwrap_or_else(|_| panic!("{what}: read timed out"))
        .unwrap_or_else(|err| panic!("{what}: {err}"));
}

async fn write_all_bounded(stream: &mut TcpStream, bytes: &[u8], what: &str) {
    timeout(IO, stream.write_all(bytes))
        .await
        .unwrap_or_else(|_| panic!("{what}: write timed out"))
        .unwrap_or_else(|err| panic!("{what}: {err}"));
}

async fn read_head_exact(stream: &mut TcpStream) -> Vec<u8> {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        let mut byte = [0u8; 1];
        timeout(IO, stream.read_exact(&mut byte))
            .await
            .expect("scripted head read timed out")
            .expect("scripted head EOF");
        head.push(byte[0]);
        assert!(head.len() <= 16 * 1024, "scripted head bound");
    }
    head
}

/// Scripted upstream: validates the real bytes on the wire, then joins the
/// local target listener. It forwards tunnel bytes opaquely after handshake.
async fn scripted_upstream(
    listener: TcpListener,
    target_addr: SocketAddr,
    inbound: Inbound,
    upstream: Upstream,
) -> Vec<u8> {
    let (mut peer, _) = timeout(IO, listener.accept())
        .await
        .expect("upstream accept timeout")
        .expect("upstream accept");
    let mut observed = Vec::new();
    let reply: Vec<u8> = match upstream {
        Upstream::HttpNoAuth | Upstream::HttpBasic => {
            let head = read_head_exact(&mut peer).await;
            observed.extend_from_slice(&head);
            assert_eq!(
                head,
                expected_http_request(&inbound.authority(), upstream),
                "exact named HTTP CONNECT wire"
            );
            HTTP_OK_HEAD.to_vec()
        }
        Upstream::SocksNoAuth | Upstream::SocksUserPass => {
            let with_auth = matches!(upstream, Upstream::SocksUserPass);
            let mut greeting = [0u8; 3];
            read_exact_bounded(&mut peer, &mut greeting, "SOCKS greeting").await;
            observed.extend_from_slice(&greeting);
            assert_eq!(greeting, if with_auth { [5, 1, 2] } else { [5, 1, 0] });
            write_all_bounded(
                &mut peer,
                &[5, if with_auth { 2 } else { 0 }],
                "SOCKS method",
            )
            .await;
            if with_auth {
                let auth_len = 1 + 1 + SOCKS_USER.len() + 1 + SOCKS_PASS.len();
                let mut auth = vec![0u8; auth_len];
                read_exact_bounded(&mut peer, &mut auth, "RFC1929 auth").await;
                observed.extend_from_slice(&auth);
                let mut expected = vec![1, SOCKS_USER.len() as u8];
                expected.extend_from_slice(SOCKS_USER.as_bytes());
                expected.push(SOCKS_PASS.len() as u8);
                expected.extend_from_slice(SOCKS_PASS.as_bytes());
                assert_eq!(auth, expected, "exact RFC1929 request");
                write_all_bounded(&mut peer, &[1, 0], "RFC1929 reply").await;
            }
            let request = socks_connect_request(inbound);
            let mut got_request = vec![0u8; request.len()];
            read_exact_bounded(&mut peer, &mut got_request, "SOCKS CONNECT request").await;
            observed.extend_from_slice(&got_request);
            assert_eq!(got_request, request, "exact SOCKS CONNECT wire");
            socks_success_reply(upstream)
        }
    };
    let mut target = timeout(IO, TcpStream::connect(target_addr))
        .await
        .expect("scripted upstream target dial timeout")
        .expect("scripted upstream target dial");
    let mut wire_reply = reply;
    if inbound.tunnel() {
        // A real target banner is coalesced with the upstream success frame.
        // HTTP leaves it as upstream prefetch; SOCKS exact reads must leave it
        // unread for the established tunnel, never consuming it as a reply.
        let mut banner = vec![0u8; TARGET_BANNER.len()];
        read_exact_bounded(&mut target, &mut banner, "target banner").await;
        assert_eq!(banner, TARGET_BANNER);
        wire_reply.extend_from_slice(&banner);
    }
    write_all_bounded(&mut peer, &wire_reply, "upstream success reply").await;
    let (to_target, to_client) = timeout(
        SAFETY,
        tokio::io::copy_bidirectional(&mut peer, &mut target),
    )
    .await
    .expect("scripted upstream relay timeout")
    .expect("scripted upstream relay");
    assert!(
        to_client > 0,
        "upstream relay should receive some target-side bytes"
    );
    let _ = to_target;
    observed
}

/// Independent tunnel target: emits a banner immediately, then echoes every
/// received byte until the upstream half-closes. Returns every byte received.
async fn tunnel_target(listener: TcpListener) -> Vec<u8> {
    let (mut target, _) = timeout(IO, listener.accept())
        .await
        .expect("target accept timeout")
        .expect("target accept");
    write_all_bounded(&mut target, TARGET_BANNER, "target banner").await;
    let mut received = Vec::new();
    let mut chunk = [0u8; 37];
    loop {
        let read = timeout(IO, target.read(&mut chunk))
            .await
            .expect("target read timeout")
            .expect("target read");
        if read == 0 {
            break;
        }
        received.extend_from_slice(&chunk[..read]);
        write_all_bounded(&mut target, &chunk[..read], "target echo").await;
        assert!(received.len() <= 64 * 1024, "target echoed-byte bound");
    }
    timeout(IO, target.shutdown())
        .await
        .expect("target shutdown timeout")
        .expect("target shutdown");
    received
}

/// Independent plain HTTP target: observes exactly one rewritten head, answers
/// it, then records any unexpected trailing byte forwarded by the runtime.
async fn plain_target(listener: TcpListener) -> (Vec<u8>, Vec<u8>) {
    let (mut target, _) = timeout(IO, listener.accept())
        .await
        .expect("target accept timeout")
        .expect("target accept");
    let head = read_head_exact(&mut target).await;
    write_all_bounded(&mut target, PLAIN_RESPONSE, "target response").await;
    timeout(IO, target.shutdown())
        .await
        .expect("target shutdown timeout")
        .expect("target shutdown");
    let mut trailing = Vec::new();
    timeout(IO, target.read_to_end(&mut trailing))
        .await
        .expect("target trailing read timeout")
        .expect("target trailing read");
    (head, trailing)
}

async fn tunnel_client(proxy_addr: SocketAddr, inbound: Inbound) -> Vec<u8> {
    let mut client = timeout(IO, TcpStream::connect(proxy_addr))
        .await
        .expect("client connect timeout")
        .expect("client connect");
    match inbound {
        Inbound::HttpConnect => {
            let mut first = connect_inbound_head();
            first.extend_from_slice(INITIAL_PAYLOAD);
            write_all_bounded(&mut client, &first, "client CONNECT request+payload").await;
            let mut reply = vec![0u8; ESTABLISHED.len()];
            read_exact_bounded(&mut client, &mut reply, "client ESTABLISHED").await;
            assert_eq!(reply, ESTABLISHED);
        }
        Inbound::Socks5 => {
            write_all_bounded(&mut client, &[5, 1, 0], "client SOCKS greeting").await;
            let mut method = [0u8; 2];
            read_exact_bounded(&mut client, &mut method, "client SOCKS method").await;
            assert_eq!(method, [5, 0]);
            let mut request = socks_connect_request(inbound);
            request.extend_from_slice(INITIAL_PAYLOAD);
            write_all_bounded(&mut client, &request, "client SOCKS CONNECT+payload").await;
            let mut reply = [0u8; 10];
            read_exact_bounded(&mut client, &mut reply, "client SOCKS success").await;
            assert_eq!(reply, [5, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
        }
        Inbound::Plain => unreachable!(),
    }
    let mut banner = vec![0u8; TARGET_BANNER.len()];
    read_exact_bounded(&mut client, &mut banner, "client target banner").await;
    assert_eq!(
        banner, TARGET_BANNER,
        "banner must appear exactly once, before echoes"
    );
    let mut initial_echo = vec![0u8; INITIAL_PAYLOAD.len()];
    read_exact_bounded(&mut client, &mut initial_echo, "client initial echo").await;
    assert_eq!(initial_echo, INITIAL_PAYLOAD);
    write_all_bounded(&mut client, LATER_PAYLOAD, "client later payload").await;
    let mut later_echo = vec![0u8; LATER_PAYLOAD.len()];
    read_exact_bounded(&mut client, &mut later_echo, "client later echo").await;
    assert_eq!(later_echo, LATER_PAYLOAD);
    timeout(IO, client.shutdown())
        .await
        .expect("client shutdown timeout")
        .expect("client shutdown");
    let mut extra = Vec::new();
    timeout(IO, client.read_to_end(&mut extra))
        .await
        .expect("client final read timeout")
        .expect("client final read");
    extra
}

async fn plain_client(proxy_addr: SocketAddr) -> Vec<u8> {
    let mut client = timeout(IO, TcpStream::connect(proxy_addr))
        .await
        .expect("client connect timeout")
        .expect("client connect");
    write_all_bounded(&mut client, &plain_inbound_head(), "client plain request").await;
    let mut response = Vec::new();
    timeout(SAFETY, client.read_to_end(&mut response))
        .await
        .expect("client plain read timeout")
        .expect("client plain read");
    let _ = timeout(IO, client.shutdown()).await;
    response
}

async fn start_engine(proxy: &str) -> (Engine, SocketAddr) {
    let source = format!(
        "mode: rule\nbind-address: 127.0.0.1\nmixed-port: 0\ns5-outbound: named-tcp-v1\nproxies:\n{proxy}rules:\n  - MATCH,matrix-node\n"
    );
    let config =
        parse_config(&source).unwrap_or_else(|err| panic!("matrix config invalid: {err:?}"));
    let engine = Engine::new(config);
    let started = timeout(SAFETY, engine.start())
        .await
        .expect("engine start safety")
        .expect("engine start");
    let addr = started
        .mixed_address
        .expect("bound address")
        .parse()
        .expect("socket addr");
    (engine, addr)
}

async fn wait_stats(engine: &Engine, what: &str) -> StatsSnapshot {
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

async fn run_matrix_case(inbound: Inbound, upstream: Upstream) {
    let label = format!("{inbound:?}-through-{upstream:?}");
    let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target_listener.local_addr().unwrap();
    let target_task = if inbound.tunnel() {
        tokio::spawn(async move {
            let received = tunnel_target(target_listener).await;
            (received, Vec::<u8>::new(), Vec::<u8>::new())
        })
    } else {
        tokio::spawn(async move {
            let (head, trailing) = plain_target(target_listener).await;
            (head, trailing, Vec::new())
        })
    };
    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream_listener.local_addr().unwrap();
    let upstream_task = tokio::spawn(scripted_upstream(
        upstream_listener,
        target_addr,
        inbound,
        upstream,
    ));
    let (engine, proxy_addr) = start_engine(&proxy_yaml(upstream, upstream_addr.port())).await;
    let client_task = tokio::spawn(async move {
        match inbound {
            Inbound::Plain => plain_client(proxy_addr).await,
            Inbound::HttpConnect | Inbound::Socks5 => tunnel_client(proxy_addr, inbound).await,
        }
    });
    let upstream_observed = timeout(SAFETY, upstream_task)
        .await
        .expect("upstream task safety")
        .unwrap_or_else(|err| panic!("{label}: scripted upstream failed: {err}"));
    let target_observed = timeout(SAFETY, target_task)
        .await
        .expect("target task safety")
        .unwrap_or_else(|err| panic!("{label}: target failed: {err}"));
    let client_business_tail = timeout(SAFETY, client_task)
        .await
        .expect("client task safety")
        .unwrap_or_else(|err| panic!("{label}: client failed: {err}"));
    let expected_wire = expected_upstream_wire(inbound, upstream);
    assert_eq!(
        upstream_observed, expected_wire,
        "{label}: outer upstream handshake wire only"
    );
    let expected_down = expected_handshake_down_len(inbound, upstream);
    let mut expected_stats = StatsSnapshot {
        accepted: 1,
        active: 0,
        direct: 0,
        rejected: 0,
        unsupported: 0,
        failed: 0,
        cancelled: 0,
        bytes_up: 0,
        bytes_down: 0,
        proxied: 1,
        named_failed: 0,
        handshake_bytes_up: 0,
        handshake_bytes_down: expected_down,
    };
    match inbound {
        Inbound::Plain => {
            let (head, trailing, _) = target_observed;
            assert_eq!(
                head,
                expected_forwarded_plain_head(),
                "{label}: rewritten ordinary HTTP head only"
            );
            assert!(
                trailing.is_empty(),
                "{label}: trailing client bytes forwarded: {trailing:?}"
            );
            assert_eq!(
                client_business_tail, PLAIN_RESPONSE,
                "{label}: response relayed verbatim"
            );
            expected_stats.bytes_up = expected_forwarded_plain_head().len() as u64;
            expected_stats.bytes_down = PLAIN_RESPONSE.len() as u64;
            expected_stats.handshake_bytes_up = (plain_inbound_head().len() as u64
                - PLAIN_TRAILING.len() as u64)
                + expected_wire.len() as u64;
            let head_text = String::from_utf8_lossy(&head);
            let response_text = String::from_utf8_lossy(&client_business_tail);
            for secret in [
                HTTP_USER,
                HTTP_PASS,
                HTTP_BASIC,
                SOCKS_USER,
                SOCKS_PASS,
                "inbound-plain-secret-sentinel",
                "Proxy-Authorization",
                PLAIN_TRAILING,
                "ignored-origin.invalid",
                "matrix-node",
            ] {
                assert!(
                    !head_text.contains(secret),
                    "{label}: target head leaked {secret}"
                );
                assert!(
                    !response_text.contains(secret),
                    "{label}: client response leaked {secret}"
                );
            }
        }
        Inbound::HttpConnect | Inbound::Socks5 => {
            let (target_received, _, _) = target_observed;
            let expected_received = [INITIAL_PAYLOAD, LATER_PAYLOAD].concat();
            assert_eq!(
                target_received, expected_received,
                "{label}: target observes each client payload exactly once in order"
            );
            assert!(
                client_business_tail.is_empty(),
                "{label}: client saw duplicate bytes: {client_business_tail:?}"
            );
            expected_stats.bytes_up = expected_received.len() as u64;
            expected_stats.bytes_down = (TARGET_BANNER.len() + expected_received.len()) as u64;
            let inbound_up = match inbound {
                Inbound::HttpConnect => connect_inbound_head().len() as u64,
                Inbound::Socks5 => 3 + socks_connect_request(inbound).len() as u64,
                Inbound::Plain => unreachable!(),
            };
            expected_stats.handshake_bytes_up = inbound_up + expected_wire.len() as u64;
            let debug_stats = format!("{expected_stats:?}");
            let received_text = String::from_utf8_lossy(&target_received);
            for secret in [
                HTTP_USER,
                HTTP_PASS,
                HTTP_BASIC,
                SOCKS_USER,
                SOCKS_PASS,
                "inbound-connect-secret-sentinel",
                "Proxy-Authorization",
                "matrix-node",
            ] {
                assert!(
                    !received_text.contains(secret),
                    "{label}: target payload leaked {secret}"
                );
                assert!(
                    !debug_stats.contains(secret),
                    "{label}: stats leaked {secret}"
                );
            }
        }
    }
    // No credential may appear in the runtime's own client-facing replies. The
    // exact business transcript above already asserts every client-visible byte.
    let stats = wait_stats(&engine, &label).await;
    assert_eq!(
        stats, expected_stats,
        "{label}: exact stats and conservation"
    );
    let stopped = timeout(SAFETY, engine.stop())
        .await
        .expect("engine stop safety");
    assert_eq!(stopped.state, "stopped", "{label}: clean shutdown");
}

macro_rules! matrix_case {
    ($name:ident, $inbound:expr, $upstream:expr) => {
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn $name() {
            run_matrix_case($inbound, $upstream).await;
        }
    };
}

matrix_case!(
    matrix_plain_http_get_via_named_http_noauth,
    Inbound::Plain,
    Upstream::HttpNoAuth
);
matrix_case!(
    matrix_plain_http_get_via_named_http_basic,
    Inbound::Plain,
    Upstream::HttpBasic
);
matrix_case!(
    matrix_plain_http_get_via_named_socks5_noauth,
    Inbound::Plain,
    Upstream::SocksNoAuth
);
matrix_case!(
    matrix_plain_http_get_via_named_socks5_userpass,
    Inbound::Plain,
    Upstream::SocksUserPass
);
matrix_case!(
    matrix_http_connect_via_named_http_noauth,
    Inbound::HttpConnect,
    Upstream::HttpNoAuth
);
matrix_case!(
    matrix_http_connect_via_named_http_basic,
    Inbound::HttpConnect,
    Upstream::HttpBasic
);
matrix_case!(
    matrix_http_connect_via_named_socks5_noauth,
    Inbound::HttpConnect,
    Upstream::SocksNoAuth
);
matrix_case!(
    matrix_http_connect_via_named_socks5_userpass,
    Inbound::HttpConnect,
    Upstream::SocksUserPass
);
matrix_case!(
    matrix_socks5_connect_via_named_http_noauth,
    Inbound::Socks5,
    Upstream::HttpNoAuth
);
matrix_case!(
    matrix_socks5_connect_via_named_http_basic,
    Inbound::Socks5,
    Upstream::HttpBasic
);
matrix_case!(
    matrix_socks5_connect_via_named_socks5_noauth,
    Inbound::Socks5,
    Upstream::SocksNoAuth
);
matrix_case!(
    matrix_socks5_connect_via_named_socks5_userpass,
    Inbound::Socks5,
    Upstream::SocksUserPass
);
