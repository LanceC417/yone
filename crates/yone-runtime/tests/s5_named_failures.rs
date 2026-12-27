//! T04 named-outbound negative matrix over real loopback sockets.
//! All credentials, targets, markers and upstream scripts are synthetic local
//! data. The scripted upstream is independent test code; no production module
//! depends on it. A real listener on a domain-resolvable target port is a
//! canary that must receive zero connections on every named failure.

use std::net::SocketAddr;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio::time::{timeout, Instant};
use yone_core::parse_config;
use yone_runtime::{Engine, StatsSnapshot};

const IO: Duration = Duration::from_secs(5);
const SAFETY: Duration = Duration::from_secs(15);
const CANARY_WINDOW: Duration = Duration::from_millis(200);
const MAX_HTTP_RESPONSE_HEAD: usize = 32 * 1024;

const FAILURE_REPLY: &[u8] = concat!(
    "HTTP/1.1 502 Bad Gateway\r\n",
    "Content-Type: text/plain; charset=utf-8\r\n",
    "Content-Length: 38\r\n",
    "Connection: close\r\n\r\n",
    "Yone: named upstream handshake failed\n"
)
.as_bytes();

const HTTP_USER: &str = "failure-http-user";
const HTTP_PASS: &str = "failure-http-pass";
const HTTP_BASIC: &str = "ZmFpbHVyZS1odHRwLXVzZXI6ZmFpbHVyZS1odHRwLXBhc3M=";
const SOCKS_USER: &str = "failure-socks-user";
const SOCKS_PASS: &str = "failure-socks-pass";
const INBOUND_SENTINEL: &str = "inbound-failure-secret-synthetic";
const SOCKS_MARKER: &str = "UPSTREAM-SOCKS-FAILURE-MARKER-synthetic";

fn proxy_yaml(kind: &str, port: u16, credentials: Option<(&str, &str)>) -> String {
    let mut source = format!(
        "mode: rule\nbind-address: 127.0.0.1\nmixed-port: 0\ns5-outbound: named-tcp-v1\nproxies:\n  - name: failure-node\n    type: {kind}\n    server: 127.0.0.1\n    port: {port}\n"
    );
    if let Some((user, pass)) = credentials {
        source.push_str(&format!("    username: {user}\n    password: {pass}\n"));
    }
    source.push_str("rules:\n  - MATCH,failure-node\n");
    source
}

async fn start_engine(
    kind: &str,
    upstream_port: u16,
    credentials: Option<(&str, &str)>,
) -> (Engine, SocketAddr) {
    let source = proxy_yaml(kind, upstream_port, credentials);
    let config =
        parse_config(&source).unwrap_or_else(|err| panic!("failure config invalid: {err:?}"));
    let engine = Engine::new(config);
    let started = timeout(SAFETY, engine.start())
        .await
        .expect("engine start safety")
        .expect("engine start");
    let addr = started
        .mixed_address
        .expect("bound mixed address")
        .parse()
        .expect("socket address");
    (engine, addr)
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

fn assert_named_failure(stats: StatsSnapshot, up: u64, down: u64, what: &str) {
    let expected = StatsSnapshot {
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
        handshake_bytes_up: up,
        handshake_bytes_down: down,
    };
    assert_eq!(stats, expected, "{what}: named failure terminal accounting");
}

async fn stop(engine: &Engine, what: &str) {
    let stopped = timeout(SAFETY, engine.stop())
        .await
        .expect("engine stop safety");
    assert_eq!(stopped.state, "stopped", "{what}: clean stop");
}

async fn write_bounded(stream: &mut TcpStream, bytes: &[u8], what: &str) {
    timeout(IO, stream.write_all(bytes))
        .await
        .unwrap_or_else(|_| panic!("{what}: write timed out"))
        .unwrap_or_else(|err| panic!("{what}: write failed: {err}"));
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

async fn read_frame(upstream: &mut TcpStream, expected: &[u8], observed: &mut Vec<u8>) {
    let mut got = vec![0u8; expected.len()];
    timeout(IO, upstream.read_exact(&mut got))
        .await
        .expect("outbound frame read timed out")
        .expect("outbound frame EOF");
    assert_eq!(
        got, expected,
        "outbound wire differs from exact expected frame"
    );
    observed.extend_from_slice(&got);
}

async fn expect_runtime_closed(upstream: &mut TcpStream, what: &str) {
    let mut tail = [0u8; 64];
    let read = timeout(SAFETY, upstream.read(&mut tail))
        .await
        .unwrap_or_else(|_| panic!("{what}: runtime did not close upstream socket"));
    match read {
        Ok(0) => {}
        Err(error)
            if matches!(
                error.kind(),
                std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::BrokenPipe
                    | std::io::ErrorKind::ConnectionAborted
            ) => {}
        Ok(n) => panic!(
            "{what}: runtime sent unexpected bytes after failure: {:?}",
            &tail[..n]
        ),
        Err(error) => panic!("{what}: upstream close observation failed: {error}"),
    }
}

fn assert_markers_absent(reply: &[u8], engine: &Engine, markers: &[&str], what: &str) {
    let reply_text = String::from_utf8_lossy(reply);
    let engine_debug = format!("{engine:?}");
    let status_debug = format!("{:?}", engine.status());
    let resources_debug = format!("{:?}", engine.resources());
    let observations_debug = format!("{:?}", engine.observations());
    for marker in markers {
        for (surface, text) in [
            ("client reply", reply_text.as_ref()),
            ("Engine Debug", engine_debug.as_str()),
            ("Status Debug", status_debug.as_str()),
            ("Resources Debug", resources_debug.as_str()),
            ("Observations Debug", observations_debug.as_str()),
        ] {
            assert!(
                !text.contains(marker),
                "{what}: marker {marker} leaked through {surface}"
            );
        }
    }
    for secret in [
        HTTP_USER,
        HTTP_PASS,
        HTTP_BASIC,
        SOCKS_USER,
        SOCKS_PASS,
        INBOUND_SENTINEL,
    ] {
        for (surface, text) in [
            ("client reply", reply_text.as_ref()),
            ("Engine Debug", engine_debug.as_str()),
            ("Status Debug", status_debug.as_str()),
        ] {
            assert!(
                !text.contains(secret),
                "{what}: credential leaked through {surface}"
            );
        }
    }
}

async fn spawn_target_canary() -> (u16, oneshot::Sender<()>, tokio::task::JoinHandle<u64>) {
    let listener = TcpListener::bind("localhost:0")
        .await
        .expect("target canary bind");
    let port = listener.local_addr().expect("target canary address").port();
    let (stop_tx, stop_rx) = oneshot::channel::<()>();
    let task = tokio::spawn(async move {
        tokio::pin!(stop_rx);
        let mut hits = 0u64;
        loop {
            tokio::select! {
                _ = &mut stop_rx => break,
                accepted = listener.accept() => match accepted {
                    Ok((mut target, _peer)) => {
                        hits += 1;
                        let mut probe = [0u8; 256];
                        let _ = timeout(Duration::from_millis(100), target.read(&mut probe)).await;
                        let _ = target.shutdown().await;
                    }
                    Err(_) => break,
                }
            }
        }
        hits
    });
    (port, stop_tx, task)
}

async fn finish_canary(
    port: u16,
    stop_tx: oneshot::Sender<()>,
    task: tokio::task::JoinHandle<u64>,
    what: &str,
) {
    assert_ne!(port, 0);
    tokio::time::sleep(CANARY_WINDOW).await;
    let _ = stop_tx.send(());
    let hits = timeout(SAFETY, task)
        .await
        .expect("target canary safety")
        .expect("target canary join");
    assert_eq!(
        hits, 0,
        "{what}: named failure fell back to DIRECT and dialed the target"
    );
}

fn inbound_connect_head(target_port: u16) -> Vec<u8> {
    format!(
        "CONNECT localhost:{target_port} HTTP/1.1\r\nHost: localhost:{target_port}\r\nProxy-Authorization: Basic {INBOUND_SENTINEL}\r\nProxy-Connection: keep-alive\r\n\r\n"
    ).into_bytes()
}

fn expected_http_outer(target_port: u16, basic: bool) -> Vec<u8> {
    let mut outer =
        format!("CONNECT localhost:{target_port} HTTP/1.1\r\nHost: localhost:{target_port}\r\n")
            .into_bytes();
    if basic {
        outer.extend_from_slice(format!("Proxy-Authorization: Basic {HTTP_BASIC}\r\n").as_bytes());
    }
    outer.extend_from_slice(b"\r\n");
    outer
}

async fn failing_http_client(proxy_addr: SocketAddr, inbound: &[u8]) -> Vec<u8> {
    let mut client = timeout(IO, TcpStream::connect(proxy_addr))
        .await
        .expect("client connect safety")
        .expect("client connect");
    write_bounded(&mut client, inbound, "failing HTTP client request").await;
    let mut reply = Vec::new();
    timeout(IO, client.read_to_end(&mut reply))
        .await
        .expect("client read-close safety")
        .expect("client read");
    reply
}

#[derive(Clone, Copy, Debug)]
enum HttpFailure {
    Status(u16, &'static str),
    Malformed,
    Truncated,
    Oversized,
}

#[derive(Clone, Copy, Debug)]
struct HttpCase {
    failure: HttpFailure,
    basic: bool,
    marker: &'static str,
}

impl HttpCase {
    fn response(self) -> Vec<u8> {
        let marker = self.marker;
        match self.failure {
            HttpFailure::Status(status, reason) => format!(
                "HTTP/1.1 {status} {reason}\r\nProxy-Authenticate: Basic realm=\"{marker}\"\r\nX-Upstream-Marker: {marker}\r\nContent-Length: 64\r\nConnection: close\r\n\r\n"
            ).into_bytes(),
            HttpFailure::Malformed => format!(
                "HTTP/1.1 200 Connection Established\r\nX-Upstream-Marker: {marker}\r\nBad Header Without Colon\r\n\r\n"
            ).into_bytes(),
            HttpFailure::Truncated => format!(
                "HTTP/1.1 200 Connection Established\r\nX-Upstream-Marker: {marker}\r\n"
            ).into_bytes(),
            HttpFailure::Oversized => {
                let mut response = format!(
                    "HTTP/1.1 200 Connection Established\r\nX-Upstream-Marker: {marker}\r\nX-Pad: "
                ).into_bytes();
                response.resize(MAX_HTTP_RESPONSE_HEAD, b'a');
                assert_eq!(response.len(), MAX_HTTP_RESPONSE_HEAD);
                assert!(!response.windows(4).any(|window| window == b"\r\n\r\n"));
                response
            }
        }
    }

    fn label(self) -> String {
        format!(
            "{:?} basic={} marker={}",
            self.failure, self.basic, self.marker
        )
    }
}

async fn run_http_failure(case: HttpCase, target_port: u16) {
    let what = format!("HTTP {}", case.label());
    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_port = upstream_listener.local_addr().unwrap().port();
    let outer = expected_http_outer(target_port, case.basic);
    let response = case.response();
    let response_len = response.len();
    let upstream_outer = outer.clone();
    let upstream_what = what.clone();
    let upstream_task = tokio::spawn(async move {
        let (mut upstream, _) = timeout(IO, upstream_listener.accept())
            .await
            .expect("upstream accept safety")
            .expect("upstream accept");
        let observed = read_head_exact(&mut upstream).await;
        assert_eq!(observed, upstream_outer, "exact outer CONNECT request only");
        write_bounded(&mut upstream, &response, "scripted HTTP failure response").await;
        timeout(IO, upstream.shutdown())
            .await
            .expect("scripted shutdown safety")
            .expect("scripted shutdown");
        expect_runtime_closed(&mut upstream, &upstream_what).await;
        observed
    });
    let credentials = if case.basic {
        Some((HTTP_USER, HTTP_PASS))
    } else {
        None
    };
    let (engine, proxy_addr) = start_engine("http", upstream_port, credentials).await;
    let inbound = inbound_connect_head(target_port);
    let inbound_len = inbound.len() as u64;
    let reply = failing_http_client(proxy_addr, &inbound).await;
    let observed = timeout(SAFETY, upstream_task)
        .await
        .expect("upstream task safety")
        .expect("upstream task join");
    assert_eq!(observed, outer, "outer request wire");
    assert_eq!(reply, FAILURE_REPLY, "only the fixed generic client error");
    let markers = [case.marker, INBOUND_SENTINEL, "Proxy-Authenticate"];
    assert_markers_absent(&reply, &engine, &markers, &what);
    let stats = wait_settled(&engine, &what).await;
    let down = response_len as u64 + FAILURE_REPLY.len() as u64;
    assert_named_failure(stats, inbound_len + outer.len() as u64, down, &what);
    assert!(
        !format!("{stats:?}").contains(case.marker),
        "{what}: stats marker"
    );
    stop(&engine, &what).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn named_http_error_malformed_truncated_and_oversized_replies_fail_closed_without_fallback() {
    let (target_port, stop_tx, canary) = spawn_target_canary().await;
    let cases = [
        HttpCase {
            failure: HttpFailure::Status(407, "Proxy Authentication Required"),
            basic: true,
            marker: "HTTP-407-SECRET-REALM-SYNTHETIC",
        },
        HttpCase {
            failure: HttpFailure::Status(403, "Forbidden"),
            basic: false,
            marker: "HTTP-403-SECRET-BODY-SYNTHETIC",
        },
        HttpCase {
            failure: HttpFailure::Status(302, "Found"),
            basic: false,
            marker: "HTTP-302-SECRET-LOCATION-SYNTHETIC",
        },
        HttpCase {
            failure: HttpFailure::Status(101, "Switching Protocols"),
            basic: false,
            marker: "HTTP-101-SECRET-UPGRADE-SYNTHETIC",
        },
        HttpCase {
            failure: HttpFailure::Status(500, "Internal Server Error"),
            basic: false,
            marker: "HTTP-500-SECRET-STACK-SYNTHETIC",
        },
        HttpCase {
            failure: HttpFailure::Malformed,
            basic: false,
            marker: "HTTP-MALFORMED-SECRET-HEADER-SYNTHETIC",
        },
        HttpCase {
            failure: HttpFailure::Truncated,
            basic: false,
            marker: "HTTP-TRUNCATED-SECRET-HEADER-SYNTHETIC",
        },
        HttpCase {
            failure: HttpFailure::Oversized,
            basic: false,
            marker: "HTTP-OVERSIZED-SECRET-PAD-SYNTHETIC",
        },
    ];
    for case in cases {
        run_http_failure(case, target_port).await;
    }
    finish_canary(target_port, stop_tx, canary, "HTTP upstream failure matrix").await;
}

#[derive(Clone, Copy, Debug)]
enum SocksFailure {
    GreetingVersion,
    GreetingTruncated,
    NoCommonMethod,
    UnofferedNoAuth,
    UnofferedUserPass,
    AuthVersion,
    AuthRejected,
    ReplyVersion,
    ReplyReserved,
    ReplyCode(u8),
    ReplyAddressType,
    ReplyTruncated,
    ReplyMalformedDomain,
}

impl SocksFailure {
    fn label(self) -> String {
        format!("{self:?}")
    }

    fn needs_credentials(self) -> bool {
        matches!(
            self,
            Self::UnofferedNoAuth | Self::AuthVersion | Self::AuthRejected
        )
    }

    fn credentials(self) -> Option<(&'static str, &'static str)> {
        self.needs_credentials().then_some((SOCKS_USER, SOCKS_PASS))
    }

    fn upstream_read_down(self) -> u64 {
        match self {
            Self::GreetingVersion
            | Self::NoCommonMethod
            | Self::UnofferedNoAuth
            | Self::UnofferedUserPass => 2,
            Self::GreetingTruncated => 1,
            Self::AuthVersion | Self::AuthRejected => 2 + 2,
            Self::ReplyVersion
            | Self::ReplyReserved
            | Self::ReplyCode(_)
            | Self::ReplyAddressType => 2 + 4,
            Self::ReplyTruncated => 2 + 4 + 2,
            Self::ReplyMalformedDomain => 2 + 4 + 1 + 2,
        }
    }
}

fn socks_expected_greeting(credentials: bool) -> &'static [u8] {
    if credentials {
        &[5, 1, 2]
    } else {
        &[5, 1, 0]
    }
}

fn socks_expected_auth() -> Vec<u8> {
    let user = SOCKS_USER.as_bytes();
    let pass = SOCKS_PASS.as_bytes();
    let mut auth = vec![1, u8::try_from(user.len()).unwrap()];
    auth.extend_from_slice(user);
    auth.push(u8::try_from(pass.len()).unwrap());
    auth.extend_from_slice(pass);
    auth
}

fn socks_expected_connect(target_port: u16) -> Vec<u8> {
    let host = b"localhost";
    let mut request = vec![5, 1, 0, 3, host.len() as u8];
    request.extend_from_slice(host);
    request.extend_from_slice(&target_port.to_be_bytes());
    request
}

async fn scripted_socks_failure(
    listener: TcpListener,
    case: SocksFailure,
    target_port: u16,
) -> Vec<u8> {
    let what = format!("SOCKS {}", case.label());
    let (mut upstream, _) = timeout(IO, listener.accept())
        .await
        .expect("SOCKS upstream accept safety")
        .expect("SOCKS upstream accept");
    let mut observed = Vec::new();
    let credentials = case.needs_credentials();
    read_frame(
        &mut upstream,
        socks_expected_greeting(credentials),
        &mut observed,
    )
    .await;
    let marker_tail = SOCKS_MARKER.as_bytes();
    match case {
        SocksFailure::GreetingVersion => {
            let mut reply = vec![4, 0];
            reply.extend_from_slice(marker_tail);
            write_bounded(&mut upstream, &reply, &what).await;
        }
        SocksFailure::GreetingTruncated => {
            write_bounded(&mut upstream, &[5], &what).await;
        }
        SocksFailure::NoCommonMethod => {
            let mut reply = vec![5, 0xff];
            reply.extend_from_slice(marker_tail);
            write_bounded(&mut upstream, &reply, &what).await;
        }
        SocksFailure::UnofferedNoAuth => {
            let mut reply = vec![5, 0];
            reply.extend_from_slice(marker_tail);
            write_bounded(&mut upstream, &reply, &what).await;
        }
        SocksFailure::UnofferedUserPass => {
            let mut reply = vec![5, 2];
            reply.extend_from_slice(marker_tail);
            write_bounded(&mut upstream, &reply, &what).await;
        }
        SocksFailure::AuthVersion | SocksFailure::AuthRejected => {
            write_bounded(&mut upstream, &[5, 2], &what).await;
            read_frame(&mut upstream, &socks_expected_auth(), &mut observed).await;
            let mut reply = if matches!(case, SocksFailure::AuthVersion) {
                vec![2, 0]
            } else {
                vec![1, 1]
            };
            reply.extend_from_slice(marker_tail);
            write_bounded(&mut upstream, &reply, &what).await;
        }
        _ => {
            write_bounded(&mut upstream, &[5, 0], &what).await;
            read_frame(
                &mut upstream,
                &socks_expected_connect(target_port),
                &mut observed,
            )
            .await;
            let mut reply = match case {
                SocksFailure::ReplyVersion => vec![4, 0, 0, 1, b'S', b'E', b'C', b'R', b'E', b'T'],
                SocksFailure::ReplyReserved => vec![5, 0, 1, 1, b'S', b'E', b'C', b'R', b'E', b'T'],
                SocksFailure::ReplyCode(code) => {
                    vec![5, code, 0, 1, b'S', b'E', b'C', b'R', b'E', b'T']
                }
                SocksFailure::ReplyAddressType => {
                    vec![5, 0, 0, 5, b'S', b'E', b'C', b'R', b'E', b'T']
                }
                SocksFailure::ReplyTruncated => vec![5, 0, 0, 1, 127, 0],
                SocksFailure::ReplyMalformedDomain => vec![5, 0, 0, 3, 2, b'x', b' '],
                _ => unreachable!(),
            };
            if !matches!(case, SocksFailure::ReplyTruncated) {
                reply.extend_from_slice(marker_tail);
            }
            write_bounded(&mut upstream, &reply, &what).await;
        }
    }
    timeout(IO, upstream.shutdown())
        .await
        .expect("SOCKS scripted shutdown safety")
        .expect("SOCKS scripted shutdown");
    expect_runtime_closed(&mut upstream, &what).await;
    observed
}

async fn run_socks_failure(case: SocksFailure, target_port: u16) {
    let what = format!("SOCKS {}", case.label());
    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_port = upstream_listener.local_addr().unwrap().port();
    let upstream_task = tokio::spawn(scripted_socks_failure(upstream_listener, case, target_port));
    let (engine, proxy_addr) = start_engine("socks5", upstream_port, case.credentials()).await;
    let inbound = inbound_connect_head(target_port);
    let inbound_len = inbound.len() as u64;
    let reply = failing_http_client(proxy_addr, &inbound).await;
    let observed = timeout(SAFETY, upstream_task)
        .await
        .expect("SOCKS upstream task safety")
        .expect("SOCKS upstream task join");
    assert_eq!(reply, FAILURE_REPLY, "fixed generic HTTP error only");
    let markers = [
        SOCKS_MARKER,
        INBOUND_SENTINEL,
        "Proxy-Authorization",
        "SECRET",
    ];
    assert_markers_absent(&reply, &engine, &markers, &what);
    let stats = wait_settled(&engine, &what).await;
    let down = case.upstream_read_down() + FAILURE_REPLY.len() as u64;
    assert_named_failure(stats, inbound_len + observed.len() as u64, down, &what);
    assert!(
        !format!("{stats:?}").contains(SOCKS_MARKER),
        "{what}: stats marker"
    );
    stop(&engine, &what).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn named_socks5_auth_method_and_reply_failures_are_terminal_sanitized_and_no_direct() {
    let (target_port, stop_tx, canary) = spawn_target_canary().await;
    let mut cases = vec![
        SocksFailure::GreetingVersion,
        SocksFailure::GreetingTruncated,
        SocksFailure::NoCommonMethod,
        SocksFailure::UnofferedNoAuth,
        SocksFailure::UnofferedUserPass,
        SocksFailure::AuthVersion,
        SocksFailure::AuthRejected,
        SocksFailure::ReplyVersion,
        SocksFailure::ReplyReserved,
        SocksFailure::ReplyAddressType,
        SocksFailure::ReplyTruncated,
        SocksFailure::ReplyMalformedDomain,
    ];
    cases.extend((1..=9).map(SocksFailure::ReplyCode));
    for case in cases {
        run_socks_failure(case, target_port).await;
    }
    finish_canary(
        target_port,
        stop_tx,
        canary,
        "SOCKS5 upstream failure matrix",
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn socks5_ingress_named_http_failure_replies_generic_socks_error_and_reaps() {
    let (target_port, stop_tx, canary) = spawn_target_canary().await;
    let what = "SOCKS5 ingress named HTTP 403";
    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_port = upstream_listener.local_addr().unwrap().port();
    let outer = format!(
        "CONNECT localhost:{target_port} HTTP/1.1\r\nHost: localhost:{target_port}\r\n\r\n"
    )
    .into_bytes();
    let upstream_outer = outer.clone();
    let head = format!(
        "HTTP/1.1 403 Forbidden\r\nX-Upstream-Marker: {SOCKS_MARKER}\r\nContent-Length: 21\r\nConnection: close\r\n\r\n"
    ).into_bytes();
    let head_len = head.len();
    let upstream_task = tokio::spawn(async move {
        let (mut upstream, _) = timeout(IO, upstream_listener.accept())
            .await
            .expect("upstream accept safety")
            .expect("upstream accept");
        let observed = read_head_exact(&mut upstream).await;
        assert_eq!(observed, upstream_outer, "outer named HTTP CONNECT exact");
        write_bounded(&mut upstream, &head, "scripted named HTTP 403").await;
        timeout(IO, upstream.shutdown())
            .await
            .expect("shutdown safety")
            .expect("shutdown");
        expect_runtime_closed(&mut upstream, what).await;
        observed
    });
    let (engine, proxy_addr) = start_engine("http", upstream_port, None).await;
    let inbound_greeting = [5u8, 1, 0];
    let mut inbound_request = vec![5, 1, 0, 3];
    inbound_request.push(b"localhost".len() as u8);
    inbound_request.extend_from_slice(b"localhost");
    inbound_request.extend_from_slice(&target_port.to_be_bytes());
    let inbound_up = (inbound_greeting.len() + inbound_request.len()) as u64;

    let mut client = timeout(IO, TcpStream::connect(proxy_addr))
        .await
        .expect("client connect safety")
        .expect("client connect");
    write_bounded(&mut client, &inbound_greeting, "SOCKS ingress greeting").await;
    let mut method_selection = [0u8; 2];
    timeout(IO, client.read_exact(&mut method_selection))
        .await
        .expect("method selection safety")
        .expect("method selection read");
    assert_eq!(method_selection, [5, 0]);
    write_bounded(&mut client, &inbound_request, "SOCKS ingress CONNECT").await;
    let mut failure = [0u8; 10];
    timeout(IO, client.read_exact(&mut failure))
        .await
        .expect("failure reply safety")
        .expect("failure reply read");
    assert_eq!(failure, [5, 1, 0, 1, 0, 0, 0, 0, 0, 0]);
    let mut extra = Vec::new();
    timeout(IO, client.read_to_end(&mut extra))
        .await
        .expect("client EOF safety")
        .expect("client EOF read");
    assert!(
        extra.is_empty(),
        "no HTTP or duplicate bytes after SOCKS failure: {extra:?}"
    );
    assert!(!failure.starts_with(&[5, 0]), "never a SOCKS success reply");
    assert!(!String::from_utf8_lossy(&failure).contains("HTTP"));

    let observed = timeout(SAFETY, upstream_task)
        .await
        .expect("upstream task safety")
        .expect("upstream task join");
    assert_eq!(observed, outer, "outer wire exact");
    assert_markers_absent(&failure, &engine, &[SOCKS_MARKER, INBOUND_SENTINEL], what);
    let stats = wait_settled(&engine, what).await;
    assert_named_failure(
        stats,
        inbound_up + outer.len() as u64,
        head_len as u64 + 10,
        what,
    );
    stop(&engine, what).await;
    finish_canary(target_port, stop_tx, canary, what).await;
}
