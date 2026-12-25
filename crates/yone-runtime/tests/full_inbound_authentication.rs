use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use tokio::time::timeout;
use yone_core::parse_config;
use yone_runtime::{FullEngine, FullStatsSnapshot};

const IO: Duration = Duration::from_secs(5);
const SAFETY: Duration = Duration::from_secs(15);
const AUTH: &str = "authentication:\n  - 'alice:s3cret'\n  - 'bob:pa:ss:word'";

fn source(authentication: &str, rules: &str) -> String {
    format!(
        "yone-profile: full-v2\nmode: rule\nmixed-port: 0\nbind-address: 127.0.0.1\nlog-level: info\n{authentication}\nrules:\n{rules}"
    )
}

async fn started_with_rules(authentication: &str, rules: &str) -> (FullEngine, SocketAddr) {
    let engine =
        FullEngine::new(parse_config(&source(authentication, rules)).expect("valid fixture"));
    let status = timeout(IO, engine.start())
        .await
        .expect("start timeout")
        .expect("start failed");
    assert_eq!(status.state, "running");
    let addr = status.mixed_address.expect("bound mixed address");
    (engine, addr.parse().expect("numeric listener address"))
}

async fn started(authentication: &str) -> (FullEngine, SocketAddr) {
    started_with_rules(authentication, "  - MATCH,DIRECT\n").await
}

async fn read_exact_timed(stream: &mut TcpStream, bytes: &mut [u8]) {
    timeout(IO, stream.read_exact(bytes))
        .await
        .expect("read timeout")
        .expect("unexpected EOF");
}

async fn read_head(stream: &mut TcpStream) -> Vec<u8> {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        assert!(head.len() < 32 * 1024, "oversized response head");
        let mut one = [0u8; 1];
        read_exact_timed(stream, &mut one).await;
        head.push(one[0]);
    }
    head
}

async fn read_to_end_timed(stream: &mut TcpStream) -> Vec<u8> {
    let mut out = Vec::new();
    timeout(IO, stream.read_to_end(&mut out))
        .await
        .expect("read_to_end timeout")
        .expect("read_to_end failed");
    out
}

async fn exchange(proxy: SocketAddr, request: &[u8]) -> Vec<u8> {
    let mut stream = timeout(IO, TcpStream::connect(proxy))
        .await
        .expect("connect timeout")
        .expect("connect failed");
    timeout(IO, stream.write_all(request))
        .await
        .expect("write timeout")
        .expect("write failed");
    read_to_end_timed(&mut stream).await
}

async fn wait_stats(
    engine: &FullEngine,
    label: &str,
    predicate: impl Fn(&FullStatsSnapshot) -> bool,
) -> FullStatsSnapshot {
    let deadline = tokio::time::Instant::now() + SAFETY;
    loop {
        let snapshot = engine.stats();
        if predicate(&snapshot) && snapshot.legacy.active == 0 {
            assert!(snapshot.is_conserved(), "{label}: unconserved {snapshot:?}");
            return snapshot;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "{label}: timeout {snapshot:?}"
        );
        tokio::time::sleep(Duration::from_millis(3)).await;
    }
}

fn basic(username: &str, password: &str) -> String {
    format!(
        "Basic {}",
        BASE64.encode(format!("{username}:{password}").as_bytes())
    )
}

fn assert_proxy_auth_required(response: &[u8], secrets: &[&str]) {
    let status = b"HTTP/1.1 407 Proxy Authentication Required\r\n";
    assert!(
        response.starts_with(status),
        "not a 407: {}",
        String::from_utf8_lossy(response)
    );
    let separator = response
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .expect("complete HTTP header terminator");
    let head = String::from_utf8_lossy(&response[..separator]).to_ascii_lowercase();
    assert!(
        response[separator..].starts_with(b"\r\n\r\n"),
        "missing header end"
    );
    assert_eq!(
        &response[separator + 4..],
        b"Yone: proxy authentication required\n",
        "fixed, credential-free challenge body"
    );
    assert!(head.contains("\r\nproxy-authenticate: basic realm=\"yone\"\r\n"));
    assert!(!head.contains("www-authenticate"));
    for secret in secrets {
        assert!(
            !String::from_utf8_lossy(response).contains(secret),
            "407 reply reflected sensitive bytes"
        );
    }
}

struct EchoServer {
    addr: SocketAddr,
    hits: Arc<AtomicUsize>,
    handle: JoinHandle<()>,
}

async fn spawn_echo() -> EchoServer {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("echo bind");
    let addr = listener.local_addr().expect("echo address");
    let hits = Arc::new(AtomicUsize::new(0));
    let counter = hits.clone();
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            counter.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                loop {
                    let Ok(Ok(n)) = timeout(SAFETY, stream.read(&mut buf)).await else {
                        break;
                    };
                    if n == 0 {
                        break;
                    }
                    if stream.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
                let _ = stream.shutdown().await;
            });
        }
    });
    EchoServer { addr, hits, handle }
}

struct OriginServer {
    addr: SocketAddr,
    seen: Arc<Mutex<Vec<Vec<u8>>>>,
    handle: JoinHandle<()>,
}

async fn spawn_origin() -> OriginServer {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("origin bind");
    let addr = listener.local_addr().expect("origin address");
    let seen = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
    let recorded = seen.clone();
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let recorded = recorded.clone();
            tokio::spawn(async move {
                let Ok(head) = timeout(SAFETY, read_head(&mut stream)).await else {
                    return;
                };
                let is_head = head.starts_with(b"HEAD ");
                recorded.lock().expect("origin log").push(head);
                let body: &[u8] = if is_head {
                    b""
                } else {
                    b"origin-response-body"
                };
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(response.as_bytes()).await;
                let _ = stream.write_all(body).await;
                let _ = stream.shutdown().await;
            });
        }
    });
    OriginServer { addr, seen, handle }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http_basic_rejects_unproven_connect_and_get_then_forwards_authorized_traffic_without_secrets(
) {
    let echo = spawn_echo().await;
    let origin = spawn_origin().await;
    let (engine, proxy) = started(AUTH).await;
    let alice_token = BASE64.encode("alice:s3cret");
    let secrets = ["alice", "s3cret", alice_token.as_str()];

    let connect = format!(
        "CONNECT {} HTTP/1.1\r\nHost: {}\r\n\r\n",
        echo.addr, echo.addr
    );
    let response = exchange(proxy, connect.as_bytes()).await;
    assert_proxy_auth_required(&response, &secrets);
    assert_eq!(echo.hits.load(Ordering::SeqCst), 0);
    let stats = wait_stats(&engine, "unauthenticated CONNECT", |s| s.legacy.failed == 1).await;
    assert_eq!((stats.legacy.direct, stats.legacy.proxied), (0, 0));

    let wrong = basic("alice", "wrong-password");
    let connect = format!(
        "CONNECT {} HTTP/1.1\r\nHost: {}\r\nProxy-Authorization: {wrong}\r\n\r\n",
        echo.addr, echo.addr
    );
    let response = exchange(proxy, connect.as_bytes()).await;
    assert_proxy_auth_required(&response, &secrets);
    assert_eq!(echo.hits.load(Ordering::SeqCst), 0);
    let _ = wait_stats(&engine, "wrong CONNECT password", |s| s.legacy.failed == 2).await;

    let get = format!(
        "GET http://{}/private?x=1 HTTP/1.1\r\nHost: {}\r\nX-Keep: visible\r\n\r\n",
        origin.addr, origin.addr
    );
    let response = exchange(proxy, get.as_bytes()).await;
    assert_proxy_auth_required(&response, &secrets);
    assert!(origin.seen.lock().expect("origin log").is_empty());
    let stats = wait_stats(&engine, "unauthenticated GET", |s| s.legacy.failed == 3).await;
    assert_eq!((stats.legacy.direct, stats.legacy.proxied), (0, 0));

    // Authentication is case-insensitive for the scheme and accepts RFC OWS
    // before the token. The selected header is consumed, never forwarded.
    let authorized_get = format!(
        "GET http://{}/secure?x=1 HTTP/1.1\r\nHost: ignored.invalid\r\nProxy-Authorization: bAsIc   {alice_token}\r\nX-Keep: visible\r\n\r\n",
        origin.addr
    );
    let response = exchange(proxy, authorized_get.as_bytes()).await;
    assert!(
        response.starts_with(b"HTTP/1.1 200 OK\r\n"),
        "unexpected origin response: {}",
        String::from_utf8_lossy(&response)
    );
    assert!(response.ends_with(b"origin-response-body"));
    let heads = origin.seen.lock().expect("origin log").clone();
    assert_eq!(heads.len(), 1);
    let head_text = String::from_utf8_lossy(&heads[0]).to_ascii_lowercase();
    assert!(
        head_text.starts_with("get /secure?x=1 http/1.1\r\n"),
        "unexpected origin request: {head_text}"
    );
    assert!(head_text.contains("\r\nx-keep: visible\r\n"));
    assert!(!head_text.contains("proxy-authorization"));
    assert!(
        !head_text.contains("proxied") && !head_text.contains(&alice_token.to_ascii_lowercase())
    );
    assert!(!head_text.contains("ignored.invalid"));
    let _ = wait_stats(&engine, "authorized GET", |s| s.legacy.direct == 1).await;

    let authorized_connect = format!(
        "CONNECT {} HTTP/1.1\r\nHost: {}\r\nProxy-Authorization: {}\r\n\r\n",
        echo.addr,
        echo.addr,
        basic("alice", "s3cret")
    );
    let mut tunnel = timeout(IO, TcpStream::connect(proxy))
        .await
        .expect("connect timeout")
        .expect("connect failed");
    timeout(IO, tunnel.write_all(authorized_connect.as_bytes()))
        .await
        .expect("write timeout")
        .expect("write failed");
    let response = read_head(&mut tunnel).await;
    assert!(
        response.starts_with(b"HTTP/1.1 200 Connection Established\r\n"),
        "CONNECT rejected: {}",
        String::from_utf8_lossy(&response)
    );
    let payload = b"authenticated-connect-payload";
    timeout(IO, tunnel.write_all(payload))
        .await
        .expect("write timeout")
        .expect("write failed");
    let mut echoed = vec![0u8; payload.len()];
    read_exact_timed(&mut tunnel, &mut echoed).await;
    assert_eq!(echoed, payload);
    let _ = tunnel.shutdown().await;
    drop(tunnel);
    let stats = wait_stats(&engine, "authorized CONNECT", |s| s.legacy.direct == 2).await;
    assert_eq!(stats.legacy.failed, 3);
    assert_eq!(stats.legacy.proxied, 0);
    assert_eq!(stats.legacy.rejected, 0);
    assert_eq!(echo.hits.load(Ordering::SeqCst), 1);
    assert_eq!(origin.seen.lock().expect("origin log").len(), 1);

    origin.handle.abort();
    echo.handle.abort();
    assert_eq!(
        timeout(IO, engine.stop())
            .await
            .expect("stop timeout")
            .state,
        "stopped"
    );
}

fn socks_request() -> Vec<u8> {
    vec![5, 1, 0]
}

async fn socks_greeting(proxy: SocketAddr, methods: &[u8]) -> (TcpStream, [u8; 2]) {
    let mut stream = timeout(IO, TcpStream::connect(proxy))
        .await
        .expect("connect timeout")
        .expect("connect failed");
    let mut greeting = vec![5, methods.len() as u8];
    greeting.extend_from_slice(methods);
    timeout(IO, stream.write_all(&greeting))
        .await
        .expect("write timeout")
        .expect("write failed");
    let mut reply = [0u8; 2];
    read_exact_timed(&mut stream, &mut reply).await;
    (stream, reply)
}

fn rfc1929(version: u8, username: &[u8], password: &[u8]) -> Vec<u8> {
    let mut message = vec![version, username.len() as u8];
    message.extend_from_slice(username);
    message.push(password.len() as u8);
    message.extend_from_slice(password);
    message
}

async fn socks_expect_rejected(mut stream: TcpStream, auth: &[u8], trailing: &[u8]) {
    let mut bytes = auth.to_vec();
    bytes.extend_from_slice(trailing);
    timeout(IO, stream.write_all(&bytes))
        .await
        .expect("write timeout")
        .expect("write failed");
    let mut reply = [0u8; 2];
    read_exact_timed(&mut stream, &mut reply).await;
    assert_eq!(reply, [1, 1], "RFC 1929 authentication failure status");
    // Pipelined bytes are deliberately left unread. Closing such a socket may
    // surface ECONNRESET rather than EOF, but never another protocol byte.
    let mut unexpected = [0u8; 1];
    match timeout(IO, stream.read(&mut unexpected))
        .await
        .expect("close timeout")
    {
        Ok(0) => {}
        Err(error) if error.kind() == std::io::ErrorKind::ConnectionReset => {}
        Ok(_) => panic!("rejected authentication emitted bytes beyond status 0x01"),
        Err(error) => panic!("unexpected close error: {error}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn socks5_requires_rfc1929_when_configured_and_rejects_before_parsing_requests() {
    let echo = spawn_echo().await;
    let (engine, proxy) = started(AUTH).await;

    let (_stream, reply) = socks_greeting(proxy, &[0]).await;
    assert_eq!(
        reply,
        [5, 0xff],
        "no-auth-only offer must be refused, not downgraded"
    );
    let stats = wait_stats(&engine, "no-auth-only greeting", |s| {
        s.legacy.unsupported == 1
    })
    .await;
    assert_eq!((stats.legacy.failed, stats.legacy.direct), (0, 0));
    assert_eq!(echo.hits.load(Ordering::SeqCst), 0);

    let (stream, reply) = socks_greeting(proxy, &[2]).await;
    assert_eq!(reply, [5, 2]);
    let pipelined_request = socks_addr("127.0.0.1", echo.addr.port());
    socks_expect_rejected(
        stream,
        &rfc1929(1, b"alice", b"wrong-password"),
        &pipelined_request,
    )
    .await;
    assert_eq!(echo.hits.load(Ordering::SeqCst), 0);
    let stats = wait_stats(&engine, "wrong password", |s| s.legacy.failed == 1).await;
    assert_eq!((stats.legacy.direct, stats.legacy.proxied), (0, 0));

    let (stream, reply) = socks_greeting(proxy, &[0, 2]).await;
    assert_eq!(
        reply,
        [5, 2],
        "offering no-auth first must still select required auth"
    );
    socks_expect_rejected(stream, &rfc1929(2, b"alice", b"s3cret"), &pipelined_request).await;
    let _ = wait_stats(&engine, "wrong auth version", |s| s.legacy.failed == 2).await;

    let (stream, reply) = socks_greeting(proxy, &[2]).await;
    assert_eq!(reply, [5, 2]);
    socks_expect_rejected(
        stream,
        &rfc1929(1, b"mallory", b"s3cret"),
        &pipelined_request,
    )
    .await;
    let _ = wait_stats(&engine, "unknown user", |s| s.legacy.failed == 3).await;

    let (stream, reply) = socks_greeting(proxy, &[2]).await;
    assert_eq!(reply, [5, 2]);
    socks_expect_rejected(stream, &[1, 0], &pipelined_request).await;
    let _ = wait_stats(&engine, "zero username length", |s| s.legacy.failed == 4).await;

    let (stream, reply) = socks_greeting(proxy, &[2]).await;
    assert_eq!(reply, [5, 2]);
    socks_expect_rejected(
        stream,
        &[1, 5, b'a', b'l', b'i', b'c', b'e', 0],
        &pipelined_request,
    )
    .await;
    let _ = wait_stats(&engine, "zero password length", |s| s.legacy.failed == 5).await;
    assert_eq!(
        echo.hits.load(Ordering::SeqCst),
        0,
        "rejected handshakes never dial"
    );

    // The password's embedded colons are opaque; only the configured pair
    // with method 0x02 selected succeeds and then reaches the TCP request.
    let (mut stream, reply) = socks_greeting(proxy, &[0, 2]).await;
    assert_eq!(reply, [5, 2]);
    let accepted = rfc1929(1, b"bob", b"pa:ss:word");
    timeout(IO, stream.write_all(&accepted))
        .await
        .expect("write timeout")
        .expect("write failed");
    let mut auth_reply = [0u8; 2];
    read_exact_timed(&mut stream, &mut auth_reply).await;
    assert_eq!(auth_reply, [1, 0]);
    timeout(IO, stream.write_all(&pipelined_request))
        .await
        .expect("write timeout")
        .expect("write failed");
    let mut reply = [0u8; 10];
    read_exact_timed(&mut stream, &mut reply).await;
    assert_eq!(reply, [5, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    let payload = b"rfc1929-authenticated-socks5-payload";
    timeout(IO, stream.write_all(payload))
        .await
        .expect("write timeout")
        .expect("write failed");
    let mut echoed = vec![0u8; payload.len()];
    read_exact_timed(&mut stream, &mut echoed).await;
    assert_eq!(echoed, payload);
    let _ = stream.shutdown().await;
    drop(stream);
    let stats = wait_stats(&engine, "authenticated SOCKS5", |s| s.legacy.direct == 1).await;
    assert_eq!(stats.legacy.failed, 5);
    assert_eq!(stats.legacy.unsupported, 1);
    assert_eq!((stats.legacy.proxied, stats.legacy.rejected), (0, 0));
    assert_eq!(echo.hits.load(Ordering::SeqCst), 1);
    echo.handle.abort();
    assert_eq!(
        timeout(IO, engine.stop())
            .await
            .expect("stop timeout")
            .state,
        "stopped"
    );
}

fn socks_addr(host: &str, port: u16) -> Vec<u8> {
    let mut msg = vec![5, 1, 0];
    let ip: Ipv4Addr = host.parse().expect("IPv4 fixture");
    msg.push(1);
    msg.extend_from_slice(&ip.octets());
    msg.extend_from_slice(&port.to_be_bytes());
    msg
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn omitted_or_null_authentication_keeps_both_inbound_protocols_open() {
    let echo = spawn_echo().await;
    for authentication in ["", "authentication: null"] {
        let (engine, proxy) = started(authentication).await;

        let mut stream = timeout(IO, TcpStream::connect(proxy))
            .await
            .expect("connect timeout")
            .expect("connect failed");
        timeout(IO, stream.write_all(&socks_request()))
            .await
            .expect("write timeout")
            .expect("write failed");
        let mut greeting = [0u8; 2];
        read_exact_timed(&mut stream, &mut greeting).await;
        assert_eq!(greeting, [5, 0]);
        timeout(
            IO,
            stream.write_all(&socks_addr("127.0.0.1", echo.addr.port())),
        )
        .await
        .expect("write timeout")
        .expect("write failed");
        let mut reply = [0u8; 10];
        read_exact_timed(&mut stream, &mut reply).await;
        assert_eq!(reply, [5, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
        let payload = b"open-socks-payload";
        timeout(IO, stream.write_all(payload))
            .await
            .expect("write timeout")
            .expect("write failed");
        let mut echoed = vec![0u8; payload.len()];
        read_exact_timed(&mut stream, &mut echoed).await;
        assert_eq!(echoed, payload);
        let _ = stream.shutdown().await;
        drop(stream);
        let _ = wait_stats(&engine, "open SOCKS5", |s| s.legacy.direct == 1).await;

        let connect = format!(
            "CONNECT {} HTTP/1.1\r\nHost: {}\r\n\r\n",
            echo.addr, echo.addr
        );
        let mut tunnel = timeout(IO, TcpStream::connect(proxy))
            .await
            .expect("connect timeout")
            .expect("connect failed");
        timeout(IO, tunnel.write_all(connect.as_bytes()))
            .await
            .expect("write timeout")
            .expect("write failed");
        let head = read_head(&mut tunnel).await;
        assert!(head.starts_with(b"HTTP/1.1 200 Connection Established\r\n"));
        let payload = b"open-connect-payload";
        timeout(IO, tunnel.write_all(payload))
            .await
            .expect("write timeout")
            .expect("write failed");
        let mut echoed = vec![0u8; payload.len()];
        read_exact_timed(&mut tunnel, &mut echoed).await;
        assert_eq!(echoed, payload);
        let _ = tunnel.shutdown().await;
        drop(tunnel);
        let stats = wait_stats(&engine, "open CONNECT", |s| s.legacy.direct == 2).await;
        assert_eq!((stats.legacy.failed, stats.legacy.unsupported), (0, 0));
        assert_eq!(
            timeout(IO, engine.stop())
                .await
                .expect("stop timeout")
                .state,
            "stopped"
        );
    }
    assert_eq!(echo.hits.load(Ordering::SeqCst), 4);
    echo.handle.abort();
}

const IDENTITY_AUTH: &str =
    "authentication:\n  - 'alice:s3cret'\n  - 'bob:pa:ss:word'\n  - 'carol:C0:lon:Pass'";
const IDENTITY_RULES: &str =
    "  - IN-USER,alice,DIRECT\n  - IN-USER,bob,REJECT\n  - IN-USER,carol,DIRECT\n  - MATCH,REJECT\n";

async fn begin_http_tunnel(
    proxy: SocketAddr,
    target: SocketAddr,
    authorization: Option<&str>,
) -> (TcpStream, Vec<u8>) {
    let header = authorization
        .map(|value| format!("Proxy-Authorization: {value}\r\n"))
        .unwrap_or_default();
    let request = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n{header}\r\n");
    let mut stream = timeout(IO, TcpStream::connect(proxy))
        .await
        .expect("connect timeout")
        .expect("connect failed");
    timeout(IO, stream.write_all(request.as_bytes()))
        .await
        .expect("write timeout")
        .expect("write failed");
    let head = read_head(&mut stream).await;
    (stream, head)
}

async fn assert_tunnel_echo(mut stream: TcpStream, payload: &[u8]) {
    timeout(IO, stream.write_all(payload))
        .await
        .expect("write timeout")
        .expect("write failed");
    let mut echoed = vec![0u8; payload.len()];
    read_exact_timed(&mut stream, &mut echoed).await;
    assert_eq!(echoed, payload);
    let _ = stream.shutdown().await;
    drop(stream);
}

async fn socks_authenticated_request(
    proxy: SocketAddr,
    target_port: u16,
    username: &str,
    password: &str,
) -> (TcpStream, [u8; 10]) {
    let (mut stream, greeting) = socks_greeting(proxy, &[0, 2]).await;
    assert_eq!(greeting, [5, 2], "configured mode selects RFC 1929");
    timeout(
        IO,
        stream.write_all(&rfc1929(1, username.as_bytes(), password.as_bytes())),
    )
    .await
    .expect("write timeout")
    .expect("write failed");
    let mut auth_reply = [0u8; 2];
    read_exact_timed(&mut stream, &mut auth_reply).await;
    assert_eq!(auth_reply, [1, 0], "verified RFC 1929 pair");
    timeout(IO, stream.write_all(&socks_addr("127.0.0.1", target_port)))
        .await
        .expect("write timeout")
        .expect("write failed");
    let mut reply = [0u8; 10];
    read_exact_timed(&mut stream, &mut reply).await;
    (stream, reply)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn verified_http_basic_identity_drives_in_user_for_connect_get_and_head() {
    let echo = spawn_echo().await;
    let origin = spawn_origin().await;
    let (engine, proxy) = started_with_rules(IDENTITY_AUTH, IDENTITY_RULES).await;

    // No MATCH fallback: only a successfully verified pair may supply IN-USER.
    // A wrong password naming alice must stop at 407, not inherit her DIRECT route.
    let wrong = basic("alice", "wrong-password");
    let (mut refused, head) = begin_http_tunnel(proxy, echo.addr, Some(&wrong)).await;
    let mut response = head;
    response.extend(read_to_end_timed(&mut refused).await);
    assert_proxy_auth_required(&response, &["s3cret", &wrong]);
    drop(refused);
    let stats = wait_stats(&engine, "wrong-password identity refusal", |s| {
        s.legacy.failed == 1
    })
    .await;
    assert_eq!(
        (
            stats.legacy.direct,
            stats.legacy.rejected,
            stats.legacy.unsupported
        ),
        (0, 0, 0)
    );
    assert_eq!(echo.hits.load(Ordering::SeqCst), 0);

    // alice is verified and her exact IN-USER fact selects DIRECT for CONNECT.
    let alice = basic("alice", "s3cret");
    let (tunnel, head) = begin_http_tunnel(proxy, echo.addr, Some(&alice)).await;
    assert!(
        head.starts_with(b"HTTP/1.1 200 Connection Established\r\n"),
        "verified alice CONNECT rejected: {}",
        String::from_utf8_lossy(&head)
    );
    assert_tunnel_echo(tunnel, b"alice-in-user-connect").await;
    let stats = wait_stats(&engine, "alice CONNECT", |s| s.legacy.direct == 1).await;
    assert_eq!((stats.legacy.failed, stats.legacy.rejected), (1, 0));

    // bob is authentic but his exact IN-USER fact selects REJECT, not alice's
    // route and not a generic unresolved-context failure.
    let bob = basic("bob", "pa:ss:word");
    let (tunnel, head) = begin_http_tunnel(proxy, echo.addr, Some(&bob)).await;
    assert!(
        head.starts_with(b"HTTP/1.1 403 Forbidden\r\n"),
        "verified bob CONNECT did not select explicit REJECT: {}",
        String::from_utf8_lossy(&head)
    );
    drop(tunnel);
    let stats = wait_stats(&engine, "bob CONNECT REJECT", |s| s.legacy.rejected == 1).await;
    assert_eq!((stats.legacy.direct, stats.legacy.unsupported), (1, 0));
    assert_eq!(echo.hits.load(Ordering::SeqCst), 1);

    // Plain GET takes the same verified identity into its separate route call.
    let request = format!(
        "GET http://{}/account-get HTTP/1.1\r\nHost: {}\r\nProxy-Authorization: {alice}\r\nX-Keep: yes\r\n\r\n",
        origin.addr, origin.addr
    );
    let response = exchange(proxy, request.as_bytes()).await;
    assert!(response.starts_with(b"HTTP/1.1 200 OK\r\n"));
    assert!(response.ends_with(b"origin-response-body"));
    let _ = wait_stats(&engine, "alice plain GET", |s| s.legacy.direct == 2).await;

    // HEAD uses the second plain-HTTP route site and must also resolve alice.
    let request = format!(
        "HEAD http://{}/account-head HTTP/1.1\r\nHost: {}\r\nProxy-Authorization: {alice}\r\nX-Keep: yes\r\n\r\n",
        origin.addr, origin.addr
    );
    let response = exchange(proxy, request.as_bytes()).await;
    assert!(
        response.starts_with(b"HTTP/1.1 200 OK\r\n"),
        "verified alice HEAD rejected: {}",
        String::from_utf8_lossy(&response)
    );
    assert!(
        response.ends_with(b"\r\n\r\n"),
        "HEAD must not carry a response body"
    );
    let _ = wait_stats(&engine, "alice plain HEAD", |s| s.legacy.direct == 3).await;

    // bob's verified identity is available to both plain methods as well, so
    // each reaches the explicit REJECT rule instead of failing as unknown.
    for method in ["GET", "HEAD"] {
        let request = format!(
            "{} http://{}/bob-blocked-{method} HTTP/1.1\r\nHost: {}\r\nProxy-Authorization: {bob}\r\n\r\n",
            method, origin.addr, origin.addr
        );
        let response = exchange(proxy, request.as_bytes()).await;
        assert!(
            response.starts_with(b"HTTP/1.1 403 Forbidden\r\n"),
            "verified bob plain {method} did not select explicit REJECT: {}",
            String::from_utf8_lossy(&response)
        );
    }
    let stats = wait_stats(&engine, "bob plain methods", |s| s.legacy.rejected == 3).await;
    assert_eq!(stats.legacy.failed, 1);
    assert_eq!(stats.legacy.unsupported, 0);
    assert_eq!((stats.legacy.direct, stats.legacy.proxied), (3, 0));
    assert_eq!(echo.hits.load(Ordering::SeqCst), 1);

    let seen = origin.seen.lock().expect("origin log").clone();
    assert_eq!(
        seen.len(),
        2,
        "only alice's plain GET and HEAD reach origin"
    );
    let get = String::from_utf8_lossy(&seen[0]).to_ascii_lowercase();
    let head = String::from_utf8_lossy(&seen[1]).to_ascii_lowercase();
    assert!(
        get.starts_with("get /account-get http/1.1\r\n"),
        "unexpected GET: {get}"
    );
    assert!(
        head.starts_with("head /account-head http/1.1\r\n"),
        "unexpected HEAD: {head}"
    );
    for forwarded in [&get, &head] {
        assert!(forwarded.contains("\r\nx-keep: yes\r\n"));
        assert!(!forwarded.contains("proxy-authorization"));
        assert!(!forwarded.contains("basic "));
        assert!(!forwarded.contains(&BASE64.encode("alice:s3cret").to_ascii_lowercase()));
        assert!(!forwarded.contains("alice"));
        assert!(!forwarded.contains("s3cret"));
    }

    origin.handle.abort();
    echo.handle.abort();
    assert_eq!(
        timeout(IO, engine.stop())
            .await
            .expect("stop timeout")
            .state,
        "stopped"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn verified_socks5_identity_drives_in_user_without_cross_session_pinning() {
    let echo = spawn_echo().await;
    let (engine, proxy) = started_with_rules(IDENTITY_AUTH, IDENTITY_RULES).await;

    // A failed RFC 1929 handshake cannot borrow alice's configured username.
    let (stream, greeting) = socks_greeting(proxy, &[0, 2]).await;
    assert_eq!(greeting, [5, 2]);
    socks_expect_rejected(
        stream,
        &rfc1929(1, b"alice", b"wrong-password"),
        &socks_addr("127.0.0.1", echo.addr.port()),
    )
    .await;
    let stats = wait_stats(&engine, "wrong-password SOCKS refusal", |s| {
        s.legacy.failed == 1
    })
    .await;
    assert_eq!(
        (
            stats.legacy.direct,
            stats.legacy.rejected,
            stats.legacy.unsupported
        ),
        (0, 0, 0)
    );
    assert_eq!(echo.hits.load(Ordering::SeqCst), 0);

    // First credential matches alice and is DIRECT.
    let (stream, reply) =
        socks_authenticated_request(proxy, echo.addr.port(), "alice", "s3cret").await;
    assert_eq!(reply, [5, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    assert_tunnel_echo(stream, b"alice-rfc1929-in-user").await;
    let stats = wait_stats(&engine, "SOCKS alice", |s| s.legacy.direct == 1).await;
    assert_eq!((stats.legacy.failed, stats.legacy.rejected), (1, 0));

    // A fresh connection as bob selects his REJECT rule (reply 0x02).
    let (stream, reply) =
        socks_authenticated_request(proxy, echo.addr.port(), "bob", "pa:ss:word").await;
    assert_eq!(reply, [5, 2, 0, 1, 0, 0, 0, 0, 0, 0]);
    drop(stream);
    let stats = wait_stats(&engine, "SOCKS bob", |s| s.legacy.rejected == 1).await;
    assert_eq!((stats.legacy.direct, stats.legacy.unsupported), (1, 0));
    assert_eq!(echo.hits.load(Ordering::SeqCst), 1);

    // carol is neither the first nor the last entry; her own matched pair is
    // returned, not whichever boolean OR or first pair matched earlier.
    let (stream, reply) =
        socks_authenticated_request(proxy, echo.addr.port(), "carol", "C0:lon:Pass").await;
    assert_eq!(reply, [5, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    assert_tunnel_echo(stream, b"carol-rfc1929-in-user").await;
    let stats = wait_stats(&engine, "SOCKS carol", |s| s.legacy.direct == 2).await;
    assert_eq!(stats.legacy.rejected, 1);

    // A new alice connection is DIRECT again: no username was pinned globally.
    let (stream, reply) =
        socks_authenticated_request(proxy, echo.addr.port(), "alice", "s3cret").await;
    assert_eq!(reply, [5, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    assert_tunnel_echo(stream, b"alice-second-connection").await;
    let stats = wait_stats(&engine, "SOCKS second alice", |s| s.legacy.direct == 3).await;
    assert_eq!(stats.legacy.failed, 1);
    assert_eq!(stats.legacy.rejected, 1);
    assert_eq!(stats.legacy.unsupported, 0);
    assert_eq!(stats.legacy.proxied, 0);
    assert_eq!(echo.hits.load(Ordering::SeqCst), 3);

    echo.handle.abort();
    assert_eq!(
        timeout(IO, engine.stop())
            .await
            .expect("stop timeout")
            .state,
        "stopped"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn open_mode_without_credentials_has_no_username_fact_and_in_user_stays_unavailable() {
    let echo = spawn_echo().await;
    for authentication in ["", "authentication: null"] {
        let (engine, proxy) = started_with_rules(
            authentication,
            "  - IN-USER,alice,DIRECT\n  - IN-USER,carol,DIRECT\n  - MATCH,REJECT\n",
        )
        .await;
        let (stream, head) = begin_http_tunnel(proxy, echo.addr, None).await;
        assert!(
            head.starts_with(b"HTTP/1.1 502 Bad Gateway\r\n"),
            "anonymous CONNECT must not guess a username: {}",
            String::from_utf8_lossy(&head)
        );
        drop(stream);
        let _ = wait_stats(&engine, "open HTTP IN-USER unavailable", |s| {
            s.legacy.unsupported == 1
        })
        .await;

        let (mut stream, reply) = socks_greeting(proxy, &[0]).await;
        assert_eq!(
            reply,
            [5, 0],
            "no configured credentials preserves open mode"
        );
        timeout(
            IO,
            stream.write_all(&socks_addr("127.0.0.1", echo.addr.port())),
        )
        .await
        .expect("write timeout")
        .expect("write failed");
        let mut request_reply = [0u8; 10];
        read_exact_timed(&mut stream, &mut request_reply).await;
        assert_eq!(
            request_reply,
            [5, 1, 0, 1, 0, 0, 0, 0, 0, 0],
            "no-auth SOCKS has no IN-USER fact"
        );
        drop(stream);
        let stats = wait_stats(&engine, "open SOCKS IN-USER unavailable", |s| {
            s.legacy.unsupported == 2
        })
        .await;
        assert_eq!(
            (
                stats.legacy.direct,
                stats.legacy.failed,
                stats.legacy.rejected
            ),
            (0, 0, 0)
        );
        assert_eq!(echo.hits.load(Ordering::SeqCst), 0);
        assert_eq!(
            timeout(IO, engine.stop())
                .await
                .expect("stop timeout")
                .state,
            "stopped"
        );
    }
    echo.handle.abort();
}

/// SOCKS5 has a verified username fact but never an HTTP method. A true
/// IN-USER sibling can still settle an OR; a NOT over the absent method must
/// fail closed instead of inventing "not POST" or falling through to DIRECT.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn socks5_has_no_http_method_fact_and_unknown_negation_fails_closed() {
    let echo = spawn_echo().await;
    let rules = "  - AND,((IN-USER,alice),(OR,((HTTP-METHOD,GET),(IN-USER,alice)))),DIRECT\n  - NOT,((HTTP-METHOD,POST)),DIRECT\n  - AND,((IN-USER,bob),(NOT,((HTTP-METHOD,CONNECT)))),DIRECT\n  - MATCH,REJECT\n";
    let (engine, proxy) = started_with_rules(IDENTITY_AUTH, rules).await;

    // alice is authenticated, and OR is already true from her username even
    // though HTTP-METHOD GET is unknown on this SOCKS5 connection.
    let (stream, reply) =
        socks_authenticated_request(proxy, echo.addr.port(), "alice", "s3cret").await;
    assert_eq!(reply, [5, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    assert_tunnel_echo(stream, b"socks-has-no-http-method").await;
    let stats = wait_stats(&engine, "SOCKS alice with unknown OR child", |s| {
        s.legacy.direct == 1
    })
    .await;
    assert_eq!((stats.legacy.rejected, stats.legacy.unsupported), (0, 0));

    // bob is authenticated too, but rule 2 negates the unavailable HTTP
    // method. It must not become a default DIRECT or fall through to rule 3.
    let (stream, reply) =
        socks_authenticated_request(proxy, echo.addr.port(), "bob", "pa:ss:word").await;
    assert_eq!(reply, [5, 1, 0, 1, 0, 0, 0, 0, 0, 0]);
    drop(stream);
    let stats = wait_stats(&engine, "SOCKS bob NOT HTTP-METHOD unavailable", |s| {
        s.legacy.unsupported == 1
    })
    .await;
    assert_eq!(
        (
            stats.legacy.direct,
            stats.legacy.rejected,
            stats.legacy.failed,
            stats.legacy.proxied
        ),
        (1, 0, 0, 0)
    );
    assert_eq!(stats.legacy.accepted, 2);
    assert_eq!(echo.hits.load(Ordering::SeqCst), 1);

    echo.handle.abort();
    assert_eq!(
        timeout(IO, engine.stop())
            .await
            .expect("stop timeout")
            .state,
        "stopped"
    );
}

/// Authenticated SOCKS5 sessions carry no HTTP method at all. PUT and PATCH
/// must each remain unknown: a known-true OR sibling may settle, while a
/// negation over an absent HTTP method must fail closed rather than guess false.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn socks5_has_no_write_method_fact_and_not_unknown_fails_closed() {
    let echo = spawn_echo().await;
    let rules = "  - OR,((IN-USER,carol),(HTTP-METHOD,PUT)),DIRECT\n  - AND,((IN-TYPE,socks5),(NOT,((HTTP-METHOD,PUT)))),DIRECT\n  - AND,((IN-USER,bob),(NOT,((HTTP-METHOD,PATCH)))),DIRECT\n  - AND,((IN-USER,dave),(NOT,((HTTP-METHOD,DELETE)))),DIRECT\n  - MATCH,REJECT\n";
    let authentication = format!("{IDENTITY_AUTH}\n  - 'dave:Delta:Pass'");
    let (engine, proxy) = started_with_rules(&authentication, rules).await;

    // carol is authenticated; IN-USER already settles this OR as true without
    // making the unknown HTTP-METHOD PUT true or false.
    let (stream, reply) =
        socks_authenticated_request(proxy, echo.addr.port(), "carol", "C0:lon:Pass").await;
    assert_eq!(reply, [5, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    assert_tunnel_echo(stream, b"socks-carol-known-true-or").await;
    let stats = wait_stats(&engine, "SOCKS carol true OR with unknown PUT", |s| {
        s.legacy.direct == 1
    })
    .await;
    assert_eq!((stats.legacy.rejected, stats.legacy.unsupported), (0, 0));

    // alice's username is verified, but the only rule that can admit her
    // requires NOT HTTP-METHOD PUT. Absent PUT must not become false (which
    // would make the negation true and dial DIRECT) or fall through to MATCH.
    let (stream, reply) =
        socks_authenticated_request(proxy, echo.addr.port(), "alice", "s3cret").await;
    assert_eq!(reply, [5, 1, 0, 1, 0, 0, 0, 0, 0, 0]);
    drop(stream);
    let stats = wait_stats(&engine, "SOCKS alice NOT PUT unavailable", |s| {
        s.legacy.unsupported == 1
    })
    .await;
    assert_eq!(
        (
            stats.legacy.direct,
            stats.legacy.rejected,
            stats.legacy.failed,
            stats.legacy.proxied
        ),
        (1, 0, 0, 0)
    );
    assert_eq!(stats.legacy.accepted, 2);
    assert_eq!(echo.hits.load(Ordering::SeqCst), 1);

    // bob's verified IN-USER makes the left conjunct true. The right conjunct
    // is NOT HTTP-METHOD PATCH, still unknown on SOCKS5; it must fail closed.
    let (stream, reply) =
        socks_authenticated_request(proxy, echo.addr.port(), "bob", "pa:ss:word").await;
    assert_eq!(reply, [5, 1, 0, 1, 0, 0, 0, 0, 0, 0]);
    drop(stream);
    let stats = wait_stats(&engine, "SOCKS bob NOT PATCH unavailable", |s| {
        s.legacy.unsupported == 2
    })
    .await;
    assert_eq!(
        (
            stats.legacy.direct,
            stats.legacy.rejected,
            stats.legacy.failed,
            stats.legacy.proxied
        ),
        (1, 0, 0, 0)
    );
    assert_eq!(stats.legacy.accepted, 3);
    assert_eq!(echo.hits.load(Ordering::SeqCst), 1);

    // dave is verified too. His only admitting rule requires NOT HTTP-METHOD
    // DELETE; the absent method stays unknown on SOCKS5 and fails closed.
    let (stream, reply) =
        socks_authenticated_request(proxy, echo.addr.port(), "dave", "Delta:Pass").await;
    assert_eq!(reply, [5, 1, 0, 1, 0, 0, 0, 0, 0, 0]);
    drop(stream);
    let stats = wait_stats(&engine, "SOCKS dave NOT DELETE unavailable", |s| {
        s.legacy.unsupported == 3
    })
    .await;
    assert_eq!(
        (
            stats.legacy.direct,
            stats.legacy.rejected,
            stats.legacy.failed,
            stats.legacy.proxied
        ),
        (1, 0, 0, 0)
    );
    assert_eq!(stats.legacy.accepted, 4);
    assert_eq!(echo.hits.load(Ordering::SeqCst), 1);

    echo.handle.abort();
    assert_eq!(
        timeout(IO, engine.stop())
            .await
            .expect("stop timeout")
            .state,
        "stopped"
    );
}
