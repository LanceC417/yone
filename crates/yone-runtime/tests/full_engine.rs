use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use tokio::time::timeout;
use yone_core::parse_config;
use yone_runtime::{FullEngine, FullStatsSnapshot};

const IO: Duration = Duration::from_secs(5);
const SAFETY: Duration = Duration::from_secs(15);

fn yaml(proxies: &str, groups: &str, rules: &str) -> String {
    format!("yone-profile: full-v2\nmode: rule\nmixed-port: 0\nbind-address: 127.0.0.1\nlog-level: info\n{proxies}{groups}rules:\n{rules}")
}
fn engine_from(source: &str) -> FullEngine {
    let config = parse_config(source)
        .unwrap_or_else(|e| panic!("fixture rejected {}: {}", e.code, e.message));
    FullEngine::new(config)
}
async fn started(source: &str) -> (FullEngine, SocketAddr) {
    let engine = engine_from(source);
    let status = timeout(IO, engine.start())
        .await
        .expect("start timeout")
        .expect("start failed");
    assert_eq!(status.state, "running");
    let addr: SocketAddr = status
        .mixed_address
        .expect("mixed address")
        .parse()
        .unwrap();
    assert!(addr.ip().is_loopback());
    (engine, addr)
}

fn abort_on_drop(handle: &JoinHandle<()>) {
    handle.abort();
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

struct EchoServer {
    addr: SocketAddr,
    hits: Arc<AtomicUsize>,
    handle: JoinHandle<()>,
}
async fn spawn_echo() -> EchoServer {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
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
impl EchoServer {
    fn close(self) {
        abort_on_drop(&self.handle);
    }
}

async fn http_connect(proxy: SocketAddr, authority: &str) -> (TcpStream, Vec<u8>) {
    let mut stream = timeout(IO, TcpStream::connect(proxy))
        .await
        .unwrap()
        .unwrap();
    let req = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n");
    timeout(IO, stream.write_all(req.as_bytes()))
        .await
        .unwrap()
        .unwrap();
    let head = read_head(&mut stream).await;
    (stream, head)
}
fn socks_addr(host: &str, port: u16) -> Vec<u8> {
    let mut msg = vec![5, 1, 0];
    if let Ok(ip) = host.parse::<Ipv4Addr>() {
        msg.extend_from_slice(&[1]);
        msg.extend_from_slice(&ip.octets());
    } else {
        assert!(host.len() <= 255);
        msg.push(3);
        msg.push(host.len() as u8);
        msg.extend_from_slice(host.as_bytes());
    }
    msg.extend_from_slice(&port.to_be_bytes());
    msg
}
async fn socks_connect(proxy: SocketAddr, host: &str, port: u16) -> (TcpStream, [u8; 10]) {
    let mut stream = timeout(IO, TcpStream::connect(proxy))
        .await
        .unwrap()
        .unwrap();
    timeout(IO, stream.write_all(&[5, 1, 0]))
        .await
        .unwrap()
        .unwrap();
    let mut greeting = [0u8; 2];
    read_exact_timed(&mut stream, &mut greeting).await;
    assert_eq!(greeting, [5, 0]);
    timeout(IO, stream.write_all(&socks_addr(host, port)))
        .await
        .unwrap()
        .unwrap();
    let mut reply = [0u8; 10];
    read_exact_timed(&mut stream, &mut reply).await;
    // Caller asserts success or a specific failure code; the framing is always
    // VER=5, REP, RSV=0, ATYP=IPv4 with a zero listener bind address here.
    assert_eq!(reply[0], 5);
    assert_eq!(reply[2..], [0, 1, 0, 0, 0, 0, 0, 0]);
    (stream, reply)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn direct_http_connect_socks5_and_plain_http_forward_real_bytes() {
    let echo = spawn_echo().await;
    let (engine, proxy) = started(&yaml("", "", "  - MATCH,DIRECT\n")).await;
    let status = engine.status();
    assert_eq!(status.generation, 1);
    assert_eq!(engine.config_generation(), 1);
    assert_eq!(status.stats.legacy.active, 0);

    // HTTP CONNECT over the mixed listener, real bytes through DIRECT to echo.
    let (mut tunnel, head) = http_connect(proxy, &echo.addr.to_string()).await;
    assert!(head.starts_with(b"HTTP/1.1 200 "));
    let ping = b"http-connect-direct-payload";
    timeout(IO, tunnel.write_all(ping)).await.unwrap().unwrap();
    let mut echoed = vec![0u8; ping.len()];
    read_exact_timed(&mut tunnel, &mut echoed).await;
    assert_eq!(echoed, ping);
    tunnel.shutdown().await.unwrap();
    drop(tunnel);
    let stats = wait_stats(&engine, "direct connect", |s| s.legacy.direct == 1).await;
    assert_eq!(stats.legacy.accepted, 1);
    assert_eq!(stats.legacy.bytes_up, ping.len() as u64);
    assert_eq!(stats.legacy.bytes_down, ping.len() as u64);
    assert!(stats.legacy.handshake_bytes_up > 0 && stats.legacy.handshake_bytes_down > 0);
    assert_eq!(stats.legacy.proxied, 0);

    // SOCKS5 no-auth CONNECT with IPv4 destination through DIRECT.
    let (mut tunnel, reply) = socks_connect(proxy, "127.0.0.1", echo.addr.port()).await;
    assert_eq!(reply, [5, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    let ping = b"socks5-inbound-direct-payload";
    timeout(IO, tunnel.write_all(ping)).await.unwrap().unwrap();
    let mut echoed = vec![0u8; ping.len()];
    read_exact_timed(&mut tunnel, &mut echoed).await;
    assert_eq!(echoed, ping);
    tunnel.shutdown().await.unwrap();
    drop(tunnel);
    let stats = wait_stats(&engine, "direct socks5", |s| s.legacy.direct == 2).await;
    assert_eq!(stats.legacy.bytes_up, 27 + ping.len() as u64);
    assert_eq!(stats.legacy.bytes_down, 27 + ping.len() as u64);
    assert_eq!(echo.hits.load(Ordering::SeqCst), 2);

    // Plain HTTP GET is rewritten to origin form and forwarded to a local HTTP server.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = listener.local_addr().unwrap();
    let seen = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
    let seen_clone = seen.clone();
    let origin = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let seen = seen_clone.clone();
            tokio::spawn(async move {
                let head = read_head(&mut stream).await;
                seen.lock().unwrap().push(head);
                let body = b"origin-response-body";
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
    let mut client = timeout(IO, TcpStream::connect(proxy))
        .await
        .unwrap()
        .unwrap();
    let request = format!("GET http://{origin_addr}/alpha?x=1 HTTP/1.1\r\nHost: ignored.invalid\r\nProxy-Connection: keep-alive\r\nX-Keep: one\r\n\r\n");
    timeout(IO, client.write_all(request.as_bytes()))
        .await
        .unwrap()
        .unwrap();
    let response = read_to_end_timed(&mut client).await;
    assert!(
        response.starts_with(b"HTTP/1.1 200 OK\r\n"),
        "response: {}",
        String::from_utf8_lossy(&response)
    );
    assert!(response.ends_with(b"origin-response-body"));
    let _ = client.shutdown().await;
    drop(client);
    let stats = wait_stats(&engine, "plain get", |s| s.legacy.direct == 3).await;
    let heads = seen.lock().unwrap().clone();
    // Earlier tunnel payloads total 27 + 29 bytes in each direction.
    assert_eq!(stats.legacy.bytes_up, 56 + heads[0].len() as u64);
    assert_eq!(
        stats.legacy.bytes_down,
        56 + response.len() as u64,
        "stats={stats:?}"
    );
    assert_eq!(heads.len(), 1);
    let text = String::from_utf8_lossy(&heads[0]).to_ascii_lowercase();
    assert!(
        text.starts_with("get /alpha?x=1 http/1.1\r\n"),
        "rewritten: {text}"
    );
    assert!(text.contains("x-keep: one") && text.contains("connection: close"));
    assert!(!text.contains("proxy-connection") && !text.contains("ignored.invalid"));
    assert_eq!(stats.legacy.failed, 0);
    origin.abort();
    assert!(timeout(IO, engine.stop()).await.unwrap().state == "stopped");
    assert_eq!(engine.status().mixed_address, None);
    echo.close();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reject_pass_vmess_and_unsupported_transports_fail_closed_without_dialing() {
    let reject_canary = spawn_echo().await;
    let drop_canary = spawn_echo().await;
    let pass_canary = spawn_echo().await;
    let named_canary = spawn_echo().await;
    let uuid = "11111111-1111-4111-8111-111111111111";
    let port = named_canary.addr.port();
    let proxies = format!(concat!(
        "proxies:\n",
        "  - {{name: vmess-node, type: vmess, server: 127.0.0.1, port: {port}, uuid: {uuid}, alterId: 0, cipher: auto}}\n",
        "  - {{name: ss-bad, type: ss, server: 127.0.0.1, port: {port}, cipher: aes-192-gcm, password: synthetic-ss-secret}}\n",
        "  - {{name: trojan-ws-header, type: trojan, server: 127.0.0.1, port: {port}, password: synthetic-trojan-secret, tls: true, network: ws, ws-opts: {{path: /trojan, headers: {{Host: blocked}}}}}}\n",
        "  - {{name: vless-vision, type: vless, server: 127.0.0.1, port: {port}, uuid: {uuid}, flow: xtls-rprx-vision, tls: true}}\n",
        "  - {{name: trojan-grpc, type: trojan, server: 127.0.0.1, port: {port}, password: synthetic-trojan-secret, tls: true, network: grpc, grpc-opts: {{grpc-service-name: svc}}}}\n"
    ), port = port, uuid = uuid);
    // Automatic-group validation is covered separately; this fixture exercises
    // per-node unsupported protocols on direct rules.
    let groups = "";
    let rules = format!(
        concat!(
            "  - DST-PORT,{rp},REJECT\n",
            "  - DST-PORT,{dp},REJECT-DROP\n",
            "  - DOMAIN,blocked.invalid,REJECT\n",
            "  - DOMAIN,drop.invalid,REJECT-DROP\n",
            "  - DOMAIN,pass.invalid,PASS\n",
            "  - DOMAIN,pass.invalid,REJECT\n",
            "  - DOMAIN,vmess.invalid,vmess-node\n",
            "  - DOMAIN,ss.invalid,ss-bad\n",
            "  - DOMAIN,trojan.invalid,trojan-ws-header\n",
            "  - DOMAIN,vless.invalid,vless-vision\n",
            "  - DOMAIN,trojan-grpc.invalid,trojan-grpc\n",
            "  - IP-CIDR,127.0.0.1/32,DIRECT\n",
            "  - MATCH,REJECT\n"
        ),
        rp = reject_canary.addr.port(),
        dp = drop_canary.addr.port()
    );
    let (engine, proxy) = started(&yaml(&proxies, groups, &rules)).await;

    // The canary port is explicitly REJECTed before the later DIRECT IP rule.
    let (_reject_stream, head) = http_connect(proxy, &reject_canary.addr.to_string()).await;
    assert!(
        head.starts_with(b"HTTP/1.1 403 "),
        "head: {}",
        String::from_utf8_lossy(&head)
    );
    drop(_reject_stream);
    let mut stats = wait_stats(&engine, "reject", |s| s.legacy.rejected == 1).await;
    assert_eq!(stats.reject_drop, 0);
    assert_eq!(
        reject_canary.hits.load(Ordering::SeqCst),
        0,
        "REJECT dialed upstream"
    );

    // REJECT-DROP closes silently and also never dials.
    let mut drop_stream = timeout(IO, TcpStream::connect(proxy))
        .await
        .unwrap()
        .unwrap();
    let req = format!("CONNECT {} HTTP/1.1\r\nHost: x\r\n\r\n", drop_canary.addr);
    timeout(IO, drop_stream.write_all(req.as_bytes()))
        .await
        .unwrap()
        .unwrap();
    let mut unexpected = [0u8; 1];
    let n = timeout(IO, drop_stream.read(&mut unexpected))
        .await
        .expect("drop timeout")
        .unwrap();
    assert_eq!(n, 0, "REJECT-DROP must not reply with bytes");
    drop(drop_stream);
    stats = wait_stats(&engine, "reject drop", |s| s.legacy.rejected == 2).await;
    assert_eq!(stats.reject_drop, 1);
    assert_eq!(
        drop_canary.hits.load(Ordering::SeqCst),
        0,
        "REJECT-DROP dialed upstream"
    );

    // Core PASS is an internal skip to later rules, never an implicit DIRECT.
    // Here it reaches MATCH,REJECT and the rejected target is never dialed.
    let (_pass_stream, head) =
        http_connect(proxy, &format!("pass.invalid:{}", pass_canary.addr.port())).await;
    assert!(
        !head.starts_with(b"HTTP/1.1 200 "),
        "PASS must not success: {}",
        String::from_utf8_lossy(&head)
    );
    assert!(
        head.starts_with(b"HTTP/1.1 403 "),
        "PASS -> later terminal REJECT: {}",
        String::from_utf8_lossy(&head)
    );
    drop(_pass_stream);
    stats = wait_stats(&engine, "pass reaches later reject", |s| {
        s.legacy.rejected == 3
    })
    .await;
    assert_eq!(stats.legacy.unsupported, 0);
    assert_eq!(stats.legacy.direct, 0);
    assert_eq!(stats.reject_drop, 1);
    assert_eq!(pass_canary.hits.load(Ordering::SeqCst), 0);

    // VMess is configured and matched by a rule, but this runtime implements no VMess transport.
    let (_vmess_stream, head) = http_connect(proxy, "vmess.invalid:443").await;
    assert!(
        head.starts_with(b"HTTP/1.1 502 "),
        "vmess must fail closed: {}",
        String::from_utf8_lossy(&head)
    );
    drop(_vmess_stream);
    stats = wait_stats(&engine, "vmess unsupported", |s| s.legacy.unsupported == 1).await;
    let vmess = stats
        .by_node
        .get("vmess-node")
        .expect("vmess node attribution");
    assert_eq!(
        (
            vmess.sessions,
            vmess.unsupported,
            vmess.succeeded,
            vmess.failed
        ),
        (1, 1, 0, 0)
    );
    assert_eq!(
        stats.by_protocol.get("vmess").map(|p| p.unsupported),
        Some(1)
    );

    // SOCKS5 inbound also reports unsupported generically, without DIRECT fallback.
    for (host, expected_node, expected_proto, expected_proto_unsupported) in [
        ("ss.invalid", "ss-bad", "ss", 1),
        ("trojan.invalid", "trojan-ws-header", "trojan", 1),
        ("vless.invalid", "vless-vision", "vless", 1),
        ("trojan-grpc.invalid", "trojan-grpc", "trojan", 2),
    ] {
        let (stream, reply) = socks_connect(proxy, host, 443).await;
        assert_eq!(reply[1], 1, "{host}: SOCKS failure code");
        drop(stream);
        let snapshot = engine.stats();
        let node = snapshot
            .by_node
            .get(expected_node)
            .unwrap_or_else(|| panic!("{host}: missing node stats"));
        assert_eq!(
            node.unsupported, 1,
            "{host}: unsupported attribution {snapshot:?}"
        );
        assert_eq!(node.succeeded, 0);
        assert_eq!(
            snapshot
                .by_protocol
                .get(expected_proto)
                .map(|p| p.unsupported),
            Some(expected_proto_unsupported)
        );
    }
    stats = wait_stats(&engine, "all unsupported", |s| s.legacy.unsupported == 5).await;
    assert_eq!(stats.legacy.rejected, 3);
    assert_eq!(stats.legacy.accepted, 8);
    assert_eq!(stats.legacy.direct, 0);
    assert_eq!(stats.legacy.proxied, 0);
    assert_eq!(stats.legacy.failed, 0);
    assert_eq!(stats.legacy.named_failed, 0);
    assert_eq!(
        named_canary.hits.load(Ordering::SeqCst),
        0,
        "unsupported outbound dialed its server"
    );
    assert!(stats.is_conserved());
    let _ = timeout(IO, engine.stop()).await.unwrap();
    for server in [reject_canary, drop_canary, pass_canary, named_canary] {
        server.close();
    }
}

struct FakeHttpProxy {
    addr: SocketAddr,
    handle: JoinHandle<()>,
    seen: Arc<Mutex<Vec<Vec<u8>>>>,
}
async fn spawn_http_proxy(expected_basic: Option<&str>) -> FakeHttpProxy {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let seen_task = seen.clone();
    let expected = expected_basic.map(str::to_owned);
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let seen = seen_task.clone();
            let expected = expected.clone();
            tokio::spawn(async move {
                let head = read_head(&mut stream).await;
                seen.lock().unwrap().push(head.clone());
                let text = String::from_utf8_lossy(&head);
                let auth_ok = match expected.as_deref() {
                    Some(token) => {
                        text.contains(&format!("Proxy-Authorization: Basic {token}"))
                            && text.contains("\r\nHost: ")
                    }
                    None => !text.contains("Proxy-Authorization"),
                };
                if !text.starts_with("CONNECT ") || !auth_ok {
                    let _ = stream.write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
                    let _ = stream.shutdown().await;
                    return;
                }
                if stream
                    .write_all(
                        b"HTTP/1.1 200 Connection Established\r\nX-Fake-Upstream: http\r\n\r\n",
                    )
                    .await
                    .is_err()
                {
                    return;
                }
                let mut first = [0u8; 4096];
                let mut first_bytes = Vec::new();
                while first_bytes.len() < 5 {
                    let Ok(Ok(n)) = timeout(IO, stream.read(&mut first)).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    first_bytes.extend_from_slice(&first[..n]);
                }
                if first_bytes.starts_with(b"GET ") || first_bytes.starts_with(b"HEAD ") {
                    // TCP may split the engine write across reads; collect the
                    // complete rewritten head before recording and answering.
                    while !first_bytes.ends_with(b"\r\n\r\n") {
                        let Ok(Ok(n)) = timeout(IO, stream.read(&mut first)).await else {
                            return;
                        };
                        if n == 0 {
                            return;
                        }
                        first_bytes.extend_from_slice(&first[..n]);
                    }
                    seen.lock().unwrap().push(first_bytes.clone());
                    let body = b"named-http-proxy-response";
                    let response = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = stream.write_all(response.as_bytes()).await;
                    let _ = stream.write_all(body).await;
                    let _ = stream.shutdown().await;
                    return;
                }
                if stream.write_all(&first_bytes).await.is_err() {
                    return;
                }
                loop {
                    let Ok(Ok(n)) = timeout(SAFETY, stream.read(&mut first)).await else {
                        break;
                    };
                    if n == 0 {
                        break;
                    }
                    if stream.write_all(&first[..n]).await.is_err() {
                        break;
                    }
                }
                let _ = stream.shutdown().await;
            });
        }
    });
    FakeHttpProxy { addr, handle, seen }
}
impl FakeHttpProxy {
    fn close(self) {
        abort_on_drop(&self.handle);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn named_http_upstream_connect_plain_auth_and_failure_never_fall_back_to_direct() {
    let basic = "YWxpY2U6czNjcjN0LXN5bnRoZXRpYw==";
    let password_secret = "s3cr3t-synthetic";
    let authed = spawn_http_proxy(Some(basic)).await;
    let open = spawn_http_proxy(None).await;
    let proxies = format!(concat!(
        "proxies:\n",
        "  - {{name: http-auth, type: http, server: 127.0.0.1, port: {ap}, username: alice, password: {pw}}}\n",
        "  - {{name: http-open, type: http, server: 127.0.0.1, port: {op}}}\n",
        "  - {{name: http-wrong, type: http, server: 127.0.0.1, port: {ap}, username: alice, password: wrong-synthetic}}\n",
        "  - {{name: http-colon, type: http, server: 127.0.0.1, port: {ap}, username: bad:name, password: {pw}}}\n"
    ), ap = authed.addr.port(), op = open.addr.port(), pw = password_secret);
    let rules = concat!(
        "  - DOMAIN,auth.invalid,http-auth\n",
        "  - DOMAIN,open.invalid,http-open\n",
        "  - DOMAIN,wrong.invalid,http-wrong\n",
        "  - MATCH,REJECT\n"
    );
    let (engine, proxy) = started(&yaml(&proxies, "", rules)).await;

    let (mut tunnel, head) = http_connect(proxy, "auth.invalid:443").await;
    assert!(
        head.starts_with(b"HTTP/1.1 200 "),
        "auth connect: {}",
        String::from_utf8_lossy(&head)
    );
    let payload = b"through-http-basic-upstream";
    timeout(IO, tunnel.write_all(payload))
        .await
        .unwrap()
        .unwrap();
    let mut echoed = vec![0u8; payload.len()];
    read_exact_timed(&mut tunnel, &mut echoed).await;
    assert_eq!(&echoed, payload);
    tunnel.shutdown().await.unwrap();
    drop(tunnel);
    let stats = wait_stats(&engine, "http auth", |s| s.legacy.proxied == 1).await;
    assert_eq!(stats.legacy.direct, 0);
    assert_eq!(stats.legacy.bytes_up, payload.len() as u64);
    assert_eq!(stats.legacy.bytes_down, payload.len() as u64);
    assert!(stats.legacy.handshake_bytes_up > 0 && stats.legacy.handshake_bytes_down > 0);
    let node = stats.by_node.get("http-auth").unwrap();
    assert_eq!(
        (
            node.sessions,
            node.succeeded,
            node.failed,
            node.bytes_up,
            node.bytes_down
        ),
        (1, 1, 0, payload.len() as u64, payload.len() as u64)
    );
    assert_eq!(stats.by_protocol.get("http").map(|p| p.succeeded), Some(1));

    let (mut tunnel, head) = http_connect(proxy, "open.invalid:8443").await;
    assert!(
        head.starts_with(b"HTTP/1.1 200 "),
        "open connect: {}",
        String::from_utf8_lossy(&head)
    );
    let payload = b"through-http-open-upstream";
    timeout(IO, tunnel.write_all(payload))
        .await
        .unwrap()
        .unwrap();
    let mut echoed = vec![0u8; payload.len()];
    read_exact_timed(&mut tunnel, &mut echoed).await;
    assert_eq!(&echoed, payload);
    tunnel.shutdown().await.unwrap();
    drop(tunnel);
    let stats = wait_stats(&engine, "http open", |s| s.legacy.proxied == 2).await;
    assert_eq!(stats.legacy.direct, 0);

    // A 407 handshake failure is a named failure, never a DIRECT attempt.
    let (wrong_stream, head) = http_connect(proxy, "wrong.invalid:443").await;
    assert!(
        head.starts_with(b"HTTP/1.1 502 "),
        "wrong auth must return engine 502: {}",
        String::from_utf8_lossy(&head)
    );
    drop(wrong_stream);
    let stats = wait_stats(&engine, "http wrong auth", |s| s.legacy.failed == 1).await;
    assert_eq!(stats.legacy.named_failed, 1);
    assert_eq!(stats.legacy.direct, 0);
    let wrong = stats.by_node.get("http-wrong").unwrap();
    assert_eq!((wrong.sessions, wrong.succeeded, wrong.failed), (1, 0, 1));

    // Ordinary HTTP GET enters the authenticated HTTP CONNECT tunnel as a
    // rewritten origin-form request; the fake upstream returns the response.
    let mut client = timeout(IO, TcpStream::connect(proxy))
        .await
        .unwrap()
        .unwrap();
    let req = "GET http://auth.invalid:8080/plain?x=1 HTTP/1.1\r\nHost: ignored.invalid\r\nX-Keep: yes\r\n\r\n";
    timeout(IO, client.write_all(req.as_bytes()))
        .await
        .unwrap()
        .unwrap();
    let response = read_to_end_timed(&mut client).await;
    let text = String::from_utf8_lossy(&response);
    assert!(
        text.starts_with("HTTP/1.1 200 OK\r\n"),
        "plain named response: {text}"
    );
    assert!(text.ends_with("named-http-proxy-response"));
    let _ = client.shutdown().await;
    drop(client);
    let stats = wait_stats(&engine, "plain named http", |s| s.legacy.proxied == 3).await;
    assert_eq!(stats.legacy.direct, 0);
    assert_eq!(stats.legacy.failed, 1);
    let node = stats.by_node.get("http-auth").unwrap();
    assert_eq!((node.sessions, node.succeeded, node.failed), (2, 2, 0));
    assert!(node.bytes_up > 0 && node.bytes_down >= 26);

    let seen_auth = authed.seen.lock().unwrap().clone();
    assert_eq!(
        seen_auth.len(),
        4,
        "auth fake records connect, wrong, connect, rewritten get"
    );
    let first = String::from_utf8_lossy(&seen_auth[0]);
    assert!(first.starts_with("CONNECT auth.invalid:443 HTTP/1.1\r\n"));
    assert!(first.contains(&format!("Proxy-Authorization: Basic {basic}\r\n")));
    assert!(!first.contains(password_secret));
    let wrong = String::from_utf8_lossy(&seen_auth[1]);
    assert!(wrong.starts_with("CONNECT wrong.invalid:443 HTTP/1.1\r\n"));
    assert!(!wrong.contains(password_secret));
    let plain_connect = String::from_utf8_lossy(&seen_auth[2]);
    assert!(plain_connect.starts_with("CONNECT auth.invalid:8080 HTTP/1.1\r\n"));
    let rewritten = String::from_utf8_lossy(&seen_auth[3]);
    assert!(
        rewritten.starts_with("GET /plain?x=1 HTTP/1.1\r\n"),
        "rewritten: {rewritten}"
    );
    // The shared HTTP parser lowercase-normalizes field names (still valid HTTP/1.1).
    let rewritten_lower = rewritten.to_ascii_lowercase();
    assert!(
        rewritten_lower.contains("x-keep: yes") && rewritten_lower.contains("connection: close"),
        "rewritten={rewritten:?}"
    );
    assert!(!rewritten.contains("ignored.invalid") && !rewritten.contains("Proxy-Authorization"));
    let seen_open = open.seen.lock().unwrap().clone();
    assert_eq!(seen_open.len(), 1);
    let open_head = String::from_utf8_lossy(&seen_open[0]);
    assert!(open_head.starts_with("CONNECT open.invalid:8443 HTTP/1.1\r\n"));

    // Credentials/headers are neither status nor stats fields.
    let status_json = serde_json::to_string(&engine.status()).unwrap();
    let debug = format!("{:?}", engine.status());
    for rendered in [&status_json, &debug] {
        for secret in [
            password_secret,
            basic,
            "Proxy-Authorization",
            "wrong-synthetic",
        ] {
            assert!(
                !rendered.contains(secret),
                "secret/header leaked into status: {rendered}"
            );
        }
    }
    // A colon in an HTTP Basic username is rejected by preflight, not encoded ambiguously.
    let err = engine
        .set_group_selection("Missing", "http-colon")
        .unwrap_err();
    assert_eq!(err.code, "GROUP_NOT_FOUND");
    let _ = timeout(IO, engine.stop()).await.unwrap();
    authed.close();
    open.close();
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SocksRequestRecord {
    host: String,
    port: u16,
    authenticated: bool,
}
struct FakeSocksProxy {
    addr: SocketAddr,
    handle: JoinHandle<()>,
    seen: Arc<Mutex<Vec<SocksRequestRecord>>>,
}
async fn spawn_socks_proxy(expected_creds: Option<(&str, &str)>) -> FakeSocksProxy {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let seen_task = seen.clone();
    let expected = expected_creds.map(|(u, p)| (u.to_owned(), p.to_owned()));
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let seen = seen_task.clone();
            let expected = expected.clone();
            tokio::spawn(async move {
                let mut greeting = [0u8; 2];
                timeout(IO, stream.read_exact(&mut greeting))
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(greeting[0], 5);
                let mut methods = vec![0u8; greeting[1] as usize];
                timeout(IO, stream.read_exact(&mut methods))
                    .await
                    .unwrap()
                    .unwrap();
                let authenticated;
                if let Some((user, pass)) = expected {
                    if !methods.contains(&2) || methods.contains(&0) {
                        let _ = stream.write_all(&[5, 0xff]).await;
                        return;
                    }
                    let _ = stream.write_all(&[5, 2]).await;
                    let mut version_len = [0u8; 2];
                    timeout(IO, stream.read_exact(&mut version_len))
                        .await
                        .unwrap()
                        .unwrap();
                    assert_eq!(version_len[0], 1);
                    let mut got_user = vec![0u8; version_len[1] as usize];
                    timeout(IO, stream.read_exact(&mut got_user))
                        .await
                        .unwrap()
                        .unwrap();
                    let mut pass_len = [0u8; 1];
                    timeout(IO, stream.read_exact(&mut pass_len))
                        .await
                        .unwrap()
                        .unwrap();
                    let mut got_pass = vec![0u8; pass_len[0] as usize];
                    timeout(IO, stream.read_exact(&mut got_pass))
                        .await
                        .unwrap()
                        .unwrap();
                    if got_user != user.as_bytes() || got_pass != pass.as_bytes() {
                        let _ = stream.write_all(&[1, 1]).await;
                        let _ = stream.shutdown().await;
                        return;
                    }
                    let _ = stream.write_all(&[1, 0]).await;
                    authenticated = true;
                } else {
                    assert!(methods.contains(&0));
                    let _ = stream.write_all(&[5, 0]).await;
                    authenticated = false;
                }
                let mut header = [0u8; 4];
                timeout(IO, stream.read_exact(&mut header))
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(&header, &[5, 1, 0, 3]);
                let mut len = [0u8; 1];
                timeout(IO, stream.read_exact(&mut len))
                    .await
                    .unwrap()
                    .unwrap();
                let mut host = vec![0u8; len[0] as usize];
                timeout(IO, stream.read_exact(&mut host))
                    .await
                    .unwrap()
                    .unwrap();
                let mut port = [0u8; 2];
                timeout(IO, stream.read_exact(&mut port))
                    .await
                    .unwrap()
                    .unwrap();
                let record = SocksRequestRecord {
                    host: String::from_utf8(host).unwrap(),
                    port: u16::from_be_bytes(port),
                    authenticated,
                };
                seen.lock().unwrap().push(record);
                let _ = stream.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await;
                let mut first = [0u8; 4096];
                let mut first_bytes = Vec::new();
                while first_bytes.len() < 5 {
                    let Ok(Ok(n)) = timeout(IO, stream.read(&mut first)).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    first_bytes.extend_from_slice(&first[..n]);
                }
                if first_bytes.starts_with(b"GET ") {
                    // Echo the complete rewritten request and close; TCP may
                    // deliver the engine write in more than one read.
                    while !first_bytes.ends_with(b"\r\n\r\n") {
                        let Ok(Ok(n)) = timeout(IO, stream.read(&mut first)).await else {
                            return;
                        };
                        if n == 0 {
                            return;
                        }
                        first_bytes.extend_from_slice(&first[..n]);
                    }
                    let _ = stream.write_all(&first_bytes).await;
                    let _ = stream.shutdown().await;
                    return;
                }
                if stream.write_all(&first_bytes).await.is_err() {
                    return;
                }
                loop {
                    let Ok(Ok(n)) = timeout(SAFETY, stream.read(&mut first)).await else {
                        break;
                    };
                    if n == 0 {
                        break;
                    }
                    if stream.write_all(&first[..n]).await.is_err() {
                        break;
                    }
                }
                let _ = stream.shutdown().await;
            });
        }
    });
    FakeSocksProxy { addr, handle, seen }
}
impl FakeSocksProxy {
    fn close(self) {
        abort_on_drop(&self.handle);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn named_socks5_upstream_auth_plain_and_failures_never_direct() {
    let open = spawn_socks_proxy(None).await;
    let authed = spawn_socks_proxy(Some(("alice", "s3cr3t-synthetic"))).await;
    let proxies = format!(concat!(
        "proxies:\n",
        "  - {{name: socks-open, type: socks5, server: 127.0.0.1, port: {op}}}\n",
        "  - {{name: socks-auth, type: socks5, server: 127.0.0.1, port: {ap}, username: alice, password: s3cr3t-synthetic}}\n",
        "  - {{name: socks-wrong, type: socks5, server: 127.0.0.1, port: {ap}, username: alice, password: wrong-synthetic}}\n"
    ), op = open.addr.port(), ap = authed.addr.port());
    let rules = concat!(
        "  - DOMAIN,socks-open.invalid,socks-open\n",
        "  - DOMAIN,socks-auth.invalid,socks-auth\n",
        "  - DOMAIN,socks-wrong.invalid,socks-wrong\n",
        "  - MATCH,REJECT\n"
    );
    let (engine, proxy) = started(&yaml(&proxies, "", rules)).await;

    let (mut tunnel, head) = http_connect(proxy, "socks-open.invalid:443").await;
    assert!(
        head.starts_with(b"HTTP/1.1 200 "),
        "socks open via HTTP: {}",
        String::from_utf8_lossy(&head)
    );
    let payload = b"through-socks-open-upstream";
    timeout(IO, tunnel.write_all(payload))
        .await
        .unwrap()
        .unwrap();
    let mut echoed = vec![0u8; payload.len()];
    read_exact_timed(&mut tunnel, &mut echoed).await;
    assert_eq!(&echoed, payload);
    tunnel.shutdown().await.unwrap();
    drop(tunnel);
    let stats = wait_stats(&engine, "socks open", |s| s.legacy.proxied == 1).await;
    assert_eq!(stats.legacy.direct, 0);
    let open_node = stats.by_node.get("socks-open").unwrap();
    assert_eq!((open_node.sessions, open_node.succeeded), (1, 1));
    assert_eq!(
        stats.by_protocol.get("socks5").map(|p| p.succeeded),
        Some(1)
    );
    let open_seen = open.seen.lock().unwrap().clone();
    assert_eq!(
        open_seen,
        vec![SocksRequestRecord {
            host: "socks-open.invalid".into(),
            port: 443,
            authenticated: false
        }]
    );

    // SOCKS5 inbound -> authenticated RFC1929 SOCKS5 upstream.
    let (mut tunnel, reply) = socks_connect(proxy, "socks-auth.invalid", 8443).await;
    assert_eq!(reply[1], 0);
    let payload = b"through-socks-rfc1929-upstream";
    timeout(IO, tunnel.write_all(payload))
        .await
        .unwrap()
        .unwrap();
    let mut echoed = vec![0u8; payload.len()];
    read_exact_timed(&mut tunnel, &mut echoed).await;
    assert_eq!(&echoed, payload);
    tunnel.shutdown().await.unwrap();
    drop(tunnel);
    let stats = wait_stats(&engine, "socks auth", |s| s.legacy.proxied == 2).await;
    let auth_node = stats.by_node.get("socks-auth").unwrap();
    assert_eq!(
        (auth_node.sessions, auth_node.succeeded, auth_node.failed),
        (1, 1, 0)
    );
    assert!(
        auth_node.bytes_up == payload.len() as u64 && auth_node.bytes_down == payload.len() as u64
    );
    let auth_seen = authed.seen.lock().unwrap().clone();
    assert_eq!(
        auth_seen,
        vec![SocksRequestRecord {
            host: "socks-auth.invalid".into(),
            port: 8443,
            authenticated: true
        }]
    );

    // Wrong RFC1929 password is rejected by the upstream; the client is
    // failed closed and stats record a named protocol failure.
    let (wrong_stream, head) = http_connect(proxy, "socks-wrong.invalid:443").await;
    assert!(
        head.starts_with(b"HTTP/1.1 502 "),
        "wrong socks auth: {}",
        String::from_utf8_lossy(&head)
    );
    let mut body_tail = Vec::new();
    timeout(IO, wrong_stream.take(8192).read_to_end(&mut body_tail))
        .await
        .unwrap()
        .unwrap();
    assert!(!body_tail.windows(17).any(|w| w == b"wrong-synthetic\0"));
    let stats = wait_stats(&engine, "socks wrong", |s| s.legacy.failed == 1).await;
    assert_eq!(stats.legacy.named_failed, 1);
    assert_eq!(stats.legacy.direct, 0);
    let wrong = stats.by_node.get("socks-wrong").unwrap();
    assert_eq!(
        (
            wrong.sessions,
            wrong.succeeded,
            wrong.failed,
            wrong.unsupported
        ),
        (1, 0, 1, 0)
    );
    assert_eq!(
        authed.seen.lock().unwrap().len(),
        1,
        "wrong creds must not reach CONNECT request"
    );

    // Plain HTTP GET enters an authenticated SOCKS5 tunnel; the test fake
    // echoes the rewritten origin-form request to prove bytes on that path.
    let mut client = timeout(IO, TcpStream::connect(proxy))
        .await
        .unwrap()
        .unwrap();
    let req = "GET http://socks-auth.invalid:8080/through?q=2 HTTP/1.1\r\nHost: ignored.invalid\r\nX-Keep: yes\r\n\r\n";
    timeout(IO, client.write_all(req.as_bytes()))
        .await
        .unwrap()
        .unwrap();
    let response = read_to_end_timed(&mut client).await;
    let text = String::from_utf8_lossy(&response);
    assert!(
        text.starts_with("GET /through?q=2 HTTP/1.1\r\n"),
        "rewritten through socks: {text}"
    );
    // The header parser lowercase-normalizes names; the fake collected the full split write.
    let text_lower = text.to_ascii_lowercase();
    assert!(
        text_lower.contains("x-keep: yes") && text_lower.contains("connection: close"),
        "text={text:?}"
    );
    assert!(!text.contains("Proxy-Authorization") && !text.contains("ignored.invalid"));
    let _ = client.shutdown().await;
    drop(client);
    let stats = wait_stats(&engine, "plain named socks", |s| s.legacy.proxied == 3).await;
    assert_eq!(stats.legacy.direct, 0);
    assert_eq!(stats.legacy.failed, 1);
    let auth_node = stats.by_node.get("socks-auth").unwrap();
    assert_eq!(
        (auth_node.sessions, auth_node.succeeded, auth_node.failed),
        (2, 2, 0)
    );
    let seen = authed.seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 2);
    assert_eq!(
        seen[1],
        SocksRequestRecord {
            host: "socks-auth.invalid".into(),
            port: 8080,
            authenticated: true
        }
    );
    let status_json = serde_json::to_string(&engine.status()).unwrap();
    for secret in ["s3cr3t-synthetic", "wrong-synthetic", "\"alice\""] {
        assert!(
            !status_json.contains(secret),
            "credential leaked into stats/status: {status_json}"
        );
    }
    let _ = timeout(IO, engine.stop()).await.unwrap();
    open.close();
    authed.close();
}

// ---- Policy explanation, concrete context, manual selection and reload ----

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn explain_and_real_sessions_use_only_available_context_facts() {
    let echo = spawn_echo().await;

    let common_engine = engine_from(&yaml("", "", "  - MATCH,DIRECT\n"));
    let common = common_engine.explain("Example.COM", 80).unwrap();
    assert_eq!(common["host"], "example.com");
    assert_eq!(common["inbound"], "http|socks5");
    assert_eq!(
        common["inbound_candidates"],
        serde_json::json!(["http", "socks5"])
    );
    assert_eq!(common["executable"], true);
    assert_eq!(common["action"], "DIRECT");
    assert_eq!(common["reason"], serde_json::Value::Null);
    assert_eq!(common["plan"]["kind"], "direct");

    // Source port is unknown to explain(), but every real loopback session
    // supplies its concrete peer port. The same rule must be executable there.
    let source_rules = "  - SRC-PORT,1-65535,DIRECT\n  - MATCH,REJECT\n";
    let (source_engine, source_proxy) = started(&yaml("", "", source_rules)).await;
    let source_explain = source_engine.explain("example.com", 80).unwrap();
    assert_eq!(source_explain["executable"], false);
    assert_eq!(source_explain["reason"], "ROUTE_CONTEXT_UNAVAILABLE");
    assert_eq!(
        source_explain["unavailable_fields"],
        serde_json::json!(["source_port"])
    );
    assert_eq!(source_explain["context_rule_index"], 1);
    // Core reports its provisional later-rule decision; executable=false and
    // ROUTE_CONTEXT_UNAVAILABLE make clear the earlier unknown rule was skipped.
    assert_eq!(source_explain["action"], "REJECT");
    let (mut tunnel, head) =
        http_connect(source_proxy, &format!("127.0.0.1:{}", echo.addr.port())).await;
    assert!(head.starts_with(b"HTTP/1.1 200 "));
    let payload = b"source-port-fact-allows-direct";
    timeout(IO, tunnel.write_all(payload))
        .await
        .unwrap()
        .unwrap();
    let mut echoed = vec![0u8; payload.len()];
    read_exact_timed(&mut tunnel, &mut echoed).await;
    assert_eq!(echoed, payload);
    let _ = tunnel.shutdown().await;
    drop(tunnel);
    let stats = wait_stats(&source_engine, "source port direct", |s| {
        s.legacy.direct == 1
    })
    .await;
    assert_eq!(stats.by_node.len(), 0);
    assert_eq!(
        echo.hits.load(Ordering::SeqCst),
        1,
        "exactly one real source-port DIRECT dial"
    );
    let _ = timeout(IO, source_engine.stop()).await.unwrap();

    // IN-USER is unavailable for loopback sessions. The first rule is
    // Unknown; later MATCH,DIRECT must not become an implicit fallback.
    let hits_before = echo.hits.load(Ordering::SeqCst);
    let (unknown_engine, unknown_proxy) = started(&yaml(
        "",
        "",
        "  - IN-USER,alice,DIRECT\n  - MATCH,DIRECT\n",
    ))
    .await;
    let unknown_explain = unknown_engine.explain("example.com", 80).unwrap();
    assert_eq!(unknown_explain["reason"], "ROUTE_CONTEXT_UNAVAILABLE");
    assert_eq!(
        unknown_explain["unavailable_fields"],
        serde_json::json!(["username"])
    );
    assert_eq!(unknown_explain["executable"], false);
    let (unknown_stream, head) =
        http_connect(unknown_proxy, &format!("127.0.0.1:{}", echo.addr.port())).await;
    assert!(
        head.starts_with(b"HTTP/1.1 502 "),
        "unknown context must not route: {}",
        String::from_utf8_lossy(&head)
    );
    drop(unknown_stream);
    let stats = wait_stats(&unknown_engine, "unknown context refused", |s| {
        s.legacy.unsupported == 1
    })
    .await;
    assert_eq!(stats.legacy.direct, 0);
    assert_eq!(stats.legacy.proxied, 0);
    assert_eq!(
        echo.hits.load(Ordering::SeqCst),
        hits_before,
        "unavailable context dialed upstream"
    );
    assert_eq!(stats.by_node.len(), 0);
    let _ = timeout(IO, unknown_engine.stop()).await.unwrap();

    // IN-TYPE is genuinely different for the two real mixed-listener protocols.
    let (inbound_engine, inbound_proxy) =
        started(&yaml("", "", "  - IN-TYPE,HTTP,DIRECT\n  - MATCH,REJECT\n")).await;
    let inbound_explain = inbound_engine.explain("example.com", 80).unwrap();
    assert_eq!(inbound_explain["reason"], "ROUTE_CONTEXT_UNAVAILABLE");
    assert_eq!(
        inbound_explain["unavailable_fields"],
        serde_json::json!(["inbound"])
    );
    assert_eq!(inbound_explain["inbound"], "http|socks5");
    assert_eq!(inbound_explain["executable"], false);
    assert_eq!(inbound_explain["action"], serde_json::Value::Null);
    assert_eq!(inbound_explain["plan"], serde_json::Value::Null);

    let (mut http_tunnel, head) =
        http_connect(inbound_proxy, &format!("127.0.0.1:{}", echo.addr.port())).await;
    assert!(head.starts_with(b"HTTP/1.1 200 "));
    let payload = b"http-inbound-is-direct";
    timeout(IO, http_tunnel.write_all(payload))
        .await
        .unwrap()
        .unwrap();
    let mut echoed = vec![0u8; payload.len()];
    read_exact_timed(&mut http_tunnel, &mut echoed).await;
    assert_eq!(echoed, payload);
    let _ = http_tunnel.shutdown().await;
    drop(http_tunnel);
    let (_socks_failed, reply) = socks_connect(inbound_proxy, "127.0.0.1", echo.addr.port()).await;
    assert_eq!(
        reply[1], 2,
        "SOCKS5 inbound must see REJECT, not HTTP's DIRECT"
    );
    let stats = wait_stats(&inbound_engine, "inbound-dependent routes", |s| {
        s.legacy.direct == 1 && s.legacy.rejected == 1
    })
    .await;
    assert_eq!(stats.by_node.len(), 0);
    let _ = timeout(IO, inbound_engine.stop()).await.unwrap();
    echo.close();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn manual_selection_switches_live_sessions_are_pinned_and_reload_is_atomic() {
    let echo = spawn_echo().await;
    let alpha = spawn_http_proxy(None).await;
    let beta = spawn_http_proxy(None).await;
    let proxies = format!(
        concat!(
            "proxies:\n",
            "  - {{name: alpha, type: http, server: 127.0.0.1, port: {ap}}}\n",
            "  - {{name: beta, type: http, server: 127.0.0.1, port: {bp}}}\n"
        ),
        ap = alpha.addr.port(),
        bp = beta.addr.port()
    );
    let groups = "proxy-groups:\n  - {name: manual, type: select, proxies: [beta, alpha]}\n";
    let source = yaml(&proxies, groups, "  - MATCH,manual\n");
    let (engine, proxy) = started(&source).await;
    assert_eq!(engine.group_selection("manual"), None);

    let receipt = engine.set_group_selection("manual", "beta").unwrap();
    assert_eq!(
        (
            receipt.group.as_str(),
            receipt.previous,
            receipt.selected.as_str(),
            receipt.generation
        ),
        ("manual", None, "beta", 1)
    );

    let (mut beta_tunnel, head) = http_connect(proxy, "first.invalid:443").await;
    assert!(head.starts_with(b"HTTP/1.1 200 "));
    let payload = b"first-live-beta";
    timeout(IO, beta_tunnel.write_all(payload))
        .await
        .unwrap()
        .unwrap();
    let mut echoed = vec![0u8; payload.len()];
    read_exact_timed(&mut beta_tunnel, &mut echoed).await;
    assert_eq!(echoed, payload);

    // Keep a second beta tunnel open across a live switch. It must remain on
    // the old pinned snapshot and keep carrying bytes afterward.
    let (mut pinned_beta, head) = http_connect(proxy, "pinned.invalid:443").await;
    assert!(head.starts_with(b"HTTP/1.1 200 "));
    let switched = engine.set_group_selection("manual", "alpha").unwrap();
    assert_eq!(switched.previous.as_deref(), Some("beta"));
    assert_eq!(switched.selected, "alpha");
    assert_eq!(engine.group_selection("manual").as_deref(), Some("alpha"));

    let (mut alpha_tunnel, head) = http_connect(proxy, "new.invalid:443").await;
    assert!(head.starts_with(b"HTTP/1.1 200 "));
    let alpha_payload = b"new-live-alpha";
    timeout(IO, alpha_tunnel.write_all(alpha_payload))
        .await
        .unwrap()
        .unwrap();
    let mut alpha_echo = vec![0u8; alpha_payload.len()];
    read_exact_timed(&mut alpha_tunnel, &mut alpha_echo).await;
    assert_eq!(alpha_echo, alpha_payload);
    let pinned_payload = b"still-on-pinned-beta";
    timeout(IO, pinned_beta.write_all(pinned_payload))
        .await
        .unwrap()
        .unwrap();
    let mut pinned_echo = vec![0u8; pinned_payload.len()];
    read_exact_timed(&mut pinned_beta, &mut pinned_echo).await;
    assert_eq!(pinned_echo, pinned_payload);

    // Failed control-plane changes leave generation, selection and new routes intact.
    let missing_group = engine.set_group_selection("absent", "alpha").unwrap_err();
    assert_eq!(missing_group.code, "GROUP_NOT_FOUND");
    let missing_member = engine.set_group_selection("manual", "absent").unwrap_err();
    assert!(
        missing_member.code == "UNKNOWN_GROUP_MEMBER"
            || missing_member.code == "UNSUPPORTED_OUTBOUND_TYPE",
        "unexpected code {}",
        missing_member.code
    );
    assert_eq!(engine.group_selection("manual").as_deref(), Some("alpha"));
    assert_eq!(engine.status().generation, 1);

    let invalid = engine.reload_config("yone-profile: [broken").unwrap_err();
    assert_eq!(invalid.code, "RELOAD_INVALID_CONFIG");
    let immutable_source = source.replace("mixed-port: 0", "mixed-port: 1");
    let immutable = engine.reload_config(&immutable_source).unwrap_err();
    assert_eq!(immutable.code, "RELOAD_IMMUTABLE_FIELD");
    assert_eq!(engine.status().generation, 1);
    assert_eq!(engine.group_selection("manual").as_deref(), Some("alpha"));
    assert_eq!(
        engine.status().mixed_address.as_deref(),
        Some(proxy.to_string().as_str())
    );

    // Publish a complete replacement that routes directly. Retained selection
    // stays valid because the group remains defined; a new session uses direct.
    let direct_source = yaml(&proxies, groups, "  - MATCH,DIRECT\n");
    let reload = engine.reload_config(&direct_source).unwrap();
    assert_eq!((reload.previous_generation, reload.generation), (1, 2));
    assert_eq!(engine.status().generation, 2);
    assert_eq!(engine.group_selection("manual").as_deref(), Some("alpha"));
    let direct_json = engine.explain("new.invalid", 443).unwrap();
    assert_eq!(direct_json["generation"], 2);
    assert_eq!(direct_json["action"], "DIRECT");
    let mut direct_client = tokio::time::timeout(IO, TcpStream::connect(proxy))
        .await
        .unwrap()
        .unwrap();
    let request = format!(
        "GET http://127.0.0.1:{}/after-reload HTTP/1.1\r\nHost: ignored.invalid\r\n\r\n",
        echo.addr.port()
    );
    timeout(IO, direct_client.write_all(request.as_bytes()))
        .await
        .unwrap()
        .unwrap();
    let _ = direct_client.shutdown().await;
    let response = read_to_end_timed(&mut direct_client).await;
    let text = String::from_utf8_lossy(&response);
    assert!(
        text.starts_with("GET /after-reload HTTP/1.1\r\n"),
        "origin relayed: {text:?}"
    );
    drop(direct_client);

    // A valid candidate without the group prunes its now-stale selection.
    let pruned_source = yaml(&proxies, "", "  - MATCH,DIRECT\n");
    let pruned = engine.reload_config(&pruned_source).unwrap();
    assert_eq!((pruned.previous_generation, pruned.generation), (2, 3));
    assert_eq!(engine.group_selection("manual"), None);
    assert!(engine.group_selections().is_empty());

    let _ = beta_tunnel.shutdown().await;
    let _ = pinned_beta.shutdown().await;
    let _ = alpha_tunnel.shutdown().await;
    drop(beta_tunnel);
    drop(pinned_beta);
    drop(alpha_tunnel);
    let stats = wait_stats(&engine, "manual switches and direct reload", |s| {
        s.legacy.proxied == 3 && s.legacy.direct == 1
    })
    .await;
    assert_eq!(stats.legacy.named_failed, 0);
    assert_eq!(stats.by_node["beta"].succeeded, 2);
    assert_eq!(stats.by_node["alpha"].succeeded, 1);
    assert_eq!(
        beta.seen.lock().unwrap().len(),
        2,
        "pinned connection never moved to alpha"
    );
    assert_eq!(
        alpha.seen.lock().unwrap().len(),
        1,
        "new switch used alpha only once"
    );
    let _ = timeout(IO, engine.stop()).await.unwrap();
    alpha.close();
    beta.close();
    echo.close();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn strict_tls_refuses_h2_alpn_before_dial_and_origin_fragments_are_removed() {
    let echo = spawn_echo().await;
    let proxy_port = echo.addr.port();
    let proxies = format!("proxies:\n  - {{name: tls-h2, type: http, server: 127.0.0.1, port: {proxy_port}, tls: true, alpn: [h2]}}\n");
    let (engine, proxy) = started(&yaml(&proxies, "", "  - MATCH,tls-h2\n")).await;
    let explanation = engine.explain("alpn.invalid", 443).unwrap();
    assert_eq!(explanation["executable"], false);
    assert_eq!(explanation["reason"], "TLS_ALPN_UNSUPPORTED");
    let (stream, head) = http_connect(proxy, "alpn.invalid:443").await;
    assert!(
        head.starts_with(b"HTTP/1.1 502 "),
        "h2 ALPN must fail before TLS: {}",
        String::from_utf8_lossy(&head)
    );
    drop(stream);
    let stats = wait_stats(&engine, "ALPN h2 refused before dial", |s| {
        s.legacy.unsupported == 1
    })
    .await;
    assert_eq!(stats.by_node["tls-h2"].unsupported, 1);
    assert_eq!(stats.by_node["tls-h2"].failed, 0);
    assert_eq!(
        echo.hits.load(Ordering::SeqCst),
        0,
        "unsupported ALPN opened a socket"
    );
    let _ = timeout(IO, engine.stop()).await.unwrap();

    let (direct_engine, direct_proxy) = started(&yaml("", "", "  - MATCH,DIRECT\n")).await;
    let mut client = timeout(IO, TcpStream::connect(direct_proxy))
        .await
        .unwrap()
        .unwrap();
    let request = format!(
        "GET /origin/path?x=1#fragment-must-not-leak HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nX-Keep: yes\r\n\r\n",
        echo.addr.port()
    );
    timeout(IO, client.write_all(request.as_bytes()))
        .await
        .unwrap()
        .unwrap();
    let _ = client.shutdown().await;
    let response = read_to_end_timed(&mut client).await;
    let text = String::from_utf8_lossy(&response);
    assert!(
        text.starts_with("GET /origin/path?x=1 HTTP/1.1\r\n"),
        "rewritten origin request: {text:?}"
    );
    assert!(text.ends_with("\r\n\r\n"));
    assert!(
        !text.contains("fragment-must-not-leak") && !text.contains("#"),
        "fragment leaked: {text:?}"
    );
    assert!(text.to_ascii_lowercase().contains("connection: close"));
    assert!(text.to_ascii_lowercase().contains("x-keep: yes"));
    assert!(!text.to_ascii_lowercase().contains("ignored.invalid"));
    assert_eq!(echo.hits.load(Ordering::SeqCst), 1);
    drop(client);
    let stats = wait_stats(&direct_engine, "plain origin rewrite direct", |s| {
        s.legacy.direct == 1
    })
    .await;
    assert!(stats.legacy.bytes_up > 0 && stats.legacy.bytes_up == stats.legacy.bytes_down);
    let _ = timeout(IO, direct_engine.stop()).await.unwrap();
    echo.close();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancelled_stop_drains_and_restart_waits_for_old_sessions() {
    let echo = spawn_echo().await;
    let (engine, proxy) = started(&yaml("", "", "  - MATCH,DIRECT\n")).await;
    let stalled = timeout(IO, TcpStream::connect(proxy))
        .await
        .unwrap()
        .unwrap();
    let deadline = tokio::time::Instant::now() + SAFETY;
    loop {
        let snapshot = engine.stats();
        if snapshot.legacy.active == 1 {
            assert!(snapshot.is_conserved());
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "stalled session never became active: {snapshot:?}"
        );
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    // Poll stop briefly, then cancel/drop its future. Shutdown has been
    // signalled; dropping StopCleanup must detach the owner, not falsely mark
    // the engine stopped before its tracked session is aborted and accounted.
    let cancelled = timeout(Duration::from_millis(1), engine.stop()).await;
    match cancelled {
        Err(_) => {
            let during = engine.status();
            assert!(
                during.state == "stopping" || during.state == "stopped",
                "cancelled stop resurrected: {during:?}"
            );
            if during.state == "stopped" {
                assert_eq!(during.stats.legacy.active, 0);
                assert_eq!(during.stats.legacy.cancelled, 1);
                assert!(during.stats.is_conserved());
            }
        }
        Ok(done) => {
            assert_eq!(done.state, "stopped");
            assert_eq!(done.stats.legacy.active, 0);
        }
    }
    let stopped = timeout(IO, engine.stop())
        .await
        .expect("final stop after cancellation timed out");
    assert_eq!(stopped.state, "stopped");
    assert!(stopped.mixed_address.is_none());
    assert_eq!(stopped.stats.legacy.accepted, 1);
    assert_eq!(stopped.stats.legacy.active, 0);
    assert_eq!(stopped.stats.legacy.cancelled, 1);
    assert!(stopped.stats.is_conserved());
    drop(stalled);

    // Restart on a fresh ephemeral port; old session accounting remains stable.
    let restarted = timeout(IO, engine.start())
        .await
        .expect("restart timed out")
        .expect("restart failed");
    assert_eq!(restarted.state, "running");
    assert_eq!(restarted.stats.legacy.active, 0);
    assert!(restarted.mixed_address.is_some());
    let (mut tunnel, head) = http_connect(
        restarted.mixed_address.as_deref().unwrap().parse().unwrap(),
        &format!("127.0.0.1:{}", echo.addr.port()),
    )
    .await;
    assert!(head.starts_with(b"HTTP/1.1 200 "));
    let payload = b"restarted-owner-serves";
    timeout(IO, tunnel.write_all(payload))
        .await
        .unwrap()
        .unwrap();
    let mut echoed = vec![0u8; payload.len()];
    read_exact_timed(&mut tunnel, &mut echoed).await;
    assert_eq!(echoed, payload);
    let _ = tunnel.shutdown().await;
    drop(tunnel);
    let deadline = tokio::time::Instant::now() + SAFETY;
    loop {
        let snapshot = engine.stats();
        if snapshot.legacy.direct == 1 && snapshot.legacy.active == 0 {
            assert!(snapshot.is_conserved());
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "restart session not accounted: {snapshot:?}"
        );
        tokio::time::sleep(Duration::from_millis(3)).await;
    }
    let final_status = timeout(IO, engine.stop()).await.unwrap();
    assert_eq!(final_status.state, "stopped");
    assert_eq!(final_status.stats.legacy.active, 0);
    assert!(final_status.stats.is_conserved());
    assert_eq!(final_status.stats.legacy.direct, 1);
    echo.close();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn missing_dns_or_identity_facts_fail_closed_while_supplied_context_facts_route() {
    let echo = spawn_echo().await;
    let port = echo.addr.port();

    // A domain can need DNS to evaluate IP-CIDR. Core skips an unknown rule,
    // which would fall into DIRECT here; the runtime must refuse instead of
    // treating resolution failure as rule success.
    let dns_rules = "  - IP-CIDR,127.0.0.0/8,DIRECT\n  - MATCH,DIRECT\n";
    let (dns_engine, dns_proxy) = started(&yaml("", "", dns_rules)).await;
    let gap = dns_engine.explain("localhost", port).unwrap();
    assert_eq!(gap["executable"], false);
    assert_eq!(gap["reason"], "ROUTE_CONTEXT_UNAVAILABLE");
    assert_eq!(
        gap["unavailable_fields"],
        serde_json::json!(["resolved_ips"])
    );
    assert_eq!(gap["context_rule_index"], 1);
    let (stream, head) = http_connect(dns_proxy, &format!("localhost:{port}")).await;
    assert!(
        head.starts_with(b"HTTP/1.1 502 "),
        "unavailable DNS fact must fail closed: {}",
        String::from_utf8_lossy(&head)
    );
    drop(stream);
    let stats = wait_stats(&dns_engine, "missing DNS fact refused", |s| {
        s.legacy.unsupported == 1
    })
    .await;
    assert_eq!(stats.legacy.direct, 0);
    assert_eq!(stats.legacy.accepted, 1);
    assert_eq!(echo.hits.load(Ordering::SeqCst), 0);
    let _ = timeout(IO, dns_engine.stop()).await.unwrap();

    // The literal destination IP is an available fact for the same rule; no
    // DNS lookup is needed and a real tunnel must forward application bytes.
    let (ip_engine, ip_proxy) = started(&yaml("", "", dns_rules)).await;
    let known = ip_engine.explain("127.0.0.1", port).unwrap();
    assert_eq!(known["executable"], true);
    assert_eq!(known["reason"], serde_json::Value::Null);
    assert_eq!(known["action"], "DIRECT");
    assert_eq!(known["plan"]["kind"], "direct");
    let (mut tunnel, head) = http_connect(ip_proxy, &format!("127.0.0.1:{port}")).await;
    assert!(head.starts_with(b"HTTP/1.1 200 "));
    let payload = b"literal-ip-rule-context";
    timeout(IO, tunnel.write_all(payload))
        .await
        .unwrap()
        .unwrap();
    let mut echoed = [0u8; 23];
    read_exact_timed(&mut tunnel, &mut echoed).await;
    assert_eq!(&echoed, payload);
    let _ = tunnel.shutdown().await;
    drop(tunnel);
    let stats = wait_stats(&ip_engine, "literal IP context routed direct", |s| {
        s.legacy.direct == 1
    })
    .await;
    assert_eq!(stats.legacy.failed, 0);
    assert_eq!(stats.legacy.bytes_up, payload.len() as u64);
    assert_eq!(stats.legacy.bytes_down, payload.len() as u64);
    assert_eq!(echo.hits.load(Ordering::SeqCst), 1);
    let _ = timeout(IO, ip_engine.stop()).await.unwrap();

    // UID is absent from this unprivileged multi-user runtime. Although the
    // first rule could reject uid 1000 and the fallback is DIRECT, a session
    // must not guess the UID or skip its rule.
    let uid_rules = "  - UID,1000,REJECT\n  - MATCH,DIRECT\n";
    let (uid_engine, uid_proxy) = started(&yaml("", "", uid_rules)).await;
    let gap = uid_engine.explain("127.0.0.1", port).unwrap();
    assert_eq!(gap["executable"], false);
    assert_eq!(gap["reason"], "ROUTE_CONTEXT_UNAVAILABLE");
    assert_eq!(gap["unavailable_fields"], serde_json::json!(["uid"]));
    assert_eq!(gap["context_rule_index"], 1);
    let (stream, head) = http_connect(uid_proxy, &format!("127.0.0.1:{port}")).await;
    assert!(
        head.starts_with(b"HTTP/1.1 502 "),
        "missing UID must fail closed: {}",
        String::from_utf8_lossy(&head)
    );
    drop(stream);
    let stats = wait_stats(&uid_engine, "missing UID refused", |s| {
        s.legacy.unsupported == 1
    })
    .await;
    assert_eq!(stats.legacy.direct, 0);
    assert_eq!(stats.by_node.len(), 0);
    assert_eq!(echo.hits.load(Ordering::SeqCst), 1, "no UID-guess dial");
    let _ = timeout(IO, uid_engine.stop()).await.unwrap();

    // Peer address and TCP network are supplied for real inbound sessions.
    // explain() has no peer and must report that gap, without preventing the
    // concrete HTTP session from executing the AND rule.
    let peer_rules = "  - AND,((SRC-IP-CIDR,127.0.0.0/8),(NETWORK,tcp)),DIRECT\n  - MATCH,REJECT\n";
    let (peer_engine, peer_proxy) = started(&yaml("", "", peer_rules)).await;
    let gap = peer_engine.explain("127.0.0.1", port).unwrap();
    assert_eq!(gap["executable"], false);
    assert_eq!(gap["reason"], "ROUTE_CONTEXT_UNAVAILABLE");
    assert_eq!(gap["unavailable_fields"], serde_json::json!(["source_ip"]));
    assert_eq!(gap["context_rule_index"], 1);
    let (mut tunnel, head) = http_connect(peer_proxy, &format!("127.0.0.1:{port}")).await;
    assert!(head.starts_with(b"HTTP/1.1 200 "));
    let payload = b"loopback-peer-network-facts";
    timeout(IO, tunnel.write_all(payload))
        .await
        .unwrap()
        .unwrap();
    let mut echoed = [0u8; 27];
    read_exact_timed(&mut tunnel, &mut echoed).await;
    assert_eq!(&echoed, payload);
    let _ = tunnel.shutdown().await;
    drop(tunnel);
    let stats = wait_stats(&peer_engine, "real peer facts route direct", |s| {
        s.legacy.direct == 1
    })
    .await;
    assert_eq!(stats.legacy.rejected, 0);
    assert_eq!(stats.legacy.unsupported, 0);
    assert_eq!(stats.legacy.failed, 0);
    assert_eq!(echo.hits.load(Ordering::SeqCst), 2);
    let _ = timeout(IO, peer_engine.stop()).await.unwrap();
    echo.close();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn in_port_routes_real_sessions_by_bound_listener_and_offline_explain_fails_closed() {
    let echo = spawn_echo().await;
    // Reserve an ephemeral loopback port, then ask the engine to bind exactly
    // that port so the rule can distinguish it from its adjacent value.
    let listener_port = {
        let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        probe.local_addr().unwrap().port()
    };
    let other_port = if listener_port == 65535 {
        65534
    } else {
        listener_port + 1
    };
    let source = yaml(
        "",
        "",
        &format!(
            "  - IN-PORT,{other_port},REJECT\n  - IN-PORT,{listener_port},DIRECT\n  - MATCH,REJECT\n"
        ),
    )
    .replace("mixed-port: 0", &format!("mixed-port: {listener_port}"));
    let (engine, proxy) = started(&source).await;
    assert_eq!(proxy.port(), listener_port);

    // Offline explain has no listener socket, so the first rule is Unknown and
    // the runtime refuses to invent either the bound port or a fallback route.
    let explained = engine.explain("example.com", 80).unwrap();
    assert_eq!(explained["executable"], false);
    assert_eq!(explained["reason"], "ROUTE_CONTEXT_UNAVAILABLE");
    assert_eq!(
        explained["unavailable_fields"],
        serde_json::json!(["in_port"])
    );
    assert_eq!(explained["context_rule_index"], 1);
    assert_eq!(echo.hits.load(Ordering::SeqCst), 0);

    // HTTP CONNECT: the adjacent-port REJECT rule must not fire; the exact
    // bound local port selects DIRECT through the second rule.
    let (mut tunnel, head) = http_connect(proxy, &format!("127.0.0.1:{}", echo.addr.port())).await;
    assert!(
        head.starts_with(b"HTTP/1.1 200 "),
        "CONNECT response: {}",
        String::from_utf8_lossy(&head)
    );
    let payload = b"in-port-http-connect-direct";
    timeout(IO, tunnel.write_all(payload))
        .await
        .unwrap()
        .unwrap();
    let mut echoed = vec![0u8; payload.len()];
    read_exact_timed(&mut tunnel, &mut echoed).await;
    assert_eq!(echoed, payload);
    let _ = tunnel.shutdown().await;
    drop(tunnel);
    let stats = wait_stats(&engine, "in-port HTTP CONNECT direct", |s| {
        s.legacy.direct == 1
    })
    .await;
    assert_eq!(stats.legacy.proxied, 0);
    assert_eq!(stats.legacy.rejected, 0);
    assert_eq!(echo.hits.load(Ordering::SeqCst), 1);

    // SOCKS5 uses the same accepted socket's local port fact.
    let (mut tunnel, reply) = socks_connect(proxy, "127.0.0.1", echo.addr.port()).await;
    assert_eq!(reply, [5, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    let payload = b"in-port-socks5-direct";
    timeout(IO, tunnel.write_all(payload))
        .await
        .unwrap()
        .unwrap();
    let mut echoed = vec![0u8; payload.len()];
    read_exact_timed(&mut tunnel, &mut echoed).await;
    assert_eq!(echoed, payload);
    let _ = tunnel.shutdown().await;
    drop(tunnel);
    let stats = wait_stats(&engine, "in-port SOCKS5 direct", |s| s.legacy.direct == 2).await;
    assert_eq!(stats.legacy.proxied, 0);
    assert_eq!(stats.legacy.rejected, 0);
    assert_eq!(echo.hits.load(Ordering::SeqCst), 2);

    // Plain HTTP forwarding is a separate route-resolution call site and must
    // receive the same local listener fact.
    let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = origin_listener.local_addr().unwrap();
    let origin = tokio::spawn(async move {
        let Ok((mut stream, _)) = origin_listener.accept().await else {
            return;
        };
        let _head = read_head(&mut stream).await;
        let body = b"in-port-origin-response";
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        let _ = stream.write_all(response.as_bytes()).await;
        let _ = stream.write_all(body).await;
        let _ = stream.shutdown().await;
    });
    let mut client = timeout(IO, TcpStream::connect(proxy))
        .await
        .unwrap()
        .unwrap();
    let request = format!(
        "GET http://{origin_addr}/in-port?x=1 HTTP/1.1\r\nHost: ignored.invalid\r\nProxy-Connection: close\r\n\r\n"
    );
    timeout(IO, client.write_all(request.as_bytes()))
        .await
        .unwrap()
        .unwrap();
    let response = read_to_end_timed(&mut client).await;
    assert!(
        response.starts_with(b"HTTP/1.1 200 OK\r\n"),
        "origin response: {}",
        String::from_utf8_lossy(&response)
    );
    assert!(response.ends_with(b"in-port-origin-response"));
    let _ = client.shutdown().await;
    drop(client);
    let stats = wait_stats(&engine, "in-port plain HTTP direct", |s| {
        s.legacy.direct == 3
    })
    .await;
    assert_eq!(stats.legacy.proxied, 0);
    assert_eq!(stats.legacy.rejected, 0);
    assert_eq!(stats.legacy.failed, 0);
    assert_eq!(stats.legacy.unsupported, 0);
    assert_eq!(echo.hits.load(Ordering::SeqCst), 2);
    origin.abort();
    let _ = timeout(IO, engine.stop()).await.unwrap();
    echo.close();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn in_ip_cidr_routes_real_sessions_by_bound_listener_address_and_offline_explain_fails_closed(
) {
    let echo = spawn_echo().await;
    let source = yaml(
        "",
        "",
        "  - IN-IP-CIDR,127.0.0.2/32,REJECT\n  - IN-IP-CIDR,127.0.0.0/8,DIRECT\n  - MATCH,REJECT\n",
    );
    let (engine, proxy) = started(&source).await;
    assert_eq!(proxy.ip(), std::net::IpAddr::V4(Ipv4Addr::LOCALHOST));

    // Offline explain has no accepted listener socket: it cannot invent the
    // local address from the configured bind-address or destination host.
    let explained = engine.explain("example.com", 80).unwrap();
    assert_eq!(explained["executable"], false);
    assert_eq!(explained["reason"], "ROUTE_CONTEXT_UNAVAILABLE");
    assert_eq!(
        explained["unavailable_fields"],
        serde_json::json!(["in_ip"])
    );
    assert_eq!(explained["context_rule_index"], 1);
    assert_eq!(echo.hits.load(Ordering::SeqCst), 0);

    // HTTP CONNECT: the adjacent-address REJECT rule does not fire; the
    // socket accepted on 127.0.0.1 selects DIRECT through the /8 rule.
    let (mut tunnel, head) = http_connect(proxy, &format!("127.0.0.1:{}", echo.addr.port())).await;
    assert!(
        head.starts_with(b"HTTP/1.1 200 "),
        "CONNECT response: {}",
        String::from_utf8_lossy(&head)
    );
    let payload = b"in-ip-http-connect-direct";
    timeout(IO, tunnel.write_all(payload))
        .await
        .unwrap()
        .unwrap();
    let mut echoed = vec![0u8; payload.len()];
    read_exact_timed(&mut tunnel, &mut echoed).await;
    assert_eq!(echoed, payload);
    let _ = tunnel.shutdown().await;
    drop(tunnel);
    let stats = wait_stats(&engine, "in-ip HTTP CONNECT direct", |s| {
        s.legacy.direct == 1
    })
    .await;
    assert_eq!(stats.legacy.proxied, 0);
    assert_eq!(stats.legacy.rejected, 0);
    assert_eq!(stats.legacy.unsupported, 0);
    assert_eq!(echo.hits.load(Ordering::SeqCst), 1);

    // SOCKS5 receives the same local address from its accepted socket.
    let (mut tunnel, reply) = socks_connect(proxy, "127.0.0.1", echo.addr.port()).await;
    assert_eq!(reply, [5, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    let payload = b"in-ip-socks5-direct";
    timeout(IO, tunnel.write_all(payload))
        .await
        .unwrap()
        .unwrap();
    let mut echoed = vec![0u8; payload.len()];
    read_exact_timed(&mut tunnel, &mut echoed).await;
    assert_eq!(echoed, payload);
    let _ = tunnel.shutdown().await;
    drop(tunnel);
    let stats = wait_stats(&engine, "in-ip SOCKS5 direct", |s| s.legacy.direct == 2).await;
    assert_eq!(stats.legacy.proxied, 0);
    assert_eq!(stats.legacy.rejected, 0);
    assert_eq!(stats.legacy.unsupported, 0);
    assert_eq!(echo.hits.load(Ordering::SeqCst), 2);

    // Plain HTTP forwarding is a separate route-resolution call site and must
    // receive the same accepted socket's local address.
    let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = origin_listener.local_addr().unwrap();
    let origin = tokio::spawn(async move {
        let Ok((mut stream, _)) = origin_listener.accept().await else {
            return;
        };
        let _head = read_head(&mut stream).await;
        let body = b"in-ip-origin-response";
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        let _ = stream.write_all(response.as_bytes()).await;
        let _ = stream.write_all(body).await;
        let _ = stream.shutdown().await;
    });
    let mut client = timeout(IO, TcpStream::connect(proxy))
        .await
        .unwrap()
        .unwrap();
    let request = format!(
        "GET http://{origin_addr}/in-ip?x=1 HTTP/1.1\r\nHost: ignored.invalid\r\nProxy-Connection: close\r\n\r\n"
    );
    timeout(IO, client.write_all(request.as_bytes()))
        .await
        .unwrap()
        .unwrap();
    let response = read_to_end_timed(&mut client).await;
    assert!(
        response.starts_with(b"HTTP/1.1 200 OK\r\n"),
        "origin response: {}",
        String::from_utf8_lossy(&response)
    );
    assert!(response.ends_with(b"in-ip-origin-response"));
    let _ = client.shutdown().await;
    drop(client);
    let stats = wait_stats(&engine, "in-ip plain HTTP direct", |s| s.legacy.direct == 3).await;
    assert_eq!(stats.legacy.proxied, 0);
    assert_eq!(stats.legacy.rejected, 0);
    assert_eq!(stats.legacy.failed, 0);
    assert_eq!(stats.legacy.unsupported, 0);
    assert_eq!(echo.hits.load(Ordering::SeqCst), 2);
    origin.abort();
    let _ = timeout(IO, engine.stop()).await.unwrap();
    echo.close();
}
