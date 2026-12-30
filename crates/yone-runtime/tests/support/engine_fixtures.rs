#![allow(dead_code, unused_imports)]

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

pub const IO: Duration = Duration::from_secs(5);
pub const SAFETY: Duration = Duration::from_secs(15);

pub fn yaml(proxies: &str, groups: &str, rules: &str) -> String {
    format!("yone-profile: full-v2\nmode: rule\nmixed-port: 0\nbind-address: 127.0.0.1\nlog-level: info\n{proxies}{groups}rules:\n{rules}")
}
pub fn engine_from(source: &str) -> FullEngine {
    let config = parse_config(source)
        .unwrap_or_else(|e| panic!("fixture rejected {}: {}", e.code, e.message));
    FullEngine::new(config)
}
pub async fn started(source: &str) -> (FullEngine, SocketAddr) {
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

pub fn abort_on_drop(handle: &JoinHandle<()>) {
    handle.abort();
}

pub async fn read_exact_timed(stream: &mut TcpStream, bytes: &mut [u8]) {
    timeout(IO, stream.read_exact(bytes))
        .await
        .expect("read timeout")
        .expect("unexpected EOF");
}
pub async fn read_head(stream: &mut TcpStream) -> Vec<u8> {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        assert!(head.len() < 32 * 1024, "oversized response head");
        let mut one = [0u8; 1];
        read_exact_timed(stream, &mut one).await;
        head.push(one[0]);
    }
    head
}
pub async fn read_to_end_timed(stream: &mut TcpStream) -> Vec<u8> {
    let mut out = Vec::new();
    timeout(IO, stream.read_to_end(&mut out))
        .await
        .expect("read_to_end timeout")
        .expect("read_to_end failed");
    out
}

pub async fn wait_stats(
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

pub struct EchoServer {
    pub addr: SocketAddr,
    pub hits: Arc<AtomicUsize>,
    pub handle: JoinHandle<()>,
}
pub async fn spawn_echo() -> EchoServer {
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
    pub fn close(self) {
        abort_on_drop(&self.handle);
    }
}

pub async fn http_connect(proxy: SocketAddr, authority: &str) -> (TcpStream, Vec<u8>) {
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
pub fn socks_addr(host: &str, port: u16) -> Vec<u8> {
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
pub async fn socks_connect(proxy: SocketAddr, host: &str, port: u16) -> (TcpStream, [u8; 10]) {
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

pub struct FakeHttpProxy {
    pub addr: SocketAddr,
    pub handle: JoinHandle<()>,
    pub seen: Arc<Mutex<Vec<Vec<u8>>>>,
}
pub async fn spawn_http_proxy(expected_basic: Option<&str>) -> FakeHttpProxy {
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
    pub fn close(self) {
        abort_on_drop(&self.handle);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SocksRequestRecord {
    pub host: String,
    pub port: u16,
    pub authenticated: bool,
}
pub struct FakeSocksProxy {
    pub addr: SocketAddr,
    pub handle: JoinHandle<()>,
    pub seen: Arc<Mutex<Vec<SocksRequestRecord>>>,
}
pub async fn spawn_socks_proxy(expected_creds: Option<(&str, &str)>) -> FakeSocksProxy {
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
    pub fn close(self) {
        abort_on_drop(&self.handle);
    }
}
