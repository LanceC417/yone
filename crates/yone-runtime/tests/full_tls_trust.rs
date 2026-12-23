//! Synthetic loopback peers for explicit custom TLS trust anchors.
//!
//! The CA and localhost certificate are test fixtures only. Positive results
//! prove strict TLS against these local peers; they are not public-WebPKI,
//! external-network, real-implementation interoperability or audit evidence.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::ServerConfig;
use sha2::{Digest, Sha224};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use tokio::time::timeout;
use tokio_rustls::server::TlsStream;
use tokio_rustls::TlsAcceptor;
use yone_core::parse_config;
use yone_runtime::{FullEngine, FullStatsSnapshot, TrustAnchors};

const IO: Duration = Duration::from_secs(5);
const SAFETY: Duration = Duration::from_secs(15);
const TEST_CA: &[u8] = include_bytes!("../../yone-transport/tests/fixtures/certs/test_ca.der");
const UNTRUSTED_CA: &[u8] =
    include_bytes!("../../yone-transport/tests/fixtures/certs/untrusted_ca.der");
const SERVER_CERT: &[u8] =
    include_bytes!("../../yone-transport/tests/fixtures/certs/server_localhost.der");
const SERVER_KEY: &[u8] =
    include_bytes!("../../yone-transport/tests/fixtures/certs/server_localhost.key.der");
const TROJAN_SECRET: &str = "synthetic-trojan-tls-only-secret";

fn yaml(proxy: &str) -> String {
    yaml_for(proxy, "127.0.0.1")
}

fn yaml_for(proxy: &str, target_host: &str) -> String {
    format!(
        "yone-profile: full-v2\nmode: rule\nmixed-port: 0\nbind-address: 127.0.0.1\nlog-level: info\nproxies:\n  - {proxy}\nrules:\n  - DOMAIN,{target_host},tls-proxy\n  - MATCH,REJECT\n"
    )
}

#[allow(deprecated)] // Explicit ring provider matches the transport fixture.
fn acceptor(alpn: Option<&[u8]>) -> TlsAcceptor {
    let mut config =
        ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(SERVER_CERT)],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(SERVER_KEY)),
            )
            .unwrap();
    if let Some(protocol) = alpn {
        config.alpn_protocols = vec![protocol.to_vec()];
    }
    TlsAcceptor::from(Arc::new(config))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PeerKind {
    HttpConnect,
    Socks5,
    Trojan,
}

#[derive(Default)]
struct PeerState {
    tcp_accepted: AtomicUsize,
    tls_completed: AtomicUsize,
    protocol_completed: AtomicUsize,
    alpn_http11: AtomicUsize,
    errors: Mutex<Vec<String>>,
}
impl PeerState {
    fn fail(&self, message: String) {
        self.errors.lock().unwrap().push(message);
    }
    fn assert_clean(&self) {
        let errors = self.errors.lock().unwrap().clone();
        assert!(errors.is_empty(), "synthetic TLS peer errors: {errors:?}");
    }
}

struct TlsPeer {
    addr: SocketAddr,
    state: Arc<PeerState>,
    handle: JoinHandle<()>,
}
impl TlsPeer {
    fn close(self) {
        self.handle.abort();
    }
}

async fn spawn_tls_peer(kind: PeerKind, echo: SocketAddr, alpn: Option<&'static [u8]>) -> TlsPeer {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let state = Arc::new(PeerState::default());
    let acceptor = acceptor(alpn);
    let task_state = state.clone();
    let handle = tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            task_state.tcp_accepted.fetch_add(1, Ordering::SeqCst);
            let acceptor = acceptor.clone();
            let state = task_state.clone();
            tokio::spawn(async move {
                let mut stream = match timeout(IO, acceptor.accept(tcp)).await {
                    Ok(Ok(stream)) => stream,
                    Ok(Err(e)) => {
                        // Default-WebPKI and wrong-anchor clients are expected
                        // to reject here. Record the server-side observation.
                        state.fail(format!("tls handshake rejected: {e}"));
                        return;
                    }
                    Err(_) => {
                        state.fail("tls handshake timeout".into());
                        return;
                    }
                };
                state.tls_completed.fetch_add(1, Ordering::SeqCst);
                if kind == PeerKind::HttpConnect {
                    if stream.get_ref().1.alpn_protocol() == Some(b"http/1.1") {
                        state.alpn_http11.fetch_add(1, Ordering::SeqCst);
                    } else {
                        state.fail(format!(
                            "HTTP peer did not negotiate http/1.1: {:?}",
                            stream.get_ref().1.alpn_protocol()
                        ));
                        return;
                    }
                }
                let result = match kind {
                    PeerKind::HttpConnect => handle_http(&mut stream, echo).await,
                    PeerKind::Socks5 => handle_socks5(&mut stream, echo).await,
                    PeerKind::Trojan => handle_trojan(&mut stream, echo).await,
                };
                match result {
                    Ok(()) => {
                        state.protocol_completed.fetch_add(1, Ordering::SeqCst);
                    }
                    Err(e) => state.fail(e),
                }
            });
        }
    });
    TlsPeer {
        addr,
        state,
        handle,
    }
}

async fn read_head(stream: &mut TlsStream<TcpStream>) -> Result<Vec<u8>, String> {
    let mut head = Vec::new();
    loop {
        let mut byte = [0u8; 1];
        timeout(IO, stream.read_exact(&mut byte))
            .await
            .map_err(|_| "HTTP CONNECT header read timeout".to_string())?
            .map_err(|e| format!("HTTP CONNECT header read failed: {e}"))?;
        head.push(byte[0]);
        if head.ends_with(b"\r\n\r\n") {
            return Ok(head);
        }
        if head.len() > 32 * 1024 {
            return Err("oversized HTTP CONNECT header".into());
        }
    }
}

async fn relay(stream: &mut TlsStream<TcpStream>, echo: SocketAddr) -> Result<(), String> {
    let mut upstream = timeout(IO, TcpStream::connect(echo))
        .await
        .map_err(|_| "echo connect timeout".to_string())?
        .map_err(|e| format!("echo connect failed: {e}"))?;
    // The runtime closes its inbound after sending the payload. Ignore EOF
    // shape here; the client-side echo assertion proves actual data bytes.
    let _ = timeout(SAFETY, tokio::io::copy_bidirectional(stream, &mut upstream)).await;
    Ok(())
}

async fn handle_http(stream: &mut TlsStream<TcpStream>, echo: SocketAddr) -> Result<(), String> {
    let head = read_head(stream).await?;
    let text = std::str::from_utf8(&head).map_err(|_| "non-UTF8 HTTP CONNECT".to_string())?;
    let expected = format!("CONNECT {echo} HTTP/1.1\r\n");
    if !text.starts_with(&expected) {
        return Err(format!("unexpected HTTP CONNECT target: {text:?}"));
    }
    if !text.to_ascii_lowercase().contains("host: ") {
        return Err("missing HTTP CONNECT Host header".into());
    }
    timeout(
        IO,
        stream.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n"),
    )
    .await
    .map_err(|_| "HTTP reply timeout".to_string())?
    .map_err(|e| format!("HTTP reply failed: {e}"))?;
    stream
        .flush()
        .await
        .map_err(|e| format!("HTTP flush failed: {e}"))?;
    relay(stream, echo).await
}

async fn handle_socks5(stream: &mut TlsStream<TcpStream>, echo: SocketAddr) -> Result<(), String> {
    let mut greeting = [0u8; 2];
    timeout(IO, stream.read_exact(&mut greeting))
        .await
        .map_err(|_| "SOCKS greeting timeout".to_string())?
        .map_err(|e| format!("SOCKS greeting failed: {e}"))?;
    if greeting != [5, 1] {
        return Err(format!("unexpected SOCKS greeting prefix: {greeting:?}"));
    }
    let mut method = [0u8; 1];
    timeout(IO, stream.read_exact(&mut method))
        .await
        .map_err(|_| "SOCKS method timeout".to_string())?
        .map_err(|e| format!("SOCKS method failed: {e}"))?;
    if method != [0] {
        return Err(format!("expected no-auth SOCKS method, got {method:?}"));
    }
    timeout(IO, stream.write_all(&[5, 0]))
        .await
        .map_err(|_| "SOCKS greeting reply timeout".to_string())?
        .map_err(|e| format!("SOCKS greeting reply failed: {e}"))?;
    let mut request = [0u8; 10];
    timeout(IO, stream.read_exact(&mut request))
        .await
        .map_err(|_| "SOCKS request timeout".to_string())?
        .map_err(|e| format!("SOCKS request failed: {e}"))?;
    let SocketAddr::V4(expected) = echo else {
        return Err("echo fixture must be IPv4".into());
    };
    let expected_request = [
        5,
        1,
        0,
        1,
        expected.ip().octets()[0],
        expected.ip().octets()[1],
        expected.ip().octets()[2],
        expected.ip().octets()[3],
        expected.port().to_be_bytes()[0],
        expected.port().to_be_bytes()[1],
    ];
    if request != expected_request {
        return Err(format!(
            "unexpected SOCKS5 CONNECT request: {request:?}, expected {expected_request:?}"
        ));
    }
    timeout(IO, stream.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]))
        .await
        .map_err(|_| "SOCKS success reply timeout".to_string())?
        .map_err(|e| format!("SOCKS success reply failed: {e}"))?;
    stream
        .flush()
        .await
        .map_err(|e| format!("SOCKS flush failed: {e}"))?;
    relay(stream, echo).await
}

async fn read_tls_exact(
    stream: &mut TlsStream<TcpStream>,
    buf: &mut [u8],
    label: &str,
) -> Result<(), String> {
    timeout(IO, stream.read_exact(buf))
        .await
        .map_err(|_| format!("{label} timeout"))?
        .map_err(|e| format!("{label} failed: {e}"))
        .map(|_| ())
}

/// Independent Trojan parser: verify hex(SHA224(password)), CRLF, TCP command,
/// SOCKS5-style target and CRLF before relaying client payload to echo. An
/// authenticated synthetic server maps its expected domain target locally.
async fn handle_trojan(stream: &mut TlsStream<TcpStream>, echo: SocketAddr) -> Result<(), String> {
    let expected_hash = Sha224::digest(TROJAN_SECRET.as_bytes());
    let mut expected_hex = Vec::with_capacity(56);
    for byte in expected_hash {
        expected_hex.extend_from_slice(format!("{byte:02x}").as_bytes());
    }
    let mut auth = [0u8; 56];
    read_tls_exact(stream, &mut auth, "Trojan auth hash").await?;
    if auth != expected_hex.as_slice() {
        return Err("Trojan hash did not authenticate the expected password".into());
    }
    let mut crlf = [0u8; 2];
    read_tls_exact(stream, &mut crlf, "Trojan auth delimiter").await?;
    if crlf != *b"\r\n" {
        return Err("Trojan auth delimiter is not CRLF".into());
    }
    let mut command = [0u8; 1];
    read_tls_exact(stream, &mut command, "Trojan command").await?;
    if command != [0x01] {
        return Err(format!("unexpected Trojan command {command:?}"));
    }
    let mut atyp = [0u8; 1];
    read_tls_exact(stream, &mut atyp, "Trojan address type").await?;
    if atyp != [0x03] {
        return Err(format!("expected domain Trojan target, got atyp {atyp:?}"));
    }
    let mut host_len = [0u8; 1];
    read_tls_exact(stream, &mut host_len, "Trojan host length").await?;
    let expected_host = b"trojan-target.invalid";
    if host_len[0] as usize != expected_host.len() {
        return Err(format!("unexpected Trojan host length {}", host_len[0]));
    }
    let mut host = vec![0u8; host_len[0] as usize];
    read_tls_exact(stream, &mut host, "Trojan host").await?;
    if host != expected_host {
        return Err(format!("unexpected Trojan target host {host:?}"));
    }
    let mut port = [0u8; 2];
    read_tls_exact(stream, &mut port, "Trojan port").await?;
    if port != 443u16.to_be_bytes() {
        return Err(format!("unexpected Trojan target port {port:?}"));
    }
    read_tls_exact(stream, &mut crlf, "Trojan request terminator").await?;
    if crlf != *b"\r\n" {
        return Err("Trojan request terminator is not CRLF".into());
    }
    // Trojan has no positive server acknowledgement; relay carries the proof.
    relay(stream, echo).await
}

struct EchoPeer {
    addr: SocketAddr,
    hits: Arc<AtomicUsize>,
    handle: JoinHandle<()>,
}
async fn spawn_echo() -> EchoPeer {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let count = hits.clone();
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            count.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut buf = [0u8; 8192];
                loop {
                    match timeout(SAFETY, stream.read(&mut buf)).await {
                        Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
                        Ok(Ok(n)) => {
                            if stream.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
                let _ = stream.shutdown().await;
            });
        }
    });
    EchoPeer { addr, hits, handle }
}
impl EchoPeer {
    fn close(self) {
        self.handle.abort();
    }
}

fn engine_for(source: &str, trust: TrustAnchors) -> FullEngine {
    let config = parse_config(source)
        .unwrap_or_else(|e| panic!("fixture rejected: {} {}", e.code, e.message));
    FullEngine::with_trust_anchors(config, trust)
}

async fn started(engine: &FullEngine) -> SocketAddr {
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
    addr
}

async fn read_head_tcp(stream: &mut TcpStream) -> Vec<u8> {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        assert!(head.len() < 32 * 1024, "oversized response head");
        let mut byte = [0u8; 1];
        timeout(IO, stream.read_exact(&mut byte))
            .await
            .expect("response timeout")
            .expect("response EOF");
        head.push(byte[0]);
    }
    head
}

async fn wait_stats(engine: &FullEngine, expected: usize) -> FullStatsSnapshot {
    let deadline = tokio::time::Instant::now() + SAFETY;
    loop {
        let snapshot = engine.stats();
        if snapshot.legacy.proxied == expected as u64 && snapshot.legacy.active == 0 {
            assert!(snapshot.is_conserved(), "unconserved stats: {snapshot:?}");
            return snapshot;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "stats timeout: {snapshot:?}"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

async fn wait_counter(counter: &AtomicUsize, expected: usize, label: &str) {
    let deadline = tokio::time::Instant::now() + SAFETY;
    loop {
        if counter.load(Ordering::SeqCst) == expected {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "{label}: counter timeout"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn trusted_custom_ca_http_connect_tls_roundtrip_and_alpn() {
    let echo = spawn_echo().await;
    let peer = spawn_tls_peer(PeerKind::HttpConnect, echo.addr, Some(b"http/1.1")).await;
    let proxy = format!(
        "{{name: tls-proxy, type: http, server: 127.0.0.1, port: {}, tls: true, sni: localhost, alpn: [http/1.1]}}",
        peer.addr.port()
    );
    let engine = engine_for(&yaml(&proxy), TrustAnchors::Custom(vec![TEST_CA.to_vec()]));
    let inbound = started(&engine).await;
    let payload = b"actual-http-connect-over-trusted-custom-ca-tls";
    let mut stream = timeout(IO, TcpStream::connect(inbound))
        .await
        .unwrap()
        .unwrap();
    let req = format!(
        "CONNECT {} HTTP/1.1\r\nHost: {}\r\n\r\n",
        echo.addr, echo.addr
    );
    timeout(IO, stream.write_all(req.as_bytes()))
        .await
        .unwrap()
        .unwrap();
    let head = read_head_tcp(&mut stream).await;
    assert!(
        head.starts_with(b"HTTP/1.1 200 "),
        "{}",
        String::from_utf8_lossy(&head)
    );
    timeout(IO, stream.write_all(payload))
        .await
        .unwrap()
        .unwrap();
    let mut echoed = vec![0u8; payload.len()];
    timeout(IO, stream.read_exact(&mut echoed))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(echoed, payload);
    drop(stream);
    let stats = wait_stats(&engine, 1).await;
    assert_eq!(
        (
            stats.legacy.direct,
            stats.legacy.failed,
            stats.legacy.named_failed
        ),
        (0, 0, 0),
        "{stats:?}"
    );
    assert_eq!(
        (stats.legacy.bytes_up, stats.legacy.bytes_down),
        (payload.len() as u64, payload.len() as u64)
    );
    wait_counter(&peer.state.protocol_completed, 1, "HTTP peer").await;
    assert_eq!(
        (
            peer.state.tcp_accepted.load(Ordering::SeqCst),
            peer.state.tls_completed.load(Ordering::SeqCst),
            peer.state.alpn_http11.load(Ordering::SeqCst)
        ),
        (1, 1, 1)
    );
    assert_eq!(echo.hits.load(Ordering::SeqCst), 1);
    peer.state.assert_clean();
    assert_eq!(timeout(IO, engine.stop()).await.unwrap().state, "stopped");
    peer.close();
    echo.close();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn trusted_custom_ca_socks5_tls_roundtrip() {
    let echo = spawn_echo().await;
    let peer = spawn_tls_peer(PeerKind::Socks5, echo.addr, None).await;
    let proxy = format!(
        "{{name: tls-proxy, type: socks5, server: 127.0.0.1, port: {}, tls: true, sni: localhost}}",
        peer.addr.port()
    );
    let engine = engine_for(&yaml(&proxy), TrustAnchors::Custom(vec![TEST_CA.to_vec()]));
    let inbound = started(&engine).await;
    let payload = b"actual-socks5-over-trusted-custom-ca-tls";
    let mut stream = timeout(IO, TcpStream::connect(inbound))
        .await
        .unwrap()
        .unwrap();
    timeout(IO, stream.write_all(&[5, 1, 0]))
        .await
        .unwrap()
        .unwrap();
    let mut greeting = [0u8; 2];
    timeout(IO, stream.read_exact(&mut greeting))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(greeting, [5, 0]);
    let SocketAddr::V4(echo_v4) = echo.addr else {
        panic!("IPv4 echo")
    };
    let mut req = vec![5, 1, 0, 1];
    req.extend_from_slice(&echo_v4.ip().octets());
    req.extend_from_slice(&echo_v4.port().to_be_bytes());
    timeout(IO, stream.write_all(&req)).await.unwrap().unwrap();
    let mut reply = [0u8; 10];
    timeout(IO, stream.read_exact(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(reply, [5, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    timeout(IO, stream.write_all(payload))
        .await
        .unwrap()
        .unwrap();
    let mut echoed = vec![0u8; payload.len()];
    timeout(IO, stream.read_exact(&mut echoed))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(echoed, payload);
    drop(stream);
    let stats = wait_stats(&engine, 1).await;
    assert_eq!(
        (
            stats.legacy.direct,
            stats.legacy.failed,
            stats.legacy.named_failed
        ),
        (0, 0, 0),
        "{stats:?}"
    );
    assert_eq!(
        (stats.legacy.bytes_up, stats.legacy.bytes_down),
        (payload.len() as u64, payload.len() as u64)
    );
    wait_counter(&peer.state.protocol_completed, 1, "SOCKS5 peer").await;
    assert_eq!(
        (
            peer.state.tcp_accepted.load(Ordering::SeqCst),
            peer.state.tls_completed.load(Ordering::SeqCst)
        ),
        (1, 1)
    );
    assert_eq!(echo.hits.load(Ordering::SeqCst), 1);
    peer.state.assert_clean();
    assert_eq!(timeout(IO, engine.stop()).await.unwrap().state, "stopped");
    peer.close();
    echo.close();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn trusted_custom_ca_trojan_tls_authenticates_and_relays_payload() {
    let echo = spawn_echo().await;
    let peer = spawn_tls_peer(PeerKind::Trojan, echo.addr, None).await;
    let proxy = format!(
        "{{name: tls-proxy, type: trojan, server: 127.0.0.1, port: {}, password: {TROJAN_SECRET}, tls: true, sni: localhost}}",
        peer.addr.port()
    );
    let engine = engine_for(
        &yaml_for(&proxy, "trojan-target.invalid"),
        TrustAnchors::Custom(vec![TEST_CA.to_vec()]),
    );
    let inbound = started(&engine).await;
    let payload = b"actual-trojan-over-trusted-custom-ca-tls";
    let mut stream = timeout(IO, TcpStream::connect(inbound))
        .await
        .unwrap()
        .unwrap();
    let req =
        b"CONNECT trojan-target.invalid:443 HTTP/1.1\r\nHost: trojan-target.invalid:443\r\n\r\n";
    timeout(IO, stream.write_all(req)).await.unwrap().unwrap();
    let head = read_head_tcp(&mut stream).await;
    assert!(
        head.starts_with(b"HTTP/1.1 200 "),
        "{}",
        String::from_utf8_lossy(&head)
    );
    timeout(IO, stream.write_all(payload))
        .await
        .unwrap()
        .unwrap();
    let mut echoed = vec![0u8; payload.len()];
    timeout(IO, stream.read_exact(&mut echoed))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(echoed, payload);
    drop(stream);
    let stats = wait_stats(&engine, 1).await;
    assert_eq!(
        (
            stats.legacy.direct,
            stats.legacy.failed,
            stats.legacy.named_failed
        ),
        (0, 0, 0),
        "{stats:?}"
    );
    assert_eq!(
        (stats.legacy.bytes_up, stats.legacy.bytes_down),
        (payload.len() as u64, payload.len() as u64)
    );
    wait_counter(&peer.state.protocol_completed, 1, "Trojan peer").await;
    assert_eq!(
        (
            peer.state.tcp_accepted.load(Ordering::SeqCst),
            peer.state.tls_completed.load(Ordering::SeqCst)
        ),
        (1, 1)
    );
    assert_eq!(echo.hits.load(Ordering::SeqCst), 1);
    peer.state.assert_clean();
    for rendered in [
        serde_json::to_string(&engine.status()).unwrap(),
        format!("{:?}", engine.status()),
    ] {
        assert!(
            !rendered.contains(TROJAN_SECRET),
            "Trojan secret leaked in status/debug"
        );
    }
    assert_eq!(timeout(IO, engine.stop()).await.unwrap().state, "stopped");
    peer.close();
    echo.close();
}

async fn assert_tls_peer_refused(trust: TrustAnchors, label: &str) {
    let echo = spawn_echo().await;
    let peer = spawn_tls_peer(PeerKind::HttpConnect, echo.addr, Some(b"http/1.1")).await;
    let proxy = format!(
        "{{name: tls-proxy, type: http, server: 127.0.0.1, port: {}, tls: true, sni: localhost, alpn: [http/1.1]}}",
        peer.addr.port()
    );
    let engine = engine_for(&yaml(&proxy), trust);
    let inbound = started(&engine).await;
    let mut stream = timeout(IO, TcpStream::connect(inbound))
        .await
        .unwrap()
        .unwrap();
    let req = format!(
        "CONNECT {} HTTP/1.1\r\nHost: {}\r\n\r\n",
        echo.addr, echo.addr
    );
    timeout(IO, stream.write_all(req.as_bytes()))
        .await
        .unwrap()
        .unwrap();
    let head = read_head_tcp(&mut stream).await;
    assert!(
        head.starts_with(b"HTTP/1.1 502 "),
        "{label}: {}",
        String::from_utf8_lossy(&head)
    );
    drop(stream);
    let deadline = tokio::time::Instant::now() + SAFETY;
    loop {
        let s = engine.stats();
        if s.legacy.failed == 1 && s.legacy.active == 0 {
            assert_eq!(
                (
                    s.legacy.direct,
                    s.legacy.proxied,
                    s.legacy.named_failed,
                    s.legacy.unsupported
                ),
                (0, 0, 1, 0),
                "{label}: {s:?}"
            );
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "{label}: stats timeout {s:?}"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    wait_counter(&peer.state.tcp_accepted, 1, label).await;
    // Give the server task a moment to observe the alert before checking.
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert_eq!(
        peer.state.tls_completed.load(Ordering::SeqCst),
        0,
        "{label}: untrusted handshake must not complete"
    );
    assert_eq!(
        peer.state.protocol_completed.load(Ordering::SeqCst),
        0,
        "{label}: no CONNECT bytes may be sent before trust succeeds"
    );
    assert_eq!(
        echo.hits.load(Ordering::SeqCst),
        0,
        "{label}: no DIRECT fallback"
    );
    assert_eq!(timeout(IO, engine.stop()).await.unwrap().state, "stopped");
    peer.close();
    echo.close();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn default_webpki_and_wrong_custom_ca_refuse_real_tls_peer_without_direct_fallback() {
    assert_tls_peer_refused(TrustAnchors::Webpki, "default WebPKI").await;
    assert_tls_peer_refused(
        TrustAnchors::Custom(vec![UNTRUSTED_CA.to_vec()]),
        "wrong custom CA",
    )
    .await;
}
