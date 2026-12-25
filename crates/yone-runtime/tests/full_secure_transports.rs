//! Synthetic loopback VLESS and Trojan runtime tests over strict TLS or WSS.
//!
//! Every server below is a local synthetic peer on 127.0.0.1. The CA,
//! localhost certificate and UUID are repository test fixtures only. Positive
//! results prove strict verification against the repository test CA; they do
//! not prove public WebPKI behavior, real remote interoperability or audit
//! readiness. No public network, real credentials or production server is used.

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::ServerConfig;
use sha2::{Digest, Sha224};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio::task::{JoinHandle, JoinSet};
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
const UUID: &str = "11111111-1111-4111-8111-111111111111";
const UUID_RAW: [u8; 16] = [
    0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x41, 0x11, 0x81, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
];
const WS_PATH: &str = "/vless-ws";
const TROJAN_PASSWORD: &str = "synthetic-trojan-wss-secret";
const TROJAN_WS_PATH: &str = "/trojan-ws";
const MAX_WS_FRAME: usize = 16 * 1024 * 1024;

fn yaml(proxy: &str, rules: &str) -> String {
    format!(
        "yone-profile: full-v2\nmode: rule\nmixed-port: 0\nbind-address: 127.0.0.1\nlog-level: info\nproxies:\n  - {proxy}\nrules:\n{rules}"
    )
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

async fn wait_stats(
    engine: &FullEngine,
    label: &str,
    predicate: impl Fn(&FullStatsSnapshot) -> bool,
) -> FullStatsSnapshot {
    let deadline = tokio::time::Instant::now() + SAFETY;
    loop {
        let snapshot = engine.stats();
        if predicate(&snapshot) && snapshot.legacy.active == 0 {
            assert!(
                snapshot.is_conserved(),
                "{label}: unconserved stats: {snapshot:?}"
            );
            return snapshot;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "{label}: stats timeout: {snapshot:?}"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

async fn wait_counter(counter: &AtomicUsize, expected: usize, label: &str) {
    let deadline = tokio::time::Instant::now() + SAFETY;
    loop {
        let seen = counter.load(Ordering::SeqCst);
        if seen == expected {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "{label}: counter timeout, expected {expected}, observed {seen}"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

async fn read_head(stream: &mut TcpStream) -> Vec<u8> {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        assert!(head.len() < 32 * 1024, "oversized response head");
        let mut byte = [0u8; 1];
        timeout(IO, stream.read_exact(&mut byte))
            .await
            .expect("response header timeout")
            .expect("unexpected EOF in response header");
        head.push(byte[0]);
    }
    head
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
    timeout(IO, stream.read_exact(&mut greeting))
        .await
        .expect("SOCKS greeting timeout")
        .expect("SOCKS greeting EOF");
    assert_eq!(greeting, [5, 0]);
    let ip: Ipv4Addr = host.parse().expect("loopback IPv4 target");
    let mut msg = vec![5, 1, 0, 1];
    msg.extend_from_slice(&ip.octets());
    msg.extend_from_slice(&port.to_be_bytes());
    timeout(IO, stream.write_all(&msg)).await.unwrap().unwrap();
    let mut reply = [0u8; 10];
    timeout(IO, stream.read_exact(&mut reply))
        .await
        .expect("SOCKS reply timeout")
        .expect("SOCKS reply EOF");
    assert_eq!(reply[0], 5);
    assert_eq!(reply[2..], [0, 1, 0, 0, 0, 0, 0, 0]);
    (stream, reply)
}

struct EchoPeer {
    addr: SocketAddr,
    hits: Arc<AtomicUsize>,
    handle: JoinHandle<()>,
}

impl EchoPeer {
    fn close(self) {
        self.handle.abort();
    }
}

async fn spawn_echo() -> EchoPeer {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_task = hits.clone();
    let handle = tokio::spawn(async move {
        let mut tasks = JoinSet::new();
        loop {
            tokio::select! {
                result = listener.accept() => {
                    let Ok((mut stream, _)) = result else { break; };
                    hits_task.fetch_add(1, Ordering::SeqCst);
                    tasks.spawn(async move {
                        let mut buf = [0u8; 8192];
                        loop {
                            match timeout(SAFETY, stream.read(&mut buf)).await {
                                Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
                                Ok(Ok(n)) => {
                                    if !matches!(timeout(IO, stream.write_all(&buf[..n])).await, Ok(Ok(()))) {
                                        break;
                                    }
                                }
                            }
                        }
                        let _ = stream.shutdown().await;
                    });
                }
                Some(_) = tasks.join_next() => {}
            }
        }
    });
    EchoPeer { addr, hits, handle }
}

#[allow(deprecated)] // Explicit ring provider matches the repository TLS fixtures.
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
enum SecureKind {
    Tls,
    Wss,
    TrojanWss,
}

#[derive(Default)]
struct PeerState {
    tcp_accepted: AtomicUsize,
    tls_completed: AtomicUsize,
    ws_handshake_completed: AtomicUsize,
    handshake_requests: Mutex<Vec<Vec<u8>>>,
    headers_ok: AtomicUsize,
    protocol_completed: AtomicUsize,
    client_binary_frames: AtomicUsize,
    server_binary_frames: AtomicUsize,
    errors: Mutex<Vec<String>>,
}

impl PeerState {
    fn fail(&self, message: String) {
        self.errors.lock().unwrap().push(message);
    }

    fn assert_clean(&self) {
        let errors = self.errors.lock().unwrap().clone();
        assert!(
            errors.is_empty(),
            "synthetic secure peer errors: {errors:?}"
        );
    }
}

struct SecurePeer {
    addr: SocketAddr,
    state: Arc<PeerState>,
    handle: JoinHandle<()>,
}

impl SecurePeer {
    fn close(self) {
        self.handle.abort();
    }
}

async fn spawn_secure_peer(kind: SecureKind, echo: SocketAddr) -> SecurePeer {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let local_port = addr.port();
    let tls_acceptor = acceptor(None);
    let state = Arc::new(PeerState::default());
    let state_task = state.clone();
    let handle = tokio::spawn(async move {
        let mut tasks = JoinSet::new();
        loop {
            tokio::select! {
                result = listener.accept() => {
                    let Ok((tcp, _)) = result else { break; };
                    state_task.tcp_accepted.fetch_add(1, Ordering::SeqCst);
                    let acceptor = tls_acceptor.clone();
                    let state = state_task.clone();
                    tasks.spawn(async move {
                        let mut stream = match timeout(IO, acceptor.accept(tcp)).await {
                            Ok(Ok(stream)) => stream,
                            Ok(Err(e)) => {
                                // Untrusted clients are expected to abort the
                                // handshake here, before any protocol bytes.
                                state.fail(format!("TLS handshake rejected: {e}"));
                                return;
                            }
                            Err(_) => {
                                state.fail("TLS handshake timeout".into());
                                return;
                            }
                        };
                        state.tls_completed.fetch_add(1, Ordering::SeqCst);
                        let result = match kind {
                            SecureKind::Tls => handle_vless_tls(&mut stream, echo, &state).await,
                            SecureKind::Wss => {
                                handle_vless_wss(&mut stream, echo, local_port, &state).await
                            }
                            SecureKind::TrojanWss => {
                                handle_trojan_wss(&mut stream, echo, local_port, &state).await
                            }
                        };
                        match result {
                            Ok(()) => {
                                state.protocol_completed.fetch_add(1, Ordering::SeqCst);
                            }
                            Err(e) => state.fail(e),
                        }
                    });
                }
                Some(_) = tasks.join_next() => {}
            }
        }
    });
    SecurePeer {
        addr,
        state,
        handle,
    }
}

/// Plaintext counterpart for direct VLESS WebSocket header and framing checks.
async fn spawn_plain_vless_ws_peer(echo: SocketAddr) -> SecurePeer {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let local_port = addr.port();
    let state = Arc::new(PeerState::default());
    let state_task = state.clone();
    let handle = tokio::spawn(async move {
        let mut tasks = JoinSet::new();
        loop {
            tokio::select! {
                result = listener.accept() => {
                    let Ok((mut tcp, _)) = result else { break; };
                    state_task.tcp_accepted.fetch_add(1, Ordering::SeqCst);
                    let state = state_task.clone();
                    tasks.spawn(async move {
                        match handle_vless_wss(&mut tcp, echo, local_port, &state).await {
                            Ok(()) => {
                                state.protocol_completed.fetch_add(1, Ordering::SeqCst);
                            }
                            Err(e) => state.fail(e),
                        }
                    });
                }
                Some(_) = tasks.join_next() => {}
            }
        }
    });
    SecurePeer {
        addr,
        state,
        handle,
    }
}

/// Test-only SHA-1 used solely to derive the RFC 6455 Accept header. The
/// production WebSocket implementation is not called by the synthetic peer.
fn sha1_digest(data: &[u8]) -> [u8; 20] {
    let mut h = [
        0x67452301u32,
        0xEFCDAB89,
        0x98BADCFEu32,
        0x10325476,
        0xC3D2E1F0u32,
    ];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = data.to_vec();
    padded.push(0x80);
    while padded.len() % 64 != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in padded.chunks_exact(64) {
        let mut words = [0u32; 80];
        for (i, word) in words.iter_mut().take(16).enumerate() {
            let start = i * 4;
            *word = u32::from_be_bytes([
                chunk[start],
                chunk[start + 1],
                chunk[start + 2],
                chunk[start + 3],
            ]);
        }
        for i in 16..80 {
            words[i] = (words[i - 3] ^ words[i - 8] ^ words[i - 14] ^ words[i - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = h;
        for (i, &word) in words.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A827999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDCu32),
                _ => (b ^ c ^ d, 0xCA62C1D6u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(word);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }
    let mut out = [0u8; 20];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

fn base64_encode(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0];
        let b1 = *chunk.get(1).unwrap_or(&0);
        let b2 = *chunk.get(2).unwrap_or(&0);
        out.push(TABLE[(b0 >> 2) as usize] as char);
        out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[(((b1 & 0x0F) << 2) | (b2 >> 6)) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(b2 & 0x3F) as usize] as char
        } else {
            '='
        });
    }
    out
}

fn websocket_accept(key: &str) -> String {
    let mut input = key.as_bytes().to_vec();
    input.extend_from_slice(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    base64_encode(&sha1_digest(&input))
}

#[test]
fn test_peer_websocket_accept_matches_rfc6455_example() {
    // RFC 6455 section 1.3 fixed example for the peer-side accept derivation.
    assert_eq!(
        websocket_accept("dGhlIHNhbXBsZSBub25jZQ=="),
        "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
    );
}

async fn write_timed<W: AsyncWrite + Unpin>(
    writer: &mut W,
    bytes: &[u8],
    label: &str,
) -> Result<(), String> {
    timeout(IO, writer.write_all(bytes))
        .await
        .map_err(|_| format!("{label}: write timeout"))?
        .map_err(|e| format!("{label}: write failed: {e}"))?;
    timeout(IO, writer.flush())
        .await
        .map_err(|_| format!("{label}: flush timeout"))?
        .map_err(|e| format!("{label}: flush failed: {e}"))
}

async fn read_tls_head<S: AsyncRead + Unpin>(stream: &mut S) -> Result<Vec<u8>, String> {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        if head.len() >= 16 * 1024 {
            return Err("oversized WebSocket handshake header".into());
        }
        let mut byte = [0u8; 1];
        timeout(IO, stream.read_exact(&mut byte))
            .await
            .map_err(|_| "WebSocket handshake header timeout".to_string())?
            .map_err(|e| format!("WebSocket handshake header read failed: {e}"))?;
        head.push(byte[0]);
    }
    Ok(head)
}

fn validate_ws_upgrade(head: &[u8], port: u16, expected_path: &str) -> Result<String, String> {
    let text = std::str::from_utf8(head).map_err(|_| "non-UTF8 WebSocket handshake".to_string())?;
    let mut lines = text.split("\r\n");
    let expected_line = format!("GET {expected_path} HTTP/1.1");
    let request = lines.next().unwrap_or_default();
    if request != expected_line {
        return Err(format!("unexpected WebSocket request line: {request:?}"));
    }
    let mut host: Option<String> = None;
    let mut key: Option<String> = None;
    let mut version: Option<String> = None;
    let mut upgrade = false;
    let mut connection = false;
    for line in lines {
        if line.is_empty() {
            break;
        }
        let (name, value) = line
            .split_once(':')
            .ok_or_else(|| format!("malformed WebSocket header: {line:?}"))?;
        let value = value.trim();
        match name.to_ascii_lowercase().as_str() {
            "host" => host = Some(value.to_owned()),
            "upgrade"
                if value
                    .split(',')
                    .any(|token| token.trim().eq_ignore_ascii_case("websocket")) =>
            {
                upgrade = true;
            }
            "connection"
                if value
                    .split(',')
                    .any(|token| token.trim().eq_ignore_ascii_case("upgrade")) =>
            {
                connection = true;
            }
            "sec-websocket-version" => version = Some(value.to_owned()),
            "sec-websocket-key" => key = Some(value.to_owned()),
            _ => {}
        }
    }
    let expected_host = format!("127.0.0.1:{port}");
    if host.as_deref() != Some(expected_host.as_str()) {
        return Err(format!("unexpected WebSocket Host header: {host:?}"));
    }
    if !upgrade || !connection {
        return Err("WebSocket Upgrade/Connection headers missing".into());
    }
    if version.as_deref() != Some("13") {
        return Err(format!("unexpected WebSocket version: {version:?}"));
    }
    let key = key.ok_or_else(|| "WebSocket key header missing".to_string())?;
    if key.len() != 24
        || !key.ends_with("==")
        || !key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
    {
        return Err(format!("invalid WebSocket key encoding: {key:?}"));
    }
    Ok(key)
}

struct ClientFrame {
    opcode: u8,
    payload: Vec<u8>,
}

async fn ws_read_exact<R: AsyncRead + Unpin>(reader: &mut R, buf: &mut [u8]) -> Result<(), String> {
    timeout(IO, reader.read_exact(buf))
        .await
        .map_err(|_| "WebSocket client frame read timeout".to_string())?
        .map_err(|e| format!("WebSocket client frame read failed: {e}"))
        .map(|_| ())
}

/// Read one RFC 6455 client frame independently of the production decoder.
/// Client frames must be masked. Returns Ok(None) only for underlying EOF at a
/// frame boundary.
async fn read_ws_client_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<Option<ClientFrame>, String> {
    let mut first = [0u8; 1];
    match timeout(IO, reader.read(&mut first)).await {
        Err(_) => return Err("WebSocket client frame read timeout".into()),
        Ok(Err(e)) => return Err(format!("WebSocket client frame read failed: {e}")),
        Ok(Ok(0)) => return Ok(None),
        Ok(Ok(1)) => {}
        Ok(Ok(_)) => unreachable!("one-byte buffer cannot read more than one byte"),
    }
    let mut second = [0u8; 1];
    ws_read_exact(reader, &mut second).await?;
    let b0 = first[0];
    let b1 = second[0];
    if b0 & 0x70 != 0 {
        return Err(format!(
            "client frame reserved bits set: b0={b0:#x} b1={b1:#x}"
        ));
    }
    let fin = b0 & 0x80 != 0;
    let opcode = b0 & 0x0F;
    if !matches!(opcode, 0x0 | 0x1 | 0x2 | 0x8 | 0x9 | 0xA) {
        return Err(format!("unknown client WebSocket opcode {opcode:#x}"));
    }
    if b1 & 0x80 == 0 {
        return Err(format!(
            "client WebSocket frame was not masked: b0={b0:#x} b1={b1:#x}"
        ));
    }
    let len = match b1 & 0x7F {
        0..=125 => (b1 & 0x7F) as usize,
        126 => {
            let mut raw = [0u8; 2];
            ws_read_exact(reader, &mut raw).await?;
            let n = u16::from_be_bytes(raw) as usize;
            if n < 126 {
                return Err("non-minimal 16-bit WebSocket length".into());
            }
            n
        }
        127 => {
            let mut raw = [0u8; 8];
            ws_read_exact(reader, &mut raw).await?;
            let n = u64::from_be_bytes(raw);
            if n & (1 << 63) != 0 || n < 65_536 {
                return Err("invalid 64-bit WebSocket length".into());
            }
            usize::try_from(n).map_err(|_| "WebSocket length overflow".to_string())?
        }
        _ => unreachable!(),
    };
    if opcode >= 0x8 && (!fin || len > 125) {
        return Err("fragmented or oversized client control frame".into());
    }
    if len > MAX_WS_FRAME {
        return Err(format!("client WebSocket frame too large: {len}"));
    }
    let mut mask = [0u8; 4];
    ws_read_exact(reader, &mut mask).await?;
    let mut payload = vec![0u8; len];
    ws_read_exact(reader, &mut payload).await?;
    for (i, byte) in payload.iter_mut().enumerate() {
        *byte ^= mask[i % 4];
    }
    Ok(Some(ClientFrame { opcode, payload }))
}

/// Encode one complete unmasked server frame. Server frames never carry a mask.
async fn write_ws_server_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    opcode: u8,
    payload: &[u8],
) -> Result<(), String> {
    let mut frame = Vec::with_capacity(10 + payload.len());
    frame.push(0x80 | (opcode & 0x0F));
    let len = payload.len();
    if len <= 125 {
        frame.push(len as u8);
    } else if len <= u16::MAX as usize {
        frame.push(126);
        frame.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        frame.push(127);
        frame.extend_from_slice(&(len as u64).to_be_bytes());
    }
    frame.extend_from_slice(payload);
    write_timed(writer, &frame, "WebSocket server frame").await
}

/// Parse a VLESS TCP request from accumulated plaintext. Ok(None) means more
/// bytes are needed for the fixed header/address; malformed input is an error.
fn parse_vless_request(
    buf: &[u8],
    expected_uuid: &[u8; 16],
) -> Result<Option<(String, u16, usize)>, String> {
    if buf.is_empty() {
        return Ok(None);
    }
    if buf[0] != 0 {
        return Err(format!("unexpected VLESS version {}", buf[0]));
    }
    if buf.len() < 17 {
        return Ok(None);
    }
    if &buf[1..17] != expected_uuid {
        return Err("VLESS UUID mismatch".into());
    }
    if buf.len() < 18 {
        return Ok(None);
    }
    let addons_len = buf[17] as usize;
    let request_start = 18 + addons_len;
    if buf.len() < request_start + 4 {
        return Ok(None);
    }
    let request = &buf[request_start..];
    if request[0] != 1 {
        return Err(format!("unsupported VLESS command {}", request[0]));
    }
    let port = u16::from_be_bytes([request[1], request[2]]);
    match request[3] {
        1 => {
            if request.len() < 8 {
                return Ok(None);
            }
            let ip = Ipv4Addr::new(request[4], request[5], request[6], request[7]);
            Ok(Some((ip.to_string(), port, request_start + 8)))
        }
        2 => {
            if request.len() < 5 {
                return Ok(None);
            }
            let name_len = request[4] as usize;
            if name_len == 0 {
                return Err("empty VLESS domain target".into());
            }
            if request.len() < 5 + name_len {
                return Ok(None);
            }
            let host = std::str::from_utf8(&request[5..5 + name_len])
                .map_err(|_| "non-UTF8 VLESS domain target".to_string())?;
            Ok(Some((host.to_owned(), port, request_start + 5 + name_len)))
        }
        3 => {
            if request.len() < 20 {
                return Ok(None);
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&request[4..20]);
            Ok(Some((
                Ipv6Addr::from(octets).to_string(),
                port,
                request_start + 20,
            )))
        }
        other => Err(format!("unknown VLESS target address type {other}")),
    }
}

async fn handle_vless_tls(
    stream: &mut TlsStream<TcpStream>,
    echo: SocketAddr,
    state: &Arc<PeerState>,
) -> Result<(), String> {
    let mut header = Vec::new();
    let (host, port) = loop {
        let mut byte = [0u8; 1];
        timeout(IO, stream.read_exact(&mut byte))
            .await
            .map_err(|_| "VLESS TLS header read timeout".to_string())?
            .map_err(|e| format!("VLESS TLS header read failed: {e}"))?;
        header.push(byte[0]);
        if let Some((host, port, consumed)) = parse_vless_request(&header, &UUID_RAW)? {
            if consumed != header.len() {
                return Err("VLESS TLS parser did not stop at the header boundary".into());
            }
            break (host, port);
        }
        if header.len() > 512 {
            return Err("oversized VLESS TLS header".into());
        }
    };
    if host != "127.0.0.1" || port != echo.port() {
        return Err(format!(
            "unexpected VLESS TLS echo target {host}:{port}, expected local echo {}",
            echo
        ));
    }
    state.headers_ok.fetch_add(1, Ordering::SeqCst);
    let mut target = timeout(IO, TcpStream::connect((host.as_str(), port)))
        .await
        .map_err(|_| "VLESS TLS echo connect timeout".to_string())?
        .map_err(|e| format!("VLESS TLS echo connect failed: {e}"))?;
    write_timed(stream, &[0x00, 0x00], "VLESS TLS response").await?;
    if timeout(SAFETY, tokio::io::copy_bidirectional(stream, &mut target))
        .await
        .is_err()
    {
        return Err("VLESS TLS relay timed out".into());
    }
    // As in the repository's other synthetic TLS peers, the client's exact
    // echo read is the data-integrity assertion; close alert shape is ignored.
    Ok(())
}

enum WsOutbound {
    Binary(Vec<u8>),
    Pong(Vec<u8>),
    Close,
}

async fn relay_ws_client_to_target<R, W>(
    mut reader: R,
    mut target_w: W,
    outbound: mpsc::Sender<WsOutbound>,
    initial_payload: Vec<u8>,
    state: Arc<PeerState>,
) -> Result<(), String>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    if !initial_payload.is_empty() {
        write_timed(&mut target_w, &initial_payload, "WSS initial payload").await?;
    }
    loop {
        let Some(frame) = read_ws_client_frame(&mut reader).await? else {
            let _ = target_w.shutdown().await;
            break;
        };
        match frame.opcode {
            0x0 | 0x2 => {
                state.client_binary_frames.fetch_add(1, Ordering::SeqCst);
                if !frame.payload.is_empty() {
                    write_timed(&mut target_w, &frame.payload, "WSS payload to echo").await?;
                }
            }
            0x8 => {
                let _ = target_w.shutdown().await;
                break;
            }
            0x9 => {
                if outbound
                    .send(WsOutbound::Pong(frame.payload))
                    .await
                    .is_err()
                {
                    break;
                }
            }
            0xA => {}
            other => return Err(format!("unexpected client WebSocket opcode {other:#x}")),
        }
    }
    Ok(())
}

async fn relay_ws_target_to_client<R>(
    mut target_r: R,
    outbound: mpsc::Sender<WsOutbound>,
    state: Arc<PeerState>,
) -> Result<(), String>
where
    R: AsyncRead + Unpin,
{
    let mut buf = [0u8; 8192];
    loop {
        let n = timeout(IO, target_r.read(&mut buf))
            .await
            .map_err(|_| "WSS echo read timeout".to_string())?
            .map_err(|e| format!("WSS echo read failed: {e}"))?;
        if n == 0 {
            let _ = outbound.send(WsOutbound::Close).await;
            break;
        }
        state.server_binary_frames.fetch_add(1, Ordering::SeqCst);
        if outbound
            .send(WsOutbound::Binary(buf[..n].to_vec()))
            .await
            .is_err()
        {
            return Err("WebSocket writer stopped before echo payload".into());
        }
    }
    Ok(())
}

async fn relay_ws_writer<W>(
    mut writer: W,
    mut outbound: mpsc::Receiver<WsOutbound>,
) -> Result<(), String>
where
    W: AsyncWrite + Unpin,
{
    while let Some(message) = outbound.recv().await {
        match message {
            WsOutbound::Binary(payload) => {
                write_ws_server_frame(&mut writer, 0x2, &payload).await?;
            }
            WsOutbound::Pong(payload) => {
                write_ws_server_frame(&mut writer, 0xA, &payload).await?;
            }
            WsOutbound::Close => {
                // The runtime may finish and drop the TLS session immediately
                // after sending its own close frame. A failed reply write at
                // that point does not invalidate already delivered echo bytes.
                let _ = write_ws_server_frame(&mut writer, 0x8, &[0x03, 0xE8]).await;
                break;
            }
        }
    }
    Ok(())
}

async fn relay_vless_ws<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    target: TcpStream,
    initial_payload: Vec<u8>,
    state: &Arc<PeerState>,
) -> Result<(), String> {
    let (reader, writer) = tokio::io::split(&mut *stream);
    let (target_r, target_w) = target.into_split();
    let (tx, rx) = mpsc::channel(64);
    let client_tx = tx.clone();
    let target_tx = tx;
    let state_client = state.clone();
    let state_target = state.clone();
    let mut relay = Box::pin(timeout(SAFETY, async move {
        let (client, echo, wire) = tokio::join!(
            relay_ws_client_to_target(reader, target_w, client_tx, initial_payload, state_client,),
            relay_ws_target_to_client(target_r, target_tx, state_target),
            relay_ws_writer(writer, rx),
        );
        client?;
        echo?;
        wire
    }));
    relay
        .as_mut()
        .await
        .map_err(|_| "WSS relay timed out".to_string())?
}

async fn handle_vless_wss<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    echo: SocketAddr,
    server_port: u16,
    state: &Arc<PeerState>,
) -> Result<(), String> {
    let head = read_tls_head(stream).await?;
    state.handshake_requests.lock().unwrap().push(head.clone());
    let key = validate_ws_upgrade(&head, server_port, WS_PATH)?;
    let response = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: keep-alive, Upgrade\r\nServer: yone-test-peer\r\nSec-WebSocket-Accept: {}\r\n\r\n",
        websocket_accept(&key)
    );
    write_timed(stream, response.as_bytes(), "WebSocket handshake response").await?;
    state.ws_handshake_completed.fetch_add(1, Ordering::SeqCst);

    let mut header = Vec::new();
    loop {
        let Some(frame) = read_ws_client_frame(stream).await? else {
            return Err("WebSocket EOF before VLESS request".into());
        };
        match frame.opcode {
            0x0 | 0x2 => {
                state.client_binary_frames.fetch_add(1, Ordering::SeqCst);
                header.extend_from_slice(&frame.payload);
                if let Some((host, port, consumed)) = parse_vless_request(&header, &UUID_RAW)? {
                    if host != "127.0.0.1" || port != echo.port() {
                        return Err(format!(
                            "unexpected VLESS WSS echo target {host}:{port}, expected local echo {}",
                            echo
                        ));
                    }
                    let initial_payload = header.split_off(consumed);
                    state.headers_ok.fetch_add(1, Ordering::SeqCst);
                    let target = timeout(IO, TcpStream::connect((host.as_str(), port)))
                        .await
                        .map_err(|_| "WSS echo connect timeout".to_string())?
                        .map_err(|e| format!("WSS echo connect failed: {e}"))?;
                    write_ws_server_frame(stream, 0x2, &[0x00, 0x00])
                        .await
                        .map_err(|e| format!("VLESS WSS response frame: {e}"))?;
                    return relay_vless_ws(stream, target, initial_payload, state).await;
                }
                if header.len() > 512 {
                    return Err("oversized VLESS WSS header".into());
                }
            }
            0x9 => {
                write_ws_server_frame(stream, 0xA, &frame.payload)
                    .await
                    .map_err(|e| format!("WebSocket pong before VLESS header: {e}"))?;
            }
            0xA => {}
            0x8 => return Err("WebSocket closed before VLESS request".into()),
            other => {
                return Err(format!(
                    "unexpected WebSocket opcode {other:#x} before VLESS request"
                ))
            }
        }
    }
}

fn sha224_hex(data: &[u8]) -> Vec<u8> {
    let digest = Sha224::digest(data);
    let mut out = Vec::with_capacity(56);
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for byte in digest {
        out.push(HEX[usize::from(byte >> 4)]);
        out.push(HEX[usize::from(byte & 0x0f)]);
    }
    assert_eq!(out.len(), 56);
    out
}

fn parse_trojan_request(
    buf: &[u8],
    expected_password: &str,
    echo: SocketAddr,
) -> Result<Option<(String, u16, usize)>, String> {
    if buf.len() < 58 {
        return Ok(None);
    }
    if buf[..56] != sha224_hex(expected_password.as_bytes()) {
        return Err("Trojan password digest mismatch".into());
    }
    if &buf[56..58] != b"\r\n" {
        return Err("missing CRLF after Trojan password digest".into());
    }
    if buf.len() < 60 {
        return Ok(None);
    }
    if buf[58] != 1 {
        return Err(format!("unexpected Trojan command {:#x}", buf[58]));
    }
    if buf[59] != 1 {
        return Err(format!(
            "unexpected Trojan address type {} for local echo target",
            buf[59]
        ));
    }
    if buf.len() < 68 {
        return Ok(None);
    }
    let ip = Ipv4Addr::new(buf[60], buf[61], buf[62], buf[63]);
    let port = u16::from_be_bytes([buf[64], buf[65]]);
    if &buf[66..68] != b"\r\n" {
        return Err("missing CRLF after Trojan request target".into());
    }
    if ip != Ipv4Addr::LOCALHOST || port != echo.port() {
        return Err(format!(
            "unexpected Trojan target {ip}:{port}, expected local echo {echo}"
        ));
    }
    Ok(Some((ip.to_string(), port, 68)))
}

async fn handle_trojan_wss(
    stream: &mut TlsStream<TcpStream>,
    echo: SocketAddr,
    server_port: u16,
    state: &Arc<PeerState>,
) -> Result<(), String> {
    let head = read_tls_head(stream).await?;
    state.handshake_requests.lock().unwrap().push(head.clone());
    let key = validate_ws_upgrade(&head, server_port, TROJAN_WS_PATH)?;
    let response = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: keep-alive, Upgrade\r\nServer: yone-test-peer\r\nSec-WebSocket-Accept: {}\r\n\r\n",
        websocket_accept(&key)
    );
    write_timed(stream, response.as_bytes(), "WebSocket handshake response").await?;
    state.ws_handshake_completed.fetch_add(1, Ordering::SeqCst);
    let mut header = Vec::new();
    loop {
        let Some(frame) = read_ws_client_frame(stream).await? else {
            return Err("WebSocket EOF before Trojan request".into());
        };
        match frame.opcode {
            0x0 | 0x2 => {
                state.client_binary_frames.fetch_add(1, Ordering::SeqCst);
                header.extend_from_slice(&frame.payload);
                if let Some((host, port, consumed)) =
                    parse_trojan_request(&header, TROJAN_PASSWORD, echo)?
                {
                    let initial_payload = header.split_off(consumed);
                    state.headers_ok.fetch_add(1, Ordering::SeqCst);
                    let target = timeout(IO, TcpStream::connect((host.as_str(), port)))
                        .await
                        .map_err(|_| "Trojan WSS echo connect timeout".to_string())?
                        .map_err(|e| format!("Trojan WSS echo connect failed: {e}"))?;
                    return relay_vless_ws(stream, target, initial_payload, state).await;
                }
                if header.len() > 512 {
                    return Err("oversized Trojan WSS header".into());
                }
            }
            0x9 => {
                write_ws_server_frame(stream, 0xA, &frame.payload)
                    .await
                    .map_err(|e| format!("WebSocket pong before Trojan header: {e}"))?;
            }
            0xA => {}
            0x8 => return Err("WebSocket closed before Trojan request".into()),
            other => {
                return Err(format!(
                    "unexpected WebSocket opcode {other:#x} before Trojan request"
                ))
            }
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn vless_over_tls_trusted_custom_ca_forwards_http_and_socks_echo() {
    let echo = spawn_echo().await;
    let peer = spawn_secure_peer(SecureKind::Tls, echo.addr).await;
    let proxy = format!(
        "{{name: vless-tls, type: vless, server: 127.0.0.1, port: {}, uuid: {UUID}, tls: true, sni: localhost}}",
        peer.addr.port()
    );
    let source = yaml(&proxy, "  - MATCH,vless-tls\n");
    let engine = engine_for(&source, TrustAnchors::Custom(vec![TEST_CA.to_vec()]));
    let inbound = started(&engine).await;

    let first: Vec<u8> = (0..40_019usize)
        .map(|i| ((i * 17 + i / 197 + 11) % 256) as u8)
        .collect();
    let second: Vec<u8> = (0..521usize).map(|i| ((i * 29 + 7) % 256) as u8).collect();
    let mut total = 0u64;
    for (index, (kind, payload)) in [("http", first), ("socks", second)].into_iter().enumerate() {
        let mut tunnel = if kind == "http" {
            let authority = format!("127.0.0.1:{}", echo.addr.port());
            let (stream, head) = http_connect(inbound, &authority).await;
            assert!(
                head.starts_with(b"HTTP/1.1 200 "),
                "VLESS over TLS CONNECT failed: {}",
                String::from_utf8_lossy(&head)
            );
            stream
        } else {
            let (stream, reply) = socks_connect(inbound, "127.0.0.1", echo.addr.port()).await;
            assert_eq!(reply[1], 0, "VLESS over TLS SOCKS5 failed: {reply:?}");
            stream
        };
        timeout(IO, tunnel.write_all(&payload))
            .await
            .expect("VLESS TLS payload write timeout")
            .unwrap();
        let mut echoed = vec![0u8; payload.len()];
        timeout(IO, tunnel.read_exact(&mut echoed))
            .await
            .expect("VLESS TLS echo read timeout")
            .expect("VLESS TLS early EOF");
        assert_eq!(echoed, payload, "{kind}: VLESS over TLS echo changed");
        timeout(IO, tunnel.shutdown())
            .await
            .expect("VLESS TLS shutdown timeout")
            .unwrap();
        let mut tail = Vec::new();
        timeout(IO, tunnel.read_to_end(&mut tail))
            .await
            .expect("VLESS TLS tail read timeout")
            .expect("VLESS TLS tail read failed");
        assert!(
            tail.is_empty(),
            "{kind}: unexpected trailing bytes after VLESS TLS echo: {tail:?}"
        );
        drop(tunnel);

        let count = (index + 1) as u64;
        total += payload.len() as u64;
        let stats = wait_stats(&engine, kind, |s| s.legacy.proxied == count).await;
        assert_eq!(
            (
                stats.legacy.accepted,
                stats.legacy.direct,
                stats.legacy.proxied,
                stats.legacy.failed,
                stats.legacy.unsupported,
                stats.legacy.named_failed,
                stats.legacy.cancelled,
            ),
            (count, 0, count, 0, 0, 0, 0),
            "{kind}: {stats:?}"
        );
        assert_eq!(
            (stats.legacy.bytes_up, stats.legacy.bytes_down),
            (total, total),
            "{kind}: VLESS TLS plaintext accounting"
        );
        let node = stats.by_node.get("vless-tls").expect("vless-tls stats");
        assert_eq!(
            (
                node.sessions,
                node.succeeded,
                node.failed,
                node.unsupported,
                node.cancelled,
                node.bytes_up,
                node.bytes_down,
            ),
            (count, count, 0, 0, 0, total, total)
        );
        assert_eq!(
            stats.by_protocol.get("vless").map(|p| (
                p.sessions,
                p.succeeded,
                p.failed,
                p.bytes_up,
                p.bytes_down,
            )),
            Some((count, count, 0, total, total))
        );
    }
    wait_counter(&peer.state.headers_ok, 2, "VLESS TLS parsed headers").await;
    wait_counter(
        &peer.state.protocol_completed,
        2,
        "VLESS TLS completed relays",
    )
    .await;
    assert_eq!(
        (
            peer.state.tcp_accepted.load(Ordering::SeqCst),
            peer.state.tls_completed.load(Ordering::SeqCst),
            peer.state.headers_ok.load(Ordering::SeqCst),
            peer.state.protocol_completed.load(Ordering::SeqCst),
            peer.state.ws_handshake_completed.load(Ordering::SeqCst),
            peer.state.client_binary_frames.load(Ordering::SeqCst),
        ),
        (2, 2, 2, 2, 0, 0),
        "two authenticated TLS connections carried raw VLESS, not WebSocket frames"
    );
    peer.state.assert_clean();
    assert_eq!(echo.hits.load(Ordering::SeqCst), 2);
    for rendered in [
        serde_json::to_string(&engine.status()).unwrap(),
        format!("{:?}", engine.status()),
    ] {
        assert!(
            !rendered.contains(UUID),
            "VLESS TLS UUID leaked in status/debug"
        );
    }
    let stopped = timeout(IO, engine.stop()).await.expect("stop timeout");
    assert_eq!(stopped.state, "stopped");
    for rendered in [
        serde_json::to_string(&stopped).unwrap(),
        format!("{:?}", stopped),
    ] {
        assert!(!rendered.contains(UUID), "VLESS UUID leaked after stop");
    }
    peer.close();
    echo.close();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn vless_over_wss_trusted_custom_ca_frames_and_echoes_masked_payload() {
    let echo = spawn_echo().await;
    let peer = spawn_secure_peer(SecureKind::Wss, echo.addr).await;
    let proxy = format!(
        "{{name: vless-wss, type: vless, server: 127.0.0.1, port: {}, uuid: {UUID}, tls: true, sni: localhost, network: ws, ws-opts: {{path: {WS_PATH}}}}}",
        peer.addr.port()
    );
    let source = yaml(&proxy, "  - MATCH,vless-wss\n");
    let engine = engine_for(&source, TrustAnchors::Custom(vec![TEST_CA.to_vec()]));
    let inbound = started(&engine).await;
    let payload: Vec<u8> = (0..40_021usize)
        .map(|i| ((i * 37 + i / 211 + 5) % 256) as u8)
        .collect();
    let authority = format!("127.0.0.1:{}", echo.addr.port());
    let (mut tunnel, head) = http_connect(inbound, &authority).await;
    assert!(
        head.starts_with(b"HTTP/1.1 200 "),
        "VLESS over WSS CONNECT failed: {}",
        String::from_utf8_lossy(&head)
    );
    timeout(IO, tunnel.write_all(&payload))
        .await
        .expect("VLESS WSS payload write timeout")
        .unwrap();
    let mut echoed = vec![0u8; payload.len()];
    timeout(IO, tunnel.read_exact(&mut echoed))
        .await
        .expect("VLESS WSS echo read timeout")
        .expect("VLESS WSS early EOF");
    assert_eq!(echoed, payload, "VLESS over WSS echo changed");
    timeout(IO, tunnel.shutdown())
        .await
        .expect("VLESS WSS shutdown timeout")
        .unwrap();
    let mut tail = Vec::new();
    timeout(IO, tunnel.read_to_end(&mut tail))
        .await
        .expect("VLESS WSS tail read timeout")
        .expect("VLESS WSS tail read failed");
    assert!(
        tail.is_empty(),
        "unexpected trailing bytes after VLESS WSS echo: {tail:?}"
    );
    drop(tunnel);

    let stats = wait_stats(&engine, "vless-wss", |s| s.legacy.proxied == 1).await;
    assert_eq!(
        (
            stats.legacy.accepted,
            stats.legacy.direct,
            stats.legacy.proxied,
            stats.legacy.failed,
            stats.legacy.unsupported,
            stats.legacy.named_failed,
            stats.legacy.cancelled,
        ),
        (1, 0, 1, 0, 0, 0, 0),
        "{stats:?}"
    );
    assert_eq!(
        (stats.legacy.bytes_up, stats.legacy.bytes_down),
        (payload.len() as u64, payload.len() as u64),
        "VLESS WSS plaintext accounting"
    );
    let node = stats.by_node.get("vless-wss").expect("vless-wss stats");
    assert_eq!(
        (
            node.sessions,
            node.succeeded,
            node.failed,
            node.unsupported,
            node.cancelled,
            node.bytes_up,
            node.bytes_down,
        ),
        (1, 1, 0, 0, 0, payload.len() as u64, payload.len() as u64)
    );
    assert_eq!(
        stats.by_protocol.get("vless").map(|p| (
            p.sessions,
            p.succeeded,
            p.failed,
            p.bytes_up,
            p.bytes_down,
        )),
        Some((1, 1, 0, payload.len() as u64, payload.len() as u64))
    );
    wait_counter(&peer.state.headers_ok, 1, "VLESS WSS parsed header").await;
    wait_counter(
        &peer.state.protocol_completed,
        1,
        "VLESS WSS completed relay",
    )
    .await;
    assert_eq!(
        (
            peer.state.tcp_accepted.load(Ordering::SeqCst),
            peer.state.tls_completed.load(Ordering::SeqCst),
            peer.state.ws_handshake_completed.load(Ordering::SeqCst),
            peer.state.headers_ok.load(Ordering::SeqCst),
            peer.state.protocol_completed.load(Ordering::SeqCst),
        ),
        (1, 1, 1, 1, 1)
    );
    let client_frames = peer.state.client_binary_frames.load(Ordering::SeqCst);
    let server_frames = peer.state.server_binary_frames.load(Ordering::SeqCst);
    assert!(
        client_frames >= 3,
        "large payload must traverse multiple masked client frames, saw {client_frames}"
    );
    assert!(
        server_frames >= 2,
        "large echo must return across multiple unmasked server frames, saw {server_frames}"
    );
    peer.state.assert_clean();
    assert_eq!(echo.hits.load(Ordering::SeqCst), 1);
    for rendered in [
        serde_json::to_string(&engine.status()).unwrap(),
        format!("{:?}", engine.status()),
    ] {
        assert!(
            !rendered.contains(UUID),
            "VLESS WSS UUID leaked in status/debug"
        );
    }
    let stopped = timeout(IO, engine.stop()).await.expect("stop timeout");
    assert_eq!(stopped.state, "stopped");
    for rendered in [
        serde_json::to_string(&stopped).unwrap(),
        format!("{:?}", stopped),
    ] {
        assert!(!rendered.contains(UUID), "VLESS UUID leaked after stop");
    }
    peer.close();
    echo.close();
}

async fn assert_secure_vless_refused(
    kind: SecureKind,
    trust: TrustAnchors,
    node: &str,
    label: &str,
) {
    let echo = spawn_echo().await;
    let peer = spawn_secure_peer(kind, echo.addr).await;
    let proxy = match kind {
        SecureKind::Tls => format!(
            "{{name: {node}, type: vless, server: 127.0.0.1, port: {}, uuid: {UUID}, tls: true, sni: localhost}}",
            peer.addr.port()
        ),
        SecureKind::Wss => format!(
            "{{name: {node}, type: vless, server: 127.0.0.1, port: {}, uuid: {UUID}, tls: true, sni: localhost, network: ws, ws-opts: {{path: {WS_PATH}}}}}",
            peer.addr.port()
        ),
        SecureKind::TrojanWss => {
            panic!("VLESS refusal helper does not construct a Trojan proxy")
        }
    };
    let source = yaml(&proxy, &format!("  - MATCH,{node}\n"));
    let engine = engine_for(&source, trust);
    let inbound = started(&engine).await;
    let authority = format!("127.0.0.1:{}", echo.addr.port());
    let (stream, head) = http_connect(inbound, &authority).await;
    assert!(
        head.starts_with(b"HTTP/1.1 502 "),
        "{label}: secure VLESS with rejected trust must fail with 502, got {}",
        String::from_utf8_lossy(&head)
    );
    drop(stream);
    let stats = wait_stats(&engine, label, |s| s.legacy.failed == 1).await;
    assert_eq!(
        (
            stats.legacy.accepted,
            stats.legacy.direct,
            stats.legacy.proxied,
            stats.legacy.failed,
            stats.legacy.unsupported,
            stats.legacy.named_failed,
            stats.legacy.cancelled,
        ),
        (1, 0, 0, 1, 0, 1, 0),
        "{label}: {stats:?}"
    );
    let node_stats = stats.by_node.get(node).expect("failed VLESS node stats");
    assert_eq!(
        (
            node_stats.sessions,
            node_stats.succeeded,
            node_stats.failed,
            node_stats.unsupported,
        ),
        (1, 0, 1, 0),
        "{label}: {node_stats:?}"
    );
    assert_eq!(
        stats
            .by_protocol
            .get("vless")
            .map(|p| (p.sessions, p.succeeded, p.failed, p.unsupported,)),
        Some((1, 0, 1, 0)),
        "{label}: protocol breakdown"
    );
    wait_counter(
        &peer.state.tcp_accepted,
        1,
        &format!("{label}: peer saw the attempted handshake"),
    )
    .await;
    // Give the peer task a moment to observe the rejected TLS handshake, as in
    // the existing custom-anchor tests. No protocol bytes may follow.
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(
        (
            peer.state.tls_completed.load(Ordering::SeqCst),
            peer.state.ws_handshake_completed.load(Ordering::SeqCst),
            peer.state.headers_ok.load(Ordering::SeqCst),
            peer.state.protocol_completed.load(Ordering::SeqCst),
            peer.state.client_binary_frames.load(Ordering::SeqCst),
            peer.state.server_binary_frames.load(Ordering::SeqCst),
        ),
        (0, 0, 0, 0, 0, 0),
        "{label}: untrusted client must not complete TLS, WebSocket or VLESS"
    );
    assert_eq!(
        echo.hits.load(Ordering::SeqCst),
        0,
        "{label}: rejected trust must never fall back to DIRECT echo target"
    );
    for rendered in [
        serde_json::to_string(&engine.status()).unwrap(),
        format!("{:?}", engine.status()),
    ] {
        assert!(
            !rendered.contains(UUID),
            "{label}: VLESS UUID leaked in status/debug"
        );
    }
    let stopped = timeout(IO, engine.stop()).await.expect("stop timeout");
    assert_eq!(stopped.state, "stopped");
    for rendered in [
        serde_json::to_string(&stopped).unwrap(),
        format!("{:?}", stopped),
    ] {
        assert!(!rendered.contains(UUID), "{label}: UUID leaked after stop");
    }
    peer.close();
    echo.close();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn vless_over_tls_refuses_default_and_wrong_custom_anchor_without_direct_fallback() {
    assert_secure_vless_refused(
        SecureKind::Tls,
        TrustAnchors::Webpki,
        "vless-tls-webpki",
        "VLESS TLS with default WebPKI",
    )
    .await;
    assert_secure_vless_refused(
        SecureKind::Tls,
        TrustAnchors::Custom(vec![UNTRUSTED_CA.to_vec()]),
        "vless-tls-wrong-ca",
        "VLESS TLS with wrong custom CA",
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn vless_over_wss_refuses_default_and_wrong_custom_anchor_without_direct_fallback() {
    assert_secure_vless_refused(
        SecureKind::Wss,
        TrustAnchors::Webpki,
        "vless-wss-webpki",
        "VLESS WSS with default WebPKI",
    )
    .await;
    assert_secure_vless_refused(
        SecureKind::Wss,
        TrustAnchors::Custom(vec![UNTRUSTED_CA.to_vec()]),
        "vless-wss-wrong-ca",
        "VLESS WSS with wrong custom CA",
    )
    .await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn trojan_over_wss_trusted_custom_ca_frames_and_echoes_masked_payload() {
    let echo = spawn_echo().await;
    let peer = spawn_secure_peer(SecureKind::TrojanWss, echo.addr).await;
    let proxy = format!(
        "{{name: trojan-wss, type: trojan, server: 127.0.0.1, port: {}, password: {TROJAN_PASSWORD}, tls: true, sni: localhost, network: ws, ws-opts: {{path: {TROJAN_WS_PATH}}}}}",
        peer.addr.port()
    );
    let source = yaml(&proxy, "  - MATCH,trojan-wss\n");
    let engine = engine_for(&source, TrustAnchors::Custom(vec![TEST_CA.to_vec()]));
    let inbound = started(&engine).await;
    let payload: Vec<u8> = (0..40_021usize)
        .map(|i| ((i * 53 + i / 173 + 17) % 256) as u8)
        .collect();
    let authority = format!("127.0.0.1:{}", echo.addr.port());
    let (mut tunnel, head) = http_connect(inbound, &authority).await;
    assert!(
        head.starts_with(b"HTTP/1.1 200 "),
        "Trojan over WSS CONNECT failed: {}",
        String::from_utf8_lossy(&head)
    );
    timeout(IO, tunnel.write_all(&payload))
        .await
        .expect("Trojan WSS payload write timeout")
        .unwrap();
    let mut echoed = vec![0u8; payload.len()];
    timeout(IO, tunnel.read_exact(&mut echoed))
        .await
        .expect("Trojan WSS echo read timeout")
        .expect("Trojan WSS early EOF");
    assert_eq!(echoed, payload, "Trojan over WSS echo changed");
    timeout(IO, tunnel.shutdown())
        .await
        .expect("Trojan WSS shutdown timeout")
        .unwrap();
    let mut tail = Vec::new();
    timeout(IO, tunnel.read_to_end(&mut tail))
        .await
        .expect("Trojan WSS tail read timeout")
        .expect("Trojan WSS tail read failed");
    assert!(
        tail.is_empty(),
        "unexpected trailing bytes after Trojan WSS echo: {tail:?}"
    );
    drop(tunnel);
    let stats = wait_stats(&engine, "trojan-wss", |s| s.legacy.proxied == 1).await;
    assert_eq!(
        (
            stats.legacy.accepted,
            stats.legacy.direct,
            stats.legacy.proxied,
            stats.legacy.failed,
            stats.legacy.unsupported,
            stats.legacy.named_failed,
            stats.legacy.cancelled,
        ),
        (1, 0, 1, 0, 0, 0, 0),
        "{stats:?}"
    );
    assert_eq!(
        (stats.legacy.bytes_up, stats.legacy.bytes_down),
        (payload.len() as u64, payload.len() as u64),
        "Trojan WSS plaintext accounting"
    );
    let node = stats.by_node.get("trojan-wss").expect("trojan-wss stats");
    assert_eq!(
        (
            node.sessions,
            node.succeeded,
            node.failed,
            node.unsupported,
            node.cancelled,
            node.bytes_up,
            node.bytes_down,
        ),
        (1, 1, 0, 0, 0, payload.len() as u64, payload.len() as u64)
    );
    assert_eq!(
        stats.by_protocol.get("trojan").map(|p| (
            p.sessions,
            p.succeeded,
            p.failed,
            p.bytes_up,
            p.bytes_down,
        )),
        Some((1, 1, 0, payload.len() as u64, payload.len() as u64))
    );
    wait_counter(&peer.state.headers_ok, 1, "Trojan WSS parsed header").await;
    wait_counter(
        &peer.state.protocol_completed,
        1,
        "Trojan WSS completed relay",
    )
    .await;
    assert_eq!(
        (
            peer.state.tcp_accepted.load(Ordering::SeqCst),
            peer.state.tls_completed.load(Ordering::SeqCst),
            peer.state.ws_handshake_completed.load(Ordering::SeqCst),
            peer.state.headers_ok.load(Ordering::SeqCst),
            peer.state.protocol_completed.load(Ordering::SeqCst),
        ),
        (1, 1, 1, 1, 1)
    );
    let client_frames = peer.state.client_binary_frames.load(Ordering::SeqCst);
    let server_frames = peer.state.server_binary_frames.load(Ordering::SeqCst);
    assert!(
        client_frames >= 3,
        "large payload must traverse multiple masked client frames, saw {client_frames}"
    );
    assert!(
        server_frames >= 2,
        "large echo must return across multiple unmasked server frames, saw {server_frames}"
    );
    peer.state.assert_clean();
    assert_eq!(echo.hits.load(Ordering::SeqCst), 1);
    for rendered in [
        serde_json::to_string(&engine.status()).unwrap(),
        format!("{:?}", engine.status()),
    ] {
        assert!(
            !rendered.contains(TROJAN_PASSWORD),
            "Trojan WSS password leaked in status/debug"
        );
    }
    let stopped = timeout(IO, engine.stop()).await.expect("stop timeout");
    assert_eq!(stopped.state, "stopped");
    for rendered in [
        serde_json::to_string(&stopped).unwrap(),
        format!("{:?}", stopped),
    ] {
        assert!(
            !rendered.contains(TROJAN_PASSWORD),
            "Trojan WSS password leaked after stop"
        );
    }
    peer.close();
    echo.close();
}
async fn assert_trojan_wss_refused(trust: TrustAnchors, node: &str, label: &str) {
    let echo = spawn_echo().await;
    let peer = spawn_secure_peer(SecureKind::TrojanWss, echo.addr).await;
    let proxy = format!(
        "{{name: {node}, type: trojan, server: 127.0.0.1, port: {}, password: {TROJAN_PASSWORD}, tls: true, sni: localhost, network: ws, ws-opts: {{path: {TROJAN_WS_PATH}}}}}",
        peer.addr.port()
    );
    let source = yaml(&proxy, &format!("  - MATCH,{node}\n"));
    let engine = engine_for(&source, trust);
    let inbound = started(&engine).await;
    let authority = format!("127.0.0.1:{}", echo.addr.port());
    let (stream, head) = http_connect(inbound, &authority).await;
    assert!(
        head.starts_with(b"HTTP/1.1 502 "),
        "{label}: Trojan WSS with rejected trust must fail with 502, got {}",
        String::from_utf8_lossy(&head)
    );
    drop(stream);
    let stats = wait_stats(&engine, label, |s| s.legacy.failed == 1).await;
    assert_eq!(
        (
            stats.legacy.accepted,
            stats.legacy.direct,
            stats.legacy.proxied,
            stats.legacy.failed,
            stats.legacy.unsupported,
            stats.legacy.named_failed,
            stats.legacy.cancelled,
        ),
        (1, 0, 0, 1, 0, 1, 0),
        "{label}: {stats:?}"
    );
    let node_stats = stats.by_node.get(node).expect("failed Trojan node stats");
    assert_eq!(
        (
            node_stats.sessions,
            node_stats.succeeded,
            node_stats.failed,
            node_stats.unsupported,
        ),
        (1, 0, 1, 0),
        "{label}: {node_stats:?}"
    );
    assert_eq!(
        stats
            .by_protocol
            .get("trojan")
            .map(|p| (p.sessions, p.succeeded, p.failed, p.unsupported)),
        Some((1, 0, 1, 0)),
        "{label}: protocol breakdown"
    );
    wait_counter(
        &peer.state.tcp_accepted,
        1,
        &format!("{label}: attempted TCP"),
    )
    .await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(
        (
            peer.state.tls_completed.load(Ordering::SeqCst),
            peer.state.ws_handshake_completed.load(Ordering::SeqCst),
            peer.state.headers_ok.load(Ordering::SeqCst),
            peer.state.protocol_completed.load(Ordering::SeqCst),
            peer.state.client_binary_frames.load(Ordering::SeqCst),
            peer.state.server_binary_frames.load(Ordering::SeqCst),
        ),
        (0, 0, 0, 0, 0, 0),
        "{label}: rejected trust must not advance TLS, WebSocket or Trojan"
    );
    assert_eq!(
        echo.hits.load(Ordering::SeqCst),
        0,
        "{label}: rejected trust must never fall back to DIRECT echo target"
    );
    for rendered in [
        serde_json::to_string(&engine.status()).unwrap(),
        format!("{:?}", engine.status()),
    ] {
        assert!(
            !rendered.contains(TROJAN_PASSWORD),
            "{label}: password leaked"
        );
    }
    let stopped = timeout(IO, engine.stop()).await.expect("stop timeout");
    assert_eq!(stopped.state, "stopped");
    for rendered in [
        serde_json::to_string(&stopped).unwrap(),
        format!("{:?}", stopped),
    ] {
        assert!(
            !rendered.contains(TROJAN_PASSWORD),
            "{label}: password leaked after stop"
        );
    }
    peer.close();
    echo.close();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn trojan_over_wss_refuses_default_and_wrong_custom_anchor_without_direct_fallback() {
    assert_trojan_wss_refused(
        TrustAnchors::Webpki,
        "trojan-wss-webpki",
        "Trojan WSS with default WebPKI",
    )
    .await;
    assert_trojan_wss_refused(
        TrustAnchors::Custom(vec![UNTRUSTED_CA.to_vec()]),
        "trojan-wss-wrong-ca",
        "Trojan WSS with wrong custom CA",
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn vless_over_wss_trusted_custom_headers_are_exactly_appended_and_redacted() {
    let echo = spawn_echo().await;
    let peer = spawn_secure_peer(SecureKind::Wss, echo.addr).await;
    let port = peer.addr.port();
    let proxy = format!(
        "name: vless-wss-headers\n    type: vless\n    server: 127.0.0.1\n    port: {port}\n    uuid: {UUID}\n    tls: true\n    sni: localhost\n    network: ws\n    ws-opts:\n      path: {WS_PATH}\n      headers:\n        X-Trace: \"alpha  beta\"\n        Authorization: \"Bearer synthetic-ws-header-secret\"\n        Cookie: \"session=opaque-cookie-value; theme=dark\"\n        Origin: \"https://origin.example\"\n        X-API-Key: \"synthetic-key-value\"\n"
    );
    let source = yaml(&proxy, "  - MATCH,vless-wss-headers\n");
    let engine = engine_for(&source, TrustAnchors::Custom(vec![TEST_CA.to_vec()]));
    let inbound = started(&engine).await;
    let payload = b"VLESS WSS custom headers echo payload";
    let authority = format!("127.0.0.1:{}", echo.addr.port());
    let (mut tunnel, head) = http_connect(inbound, &authority).await;
    assert!(
        head.starts_with(b"HTTP/1.1 200 "),
        "VLESS WSS custom-header CONNECT failed: {}",
        String::from_utf8_lossy(&head)
    );
    timeout(IO, tunnel.write_all(payload))
        .await
        .expect("VLESS WSS custom-header write timeout")
        .unwrap();
    let mut echoed = vec![0u8; payload.len()];
    timeout(IO, tunnel.read_exact(&mut echoed))
        .await
        .expect("VLESS WSS custom-header echo timeout")
        .expect("VLESS WSS custom-header early EOF");
    assert_eq!(echoed, payload);
    timeout(IO, tunnel.shutdown())
        .await
        .expect("VLESS WSS custom-header shutdown timeout")
        .unwrap();
    let mut tail = Vec::new();
    timeout(IO, tunnel.read_to_end(&mut tail))
        .await
        .expect("VLESS WSS custom-header tail timeout")
        .expect("VLESS WSS custom-header tail read");
    assert!(
        tail.is_empty(),
        "unexpected VLESS WSS trailing bytes: {tail:?}"
    );
    drop(tunnel);
    let stats = wait_stats(&engine, "vless-wss-headers", |s| s.legacy.proxied == 1).await;
    assert_eq!(
        (
            stats.legacy.accepted,
            stats.legacy.direct,
            stats.legacy.proxied,
            stats.legacy.failed,
            stats.legacy.unsupported,
            stats.legacy.named_failed,
            stats.legacy.cancelled
        ),
        (1, 0, 1, 0, 0, 0, 0),
        "{stats:?}"
    );
    assert_eq!(
        (stats.legacy.bytes_up, stats.legacy.bytes_down),
        (payload.len() as u64, payload.len() as u64)
    );
    wait_counter(&peer.state.headers_ok, 1, "VLESS WSS custom headers").await;
    wait_counter(
        &peer.state.protocol_completed,
        1,
        "VLESS WSS custom headers relay",
    )
    .await;
    assert_eq!(
        (
            peer.state.tcp_accepted.load(Ordering::SeqCst),
            peer.state.tls_completed.load(Ordering::SeqCst),
            peer.state.ws_handshake_completed.load(Ordering::SeqCst),
            peer.state.headers_ok.load(Ordering::SeqCst),
            peer.state.protocol_completed.load(Ordering::SeqCst)
        ),
        (1, 1, 1, 1, 1)
    );
    assert_eq!(echo.hits.load(Ordering::SeqCst), 1);
    peer.state.assert_clean();
    let captures = peer.state.handshake_requests.lock().unwrap().clone();
    assert_eq!(captures.len(), 1);
    let prefix = format!("GET {WS_PATH} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: ");
    let custom_tail = "\r\nSec-WebSocket-Version: 13\r\nAuthorization: Bearer synthetic-ws-header-secret\r\nCookie: session=opaque-cookie-value; theme=dark\r\nOrigin: https://origin.example\r\nX-API-Key: synthetic-key-value\r\nX-Trace: alpha  beta\r\n\r\n";
    let raw = &captures[0];
    assert!(
        raw.starts_with(prefix.as_bytes()),
        "unexpected VLESS WSS fixed headers: {}",
        String::from_utf8_lossy(raw)
    );
    assert!(
        raw.ends_with(custom_tail.as_bytes()),
        "unexpected VLESS WSS custom headers: {}",
        String::from_utf8_lossy(raw)
    );
    let key = &raw[prefix.len()..raw.len() - custom_tail.len()];
    assert_eq!(
        key.len(),
        24,
        "WebSocket key must be one standard base64 nonce"
    );
    assert!(key
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=')));
    for rendered in [
        serde_json::to_string(&engine.status()).unwrap(),
        format!("{:?}", engine.status()),
    ] {
        for secret in [
            "synthetic-ws-header-secret",
            "opaque-cookie-value",
            "synthetic-key-value",
            "alpha  beta",
            "X-API-Key",
            "Authorization",
        ] {
            assert!(
                !rendered.contains(secret),
                "VLESS WSS custom header material leaked: {secret}"
            );
        }
    }
    let stopped = timeout(IO, engine.stop()).await.expect("stop timeout");
    assert_eq!(stopped.state, "stopped");
    for rendered in [
        serde_json::to_string(&stopped).unwrap(),
        format!("{:?}", stopped),
    ] {
        for secret in [
            "synthetic-ws-header-secret",
            "opaque-cookie-value",
            "synthetic-key-value",
            "alpha  beta",
        ] {
            assert!(
                !rendered.contains(secret),
                "VLESS WSS custom header material leaked after stop: {secret}"
            );
        }
    }
    peer.close();
    echo.close();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn trojan_over_wss_trusted_custom_headers_preserve_order_empty_value_and_redaction() {
    let echo = spawn_echo().await;
    let peer = spawn_secure_peer(SecureKind::TrojanWss, echo.addr).await;
    let port = peer.addr.port();
    let proxy = format!(
        "name: trojan-wss-headers\n    type: trojan\n    server: 127.0.0.1\n    port: {port}\n    password: {TROJAN_PASSWORD}\n    tls: true\n    sni: localhost\n    network: ws\n    ws-opts:\n      path: {TROJAN_WS_PATH}\n      headers:\n        X-Trace: \"gamma  delta\"\n        Origin: \"https://trojan-origin.example\"\n        X-Empty: \"\"\n        Authorization: \"Bearer synthetic-trojan-wss-header-secret\"\n"
    );
    let source = yaml(&proxy, "  - MATCH,trojan-wss-headers\n");
    let engine = engine_for(&source, TrustAnchors::Custom(vec![TEST_CA.to_vec()]));
    let inbound = started(&engine).await;
    let payload: Vec<u8> = (0..1_537usize)
        .map(|i| ((i * 29 + i / 31 + 7) % 256) as u8)
        .collect();
    let authority = format!("127.0.0.1:{}", echo.addr.port());
    let (mut tunnel, head) = http_connect(inbound, &authority).await;
    assert!(
        head.starts_with(b"HTTP/1.1 200 "),
        "Trojan WSS custom-header CONNECT failed: {}",
        String::from_utf8_lossy(&head)
    );
    timeout(IO, tunnel.write_all(&payload))
        .await
        .expect("Trojan WSS custom-header write timeout")
        .unwrap();
    let mut echoed = vec![0u8; payload.len()];
    timeout(IO, tunnel.read_exact(&mut echoed))
        .await
        .expect("Trojan WSS custom-header echo timeout")
        .expect("Trojan WSS custom-header early EOF");
    assert_eq!(echoed, payload);
    timeout(IO, tunnel.shutdown())
        .await
        .expect("Trojan WSS custom-header shutdown timeout")
        .unwrap();
    let mut tail = Vec::new();
    timeout(IO, tunnel.read_to_end(&mut tail))
        .await
        .expect("Trojan WSS custom-header tail timeout")
        .expect("Trojan WSS custom-header tail read");
    assert!(
        tail.is_empty(),
        "unexpected Trojan WSS trailing bytes: {tail:?}"
    );
    drop(tunnel);
    let stats = wait_stats(&engine, "trojan-wss-headers", |s| s.legacy.proxied == 1).await;
    assert_eq!(
        (
            stats.legacy.accepted,
            stats.legacy.direct,
            stats.legacy.proxied,
            stats.legacy.failed,
            stats.legacy.unsupported,
            stats.legacy.named_failed,
            stats.legacy.cancelled
        ),
        (1, 0, 1, 0, 0, 0, 0),
        "{stats:?}"
    );
    assert_eq!(
        (stats.legacy.bytes_up, stats.legacy.bytes_down),
        (payload.len() as u64, payload.len() as u64)
    );
    wait_counter(&peer.state.headers_ok, 1, "Trojan WSS custom headers").await;
    wait_counter(
        &peer.state.protocol_completed,
        1,
        "Trojan WSS custom headers relay",
    )
    .await;
    assert_eq!(
        (
            peer.state.tcp_accepted.load(Ordering::SeqCst),
            peer.state.tls_completed.load(Ordering::SeqCst),
            peer.state.ws_handshake_completed.load(Ordering::SeqCst),
            peer.state.headers_ok.load(Ordering::SeqCst),
            peer.state.protocol_completed.load(Ordering::SeqCst)
        ),
        (1, 1, 1, 1, 1)
    );
    assert_eq!(echo.hits.load(Ordering::SeqCst), 1);
    peer.state.assert_clean();
    let captures = peer.state.handshake_requests.lock().unwrap().clone();
    assert_eq!(captures.len(), 1);
    let prefix = format!("GET {TROJAN_WS_PATH} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: ");
    let custom_tail = "\r\nSec-WebSocket-Version: 13\r\nAuthorization: Bearer synthetic-trojan-wss-header-secret\r\nOrigin: https://trojan-origin.example\r\nX-Empty: \r\nX-Trace: gamma  delta\r\n\r\n";
    let raw = &captures[0];
    assert!(
        raw.starts_with(prefix.as_bytes()),
        "unexpected Trojan WSS fixed headers: {}",
        String::from_utf8_lossy(raw)
    );
    assert!(
        raw.ends_with(custom_tail.as_bytes()),
        "unexpected Trojan WSS custom headers: {}",
        String::from_utf8_lossy(raw)
    );
    let key = &raw[prefix.len()..raw.len() - custom_tail.len()];
    assert_eq!(
        key.len(),
        24,
        "WebSocket key must be one standard base64 nonce"
    );
    assert!(key
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=')));
    for rendered in [
        serde_json::to_string(&engine.status()).unwrap(),
        format!("{:?}", engine.status()),
    ] {
        for secret in [
            TROJAN_PASSWORD,
            "synthetic-trojan-wss-header-secret",
            "gamma  delta",
            "X-Empty",
            "Authorization",
        ] {
            assert!(
                !rendered.contains(secret),
                "Trojan WSS custom header material leaked: {secret}"
            );
        }
    }
    let stopped = timeout(IO, engine.stop()).await.expect("stop timeout");
    assert_eq!(stopped.state, "stopped");
    for rendered in [
        serde_json::to_string(&stopped).unwrap(),
        format!("{:?}", stopped),
    ] {
        for secret in [
            TROJAN_PASSWORD,
            "synthetic-trojan-wss-header-secret",
            "gamma  delta",
        ] {
            assert!(
                !rendered.contains(secret),
                "Trojan WSS material leaked after stop: {secret}"
            );
        }
    }
    peer.close();
    echo.close();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn plaintext_vless_ws_custom_headers_are_sent_in_order_without_tls() {
    let echo = spawn_echo().await;
    let peer = spawn_plain_vless_ws_peer(echo.addr).await;
    let port = peer.addr.port();
    let proxy = format!(
        "name: vless-ws-plain-headers\n    type: vless\n    server: 127.0.0.1\n    port: {port}\n    uuid: {UUID}\n    tls: false\n    network: ws\n    ws-opts:\n      path: {WS_PATH}\n      headers:\n        X-Trace: \"plain  wire marker\"\n        Authorization: \"Bearer synthetic-plain-ws-header-secret\"\n        X-Empty: \"\"\n"
    );
    let source = yaml(&proxy, "  - MATCH,vless-ws-plain-headers\n");
    let engine = engine_for(&source, TrustAnchors::Webpki);
    let inbound = started(&engine).await;
    let payload = b"plaintext VLESS WebSocket header echo";
    let authority = format!("127.0.0.1:{}", echo.addr.port());
    let (mut tunnel, head) = http_connect(inbound, &authority).await;
    assert!(
        head.starts_with(b"HTTP/1.1 200 "),
        "plain WS CONNECT failed: {}",
        String::from_utf8_lossy(&head)
    );
    timeout(IO, tunnel.write_all(payload))
        .await
        .expect("plain WS write timeout")
        .unwrap();
    let mut echoed = vec![0u8; payload.len()];
    timeout(IO, tunnel.read_exact(&mut echoed))
        .await
        .expect("plain WS echo timeout")
        .expect("plain WS echo EOF");
    assert_eq!(echoed, payload);
    timeout(IO, tunnel.shutdown())
        .await
        .expect("plain WS shutdown timeout")
        .unwrap();
    let mut tail = Vec::new();
    timeout(IO, tunnel.read_to_end(&mut tail))
        .await
        .expect("plain WS tail timeout")
        .expect("plain WS tail read");
    assert!(
        tail.is_empty(),
        "unexpected plain WS trailing bytes: {tail:?}"
    );
    drop(tunnel);
    let stats = wait_stats(&engine, "vless-ws-plain-headers", |s| s.legacy.proxied == 1).await;
    assert_eq!(
        (
            stats.legacy.accepted,
            stats.legacy.direct,
            stats.legacy.proxied,
            stats.legacy.failed,
            stats.legacy.unsupported,
            stats.legacy.named_failed,
            stats.legacy.cancelled
        ),
        (1, 0, 1, 0, 0, 0, 0),
        "{stats:?}"
    );
    assert_eq!(
        (stats.legacy.bytes_up, stats.legacy.bytes_down),
        (payload.len() as u64, payload.len() as u64)
    );
    wait_counter(&peer.state.headers_ok, 1, "plain VLESS WS custom headers").await;
    wait_counter(
        &peer.state.protocol_completed,
        1,
        "plain VLESS WS custom headers relay",
    )
    .await;
    assert_eq!(
        (
            peer.state.tcp_accepted.load(Ordering::SeqCst),
            peer.state.tls_completed.load(Ordering::SeqCst),
            peer.state.ws_handshake_completed.load(Ordering::SeqCst),
            peer.state.headers_ok.load(Ordering::SeqCst),
            peer.state.protocol_completed.load(Ordering::SeqCst)
        ),
        (1, 0, 1, 1, 1),
        "plain WS peer must not run TLS or bump TLS counters"
    );
    assert_eq!(echo.hits.load(Ordering::SeqCst), 1);
    peer.state.assert_clean();
    let captures = peer.state.handshake_requests.lock().unwrap().clone();
    assert_eq!(captures.len(), 1);
    let prefix = format!("GET {WS_PATH} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: ");
    let custom_tail = "\r\nSec-WebSocket-Version: 13\r\nAuthorization: Bearer synthetic-plain-ws-header-secret\r\nX-Empty: \r\nX-Trace: plain  wire marker\r\n\r\n";
    let raw = &captures[0];
    assert!(
        raw.starts_with(prefix.as_bytes()),
        "unexpected plain WS fixed headers: {}",
        String::from_utf8_lossy(raw)
    );
    assert!(
        raw.ends_with(custom_tail.as_bytes()),
        "unexpected plain WS custom headers: {}",
        String::from_utf8_lossy(raw)
    );
    let key = &raw[prefix.len()..raw.len() - custom_tail.len()];
    assert_eq!(
        key.len(),
        24,
        "WebSocket key must be one standard base64 nonce"
    );
    assert!(key
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=')));
    for rendered in [
        serde_json::to_string(&engine.status()).unwrap(),
        format!("{:?}", engine.status()),
    ] {
        for secret in [
            "synthetic-plain-ws-header-secret",
            "plain  wire marker",
            "X-Trace",
            "Authorization",
        ] {
            assert!(
                !rendered.contains(secret),
                "plain WS custom header material leaked: {secret}"
            );
        }
    }
    let stopped = timeout(IO, engine.stop()).await.expect("stop timeout");
    assert_eq!(stopped.state, "stopped");
    for rendered in [
        serde_json::to_string(&stopped).unwrap(),
        format!("{:?}", stopped),
    ] {
        for secret in ["synthetic-plain-ws-header-secret", "plain  wire marker"] {
            assert!(
                !rendered.contains(secret),
                "plain WS custom header material leaked after stop: {secret}"
            );
        }
    }
    peer.close();
    echo.close();
}
