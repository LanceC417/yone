#![allow(dead_code, unused_imports)]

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

pub const IO: Duration = Duration::from_secs(5);
pub const SAFETY: Duration = Duration::from_secs(15);
pub const TEST_CA: &[u8] =
    include_bytes!("../../../yone-transport/tests/fixtures/certs/test_ca.der");
pub const UNTRUSTED_CA: &[u8] =
    include_bytes!("../../../yone-transport/tests/fixtures/certs/untrusted_ca.der");
pub const SERVER_CERT: &[u8] =
    include_bytes!("../../../yone-transport/tests/fixtures/certs/server_localhost.der");
pub const SERVER_KEY: &[u8] =
    include_bytes!("../../../yone-transport/tests/fixtures/certs/server_localhost.key.der");
pub const UUID: &str = "11111111-1111-4111-8111-111111111111";
pub const UUID_RAW: [u8; 16] = [
    0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x41, 0x11, 0x81, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
];
pub const WS_PATH: &str = "/vless-ws";
pub const TROJAN_PASSWORD: &str = "synthetic-trojan-wss-secret";
pub const TROJAN_WS_PATH: &str = "/trojan-ws";
pub const MAX_WS_FRAME: usize = 16 * 1024 * 1024;

pub fn yaml(proxy: &str, rules: &str) -> String {
    format!(
        "yone-profile: full-v2\nmode: rule\nmixed-port: 0\nbind-address: 127.0.0.1\nlog-level: info\nproxies:\n  - {proxy}\nrules:\n{rules}"
    )
}

pub fn engine_for(source: &str, trust: TrustAnchors) -> FullEngine {
    let config = parse_config(source)
        .unwrap_or_else(|e| panic!("fixture rejected: {} {}", e.code, e.message));
    FullEngine::with_trust_anchors(config, trust)
}

pub async fn started(engine: &FullEngine) -> SocketAddr {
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

pub async fn wait_stats(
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

pub async fn wait_counter(counter: &AtomicUsize, expected: usize, label: &str) {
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

pub async fn read_head(stream: &mut TcpStream) -> Vec<u8> {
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

pub struct EchoPeer {
    pub addr: SocketAddr,
    pub hits: Arc<AtomicUsize>,
    pub handle: JoinHandle<()>,
}

impl EchoPeer {
    pub fn close(self) {
        self.handle.abort();
    }
}

pub async fn spawn_echo() -> EchoPeer {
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
pub fn acceptor(alpn: Option<&[u8]>) -> TlsAcceptor {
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
pub enum SecureKind {
    Tls,
    Wss,
    TrojanWss,
}

#[derive(Default)]
pub struct PeerState {
    pub tcp_accepted: AtomicUsize,
    pub tls_completed: AtomicUsize,
    pub ws_handshake_completed: AtomicUsize,
    pub handshake_requests: Mutex<Vec<Vec<u8>>>,
    pub headers_ok: AtomicUsize,
    pub protocol_completed: AtomicUsize,
    pub client_binary_frames: AtomicUsize,
    pub server_binary_frames: AtomicUsize,
    pub errors: Mutex<Vec<String>>,
}

impl PeerState {
    pub fn fail(&self, message: String) {
        self.errors.lock().unwrap().push(message);
    }

    pub fn assert_clean(&self) {
        let errors = self.errors.lock().unwrap().clone();
        assert!(
            errors.is_empty(),
            "synthetic secure peer errors: {errors:?}"
        );
    }
}

pub struct SecurePeer {
    pub addr: SocketAddr,
    pub state: Arc<PeerState>,
    pub handle: JoinHandle<()>,
}

impl SecurePeer {
    pub fn close(self) {
        self.handle.abort();
    }
}

pub async fn spawn_secure_peer(kind: SecureKind, echo: SocketAddr) -> SecurePeer {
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
pub async fn spawn_plain_vless_ws_peer(echo: SocketAddr) -> SecurePeer {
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
pub fn sha1_digest(data: &[u8]) -> [u8; 20] {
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

pub fn base64_encode(bytes: &[u8]) -> String {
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

pub fn websocket_accept(key: &str) -> String {
    let mut input = key.as_bytes().to_vec();
    input.extend_from_slice(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    base64_encode(&sha1_digest(&input))
}

pub async fn write_timed<W: AsyncWrite + Unpin>(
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

pub async fn read_tls_head<S: AsyncRead + Unpin>(stream: &mut S) -> Result<Vec<u8>, String> {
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

pub fn validate_ws_upgrade(head: &[u8], port: u16, expected_path: &str) -> Result<String, String> {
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

pub struct ClientFrame {
    pub opcode: u8,
    pub payload: Vec<u8>,
}

pub async fn ws_read_exact<R: AsyncRead + Unpin>(
    reader: &mut R,
    buf: &mut [u8],
) -> Result<(), String> {
    timeout(IO, reader.read_exact(buf))
        .await
        .map_err(|_| "WebSocket client frame read timeout".to_string())?
        .map_err(|e| format!("WebSocket client frame read failed: {e}"))
        .map(|_| ())
}

/// Read one RFC 6455 client frame independently of the production decoder.
/// Client frames must be masked. Returns Ok(None) only for underlying EOF at a
/// frame boundary.
pub async fn read_ws_client_frame<R: AsyncRead + Unpin>(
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
pub async fn write_ws_server_frame<W: AsyncWrite + Unpin>(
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
pub fn parse_vless_request(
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

pub async fn handle_vless_tls(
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

pub enum WsOutbound {
    Binary(Vec<u8>),
    Pong(Vec<u8>),
    Close,
}

pub async fn relay_ws_client_to_target<R, W>(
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

pub async fn relay_ws_target_to_client<R>(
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

pub async fn relay_ws_writer<W>(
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

pub async fn relay_vless_ws<S: AsyncRead + AsyncWrite + Unpin>(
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

pub async fn handle_vless_wss<S: AsyncRead + AsyncWrite + Unpin>(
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

pub fn sha224_hex(data: &[u8]) -> Vec<u8> {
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

pub fn parse_trojan_request(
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

pub async fn handle_trojan_wss(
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
