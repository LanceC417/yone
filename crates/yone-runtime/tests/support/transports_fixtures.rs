#![allow(dead_code, unused_imports)]

//! Real loopback protocol tests for named full-v2 transports.
//!
//! Each positive peer is a synthetic server on 127.0.0.1 that independently
//! authenticates/parses the client protocol, dials the requested local echo
//! target and relays actual TCP bytes. No external network or credentials are
//! used. The default runtime trust remains WebPKI-only; explicit custom test
//! trust anchors are exercised separately in `full_tls_trust.rs`.
#[path = "ref_crypto.rs"]
mod ref_crypto;

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ref_crypto::RefAead;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::timeout;
use yone_core::parse_config;
use yone_runtime::{FullEngine, FullStatsSnapshot};

pub const IO: Duration = Duration::from_secs(5);
pub const SAFETY: Duration = Duration::from_secs(15);
pub const MAX_SS_CHUNK: usize = 0x3fff;
pub const UUID: &str = "11111111-1111-4111-8111-111111111111";

pub fn yaml(proxies: &str, rules: &str) -> String {
    format!("yone-profile: full-v2\nmode: rule\nmixed-port: 0\nbind-address: 127.0.0.1\nlog-level: info\n{proxies}rules:\n{rules}")
}
pub async fn started(source: &str) -> (FullEngine, SocketAddr) {
    let config = parse_config(source)
        .unwrap_or_else(|e| panic!("fixture rejected {}: {}", e.code, e.message));
    let engine = FullEngine::new(config);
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
pub async fn io_read_exact<R: tokio::io::AsyncRead + Unpin + ?Sized>(
    r: &mut R,
    buf: &mut [u8],
) -> Result<(), ()> {
    timeout(IO, r.read_exact(buf))
        .await
        .map_err(|_| ())?
        .map_err(|_| ())
        .map(|_| ())
}
pub async fn io_write_all<W: tokio::io::AsyncWrite + Unpin + ?Sized>(
    w: &mut W,
    buf: &[u8],
) -> Result<(), ()> {
    timeout(IO, w.write_all(buf))
        .await
        .map_err(|_| ())?
        .map_err(|_| ())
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
        self.handle.abort();
    }
}

/// Plain TCP listener that records whether a named peer actually dialed and
/// captures the first (untrusted) handshake bytes for honest negative tests.
pub struct ProbeListener {
    pub addr: SocketAddr,
    pub accepted: Arc<AtomicUsize>,
    pub first_bytes: Arc<Mutex<Vec<u8>>>,
    pub handle: JoinHandle<()>,
}
pub async fn spawn_probe_listener() -> ProbeListener {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let accepted = Arc::new(AtomicUsize::new(0));
    let first_bytes = Arc::new(Mutex::new(Vec::new()));
    let accepted_task = accepted.clone();
    let bytes_task = first_bytes.clone();
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            accepted_task.fetch_add(1, Ordering::SeqCst);
            let bytes = bytes_task.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 512];
                if let Ok(Ok(n)) = timeout(Duration::from_secs(2), stream.read(&mut buf)).await {
                    bytes.lock().unwrap().extend_from_slice(&buf[..n]);
                }
                let _ = stream.shutdown().await;
            });
        }
    });
    ProbeListener {
        addr,
        accepted,
        first_bytes,
        handle,
    }
}
impl ProbeListener {
    pub fn close(self) {
        self.handle.abort();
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
    let ip: Ipv4Addr = host.parse().expect("loopback IPv4 target");
    let mut msg = vec![5, 1, 0, 1];
    msg.extend_from_slice(&ip.octets());
    msg.extend_from_slice(&port.to_be_bytes());
    timeout(IO, stream.write_all(&msg)).await.unwrap().unwrap();
    let mut reply = [0u8; 10];
    read_exact_timed(&mut stream, &mut reply).await;
    assert_eq!(reply[0], 5);
    assert_eq!(reply[2..], [0, 1, 0, 0, 0, 0, 0, 0]);
    (stream, reply)
}

pub fn next_test_salt(len: usize) -> Vec<u8> {
    // A synthetic peer only needs unique per-connection salts under its test
    // key, never secrets. Mix a process counter and wall clock into key_len bytes.
    static COUNTER: AtomicU64 = AtomicU64::new(1);
    let count = COUNTER.fetch_add(1, Ordering::SeqCst).to_le_bytes();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos()
        .to_le_bytes();
    (0..len)
        .map(|i| count[i % count.len()] ^ nanos[i % nanos.len()] ^ (i as u8).wrapping_mul(0x3d))
        .collect()
}

pub fn le32(bytes: &[u8]) -> u32 {
    u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}

/// Independent test-side ChaCha20 block function (RFC 8439 section 2.3).
pub fn test_chacha20_block(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u8; 64] {
    fn quarter_round(state: &mut [u32; 16], ia: usize, ib: usize, ic: usize, id: usize) {
        let (mut a, mut b, mut c, mut d) = (state[ia], state[ib], state[ic], state[id]);
        a = a.wrapping_add(b);
        d = (d ^ a).rotate_left(16);
        c = c.wrapping_add(d);
        b = (b ^ c).rotate_left(12);
        a = a.wrapping_add(b);
        d = (d ^ a).rotate_left(8);
        c = c.wrapping_add(d);
        b = (b ^ c).rotate_left(7);
        state[ia] = a;
        state[ib] = b;
        state[ic] = c;
        state[id] = d;
    }

    let mut state = [0u32; 16];
    state[0] = 0x6170_7865;
    state[1] = 0x3320_646e;
    state[2] = 0x7962_2d32;
    state[3] = 0x6b20_6574;
    for i in 0..8 {
        state[4 + i] = le32(&key[4 * i..]);
    }
    state[12] = counter;
    for i in 0..3 {
        state[13 + i] = le32(&nonce[4 * i..]);
    }
    let initial = state;
    for _ in 0..10 {
        quarter_round(&mut state, 0, 4, 8, 12);
        quarter_round(&mut state, 1, 5, 9, 13);
        quarter_round(&mut state, 2, 6, 10, 14);
        quarter_round(&mut state, 3, 7, 11, 15);
        quarter_round(&mut state, 0, 5, 10, 15);
        quarter_round(&mut state, 1, 6, 11, 12);
        quarter_round(&mut state, 2, 7, 8, 13);
        quarter_round(&mut state, 3, 4, 9, 14);
    }
    let mut out = [0u8; 64];
    for i in 0..16 {
        let word = state[i].wrapping_add(initial[i]).to_le_bytes();
        out[4 * i..4 * i + 4].copy_from_slice(&word);
    }
    out
}

pub fn test_chacha20_xor(key: &[u8; 32], counter: u32, nonce: &[u8; 12], input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    for (index, chunk) in input.chunks(64).enumerate() {
        let block = test_chacha20_block(
            key,
            counter
                .checked_add(index as u32)
                .expect("test ChaCha20 block counter"),
            nonce,
        );
        out.extend(
            chunk
                .iter()
                .zip(block.iter())
                .map(|(plain, stream)| plain ^ stream),
        );
    }
    out
}

/// Independent test-side Poly1305 (RFC 8439 section 2.5) with 26-bit limbs.
pub fn test_poly1305_tag(key: &[u8; 32], message: &[u8]) -> [u8; 16] {
    const MASK: u32 = 0x03ff_ffff;
    fn block(h: &mut [u32; 5], r: &[u32; 5], block: &[u8; 16]) {
        let t0 = le32(&block[0..]);
        let t1 = le32(&block[3..]);
        let t2 = le32(&block[6..]);
        let t3 = le32(&block[9..]);
        let t4 = le32(&block[12..]);
        h[0] = h[0].wrapping_add(t0 & 0x03ff_ffff);
        h[1] = h[1].wrapping_add((t1 >> 2) & 0x03ff_ffff);
        h[2] = h[2].wrapping_add((t2 >> 4) & 0x03ff_ffff);
        h[3] = h[3].wrapping_add((t3 >> 6) & 0x03ff_ffff);
        h[4] = h[4].wrapping_add((t4 >> 8) | (1u32 << 24));

        let (r0, r1, r2, r3, r4) = (
            r[0] as u64,
            r[1] as u64,
            r[2] as u64,
            r[3] as u64,
            r[4] as u64,
        );
        let s1 = r1 * 5;
        let s2 = r2 * 5;
        let s3 = r3 * 5;
        let s4 = r4 * 5;
        let (h0, h1, h2, h3, h4) = (
            h[0] as u64,
            h[1] as u64,
            h[2] as u64,
            h[3] as u64,
            h[4] as u64,
        );
        let d0 = h0 * r0 + h1 * s4 + h2 * s3 + h3 * s2 + h4 * s1;
        let mut d1 = h0 * r1 + h1 * r0 + h2 * s4 + h3 * s3 + h4 * s2;
        let mut d2 = h0 * r2 + h1 * r1 + h2 * r0 + h3 * s4 + h4 * s3;
        let mut d3 = h0 * r3 + h1 * r2 + h2 * r1 + h3 * r0 + h4 * s4;
        let mut d4 = h0 * r4 + h1 * r3 + h2 * r2 + h3 * r1 + h4 * r0;

        let mut carry = (d0 >> 26) as u32;
        h[0] = (d0 as u32) & 0x03ff_ffff;
        d1 += carry as u64;
        carry = (d1 >> 26) as u32;
        h[1] = (d1 as u32) & 0x03ff_ffff;
        d2 += carry as u64;
        carry = (d2 >> 26) as u32;
        h[2] = (d2 as u32) & 0x03ff_ffff;
        d3 += carry as u64;
        carry = (d3 >> 26) as u32;
        h[3] = (d3 as u32) & 0x03ff_ffff;
        d4 += carry as u64;
        carry = (d4 >> 26) as u32;
        h[4] = (d4 as u32) & 0x03ff_ffff;
        h[0] = h[0].wrapping_add(carry * 5);
        carry = h[0] >> 26;
        h[0] &= 0x03ff_ffff;
        h[1] = h[1].wrapping_add(carry);
    }

    let t0 = le32(&key[0..]);
    let t1 = le32(&key[4..]);
    let t2 = le32(&key[8..]);
    let t3 = le32(&key[12..]);
    let r = [
        t0 & 0x03ff_ffff,
        ((t0 >> 26) | (t1 << 6)) & 0x03ff_ff03,
        ((t1 >> 20) | (t2 << 12)) & 0x03ff_c0ff,
        ((t2 >> 14) | (t3 << 18)) & 0x03f0_3fff,
        (t3 >> 8) & 0x000f_ffff,
    ];
    let mut h = [0u32; 5];
    for chunk in message.chunks(16) {
        let mut padded = [0u8; 16];
        padded[..chunk.len()].copy_from_slice(chunk);
        if chunk.len() < 16 {
            padded[chunk.len()] = 1;
        }
        block(&mut h, &r, &padded);
    }
    let mut carry = h[1] >> 26;
    h[1] &= MASK;
    h[2] = h[2].wrapping_add(carry);
    carry = h[2] >> 26;
    h[2] &= MASK;
    h[3] = h[3].wrapping_add(carry);
    carry = h[3] >> 26;
    h[3] &= MASK;
    h[4] = h[4].wrapping_add(carry);
    carry = h[4] >> 26;
    h[4] &= MASK;
    h[0] = h[0].wrapping_add(carry * 5);
    carry = h[0] >> 26;
    h[0] &= MASK;
    h[1] = h[1].wrapping_add(carry);

    let mut g = [0u32; 5];
    g[0] = h[0].wrapping_add(5);
    carry = g[0] >> 26;
    g[0] &= MASK;
    g[1] = h[1].wrapping_add(carry);
    carry = g[1] >> 26;
    g[1] &= MASK;
    g[2] = h[2].wrapping_add(carry);
    carry = g[2] >> 26;
    g[2] &= MASK;
    g[3] = h[3].wrapping_add(carry);
    carry = g[3] >> 26;
    g[3] &= MASK;
    g[4] = h[4].wrapping_add(carry).wrapping_sub(1 << 26);
    let select = (g[4] >> 31).wrapping_sub(1);
    for i in 0..5 {
        h[i] = (h[i] & !select) | (g[i] & select);
    }
    let f0 = (h[0] | (h[1] << 26)) as u64 + le32(&key[16..]) as u64;
    let f1 = (h[1] >> 6 | (h[2] << 20)) as u64 + le32(&key[20..]) as u64 + (f0 >> 32);
    let f2 = (h[2] >> 12 | (h[3] << 14)) as u64 + le32(&key[24..]) as u64 + (f1 >> 32);
    let f3 = (h[3] >> 18 | (h[4] << 8)) as u64 + le32(&key[28..]) as u64 + (f2 >> 32);
    let mut tag = [0u8; 16];
    tag[0..4].copy_from_slice(&(f0 as u32).to_le_bytes());
    tag[4..8].copy_from_slice(&(f1 as u32).to_le_bytes());
    tag[8..12].copy_from_slice(&(f2 as u32).to_le_bytes());
    tag[12..16].copy_from_slice(&(f3 as u32).to_le_bytes());
    tag
}

/// Test-only RFC 8439 AEAD seal; Shadowsocks always uses empty AAD here.
pub fn test_chacha20_poly1305_seal(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    plaintext: &[u8],
) -> Vec<u8> {
    let first_block = test_chacha20_block(key, 0, nonce);
    let poly_key: [u8; 32] = first_block[..32].try_into().unwrap();
    let mut out = test_chacha20_xor(key, 1, nonce, plaintext);
    let mut authenticated = Vec::with_capacity(aad.len() + plaintext.len() + 64);
    authenticated.extend_from_slice(aad);
    while authenticated.len() % 16 != 0 {
        authenticated.push(0);
    }
    authenticated.extend_from_slice(&out);
    while authenticated.len() % 16 != 0 {
        authenticated.push(0);
    }
    authenticated.extend_from_slice(&(aad.len() as u64).to_le_bytes());
    authenticated.extend_from_slice(&(out.len() as u64).to_le_bytes());
    let tag = test_poly1305_tag(&poly_key, &authenticated);
    out.extend_from_slice(&tag);
    out
}

pub fn test_chacha20_poly1305_open(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    sealed: &[u8],
) -> Option<Vec<u8>> {
    if sealed.len() < 16 {
        return None;
    }
    let (ciphertext, tag) = sealed.split_at(sealed.len() - 16);
    // Recompute the tag over the received ciphertext without re-encrypting it.
    let first_block = test_chacha20_block(key, 0, nonce);
    let poly_key: [u8; 32] = first_block[..32].try_into().unwrap();
    let mut authenticated = Vec::with_capacity(aad.len() + ciphertext.len() + 64);
    authenticated.extend_from_slice(aad);
    while authenticated.len() % 16 != 0 {
        authenticated.push(0);
    }
    authenticated.extend_from_slice(ciphertext);
    while authenticated.len() % 16 != 0 {
        authenticated.push(0);
    }
    authenticated.extend_from_slice(&(aad.len() as u64).to_le_bytes());
    authenticated.extend_from_slice(&(ciphertext.len() as u64).to_le_bytes());
    let expected_tag = test_poly1305_tag(&poly_key, &authenticated);
    let mut difference = 0u8;
    for (seen, calculated) in tag.iter().zip(expected_tag.iter()) {
        difference |= seen ^ calculated;
    }
    if difference != 0 {
        return None;
    }
    Some(test_chacha20_xor(key, 1, nonce, ciphertext))
}

/// One SIP004 direction's independent ChaCha20-IETF-Poly1305 reference state.
pub struct RefChaCha20Poly1305 {
    pub key: [u8; 32],
    pub counter: u128,
}
impl RefChaCha20Poly1305 {
    pub fn new(password: &str, salt: &[u8]) -> Self {
        let cipher = yone_transport::ShadowsocksCipher::ChaCha20IetfPoly1305;
        assert_eq!(salt.len(), cipher.key_len());
        let master = yone_transport::evp_bytes_to_key(password.as_bytes(), cipher.key_len());
        let subkey =
            yone_transport::derive_session_key(cipher, &master, salt).expect("HKDF-SHA1 subkey");
        let key: [u8; 32] = subkey[..].try_into().unwrap();
        Self { key, counter: 0 }
    }
    pub fn nonce_at(counter: u128) -> [u8; 12] {
        let raw = counter.to_le_bytes();
        let mut nonce = [0u8; 12];
        nonce.copy_from_slice(&raw[..12]);
        nonce
    }
}

pub trait SsAead {
    fn seal(&mut self, plaintext: &[u8]) -> Vec<u8>;
    fn open(&mut self, sealed: &[u8]) -> Option<Vec<u8>>;
}
impl SsAead for RefAead {
    fn seal(&mut self, plaintext: &[u8]) -> Vec<u8> {
        RefAead::seal(self, plaintext)
    }
    fn open(&mut self, sealed: &[u8]) -> Option<Vec<u8>> {
        RefAead::open(self, sealed)
    }
}
impl SsAead for RefChaCha20Poly1305 {
    fn seal(&mut self, plaintext: &[u8]) -> Vec<u8> {
        let nonce = Self::nonce_at(self.counter);
        let sealed = test_chacha20_poly1305_seal(&self.key, &nonce, &[], plaintext);
        self.counter += 1;
        sealed
    }
    fn open(&mut self, sealed: &[u8]) -> Option<Vec<u8>> {
        let nonce = Self::nonce_at(self.counter);
        let plain = test_chacha20_poly1305_open(&self.key, &nonce, &[], sealed)?;
        self.counter += 1;
        Some(plain)
    }
}

/// Test-only AES/ChaCha packet AEAD dispatch. Only key derivation and cipher
/// lookup reuse the transport API; every packet is computed by the local
/// reference above or in `support/ref_crypto.rs`, never by the production codec.
pub enum RefSsAead {
    Aes(Box<RefAead>),
    ChaCha(RefChaCha20Poly1305),
}
impl RefSsAead {
    pub fn new(cipher: &str, password: &str, salt: &[u8]) -> Result<Self, ()> {
        match cipher {
            "aes-128-gcm" | "aes-256-gcm" => {
                Ok(Self::Aes(Box::new(RefAead::new(cipher, password, salt))))
            }
            "chacha20-ietf-poly1305" => Ok(Self::ChaCha(RefChaCha20Poly1305::new(password, salt))),
            _ => Err(()),
        }
    }
}
impl SsAead for RefSsAead {
    fn seal(&mut self, plaintext: &[u8]) -> Vec<u8> {
        match self {
            Self::Aes(aead) => aead.seal(plaintext),
            Self::ChaCha(aead) => aead.seal(plaintext),
        }
    }
    fn open(&mut self, sealed: &[u8]) -> Option<Vec<u8>> {
        match self {
            Self::Aes(aead) => aead.open(sealed),
            Self::ChaCha(aead) => aead.open(sealed),
        }
    }
}

pub async fn next_ss_chunk<A: SsAead + ?Sized>(
    reader: &mut OwnedReadHalf,
    aead: &mut A,
) -> Result<Option<Vec<u8>>, ()> {
    let mut first = [0u8; 1];
    match timeout(IO, reader.read(&mut first)).await.map_err(|_| ())? {
        Ok(0) => return Ok(None),
        Ok(1) => {}
        _ => return Err(()),
    }
    let mut sealed_len = [0u8; 18];
    sealed_len[0] = first[0];
    io_read_exact(reader, &mut sealed_len[1..]).await?;
    let len_plain = aead.open(&sealed_len).ok_or(())?;
    if len_plain.len() != 2 {
        return Err(());
    }
    let len = u16::from_be_bytes([len_plain[0], len_plain[1]]) as usize;
    if len == 0 || len > MAX_SS_CHUNK {
        return Err(());
    }
    let mut sealed_payload = vec![0u8; len + 16];
    io_read_exact(reader, &mut sealed_payload).await?;
    let plain = aead.open(&sealed_payload).ok_or(())?;
    if plain.len() != len {
        return Err(());
    }
    Ok(Some(plain))
}

pub fn parse_ss_target(buf: &[u8]) -> Result<Option<(String, u16, usize)>, ()> {
    let Some(&atyp) = buf.first() else {
        return Ok(None);
    };
    let (need, host) = match atyp {
        1 => {
            if buf.len() < 7 {
                return Ok(None);
            }
            (7, Ipv4Addr::new(buf[1], buf[2], buf[3], buf[4]).to_string())
        }
        4 => {
            if buf.len() < 19 {
                return Ok(None);
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&buf[1..17]);
            (19, std::net::Ipv6Addr::from(octets).to_string())
        }
        3 => {
            if buf.len() < 2 {
                return Ok(None);
            }
            let n = buf[1] as usize;
            if n == 0 {
                return Err(());
            }
            let need = 2 + n + 2;
            if buf.len() < need {
                return Ok(None);
            }
            (
                need,
                std::str::from_utf8(&buf[2..2 + n])
                    .map_err(|_| ())?
                    .to_owned(),
            )
        }
        _ => return Err(()),
    };
    let port = u16::from_be_bytes([buf[need - 2], buf[need - 1]]);
    Ok(Some((host, port, need)))
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum SsBehavior {
    Echo,
    CorruptReply,
}

pub struct SyntheticSs {
    pub addr: SocketAddr,
    pub accepted: Arc<AtomicUsize>,
    pub authenticated: Arc<AtomicUsize>,
    pub handle: JoinHandle<()>,
}
impl SyntheticSs {
    pub fn close(self) {
        self.handle.abort();
    }
}
pub async fn spawn_synthetic_ss(
    cipher: &'static str,
    password: &'static str,
    behavior: SsBehavior,
) -> SyntheticSs {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let accepted = Arc::new(AtomicUsize::new(0));
    let authenticated = Arc::new(AtomicUsize::new(0));
    let accepted_task = accepted.clone();
    let auth_task = authenticated.clone();
    let handle = tokio::spawn(async move {
        let mut tasks = JoinSet::new();
        loop {
            tokio::select! {
                result = listener.accept() => {
                    let Ok((stream, _)) = result else { break; };
                    accepted_task.fetch_add(1, Ordering::SeqCst);
                    let auth = auth_task.clone();
                    tasks.spawn(handle_synthetic_ss(stream, cipher, password, behavior, auth));
                }
                Some(_) = tasks.join_next() => {}
            }
        }
    });
    SyntheticSs {
        addr,
        accepted,
        authenticated,
        handle,
    }
}

pub async fn handle_synthetic_ss(
    stream: TcpStream,
    cipher: &'static str,
    password: &'static str,
    behavior: SsBehavior,
    authenticated: Arc<AtomicUsize>,
) -> Result<(), ()> {
    let key_len = yone_transport::ShadowsocksCipher::from_name(cipher)
        .map_err(|_| ())?
        .key_len();
    let (mut cr, mut cw) = stream.into_split();
    let mut client_salt = vec![0u8; key_len];
    io_read_exact(&mut cr, &mut client_salt).await?;
    let mut aead_in = RefSsAead::new(cipher, password, &client_salt)?;
    let mut first = Vec::new();
    let (host, port, consumed) = loop {
        let chunk = next_ss_chunk(&mut cr, &mut aead_in).await?.ok_or(())?;
        first.extend_from_slice(&chunk);
        if let Some(target) = parse_ss_target(&first)? {
            break target;
        }
        if first.len() > 512 {
            return Err(());
        }
    };
    authenticated.fetch_add(1, Ordering::SeqCst);
    if behavior == SsBehavior::CorruptReply {
        // Authenticating the request and then sending unauthenticated reply
        // bytes must surface as an AEAD failure at the runtime, never DIRECT.
        io_write_all(&mut cw, &[0xA5; 128]).await?;
        let _ = cw.shutdown().await;
        return Ok(());
    }
    let target = timeout(IO, TcpStream::connect((host.as_str(), port)))
        .await
        .map_err(|_| ())?
        .map_err(|_| ())?;
    let (mut tr, mut tw) = target.into_split();
    if first.len() > consumed {
        io_write_all(&mut tw, &first[consumed..]).await?;
    }
    let server_salt = next_test_salt(key_len);
    let mut aead_out = RefSsAead::new(cipher, password, &server_salt)?;
    io_write_all(&mut cw, &server_salt).await?;
    let upstream = async {
        while let Ok(Some(plain)) = next_ss_chunk(&mut cr, &mut aead_in).await {
            if io_write_all(&mut tw, &plain).await.is_err() {
                break;
            }
        }
        let _ = tw.shutdown().await;
    };
    let downstream = async {
        let mut buf = vec![0u8; MAX_SS_CHUNK];
        loop {
            match tr.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let len = (n as u16).to_be_bytes();
                    let mut record = aead_out.seal(&len);
                    record.extend_from_slice(&aead_out.seal(&buf[..n]));
                    if io_write_all(&mut cw, &record).await.is_err() {
                        break;
                    }
                }
            }
        }
        let _ = cw.shutdown().await;
    };
    tokio::join!(upstream, downstream);
    Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum VlessReply {
    Echo,
    BadVersion,
}
pub struct SyntheticVless {
    pub addr: SocketAddr,
    pub accepted: Arc<AtomicUsize>,
    pub headers_ok: Arc<AtomicUsize>,
    pub handle: JoinHandle<()>,
}
impl SyntheticVless {
    pub fn close(self) {
        self.handle.abort();
    }
}
pub async fn spawn_synthetic_vless(uuid: [u8; 16], reply: VlessReply) -> SyntheticVless {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let accepted = Arc::new(AtomicUsize::new(0));
    let headers_ok = Arc::new(AtomicUsize::new(0));
    let accepted_task = accepted.clone();
    let headers_task = headers_ok.clone();
    let handle = tokio::spawn(async move {
        let mut tasks = JoinSet::new();
        loop {
            tokio::select! {
                result = listener.accept() => {
                    let Ok((stream, _)) = result else { break; };
                    accepted_task.fetch_add(1, Ordering::SeqCst);
                    let seen = headers_task.clone();
                    tasks.spawn(handle_synthetic_vless(stream, uuid, reply, seen));
                }
                Some(_) = tasks.join_next() => {}
            }
        }
    });
    SyntheticVless {
        addr,
        accepted,
        headers_ok,
        handle,
    }
}
pub async fn relay_raw(
    mut cr: OwnedReadHalf,
    mut cw: OwnedWriteHalf,
    mut tr: OwnedReadHalf,
    mut tw: OwnedWriteHalf,
) {
    let upstream = async {
        let mut buf = [0u8; 16 * 1024];
        loop {
            match cr.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if io_write_all(&mut tw, &buf[..n]).await.is_err() {
                        break;
                    }
                }
            }
        }
        let _ = tw.shutdown().await;
    };
    let downstream = async {
        let mut buf = [0u8; 16 * 1024];
        loop {
            match tr.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if io_write_all(&mut cw, &buf[..n]).await.is_err() {
                        break;
                    }
                }
            }
        }
        let _ = cw.shutdown().await;
    };
    tokio::join!(upstream, downstream);
}
pub async fn handle_synthetic_vless(
    stream: TcpStream,
    expected_uuid: [u8; 16],
    reply: VlessReply,
    headers_ok: Arc<AtomicUsize>,
) -> Result<(), ()> {
    let (mut cr, mut cw) = stream.into_split();
    let mut version = [0u8; 1];
    io_read_exact(&mut cr, &mut version).await?;
    if version[0] != 0 {
        return Err(());
    }
    let mut uuid = [0u8; 16];
    io_read_exact(&mut cr, &mut uuid).await?;
    if uuid != expected_uuid {
        return Err(());
    }
    let mut addons_len = [0u8; 1];
    io_read_exact(&mut cr, &mut addons_len).await?;
    if addons_len[0] != 0 {
        let mut addons = vec![0u8; addons_len[0] as usize];
        io_read_exact(&mut cr, &mut addons).await?;
    }
    let mut request = [0u8; 4];
    io_read_exact(&mut cr, &mut request).await?;
    if request[0] != 1 {
        return Err(());
    }
    let port = u16::from_be_bytes([request[1], request[2]]);
    let host = match request[3] {
        1 => {
            let mut octets = [0u8; 4];
            io_read_exact(&mut cr, &mut octets).await?;
            Ipv4Addr::from(octets).to_string()
        }
        2 => {
            let mut len = [0u8; 1];
            io_read_exact(&mut cr, &mut len).await?;
            if len[0] == 0 {
                return Err(());
            }
            let mut name = vec![0u8; len[0] as usize];
            io_read_exact(&mut cr, &mut name).await?;
            std::str::from_utf8(&name).map_err(|_| ())?.to_owned()
        }
        3 => {
            let mut octets = [0u8; 16];
            io_read_exact(&mut cr, &mut octets).await?;
            std::net::Ipv6Addr::from(octets).to_string()
        }
        _ => return Err(()),
    };
    headers_ok.fetch_add(1, Ordering::SeqCst);
    if reply == VlessReply::BadVersion {
        let _ = io_write_all(&mut cw, &[1, 0]).await;
        let _ = cw.shutdown().await;
        return Ok(());
    }
    let target = timeout(IO, TcpStream::connect((host.as_str(), port)))
        .await
        .map_err(|_| ())?
        .map_err(|_| ())?;
    io_write_all(&mut cw, &[0, 0]).await?;
    let (tr, tw) = target.into_split();
    relay_raw(cr, cw, tr, tw).await;
    Ok(())
}

pub async fn open_inbound(proxy: SocketAddr, kind: &str, echo_port: u16) -> TcpStream {
    let authority = format!("127.0.0.1:{echo_port}");
    if kind == "http" {
        let (stream, head) = http_connect(proxy, &authority).await;
        assert!(
            head.starts_with(b"HTTP/1.1 200 "),
            "CONNECT failed: {}",
            String::from_utf8_lossy(&head)
        );
        stream
    } else {
        assert_eq!(kind, "socks");
        let (stream, reply) = socks_connect(proxy, "127.0.0.1", echo_port).await;
        assert_eq!(reply[1], 0, "SOCKS5 inbound failed: {reply:?}");
        stream
    }
}
