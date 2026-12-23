//! Real loopback protocol tests for named full-v2 transports.
//!
//! Each positive peer is a synthetic server on 127.0.0.1 that independently
//! authenticates/parses the client protocol, dials the requested local echo
//! target and relays actual TCP bytes. No external network or credentials are
//! used. The default runtime trust remains WebPKI-only; explicit custom test
//! trust anchors are exercised separately in `full_tls_trust.rs`.
#[path = "support/ref_crypto.rs"]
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

const IO: Duration = Duration::from_secs(5);
const SAFETY: Duration = Duration::from_secs(15);
const MAX_SS_CHUNK: usize = 0x3fff;
const UUID: &str = "11111111-1111-4111-8111-111111111111";

fn yaml(proxies: &str, rules: &str) -> String {
    format!("yone-profile: full-v2\nmode: rule\nmixed-port: 0\nbind-address: 127.0.0.1\nlog-level: info\n{proxies}rules:\n{rules}")
}
async fn started(source: &str) -> (FullEngine, SocketAddr) {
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
async fn io_read_exact<R: tokio::io::AsyncRead + Unpin + ?Sized>(
    r: &mut R,
    buf: &mut [u8],
) -> Result<(), ()> {
    timeout(IO, r.read_exact(buf))
        .await
        .map_err(|_| ())?
        .map_err(|_| ())
        .map(|_| ())
}
async fn io_write_all<W: tokio::io::AsyncWrite + Unpin + ?Sized>(
    w: &mut W,
    buf: &[u8],
) -> Result<(), ()> {
    timeout(IO, w.write_all(buf))
        .await
        .map_err(|_| ())?
        .map_err(|_| ())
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
        self.handle.abort();
    }
}

/// Plain TCP listener that records whether a named peer actually dialed and
/// captures the first (untrusted) handshake bytes for honest negative tests.
struct ProbeListener {
    addr: SocketAddr,
    accepted: Arc<AtomicUsize>,
    first_bytes: Arc<Mutex<Vec<u8>>>,
    handle: JoinHandle<()>,
}
async fn spawn_probe_listener() -> ProbeListener {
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
    fn close(self) {
        self.handle.abort();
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

fn next_test_salt(len: usize) -> Vec<u8> {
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

async fn next_ss_chunk(
    reader: &mut OwnedReadHalf,
    aead: &mut RefAead,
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

fn parse_ss_target(buf: &[u8]) -> Result<Option<(String, u16, usize)>, ()> {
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
enum SsBehavior {
    Echo,
    CorruptReply,
}

struct SyntheticSs {
    addr: SocketAddr,
    accepted: Arc<AtomicUsize>,
    authenticated: Arc<AtomicUsize>,
    handle: JoinHandle<()>,
}
impl SyntheticSs {
    fn close(self) {
        self.handle.abort();
    }
}
async fn spawn_synthetic_ss(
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

async fn handle_synthetic_ss(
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
    let mut aead_in = RefAead::new(cipher, password, &client_salt);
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
    let mut aead_out = RefAead::new(cipher, password, &server_salt);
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
enum VlessReply {
    Echo,
    BadVersion,
}
struct SyntheticVless {
    addr: SocketAddr,
    accepted: Arc<AtomicUsize>,
    headers_ok: Arc<AtomicUsize>,
    handle: JoinHandle<()>,
}
impl SyntheticVless {
    fn close(self) {
        self.handle.abort();
    }
}
async fn spawn_synthetic_vless(uuid: [u8; 16], reply: VlessReply) -> SyntheticVless {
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
async fn relay_raw(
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
async fn handle_synthetic_vless(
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

async fn open_inbound(proxy: SocketAddr, kind: &str, echo_port: u16) -> TcpStream {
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shadowsocks_aead_real_loopback_for_http_and_socks_inbound() {
    let echo = spawn_echo().await;
    let password = "synthetic-ss-aead-secret";
    for (index, (cipher, inbound)) in [("aes-128-gcm", "http"), ("aes-256-gcm", "socks")]
        .into_iter()
        .enumerate()
    {
        let server = spawn_synthetic_ss(cipher, password, SsBehavior::Echo).await;
        let proxies = format!("proxies:\n  - {{name: ss-node, type: ss, server: 127.0.0.1, port: {}, cipher: {cipher}, password: {password}}}\n", server.addr.port());
        let source = yaml(&proxies, "  - MATCH,ss-node\n");
        let (engine, proxy) = started(&source).await;
        let payload: Vec<u8> = (0..40_001usize)
            .map(|i| ((i * 31 + i / 251 + index) % 256) as u8)
            .collect();
        let mut tunnel = open_inbound(proxy, inbound, echo.addr.port()).await;
        timeout(IO, tunnel.write_all(&payload))
            .await
            .expect("payload write timeout")
            .unwrap();
        let mut echoed = vec![0u8; payload.len()];
        read_exact_timed(&mut tunnel, &mut echoed).await;
        assert_eq!(echoed, payload, "{cipher}: actual SS AEAD bytes changed");
        tunnel.shutdown().await.unwrap();
        let tail = read_to_end_timed(&mut tunnel).await;
        assert!(
            tail.is_empty(),
            "{cipher}: unexpected trailing bytes {tail:?}"
        );
        drop(tunnel);
        let stats = wait_stats(&engine, cipher, |s| s.legacy.proxied == 1).await;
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
            "{cipher}: {stats:?}"
        );
        assert_eq!(
            (stats.legacy.bytes_up, stats.legacy.bytes_down),
            (payload.len() as u64, payload.len() as u64),
            "{cipher}: plaintext byte accounting"
        );
        let node = stats.by_node.get("ss-node").expect("ss node stats");
        assert_eq!(
            (
                node.sessions,
                node.succeeded,
                node.failed,
                node.unsupported,
                node.cancelled,
                node.bytes_up,
                node.bytes_down
            ),
            (1, 1, 0, 0, 0, payload.len() as u64, payload.len() as u64)
        );
        assert_eq!(
            stats.by_protocol.get("ss").map(|p| (
                p.sessions,
                p.succeeded,
                p.bytes_up,
                p.bytes_down
            )),
            Some((1, 1, payload.len() as u64, payload.len() as u64))
        );
        assert_eq!(
            (
                server.accepted.load(Ordering::SeqCst),
                server.authenticated.load(Ordering::SeqCst)
            ),
            (1, 1),
            "{cipher}: peer must authenticate real AEAD frames"
        );
        for rendered in [
            serde_json::to_string(&engine.status()).unwrap(),
            format!("{:?}", engine.status()),
        ] {
            assert!(
                !rendered.contains(password),
                "SS password leaked in status/debug"
            );
        }
        let stopped = timeout(IO, engine.stop()).await.expect("stop timeout");
        assert_eq!(stopped.state, "stopped");
        server.close();
    }
    assert_eq!(
        echo.hits.load(Ordering::SeqCst),
        2,
        "both real relays dialed the local echo target"
    );
    echo.close();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shadowsocks_unsupported_cipher_and_tampered_reply_fail_closed_no_direct() {
    let echo = spawn_echo().await;
    let probe = spawn_probe_listener().await;
    let proxies = format!("proxies:\n  - {{name: ss-bad, type: ss, server: 127.0.0.1, port: {}, cipher: aes-192-gcm, password: synthetic-ss-unsupported}}\n", probe.addr.port());
    let (engine, proxy) = started(&yaml(&proxies, "  - MATCH,ss-bad\n")).await;
    let (stream, head) = http_connect(proxy, "ss-unsupported.invalid:443").await;
    assert!(
        head.starts_with(b"HTTP/1.1 502 "),
        "unsupported SS cipher: {}",
        String::from_utf8_lossy(&head)
    );
    drop(stream);
    let stats = wait_stats(&engine, "ss unsupported cipher", |s| {
        s.legacy.unsupported == 1
    })
    .await;
    assert_eq!(
        (
            stats.legacy.direct,
            stats.legacy.proxied,
            stats.legacy.failed,
            stats.legacy.named_failed
        ),
        (0, 0, 0, 0)
    );
    let node = stats.by_node.get("ss-bad").expect("ss-bad stats");
    assert_eq!(
        (node.sessions, node.unsupported, node.succeeded, node.failed),
        (1, 1, 0, 0)
    );
    assert_eq!(stats.by_protocol.get("ss").map(|p| p.unsupported), Some(1));
    assert_eq!(
        probe.accepted.load(Ordering::SeqCst),
        0,
        "unsupported cipher must be refused before dialing"
    );
    assert_eq!(echo.hits.load(Ordering::SeqCst), 0);
    assert_eq!(
        timeout(IO, engine.stop())
            .await
            .expect("stop timeout")
            .state,
        "stopped"
    );
    probe.close();

    let secret = "synthetic-ss-good-secret";
    let server = spawn_synthetic_ss("aes-128-gcm", secret, SsBehavior::CorruptReply).await;
    let proxies = format!("proxies:\n  - {{name: ss-tamper, type: ss, server: 127.0.0.1, port: {}, cipher: aes-128-gcm, password: {secret}}}\n", server.addr.port());
    let (engine, proxy) = started(&yaml(&proxies, "  - MATCH,ss-tamper\n")).await;
    let authority = format!("127.0.0.1:{}", echo.addr.port());
    let (mut tunnel, head) = http_connect(proxy, &authority).await;
    assert!(
        head.starts_with(b"HTTP/1.1 200 "),
        "SS transport is lazy: {}",
        String::from_utf8_lossy(&head)
    );
    let payload = b"must-never-be-accepted-after-unauthenticated-ss-reply";
    timeout(IO, tunnel.write_all(payload))
        .await
        .expect("write timeout")
        .unwrap();
    let _ = tunnel.shutdown().await;
    let mut reply = Vec::new();
    let _ = timeout(IO, tunnel.read_to_end(&mut reply)).await;
    assert!(
        reply.is_empty(),
        "tampered AEAD reply reached the client: {reply:?}"
    );
    drop(tunnel);
    let stats = wait_stats(&engine, "ss tampered reply", |s| s.legacy.failed == 1).await;
    assert_eq!(
        (
            stats.legacy.accepted,
            stats.legacy.direct,
            stats.legacy.proxied,
            stats.legacy.unsupported,
            stats.legacy.named_failed,
            stats.legacy.cancelled
        ),
        (1, 0, 0, 0, 1, 0),
        "{stats:?}"
    );
    let node = stats.by_node.get("ss-tamper").expect("ss-tamper stats");
    assert_eq!(
        (node.sessions, node.succeeded, node.failed, node.unsupported),
        (1, 0, 1, 0)
    );
    assert_eq!(
        (
            server.accepted.load(Ordering::SeqCst),
            server.authenticated.load(Ordering::SeqCst)
        ),
        (1, 1),
        "real client AEAD request authenticated; only server reply was tampered"
    );
    assert_eq!(
        echo.hits.load(Ordering::SeqCst),
        0,
        "tampered peer must not trigger a DIRECT fallback"
    );
    assert_eq!(
        timeout(IO, engine.stop())
            .await
            .expect("stop timeout")
            .state,
        "stopped"
    );
    server.close();
    echo.close();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn vless_plain_tcp_real_loopback_forwarding_and_uuid_header_failures() {
    let echo = spawn_echo().await;
    let server = spawn_synthetic_vless(
        [
            0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x41, 0x11, 0x81, 0x11, 0x11, 0x11, 0x11, 0x11,
            0x11, 0x11,
        ],
        VlessReply::Echo,
    )
    .await;
    let proxies = format!("proxies:\n  - {{name: vless-node, type: vless, server: 127.0.0.1, port: {}, uuid: {UUID}, tls: false}}\n", server.addr.port());
    let (engine, proxy) = started(&yaml(&proxies, "  - MATCH,vless-node\n")).await;
    let first: Vec<u8> = (0..40_003usize)
        .map(|i| ((i * 17 + i / 197) % 256) as u8)
        .collect();
    let second: Vec<u8> = (0..513usize).map(|i| ((i * 29 + 7) % 256) as u8).collect();
    let mut total = 0u64;
    for (index, (kind, payload)) in [("http", first), ("socks", second)].into_iter().enumerate() {
        let mut tunnel = open_inbound(proxy, kind, echo.addr.port()).await;
        timeout(IO, tunnel.write_all(&payload))
            .await
            .expect("VLESS payload write timeout")
            .unwrap();
        let mut echoed = vec![0u8; payload.len()];
        read_exact_timed(&mut tunnel, &mut echoed).await;
        assert_eq!(echoed, payload, "{kind}: VLESS plaintext bytes changed");
        tunnel.shutdown().await.unwrap();
        let tail = read_to_end_timed(&mut tunnel).await;
        assert!(tail.is_empty(), "{kind}: unexpected trailing bytes");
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
                stats.legacy.cancelled
            ),
            (count, 0, count, 0, 0, 0, 0),
            "{kind}: {stats:?}"
        );
        assert_eq!(
            (stats.legacy.bytes_up, stats.legacy.bytes_down),
            (total, total),
            "{kind}: plaintext accounting"
        );
        let node = stats.by_node.get("vless-node").expect("vless node stats");
        assert_eq!(
            (
                node.sessions,
                node.succeeded,
                node.failed,
                node.unsupported,
                node.cancelled,
                node.bytes_up,
                node.bytes_down
            ),
            (count, count, 0, 0, 0, total, total)
        );
        assert_eq!(
            stats.by_protocol.get("vless").map(|p| (
                p.sessions,
                p.succeeded,
                p.failed,
                p.bytes_up,
                p.bytes_down
            )),
            Some((count, count, 0, total, total))
        );
    }
    assert_eq!(
        (
            server.accepted.load(Ordering::SeqCst),
            server.headers_ok.load(Ordering::SeqCst)
        ),
        (2, 2),
        "both VLESS requests carried exact version/UUID/addons/cmd/port/target framing"
    );
    assert_eq!(
        echo.hits.load(Ordering::SeqCst),
        2,
        "both VLESS relays actually dialed the requested echo target"
    );
    for rendered in [
        serde_json::to_string(&engine.status()).unwrap(),
        format!("{:?}", engine.status()),
    ] {
        assert!(
            !rendered.contains(UUID),
            "VLESS UUID leaked in status/debug"
        );
    }
    assert_eq!(
        timeout(IO, engine.stop())
            .await
            .expect("stop timeout")
            .state,
        "stopped"
    );
    server.close();

    // A syntactically complete but invalid VLESS response version is a named failure.
    let bad = spawn_synthetic_vless(
        [
            0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x41, 0x11, 0x81, 0x11, 0x11, 0x11, 0x11, 0x11,
            0x11, 0x11,
        ],
        VlessReply::BadVersion,
    )
    .await;
    let proxies = format!("proxies:\n  - {{name: vless-bad-reply, type: vless, server: 127.0.0.1, port: {}, uuid: {UUID}, tls: false}}\n", bad.addr.port());
    let (engine, proxy) = started(&yaml(&proxies, "  - MATCH,vless-bad-reply\n")).await;
    let disposition = format!("127.0.0.1:{}", echo.addr.port());
    let (stream, head) = http_connect(proxy, &disposition).await;
    assert!(
        head.starts_with(b"HTTP/1.1 502 "),
        "bad VLESS response version: {}",
        String::from_utf8_lossy(&head)
    );
    drop(stream);
    let stats = wait_stats(&engine, "vless bad version", |s| s.legacy.failed == 1).await;
    assert_eq!(
        (
            stats.legacy.direct,
            stats.legacy.proxied,
            stats.legacy.unsupported,
            stats.legacy.named_failed,
            stats.legacy.cancelled
        ),
        (0, 0, 0, 1, 0),
        "{stats:?}"
    );
    let node = stats
        .by_node
        .get("vless-bad-reply")
        .expect("vless-bad-reply stats");
    assert_eq!(
        (node.sessions, node.succeeded, node.failed, node.unsupported),
        (1, 0, 1, 0)
    );
    assert_eq!(stats.by_protocol.get("vless").map(|p| p.failed), Some(1));
    assert_eq!(
        (
            bad.accepted.load(Ordering::SeqCst),
            bad.headers_ok.load(Ordering::SeqCst)
        ),
        (1, 1),
        "client sent a valid request before the peer gave a bad response"
    );
    assert_eq!(
        echo.hits.load(Ordering::SeqCst),
        2,
        "failed VLESS handshake must not dial target directly"
    );
    assert_eq!(
        timeout(IO, engine.stop())
            .await
            .expect("stop timeout")
            .state,
        "stopped"
    );
    bad.close();

    // The peer expects 0x11..; a different configured UUID is rejected before any reply.
    let wrong = spawn_synthetic_vless(
        [
            0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x41, 0x11, 0x81, 0x11, 0x11, 0x11, 0x11, 0x11,
            0x11, 0x11,
        ],
        VlessReply::Echo,
    )
    .await;
    let wrong_uuid = "22222222-2222-4222-8222-222222222222";
    let proxies = format!("proxies:\n  - {{name: vless-wrong-uuid, type: vless, server: 127.0.0.1, port: {}, uuid: {wrong_uuid}, tls: false}}\n", wrong.addr.port());
    let (engine, proxy) = started(&yaml(&proxies, "  - MATCH,vless-wrong-uuid\n")).await;
    let (stream, head) = http_connect(proxy, &disposition).await;
    assert!(
        head.starts_with(b"HTTP/1.1 502 "),
        "wrong VLESS UUID: {}",
        String::from_utf8_lossy(&head)
    );
    drop(stream);
    let stats = wait_stats(&engine, "vless wrong uuid", |s| s.legacy.failed == 1).await;
    assert_eq!(
        (
            stats.legacy.direct,
            stats.legacy.proxied,
            stats.legacy.unsupported,
            stats.legacy.named_failed,
            stats.legacy.cancelled
        ),
        (0, 0, 0, 1, 0),
        "{stats:?}"
    );
    let node = stats
        .by_node
        .get("vless-wrong-uuid")
        .expect("vless-wrong-uuid stats");
    assert_eq!(
        (node.sessions, node.succeeded, node.failed, node.unsupported),
        (1, 0, 1, 0)
    );
    assert_eq!(
        (
            wrong.accepted.load(Ordering::SeqCst),
            wrong.headers_ok.load(Ordering::SeqCst)
        ),
        (1, 0),
        "peer received wrong UUID bytes and refused the request"
    );
    assert_eq!(
        echo.hits.load(Ordering::SeqCst),
        2,
        "wrong VLESS UUID must not dial target directly"
    );
    let stopped = timeout(IO, engine.stop()).await.expect("stop timeout");
    assert_eq!(stopped.state, "stopped");
    assert_eq!(
        echo.hits.load(Ordering::SeqCst),
        2,
        "tunnel counters stay unchanged through stop"
    );
    for rendered in [
        serde_json::to_string(&stopped).unwrap(),
        format!("{:?}", stopped),
    ] {
        assert!(!rendered.contains(wrong_uuid) && !rendered.contains(UUID));
    }
    wrong.close();
    echo.close();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn strict_tls_named_http_and_trojan_refuse_untrusted_loopback_without_direct_fallback() {
    let probe = spawn_probe_listener().await;
    let trojan_secret = "synthetic-trojan-tls-secret";
    let proxies = format!(concat!(
        "proxies:\n",
        "  - {{name: http-tls, type: http, server: 127.0.0.1, port: {port}, tls: true}}\n",
        "  - {{name: trojan-tls, type: trojan, server: 127.0.0.1, port: {port}, password: {secret}, tls: true}}\n"
    ), port = probe.addr.port(), secret = trojan_secret);
    let rules = "  - DOMAIN,tls-http.invalid,http-tls\n  - DOMAIN,tls-trojan.invalid,trojan-tls\n  - MATCH,REJECT\n";
    let source = yaml(&proxies, rules);
    let (engine, proxy) = started(&source).await;

    let (stream, head) = http_connect(proxy, "tls-http.invalid:443").await;
    assert!(
        head.starts_with(b"HTTP/1.1 502 "),
        "untrusted HTTP/TLS peer: {}",
        String::from_utf8_lossy(&head)
    );
    drop(stream);
    let stats = wait_stats(&engine, "http tls negative", |s| s.legacy.failed == 1).await;
    assert_eq!(
        (
            stats.legacy.direct,
            stats.legacy.proxied,
            stats.legacy.unsupported,
            stats.legacy.named_failed,
            stats.legacy.cancelled
        ),
        (0, 0, 0, 1, 0),
        "{stats:?}"
    );
    let node = stats.by_node.get("http-tls").expect("http-tls stats");
    assert_eq!(
        (node.sessions, node.succeeded, node.failed, node.unsupported),
        (1, 0, 1, 0)
    );
    assert_eq!(stats.by_protocol.get("http").map(|p| p.failed), Some(1));
    assert_eq!(
        probe.accepted.load(Ordering::SeqCst),
        1,
        "HTTP node dialed its strict-TLS peer once"
    );

    let (stream, head) = http_connect(proxy, "tls-trojan.invalid:443").await;
    assert!(
        head.starts_with(b"HTTP/1.1 502 "),
        "untrusted Trojan/TLS peer: {}",
        String::from_utf8_lossy(&head)
    );
    drop(stream);
    let stats = wait_stats(&engine, "trojan tls negative", |s| s.legacy.failed == 2).await;
    assert_eq!(
        (
            stats.legacy.accepted,
            stats.legacy.direct,
            stats.legacy.proxied,
            stats.legacy.unsupported,
            stats.legacy.named_failed,
            stats.legacy.cancelled
        ),
        (2, 0, 0, 0, 2, 0),
        "{stats:?}"
    );
    let node = stats.by_node.get("trojan-tls").expect("trojan-tls stats");
    assert_eq!(
        (node.sessions, node.succeeded, node.failed, node.unsupported),
        (1, 0, 1, 0)
    );
    assert_eq!(stats.by_protocol.get("trojan").map(|p| p.failed), Some(1));
    assert_eq!(
        probe.accepted.load(Ordering::SeqCst),
        2,
        "Trojan node also dialed its TLS peer once; no auth was attempted in cleartext"
    );
    let seen = probe.first_bytes.lock().unwrap().clone();
    assert!(seen.len() >= 2 && seen[0] == 0x16, "peers received TLS ClientHello record bytes, not cleartext proxy credentials/requests: {:?}", &seen[..seen.len().min(16)]);
    assert!(!seen
        .windows(trojan_secret.len())
        .any(|w| w == trojan_secret.as_bytes()));
    for rendered in [
        serde_json::to_string(&engine.status()).unwrap(),
        format!("{:?}", engine.status()),
    ] {
        assert!(
            !rendered.contains(trojan_secret),
            "Trojan secret leaked in status/debug"
        );
    }
    assert_eq!(
        timeout(IO, engine.stop())
            .await
            .expect("stop timeout")
            .state,
        "stopped"
    );
    probe.close();
}
