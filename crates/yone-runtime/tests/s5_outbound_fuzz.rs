//! Deterministic protocol-level fuzz/property regression for named outbound
//! HTTP CONNECT and SOCKS5 handshakes.
//!
//! Every round uses fresh real loopback sockets and a fresh engine. Only the
//! handshake clock is manual. Seeds, cuts and inputs are derived from a fixed
//! SplitMix64 seed; no wall-clock timing is used to guess a race. Scripted
//! upstreams validate the redacted outbound request shape and drain to EOF
//! after their reply, while clients half-close after sending the ingress
//! request plus a synthetic payload. Per-round summaries are printed without
//! credentials (only counts, mode tags, cut shapes and fixed case labels).

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{oneshot, watch};
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::{timeout, Instant};
use yone_core::parse_config;
use yone_runtime::{Elapsed, Engine, RuntimeEnv, StatsSnapshot};

const IO: Duration = Duration::from_secs(5);
const SAFETY: Duration = Duration::from_secs(15);
const MAX_HTTP_RESPONSE_HEAD: usize = 32 * 1024;
const ESTABLISHED: &[u8] = b"HTTP/1.1 200 Connection Established\r\nProxy-Agent: Yone\r\n\r\n";
const FAILURE_502: &[u8] = b"HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: 38\r\nConnection: close\r\n\r\nYone: named upstream handshake failed\n";
const SOCKS_METHOD_OK: &[u8] = &[5, 0];
const SOCKS_REPLY_OK: &[u8] = &[5, 0, 0, 1, 0, 0, 0, 0, 0, 0];
const SOCKS_REPLY_FAILURE: &[u8] = &[5, 1, 0, 1, 0, 0, 0, 0, 0, 0];
const GOLDEN: u64 = 0x9E37_79B9_7F4A_7C15;

const SEED_HTTP_OK: u64 = 0x4874_7470_4F4B_0001;
const SEED_HTTP_FAIL: u64 = 0x4874_7470_4241_4402;
const SEED_HTTP_BOUNDARY: u64 = 0x4874_7470_4C49_4D03;
const SEED_SOCKS_OK: u64 = 0x534F_434B_4F4B_0004;
const SEED_SOCKS_FAIL: u64 = 0x534F_434B_4241_4405;
const SEED_TIMEOUT: u64 = 0x5449_4D45_4F55_5406;
const SEED_CANCEL: u64 = 0x4341_4E43_454C_0007;
const SEED_PREFETCH_REGRESSION: u64 = 0x5052_4546_4554_4348;

/// Frozen manual clock. Host time never moves it; only advance does.
#[derive(Clone)]
struct ManualClock {
    millis: Arc<AtomicU64>,
    ticks: Arc<watch::Sender<u64>>,
}
impl ManualClock {
    fn new() -> Self {
        let (ticks, _) = watch::channel(0);
        Self {
            millis: Arc::new(AtomicU64::new(0)),
            ticks: Arc::new(ticks),
        }
    }
    fn now(&self) -> Duration {
        Duration::from_millis(self.millis.load(Ordering::SeqCst))
    }
    fn advance(&self, duration: Duration) {
        let add = u64::try_from(duration.as_millis()).expect("manual duration fits milliseconds");
        assert!(add > 0, "manual clock moves forward in whole milliseconds");
        let next = self.millis.fetch_add(add, Ordering::SeqCst) + add;
        self.ticks.send_replace(next);
    }
    async fn sleep_until(&self, deadline: Duration) {
        let mut ticks = self.ticks.subscribe();
        loop {
            if self.now() >= deadline {
                return;
            }
            if ticks.changed().await.is_err() {
                return;
            }
        }
    }
}

/// Real loopback transport/tasks with handshake deadlines driven by ManualClock.
#[derive(Clone)]
struct ManualEnv {
    clock: ManualClock,
}
impl ManualEnv {
    fn new() -> Self {
        Self {
            clock: ManualClock::new(),
        }
    }
}
impl RuntimeEnv for ManualEnv {
    type Stream = TcpStream;
    type Listener = TcpListener;
    fn now(&self) -> Duration {
        self.clock.now()
    }
    async fn timeout<F>(&self, duration: Duration, future: F) -> Result<F::Output, Elapsed>
    where
        F: Future + Send,
    {
        let clock = self.clock.clone();
        let deadline = self.clock.now() + duration;
        let sleeper = async move { clock.sleep_until(deadline).await };
        tokio::pin!(future);
        tokio::pin!(sleeper);
        tokio::select! {
            biased;
            output = &mut future => Ok(output),
            _ = &mut sleeper => Err(Elapsed),
        }
    }
    async fn bind(&self, addr: SocketAddr) -> io::Result<(Self::Listener, SocketAddr)> {
        let listener = TcpListener::bind(addr).await?;
        let local = listener.local_addr()?;
        Ok((listener, local))
    }
    async fn accept(&self, listener: &Self::Listener) -> io::Result<(Self::Stream, SocketAddr)> {
        let (stream, peer) = listener.accept().await?;
        stream.set_nodelay(true)?;
        Ok((stream, peer))
    }
    async fn connect(&self, addr: SocketAddr) -> io::Result<Self::Stream> {
        TcpStream::connect(addr).await
    }
    async fn resolve(&self, host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
        tokio::net::lookup_host((host, port))
            .await
            .map(Iterator::collect)
    }
    async fn yield_now(&self) {
        tokio::task::yield_now().await;
    }
    fn spawn<F>(&self, future: F) -> JoinHandle<F::Output>
    where
        F: Future + Send + 'static,
        F::Output: Send + 'static,
    {
        tokio::spawn(future)
    }
    fn spawn_tracked<F>(&self, tasks: &mut JoinSet<()>, future: F)
    where
        F: Future<Output = ()> + Send + 'static,
    {
        tasks.spawn(future);
    }
}

/// Fixed-algorithm SplitMix64. A round's printed seed fully determines inputs.
struct Rng(u64);
impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed)
    }
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(GOLDEN);
        mix(self.0)
    }
    fn below(&mut self, n: usize) -> usize {
        assert!(n > 0, "non-empty range");
        (self.next_u64() % n as u64) as usize
    }
    fn range(&mut self, lo: usize, hi: usize) -> usize {
        assert!(lo <= hi, "ordered range");
        lo + self.below(hi - lo + 1)
    }
    fn byte(&mut self) -> u8 {
        self.next_u64() as u8
    }
}
fn mix(mut z: u64) -> u64 {
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}
fn round_seed(base: u64, round: usize) -> u64 {
    mix(base.wrapping_add((round as u64).wrapping_mul(GOLDEN)))
}
fn hex_seed(seed: u64) -> String {
    format!("0x{seed:016x}")
}
fn alnum(rng: &mut Rng, len: usize) -> Vec<u8> {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    (0..len)
        .map(|_| ALPHABET[rng.below(ALPHABET.len())])
        .collect()
}
fn ascii(bytes: &[u8]) -> &str {
    std::str::from_utf8(bytes).expect("synthetic ASCII")
}

/// How scripted bytes are handed to TCP write_all calls.
#[derive(Clone, Debug)]
enum Frag {
    Whole,
    Every(usize),
    Cuts(Vec<usize>),
}
impl Frag {
    fn chunks(&self, bytes: &[u8]) -> Vec<Vec<u8>> {
        match self {
            Frag::Whole => {
                if bytes.is_empty() {
                    Vec::new()
                } else {
                    vec![bytes.to_vec()]
                }
            }
            Frag::Every(n) => bytes.chunks((*n).max(1)).map(|c| c.to_vec()).collect(),
            Frag::Cuts(cuts) => {
                let mut out = Vec::new();
                let mut pos = 0usize;
                for &len in cuts {
                    if pos >= bytes.len() {
                        break;
                    }
                    let end = pos.saturating_add(len).min(bytes.len());
                    if end > pos {
                        out.push(bytes[pos..end].to_vec());
                        pos = end;
                    }
                }
                if pos < bytes.len() {
                    out.push(bytes[pos..].to_vec());
                }
                out
            }
        }
    }
    fn label(&self) -> String {
        match self {
            Frag::Whole => "whole".to_string(),
            Frag::Every(n) => format!("every{n}"),
            Frag::Cuts(cuts) => {
                let shown: Vec<String> = cuts.iter().take(8).map(|n| n.to_string()).collect();
                if cuts.len() > 8 {
                    format!("cuts[{}+{}]", shown.join(","), cuts.len() - 8)
                } else {
                    format!("cuts[{}]", shown.join(","))
                }
            }
        }
    }
}
fn random_frag(rng: &mut Rng, len: usize) -> Frag {
    if len <= 1 {
        return Frag::Whole;
    }
    if len > 512 {
        let count = rng.range(1, 5).min(len - 1);
        let mut cuts = Vec::with_capacity(count);
        for _ in 0..count {
            let cut = rng.range(1, len - 1);
            if !cuts.contains(&cut) {
                cuts.push(cut);
            }
        }
        return Frag::Cuts(cuts);
    }
    match rng.below(6) {
        0 => Frag::Whole,
        1 => Frag::Every(1),
        2 => Frag::Every(rng.range(2, 5)),
        3 => Frag::Every(rng.range(5, 17)),
        _ => {
            let count = rng.range(1, 6).min(len - 1);
            let mut cuts = Vec::with_capacity(count);
            for _ in 0..count {
                let cut = rng.range(1, len - 1);
                if !cuts.contains(&cut) {
                    cuts.push(cut);
                }
            }
            Frag::Cuts(cuts)
        }
    }
}

fn base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = chunk.get(1).copied().unwrap_or(0) as u32;
        let b2 = chunk.get(2).copied().unwrap_or(0) as u32;
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 63) as usize] as char);
        out.push(TABLE[((triple >> 12) & 63) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((triple >> 6) & 63) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(triple & 63) as usize] as char
        } else {
            '='
        });
    }
    out
}

/// Synthetic credential material. Never written to logs or panic messages.
#[derive(Clone)]
struct Credentials {
    user: Vec<u8>,
    pass: Vec<u8>,
}
impl Credentials {
    fn fresh(rng: &mut Rng) -> Self {
        let mut user = b"fz-user-".to_vec();
        let user_len = rng.range(6, 26);
        user.extend_from_slice(&alnum(rng, user_len));
        let mut pass = b"fz-pass-".to_vec();
        let pass_len = rng.range(8, 30);
        pass.extend_from_slice(&alnum(rng, pass_len));
        Self { user, pass }
    }
    fn basic(&self) -> String {
        let mut plain = self.user.clone();
        plain.push(b':');
        plain.extend_from_slice(&self.pass);
        base64(&plain)
    }
    fn secrets(&self) -> Vec<(&'static str, Vec<u8>)> {
        let mut joined = self.user.clone();
        joined.push(b':');
        joined.extend_from_slice(&self.pass);
        vec![
            ("configured-user", self.user.clone()),
            ("configured-pass", self.pass.clone()),
            ("configured-user-colon-pass", joined),
            ("configured-basic-token", self.basic().into_bytes()),
        ]
    }
}
fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}
fn assert_no_secret_bytes(ctx: &str, creds: Option<&Credentials>, haystack: &[u8]) {
    if let Some(creds) = creds {
        for (label, secret) in creds.secrets() {
            if contains_bytes(haystack, &secret) {
                panic!("{ctx}: {label} material appeared in external observable output (value redacted)");
            }
        }
    }
}
fn assert_no_secret_text(ctx: &str, creds: Option<&Credentials>, text: &str) {
    assert_no_secret_bytes(ctx, creds, text.as_bytes());
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mode {
    HttpPlain,
    HttpBasic,
    SocksPlain,
    SocksUserPass,
}
impl Mode {
    fn tag(self) -> &'static str {
        match self {
            Mode::HttpPlain => "http-noauth",
            Mode::HttpBasic => "http-basic",
            Mode::SocksPlain => "socks5-noauth",
            Mode::SocksUserPass => "socks5-userpass",
        }
    }
    fn is_http(self) -> bool {
        matches!(self, Mode::HttpPlain | Mode::HttpBasic)
    }
    fn is_userpass(self) -> bool {
        matches!(self, Mode::HttpBasic | Mode::SocksUserPass)
    }
    fn proxy_type(self) -> &'static str {
        if self.is_http() {
            "http"
        } else {
            "socks5"
        }
    }
}

fn parse_named_config(port: u16, mode: Mode, creds: Option<&Credentials>) -> yone_core::Config {
    let mut auth = String::new();
    if let Some(creds) = creds {
        assert!(
            mode.is_userpass(),
            "credentials only for authenticated modes"
        );
        auth.push_str("    username: ");
        auth.push_str(ascii(&creds.user));
        auth.push_str("\n    password: ");
        auth.push_str(ascii(&creds.pass));
        auth.push('\n');
    } else {
        assert!(!mode.is_userpass(), "authenticated mode needs credentials");
    }
    let source = format!(
        "mode: rule\nbind-address: 127.0.0.1\nmixed-port: 0\ns5-outbound: named-tcp-v1\nproxies:\n  - name: scripted-node\n    type: {}\n    server: 127.0.0.1\n    port: {}\n{}rules:\n  - MATCH,scripted-node\n",
        mode.proxy_type(),
        port,
        auth
    );
    parse_config(&source)
        .unwrap_or_else(|err| panic!("fuzz config invalid for {}: {err:?}", mode.tag()))
}

async fn start_manual(
    upstream_port: u16,
    mode: Mode,
    creds: Option<&Credentials>,
) -> (Engine<ManualEnv>, ManualEnv, SocketAddr) {
    let env = ManualEnv::new();
    let engine = Engine::with_env(parse_named_config(upstream_port, mode, creds), env.clone());
    let started = timeout(SAFETY, engine.start())
        .await
        .expect("manual engine start guard")
        .unwrap_or_else(|err| panic!("manual engine starts: {err:?}"));
    let addr = started
        .mixed_address
        .expect("bound mixed address")
        .parse()
        .expect("socket address");
    (engine, env, addr)
}

/// Wait for an observable terminal predicate AND full resource reclamation.
async fn wait_terminal(
    engine: &Engine<ManualEnv>,
    ctx: &str,
    predicate: impl Fn(&StatsSnapshot) -> bool,
) -> StatsSnapshot {
    let deadline = Instant::now() + IO;
    loop {
        let status = engine.status();
        let resources = engine.resources();
        if status.stats.active == 0
            && resources.active == 0
            && resources.waiting == 0
            && resources.acquired_total == resources.released_total
            && predicate(&status.stats)
        {
            return status.stats;
        }
        assert!(
            Instant::now() < deadline,
            "{ctx}: engine did not reach a terminal reaped state; state={} stats={:?} resources={resources:?}",
            status.state, status.stats
        );
        tokio::task::yield_now().await;
    }
}

fn business_stats(
    success: bool,
    handshake_up: u64,
    handshake_down: u64,
    bytes_up: u64,
    bytes_down: u64,
) -> StatsSnapshot {
    StatsSnapshot {
        accepted: 1,
        active: 0,
        direct: 0,
        proxied: u64::from(success),
        rejected: 0,
        unsupported: 0,
        failed: u64::from(!success),
        named_failed: u64::from(!success),
        cancelled: 0,
        bytes_up,
        bytes_down,
        handshake_bytes_up: handshake_up,
        handshake_bytes_down: handshake_down,
    }
}

async fn stop_and_check(
    engine: &Engine<ManualEnv>,
    ctx: &str,
    creds: Option<&Credentials>,
) -> StatsSnapshot {
    let stopped = timeout(SAFETY, engine.stop())
        .await
        .unwrap_or_else(|_| panic!("{ctx}: engine.stop timed out"));
    assert_eq!(stopped.state, "stopped", "{ctx}: stop terminal state");
    let resources = engine.resources();
    assert_eq!(resources.active, 0, "{ctx}: active resource after stop");
    assert_eq!(resources.waiting, 0, "{ctx}: waiting resource after stop");
    assert_eq!(
        resources.acquired_total, resources.released_total,
        "{ctx}: resource acquisition/release mismatch after stop"
    );
    assert!(resources.peak <= resources.limit, "{ctx}: peak above limit");
    let observable = format!(
        "{:?}|{:?}|{:?}|{:?}",
        stopped,
        engine.status(),
        engine.resources(),
        engine.observations()
    );
    assert_no_secret_text(ctx, creds, &observable);
    stopped.stats
}

async fn write_all_chunks(
    peer: &mut TcpStream,
    chunks: &[Vec<u8>],
    ctx: &str,
    allow_early_close: bool,
) -> bool {
    for (index, chunk) in chunks.iter().enumerate() {
        match timeout(IO, peer.write_all(chunk)).await {
            Err(_) => panic!("{ctx}: scripted write fragment {index} timed out"),
            Ok(Ok(())) => {}
            Ok(Err(err)) => {
                if allow_early_close
                    && matches!(
                        err.kind(),
                        io::ErrorKind::BrokenPipe
                            | io::ErrorKind::ConnectionReset
                            | io::ErrorKind::ConnectionAborted
                    )
                {
                    return false;
                }
                panic!(
                    "{ctx}: scripted write fragment {index} failed: {:?}",
                    err.kind()
                );
            }
        }
    }
    true
}

async fn drain_eof(peer: &mut TcpStream, ctx: &str) -> io::Result<Vec<u8>> {
    let mut seen = Vec::new();
    match timeout(IO, peer.read_to_end(&mut seen)).await {
        Err(_) => panic!(
            "{ctx}: scripted upstream drain timed out (runtime did not close/reap its socket)"
        ),
        Ok(result) => result.map(|_| seen),
    }
}

async fn connect_client(addr: SocketAddr, ctx: &str) -> TcpStream {
    timeout(IO, TcpStream::connect(addr))
        .await
        .unwrap_or_else(|_| panic!("{ctx}: client connect timed out"))
        .unwrap_or_else(|err| panic!("{ctx}: client connect failed: {:?}", err.kind()))
}

async fn read_client_to_eof(client: &mut TcpStream, ctx: &str) -> Vec<u8> {
    let mut got = Vec::new();
    match timeout(IO, client.read_to_end(&mut got)).await {
        Err(_) => panic!("{ctx}: proxy did not close client / timed out reading response"),
        Ok(Ok(_)) => {}
        Ok(Err(err))
            if matches!(
                err.kind(),
                io::ErrorKind::ConnectionReset
                    | io::ErrorKind::ConnectionAborted
                    | io::ErrorKind::BrokenPipe
            ) =>
        {
            // Closing a rejected socket while unread client payload remains can
            // legally reset the connection; exact response bytes still checked.
        }
        Ok(Err(err)) => panic!("{ctx}: client read failed: {:?}", err.kind()),
    }
    got
}

async fn half_close_writer(peer: &mut TcpStream, ctx: &str, allow_early_close: bool) {
    match timeout(IO, peer.shutdown()).await {
        Err(_) => panic!("{ctx}: scripted upstream half-close timed out"),
        Ok(Ok(())) => {}
        Ok(Err(err))
            if allow_early_close
                && matches!(
                    err.kind(),
                    io::ErrorKind::BrokenPipe
                        | io::ErrorKind::ConnectionReset
                        | io::ErrorKind::ConnectionAborted
                        | io::ErrorKind::NotConnected
                ) => {}
        Ok(Err(err)) => panic!(
            "{ctx}: scripted upstream half-close failed: {:?}",
            err.kind()
        ),
    }
}

/// Return inclusive end of the first CRLFCRLF terminator, independent of parser.
fn find_head_end(bytes: &[u8]) -> Option<usize> {
    bytes
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|p| p + 4)
}

fn payload_bytes(rng: &mut Rng) -> Vec<u8> {
    let len = rng.range(1, 48);
    let mut out = b"FZPAY:".to_vec();
    out.extend_from_slice(&alnum(rng, len));
    out
}
fn tail_bytes(rng: &mut Rng, seed: u64, tag: &[u8]) -> Vec<u8> {
    let len = match rng.below(7) {
        0 => 0,
        1 => 1,
        2 => rng.range(2, 8),
        3 => rng.range(9, 48),
        4 => 49 + rng.below(160),
        5 => 257 + rng.below(700),
        _ => 1025 + rng.below(300),
    };
    if len == 0 {
        return Vec::new();
    }
    let mut out = tag.to_vec();
    out.extend_from_slice(&seed.to_be_bytes());
    out.extend_from_slice(&[0xA5, 0x5A, 0x00, 0xFF]);
    let mut i = 0usize;
    while out.len() < len {
        let b = rng.byte();
        out.push(if i.is_multiple_of(5) { b } else { b | 0x80 });
        i += 1;
    }
    out.truncate(len);
    out
}

fn http_expected_request(host: &str, port: u16, creds: Option<&Credentials>) -> Vec<u8> {
    let authority = format!("{host}:{port}");
    let mut out = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n").into_bytes();
    if let Some(creds) = creds {
        out.extend_from_slice(b"Proxy-Authorization: Basic ");
        out.extend_from_slice(creds.basic().as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"\r\n");
    out
}

struct HttpRound {
    case: String,
    mode: Mode,
    creds: Option<Credentials>,
    host: String,
    port: u16,
    payload: Vec<u8>,
    inbound_frag: Frag,
    response: Vec<u8>,
    response_frag: Frag,
    expect_success: bool,
}

async fn run_http_round(suite: &str, round: usize, seed: u64, r: HttpRound) {
    let ctx = format!(
        "suite={suite} round={round} seed={} case={} mode={}",
        hex_seed(seed),
        r.case,
        r.mode.tag()
    );
    assert!(r.mode.is_http(), "{ctx}: HTTP runner needs HTTP mode");
    assert_eq!(
        r.mode.is_userpass(),
        r.creds.is_some(),
        "{ctx}: mode/credentials mismatch"
    );
    let outbound_expected = http_expected_request(&r.host, r.port, r.creds.as_ref());
    let authority = format!("{}:{}", r.host, r.port);
    let inbound_sentinel = format!("inbound-basic-{:016x}", mix(seed ^ 0xA11C_E5A1));
    let mut inbound_head = format!(
        "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\nProxy-Authorization: Basic {inbound_sentinel}\r\nUser-Agent: yone-s5-fuzz\r\n\r\n"
    )
    .into_bytes();
    let inbound_head_len = inbound_head.len() as u64;
    let mut inbound_wire = std::mem::take(&mut inbound_head);
    inbound_wire.extend_from_slice(&r.payload);
    let inbound_chunks = r.inbound_frag.chunks(&inbound_wire);
    let response_chunks = r.response_frag.chunks(&r.response);

    let tail: &[u8] = if r.expect_success {
        let end = find_head_end(&r.response)
            .unwrap_or_else(|| panic!("{ctx}: success script lacks complete response head"));
        &r.response[end..]
    } else {
        &[]
    };

    let listener = timeout(IO, TcpListener::bind("127.0.0.1:0"))
        .await
        .expect("listener bind guard")
        .expect("bind scripted upstream");
    let upstream_port = listener.local_addr().unwrap().port();
    let (engine, _env, proxy_addr) = start_manual(upstream_port, r.mode, r.creds.as_ref()).await;
    let (inbound_done_tx, inbound_done_rx) = oneshot::channel::<()>();
    let expected_payload = r.payload.clone();
    let outbound_actual = outbound_expected.len();

    let cctx = ctx.clone();
    let client_fut = async move {
        let mut client = connect_client(proxy_addr, &cctx).await;
        for (index, chunk) in inbound_chunks.iter().enumerate() {
            timeout(IO, client.write_all(chunk))
                .await
                .unwrap_or_else(|_| panic!("{cctx}: ingress write chunk {index} timed out"))
                .unwrap_or_else(|err| {
                    panic!("{cctx}: ingress write chunk {index}: {:?}", err.kind())
                });
        }
        let _ = inbound_done_tx.send(());
        timeout(IO, client.shutdown())
            .await
            .unwrap_or_else(|_| panic!("{cctx}: client shutdown timed out"))
            .unwrap_or_else(|err| panic!("{cctx}: client shutdown: {:?}", err.kind()));
        read_client_to_eof(&mut client, &cctx).await
    };

    let uctx = ctx.clone();
    let expect_success = r.expect_success;
    let upstream_fut = async move {
        let (mut upstream, _) = timeout(IO, listener.accept())
            .await
            .unwrap_or_else(|_| panic!("{uctx}: upstream accept timed out (runtime never dialed)"))
            .unwrap_or_else(|err| panic!("{uctx}: upstream accept failed: {:?}", err.kind()));
        let mut got = vec![0u8; outbound_expected.len()];
        timeout(IO, upstream.read_exact(&mut got))
            .await
            .unwrap_or_else(|_| panic!("{uctx}: outbound request read timed out"))
            .unwrap_or_else(|err| panic!("{uctx}: outbound request read failed: {:?}", err.kind()));
        if got != outbound_expected {
            let first_diff = got.iter().zip(&outbound_expected).position(|(a, b)| a != b);
            panic!("{uctx}: outbound CONNECT request mismatch at byte {first_diff:?} (material redacted)");
        }
        timeout(IO, inbound_done_rx)
            .await
            .unwrap_or_else(|_| panic!("{uctx}: ingress barrier timed out"))
            .unwrap_or_else(|_| panic!("{uctx}: client dropped before barrier"));
        let completed =
            write_all_chunks(&mut upstream, &response_chunks, &uctx, !expect_success).await;
        if expect_success && !completed {
            panic!("{uctx}: runtime closed upstream while success response was being written");
        }
        half_close_writer(&mut upstream, &uctx, !expect_success).await;
        match drain_eof(&mut upstream, &uctx).await {
            Ok(seen) => {
                if expect_success {
                    if seen != expected_payload {
                        panic!(
                            "{uctx}: upstream business payload mismatch (got {} bytes, expected {}; material redacted)",
                            seen.len(),
                            expected_payload.len()
                        );
                    }
                } else if !seen.is_empty() {
                    panic!("{uctx}: rejected handshake still forwarded {} client payload bytes upstream", seen.len());
                }
            }
            Err(err) => {
                if expect_success {
                    panic!("{uctx}: success upstream drain failed: {:?}", err.kind());
                }
                assert!(
                    matches!(
                        err.kind(),
                        io::ErrorKind::ConnectionReset
                            | io::ErrorKind::BrokenPipe
                            | io::ErrorKind::ConnectionAborted
                    ),
                    "{uctx}: rejected upstream drain failed unexpectedly: {:?}",
                    err.kind()
                );
            }
        }
    };

    let ((), client_got) = timeout(SAFETY, async { tokio::join!(upstream_fut, client_fut) })
        .await
        .unwrap_or_else(|_| panic!("{ctx}: round exceeded safety guard (hang/leak)"));

    assert_no_secret_bytes(&ctx, r.creds.as_ref(), &client_got);
    let mut expected = business_stats(
        r.expect_success,
        inbound_head_len + outbound_actual as u64,
        if r.expect_success {
            (r.response.len() - tail.len() + ESTABLISHED.len()) as u64
        } else {
            FAILURE_502.len() as u64
        },
        if r.expect_success {
            r.payload.len() as u64
        } else {
            0
        },
        if r.expect_success {
            tail.len() as u64
        } else {
            0
        },
    );
    let consumed_range = if r.expect_success {
        let mut expected_client = ESTABLISHED.to_vec();
        expected_client.extend_from_slice(tail);
        assert_eq!(
            client_got.len(),
            expected_client.len(),
            "{ctx}: success-client byte count mismatch"
        );
        if client_got != expected_client {
            let first_diff = client_got
                .iter()
                .zip(&expected_client)
                .position(|(a, b)| a != b);
            panic!("{ctx}: success client response/tail mismatch at byte {first_diff:?} (material redacted)");
        }
        None
    } else {
        assert_eq!(
            client_got, FAILURE_502,
            "{ctx}: rejected named HTTP handshake must yield only the fixed 502"
        );
        let (lo, hi) = if let Some(end) = find_head_end(&r.response) {
            if end > MAX_HTTP_RESPONSE_HEAD {
                (MAX_HTTP_RESPONSE_HEAD as u64, MAX_HTTP_RESPONSE_HEAD as u64)
            } else {
                (
                    end as u64,
                    (r.response.len().min(MAX_HTTP_RESPONSE_HEAD) as u64).max(end as u64),
                )
            }
        } else {
            let consumed = r.response.len().min(MAX_HTTP_RESPONSE_HEAD) as u64;
            (consumed, consumed)
        };
        Some((lo, hi))
    };

    let stats = wait_terminal(&engine, &ctx, |s| {
        s.accepted == 1
            && s.proxied == u64::from(r.expect_success)
            && s.failed == u64::from(!r.expect_success)
    })
    .await;
    if let Some((lo, hi)) = consumed_range {
        let base = FAILURE_502.len() as u64;
        assert!(
            stats.handshake_bytes_down >= base + lo && stats.handshake_bytes_down <= base + hi,
            "{ctx}: handshake-down outside consumed-read bound: got {} expected [{}, {}] plus fixed 502 {}",
            stats.handshake_bytes_down,
            lo,
            hi,
            base
        );
        expected.handshake_bytes_down = stats.handshake_bytes_down;
    }
    assert_eq!(stats, expected, "{ctx}: terminal stats mismatch");
    let stopped_stats = stop_and_check(&engine, &ctx, r.creds.as_ref()).await;
    assert_eq!(stopped_stats, stats, "{ctx}: stats changed after stop");
    println!(
        "OUTBOUND_FUZZ suite={suite} round={round} seed={} mode={} case={} ingress_frag={} response_frag={} response_bytes={} expected={} client_bytes={} upstream_request_bytes={} stats={:?}",
        hex_seed(seed),
        r.mode.tag(),
        r.case,
        r.inbound_frag.label(),
        r.response_frag.label(),
        r.response.len(),
        if r.expect_success { "established-exact-prefetch" } else { "fixed-502" },
        client_got.len(),
        outbound_actual,
        stats
    );
}

fn random_http_reason(rng: &mut Rng) -> Vec<u8> {
    match rng.below(6) {
        0 => Vec::new(),
        1 => b"OK".to_vec(),
        2 => b"Connection Established".to_vec(),
        3 => b"Custom Reason\tWith Tab and  Spaces".to_vec(),
        4 => "合成-原因-".as_bytes().to_vec(),
        _ => {
            let mut out = b"R ".to_vec();
            for _ in 0..rng.range(1, 24) {
                out.push(match rng.below(4) {
                    0 => b' ',
                    1 => b'\t',
                    2 => rng.range(0x80, 0xFF) as u8,
                    _ => rng.range(0x21, 0x7E) as u8,
                });
            }
            out
        }
    }
}
fn random_http_value(rng: &mut Rng, len: usize) -> Vec<u8> {
    (0..len)
        .map(|_| match rng.below(6) {
            0 => b' ',
            1 => b'\t',
            2 => rng.range(0x80, 0xFF) as u8,
            _ => rng.range(0x21, 0x7E) as u8,
        })
        .collect()
}

fn valid_http_success_response(
    seed: u64,
    round: usize,
    rng: &mut Rng,
    creds: Option<&Credentials>,
) -> Vec<u8> {
    let version = if rng.below(4) == 0 {
        "HTTP/1.0"
    } else {
        "HTTP/1.1"
    };
    let code = 200 + rng.below(100);
    let reason = random_http_reason(rng);
    let mut out = format!("{version} {code}").into_bytes();
    if rng.below(5) != 0 || !reason.is_empty() {
        out.push(b' ');
        out.extend_from_slice(&reason);
    }
    out.extend_from_slice(b"\r\n");
    let header_count = rng.range(0, 8);
    for index in 0..header_count {
        out.extend_from_slice(format!("X-Fuzz-{index}-{}", round % 7).as_bytes());
        out.extend_from_slice(b": ");
        let len = if rng.below(8) == 0 {
            rng.range(65, 700)
        } else {
            rng.range(0, 28)
        };
        out.extend_from_slice(&random_http_value(rng, len));
        out.extend_from_slice(b"\r\n");
    }
    if rng.below(3) == 0 {
        out.extend_from_slice(b"X-Ignored-Obs-Text: \x80\xff-visible-upstream-only\r\n");
    }
    if let Some(creds) = creds {
        if rng.below(2) == 0 {
            out.extend_from_slice(b"X-Ignored-Auth-Echo: ");
            out.extend_from_slice(&creds.user);
            out.push(b':');
            out.extend_from_slice(&creds.pass);
            out.push(b' ');
            out.extend_from_slice(creds.basic().as_bytes());
            out.extend_from_slice(b"\r\n");
        }
    }
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(&tail_bytes(rng, seed, b"UPSTREAM-TAIL:"));
    out
}

struct HttpRoundSpec {
    round: usize,
    case: String,
    mode: Mode,
    response: Vec<u8>,
    expect_success: bool,
    response_frag: Option<Frag>,
}

fn make_http_round(rng: &mut Rng, spec: HttpRoundSpec) -> HttpRound {
    let HttpRoundSpec {
        round,
        case,
        mode,
        response,
        expect_success,
        response_frag,
    } = spec;
    let creds = if mode.is_userpass() {
        Some(Credentials::fresh(rng))
    } else {
        None
    };
    let host = format!("target-{round}.fuzz.invalid");
    let port = (1 + rng.below(65535)) as u16;
    let payload = payload_bytes(rng);
    let ingress_len_guess = 160 + payload.len();
    let inbound_frag = random_frag(rng, ingress_len_guess);
    let response_frag = response_frag.unwrap_or_else(|| random_frag(rng, response.len()));
    HttpRound {
        case,
        mode,
        creds,
        host,
        port,
        payload,
        inbound_frag,
        response,
        response_frag,
        expect_success,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http_connect_success_fuzz_fragmented_2xx_prefetch_is_exact() {
    const ROUNDS: usize = 24;
    for round in 0..ROUNDS {
        let seed = round_seed(SEED_HTTP_OK, round);
        let mut rng = Rng::new(seed);
        let mode = if round % 2 == 0 {
            Mode::HttpPlain
        } else {
            Mode::HttpBasic
        };
        let creds = if mode.is_userpass() {
            Some(Credentials::fresh(&mut rng))
        } else {
            None
        };
        let response = valid_http_success_response(seed, round, &mut rng, creds.as_ref());
        let host = format!("target-{round}.fuzz.invalid");
        let port = (1 + rng.below(65535)) as u16;
        let payload = payload_bytes(&mut rng);
        let inbound_frag = random_frag(&mut rng, 160 + payload.len());
        let response_frag = random_frag(&mut rng, response.len());
        let r = HttpRound {
            case: "valid-random-2xx".to_string(),
            mode,
            creds,
            host,
            port,
            payload,
            inbound_frag,
            response,
            response_frag,
            expect_success: true,
        };
        run_http_round("http-success", round, seed, r).await;
    }
}

fn valid_http_failure_cases() -> Vec<(String, Vec<u8>)> {
    let mut cases: Vec<(String, Vec<u8>)> = Vec::new();
    let mut add = |label: &str, bytes: Vec<u8>| cases.push((label.to_string(), bytes));
    add("empty-response-eof", Vec::new());
    add("wrong-version-http2", b"HTTP/2 200 OK\r\n\r\n".to_vec());
    add("wrong-version-http12", b"HTTP/1.2 200 OK\r\n\r\n".to_vec());
    add(
        "wrong-version-lowercase",
        b"http/1.1 200 OK\r\n\r\n".to_vec(),
    );
    add("wrong-version-icy", b"ICY 200 OK\r\n\r\n".to_vec());
    add("missing-version", b"200 OK\r\n\r\n".to_vec());
    add(
        "extra-space-before-code",
        b"HTTP/1.1  200 OK\r\n\r\n".to_vec(),
    );
    add("tab-after-version", b"HTTP/1.1\t200 OK\r\n\r\n".to_vec());
    add(
        "no-separator-after-version",
        b"HTTP/1.1200 OK\r\n\r\n".to_vec(),
    );
    add("nondigit-status-alpha", b"HTTP/1.1 2OO OK\r\n\r\n".to_vec());
    add("nondigit-status-hex", b"HTTP/1.1 20A OK\r\n\r\n".to_vec());
    add("nondigit-status-sign", b"HTTP/1.1 +20 OK\r\n\r\n".to_vec());
    add("two-digit-status", b"HTTP/1.1 20 OK\r\n\r\n".to_vec());
    add("four-digit-status", b"HTTP/1.1 2000 OK\r\n\r\n".to_vec());
    add("status-space-only", b"HTTP/1.1  \r\n\r\n".to_vec());
    add("tab-after-code", b"HTTP/1.1 200\tOK\r\n\r\n".to_vec());
    add(
        "reason-without-separator",
        b"HTTP/1.1 200OK\r\n\r\n".to_vec(),
    );
    add("reason-nul", b"HTTP/1.1 200 O\x00K\r\n\r\n".to_vec());
    add("reason-del", b"HTTP/1.1 200 O\x7fK\r\n\r\n".to_vec());
    add("reason-ctl01", b"HTTP/1.1 200 O\x01K\r\n\r\n".to_vec());
    add("bare-lf-status", b"HTTP/1.1 200 OK\n\n".to_vec());
    add("terminator-only", b"\r\n\r\n".to_vec());
    add("garbage-status", b"XYZ\r\n\r\n".to_vec());
    add(
        "header-no-colon",
        b"HTTP/1.1 200 OK\r\nBrokenHeader\r\n\r\n".to_vec(),
    );
    add(
        "header-empty-name",
        b"HTTP/1.1 200 OK\r\n: value\r\n\r\n".to_vec(),
    );
    add(
        "header-space-before-colon",
        b"HTTP/1.1 200 OK\r\nHost : value\r\n\r\n".to_vec(),
    );
    add(
        "header-tab-before-colon",
        b"HTTP/1.1 200 OK\r\nHost\t: value\r\n\r\n".to_vec(),
    );
    add(
        "header-space-in-name",
        b"HTTP/1.1 200 OK\r\nBad Name: value\r\n\r\n".to_vec(),
    );
    add(
        "header-paren-in-name",
        b"HTTP/1.1 200 OK\r\nBad(Name): value\r\n\r\n".to_vec(),
    );
    add(
        "header-at-in-name",
        b"HTTP/1.1 200 OK\r\nBad@Name: value\r\n\r\n".to_vec(),
    );
    add(
        "header-nonascii-name",
        b"HTTP/1.1 200 OK\r\nX-\xff: value\r\n\r\n".to_vec(),
    );
    add(
        "header-nul-name",
        b"HTTP/1.1 200 OK\r\nX-\x00: value\r\n\r\n".to_vec(),
    );
    add(
        "header-ctl-name",
        b"HTTP/1.1 200 OK\r\nX-\x01: value\r\n\r\n".to_vec(),
    );
    add(
        "header-nul-value",
        b"HTTP/1.1 200 OK\r\nX-Test: a\x00b\r\n\r\n".to_vec(),
    );
    add(
        "header-ctl01-value",
        b"HTTP/1.1 200 OK\r\nX-Test: a\x01b\r\n\r\n".to_vec(),
    );
    add(
        "header-ctl1f-value",
        b"HTTP/1.1 200 OK\r\nX-Test: a\x1fb\r\n\r\n".to_vec(),
    );
    add(
        "header-del-value",
        b"HTTP/1.1 200 OK\r\nX-Test: a\x7fb\r\n\r\n".to_vec(),
    );
    add(
        "header-bare-cr-value",
        b"HTTP/1.1 200 OK\r\nX-Test: a\rb\r\n\r\n".to_vec(),
    );
    add(
        "header-vtab-value",
        b"HTTP/1.1 200 OK\r\nX-Test: a\x0bb\r\n\r\n".to_vec(),
    );
    add(
        "header-formfeed-value",
        b"HTTP/1.1 200 OK\r\nX-Test: a\x0cb\r\n\r\n".to_vec(),
    );
    add(
        "header-leading-space-no-colon",
        b"HTTP/1.1 200 OK\r\n continued\r\n\r\n".to_vec(),
    );
    add(
        "header-whitespace-only",
        b"HTTP/1.1 200 OK\r\n   \r\n\r\n".to_vec(),
    );
    add(
        "good-header-then-malformed",
        b"HTTP/1.1 200 OK\r\nX-Good: yes\r\nBad Header: no\r\n\r\n".to_vec(),
    );
    for code in [
        100u16, 101, 102, 199, 300, 301, 302, 304, 307, 399, 400, 401, 403, 404, 407, 418, 429,
        499, 500, 501, 502, 503, 504, 599, 600, 700, 999, 0, 1, 99,
    ] {
        let mut response = format!(
            "HTTP/1.1 {code:03} Scripted Failure\r\nX-Upstream-Echo: USER:ECHO_PASSWORD_MARKER\r\nProxy-Authenticate: Basic realm=\"echo USER:ECHO_PASSWORD_MARKER\"\r\nContent-Length: 5\r\n\r\nnever"
        ).into_bytes();
        response.extend_from_slice(&tail_bytes(
            &mut Rng::new(SEED_HTTP_FAIL ^ code as u64),
            SEED_HTTP_FAIL,
            b"FAIL-TAIL:",
        ));
        add(&format!("status-{code:03}"), response);
    }
    let canonical = b"HTTP/1.1 200 OK\r\nX-One: 1\r\nX-Two: value\r\nContent-Length: 0\r\n\r\n";
    for cut in [
        1usize,
        5,
        8,
        9,
        10,
        11,
        12,
        14,
        15,
        16,
        17,
        18,
        canonical.len() - 5,
        canonical.len() - 4,
        canonical.len() - 3,
        canonical.len() - 2,
        canonical.len() - 1,
    ] {
        add(
            &format!("truncated-head-prefix-{cut}"),
            canonical[..cut].to_vec(),
        );
    }
    add(
        "truncated-mid-header-name",
        b"HTTP/1.1 200 OK\r\nX-Partial".to_vec(),
    );
    add(
        "truncated-mid-header-value",
        b"HTTP/1.1 200 OK\r\nX-Partial: some-value".to_vec(),
    );
    add(
        "truncated-before-final-crlf",
        b"HTTP/1.1 200 OK\r\nX-One: 1\r\n\r".to_vec(),
    );
    add("truncated-first-crlf", b"HTTP/1.1 200 OK\r".to_vec());
    cases
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http_connect_failure_corpus_and_fuzz_never_succeeds_or_reflects() {
    let cases = valid_http_failure_cases();
    let corpus_rounds = cases.len();
    for (round, (label, response)) in cases.into_iter().enumerate() {
        let seed = round_seed(SEED_HTTP_FAIL, round);
        let mut rng = Rng::new(seed);
        let mode = if round % 2 == 0 {
            Mode::HttpPlain
        } else {
            Mode::HttpBasic
        };
        let r = make_http_round(
            &mut rng,
            HttpRoundSpec {
                round,
                case: label,
                mode,
                response,
                expect_success: false,
                response_frag: None,
            },
        );
        run_http_round("http-reject-corpus", round, seed, r).await;
    }
    // Upstream deliberately echoes real configured credentials in valid headers
    // of a non-2xx reply and in a malformed status line. None may cross the
    // proxy: only the fixed generic 502 may reach the client or observable state.
    for (offset, kind) in [
        "auth-407-echo",
        "auth-malformed-reason-echo",
        "auth-502-echo",
    ]
    .iter()
    .enumerate()
    {
        let round = corpus_rounds + offset;
        let seed = round_seed(SEED_HTTP_FAIL ^ 0xE330, round);
        let mut rng = Rng::new(seed);
        let creds = Credentials::fresh(&mut rng);
        let material = format!(
            "{}:{} {}",
            ascii(&creds.user),
            ascii(&creds.pass),
            creds.basic()
        );
        let response = match *kind {
            "auth-407-echo" => format!("HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"{material}\"\r\nX-Echo: {material}\r\nContent-Length: 0\r\n\r\n").into_bytes(),
            "auth-malformed-reason-echo" => format!("HTTP/1.1 2O0 {material}\r\n\r\n").into_bytes(),
            _ => format!("HTTP/1.1 502 Bad Gateway\r\nX-Echo: {material}\r\n\r\n").into_bytes(),
        };
        let host = format!("target-{round}.fuzz.invalid");
        let port = (1 + rng.below(65535)) as u16;
        let payload = payload_bytes(&mut rng);
        let inbound_frag = random_frag(&mut rng, 160 + payload.len());
        let response_frag = random_frag(&mut rng, response.len());
        let r = HttpRound {
            case: (*kind).to_string(),
            mode: Mode::HttpBasic,
            creds: Some(creds),
            host,
            port,
            payload,
            inbound_frag,
            response,
            response_frag,
            expect_success: false,
        };
        run_http_round("http-reject-credential-echo", round, seed, r).await;
    }
    const RANDOM_ROUNDS: usize = 24;
    for index in 0..RANDOM_ROUNDS {
        let round = 10_000 + index;
        let seed = round_seed(SEED_HTTP_FAIL ^ 0xF022, index);
        let mut rng = Rng::new(seed);
        let mode = if index % 2 == 0 {
            Mode::HttpPlain
        } else {
            Mode::HttpBasic
        };
        let creds = if mode.is_userpass() {
            Some(Credentials::fresh(&mut rng))
        } else {
            None
        };
        let codes = [
            100u16, 101, 199, 300, 301, 304, 399, 400, 401, 403, 407, 418, 429, 499, 500, 502, 503,
            504, 599, 600, 999, 0, 7, 42,
        ];
        let code = codes[rng.below(codes.len())];
        let mut response = format!("HTTP/1.{} {code:03}", rng.below(2)).into_bytes();
        if rng.below(4) != 0 {
            response.push(b' ');
            response.extend_from_slice(&random_http_reason(&mut rng));
        }
        response.extend_from_slice(b"\r\n");
        for h in 0..rng.range(0, 6) {
            response.extend_from_slice(format!("X-Reject-{h}: ").as_bytes());
            let value_len = rng.range(0, 40);
            response.extend_from_slice(&random_http_value(&mut rng, value_len));
            response.extend_from_slice(b"\r\n");
        }
        if let Some(c) = &creds {
            response.extend_from_slice(b"X-Upstream-Auth-Echo: ");
            response.extend_from_slice(&c.user);
            response.push(b':');
            response.extend_from_slice(&c.pass);
            response.push(b' ');
            response.extend_from_slice(c.basic().as_bytes());
            response.extend_from_slice(b"\r\n");
        }
        response.extend_from_slice(b"\r\n");
        response.extend_from_slice(&tail_bytes(&mut rng, seed, b"UPSTREAM-REJECT-TAIL:"));
        let r = make_http_round(
            &mut rng,
            HttpRoundSpec {
                round,
                case: "valid-syntax-non2xx-fuzz".to_string(),
                mode,
                response,
                expect_success: false,
                response_frag: None,
            },
        );
        run_http_round("http-reject-fuzz", index, seed, r).await;
    }
}

fn http_head_of_exact_size(total: usize) -> Vec<u8> {
    let prefix = b"HTTP/1.1 200 OK\r\nX-Padding: ";
    let suffix = b"\r\n\r\n";
    assert!(total >= prefix.len() + suffix.len());
    let mut out = prefix.to_vec();
    out.extend(std::iter::repeat_n(
        b'a',
        total - prefix.len() - suffix.len(),
    ));
    out.extend_from_slice(suffix);
    assert_eq!(out.len(), total);
    out
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http_connect_head_limit_and_boundary_fragmentation_properties() {
    let mut table: Vec<(String, Vec<u8>, bool, Option<Frag>)> = Vec::new();
    let max_head = http_head_of_exact_size(MAX_HTTP_RESPONSE_HEAD);
    table.push((
        "head-exactly-max-valid-no-tail".to_string(),
        max_head.clone(),
        true,
        Some(Frag::Whole),
    ));
    let mut with_tail = max_head.clone();
    with_tail.extend_from_slice(b"TAIL-AFTER-MAX-HEAD");
    table.push((
        "head-exactly-max-with-prefetch-tail".to_string(),
        with_tail,
        true,
        Some(Frag::Cuts(vec![1, MAX_HTTP_RESPONSE_HEAD - 1])),
    ));
    let under = http_head_of_exact_size(MAX_HTTP_RESPONSE_HEAD - 1);
    table.push((
        "head-max-minus-one-valid".to_string(),
        under,
        true,
        Some(Frag::Every(1024)),
    ));
    let under_long = http_head_of_exact_size(30_000);
    table.push((
        "long-header-30000-valid".to_string(),
        under_long,
        true,
        Some(Frag::Every(777)),
    ));
    let no_term = b"HTTP/1.1 200 OK\r\nX-Padding: "
        .iter()
        .copied()
        .chain(std::iter::repeat(b'a'))
        .take(MAX_HTTP_RESPONSE_HEAD)
        .collect::<Vec<u8>>();
    assert_eq!(no_term.len(), MAX_HTTP_RESPONSE_HEAD);
    table.push((
        "max-bytes-without-terminator".to_string(),
        no_term.clone(),
        false,
        Some(Frag::Whole),
    ));
    let mut over_one = http_head_of_exact_size(MAX_HTTP_RESPONSE_HEAD + 1);
    assert_eq!(over_one.len(), MAX_HTTP_RESPONSE_HEAD + 1);
    table.push((
        "terminator-ends-at-max-plus-one".to_string(),
        over_one.clone(),
        false,
        Some(Frag::Whole),
    ));
    // Super-long header line well beyond the cap; terminator is never reached.
    let mut huge = b"HTTP/1.1 200 OK\r\nX-Huge: ".to_vec();
    huge.extend(std::iter::repeat_n(b'b', 40_000));
    huge.extend_from_slice(b"\r\n\r\n");
    table.push((
        "huge-header-40000-over-limit".to_string(),
        huge,
        false,
        Some(Frag::Whole),
    ));
    over_one.extend_from_slice(b"NEVER-FORWARDED");
    table.push((
        "max-plus-one-with-business-tail-still-rejected".to_string(),
        over_one,
        false,
        Some(Frag::Cuts(vec![MAX_HTTP_RESPONSE_HEAD, 5])),
    ));
    let truncated_near = no_term[..MAX_HTTP_RESPONSE_HEAD - 33].to_vec();
    table.push((
        "near-limit-no-terminator-eof".to_string(),
        truncated_near,
        false,
        Some(Frag::Every(1000)),
    ));
    table.push((
        "empty-eof-boundary".to_string(),
        Vec::new(),
        false,
        Some(Frag::Whole),
    ));
    for (round, (label, response, expect_success, forced_frag)) in table.into_iter().enumerate() {
        let seed = round_seed(SEED_HTTP_BOUNDARY, round);
        let mut rng = Rng::new(seed);
        let mode = if round % 2 == 0 {
            Mode::HttpPlain
        } else {
            Mode::HttpBasic
        };
        let r = make_http_round(
            &mut rng,
            HttpRoundSpec {
                round,
                case: label,
                mode,
                response,
                expect_success,
                response_frag: forced_frag,
            },
        );
        run_http_round("http-boundary", round, seed, r).await;
    }
}

fn socks_expected_greeting(creds: Option<&Credentials>) -> Vec<u8> {
    if creds.is_some() {
        vec![5, 1, 2]
    } else {
        vec![5, 1, 0]
    }
}
fn socks_expected_auth_request(creds: &Credentials) -> Vec<u8> {
    assert!(creds.user.len() <= 255 && creds.pass.len() <= 255);
    let mut out = vec![1, creds.user.len() as u8];
    out.extend_from_slice(&creds.user);
    out.push(creds.pass.len() as u8);
    out.extend_from_slice(&creds.pass);
    out
}
fn socks_expected_connect_request(host: &str, port: u16) -> Vec<u8> {
    assert!(host.len() <= 255);
    let mut out = vec![5, 1, 0, 3, host.len() as u8];
    out.extend_from_slice(host.as_bytes());
    out.extend_from_slice(&port.to_be_bytes());
    out
}
fn socks_expected_connect_reply(addr_type: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![5, 0, 0, addr_type];
    out.extend_from_slice(body);
    out
}

/// Independent mirror of the outbound SOCKS5 reply oracle. Counts only bytes
/// the protocol actually consumes; any bytes after a complete reply are tail
/// business bytes, while bytes after an error are never consumed/forwarded.
#[derive(Clone, Debug)]
struct SocksOracle {
    success: bool,
    consumed_down: u64,
    tail_len: usize,
    auth_request_sent: bool,
    connect_request_sent: bool,
}
fn socks_oracle(configured_auth: bool, method: &[u8], auth: &[u8], connect: &[u8]) -> SocksOracle {
    let fail = |consumed: u64, auth_request_sent: bool, connect_request_sent: bool| SocksOracle {
        success: false,
        consumed_down: consumed,
        tail_len: 0,
        auth_request_sent,
        connect_request_sent,
    };
    let mut consumed = 0u64;
    if method.len() < 2 {
        return fail(method.len() as u64, false, false);
    }
    consumed += 2;
    if method[0] != 5 {
        return fail(consumed, false, false);
    }
    let expected_method = if configured_auth { 2 } else { 0 };
    if method[1] != expected_method {
        return fail(consumed, false, false);
    }
    debug_assert_eq!(
        method.len(),
        2,
        "valid method selection cannot carry coalesced auth reply in this script model"
    );
    let auth_request_sent = configured_auth;
    if auth_request_sent {
        if auth.len() < 2 {
            return fail(consumed + auth.len() as u64, true, false);
        }
        consumed += 2;
        if auth[0] != 1 || auth[1] != 0 {
            return fail(consumed, true, false);
        }
        debug_assert_eq!(
            auth.len(),
            2,
            "valid auth reply cannot carry coalesced connect reply in script model"
        );
    }
    let connect_request_sent = true;
    if connect.len() < 4 {
        return fail(
            consumed + connect.len() as u64,
            auth_request_sent,
            connect_request_sent,
        );
    }
    consumed += 4;
    if connect[0] != 5 || connect[2] != 0 || connect[1] != 0 {
        return fail(consumed, auth_request_sent, connect_request_sent);
    }
    let frame_len = match connect[3] {
        1 => {
            let avail = connect.len() - 4;
            if avail < 6 {
                return fail(
                    consumed + avail as u64,
                    auth_request_sent,
                    connect_request_sent,
                );
            }
            consumed += 6;
            10usize
        }
        4 => {
            let avail = connect.len() - 4;
            if avail < 18 {
                return fail(
                    consumed + avail as u64,
                    auth_request_sent,
                    connect_request_sent,
                );
            }
            consumed += 18;
            22usize
        }
        3 => {
            let avail = connect.len() - 4;
            if avail < 1 {
                return fail(consumed, auth_request_sent, connect_request_sent);
            }
            consumed += 1;
            let declared = connect[4] as usize;
            let avail_domain = (connect.len() - 5).min(declared);
            consumed += avail_domain as u64;
            if avail_domain < declared {
                return fail(consumed, auth_request_sent, connect_request_sent);
            }
            let domain = &connect[5..5 + declared];
            let valid_domain = !domain.is_empty()
                && domain
                    .iter()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'));
            if !valid_domain {
                return fail(consumed, auth_request_sent, connect_request_sent);
            }
            let avail_port = (connect.len() - (5 + declared)).min(2);
            consumed += avail_port as u64;
            if avail_port < 2 {
                return fail(consumed, auth_request_sent, connect_request_sent);
            }
            5 + declared + 2
        }
        _ => return fail(consumed, auth_request_sent, connect_request_sent),
    };
    SocksOracle {
        success: true,
        consumed_down: consumed,
        tail_len: connect.len() - frame_len,
        auth_request_sent,
        connect_request_sent,
    }
}

struct SocksRound {
    case: String,
    mode: Mode,
    creds: Option<Credentials>,
    host: String,
    port: u16,
    payload: Vec<u8>,
    inbound_frag: Frag,
    method: Vec<u8>,
    auth: Vec<u8>,
    connect: Vec<u8>,
    method_frag: Frag,
    auth_frag: Frag,
    connect_frag: Frag,
}

async fn run_socks_round(suite: &str, round: usize, seed: u64, r: SocksRound) {
    let ctx = format!(
        "suite={suite} round={round} seed={} case={} mode={}",
        hex_seed(seed),
        r.case,
        r.mode.tag()
    );
    assert!(!r.mode.is_http(), "{ctx}: SOCKS runner needs SOCKS mode");
    assert_eq!(
        r.mode.is_userpass(),
        r.creds.is_some(),
        "{ctx}: mode/credentials mismatch"
    );
    let oracle = socks_oracle(r.mode.is_userpass(), &r.method, &r.auth, &r.connect);
    let greeting = socks_expected_greeting(r.creds.as_ref());
    assert_eq!(greeting.len(), 3);
    let auth_request = r.creds.as_ref().map(socks_expected_auth_request);
    let connect_request = socks_expected_connect_request(&r.host, r.port);
    let mut outbound_up = greeting.len() as u64;
    if oracle.auth_request_sent {
        outbound_up += auth_request.as_ref().expect("auth request exists").len() as u64;
    }
    if oracle.connect_request_sent {
        outbound_up += connect_request.len() as u64;
    }
    let mut inbound_handshake = vec![5, 1, 0, 5, 1, 0, 3, r.host.len() as u8];
    inbound_handshake.extend_from_slice(r.host.as_bytes());
    inbound_handshake.extend_from_slice(&r.port.to_be_bytes());
    let inbound_up = inbound_handshake.len() as u64;
    let mut inbound_wire = inbound_handshake;
    inbound_wire.extend_from_slice(&r.payload);
    let inbound_chunks = r.inbound_frag.chunks(&inbound_wire);
    let method_chunks = r.method_frag.chunks(&r.method);
    let auth_chunks = r.auth_frag.chunks(&r.auth);
    let connect_chunks = r.connect_frag.chunks(&r.connect);
    let expected_payload = r.payload.clone();

    let listener = timeout(IO, TcpListener::bind("127.0.0.1:0"))
        .await
        .expect("listener bind guard")
        .expect("bind scripted upstream");
    let upstream_port = listener.local_addr().unwrap().port();
    let (engine, _env, proxy_addr) = start_manual(upstream_port, r.mode, r.creds.as_ref()).await;
    let (inbound_done_tx, inbound_done_rx) = oneshot::channel::<()>();

    let cctx = ctx.clone();
    let client_fut = async move {
        let mut client = connect_client(proxy_addr, &cctx).await;
        for (index, chunk) in inbound_chunks.iter().enumerate() {
            timeout(IO, client.write_all(chunk))
                .await
                .unwrap_or_else(|_| panic!("{cctx}: ingress write chunk {index} timed out"))
                .unwrap_or_else(|err| {
                    panic!("{cctx}: ingress write chunk {index}: {:?}", err.kind())
                });
        }
        let _ = inbound_done_tx.send(());
        timeout(IO, client.shutdown())
            .await
            .unwrap_or_else(|_| panic!("{cctx}: client shutdown timed out"))
            .unwrap_or_else(|err| panic!("{cctx}: client shutdown: {:?}", err.kind()));
        read_client_to_eof(&mut client, &cctx).await
    };

    let uctx = ctx.clone();
    let success = oracle.success;
    let auth_request_sent = oracle.auth_request_sent;
    let connect_request_sent = oracle.connect_request_sent;
    let upstream_fut = async move {
        let (mut upstream, _) = timeout(IO, listener.accept())
            .await
            .unwrap_or_else(|_| panic!("{uctx}: upstream accept timed out (runtime never dialed)"))
            .unwrap_or_else(|err| panic!("{uctx}: upstream accept failed: {:?}", err.kind()));
        let mut got_greeting = vec![0u8; greeting.len()];
        timeout(IO, upstream.read_exact(&mut got_greeting))
            .await
            .unwrap_or_else(|_| panic!("{uctx}: outbound SOCKS greeting read timed out"))
            .unwrap_or_else(|err| {
                panic!(
                    "{uctx}: outbound SOCKS greeting read failed: {:?}",
                    err.kind()
                )
            });
        if got_greeting != greeting {
            panic!("{uctx}: outbound SOCKS greeting mismatch (redacted)");
        }
        timeout(IO, inbound_done_rx)
            .await
            .unwrap_or_else(|_| panic!("{uctx}: ingress barrier timed out"))
            .unwrap_or_else(|_| panic!("{uctx}: client dropped before barrier"));
        let method_complete =
            write_all_chunks(&mut upstream, &method_chunks, &uctx, !success).await;
        if success && !method_complete {
            panic!("{uctx}: runtime closed upstream while writing method selection");
        }
        if auth_request_sent {
            let expected = auth_request.as_ref().expect("auth request expected");
            let mut got = vec![0u8; expected.len()];
            timeout(IO, upstream.read_exact(&mut got))
                .await
                .unwrap_or_else(|_| panic!("{uctx}: outbound SOCKS auth request read timed out"))
                .unwrap_or_else(|err| {
                    panic!(
                        "{uctx}: outbound SOCKS auth request read failed: {:?}",
                        err.kind()
                    )
                });
            if got != *expected {
                panic!("{uctx}: outbound SOCKS userpass request mismatch (material redacted)");
            }
            let auth_complete =
                write_all_chunks(&mut upstream, &auth_chunks, &uctx, !success).await;
            if success && !auth_complete {
                panic!("{uctx}: runtime closed upstream while writing auth reply");
            }
        }
        if connect_request_sent {
            let mut got = vec![0u8; connect_request.len()];
            timeout(IO, upstream.read_exact(&mut got))
                .await
                .unwrap_or_else(|_| panic!("{uctx}: outbound SOCKS CONNECT request read timed out"))
                .unwrap_or_else(|err| {
                    panic!(
                        "{uctx}: outbound SOCKS CONNECT request read failed: {:?}",
                        err.kind()
                    )
                });
            if got != connect_request {
                panic!("{uctx}: outbound SOCKS CONNECT request mismatch (redacted)");
            }
            let reply_complete =
                write_all_chunks(&mut upstream, &connect_chunks, &uctx, !success).await;
            if success && !reply_complete {
                panic!("{uctx}: runtime closed upstream while writing success reply/prefetch tail");
            }
        }
        half_close_writer(&mut upstream, &uctx, !success).await;
        match drain_eof(&mut upstream, &uctx).await {
            Ok(seen) => {
                if success {
                    if seen != expected_payload {
                        panic!(
                            "{uctx}: upstream SOCKS business payload mismatch (got {} bytes, expected {}; material redacted)",
                            seen.len(),
                            expected_payload.len()
                        );
                    }
                } else if !seen.is_empty() {
                    panic!("{uctx}: rejected SOCKS handshake still forwarded {} client payload bytes upstream", seen.len());
                }
            }
            Err(err) => {
                if success {
                    panic!(
                        "{uctx}: success SOCKS upstream drain failed: {:?}",
                        err.kind()
                    );
                }
                assert!(
                    matches!(
                        err.kind(),
                        io::ErrorKind::ConnectionReset
                            | io::ErrorKind::BrokenPipe
                            | io::ErrorKind::ConnectionAborted
                    ),
                    "{uctx}: rejected SOCKS upstream drain failed unexpectedly: {:?}",
                    err.kind()
                );
            }
        }
    };

    let ((), client_got) = timeout(SAFETY, async { tokio::join!(upstream_fut, client_fut) })
        .await
        .unwrap_or_else(|_| panic!("{ctx}: round exceeded safety guard (hang/leak)"));

    assert_no_secret_bytes(&ctx, r.creds.as_ref(), &client_got);
    let mut expected = business_stats(
        oracle.success,
        inbound_up + outbound_up,
        oracle.consumed_down + SOCKS_REPLY_OK.len() as u64,
        if oracle.success {
            r.payload.len() as u64
        } else {
            0
        },
        if oracle.success {
            oracle.tail_len as u64
        } else {
            0
        },
    );
    let mut expected_client = SOCKS_METHOD_OK.to_vec();
    if oracle.success {
        expected_client.extend_from_slice(SOCKS_REPLY_OK);
        let tail = &r.connect[r.connect.len() - oracle.tail_len..];
        expected_client.extend_from_slice(tail);
    } else {
        expected_client.extend_from_slice(SOCKS_REPLY_FAILURE);
    }
    if client_got != expected_client {
        let first_diff = client_got
            .iter()
            .zip(&expected_client)
            .position(|(a, b)| a != b);
        panic!(
            "{ctx}: SOCKS client bytes mismatch at {first_diff:?} (got {} expected {}; material redacted)",
            client_got.len(),
            expected_client.len()
        );
    }

    let stats = wait_terminal(&engine, &ctx, |s| {
        s.accepted == 1
            && s.proxied == u64::from(oracle.success)
            && s.failed == u64::from(!oracle.success)
    })
    .await;
    if !oracle.success {
        // Predicate above already fixes the exact consumed count; reassignment
        // is a no-op documenting that generic failure reply bytes are counted.
        expected.handshake_bytes_down = oracle.consumed_down + SOCKS_REPLY_FAILURE.len() as u64;
    }
    assert_eq!(
        stats, expected,
        "{ctx}: SOCKS terminal stats mismatch for oracle {oracle:?}"
    );
    let stopped_stats = stop_and_check(&engine, &ctx, r.creds.as_ref()).await;
    assert_eq!(stopped_stats, stats, "{ctx}: stats changed after stop");
    println!(
        "OUTBOUND_FUZZ suite={suite} round={round} seed={} mode={} case={} ingress_frag={} method_frag={} auth_frag={} reply_frag={} reply_lens={}/{}/{} expected={} client_bytes={} oracle={:?} stats={:?}",
        hex_seed(seed),
        r.mode.tag(),
        r.case,
        r.inbound_frag.label(),
        r.method_frag.label(),
        r.auth_frag.label(),
        r.connect_frag.label(),
        r.method.len(),
        r.auth.len(),
        r.connect.len(),
        if oracle.success { "socks-success-exact-prefetch" } else { "generic-socks-failure-reply" },
        client_got.len(),
        oracle,
        stats
    );
}

fn socks_valid_method_and_auth(mode: Mode) -> (Vec<u8>, Vec<u8>) {
    if mode.is_userpass() {
        (vec![5, 2], vec![1, 0])
    } else {
        (vec![5, 0], Vec::new())
    }
}

fn socks_success_script(seed: u64, rng: &mut Rng, mode: Mode) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let (method, auth) = socks_valid_method_and_auth(mode);
    let port = rng.next_u64() as u16;
    let mut connect;
    match rng.below(3) {
        0 => {
            connect = socks_expected_connect_reply(1, &[]);
            for _ in 0..4 {
                connect.push(rng.byte());
            }
            connect.extend_from_slice(&port.to_be_bytes());
        }
        1 => {
            connect = socks_expected_connect_reply(4, &[]);
            for _ in 0..16 {
                connect.push(rng.byte());
            }
            connect.extend_from_slice(&port.to_be_bytes());
        }
        _ => {
            const DOMAIN_ALPHABET: &[u8] =
                b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-.";
            let len = match rng.below(8) {
                0 => 1,
                1 => 2,
                2 => rng.range(3, 32),
                3 => rng.range(33, 64),
                4 => rng.range(65, 128),
                5 => rng.range(129, 253),
                6 => 254,
                _ => 255,
            };
            connect = socks_expected_connect_reply(3, &[len as u8]);
            for _ in 0..len {
                connect.push(DOMAIN_ALPHABET[rng.below(DOMAIN_ALPHABET.len())]);
            }
            connect.extend_from_slice(&port.to_be_bytes());
        }
    }
    connect.extend_from_slice(&tail_bytes(rng, seed, b"UPSTREAM-SOCKS-TAIL:"));
    (method, auth, connect)
}

struct SocksRoundSpec {
    round: usize,
    case: String,
    mode: Mode,
    method: Vec<u8>,
    auth: Vec<u8>,
    connect: Vec<u8>,
}

fn make_socks_round(rng: &mut Rng, spec: SocksRoundSpec) -> SocksRound {
    let SocksRoundSpec {
        round,
        case,
        mode,
        method,
        auth,
        connect,
    } = spec;
    let creds = if mode.is_userpass() {
        Some(Credentials::fresh(rng))
    } else {
        None
    };
    let host = format!("target-{round}.fuzz.invalid");
    let port = (1 + rng.below(65535)) as u16;
    let payload = payload_bytes(rng);
    let inbound_len = 10 + host.len() + payload.len();
    let inbound_frag = random_frag(rng, inbound_len);
    let method_frag = random_frag(rng, method.len());
    let auth_frag = random_frag(rng, auth.len());
    let connect_frag = random_frag(rng, connect.len());
    SocksRound {
        case,
        mode,
        creds,
        host,
        port,
        payload,
        inbound_frag,
        method,
        auth,
        connect,
        method_frag,
        auth_frag,
        connect_frag,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn socks5_success_fuzz_fragmented_noauth_userpass_prefetch_is_exact() {
    const ROUNDS: usize = 24;
    for round in 0..ROUNDS {
        let seed = round_seed(SEED_SOCKS_OK, round);
        let mut rng = Rng::new(seed);
        let mode = if round % 2 == 0 {
            Mode::SocksPlain
        } else {
            Mode::SocksUserPass
        };
        let (method, auth, connect) = socks_success_script(seed, &mut rng, mode);
        let r = make_socks_round(
            &mut rng,
            SocksRoundSpec {
                round,
                case: "valid-random-success-reply".to_string(),
                mode,
                method,
                auth,
                connect,
            },
        );
        run_socks_round("socks-success", round, seed, r).await;
    }
    // Deterministic domain-address length boundaries, including the 255-byte maximum.
    let boundary_base = ROUNDS;
    for (offset, len) in [1usize, 2, 63, 64, 254, 255].iter().copied().enumerate() {
        let round = boundary_base + offset;
        let seed = round_seed(SEED_SOCKS_OK ^ 0x00B0_A0D3, round);
        let mut rng = Rng::new(seed);
        let mode = if offset % 2 == 0 {
            Mode::SocksPlain
        } else {
            Mode::SocksUserPass
        };
        let (method, auth) = socks_valid_method_and_auth(mode);
        let mut connect = socks_expected_connect_reply(3, &[len as u8]);
        for i in 0..len {
            connect.push(match i % 11 {
                0 => b'.',
                1 => b'-',
                2 => b'_',
                3..=6 => b'a' + (i % 26) as u8,
                _ => b'A' + (i % 26) as u8,
            });
        }
        connect.extend_from_slice(&rng.next_u64().to_le_bytes()[..2]);
        if len == 255 {
            connect.extend_from_slice(b"MAX-DOMAIN-TAIL");
        } else if len == 1 {
            // no tail on the shortest valid domain
        } else {
            connect.extend_from_slice(&tail_bytes(&mut rng, seed, b"DOMAIN-TAIL:"));
        }
        let r = make_socks_round(
            &mut rng,
            SocksRoundSpec {
                round,
                case: format!("domain-length-boundary-{len}"),
                mode,
                method,
                auth,
                connect,
            },
        );
        run_socks_round("socks-success-domain-boundary", round, seed, r).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn socks5_mutated_reply_fuzz_matches_independent_protocol_oracle() {
    const MUTATION_ROUNDS: usize = 32;
    for round in 0..MUTATION_ROUNDS {
        let seed = round_seed(SEED_SOCKS_OK ^ 0x4D55_5441, round);
        let mut rng = Rng::new(seed);
        let mode = if round % 2 == 0 {
            Mode::SocksPlain
        } else {
            Mode::SocksUserPass
        };
        let (method, auth, base_connect) = socks_success_script(seed, &mut rng, mode);
        let mut mutated = base_connect;
        let operations = rng.range(1, 4);
        for _ in 0..operations {
            match rng.below(5) {
                0 if !mutated.is_empty() => {
                    let pos = rng.below(mutated.len());
                    let bit = rng.below(8);
                    mutated[pos] ^= 1u8 << bit;
                }
                1 if !mutated.is_empty() => {
                    let pos = rng.below(mutated.len());
                    mutated[pos] = rng.byte();
                }
                2 => {
                    // Keep at least a prefix; truncation at any boundary is legal input.
                    let keep = rng.below(mutated.len() + 1);
                    mutated.truncate(keep);
                }
                3 if mutated.len() < 4096 => {
                    let pos = rng.below(mutated.len() + 1);
                    let value = rng.byte();
                    mutated.insert(pos, value);
                }
                _ => {
                    let pos = rng.below(mutated.len().max(1));
                    if pos < mutated.len() {
                        let old = mutated[pos];
                        mutated[pos] = old.wrapping_add(1);
                    }
                }
            }
            if mutated.is_empty() && rng.below(2) == 0 {
                break;
            }
        }
        let oracle = socks_oracle(mode.is_userpass(), &method, &auth, &mutated);
        let r = make_socks_round(
            &mut rng,
            SocksRoundSpec {
                round,
                case: "structured-mutated-final-reply".to_string(),
                mode,
                method,
                auth,
                connect: mutated,
            },
        );
        run_socks_round("socks-mutation-oracle", round, seed, r).await;
        println!(
            "OUTBOUND_FUZZ mutation-summary seed={} mode={} oracle_success={} consumed_down={} tail_len={}",
            hex_seed(seed),
            mode.tag(),
            oracle.success,
            oracle.consumed_down,
            oracle.tail_len
        );
    }
}

struct SocksFailCase {
    label: String,
    mode: Mode,
    method: Vec<u8>,
    auth: Vec<u8>,
    connect: Vec<u8>,
}
fn push_socks_fail(
    cases: &mut Vec<SocksFailCase>,
    mode: Mode,
    label: &str,
    method: Vec<u8>,
    auth: Vec<u8>,
    connect: Vec<u8>,
) {
    cases.push(SocksFailCase {
        label: label.to_string(),
        mode,
        method,
        auth,
        connect,
    });
}

fn socks_failure_corpus() -> Vec<SocksFailCase> {
    let mut cases = Vec::new();
    for mode in [Mode::SocksPlain, Mode::SocksUserPass] {
        push_socks_fail(&mut cases, mode, "method-empty-eof", vec![], vec![], vec![]);
        push_socks_fail(
            &mut cases,
            mode,
            "method-one-byte-5",
            vec![5],
            vec![],
            vec![],
        );
        push_socks_fail(
            &mut cases,
            mode,
            "method-one-byte-0",
            vec![0],
            vec![],
            vec![],
        );
        for (label, bytes) in [
            ("method-wrong-version-4-0", vec![4u8, 0]),
            ("method-wrong-version-4-2", vec![4, 2]),
            ("method-wrong-version-0-0", vec![0, 0]),
            ("method-wrong-version-6-2", vec![6, 2]),
            ("method-no-acceptable", vec![5, 0xff]),
            ("method-unoffered-0x01", vec![5, 0x01]),
            ("method-unoffered-0x03", vec![5, 0x03]),
            ("method-unoffered-0x7f", vec![5, 0x7f]),
            ("method-unoffered-0xfe", vec![5, 0xfe]),
            (
                "method-wrong-version-with-trailing-junk",
                vec![4, 2, 0xde, 0xad, 0xbe, 0xef],
            ),
            (
                "method-no-acceptable-with-trailing-junk",
                vec![5, 0xff, 0xde, 0xad, 0xbe, 0xef],
            ),
        ] {
            push_socks_fail(&mut cases, mode, label, bytes, vec![], vec![]);
        }
        if mode.is_userpass() {
            push_socks_fail(
                &mut cases,
                mode,
                "method-downgrade-to-noauth-rejected",
                vec![5, 0],
                vec![],
                vec![],
            );
            push_socks_fail(
                &mut cases,
                mode,
                "method-downgrade-with-success-looking-junk",
                vec![5, 0, 5, 0, 0, 1, 127, 0, 0, 1, 0, 0],
                vec![],
                vec![],
            );
        } else {
            push_socks_fail(
                &mut cases,
                mode,
                "method-unrequested-userpass-rejected",
                vec![5, 2],
                vec![1, 0],
                vec![],
            );
            push_socks_fail(
                &mut cases,
                mode,
                "method-unrequested-userpass-with-junk",
                vec![5, 2, 1, 0, 5, 0, 0, 1, 127, 0, 0, 1, 0, 0],
                vec![],
                vec![],
            );
        }
    }
    let m = vec![5, 2];
    for (label, auth) in [
        ("auth-empty-eof", vec![]),
        ("auth-truncated-version-only", vec![1]),
        ("auth-wrong-version-0-0", vec![0, 0]),
        ("auth-wrong-version-2-0", vec![2, 0]),
        ("auth-wrong-version-4-0-with-junk", vec![4, 0, 0xde, 0xad]),
        ("auth-rejected-status-1", vec![1, 1]),
        ("auth-rejected-status-2", vec![1, 2]),
        ("auth-rejected-status-0x7f", vec![1, 0x7f]),
        ("auth-rejected-status-0xff", vec![1, 0xff]),
        (
            "auth-rejected-with-success-looking-junk",
            vec![1, 1, 5, 0, 0, 1, 127, 0, 0, 1, 0, 0],
        ),
    ] {
        push_socks_fail(
            &mut cases,
            Mode::SocksUserPass,
            label,
            m.clone(),
            auth,
            vec![],
        );
    }

    let valid_v4 = [127u8, 0, 0, 1, 0x1f, 0x90];
    let v4_frame = socks_expected_connect_reply(1, &valid_v4);
    for mode in [Mode::SocksPlain, Mode::SocksUserPass] {
        let (method, auth) = socks_valid_method_and_auth(mode);
        let mut push = |label: &str, connect: Vec<u8>| {
            push_socks_fail(
                &mut cases,
                mode,
                label,
                method.clone(),
                auth.clone(),
                connect,
            );
        };
        push("reply-empty-eof", vec![]);
        for keep in [1usize, 2, 3] {
            push(
                &format!("reply-head-truncated-{keep}"),
                v4_frame[..keep].to_vec(),
            );
        }
        let junk = b"SUCCESS-LOOKING-TRAILING-JUNK-ECHO_USER:ECHO_PASS".to_vec();
        for (label, first) in [
            ("reply-wrong-version-4-0", vec![4u8, 0, 0, 1]),
            ("reply-wrong-version-0-0", vec![0, 0, 0, 1]),
            ("reply-wrong-version-6-0", vec![6, 0, 0, 1]),
            ("reply-reserved-1", vec![5, 0, 1, 1]),
            ("reply-reserved-0x7f", vec![5, 0, 0x7f, 1]),
            ("reply-reserved-0xff", vec![5, 0, 0xff, 1]),
        ] {
            let mut connect = first;
            connect.extend_from_slice(&valid_v4);
            connect.extend_from_slice(&junk);
            push(label, connect);
        }
        for rep in [1u8, 2, 3, 4, 5, 6, 7, 8, 9, 0x7f, 0xff] {
            let mut connect = vec![5, rep, 0, 1];
            connect.extend_from_slice(&valid_v4);
            connect.extend_from_slice(&junk);
            push(&format!("reply-failure-code-0x{rep:02x}"), connect);
        }
        for atyp in [0u8, 2, 5, 6, 0x7f, 0xff] {
            let mut connect = vec![5, 0, 0, atyp];
            connect.extend_from_slice(&valid_v4);
            connect.extend_from_slice(&junk);
            push(&format!("reply-invalid-atyp-0x{atyp:02x}"), connect);
        }
        for available in 0..6usize {
            let mut connect = vec![5, 0, 0, 1];
            connect.extend_from_slice(&valid_v4[..available]);
            push(&format!("reply-ipv4-truncated-extra-{available}"), connect);
        }
        let v6_body: Vec<u8> = (0..18).map(|i| (0x20 + i * 7) as u8).collect();
        for available in 0..18usize {
            let mut connect = vec![5, 0, 0, 4];
            connect.extend_from_slice(&v6_body[..available]);
            push(&format!("reply-ipv6-truncated-extra-{available}"), connect);
        }
        push("reply-domain-missing-length-byte", vec![5, 0, 0, 3]);
        push("reply-domain-length-zero", vec![5, 0, 0, 3, 0, 0x1f, 0x90]);
        for bad in [
            0x00u8, 0x01, 0x1f, 0x20, 0x2f, 0x3a, 0x40, 0x5b, 0x7f, 0x80, 0xff,
        ] {
            let mut connect = vec![5, 0, 0, 3, 1, bad, 0x1f, 0x90];
            connect.extend_from_slice(&junk);
            push(&format!("reply-domain-invalid-byte-0x{bad:02x}"), connect);
        }
        let invalid_mixed = [b'a', b'b', b' ', b'c', b'd'];
        let mut connect = vec![5, 0, 0, 3, invalid_mixed.len() as u8];
        connect.extend_from_slice(&invalid_mixed);
        connect.extend_from_slice(&[0x1f, 0x90]);
        push("reply-domain-invalid-space-in-middle", connect);
        let connect = vec![5, 0, 0, 3, 5, b'a', b'b'];
        push("reply-domain-declared-5-actual-2", connect);
        let mut connect = vec![5, 0, 0, 3, 255];
        connect.extend_from_slice(b"abcdefghij");
        connect.extend_from_slice(&junk);
        push("reply-domain-declared-255-actual-10", connect);
        let mut connect = vec![5, 0, 0, 3, 3];
        connect.extend_from_slice(b"abc");
        push("reply-domain-valid-no-port-bytes", connect);
        let mut connect = vec![5, 0, 0, 3, 3];
        connect.extend_from_slice(b"abc");
        connect.push(0x1f);
        push("reply-domain-valid-one-port-byte", connect);
    }
    cases
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn socks5_failure_corpus_never_downgrades_succeeds_or_reflects() {
    let cases = socks_failure_corpus();
    println!(
        "OUTBOUND_FUZZ socks-reject-corpus-cases={} seed_base={}",
        cases.len(),
        hex_seed(SEED_SOCKS_FAIL)
    );
    for (round, case) in cases.into_iter().enumerate() {
        let seed = round_seed(SEED_SOCKS_FAIL, round);
        let mut rng = Rng::new(seed);
        let label = case.label;
        let mode = case.mode;
        let oracle = socks_oracle(mode.is_userpass(), &case.method, &case.auth, &case.connect);
        assert!(
            !oracle.success,
            "corpus bug: {label} was classified as success by oracle"
        );
        let mut r = make_socks_round(
            &mut rng,
            SocksRoundSpec {
                round,
                case: label.clone(),
                mode,
                method: case.method,
                auth: case.auth,
                connect: case.connect,
            },
        );
        let complete_error = label.starts_with("reply-failure-code-")
            || label.starts_with("reply-invalid-atyp-")
            || label.starts_with("reply-wrong-version-")
            || label.starts_with("reply-reserved-")
            || label.starts_with("method-wrong-version-with-")
            || label.starts_with("method-no-acceptable-with-")
            || label.contains("with-success-looking-junk")
            || label.contains("with-junk");
        if complete_error {
            if let Some(creds) = &r.creds {
                // A hostile upstream that saw Basic/userpass material (or guesses it)
                // reflects it after an already-failed reply. No byte may reach the client.
                r.connect.extend_from_slice(b" X-ECHO-USER:");
                r.connect.extend_from_slice(&creds.user);
                r.connect.extend_from_slice(b" X-ECHO-PASS:");
                r.connect.extend_from_slice(&creds.pass);
                r.connect.push(b' ');
                r.connect.extend_from_slice(creds.basic().as_bytes());
                r.connect_frag = random_frag(&mut rng, r.connect.len());
                r.method_frag = random_frag(&mut rng, r.method.len());
            }
        }
        run_socks_round("socks-reject-corpus", round, seed, r).await;
    }
}

// Focused regression requested by the lead: an upstream HTTP CONNECT 200
// carries a payload tail in the same read, the runtime writes it to the client
// (the client confirms receipt), the client's prefetched payload reaches the
// upstream, and then the client closes with RST while the relay is still active.
// The relay must terminate as NamedFailed. Per ADR-0025 section 5, neither the
// already-forwarded prefetched tail nor the client payload becomes business
// bytes on this non-success terminal: the upstream handshake read stays fully
// in handshake_bytes_down and bytes_up/bytes_down remain zero.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn regression_http_200_prefetch_forwarded_then_early_client_rst_named_failed_accounting() {
    const TAIL: &[u8] = b"PREFETCH-TAIL:";
    const CLIENT_PAYLOAD: &[u8] = b"client-prefetch-payload";
    const AFTER: &[u8] = b"post-prefetch-relay-write-must-fail";
    let inbound_head = b"CONNECT early-close.fuzz.invalid:443 HTTP/1.1\r\nHost: early-close.fuzz.invalid:443\r\n\r\n";
    let outbound_head = b"CONNECT early-close.fuzz.invalid:443 HTTP/1.1\r\nHost: early-close.fuzz.invalid:443\r\n\r\n";

    let listener = timeout(IO, TcpListener::bind("127.0.0.1:0"))
        .await
        .expect("regression listener bind guard")
        .expect("bind regression upstream");
    let upstream_port = listener.local_addr().unwrap().port();
    let upstream_addr = listener.local_addr().unwrap();
    let (engine, _env, proxy_addr) = start_manual(upstream_port, Mode::HttpPlain, None).await;
    let (payload_seen_tx, payload_seen_rx) = oneshot::channel::<()>();
    let (client_closed_tx, client_closed_rx) = oneshot::channel::<()>();

    let client_fut = async move {
        // Configure SO_LINGER { on, 0 } on the unconnected socket: dropping this
        // client later aborts with RST instead of an orderly FIN.
        let socket = tokio::net::TcpSocket::new_v4().expect("regression abortive socket");
        socket
            .set_zero_linger()
            .expect("enable zero linger before connect");
        let mut client = timeout(IO, socket.connect(proxy_addr))
            .await
            .expect("regression client connect guard")
            .expect("abortive client connects to mixed proxy");
        let mut wire = inbound_head.to_vec();
        wire.extend_from_slice(CLIENT_PAYLOAD);
        timeout(IO, client.write_all(&wire))
            .await
            .expect("regression client write guard")
            .expect("client writes CONNECT and prefetched payload");
        let mut expected = ESTABLISHED.to_vec();
        expected.extend_from_slice(TAIL);
        let mut got = vec![0u8; expected.len()];
        timeout(IO, client.read_exact(&mut got))
            .await
            .expect("regression client response guard")
            .expect("client receives 200 and prefetched tail");
        assert_eq!(
            got, expected,
            "local 200 plus upstream prefetched tail exactly once"
        );
        timeout(IO, payload_seen_rx)
            .await
            .expect("payload-seen barrier guard")
            .expect("upstream confirms client payload was forwarded");
        drop(client); // SO_LINGER { on, 0 }: sends RST rather than orderly FIN.
        let _ = client_closed_tx.send(());
    };

    let upstream_fut = async move {
        let (mut upstream, _) = timeout(IO, listener.accept())
            .await
            .expect("regression upstream accept guard")
            .expect("runtime dials scripted upstream");
        let mut got_head = Vec::new();
        while !got_head.ends_with(b"\r\n\r\n") {
            let mut byte = [0u8; 1];
            timeout(IO, upstream.read_exact(&mut byte))
                .await
                .expect("regression outbound head read guard")
                .expect("runtime sends complete upstream CONNECT head");
            got_head.push(byte[0]);
            assert!(got_head.len() <= 4096, "outbound head bound");
        }
        assert_eq!(got_head, outbound_head);
        // One TCP write: head and tail are coalesced into a single upstream read.
        let mut raw_response = ESTABLISHED.to_vec();
        raw_response.extend_from_slice(TAIL);
        timeout(IO, upstream.write_all(&raw_response))
            .await
            .expect("regression upstream response write guard")
            .expect("upstream writes coalesced 200 and prefetched tail");
        let mut forwarded = vec![0u8; CLIENT_PAYLOAD.len()];
        timeout(IO, upstream.read_exact(&mut forwarded))
            .await
            .expect("regression forwarded payload read guard")
            .expect("runtime reaches relay and forwards client-prefetched payload upstream");
        assert_eq!(forwarded, CLIENT_PAYLOAD, "client prefetch forwarded once");
        let _ = payload_seen_tx.send(());
        timeout(IO, client_closed_rx)
            .await
            .expect("client-closed barrier guard")
            .expect("client aborts after prefetch receipt");
        // Trigger a relay-stage error. Either this write already observes the
        // runtime's closed upstream, or the runtime reads these bytes and then
        // fails writing them to the reset client. Both are relay NamedFailed.
        let write_result = match timeout(IO, upstream.write_all(AFTER)).await {
            Err(_) => panic!("regression post-RST upstream write timed out"),
            Ok(result) => result,
        };
        let _ = timeout(IO, upstream.shutdown()).await;
        let drained = drain_eof(&mut upstream, "regression-upstream").await;
        (write_result.is_ok(), drained)
    };

    let ((), (upstream_after_write_ok, drained)) =
        timeout(SAFETY, async { tokio::join!(client_fut, upstream_fut) })
            .await
            .expect("regression round exceeded safety guard (relay did not terminate/reap)");

    let stats = wait_terminal(&engine, "regression-terminal", |s| {
        s.failed == 1 && s.named_failed == 1
    })
    .await;
    let status = engine.status();
    let resources = engine.resources();
    let stopped = stop_and_check(&engine, "regression-stop", None).await;
    let expected_handshake_up = (inbound_head.len() + outbound_head.len()) as u64;
    let expected_handshake_down = (ESTABLISHED.len() + TAIL.len() + ESTABLISHED.len()) as u64;
    println!(
        "OUTBOUND_FUZZ regression=http200-prefetch-relay-namedfailed seed={} upstream={} tail_len={} client_payload_len={} local200_len={} after_chunk_len={} actual_handshake_bytes_up={} actual_handshake_bytes_down={} actual_bytes_up={} actual_bytes_down={} expected_handshake_up={} expected_handshake_down={} expected_business_up={} expected_business_down={} proxied={} failed={} named_failed={} cancelled={} active={} conserved={} status_state={} observations={:?} resources={resources:?}",
        hex_seed(SEED_PREFETCH_REGRESSION),
        upstream_addr,
        TAIL.len(),
        CLIENT_PAYLOAD.len(),
        ESTABLISHED.len(),
        AFTER.len(),
        stats.handshake_bytes_up,
        stats.handshake_bytes_down,
        stats.bytes_up,
        stats.bytes_down,
        expected_handshake_up,
        expected_handshake_down,
        0,
        0,
        stats.proxied,
        stats.failed,
        stats.named_failed,
        stats.cancelled,
        stats.active,
        stats.accepted == stats.active + stats.direct + stats.proxied + stats.rejected + stats.unsupported + stats.failed + stats.cancelled,
        status.state,
        engine.observations(),
    );
    println!(
        "OUTBOUND_FUZZ regression-detail client_confirmed_prefetch_and_payload=true upstream_post_rst_write_succeeded={} upstream_drain={:?}",
        upstream_after_write_ok,
        drained.as_ref().map(|bytes| bytes.len())
    );
    assert_eq!(stats.accepted, 1, "one accepted session");
    assert_eq!(stats.active, 0, "terminal no active session");
    assert_eq!(stats.proxied, 0, "NamedFailed is never a named success");
    assert_eq!(stats.direct, 0, "never falls back DIRECT");
    assert_eq!(stats.failed, 1, "one failure terminal");
    assert_eq!(stats.named_failed, 1, "failure attributed to named route");
    assert_eq!(
        stats.cancelled, 0,
        "RST is relay failure, not engine cancellation"
    );
    assert_eq!(
        stats.bytes_up, 0,
        "no business-up commit on NamedFailed even though payload reached upstream"
    );
    assert_eq!(
        stats.bytes_down, 0,
        "no business-down commit on NamedFailed even though prefetched tail reached client"
    );
    assert_eq!(
        stats.handshake_bytes_up, expected_handshake_up,
        "only actual inbound CONNECT head plus outbound CONNECT head; payload is not handshake-up"
    );
    assert_eq!(
        stats.handshake_bytes_down, expected_handshake_down,
        "all coalesced upstream bytes read with 200 stay in handshake-down on NamedFailed plus complete local 200"
    );
    assert_eq!(stopped, stats, "stopped engine stats unchanged");
    assert_eq!(
        status.state, "running",
        "engine still reports running with zero active sessions"
    );
}

async fn read_exact_outbound_redacted(upstream: &mut TcpStream, expected: &[u8], ctx: &str) {
    let mut got = vec![0u8; expected.len()];
    timeout(IO, upstream.read_exact(&mut got))
        .await
        .unwrap_or_else(|_| panic!("{ctx}: outbound handshake proof read timed out"))
        .unwrap_or_else(|err| {
            panic!(
                "{ctx}: outbound handshake proof read failed: {:?}",
                err.kind()
            )
        });
    if got != expected {
        panic!(
            "{ctx}: outbound handshake bytes mismatch (got {} expected {} bytes; credential material redacted)",
            got.len(),
            expected.len()
        );
    }
}

async fn expect_upstream_closed_without_extra(upstream: &mut TcpStream, ctx: &str) {
    let mut extra = [0u8; 1];
    match timeout(SAFETY, upstream.read(&mut extra)).await {
        Err(_) => panic!("{ctx}: runtime did not close scripted upstream (hang/leak)"),
        Ok(Ok(0)) => {}
        Ok(Ok(n)) => {
            panic!("{ctx}: runtime sent {n} extra bytes to upstream instead of closing it")
        }
        Ok(Err(err))
            if matches!(
                err.kind(),
                io::ErrorKind::ConnectionReset
                    | io::ErrorKind::ConnectionAborted
                    | io::ErrorKind::BrokenPipe
            ) => {}
        Ok(Err(err)) => panic!(
            "{ctx}: scripted upstream close observation failed: {:?}",
            err.kind()
        ),
    }
}

// Manual-clock deadline regression: the clock never advances with wall time;
// only the explicit advance below can fire the authenticated handshake deadline.
// Both credential-bearing modes must terminate as NamedFailed, close both peers
// with no upstream payload forwarded, and keep their credentials out of every
// client byte and observable snapshot.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn manual_clock_stalled_authenticated_named_handshakes_time_out_as_named_failed_and_reap() {
    const CLIENT_PAYLOAD: &[u8] = b"clock-timeout-client-payload-never-forwarded";
    for (round, mode) in [Mode::HttpBasic, Mode::SocksUserPass]
        .into_iter()
        .enumerate()
    {
        let seed = round_seed(SEED_TIMEOUT, round);
        let mut rng = Rng::new(seed);
        let creds = Credentials::fresh(&mut rng);
        let host = "stalled-auth.fuzz.invalid";
        let ctx = format!(
            "clock-timeout round={round} seed={} mode={}",
            hex_seed(seed),
            mode.tag()
        );
        let listener = timeout(IO, TcpListener::bind("127.0.0.1:0"))
            .await
            .expect("timeout listener bind guard")
            .expect("bind timeout scripted upstream");
        let upstream_port = listener.local_addr().unwrap().port();
        let (seen_tx, seen_rx) = oneshot::channel::<()>();
        let outbound_http = http_expected_request(host, 443, Some(&creds));
        let outbound_greeting = socks_expected_greeting(Some(&creds));
        let outbound_auth = socks_expected_auth_request(&creds);
        let outbound_connect = socks_expected_connect_request(host, 443);
        let uctx = ctx.clone();
        let ucreds = creds.clone();
        let upstream_task = tokio::spawn(async move {
            let (mut upstream, _) = timeout(IO, listener.accept())
                .await
                .unwrap_or_else(|_| panic!("{uctx}: runtime never dialed scripted upstream"))
                .unwrap_or_else(|err| panic!("{uctx}: upstream accept failed: {:?}", err.kind()));
            if mode.is_http() {
                let expected = http_expected_request(host, 443, Some(&ucreds));
                read_exact_outbound_redacted(&mut upstream, &expected, &uctx).await;
            } else {
                read_exact_outbound_redacted(&mut upstream, &[5, 1, 2], &uctx).await;
                timeout(IO, upstream.write_all(&[5, 2]))
                    .await
                    .unwrap_or_else(|_| panic!("{uctx}: sending auth method selection timed out"))
                    .unwrap_or_else(|err| {
                        panic!(
                            "{uctx}: sending auth method selection failed: {:?}",
                            err.kind()
                        )
                    });
                let expected = socks_expected_auth_request(&ucreds);
                read_exact_outbound_redacted(&mut upstream, &expected, &uctx).await;
            }
            let _ = seen_tx.send(());
            // Deliberately never answer the proof with success. The runtime is
            // responsible for closing this socket when its manual deadline fires.
            expect_upstream_closed_without_extra(&mut upstream, &uctx).await;
        });

        let (engine, env, proxy_addr) = start_manual(upstream_port, mode, Some(&creds)).await;
        let mut client = connect_client(proxy_addr, &ctx).await;
        let inbound_handshake = if mode.is_http() {
            let authority = format!("{host}:443");
            format!(
                "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\nProxy-Authorization: Basic inbound-timeout-sentinel\r\nUser-Agent: yone-outbound-fuzz\r\n\r\n"
            )
            .into_bytes()
        } else {
            let mut bytes = vec![5, 1, 0];
            bytes.extend_from_slice(&outbound_connect);
            bytes
        };
        let mut wire = inbound_handshake.clone();
        wire.extend_from_slice(CLIENT_PAYLOAD);
        timeout(IO, client.write_all(&wire))
            .await
            .unwrap_or_else(|_| panic!("{ctx}: ingress timeout write guard"))
            .unwrap_or_else(|err| panic!("{ctx}: ingress write failed: {:?}", err.kind()));
        timeout(IO, client.shutdown())
            .await
            .unwrap_or_else(|_| panic!("{ctx}: client half-close timed out"))
            .unwrap_or_else(|err| panic!("{ctx}: client half-close failed: {:?}", err.kind()));
        if !mode.is_http() {
            let mut selected = [0u8; 2];
            timeout(IO, client.read_exact(&mut selected))
                .await
                .unwrap_or_else(|_| panic!("{ctx}: local SOCKS method selection read timed out"))
                .unwrap_or_else(|err| {
                    panic!(
                        "{ctx}: local SOCKS method selection failed: {:?}",
                        err.kind()
                    )
                });
            assert_eq!(
                selected, SOCKS_METHOD_OK,
                "{ctx}: local noauth selection only"
            );
        }
        timeout(IO, seen_rx)
            .await
            .unwrap_or_else(|_| panic!("{ctx}: auth proof barrier timed out"))
            .unwrap_or_else(|_| panic!("{ctx}: upstream finished before auth proof barrier"));
        // Frozen clock: this must still be in flight no matter how much real
        // time elapsed waiting for the loopback proof above.
        assert_eq!(
            env.clock.now(),
            Duration::ZERO,
            "{ctx}: clock moved without explicit advance"
        );
        let active = engine.status();
        assert_eq!(
            active.stats.active, 1,
            "{ctx}: stalled handshake remains active on frozen clock"
        );
        assert_eq!(
            active.stats.failed, 0,
            "{ctx}: frozen clock must not expire deadlines"
        );

        env.clock.advance(Duration::from_millis(10_050));
        let received = read_client_to_eof(&mut client, &ctx).await;
        timeout(SAFETY, upstream_task)
            .await
            .unwrap_or_else(|_| panic!("{ctx}: upstream reaping exceeded safety guard"))
            .unwrap_or_else(|err| {
                panic!("{ctx}: upstream scripted task failed: {}", err.is_panic())
            });
        assert_no_secret_bytes(&ctx, Some(&creds), &received);
        let failure_delivered = if mode.is_http() {
            assert!(
                received.is_empty() || received == FAILURE_502,
                "{ctx}: stalled authenticated HTTP handshake returned non-generic bytes ({} bytes, material redacted)",
                received.len()
            );
            received.len() as u64
        } else {
            assert!(
                received.is_empty() || received == SOCKS_REPLY_FAILURE,
                "{ctx}: stalled userpass SOCKS handshake returned non-generic trailing bytes ({} bytes, material redacted)",
                received.len()
            );
            received.len() as u64
        };
        let (handshake_up, upstream_method_bytes) = if mode.is_http() {
            ((inbound_handshake.len() + outbound_http.len()) as u64, 0u64)
        } else {
            (
                (inbound_handshake.len() + outbound_greeting.len() + outbound_auth.len()) as u64,
                2u64, // actual [5,2] method-selection bytes read from upstream
            )
        };
        let expected = business_stats(
            false,
            handshake_up,
            upstream_method_bytes + failure_delivered,
            0,
            0,
        );
        let stats = wait_terminal(&engine, &ctx, |s| s.failed == 1 && s.named_failed == 1).await;
        assert_eq!(stats, expected, "{ctx}: timeout terminal accounting");
        let stopped_states = stop_and_check(&engine, &ctx, Some(&creds)).await;
        assert_eq!(stopped_states, stats, "{ctx}: stats changed after stop");
        println!(
            "OUTBOUND_FUZZ suite=manual-clock-timeout round={round} seed={} mode={} case=stalled-authenticated-upstream clock_advance_ms=10050 frozen_clock_was_zero=true generic_failure_bytes_delivered={} stats={stats:?} terminal=stopped resources_reaped=true credentials_redacted=true",
            hex_seed(seed),
            mode.tag(),
            failure_delivered
        );
    }
}

// Lifecycle cancellation mid authenticated proof: stop() is requested while
// both engines have an admitted session waiting for the upstream auth reply.
// No wall-clock race or sleep is involved: the upstream signals after reading
// the complete proof, so stop can only race the stalled wait.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn engine_stop_during_authenticated_named_handshake_cancels_reaps_and_never_reflects() {
    const CLIENT_PAYLOAD: &[u8] = b"cancelled-client-payload-never-forwarded";
    for (round, mode) in [Mode::HttpBasic, Mode::SocksUserPass]
        .into_iter()
        .enumerate()
    {
        let seed = round_seed(SEED_CANCEL, round);
        let mut rng = Rng::new(seed);
        let creds = Credentials::fresh(&mut rng);
        let host = "cancel-auth.fuzz.invalid";
        let ctx = format!(
            "cancel round={round} seed={} mode={}",
            hex_seed(seed),
            mode.tag()
        );
        let listener = timeout(IO, TcpListener::bind("127.0.0.1:0"))
            .await
            .expect("cancel listener bind guard")
            .expect("bind cancel scripted upstream");
        let upstream_port = listener.local_addr().unwrap().port();
        let (seen_tx, seen_rx) = oneshot::channel::<()>();
        let outbound_http = http_expected_request(host, 443, Some(&creds));
        let outbound_greeting = socks_expected_greeting(Some(&creds));
        let outbound_auth = socks_expected_auth_request(&creds);
        let outbound_connect = socks_expected_connect_request(host, 443);
        let uctx = ctx.clone();
        let ucreds = creds.clone();
        let upstream_task = tokio::spawn(async move {
            let (mut upstream, _) = timeout(IO, listener.accept())
                .await
                .unwrap_or_else(|_| panic!("{uctx}: runtime never dialed scripted upstream"))
                .unwrap_or_else(|err| panic!("{uctx}: upstream accept failed: {:?}", err.kind()));
            if mode.is_http() {
                let expected = http_expected_request(host, 443, Some(&ucreds));
                read_exact_outbound_redacted(&mut upstream, &expected, &uctx).await;
            } else {
                read_exact_outbound_redacted(&mut upstream, &[5, 1, 2], &uctx).await;
                timeout(IO, upstream.write_all(&[5, 2]))
                    .await
                    .unwrap_or_else(|_| panic!("{uctx}: sending auth method selection timed out"))
                    .unwrap_or_else(|err| {
                        panic!(
                            "{uctx}: sending auth method selection failed: {:?}",
                            err.kind()
                        )
                    });
                let expected = socks_expected_auth_request(&ucreds);
                read_exact_outbound_redacted(&mut upstream, &expected, &uctx).await;
            }
            let _ = seen_tx.send(());
            expect_upstream_closed_without_extra(&mut upstream, &uctx).await;
        });

        let (engine, _env, proxy_addr) = start_manual(upstream_port, mode, Some(&creds)).await;
        let mut client = connect_client(proxy_addr, &ctx).await;
        let inbound_handshake = if mode.is_http() {
            let authority = format!("{host}:443");
            format!(
                "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\nProxy-Authorization: Basic inbound-cancel-sentinel\r\nUser-Agent: yone-outbound-fuzz\r\n\r\n"
            )
            .into_bytes()
        } else {
            let mut bytes = vec![5, 1, 0];
            bytes.extend_from_slice(&outbound_connect);
            bytes
        };
        let mut wire = inbound_handshake.clone();
        wire.extend_from_slice(CLIENT_PAYLOAD);
        timeout(IO, client.write_all(&wire))
            .await
            .unwrap_or_else(|_| panic!("{ctx}: ingress cancel write guard"))
            .unwrap_or_else(|err| panic!("{ctx}: ingress write failed: {:?}", err.kind()));
        timeout(IO, client.shutdown())
            .await
            .unwrap_or_else(|_| panic!("{ctx}: client half-close timed out"))
            .unwrap_or_else(|err| panic!("{ctx}: client half-close failed: {:?}", err.kind()));
        if !mode.is_http() {
            let mut selected = [0u8; 2];
            timeout(IO, client.read_exact(&mut selected))
                .await
                .unwrap_or_else(|_| panic!("{ctx}: local SOCKS method selection read timed out"))
                .unwrap_or_else(|err| {
                    panic!(
                        "{ctx}: local SOCKS method selection failed: {:?}",
                        err.kind()
                    )
                });
            assert_eq!(
                selected, SOCKS_METHOD_OK,
                "{ctx}: local noauth selection only"
            );
        }
        timeout(IO, seen_rx)
            .await
            .unwrap_or_else(|_| panic!("{ctx}: auth proof barrier timed out"))
            .unwrap_or_else(|_| panic!("{ctx}: upstream finished before auth proof barrier"));
        let active = engine.status();
        assert_eq!(
            active.stats.active, 1,
            "{ctx}: admitted session is active before stop"
        );
        assert_eq!(
            active.stats.cancelled, 0,
            "{ctx}: not yet cancelled before stop"
        );

        let stopped = timeout(SAFETY, engine.stop())
            .await
            .unwrap_or_else(|_| panic!("{ctx}: engine.stop exceeded safety guard (hang)"));
        assert_eq!(stopped.state, "stopped", "{ctx}: terminal engine state");
        timeout(SAFETY, upstream_task)
            .await
            .unwrap_or_else(|_| panic!("{ctx}: upstream reaping exceeded safety guard"))
            .unwrap_or_else(|err| {
                panic!("{ctx}: upstream scripted task failed: {}", err.is_panic())
            });
        let received = read_client_to_eof(&mut client, &ctx).await;
        assert!(
            received.is_empty(),
            "{ctx}: lifecycle cancellation wrote {} trailing response bytes (material redacted)",
            received.len()
        );
        assert_no_secret_bytes(&ctx, Some(&creds), &received);
        let (handshake_up, handshake_down) = if mode.is_http() {
            ((inbound_handshake.len() + outbound_http.len()) as u64, 0u64)
        } else {
            (
                (inbound_handshake.len() + outbound_greeting.len() + outbound_auth.len()) as u64,
                2u64, // upstream [5,2] selection was actually sent/read before cancellation
            )
        };
        let expected = StatsSnapshot {
            accepted: 1,
            active: 0,
            direct: 0,
            proxied: 0,
            rejected: 0,
            unsupported: 0,
            failed: 0,
            named_failed: 0,
            cancelled: 1,
            bytes_up: 0,
            bytes_down: 0,
            handshake_bytes_up: handshake_up,
            handshake_bytes_down: handshake_down,
        };
        let stats = wait_terminal(&engine, &ctx, |s| s.cancelled == 1).await;
        assert_eq!(stats, expected, "{ctx}: cancellation terminal accounting");
        let stopped_stats = stop_and_check(&engine, &ctx, Some(&creds)).await;
        assert_eq!(
            stopped_stats, stats,
            "{ctx}: stats changed after repeated stop"
        );
        let resources = engine.resources();
        assert_eq!(
            resources.active, 0,
            "{ctx}: active resource after cancellation"
        );
        assert_eq!(
            resources.waiting, 0,
            "{ctx}: waiting resource after cancellation"
        );
        assert_eq!(
            resources.acquired_total, resources.released_total,
            "{ctx}: resource conservation"
        );
        println!(
            "OUTBOUND_FUZZ suite=lifecycle-cancel round={round} seed={} mode={} case=stop-mid-authenticated-proof stats={stats:?} terminal=stopped resources_reaped=true credentials_redacted=true",
            hex_seed(seed),
            mode.tag()
        );
    }
}
