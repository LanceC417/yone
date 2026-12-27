//! Deterministic handshake-timer tests over real loopback sockets.
//! Only the clock is manual; no production module depends on this adapter.

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::{timeout, Instant};
use yone_core::parse_config;
use yone_runtime::{Elapsed, Engine, RuntimeEnv, StatsSnapshot};

const IO: Duration = Duration::from_secs(5);
const SAFETY: Duration = Duration::from_secs(15);
const ESTABLISHED: &[u8] = b"HTTP/1.1 200 Connection Established\r\nProxy-Agent: Yone\r\n\r\n";
const UPSTREAM_BANNER: &[u8] = b"UPSTREAM-PREFETCHED-BANNER-synthetic";
const FAILURE_502: &[u8] = b"HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: 38\r\nConnection: close\r\n\r\nYone: named upstream handshake failed\n";

/// Frozen manual clock. `now` never advances from host time; only `advance`
/// moves it. Woken timeouts re-check the deadline, so a tie is not an error.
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
        assert!(
            add > 0,
            "the manual clock only moves forward in whole milliseconds"
        );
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

/// Tokio loopback transport and tasks with handshake deadlines driven only
/// by `ManualClock`. The future wins an exact tie because it is polled first.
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

fn named_config(port: u16, proxy_type: &str, auth: &str, target_rule: &str) -> yone_core::Config {
    let source = format!(
        "mode: rule\nbind-address: 127.0.0.1\nmixed-port: 0\ns5-outbound: named-tcp-v1\nproxies:\n  - name: scripted-node\n    type: {proxy_type}\n    server: 127.0.0.1\n    port: {port}\n{auth}rules:\n  - {target_rule}\n"
    );
    parse_config(&source).unwrap_or_else(|err| panic!("manual-clock config invalid: {err:?}"))
}

async fn start_manual(
    port: u16,
    proxy_type: &str,
    auth: &str,
    target_rule: &str,
) -> (Engine<ManualEnv>, ManualEnv, SocketAddr) {
    let env = ManualEnv::new();
    let engine = Engine::with_env(
        named_config(port, proxy_type, auth, target_rule),
        env.clone(),
    );
    let started = timeout(SAFETY, engine.start())
        .await
        .expect("manual start guard")
        .expect("manual engine starts");
    let addr = started
        .mixed_address
        .expect("bound address")
        .parse()
        .expect("socket address");
    (engine, env, addr)
}

async fn wait_stats<E: RuntimeEnv>(
    engine: &Engine<E>,
    what: &str,
    predicate: impl Fn(&StatsSnapshot) -> bool,
) -> StatsSnapshot {
    let deadline = Instant::now() + IO;
    loop {
        let status = engine.status();
        // The handler records its outcome before its session lease drops.
        // Require both snapshots to settle within the original deadline.
        let resources = engine.resources();
        if predicate(&status.stats)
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

async fn read_head_exact(stream: &mut TcpStream) -> Vec<u8> {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        let mut byte = [0u8; 1];
        timeout(IO, stream.read_exact(&mut byte))
            .await
            .expect("head read timed out")
            .expect("head EOF");
        head.push(byte[0]);
        assert!(head.len() <= 16 * 1024, "scripted head bound");
    }
    head
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn manual_clock_advance_does_not_cancel_established_named_connect_tunnel() {
    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_port = upstream_listener.local_addr().unwrap().port();
    let upstream_task = tokio::spawn(async move {
        let (mut upstream, _) = timeout(IO, upstream_listener.accept())
            .await
            .unwrap()
            .unwrap();
        let head = read_head_exact(&mut upstream).await;
        let mut response =
            b"HTTP/1.1 200 Connection Established\r\nX-Manual-Upstream: yes\r\n\r\n".to_vec();
        response.extend_from_slice(UPSTREAM_BANNER);
        timeout(IO, upstream.write_all(&response))
            .await
            .unwrap()
            .unwrap();
        // Echo until the client closes both halves. The runtime cannot tell
        // the first payload from the second except by arrival order.
        let mut seen = Vec::new();
        let mut buf = [0u8; 64];
        loop {
            let n = timeout(IO, upstream.read(&mut buf))
                .await
                .expect("echo read timed out")
                .expect("echo read");
            if n == 0 {
                break;
            }
            seen.extend_from_slice(&buf[..n]);
            timeout(IO, upstream.write_all(&buf[..n]))
                .await
                .unwrap()
                .unwrap();
        }
        timeout(IO, upstream.shutdown()).await.unwrap().unwrap();
        (head, seen)
    });

    let (engine, env, proxy_addr) =
        start_manual(upstream_port, "http", "", "MATCH,scripted-node").await;
    let inbound_head =
        b"CONNECT timer-target.invalid:80 HTTP/1.1\r\nHost: timer-target.invalid:80\r\n\r\n";
    let outbound_head =
        b"CONNECT timer-target.invalid:80 HTTP/1.1\r\nHost: timer-target.invalid:80\r\n\r\n";
    let first_payload = b"before-clock";
    let second_payload = b"after-clock-must-still-flow";
    let mut client = timeout(IO, TcpStream::connect(proxy_addr))
        .await
        .unwrap()
        .unwrap();
    let mut first = inbound_head.to_vec();
    first.extend_from_slice(first_payload);
    timeout(IO, client.write_all(&first))
        .await
        .unwrap()
        .unwrap();
    let mut established = vec![0u8; ESTABLISHED.len()];
    timeout(IO, client.read_exact(&mut established))
        .await
        .unwrap()
        .unwrap();
    let mut banner_and_first = vec![0u8; UPSTREAM_BANNER.len() + first_payload.len()];
    timeout(IO, client.read_exact(&mut banner_and_first))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(established, ESTABLISHED);
    assert_eq!(&banner_and_first[..UPSTREAM_BANNER.len()], UPSTREAM_BANNER);
    assert_eq!(&banner_and_first[UPSTREAM_BANNER.len()..], first_payload);
    let before_advance = engine.status().stats;
    assert_eq!(before_advance.active, 1);
    assert_eq!(
        before_advance.proxied, 0,
        "established relay has not committed terminal business counts"
    );

    env.clock.advance(Duration::from_secs(60));
    timeout(IO, client.write_all(second_payload))
        .await
        .unwrap()
        .unwrap();
    let mut echoed = vec![0u8; second_payload.len()];
    timeout(IO, client.read_exact(&mut echoed))
        .await
        .expect("established tunnel was cancelled by handshake clock")
        .unwrap();
    assert_eq!(echoed, second_payload);
    timeout(IO, client.shutdown()).await.unwrap().unwrap();
    let mut extra_client = Vec::new();
    timeout(IO, client.read_to_end(&mut extra_client))
        .await
        .unwrap()
        .unwrap();
    assert!(
        extra_client.is_empty(),
        "client got duplicate bytes: {extra_client:?}"
    );

    let (head, seen) = timeout(SAFETY, upstream_task)
        .await
        .expect("upstream safety")
        .unwrap();
    assert_eq!(head, outbound_head);
    assert_eq!(
        seen,
        [first_payload.as_slice(), second_payload.as_slice()].concat()
    );
    let stats = wait_stats(&engine, "long named tunnel terminal", |s| {
        s.accepted == 1 && s.proxied == 1
    })
    .await;
    assert_eq!(stats.direct, 0);
    assert_eq!(
        stats.failed + stats.named_failed + stats.cancelled + stats.active,
        0,
        "{stats:?}"
    );
    assert_eq!(
        stats.bytes_up,
        (first_payload.len() + second_payload.len()) as u64
    );
    assert_eq!(
        stats.bytes_down,
        (UPSTREAM_BANNER.len() + first_payload.len() + second_payload.len()) as u64
    );
    assert_eq!(
        stats.handshake_bytes_up,
        (inbound_head.len() + outbound_head.len()) as u64
    );
    assert_eq!(
        stats.handshake_bytes_down,
        (b"HTTP/1.1 200 Connection Established\r\nX-Manual-Upstream: yes\r\n\r\n".len()
            + ESTABLISHED.len()) as u64
    );
    let stopped = timeout(SAFETY, engine.stop()).await.expect("stop safety");
    assert_eq!(stopped.state, "stopped");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn manual_clock_stalled_handshake_fails_named_without_success_and_reaps() {
    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_port = upstream_listener.local_addr().unwrap().port();
    let (seen_tx, seen_rx) = tokio::sync::oneshot::channel();
    let upstream_task = tokio::spawn(async move {
        let (mut upstream, _) = timeout(IO, upstream_listener.accept())
            .await
            .unwrap()
            .unwrap();
        let head = read_head_exact(&mut upstream).await;
        seen_tx.send(()).unwrap();
        // Never send a response; observe the runtime close its socket.
        let mut eof = [0u8; 1];
        let read = timeout(SAFETY, upstream.read(&mut eof))
            .await
            .expect("runtime did not close stalled upstream")
            .unwrap();
        (head, read)
    });

    let (engine, env, proxy_addr) =
        start_manual(upstream_port, "http", "", "MATCH,scripted-node").await;
    let inbound_head =
        b"CONNECT stalled-target.invalid:443 HTTP/1.1\r\nHost: stalled-target.invalid:443\r\n\r\n";
    let outbound_head =
        b"CONNECT stalled-target.invalid:443 HTTP/1.1\r\nHost: stalled-target.invalid:443\r\n\r\n";
    let mut client = timeout(IO, TcpStream::connect(proxy_addr))
        .await
        .unwrap()
        .unwrap();
    timeout(IO, client.write_all(inbound_head))
        .await
        .unwrap()
        .unwrap();
    timeout(IO, seen_rx)
        .await
        .expect("upstream observation")
        .expect("upstream observed CONNECT");
    assert_eq!(engine.status().stats.active, 1);
    env.clock.advance(Duration::from_millis(10_050));
    let mut received = Vec::new();
    timeout(SAFETY, client.read_to_end(&mut received))
        .await
        .expect("client read-close safety")
        .unwrap();
    assert!(
        received.is_empty() || received == FAILURE_502,
        "stalled handshake yielded an unsafe or non-generic response: {received:?}"
    );
    assert!(!received
        .windows(13)
        .any(|w| w == b"200 Connection"[..12].as_ref()));
    let (head, read) = timeout(SAFETY, upstream_task)
        .await
        .expect("upstream safety")
        .unwrap();
    assert_eq!(head, outbound_head);
    assert_eq!(
        read, 0,
        "runtime must close the stalled upstream after its handshake deadline"
    );
    let stats = wait_stats(&engine, "stalled HTTP handshake terminal", |s| {
        s.failed == 1
    })
    .await;
    assert_eq!(stats.accepted, 1);
    assert_eq!(stats.named_failed, 1);
    assert_eq!(
        stats.proxied + stats.direct + stats.cancelled + stats.active,
        0,
        "{stats:?}"
    );
    assert_eq!(
        stats.bytes_up + stats.bytes_down,
        0,
        "failed handshake has no committed business bytes"
    );
    let mut expected_down = 0;
    if received == FAILURE_502 {
        expected_down += FAILURE_502.len() as u64;
    }
    assert_eq!(
        stats.handshake_bytes_up,
        (inbound_head.len() + outbound_head.len()) as u64
    );
    assert_eq!(stats.handshake_bytes_down, expected_down);
    let stopped = timeout(SAFETY, engine.stop()).await.expect("stop safety");
    assert_eq!(stopped.state, "stopped");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stopping_engine_during_named_socks_auth_cancels_and_reaps_without_success() {
    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_port = upstream_listener.local_addr().unwrap().port();
    let (greeting_tx, greeting_rx) = tokio::sync::oneshot::channel();
    let upstream_task = tokio::spawn(async move {
        let (mut upstream, _) = timeout(IO, upstream_listener.accept())
            .await
            .unwrap()
            .unwrap();
        let mut greeting = [0u8; 3];
        timeout(IO, upstream.read_exact(&mut greeting))
            .await
            .unwrap()
            .unwrap();
        greeting_tx.send(()).unwrap();
        let mut eof = [0u8; 1];
        let read = timeout(SAFETY, upstream.read(&mut eof))
            .await
            .expect("cancelled runtime did not close upstream")
            .unwrap();
        (greeting, read)
    });
    let credentials = b"    username: synthetic-cancel-user\n    password: synthetic-cancel-pass\n";
    let (engine, _env, proxy_addr) = start_manual(
        upstream_port,
        "socks5",
        std::str::from_utf8(credentials).unwrap(),
        "MATCH,scripted-node",
    )
    .await;
    // Inbound SOCKS5 CONNECT request, fully buffered before the upstream stalls.
    let inbound = b"\x05\x01\x00\x05\x01\x00\x01\x7f\x00\x00\x01\x00\x50";
    let mut client = timeout(IO, TcpStream::connect(proxy_addr))
        .await
        .unwrap()
        .unwrap();
    timeout(IO, client.write_all(inbound))
        .await
        .unwrap()
        .unwrap();
    timeout(IO, greeting_rx)
        .await
        .expect("greeting observation")
        .expect("upstream saw SOCKS greeting");
    let response = tokio::spawn(async move {
        let mut bytes = Vec::new();
        let _ = timeout(SAFETY, client.read_to_end(&mut bytes)).await;
        bytes
    });
    assert_eq!(engine.status().stats.active, 1);
    let stopped = timeout(SAFETY, engine.stop()).await.expect("stop safety");
    assert_eq!(stopped.state, "stopped");
    let received = timeout(SAFETY, response)
        .await
        .expect("client task safety")
        .unwrap();
    assert_eq!(
        received,
        [5, 0],
        "only the inbound method selection may precede cancellation; never a CONNECT success reply"
    );
    let (greeting, read) = timeout(SAFETY, upstream_task)
        .await
        .expect("upstream safety")
        .unwrap();
    assert_eq!(
        greeting,
        [5, 1, 2],
        "with credentials only the strict auth offer is sent"
    );
    assert_eq!(read, 0);
    let stats = wait_stats(&engine, "cancelled SOCKS named handshake", |s| {
        s.cancelled == 1
    })
    .await;
    assert_eq!(stats.accepted, 1);
    assert_eq!(
        stats.named_failed, 0,
        "lifecycle cancellation is not a named failure"
    );
    assert_eq!(
        stats.failed + stats.proxied + stats.direct + stats.active,
        0,
        "{stats:?}"
    );
    assert_eq!(stats.bytes_up + stats.bytes_down, 0);
    assert_eq!(stats.handshake_bytes_up, (inbound.len() + 3) as u64);
    assert_eq!(stats.handshake_bytes_down, 0);
}
