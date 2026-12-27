//! T04 established named tunnel flows: large bidirectional streams with
//! throttled readers and half-closed client tunnels whose first payload was
//! queued with the request. All peers are synthetic loopback sockets; the
//! scripted upstream is independent test code, not a runtime module.

use std::io;
use std::net::SocketAddr;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::{timeout, Instant};
use yone_core::parse_config;
use yone_runtime::{Engine, StatsSnapshot};

const IO: Duration = Duration::from_secs(5);
const SAFETY: Duration = Duration::from_secs(15);

const UPSTREAM_SUCCESS: &[u8] =
    b"HTTP/1.1 200 Connection Established\r\nX-Flow-Upstream: synthetic\r\n\r\n";
const ESTABLISHED_REPLY: &[u8] =
    b"HTTP/1.1 200 Connection Established\r\nProxy-Agent: Yone\r\n\r\n";
const UPSTREAM_PREFETCH: &[u8] = b"PREFETCHED-UPSTREAM-BEFORE-BULK-FLOW-SYNTHETIC-0123456789";
const AFTER_CLIENT_EOF: &[u8] = b"UPSTREAM-REPLY-AFTER-CLIENT-HALF-CLOSE-FLOW-SYNTHETIC";
const INBOUND_SENTINEL: &str = "inbound-flow-secret-synthetic";

const LONG_UP_LEN: usize = 2 * 1024 * 1024 + 357;
const LONG_DOWN_LEN: usize = 2 * 1024 * 1024 + 719;
const HALF_CLOSE_PAYLOAD_LEN: usize = 96 * 1024 + 37;

fn proxy_yaml(kind: &str, port: u16) -> String {
    format!(
        "mode: rule\nbind-address: 127.0.0.1\nmixed-port: 0\ns5-outbound: named-tcp-v1\nproxies:\n  - name: flow-node\n    type: {kind}\n    server: 127.0.0.1\n    port: {port}\nrules:\n  - MATCH,flow-node\n"
    )
}

async fn start_engine(kind: &str, upstream_port: u16) -> (Engine, SocketAddr) {
    let source = proxy_yaml(kind, upstream_port);
    let config = parse_config(&source).unwrap_or_else(|err| panic!("flow config invalid: {err:?}"));
    let engine = Engine::new(config);
    let started = timeout(SAFETY, engine.start())
        .await
        .expect("engine start safety")
        .expect("engine start");
    let addr = started
        .mixed_address
        .expect("bound mixed address")
        .parse()
        .expect("socket address");
    (engine, addr)
}

async fn wait_settled(engine: &Engine, what: &str) -> StatsSnapshot {
    let deadline = Instant::now() + IO;
    loop {
        let status = engine.status();
        // The handler records its outcome before its session lease drops.
        // Require both snapshots to settle within the original deadline.
        let resources = engine.resources();
        if status.stats.accepted == 1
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

fn assert_named_success(
    stats: StatsSnapshot,
    up: u64,
    down: u64,
    handshake_up: u64,
    handshake_down: u64,
    what: &str,
) {
    let expected = StatsSnapshot {
        accepted: 1,
        active: 0,
        direct: 0,
        proxied: 1,
        rejected: 0,
        unsupported: 0,
        failed: 0,
        named_failed: 0,
        cancelled: 0,
        bytes_up: up,
        bytes_down: down,
        handshake_bytes_up: handshake_up,
        handshake_bytes_down: handshake_down,
    };
    assert_eq!(
        stats, expected,
        "{what}: established named success accounting"
    );
}

async fn stop(engine: &Engine, what: &str) {
    let stopped = timeout(SAFETY, engine.stop())
        .await
        .expect("engine stop safety");
    assert_eq!(stopped.state, "stopped", "{what}: clean stop");
}

async fn read_head_exact(stream: &mut TcpStream) -> Vec<u8> {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        let mut byte = [0u8; 1];
        timeout(IO, stream.read_exact(&mut byte))
            .await
            .expect("scripted upstream head read timeout")
            .expect("scripted upstream head EOF");
        head.push(byte[0]);
        assert!(head.len() <= 16 * 1024, "scripted upstream head bound");
    }
    head
}

async fn connect(addr: SocketAddr) -> TcpStream {
    timeout(IO, TcpStream::connect(addr))
        .await
        .expect("client connect safety")
        .expect("client connect")
}

fn bulk(seed: u32, len: usize) -> Vec<u8> {
    let mut state = seed | 1;
    let mut bytes = Vec::with_capacity(len);
    for _ in 0..len {
        state ^= state << 13;
        state ^= state >> 17;
        state ^= state << 5;
        bytes.push((state >> 24) as u8);
    }
    bytes
}

/// Read a long tunnel stream in small chunks with an initial pause and paced
/// sleeps, so the producer and runtime write paths fill socket buffers and
/// block instead of completing from a single oversized read.
async fn slow_read_to_end<R>(
    reader: &mut R,
    expected_len: usize,
    pause: Duration,
    every: usize,
    chunk: usize,
) -> io::Result<Vec<u8>>
where
    R: AsyncRead + Unpin,
{
    tokio::time::sleep(pause).await;
    let mut buffer = vec![0u8; chunk];
    let mut received = Vec::with_capacity(expected_len);
    let mut reads = 0usize;
    loop {
        let n = reader.read(&mut buffer).await?;
        if n == 0 {
            break;
        }
        received.extend_from_slice(&buffer[..n]);
        reads += 1;
        if reads.is_multiple_of(every) {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    }
    Ok(received)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn established_http_connect_tunnel_moves_large_bidirectional_streams_under_slow_reader_backpressure(
) {
    let what = "HTTP CONNECT long backpressured tunnel";
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_port = listener.local_addr().unwrap().port();
    let inbound = b"CONNECT flow-long-http.invalid:443 HTTP/1.1\r\nHost: flow-long-http.invalid:443\r\nProxy-Authorization: Basic inbound-flow-secret-synthetic\r\n\r\n".to_vec();
    let outer_expected =
        b"CONNECT flow-long-http.invalid:443 HTTP/1.1\r\nHost: flow-long-http.invalid:443\r\n\r\n"
            .to_vec();
    let up_payload = bulk(0x1234_5678, LONG_UP_LEN);
    let down_payload = bulk(0x9abc_def1, LONG_DOWN_LEN);
    let down_for_writer = down_payload.clone();
    let up_expected_by_upstream = up_payload.clone();
    let outer_for_upstream = outer_expected.clone();

    let upstream_task = tokio::spawn(async move {
        let accepted = timeout(IO, listener.accept())
            .await
            .expect("long upstream accept safety")
            .expect("long upstream accept");
        let (mut upstream, _) = accepted;
        let observed_outer = read_head_exact(&mut upstream).await;
        assert_eq!(
            observed_outer, outer_for_upstream,
            "exact outer HTTP CONNECT with no inbound credentials"
        );
        let mut initial = UPSTREAM_SUCCESS.to_vec();
        initial.extend_from_slice(UPSTREAM_PREFETCH);
        timeout(IO, upstream.write_all(&initial))
            .await
            .expect("upstream success write safety")
            .expect("upstream success write");
        let (mut upstream_read, mut upstream_write) = upstream.into_split();
        let send_down = async move {
            upstream_write.write_all(&down_for_writer).await?;
            upstream_write.shutdown().await
        };
        let receive_up = async {
            let mut received = Vec::new();
            let n = timeout(SAFETY, upstream_read.read_to_end(&mut received))
                .await
                .expect("upstream read_to_end safety")?;
            assert_eq!(
                n, LONG_UP_LEN,
                "upstream observed only tunnel payload, no handshake bytes"
            );
            assert_eq!(
                received, up_expected_by_upstream,
                "client-to-upstream 2 MiB stream exactly once and in order"
            );
            Ok::<(), io::Error>(())
        };
        let (sent, received) = tokio::join!(send_down, receive_up);
        sent.expect("upstream bulk write and shutdown");
        received.expect("upstream bulk receive");
        observed_outer
    });

    let (engine, proxy_addr) = start_engine("http", upstream_port).await;
    let mut client = connect(proxy_addr).await;
    timeout(SAFETY, async {
        client.write_all(&inbound).await?;
        let mut handshake = vec![0u8; ESTABLISHED_REPLY.len() + UPSTREAM_PREFETCH.len()];
        client.read_exact(&mut handshake).await?;
        assert_eq!(
            &handshake[..ESTABLISHED_REPLY.len()],
            ESTABLISHED_REPLY,
            "inbound success reply before tunnel bytes"
        );
        assert_eq!(
            &handshake[ESTABLISHED_REPLY.len()..],
            UPSTREAM_PREFETCH,
            "upstream prefetch delivered once before bulk"
        );
        let (mut client_read, mut client_write) = client.into_split();
        let send_up = async move {
            client_write.write_all(&up_payload).await?;
            client_write.shutdown().await
        };
        let receive_down = async {
            let received = slow_read_to_end(
                &mut client_read,
                LONG_DOWN_LEN,
                Duration::from_millis(120),
                1,
                1536,
            )
            .await?;
            assert_eq!(received.len(), LONG_DOWN_LEN, "downstream bulk length");
            assert_eq!(
                received, down_payload,
                "upstream-to-client 2 MiB stream exactly once and in order"
            );
            Ok::<(), io::Error>(())
        };
        let (sent, received) = tokio::join!(send_up, receive_down);
        sent?;
        received?;
        Ok::<(), io::Error>(())
    })
    .await
    .expect("client long flow safety")
    .expect("client long flow I/O");

    let observed_outer = timeout(SAFETY, upstream_task)
        .await
        .expect("upstream long flow safety")
        .expect("upstream long flow join");
    assert_eq!(observed_outer, outer_expected, "outer wire exact");
    let stats = wait_settled(&engine, what).await;
    assert_named_success(
        stats,
        LONG_UP_LEN as u64,
        (UPSTREAM_PREFETCH.len() + LONG_DOWN_LEN) as u64,
        (inbound.len() + outer_expected.len()) as u64,
        (UPSTREAM_SUCCESS.len() + ESTABLISHED_REPLY.len()) as u64,
        what,
    );
    assert!(!format!(
        "{engine:?} {:?} {:?}",
        engine.status(),
        engine.observations()
    )
    .contains(INBOUND_SENTINEL));
    stop(&engine, what).await;
}

#[derive(Clone, Copy, Debug)]
enum HalfCloseIngress {
    HttpConnect,
    Socks5,
}

fn half_close_request(ingress: HalfCloseIngress, host: &str, port: u16) -> Vec<u8> {
    match ingress {
        HalfCloseIngress::HttpConnect => format!(
            "CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\nProxy-Authorization: Basic {INBOUND_SENTINEL}\r\n\r\n"
        ).into_bytes(),
        HalfCloseIngress::Socks5 => {
            let host = host.as_bytes();
            let mut request = vec![5, 1, 0, 3, u8::try_from(host.len()).unwrap()];
            request.extend_from_slice(host);
            request.extend_from_slice(&port.to_be_bytes());
            request
        }
    }
}

async fn run_half_close_flow(ingress: HalfCloseIngress) {
    let what = format!("{ingress:?} half-close first payload");
    let host = "flow-half-close.invalid";
    let port = 443u16;
    let payload = bulk(0x1357_9bdf, HALF_CLOSE_PAYLOAD_LEN);
    let expected_down = [UPSTREAM_PREFETCH, AFTER_CLIENT_EOF].concat();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_port = listener.local_addr().unwrap().port();
    let outer =
        format!("CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n").into_bytes();
    let outer_for_upstream = outer.clone();
    let payload_for_upstream = payload.clone();

    let upstream_task = tokio::spawn(async move {
        let accepted = timeout(IO, listener.accept())
            .await
            .expect("half-close upstream accept safety")
            .expect("half-close upstream accept");
        let (mut upstream, _) = accepted;
        let observed_outer = read_head_exact(&mut upstream).await;
        assert_eq!(
            observed_outer, outer_for_upstream,
            "exact outer HTTP CONNECT"
        );
        let mut initial = UPSTREAM_SUCCESS.to_vec();
        initial.extend_from_slice(UPSTREAM_PREFETCH);
        timeout(IO, upstream.write_all(&initial))
            .await
            .expect("upstream success write safety")
            .expect("upstream success write");
        let mut received = Vec::new();
        timeout(SAFETY, upstream.read_to_end(&mut received))
            .await
            .expect("upstream half-close wait safety")
            .expect("upstream payload read");
        assert_eq!(received, payload_for_upstream, "first payload queued with request delivered in order exactly once, then half-close propagated");
        // The client has half-closed; the upstream is still allowed to answer
        // on its write half until its own FIN.
        timeout(IO, upstream.write_all(AFTER_CLIENT_EOF))
            .await
            .expect("upstream after-EOF write safety")
            .expect("upstream after-EOF write");
        timeout(IO, upstream.shutdown())
            .await
            .expect("upstream shutdown safety")
            .expect("upstream shutdown");
        observed_outer
    });

    let (engine, proxy_addr) = start_engine("http", upstream_port).await;
    let mut client = connect(proxy_addr).await;
    let handshake_up;
    let handshake_down;
    if matches!(ingress, HalfCloseIngress::HttpConnect) {
        let request = half_close_request(ingress, host, port);
        handshake_up = request.len() as u64 + outer.len() as u64;
        handshake_down = (UPSTREAM_SUCCESS.len() + ESTABLISHED_REPLY.len()) as u64;
        timeout(SAFETY, async {
            let mut first_packet = request;
            first_packet.extend_from_slice(&payload);
            // One client write queues the head and its first tunnel payload;
            // no read of the upstream approval happens before the half-close.
            client.write_all(&first_packet).await?;
            client.shutdown().await?;
            let mut reply = vec![0u8; ESTABLISHED_REPLY.len()];
            client.read_exact(&mut reply).await?;
            assert_eq!(
                reply, ESTABLISHED_REPLY,
                "CONNECT success only after named upstream approval"
            );
            let mut downstream = Vec::new();
            client.read_to_end(&mut downstream).await?;
            assert_eq!(
                downstream, expected_down,
                "prefetch and reply after client EOF forwarded in order until upstream FIN"
            );
            Ok::<(), io::Error>(())
        })
        .await
        .expect("HTTP half-close client safety")
        .expect("HTTP half-close client I/O");
    } else {
        let greeting = [5u8, 1, 0];
        let request = half_close_request(ingress, host, port);
        handshake_up = (greeting.len() + request.len()) as u64 + outer.len() as u64;
        handshake_down = (UPSTREAM_SUCCESS.len() + 10) as u64;
        timeout(SAFETY, async {
            client.write_all(&greeting).await?;
            let mut method = [0u8; 2];
            client.read_exact(&mut method).await?;
            assert_eq!(method, [5, 0], "no-auth method selection");
            let mut request_and_payload = request;
            request_and_payload.extend_from_slice(&payload);
            client.write_all(&request_and_payload).await?;
            client.shutdown().await?;
            let mut success = [0u8; 10];
            client.read_exact(&mut success).await?;
            assert_eq!(
                success,
                [5, 0, 0, 1, 0, 0, 0, 0, 0, 0],
                "SOCKS success only after named upstream approval"
            );
            let mut downstream = Vec::new();
            client.read_to_end(&mut downstream).await?;
            assert_eq!(
                downstream, expected_down,
                "prefetch and reply after client EOF forwarded until upstream FIN"
            );
            Ok::<(), io::Error>(())
        })
        .await
        .expect("SOCKS half-close client safety")
        .expect("SOCKS half-close client I/O");
    }
    let observed_outer = timeout(SAFETY, upstream_task)
        .await
        .expect("half-close upstream safety")
        .expect("half-close upstream join");
    assert_eq!(observed_outer, outer, "outer wire exact");
    let stats = wait_settled(&engine, &what).await;
    assert_named_success(
        stats,
        HALF_CLOSE_PAYLOAD_LEN as u64,
        (UPSTREAM_PREFETCH.len() + AFTER_CLIENT_EOF.len()) as u64,
        handshake_up,
        handshake_down,
        &what,
    );
    assert!(!format!(
        "{engine:?} {:?} {:?}",
        engine.status(),
        engine.observations()
    )
    .contains(INBOUND_SENTINEL));
    stop(&engine, &what).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http_connect_first_payload_half_close_is_forwarded_once_before_upstream_still_replies() {
    run_half_close_flow(HalfCloseIngress::HttpConnect).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn socks5_connect_first_payload_half_close_is_forwarded_once_before_upstream_still_replies() {
    run_half_close_flow(HalfCloseIngress::Socks5).await;
}
