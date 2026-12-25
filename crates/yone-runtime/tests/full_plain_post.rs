//! Synthetic loopback evidence for bounded plain HTTP OPTIONS plus framed POST/PUT/PATCH/DELETE.
//! Every origin, upstream proxy, request and credential here is local test data.
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use tokio::time::timeout;
use yone_core::parse_config;
use yone_runtime::{FullEngine, FullStatsSnapshot};

const IO: Duration = Duration::from_secs(5);
const SAFETY: Duration = Duration::from_secs(15);
const AUTH: &str = "authentication:\n  - 'alice:s3cret'\n  - 'bob:pa:ss:word'";

fn source(extra: &str, rules: &str) -> String {
    format!("yone-profile: full-v2\nmode: rule\nmixed-port: 0\nbind-address: 127.0.0.1\nlog-level: info\n{extra}\nrules:\n{rules}")
}
async fn started(source: &str) -> (FullEngine, SocketAddr) {
    let engine = FullEngine::new(parse_config(source).expect("valid fixture"));
    let status = timeout(IO, engine.start())
        .await
        .expect("start timeout")
        .expect("start failed");
    assert_eq!(status.state, "running");
    let proxy = status
        .mixed_address
        .expect("listener")
        .parse()
        .expect("numeric address");
    (engine, proxy)
}
async fn exchange(proxy: SocketAddr, request: &[u8]) -> Vec<u8> {
    let mut stream = timeout(IO, TcpStream::connect(proxy))
        .await
        .expect("connect timeout")
        .expect("connect failed");
    timeout(IO, stream.write_all(request))
        .await
        .expect("write timeout")
        .expect("write failed");
    let mut response = Vec::new();
    timeout(IO, stream.read_to_end(&mut response))
        .await
        .expect("response timeout")
        .expect("response read failed");
    response
}
fn basic(username: &str, password: &str) -> String {
    format!(
        "Basic {}",
        BASE64.encode(format!("{username}:{password}").as_bytes())
    )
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
async fn stop(engine: FullEngine) {
    assert_eq!(
        timeout(IO, engine.stop())
            .await
            .expect("stop timeout")
            .state,
        "stopped"
    );
}

#[derive(Clone)]
struct Observed {
    head: Vec<u8>,
    body: Vec<u8>,
}

async fn read_head_raw(stream: &mut TcpStream) -> Option<(Vec<u8>, Vec<u8>)> {
    let mut head = Vec::new();
    let mut buffer = [0u8; 4096];
    loop {
        if let Some(position) = head.windows(4).position(|window| window == b"\r\n\r\n") {
            let rest = head.split_off(position + 4);
            return Some((head, rest));
        }
        if head.len() >= 32 * 1024 {
            return None;
        }
        let count = timeout(SAFETY, stream.read(&mut buffer)).await.ok()?.ok()?;
        if count == 0 {
            return None;
        }
        head.extend_from_slice(&buffer[..count]);
    }
}

fn declared_length(head: &[u8]) -> Option<usize> {
    let text = std::str::from_utf8(head).ok()?;
    let mut values = text.split("\r\n").skip(1).filter_map(|line| {
        let (name, value) = line.split_once(':')?;
        name.eq_ignore_ascii_case("content-length")
            .then(|| value.trim().parse().ok())
            .flatten()
    });
    let length = values.next()?;
    values.next().is_none().then_some(length)
}

async fn read_observed_request(stream: &mut TcpStream) -> Option<Observed> {
    let (head, leftover) = timeout(SAFETY, read_head_raw(stream)).await.ok()??;
    // The same synthetic peers also serve the method-routing fixture's bodyless
    // GET/HEAD/OPTIONS requests; every framed write method requires one length.
    let length = match declared_length(&head) {
        Some(length) => length,
        None if head.starts_with(b"GET ")
            || head.starts_with(b"HEAD ")
            || head.starts_with(b"OPTIONS ") =>
        {
            0
        }
        None => return None,
    };
    if leftover.len() > length {
        return None;
    }
    let mut body = leftover;
    let received = body.len();
    body.resize(length, 0);
    if received < length {
        timeout(SAFETY, stream.read_exact(&mut body[received..]))
            .await
            .ok()?
            .ok()?;
    }
    Some(Observed { head, body })
}

fn response_for_echo(body: &[u8]) -> Vec<u8> {
    let head = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let mut response = head.into_bytes();
    response.extend_from_slice(body);
    response
}

struct BodyOrigin {
    addr: SocketAddr,
    hits: Arc<AtomicUsize>,
    seen: Arc<Mutex<Vec<Observed>>>,
    handle: JoinHandle<()>,
}

async fn spawn_body_origin() -> BodyOrigin {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("origin bind");
    let addr = listener.local_addr().expect("origin address");
    let hits = Arc::new(AtomicUsize::new(0));
    let seen = Arc::new(Mutex::new(Vec::<Observed>::new()));
    let accepted = hits.clone();
    let recorded = seen.clone();
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            accepted.fetch_add(1, Ordering::SeqCst);
            let recorded = recorded.clone();
            tokio::spawn(async move {
                let Some(request) = read_observed_request(&mut stream).await else {
                    return;
                };
                let response = response_for_echo(&request.body);
                recorded.lock().expect("origin log").push(request);
                if timeout(SAFETY, stream.write_all(&response)).await.is_ok() {
                    let _ = stream.shutdown().await;
                }
            });
        }
    });
    BodyOrigin {
        addr,
        hits,
        seen,
        handle,
    }
}

struct Gateway {
    addr: SocketAddr,
    connects: Arc<Mutex<Vec<Vec<u8>>>>,
    forwarded: Arc<Mutex<Vec<Observed>>>,
    handle: JoinHandle<()>,
}

async fn spawn_gateway() -> Gateway {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("gateway bind");
    let addr = listener.local_addr().expect("gateway address");
    let connects = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
    let forwarded = Arc::new(Mutex::new(Vec::<Observed>::new()));
    let recorded_connects = connects.clone();
    let recorded_forwarded = forwarded.clone();
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let recorded_connects = recorded_connects.clone();
            let recorded_forwarded = recorded_forwarded.clone();
            tokio::spawn(async move {
                let connect = timeout(SAFETY, read_head_raw(&mut stream))
                    .await
                    .ok()
                    .flatten();
                let Some((connect_head, _)) = connect else {
                    return;
                };
                recorded_connects
                    .lock()
                    .expect("connect log")
                    .push(connect_head);
                if timeout(
                    SAFETY,
                    stream.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n"),
                )
                .await
                .is_err()
                {
                    return;
                }
                let Some(request) = read_observed_request(&mut stream).await else {
                    return;
                };
                let response = response_for_echo(&request.body);
                recorded_forwarded
                    .lock()
                    .expect("forward log")
                    .push(request);
                if timeout(SAFETY, stream.write_all(&response)).await.is_ok() {
                    let _ = stream.shutdown().await;
                }
            });
        }
    });
    Gateway {
        addr,
        connects,
        forwarded,
        handle,
    }
}

fn assert_fixed_error(response: &[u8], status: u16, reason: &str, detail: &str) {
    let status_line = format!("HTTP/1.1 {status} {reason}\r\n");
    assert!(
        response.starts_with(status_line.as_bytes()),
        "not status {status} {reason}: {}",
        String::from_utf8_lossy(response)
    );
    let separator = response
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .expect("header terminator");
    assert_eq!(
        &response[separator + 4..],
        format!("Yone: {detail}\n").as_bytes()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn direct_post_forwards_only_the_bounded_opaque_body_with_exact_accounting() {
    let origin = spawn_body_origin().await;
    let (engine, proxy) = started(&source(AUTH, "  - MATCH,DIRECT\n")).await;
    let token = BASE64.encode("alice:s3cret");
    let opaque = vec![0, b'a', b'=', b'&', 255, b'\r', b'\n', b'0', 128, b'z', 1];
    let absolute_head = format!("POST http://{}/submit?x=1#client-fragment HTTP/1.1\r\nHost: ignored.invalid\r\nProxy-Authorization: bAsIc   {token}\r\nX-Keep: visible\r\nContent-Length: {:04}\r\n\r\n", origin.addr, opaque.len());
    let mut wire = absolute_head.into_bytes();
    wire.extend_from_slice(&opaque);
    let response_one = exchange(proxy, &wire).await;
    let expected_one = response_for_echo(&opaque);
    assert_eq!(response_one, expected_one);

    let empty = format!("POST /empty HTTP/1.1\r\nHost: {}\r\nProxy-Authorization: basic {token}\r\nContent-Length:   000 \r\n\r\n", origin.addr);
    let response_two = exchange(proxy, empty.as_bytes()).await;
    let expected_two = response_for_echo(&[]);
    assert_eq!(response_two, expected_two);

    let maximum: Vec<u8> = (0..65536).map(|index| (index % 251) as u8).collect();
    let mut max_wire = format!("POST http://{}/max HTTP/1.1\r\nHost: ignored.invalid\r\nProxy-Authorization: {}\r\nContent-Length: 65536\r\n\r\n", origin.addr, basic("alice", "s3cret")).into_bytes();
    max_wire.extend_from_slice(&maximum);
    let response_three = exchange(proxy, &max_wire).await;
    let expected_three = response_for_echo(&maximum);
    assert_eq!(response_three, expected_three);

    let seen = origin.seen.lock().expect("origin log").clone();
    assert_eq!(origin.hits.load(Ordering::SeqCst), 3);
    assert_eq!(seen.len(), 3);
    let expected_heads = [
        format!("POST /submit?x=1 HTTP/1.1\r\nx-keep: visible\r\nHost: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", origin.addr, opaque.len()),
        format!("POST /empty HTTP/1.1\r\nhost: {}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", origin.addr),
        format!("POST /max HTTP/1.1\r\nHost: {}\r\nContent-Length: 65536\r\nConnection: close\r\n\r\n", origin.addr),
    ];
    for (index, expected_body) in [opaque.as_slice(), [].as_slice(), maximum.as_slice()]
        .into_iter()
        .enumerate()
    {
        assert_eq!(
            String::from_utf8(seen[index].head.clone()).expect("ASCII rewritten head"),
            expected_heads[index],
            "head {index}"
        );
        assert_eq!(seen[index].body, expected_body, "body {index}");
        let head = String::from_utf8_lossy(&seen[index].head).to_ascii_lowercase();
        assert!(
            !head.contains("proxy-authorization")
                && !head.contains("alice")
                && !head.contains(&token.to_ascii_lowercase())
        );
        assert!(!head.contains("ignored.invalid") && !head.contains("client-fragment"));
    }
    let responses = [expected_one, expected_two, expected_three];
    let stats = wait_stats(&engine, "three direct POSTs", |snapshot| {
        snapshot.legacy.direct == 3
    })
    .await;
    assert_eq!(stats.legacy.accepted, 3);
    assert_eq!(
        (
            stats.legacy.proxied,
            stats.legacy.failed,
            stats.legacy.unsupported,
            stats.legacy.rejected
        ),
        (0, 0, 0, 0)
    );
    assert_eq!(
        stats.legacy.bytes_up,
        seen.iter()
            .map(|request| (request.head.len() + request.body.len()) as u64)
            .sum::<u64>()
    );
    assert_eq!(
        stats.legacy.bytes_down,
        responses
            .iter()
            .map(|response| response.len() as u64)
            .sum::<u64>()
    );
    origin.handle.abort();
    stop(engine).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fragmented_post_body_is_fully_buffered_before_dial_and_early_eof_never_reaches_upstream() {
    let origin = spawn_body_origin().await;
    let (engine, proxy) = started(&source(AUTH, "  - MATCH,DIRECT\n")).await;
    let body = b"fragmented-post-body";
    let mut client = timeout(IO, TcpStream::connect(proxy))
        .await
        .expect("connect timeout")
        .expect("connect failed");
    let head = format!("POST http://{}/fragmented HTTP/1.1\r\nHost: ignored.invalid\r\nProxy-Authorization: {}\r\nContent-Length: {}\r\n\r\n", origin.addr, basic("alice", "s3cret"), body.len());
    let (first, rest) = body.split_at(5);
    timeout(IO, client.write_all(head.as_bytes()))
        .await
        .expect("head timeout")
        .expect("head write");
    timeout(IO, client.write_all(first))
        .await
        .expect("prefix timeout")
        .expect("prefix write");
    tokio::time::sleep(Duration::from_millis(60)).await;
    assert_eq!(
        origin.hits.load(Ordering::SeqCst),
        0,
        "origin accepted before the body completed"
    );
    timeout(IO, client.write_all(&rest[..4]))
        .await
        .expect("middle timeout")
        .expect("middle write");
    tokio::time::sleep(Duration::from_millis(60)).await;
    assert_eq!(
        origin.hits.load(Ordering::SeqCst),
        0,
        "partial body caused an early dial"
    );
    timeout(IO, client.write_all(&rest[4..]))
        .await
        .expect("tail timeout")
        .expect("tail write");
    let mut response = Vec::new();
    timeout(IO, client.read_to_end(&mut response))
        .await
        .expect("response timeout")
        .expect("response read");
    assert_eq!(response, response_for_echo(body));
    let seen = origin.seen.lock().expect("origin log").clone();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].body, body);
    let stats = wait_stats(&engine, "fragmented POST", |snapshot| {
        snapshot.legacy.direct == 1
    })
    .await;
    assert_eq!(
        stats.legacy.bytes_up,
        (seen[0].head.len() + body.len()) as u64
    );
    assert_eq!(stats.legacy.bytes_down, response.len() as u64);

    let mut truncated = timeout(IO, TcpStream::connect(proxy))
        .await
        .expect("connect timeout")
        .expect("connect failed");
    let incomplete = format!("POST http://{}/truncated HTTP/1.1\r\nHost: ignored.invalid\r\nProxy-Authorization: {}\r\nContent-Length: 5\r\n\r\nab", origin.addr, basic("alice", "s3cret"));
    timeout(IO, truncated.write_all(incomplete.as_bytes()))
        .await
        .expect("write timeout")
        .expect("write failed");
    timeout(IO, truncated.shutdown())
        .await
        .expect("shutdown timeout")
        .expect("shutdown failed");
    let mut rejected = Vec::new();
    timeout(IO, truncated.read_to_end(&mut rejected))
        .await
        .expect("reject timeout")
        .expect("reject read");
    assert_fixed_error(
        &rejected,
        400,
        "Bad Request",
        "incomplete HTTP request body",
    );
    let stats = wait_stats(&engine, "truncated POST", |snapshot| {
        snapshot.legacy.failed == 1
    })
    .await;
    assert_eq!(stats.legacy.accepted, 2);
    assert_eq!((stats.legacy.direct, stats.legacy.proxied), (1, 0));
    assert_eq!(
        stats.legacy.bytes_up,
        (seen[0].head.len() + body.len()) as u64
    );
    assert_eq!(origin.hits.load(Ordering::SeqCst), 1);
    assert_eq!(origin.seen.lock().expect("origin log").len(), 1);
    origin.handle.abort();
    stop(engine).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn named_plain_post_uses_authenticated_http_connect_upstream_without_leaking_inbound_credentials(
) {
    let gateway = spawn_gateway().await;
    let extra = format!("proxies:\n  - {{name: up, type: http, server: 127.0.0.1, port: {}, username: upstream-user, password: upstream-secret}}\n{AUTH}\n", gateway.addr.port());
    let rules = "  - DOMAIN,submit.named.invalid,up\n  - MATCH,REJECT\n";
    let (engine, proxy) = started(&source(&extra, rules)).await;
    let inbound_token = BASE64.encode("alice:s3cret");
    let upstream_token = BASE64.encode("upstream-user:upstream-secret");
    let body: Vec<u8> = (0..700).map(|index| (index % 239) as u8).collect();
    let mut wire = format!("POST http://submit.named.invalid/write?q=safe HTTP/1.1\r\nHost: ignored.invalid\r\nProxy-Authorization: Basic {inbound_token}\r\nX-Keep: visible\r\nContent-Length: {}\r\n\r\n", body.len()).into_bytes();
    wire.extend_from_slice(&body);
    let response = exchange(proxy, &wire).await;
    assert_eq!(response, response_for_echo(&body));
    let connects = gateway.connects.lock().expect("connect log").clone();
    assert_eq!(connects.len(), 1);
    let connect = String::from_utf8(connects[0].clone()).expect("ASCII CONNECT");
    assert!(
        connect.starts_with("CONNECT submit.named.invalid:80 HTTP/1.1\r\n"),
        "{connect:?}"
    );
    assert!(
        connect.contains(&format!("Proxy-Authorization: Basic {upstream_token}\r\n")),
        "{connect:?}"
    );
    assert!(
        !connect.contains("s3cret")
            && !connect.contains(&inbound_token)
            && !connect.contains("alice")
    );
    let forwarded = gateway.forwarded.lock().expect("forward log").clone();
    assert_eq!(forwarded.len(), 1);
    let expected_head = format!("POST /write?q=safe HTTP/1.1\r\nx-keep: visible\r\nHost: submit.named.invalid\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
    assert_eq!(
        String::from_utf8(forwarded[0].head.clone()).expect("ASCII forwarded head"),
        expected_head
    );
    assert_eq!(forwarded[0].body, body);
    let plain_upstream = String::from_utf8_lossy(&forwarded[0].head).to_ascii_lowercase();
    assert!(
        !plain_upstream.contains("proxy-authorization")
            && !plain_upstream.contains(&inbound_token.to_ascii_lowercase())
    );
    assert!(
        !plain_upstream.contains(&upstream_token.to_ascii_lowercase())
            && !plain_upstream.contains("alice")
    );
    let stats = wait_stats(&engine, "named HTTP POST", |snapshot| {
        snapshot.legacy.proxied == 1
    })
    .await;
    assert_eq!(stats.legacy.accepted, 1);
    assert_eq!(
        (
            stats.legacy.direct,
            stats.legacy.failed,
            stats.legacy.unsupported
        ),
        (0, 0, 0)
    );
    let forwarded_bytes = (forwarded[0].head.len() + forwarded[0].body.len()) as u64;
    assert_eq!(stats.legacy.bytes_up, forwarded_bytes);
    assert_eq!(stats.legacy.bytes_down, response.len() as u64);
    let node = &stats.by_node["up"];
    assert_eq!(
        (node.sessions, node.succeeded, node.failed, node.cancelled),
        (1, 1, 0, 0)
    );
    assert_eq!(
        (node.bytes_up, node.bytes_down),
        (forwarded_bytes, response.len() as u64)
    );
    assert_eq!(
        (
            stats.by_protocol["http"].succeeded,
            stats.by_protocol["http"].bytes_up
        ),
        (1, forwarded_bytes)
    );
    gateway.handle.abort();
    stop(engine).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn malformed_or_unbounded_post_is_rejected_before_origin_dial_or_forwarding() {
    let origin = spawn_body_origin().await;
    let (engine, proxy) = started(&source(AUTH, "  - MATCH,DIRECT\n")).await;
    let token = BASE64.encode("alice:s3cret");
    let authorized = format!("Proxy-Authorization: Basic {token}\r\n");
    let post = |auth: &str, extra: &str, body: &[u8]| -> Vec<u8> {
        let mut wire = format!(
            "POST http://{}/bounded HTTP/1.1\r\nHost: ignored.invalid\r\n{auth}{extra}\r\n",
            origin.addr
        )
        .into_bytes();
        wire.extend_from_slice(body);
        wire
    };
    let unauthorized = exchange(proxy, &post("", "Content-Length: 3\r\n", b"abc")).await;
    assert_fixed_error(
        &unauthorized,
        407,
        "Proxy Authentication Required",
        "proxy authentication required",
    );

    let options = format!("OPTIONS http://{}/options HTTP/1.1\r\nHost: ignored.invalid\r\n{authorized}Content-Length: 3\r\n\r\nabc", origin.addr);
    let response = exchange(proxy, options.as_bytes()).await;
    assert_fixed_error(
        &response,
        501,
        "Not Implemented",
        "request bodies are not supported on plain HTTP forwarding",
    );
    let lower_post = format!("post http://{}/lower HTTP/1.1\r\nHost: ignored.invalid\r\n{authorized}Content-Length: 0\r\n\r\n", origin.addr);
    let response = exchange(proxy, lower_post.as_bytes()).await;
    assert_fixed_error(
        &response,
        501,
        "Not Implemented",
        "only CONNECT, plain GET/HEAD/OPTIONS and bounded POST/PUT/PATCH/DELETE are supported",
    );
    let get_with_body = format!("GET http://{}/get HTTP/1.1\r\nHost: ignored.invalid\r\n{authorized}Content-Length: 1\r\n\r\nx", origin.addr);
    let response = exchange(proxy, get_with_body.as_bytes()).await;
    assert_fixed_error(
        &response,
        501,
        "Not Implemented",
        "request bodies are not supported on plain HTTP forwarding",
    );
    let head_with_encoding = format!("HEAD http://{}/head HTTP/1.1\r\nHost: ignored.invalid\r\n{authorized}Transfer-Encoding: chunked\r\n\r\n", origin.addr);
    let response = exchange(proxy, head_with_encoding.as_bytes()).await;
    assert_fixed_error(
        &response,
        501,
        "Not Implemented",
        "request bodies are not supported on plain HTTP forwarding",
    );

    let response = exchange(proxy, &post(&authorized, "", b"abc")).await;
    assert_fixed_error(
        &response,
        411,
        "Length Required",
        "plain HTTP POST requires exactly one Content-Length",
    );
    let response = exchange(
        proxy,
        &post(
            &authorized,
            "Transfer-Encoding: chunked\r\n",
            b"3\r\nabc\r\n0\r\n\r\n",
        ),
    )
    .await;
    assert_fixed_error(
        &response,
        501,
        "Not Implemented",
        "transfer-encoding is not supported on plain HTTP forwarding",
    );
    let response = exchange(
        proxy,
        &post(
            &authorized,
            "Content-Length: 3\r\nExpect: 100-continue\r\n",
            b"abc",
        ),
    )
    .await;
    assert_fixed_error(
        &response,
        417,
        "Expectation Failed",
        "Expect is not supported on plain HTTP forwarding",
    );
    let response = exchange(proxy, &post(&authorized, "Content-Length: 65537\r\n", b"")).await;
    assert_fixed_error(
        &response,
        413,
        "Payload Too Large",
        "plain HTTP POST body exceeds the 65536-byte limit",
    );
    let response = exchange(
        proxy,
        &post(
            &authorized,
            "Content-Length: 184467440737095516160\r\n",
            b"",
        ),
    )
    .await;
    assert_fixed_error(
        &response,
        413,
        "Payload Too Large",
        "plain HTTP POST body exceeds the 65536-byte limit",
    );
    for malformed in [
        "Content-Length: +3\r\n",
        "Content-Length: 3x\r\n",
        "Content-Length: 3\r\nContent-Length: 3\r\n",
    ] {
        let response = exchange(proxy, &post(&authorized, malformed, b"abc")).await;
        assert_fixed_error(
            &response,
            400,
            "Bad Request",
            "malformed HTTP proxy request",
        );
    }
    let response = exchange(proxy, &post(&authorized, "Content-Length: 3\r\n", b"abcd")).await;
    assert_fixed_error(
        &response,
        400,
        "Bad Request",
        "unexpected request bytes after body",
    );

    let mut truncated = timeout(IO, TcpStream::connect(proxy))
        .await
        .expect("connect timeout")
        .expect("connect failed");
    timeout(
        IO,
        truncated.write_all(&post(&authorized, "Content-Length: 5\r\n", b"ab")),
    )
    .await
    .expect("write timeout")
    .expect("write failed");
    timeout(IO, truncated.shutdown())
        .await
        .expect("shutdown timeout")
        .expect("shutdown failed");
    let mut response = Vec::new();
    timeout(IO, truncated.read_to_end(&mut response))
        .await
        .expect("response timeout")
        .expect("response read");
    assert_fixed_error(
        &response,
        400,
        "Bad Request",
        "incomplete HTTP request body",
    );

    let stats = wait_stats(&engine, "rejected bounded write boundaries", |snapshot| {
        snapshot.legacy.accepted == 15
    })
    .await;
    assert_eq!(stats.legacy.failed, 10);
    assert_eq!(stats.legacy.unsupported, 5);
    assert_eq!(
        (
            stats.legacy.direct,
            stats.legacy.proxied,
            stats.legacy.rejected
        ),
        (0, 0, 0)
    );
    assert_eq!((stats.legacy.bytes_up, stats.legacy.bytes_down), (0, 0));
    assert_eq!(origin.hits.load(Ordering::SeqCst), 0);
    assert!(origin.seen.lock().expect("origin log").is_empty());
    origin.handle.abort();
    stop(engine).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn post_uses_only_verified_inbound_username_for_in_user_rules() {
    let origin = spawn_body_origin().await;
    let rules = "  - IN-USER,alice,REJECT\n  - MATCH,DIRECT\n";
    let (engine, proxy) = started(&source(AUTH, rules)).await;
    let rejected_body = b"alice-must-not-upload";
    let mut alice = format!("POST http://{}/alice HTTP/1.1\r\nHost: ignored.invalid\r\nProxy-Authorization: {}\r\nContent-Length: {}\r\n\r\n", origin.addr, basic("alice", "s3cret"), rejected_body.len()).into_bytes();
    alice.extend_from_slice(rejected_body);
    let response = exchange(proxy, &alice).await;
    assert_fixed_error(&response, 403, "Forbidden", "blocked by REJECT rule");
    assert_eq!(origin.hits.load(Ordering::SeqCst), 0);
    let stats = wait_stats(&engine, "alice POST rejected", |snapshot| {
        snapshot.legacy.rejected == 1
    })
    .await;
    assert_eq!(
        (
            stats.legacy.direct,
            stats.legacy.proxied,
            stats.legacy.bytes_up
        ),
        (0, 0, 0)
    );

    let bob_body = b"verified-bob-body";
    let mut bob = format!("POST http://{}/bob HTTP/1.1\r\nHost: ignored.invalid\r\nProxy-Authorization: {}\r\nContent-Length: {}\r\n\r\n", origin.addr, basic("bob", "pa:ss:word"), bob_body.len()).into_bytes();
    bob.extend_from_slice(bob_body);
    let response = exchange(proxy, &bob).await;
    assert_eq!(response, response_for_echo(bob_body));
    let seen = origin.seen.lock().expect("origin log").clone();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].body, bob_body);
    let stats = wait_stats(&engine, "bob POST forwarded", |snapshot| {
        snapshot.legacy.direct == 1
    })
    .await;
    assert_eq!(
        (
            stats.legacy.rejected,
            stats.legacy.failed,
            stats.legacy.proxied
        ),
        (1, 0, 0)
    );
    assert_eq!(stats.legacy.accepted, 2);
    assert_eq!(
        stats.legacy.bytes_up,
        (seen[0].head.len() + bob_body.len()) as u64
    );
    assert_eq!(stats.legacy.bytes_down, response.len() as u64);
    assert_eq!(origin.hits.load(Ordering::SeqCst), 1);
    origin.handle.abort();
    stop(engine).await;
}

/// All six methods share one mixed listener and one rule set. Named routes
/// reach the synthetic upstream gateway; DIRECT routes reach the separate
/// local origin. Tunnelled bytes inside CONNECT are opaque to method routing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http_method_rules_route_connect_get_head_post_put_and_patch_without_inspecting_tunnels() {
    let origin = spawn_body_origin().await;
    let gateway = spawn_gateway().await;
    let extra = format!(
        "proxies:\n  - {{name: up, type: http, server: 127.0.0.1, port: {}}}\n",
        gateway.addr.port()
    );
    let rules = "  - HTTP-METHOD,CONNECT,up\n  - HTTP-METHOD,GET,up\n  - HTTP-METHOD,HEAD,DIRECT\n  - HTTP-METHOD,POST,DIRECT\n  - HTTP-METHOD,PUT,up\n  - HTTP-METHOD,PATCH,DIRECT\n  - MATCH,REJECT\n";
    let (engine, proxy) = started(&source(&extra, rules)).await;

    // CONNECT is routed as the outer HTTP method to the named upstream. The
    // tunnel carries a POST request only after the 200 response; its body is
    // echoed by the synthetic gateway without a second method-based reroute.
    let connect = format!(
        "CONNECT {} HTTP/1.1\r\nHost: {}\r\n\r\n",
        origin.addr, origin.addr
    );
    let mut tunnel = timeout(IO, TcpStream::connect(proxy))
        .await
        .expect("tunnel connect timeout")
        .expect("tunnel connect failed");
    timeout(IO, tunnel.write_all(connect.as_bytes()))
        .await
        .expect("CONNECT write timeout")
        .expect("CONNECT write failed");
    let (established, unexpected) = timeout(IO, read_head_raw(&mut tunnel))
        .await
        .expect("CONNECT response timeout")
        .expect("complete CONNECT response");
    assert!(established.starts_with(b"HTTP/1.1 200 Connection Established\r\n"));
    assert!(unexpected.is_empty());
    let inner = b"POST /inside-tunnel HTTP/1.1\r\nHost: raw.invalid\r\nContent-Length: 11\r\n\r\ninside-body";
    assert_eq!(
        inner.len() - inner.windows(4).position(|w| w == b"\r\n\r\n").unwrap() - 4,
        11
    );
    timeout(IO, tunnel.write_all(inner))
        .await
        .expect("tunnel payload timeout")
        .expect("tunnel payload write failed");
    let mut tunnel_response = Vec::new();
    timeout(SAFETY, tunnel.read_to_end(&mut tunnel_response))
        .await
        .expect("tunnel response timeout")
        .expect("tunnel response read failed");
    assert_eq!(tunnel_response, response_for_echo(b"inside-body"));
    drop(tunnel);

    // GET is also named. The synthetic gateway observes the rewritten plain
    // request over its authenticated CONNECT-style upstream tunnel (no creds).
    let get = format!(
        "GET http://{}/get?q=1 HTTP/1.1\r\nHost: ignored.invalid\r\n\r\n",
        origin.addr
    );
    let get_response = exchange(proxy, get.as_bytes()).await;
    assert_eq!(get_response, response_for_echo(&[]));

    // HEAD and POST take the DIRECT rules and reach the separate local origin.
    let head = format!(
        "HEAD http://{}/head HTTP/1.1\r\nHost: ignored.invalid\r\n\r\n",
        origin.addr
    );
    let head_response = exchange(proxy, head.as_bytes()).await;
    assert_eq!(head_response, response_for_echo(&[]));
    let body = b"bounded-payload";
    let post_head = format!(
        "POST http://{}/post HTTP/1.1\r\nHost: ignored.invalid\r\nContent-Length: {}\r\n\r\n",
        origin.addr,
        body.len()
    );
    let mut post = post_head.into_bytes();
    post.extend_from_slice(body);
    let post_response = exchange(proxy, &post).await;
    assert_eq!(post_response, response_for_echo(body));

    // PUT takes the named route and PATCH the DIRECT route. Neither body is
    // interpreted as a header, a method override or a second request.
    let put_body = b"named-put-body";
    let mut put = format!(
        "PUT http://{}/put?named=1 HTTP/1.1\r\nHost: ignored.invalid\r\nContent-Length: {}\r\n\r\n",
        origin.addr,
        put_body.len()
    )
    .into_bytes();
    put.extend_from_slice(put_body);
    let put_response = exchange(proxy, &put).await;
    assert_eq!(put_response, response_for_echo(put_body));
    let patch_body = b"direct-patch-body";
    let mut patch = format!(
        "PATCH http://{}/patch HTTP/1.1\r\nHost: ignored.invalid\r\nContent-Length: {}\r\n\r\n",
        origin.addr,
        patch_body.len()
    )
    .into_bytes();
    patch.extend_from_slice(patch_body);
    let patch_response = exchange(proxy, &patch).await;
    assert_eq!(patch_response, response_for_echo(patch_body));

    let stats = wait_stats(&engine, "six HTTP methods", |snapshot| {
        snapshot.legacy.direct == 3 && snapshot.legacy.proxied == 3
    })
    .await;
    assert_eq!(stats.legacy.accepted, 6);
    assert_eq!(stats.legacy.rejected, 0);
    assert_eq!(stats.legacy.failed, 0);
    assert_eq!(stats.legacy.unsupported, 0);
    assert_eq!(stats.legacy.active, 0);
    assert!(stats.is_conserved());

    let connects = gateway.connects.lock().expect("connect log").clone();
    assert_eq!(
        connects.len(),
        3,
        "outer CONNECT plus plain GET and PUT named tunnels"
    );
    for connect in &connects {
        let text = String::from_utf8(connect.clone()).expect("ASCII outer CONNECT");
        assert!(
            text.starts_with(&format!("CONNECT {} HTTP/1.1\r\n", origin.addr)),
            "{text:?}"
        );
    }
    let forwarded = gateway.forwarded.lock().expect("forward log").clone();
    assert_eq!(forwarded.len(), 3);
    assert!(forwarded[0]
        .head
        .starts_with(b"POST /inside-tunnel HTTP/1.1\r\n"));
    assert_eq!(forwarded[0].body, b"inside-body");
    assert!(forwarded[1].head.starts_with(b"GET /get?q=1 HTTP/1.1\r\n"));
    assert!(forwarded[1].body.is_empty());
    assert!(forwarded[2]
        .head
        .starts_with(b"PUT /put?named=1 HTTP/1.1\r\n"));
    assert_eq!(forwarded[2].body, put_body);
    assert!(!String::from_utf8_lossy(&forwarded[2].head)
        .to_ascii_lowercase()
        .contains("proxy-authorization"));
    let seen = origin.seen.lock().expect("origin log").clone();
    assert_eq!(seen.len(), 3, "only HEAD, POST and PATCH are routed DIRECT");
    assert!(seen[0].head.starts_with(b"HEAD /head HTTP/1.1\r\n"));
    assert!(seen[0].body.is_empty());
    assert!(seen[1].head.starts_with(b"POST /post HTTP/1.1\r\n"));
    assert_eq!(seen[1].body, body);
    assert!(seen[2].head.starts_with(b"PATCH /patch HTTP/1.1\r\n"));
    assert_eq!(seen[2].body, patch_body);
    assert_eq!(origin.hits.load(Ordering::SeqCst), 3);

    gateway.handle.abort();
    origin.handle.abort();
    stop(engine).await;
}

/// Routing reads the parsed request method, never override headers or tunnel
/// contents. Unsupported wire methods remain outside the forwarding surface.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http_method_rules_cannot_be_spoofed_by_headers_or_lowercase_wire_methods() {
    let origin = spawn_body_origin().await;
    let extra = "proxies:\n  - {name: unused, type: http, server: 127.0.0.1, port: 9}\n";
    let rules = "  - HTTP-METHOD,GET,DIRECT\n  - HTTP-METHOD,POST,REJECT\n  - MATCH,REJECT\n";
    let (engine, proxy) = started(&source(extra, rules)).await;

    let body = b"not-a-get";
    let spoof_head = format!(
        "POST http://{}/spoof HTTP/1.1\r\nHost: ignored.invalid\r\nX-HTTP-Method-Override: GET\r\nX-HTTP-Method: GET\r\nX-Original-Method: GET\r\nContent-Length: {}\r\n\r\n",
        origin.addr,
        body.len()
    );
    let mut spoof = spoof_head.into_bytes();
    spoof.extend_from_slice(body);
    let response = exchange(proxy, &spoof).await;
    assert_fixed_error(&response, 403, "Forbidden", "blocked by REJECT rule");
    assert_eq!(origin.hits.load(Ordering::SeqCst), 0);
    assert!(origin.seen.lock().expect("origin log").is_empty());
    let stats = wait_stats(&engine, "spoofed POST rejected", |s| s.legacy.rejected == 1).await;
    assert_eq!((stats.legacy.direct, stats.legacy.proxied), (0, 0));

    for method in ["get", "Delete"] {
        let wire = format!(
            "{method} http://{}/unsupported HTTP/1.1\r\nHost: ignored.invalid\r\n\r\n",
            origin.addr
        );
        let response = exchange(proxy, wire.as_bytes()).await;
        assert_fixed_error(
            &response,
            501,
            "Not Implemented",
            "only CONNECT, plain GET/HEAD/OPTIONS and bounded POST/PUT/PATCH/DELETE are supported",
        );
        assert_eq!(origin.hits.load(Ordering::SeqCst), 0);
    }
    let stats = wait_stats(&engine, "unsupported methods kept out of routing", |s| {
        s.legacy.unsupported == 2
    })
    .await;
    assert_eq!(stats.legacy.rejected, 1);
    assert_eq!((stats.legacy.direct, stats.legacy.proxied), (0, 0));

    // Positive control with the same config: an actual uppercase GET is routed
    // DIRECT and is the only request to reach the synthetic origin.
    let get = format!(
        "GET http://{}/control HTTP/1.1\r\nHost: ignored.invalid\r\n\r\n",
        origin.addr
    );
    let response = exchange(proxy, get.as_bytes()).await;
    assert_eq!(response, response_for_echo(&[]));
    let stats = wait_stats(&engine, "GET control", |s| s.legacy.direct == 1).await;
    assert_eq!(stats.legacy.accepted, 4);
    assert_eq!(
        (
            stats.legacy.rejected,
            stats.legacy.failed,
            stats.legacy.unsupported
        ),
        (1, 0, 2)
    );
    assert!(stats.is_conserved());
    let seen = origin.seen.lock().expect("origin log").clone();
    assert_eq!(seen.len(), 1);
    assert!(seen[0].head.starts_with(b"GET /control HTTP/1.1\r\n"));
    assert_eq!(origin.hits.load(Ordering::SeqCst), 1);
    origin.handle.abort();
    stop(engine).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn options_forwards_bodyless_requests_by_verified_identity_and_keeps_exact_boundaries() {
    let origin = spawn_body_origin().await;
    let gateway = spawn_gateway().await;
    let extra = format!(
        "proxies:\n  - {{name: up, type: http, server: 127.0.0.1, port: {}}}\n{AUTH}\n",
        gateway.addr.port()
    );
    let rules = "  - AND,((HTTP-METHOD,OPTIONS),(IN-USER,alice)),DIRECT\n  - AND,((HTTP-METHOD,OPTIONS),(IN-USER,bob)),up\n  - HTTP-METHOD,OPTIONS,REJECT\n  - MATCH,REJECT\n";
    let (engine, proxy) = started(&source(&extra, rules)).await;
    let alice_token = BASE64.encode("alice:s3cret");
    let bob_token = BASE64.encode("bob:pa:ss:word");

    // Exact uppercase OPTIONS with a zero-length declaration is bodyless for
    // Alice's DIRECT rule. Neither an override header nor a fragment changes
    // the real method, path or host written to the origin.
    let alice_wire = format!(
        "OPTIONS http://{}/options?q=1#client-fragment HTTP/1.1\r\nHost: ignored.invalid\r\nProxy-Authorization: Basic {alice_token}\r\nX-Keep: visible\r\nX-HTTP-Method-Override: POST\r\nContent-Length: 0\r\n\r\n",
        origin.addr
    );
    let direct_response = exchange(proxy, alice_wire.as_bytes()).await;
    assert_eq!(direct_response, response_for_echo(&[]));
    let seen = origin.seen.lock().expect("origin log").clone();
    assert_eq!(seen.len(), 1);
    assert_eq!(origin.hits.load(Ordering::SeqCst), 1);
    assert!(seen[0].body.is_empty());
    assert!(
        seen[0]
            .head
            .starts_with(b"OPTIONS /options?q=1 HTTP/1.1\r\n"),
        "rewritten OPTIONS head: {}",
        String::from_utf8_lossy(&seen[0].head)
    );
    let head = String::from_utf8(seen[0].head.clone())
        .expect("ASCII rewritten head")
        .to_ascii_lowercase();
    assert!(!head.contains("proxy-authorization"));
    assert!(!head.contains("ignored.invalid") && !head.contains("client-fragment"));
    assert!(!head.contains("alice") && !head.contains("s3cret"));
    assert!(!head.contains(&alice_token.to_ascii_lowercase()));
    assert!(head.contains("x-keep: visible\r\n"));
    assert!(head.contains("x-http-method-override: post\r\n"));
    assert_eq!(head.matches("content-length:").count(), 1);
    assert!(head.contains("content-length: 0\r\n"));
    assert!(head.contains("connection: close\r\n"));

    // Bob's verified identity selects the named HTTP upstream. No
    // Content-Length is needed for this separate bodyless request, and neither
    // inbound username nor credential is forwarded on the rewritten request.
    let bob_wire = format!(
        "OPTIONS http://{}/named-options?q=2 HTTP/1.1\r\nHost: ignored.invalid\r\nProxy-Authorization: bAsIc   {bob_token}\r\nX-HTTP-Method-Override: GET\r\n\r\n",
        origin.addr
    );
    let named_response = exchange(proxy, bob_wire.as_bytes()).await;
    assert_eq!(named_response, response_for_echo(&[]));
    let connects = gateway.connects.lock().expect("connect log").clone();
    assert_eq!(connects.len(), 1);
    assert!(connects[0].starts_with(format!("CONNECT {} HTTP/1.1\r\n", origin.addr).as_bytes()));
    let forwarded = gateway.forwarded.lock().expect("forward log").clone();
    assert_eq!(forwarded.len(), 1);
    assert_eq!(forwarded[0].body, b"");
    assert!(
        forwarded[0]
            .head
            .starts_with(b"OPTIONS /named-options?q=2 HTTP/1.1\r\n"),
        "forwarded OPTIONS head: {}",
        String::from_utf8_lossy(&forwarded[0].head)
    );
    let head = String::from_utf8(forwarded[0].head.clone())
        .expect("ASCII forwarded head")
        .to_ascii_lowercase();
    assert!(!head.contains("proxy-authorization") && !head.contains("ignored.invalid"));
    assert!(!head.contains("alice") && !head.contains("s3cret"));
    assert!(!head.contains("bob") && !head.contains("pa:ss:word"));
    assert!(!head.contains(&alice_token.to_ascii_lowercase()));
    assert!(!head.contains(&bob_token.to_ascii_lowercase()));
    assert_eq!(head.matches("content-length:").count(), 0);
    assert!(head.contains("connection: close\r\n"));
    // The named request reached only the upstream, not the separate origin.
    assert_eq!(origin.hits.load(Ordering::SeqCst), 1);
    assert_eq!(origin.seen.lock().expect("origin log").len(), 1);

    // Authentication precedes method routing; a missing or wrong Basic header
    // stays 407 for an otherwise valid OPTIONS wire request.
    let wrong = BASE64.encode("alice:wrong");
    for auth in [
        String::new(),
        format!("Proxy-Authorization: Basic {wrong}\r\n"),
    ] {
        let wire = format!(
            "OPTIONS http://{}/unauthorized HTTP/1.1\r\nHost: ignored.invalid\r\n{auth}\r\n",
            origin.addr
        );
        let response = exchange(proxy, wire.as_bytes()).await;
        assert_fixed_error(
            &response,
            407,
            "Proxy Authentication Required",
            "proxy authentication required",
        );
    }
    // A real GET cannot borrow Alice's OPTIONS DIRECT route via an override.
    let spoof = format!(
        "GET http://{}/spoof HTTP/1.1\r\nHost: ignored.invalid\r\nProxy-Authorization: Basic {alice_token}\r\nX-HTTP-Method-Override: OPTIONS\r\n\r\n",
        origin.addr
    );
    let response = exchange(proxy, spoof.as_bytes()).await;
    assert_fixed_error(&response, 403, "Forbidden", "blocked by REJECT rule");

    // Exact case is mandatory on the wire. Lowercase/mixed-case variants never
    // acquire the OPTIONS fact or reach either target.
    for method in ["options", "Options"] {
        let wire = format!(
            "OPTIONS http://{}/unsupported HTTP/1.1\r\nHost: ignored.invalid\r\nProxy-Authorization: Basic {alice_token}\r\n\r\n",
            origin.addr
        );
        let wire = wire.replacen("OPTIONS http", &format!("{method} http"), 1);
        let response = exchange(proxy, wire.as_bytes()).await;
        assert_fixed_error(
            &response,
            501,
            "Not Implemented",
            "only CONNECT, plain GET/HEAD/OPTIONS and bounded POST/PUT/PATCH/DELETE are supported",
        );
    }
    // OPTIONS uses the bodyless path only. Declared or chunked content is not
    // buffered, forwarded or turned into a framed write request.
    for framing in ["Content-Length: 1\r\n", "Transfer-Encoding: chunked\r\n"] {
        let wire = format!(
            "OPTIONS http://{}/must-not-send-body HTTP/1.1\r\nHost: ignored.invalid\r\nProxy-Authorization: Basic {alice_token}\r\n{framing}\r\n",
            origin.addr
        );
        let response = exchange(proxy, wire.as_bytes()).await;
        assert_fixed_error(
            &response,
            501,
            "Not Implemented",
            "request bodies are not supported on plain HTTP forwarding",
        );
    }
    let trailing = format!(
        "OPTIONS http://{}/extra HTTP/1.1\r\nHost: ignored.invalid\r\nProxy-Authorization: Basic {alice_token}\r\nContent-Length: 0\r\n\r\nx",
        origin.addr
    );
    let response = exchange(proxy, trailing.as_bytes()).await;
    assert_fixed_error(
        &response,
        400,
        "Bad Request",
        "unexpected request bytes after header",
    );

    let stats = wait_stats(&engine, "OPTIONS evidence and boundaries", |snapshot| {
        snapshot.legacy.direct == 1
            && snapshot.legacy.proxied == 1
            && snapshot.legacy.rejected == 1
            && snapshot.legacy.failed == 3
            && snapshot.legacy.unsupported == 4
    })
    .await;
    assert_eq!(stats.legacy.accepted, 10);
    assert_eq!(stats.legacy.active, 0);
    assert_eq!(
        stats.legacy.bytes_up,
        (seen[0].head.len() + forwarded[0].head.len()) as u64
    );
    assert_eq!(
        stats.legacy.bytes_down,
        (direct_response.len() + named_response.len()) as u64
    );
    gateway.handle.abort();
    origin.handle.abort();
    stop(engine).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn put_and_patch_forward_bounded_opaque_bodies_through_direct_route_with_exact_accounting() {
    let origin = spawn_body_origin().await;
    let (engine, proxy) = started(&source(AUTH, "  - MATCH,DIRECT\n")).await;
    let token = BASE64.encode("alice:s3cret");
    let maximum_put: Vec<u8> = (0..65536)
        .map(|index| ((index * 13 + 7) % 251) as u8)
        .collect();
    let maximum_patch: Vec<u8> = (0..65536)
        .map(|index| ((index * 17 + 11) % 253) as u8)
        .collect();
    let opaque_patch = b"PATCH /inside-body HTTP/1.1\r\nHost: must-not-parse.invalid\r\nContent-Length: 99\r\n\r\nnot-a-second-request\r\nGET /more HTTP/1.1\r\n\r\n".to_vec();
    let wire = |method: &str,
                path: &str,
                override_header: &str,
                declared: &str,
                body: &[u8]|
     -> Vec<u8> {
        let mut request = format!(
            "{method} http://{}{path} HTTP/1.1\r\nHost: ignored.invalid\r\nProxy-Authorization: bAsIc   {token}\r\nX-Keep: visible\r\nX-HTTP-Method-Override: {override_header}\r\nContent-Length: {declared}\r\n\r\n",
            origin.addr
        )
        .into_bytes();
        request.extend_from_slice(body);
        request
    };

    let put_maximum = exchange(
        proxy,
        &wire(
            "PUT",
            "/put?q=upload#client-fragment",
            "GET",
            "065536",
            &maximum_put,
        ),
    )
    .await;
    assert_eq!(put_maximum, response_for_echo(&maximum_put));
    let patch_maximum = exchange(
        proxy,
        &wire("PATCH", "/patch", "POST", "065536", &maximum_patch),
    )
    .await;
    assert_eq!(patch_maximum, response_for_echo(&maximum_patch));
    let put_empty = exchange(proxy, &wire("PUT", "/empty", "PATCH", "000", &[])).await;
    assert_eq!(put_empty, response_for_echo(&[]));
    let declared_patch = opaque_patch.len().to_string();
    let patch_opaque = exchange(
        proxy,
        &wire("PATCH", "/opaque", "PUT", &declared_patch, &opaque_patch),
    )
    .await;
    assert_eq!(patch_opaque, response_for_echo(&opaque_patch));

    let seen = origin.seen.lock().expect("origin log").clone();
    let expected = [
        ("PUT", "/put?q=upload", maximum_put.as_slice()),
        ("PATCH", "/patch", maximum_patch.as_slice()),
        ("PUT", "/empty", [].as_slice()),
        ("PATCH", "/opaque", opaque_patch.as_slice()),
    ];
    assert_eq!(seen.len(), expected.len());
    for (index, (method, path, body)) in expected.into_iter().enumerate() {
        assert_eq!(seen[index].body, body, "body {index}");
        assert!(
            seen[index]
                .head
                .starts_with(format!("{method} {path} HTTP/1.1\r\n").as_bytes()),
            "rewritten request line {index}: {}",
            String::from_utf8_lossy(&seen[index].head)
        );
        let head = String::from_utf8(seen[index].head.clone())
            .expect("ASCII rewritten head")
            .to_ascii_lowercase();
        assert!(!head.contains("proxy-authorization"));
        assert!(!head.contains("ignored.invalid") && !head.contains("client-fragment"));
        assert!(!head.contains("alice") && !head.contains("s3cret"));
        assert!(!head.contains(&token.to_ascii_lowercase()));
        assert_eq!(
            head.matches("content-length:").count(),
            1,
            "one framing header {index}"
        );
        assert!(head.contains(&format!("content-length: {}", body.len())));
        assert!(head.contains("connection: close\r\n"));
    }
    let stats = wait_stats(&engine, "four bounded direct writes", |snapshot| {
        snapshot.legacy.direct == 4
    })
    .await;
    assert_eq!(stats.legacy.accepted, 4);
    assert_eq!(
        (
            stats.legacy.proxied,
            stats.legacy.failed,
            stats.legacy.unsupported,
            stats.legacy.rejected
        ),
        (0, 0, 0, 0)
    );
    let responses = [put_maximum, patch_maximum, put_empty, patch_opaque];
    assert_eq!(
        stats.legacy.bytes_up,
        seen.iter()
            .map(|request| (request.head.len() + request.body.len()) as u64)
            .sum::<u64>()
    );
    assert_eq!(
        stats.legacy.bytes_down,
        responses
            .iter()
            .map(|response| response.len() as u64)
            .sum::<u64>()
    );
    assert_eq!(origin.hits.load(Ordering::SeqCst), 4);
    origin.handle.abort();
    stop(engine).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn named_put_and_patch_use_authenticated_upstream_without_leaking_inbound_credentials() {
    let gateway = spawn_gateway().await;
    let extra = format!(
        "proxies:\n  - {{name: up, type: http, server: 127.0.0.1, port: {}, username: upstream-user, password: upstream-secret}}\n{AUTH}\n",
        gateway.addr.port()
    );
    let rules = "  - HTTP-METHOD,PUT,up\n  - HTTP-METHOD,PATCH,up\n  - MATCH,REJECT\n";
    let (engine, proxy) = started(&source(&extra, rules)).await;
    let inbound_token = BASE64.encode("alice:s3cret");
    let upstream_token = BASE64.encode("upstream-user:upstream-secret");
    let put_body: Vec<u8> = (0..700).map(|index| (index % 239) as u8).collect();
    let patch_body = b"PATCH /inside-body HTTP/1.1\r\nHost: must-not-parse.invalid\r\nContent-Length: 999\r\n\r\nnot-a-second-request\r\n".to_vec();
    let mut put_wire = format!(
        "PUT http://submit.named.invalid/upload?q=safe HTTP/1.1\r\nHost: ignored.invalid\r\nProxy-Authorization: Basic {inbound_token}\r\nX-Keep: visible\r\nContent-Length: {}\r\n\r\n",
        put_body.len()
    )
    .into_bytes();
    put_wire.extend_from_slice(&put_body);
    let response = exchange(proxy, &put_wire).await;
    assert_eq!(response, response_for_echo(&put_body));
    let patch_inbound_token = basic("bob", "pa:ss:word");
    let mut patch_wire = format!(
        "PATCH http://submit.named.invalid/patch.named HTTP/1.1\r\nHost: ignored.invalid\r\nProxy-Authorization: {patch_inbound_token}\r\nX-Original-Method: GET\r\nContent-Length: {}\r\n\r\n",
        patch_body.len()
    )
    .into_bytes();
    patch_wire.extend_from_slice(&patch_body);
    let response = exchange(proxy, &patch_wire).await;
    assert_eq!(response, response_for_echo(&patch_body));

    let connects = gateway.connects.lock().expect("connect log").clone();
    assert_eq!(connects.len(), 2);
    for connect in &connects {
        let text = String::from_utf8(connect.clone()).expect("ASCII CONNECT");
        assert!(
            text.starts_with("CONNECT submit.named.invalid:80 HTTP/1.1\r\n"),
            "{text:?}"
        );
        assert!(text.contains(&format!("Proxy-Authorization: Basic {upstream_token}\r\n")));
        let lower = text.to_ascii_lowercase();
        assert!(!lower.contains("s3cret") && !lower.contains(&inbound_token.to_ascii_lowercase()));
        assert!(
            !lower.contains("alice") && !lower.contains("bob") && !lower.contains("pa:ss:word")
        );
    }
    let forwarded = gateway.forwarded.lock().expect("forward log").clone();
    assert_eq!(forwarded.len(), 2);
    let expected = [
        ("PUT /upload?q=safe HTTP/1.1\r\n", put_body.as_slice()),
        ("PATCH /patch.named HTTP/1.1\r\n", patch_body.as_slice()),
    ];
    for (index, (request_line, body)) in expected.into_iter().enumerate() {
        assert_eq!(forwarded[index].body, body, "forwarded body {index}");
        assert!(
            forwarded[index].head.starts_with(request_line.as_bytes()),
            "forwarded head {index}: {}",
            String::from_utf8_lossy(&forwarded[index].head)
        );
        let lower = String::from_utf8(forwarded[index].head.clone())
            .expect("ASCII forwarded head")
            .to_ascii_lowercase();
        assert_eq!(lower.matches("content-length:").count(), 1);
        assert!(lower.contains(&format!("content-length: {}", body.len())));
        assert!(lower.contains("connection: close\r\n"));
        assert!(!lower.contains("transfer-encoding"));
        assert!(!lower.contains("proxy-authorization"));
        assert!(!lower.contains("ignored.invalid"));
        assert!(!lower.contains("alice") && !lower.contains("s3cret"));
        assert!(!lower.contains("bob") && !lower.contains("pa:ss:word"));
        assert!(!lower.contains(&inbound_token.to_ascii_lowercase()));
        assert!(!lower.contains(&upstream_token.to_ascii_lowercase()));
        assert!(!lower.contains("upstream-secret"));
    }
    let stats = wait_stats(&engine, "named bounded PUT and PATCH", |snapshot| {
        snapshot.legacy.proxied == 2
    })
    .await;
    assert_eq!(stats.legacy.accepted, 2);
    assert_eq!(
        (
            stats.legacy.direct,
            stats.legacy.failed,
            stats.legacy.unsupported,
            stats.legacy.rejected
        ),
        (0, 0, 0, 0)
    );
    let forwarded_bytes: u64 = forwarded
        .iter()
        .map(|request| (request.head.len() + request.body.len()) as u64)
        .sum();
    let responses = [response_for_echo(&put_body), response_for_echo(&patch_body)];
    let response_bytes: u64 = responses.iter().map(|response| response.len() as u64).sum();
    assert_eq!(stats.legacy.bytes_up, forwarded_bytes);
    assert_eq!(stats.legacy.bytes_down, response_bytes);
    let node = &stats.by_node["up"];
    assert_eq!(
        (node.sessions, node.succeeded, node.failed, node.cancelled),
        (2, 2, 0, 0)
    );
    assert_eq!(
        (node.bytes_up, node.bytes_down),
        (forwarded_bytes, response_bytes)
    );
    assert_eq!(
        (
            stats.by_protocol["http"].succeeded,
            stats.by_protocol["http"].bytes_up
        ),
        (2, forwarded_bytes)
    );
    gateway.handle.abort();
    stop(engine).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn malformed_or_unbounded_write_methods_are_rejected_with_method_specific_diagnostics_before_dial(
) {
    let origin = spawn_body_origin().await;
    let (engine, proxy) = started(&source(AUTH, "  - MATCH,DIRECT\n")).await;
    let token = BASE64.encode("alice:s3cret");
    let authorized = format!("Proxy-Authorization: Basic {token}\r\n");
    let wrong = format!(
        "Proxy-Authorization: Basic {}\r\n",
        BASE64.encode("alice:wrong")
    );
    let write = |method: &str, auth: &str, extra: &str, body: &[u8]| -> Vec<u8> {
        let mut wire = format!(
            "{method} http://{}/bounded HTTP/1.1\r\nHost: ignored.invalid\r\n{auth}{extra}\r\n",
            origin.addr
        )
        .into_bytes();
        wire.extend_from_slice(body);
        wire
    };
    let mut failed = 0u64;
    let mut unsupported = 0u64;
    for method in ["PUT", "PATCH", "DELETE"] {
        let required = format!("plain HTTP {method} requires exactly one Content-Length");
        let too_large = format!("plain HTTP {method} body exceeds the 65536-byte limit");

        // Authentication is checked before body bytes or a method-specific
        // rejection can influence the response or reach any origin.
        for auth in ["", wrong.as_str()] {
            let response =
                exchange(proxy, &write(method, auth, "Content-Length: 3\r\n", b"abc")).await;
            assert_fixed_error(
                &response,
                407,
                "Proxy Authentication Required",
                "proxy authentication required",
            );
            let text = String::from_utf8_lossy(&response).to_ascii_lowercase();
            assert!(!text.contains("s3cret") && !text.contains("alice"));
            failed += 1;
        }

        let response = exchange(proxy, &write(method, &authorized, "", b"abc")).await;
        assert_fixed_error(&response, 411, "Length Required", &required);
        failed += 1;
        for malformed in [
            "Content-Length: \r\n",
            "Content-Length: +3\r\n",
            "Content-Length: 3x\r\n",
            "Content-Length: 3\r\nContent-Length: 3\r\n",
        ] {
            let response = exchange(proxy, &write(method, &authorized, malformed, b"abc")).await;
            assert_fixed_error(
                &response,
                400,
                "Bad Request",
                "malformed HTTP proxy request",
            );
            failed += 1;
        }
        let response = exchange(
            proxy,
            &write(
                method,
                &authorized,
                "Transfer-Encoding: chunked\r\n",
                b"3\r\nabc\r\n0\r\n\r\n",
            ),
        )
        .await;
        assert_fixed_error(
            &response,
            501,
            "Not Implemented",
            "transfer-encoding is not supported on plain HTTP forwarding",
        );
        unsupported += 1;
        let response = exchange(
            proxy,
            &write(
                method,
                &authorized,
                "Content-Length: 3\r\nExpect: 100-continue\r\n",
                b"abc",
            ),
        )
        .await;
        assert_fixed_error(
            &response,
            417,
            "Expectation Failed",
            "Expect is not supported on plain HTTP forwarding",
        );
        failed += 1;
        for overflow in ["65537", "184467440737095516160"] {
            let declared = format!("Content-Length: {overflow}\r\n");
            let response = exchange(proxy, &write(method, &authorized, &declared, b"")).await;
            assert_fixed_error(&response, 413, "Payload Too Large", &too_large);
            failed += 1;
        }
        let response = exchange(
            proxy,
            &write(method, &authorized, "Content-Length: 3\r\n", b"abcd"),
        )
        .await;
        assert_fixed_error(
            &response,
            400,
            "Bad Request",
            "unexpected request bytes after body",
        );
        failed += 1;

        let mut truncated = timeout(IO, TcpStream::connect(proxy))
            .await
            .expect("connect timeout")
            .expect("connect failed");
        timeout(
            IO,
            truncated.write_all(&write(method, &authorized, "Content-Length: 5\r\n", b"ab")),
        )
        .await
        .expect("write timeout")
        .expect("write failed");
        timeout(IO, truncated.shutdown())
            .await
            .expect("shutdown timeout")
            .expect("shutdown failed");
        let mut response = Vec::new();
        timeout(IO, truncated.read_to_end(&mut response))
            .await
            .expect("response timeout")
            .expect("response read");
        assert_fixed_error(
            &response,
            400,
            "Bad Request",
            "incomplete HTTP request body",
        );
        failed += 1;
    }

    let stats = wait_stats(&engine, "rejected write-method boundaries", |snapshot| {
        snapshot.legacy.failed == failed && snapshot.legacy.unsupported == unsupported
    })
    .await;
    assert_eq!(stats.legacy.accepted, failed + unsupported);
    assert_eq!(
        (
            stats.legacy.direct,
            stats.legacy.proxied,
            stats.legacy.rejected
        ),
        (0, 0, 0)
    );
    assert_eq!((stats.legacy.bytes_up, stats.legacy.bytes_down), (0, 0));
    assert_eq!(origin.hits.load(Ordering::SeqCst), 0);
    assert!(origin.seen.lock().expect("origin log").is_empty());
    origin.handle.abort();
    stop(engine).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn put_and_patch_rules_use_real_method_and_identity_not_override_headers_or_wire_case() {
    let origin = spawn_body_origin().await;
    let rules = "  - HTTP-METHOD,PUT,DIRECT\n  - AND,((HTTP-METHOD,PATCH),(IN-USER,alice)),DIRECT\n  - HTTP-METHOD,PATCH,REJECT\n  - HTTP-METHOD,GET,REJECT\n  - MATCH,REJECT\n";
    let (engine, proxy) = started(&source(AUTH, rules)).await;
    let alice = BASE64.encode("alice:s3cret");
    let bob = BASE64.encode("bob:pa:ss:word");
    let write = |method: &str, token: &str, override_header: &str, body: &[u8]| -> Vec<u8> {
        let mut wire = format!(
            "{method} http://{}/method-spoof HTTP/1.1\r\nHost: ignored.invalid\r\nProxy-Authorization: Basic {token}\r\nX-HTTP-Method-Override: {override_header}\r\nContent-Length: {}\r\n\r\n",
            origin.addr, body.len()
        ).into_bytes();
        wire.extend_from_slice(body);
        wire
    };
    // Alice's real PATCH satisfies both conjuncts even with a GET override
    // header that would otherwise hit the explicit GET REJECT rule.
    let patch_body = b"alice-patch-remains-opaque";
    let expected_patch = response_for_echo(patch_body);
    let response = exchange(proxy, &write("PATCH", &alice, "GET", patch_body)).await;
    assert_eq!(response, expected_patch);
    // PUT is DIRECT for Bob without any IN-USER condition.
    let put_body = b"bob-put-remains-opaque";
    let expected_put = response_for_echo(put_body);
    let response = exchange(proxy, &write("PUT", &bob, "GET", put_body)).await;
    assert_eq!(response, expected_put);
    // Bob's PATCH stays rejected despite a PUT override and a body.
    let response = exchange(
        proxy,
        &write("PATCH", &bob, "PUT", b"bob-patch-must-not-land"),
    )
    .await;
    assert_fixed_error(&response, 403, "Forbidden", "blocked by REJECT rule");
    for method in ["put", "Put", "patch", "Patch"] {
        let response = exchange(proxy, &write(method, &alice, "GET", b"")).await;
        assert_fixed_error(
            &response,
            501,
            "Not Implemented",
            "only CONNECT, plain GET/HEAD/OPTIONS and bounded POST/PUT/PATCH/DELETE are supported",
        );
    }
    let stats = wait_stats(&engine, "PUT/PATCH rule identity and casing", |snapshot| {
        snapshot.legacy.direct == 2
            && snapshot.legacy.rejected == 1
            && snapshot.legacy.unsupported == 4
    })
    .await;
    assert_eq!(
        (
            stats.legacy.accepted,
            stats.legacy.proxied,
            stats.legacy.failed
        ),
        (7, 0, 0)
    );
    let seen = origin.seen.lock().expect("origin log").clone();
    assert_eq!(seen.len(), 2);
    assert!(seen[0]
        .head
        .starts_with(b"PATCH /method-spoof HTTP/1.1\r\n"));
    assert_eq!(seen[0].body, patch_body);
    assert!(seen[1].head.starts_with(b"PUT /method-spoof HTTP/1.1\r\n"));
    assert_eq!(seen[1].body, put_body);
    assert_eq!(origin.hits.load(Ordering::SeqCst), 2);
    assert_eq!(
        stats.legacy.bytes_up,
        seen.iter()
            .map(|request| (request.head.len() + request.body.len()) as u64)
            .sum::<u64>()
    );
    assert_eq!(
        stats.legacy.bytes_down,
        (expected_patch.len() + expected_put.len()) as u64
    );
    origin.handle.abort();
    stop(engine).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn delete_forwards_bounded_opaque_bodies_directly_and_through_authenticated_upstream_with_exact_rules_and_accounting(
) {
    let origin = spawn_body_origin().await;
    let gateway = spawn_gateway().await;
    let extra = format!(
        "proxies:\n  - {{name: up, type: http, server: 127.0.0.1, port: {}, username: upstream-user, password: upstream-secret}}\n{AUTH}\n",
        gateway.addr.port()
    );
    // The first two rules need both the real outer method and the verified
    // inbound username. DELETE without either match is rejected, not guessed.
    let rules = "  - AND,((HTTP-METHOD,DELETE),(IN-USER,alice)),DIRECT\n  - AND,((HTTP-METHOD,DELETE),(IN-USER,bob)),up\n  - HTTP-METHOD,DELETE,REJECT\n  - HTTP-METHOD,GET,REJECT\n  - MATCH,REJECT\n";
    let (engine, proxy) = started(&source(&extra, rules)).await;
    let alice_token = BASE64.encode("alice:s3cret");
    let bob_token = BASE64.encode("bob:pa:ss:word");
    let upstream_token = BASE64.encode("upstream-user:upstream-secret");
    let maximum_delete: Vec<u8> = (0..65536)
        .map(|index| ((index * 19 + 5) % 251) as u8)
        .collect();
    let opaque_delete = b"DELETE /inside-body HTTP/1.1\r\nHost: must-not-parse.invalid\r\nContent-Length: 77\r\n\r\nnot-a-second-request\r\nPOST /more HTTP/1.1\r\n\r\n".to_vec();

    let unauthorized = format!(
        "DELETE http://{}/unauthorized HTTP/1.1\r\nHost: ignored.invalid\r\nContent-Length: 3\r\n\r\nabc",
        origin.addr
    );
    let response = exchange(proxy, unauthorized.as_bytes()).await;
    assert_fixed_error(
        &response,
        407,
        "Proxy Authentication Required",
        "proxy authentication required",
    );

    // Case variants and methods outside the eight-value vocabulary are never
    // inferred as DELETE and never reach target validation or routing.
    for method in ["delete", "Delete", "TRACE"] {
        let wire = format!(
            "{method} http://{}/unsupported HTTP/1.1\r\nHost: ignored.invalid\r\nProxy-Authorization: Basic {bob_token}\r\nContent-Length: 3\r\n\r\nabc",
            origin.addr
        );
        let response = exchange(proxy, wire.as_bytes()).await;
        assert_fixed_error(
            &response,
            501,
            "Not Implemented",
            "only CONNECT, plain GET/HEAD/OPTIONS and bounded POST/PUT/PATCH/DELETE are supported",
        );
        assert!(!String::from_utf8_lossy(&response).contains(&bob_token));
    }
    // Exact OPTIONS is a different known fact and cannot borrow DELETE's
    // rules. Its unframed form has no body, so Content-Length: 3 is rejected
    // with the bodyless diagnostic before target validation or dialing.
    let options_with_body = format!(
        "OPTIONS http://{}/not-delete HTTP/1.1\r\nHost: ignored.invalid\r\nProxy-Authorization: Basic {bob_token}\r\nContent-Length: 3\r\n\r\nabc",
        origin.addr
    );
    let response = exchange(proxy, options_with_body.as_bytes()).await;
    let bodyless = "request bodies are not supported on plain HTTP forwarding";
    assert_fixed_error(&response, 501, "Not Implemented", bodyless);
    assert!(!String::from_utf8_lossy(&response).contains(&bob_token));
    assert_eq!(origin.hits.load(Ordering::SeqCst), 0);

    // An override header on a real GET cannot borrow the DELETE route.
    let spoof = format!(
        "GET http://submit.named.invalid/method-spoof HTTP/1.1\r\nHost: ignored.invalid\r\nProxy-Authorization: Basic {bob_token}\r\nX-HTTP-Method-Override: DELETE\r\n\r\n"
    );
    let response = exchange(proxy, spoof.as_bytes()).await;
    assert_fixed_error(&response, 403, "Forbidden", "blocked by REJECT rule");

    // The verified alice identity selects DIRECT. The declared length has
    // leading zeros and equals the inclusive 65536-byte maximum; opaque binary
    // bytes and a misleading override header do not affect routing.
    let mut direct_wire = format!(
        "DELETE http://{}/delete?q=purge#client-fragment HTTP/1.1\r\nHost: ignored.invalid\r\nProxy-Authorization: bAsIc   {alice_token}\r\nX-Keep: visible\r\nX-HTTP-Method-Override: GET\r\nContent-Length: 065536\r\n\r\n",
        origin.addr
    )
    .into_bytes();
    direct_wire.extend_from_slice(&maximum_delete);
    let direct_response = exchange(proxy, &direct_wire).await;
    assert_eq!(direct_response, response_for_echo(&maximum_delete));

    // Zero bytes is the other inclusive boundary and needs no synthetic body.
    let empty_wire = format!(
        "DELETE http://{}/empty HTTP/1.1\r\nHost: ignored.invalid\r\nProxy-Authorization: Basic {alice_token}\r\nX-HTTP-Method-Override: POST\r\nContent-Length: 000\r\n\r\n",
        origin.addr
    );
    let empty_response = exchange(proxy, empty_wire.as_bytes()).await;
    assert_eq!(empty_response, response_for_echo(&[]));

    // Bob's verified identity selects the named HTTP upstream. The opaque body
    // embeds a second request as data and is forwarded once, without parsing it.
    let named_wire = format!(
        "DELETE http://submit.named.invalid/purge.named?q=safe HTTP/1.1\r\nHost: ignored.invalid\r\nProxy-Authorization: Basic {bob_token}\r\nX-Original-Method: GET\r\nContent-Length: {}\r\n\r\n", opaque_delete.len()
    );
    let mut named_wire = named_wire.into_bytes();
    named_wire.extend_from_slice(&opaque_delete);
    let named_response = exchange(proxy, &named_wire).await;
    assert_eq!(named_response, response_for_echo(&opaque_delete));

    let seen = origin.seen.lock().expect("origin log").clone();
    let expected = [
        ("/delete?q=purge", maximum_delete.as_slice()),
        ("/empty", [].as_slice()),
    ];
    assert_eq!(seen.len(), expected.len());
    for (index, (path, body)) in expected.into_iter().enumerate() {
        assert_eq!(seen[index].body, body, "direct body {index}");
        assert!(
            seen[index]
                .head
                .starts_with(format!("DELETE {path} HTTP/1.1\r\n").as_bytes()),
            "rewritten DELETE head {index}: {}",
            String::from_utf8_lossy(&seen[index].head)
        );
        let head = String::from_utf8(seen[index].head.clone())
            .expect("ASCII rewritten head")
            .to_ascii_lowercase();
        assert!(!head.contains("proxy-authorization"));
        assert!(!head.contains("ignored.invalid") && !head.contains("client-fragment"));
        assert!(!head.contains("alice") && !head.contains("s3cret"));
        assert!(!head.contains(&alice_token.to_ascii_lowercase()));
        assert_eq!(head.matches("content-length:").count(), 1);
        assert!(head.contains(&format!("content-length: {}", body.len())));
        assert!(head.contains("connection: close\r\n"));
    }

    let connects = gateway.connects.lock().expect("connect log").clone();
    assert_eq!(connects.len(), 1);
    let connect =
        String::from_utf8(connects[0].clone()).expect("ASCII CONNECT through named upstream");
    assert!(connect.starts_with("CONNECT submit.named.invalid:80 HTTP/1.1\r\n"));
    assert!(connect.contains(&format!("Proxy-Authorization: Basic {upstream_token}\r\n")));
    let lower = connect.to_ascii_lowercase();
    assert!(!lower.contains("alice") && !lower.contains("s3cret"));
    assert!(!lower.contains("bob") && !lower.contains("pa:ss:word"));
    assert!(!lower.contains(&alice_token.to_ascii_lowercase()));
    assert!(!lower.contains(&bob_token.to_ascii_lowercase()));

    let forwarded = gateway.forwarded.lock().expect("forward log").clone();
    assert_eq!(forwarded.len(), 1);
    assert_eq!(forwarded[0].body, opaque_delete);
    assert!(
        forwarded[0]
            .head
            .starts_with(b"DELETE /purge.named?q=safe HTTP/1.1\r\n"),
        "forwarded DELETE head: {}",
        String::from_utf8_lossy(&forwarded[0].head)
    );
    let head = String::from_utf8(forwarded[0].head.clone())
        .expect("ASCII forwarded head")
        .to_ascii_lowercase();
    assert_eq!(head.matches("content-length:").count(), 1);
    assert!(head.contains(&format!("content-length: {}", opaque_delete.len())));
    assert!(head.contains("connection: close\r\n"));
    assert!(!head.contains("transfer-encoding"));
    assert!(!head.contains("proxy-authorization"));
    assert!(!head.contains("ignored.invalid"));
    assert!(!head.contains("alice") && !head.contains("s3cret"));
    assert!(!head.contains("bob") && !head.contains("pa:ss:word"));
    assert!(!head.contains(&alice_token.to_ascii_lowercase()));
    assert!(!head.contains(&bob_token.to_ascii_lowercase()));
    assert!(!head.contains(&upstream_token.to_ascii_lowercase()));
    assert!(!head.contains("upstream-secret"));

    let stats = wait_stats(&engine, "DELETE rules and forwarding", |snapshot| {
        snapshot.legacy.direct == 2
            && snapshot.legacy.proxied == 1
            && snapshot.legacy.rejected == 1
            && snapshot.legacy.failed == 1
            && snapshot.legacy.unsupported == 4
    })
    .await;
    assert_eq!(stats.legacy.accepted, 9);
    let origin_bytes: u64 = seen
        .iter()
        .map(|request| (request.head.len() + request.body.len()) as u64)
        .sum();
    let forwarded_bytes: u64 = forwarded
        .iter()
        .map(|request| (request.head.len() + request.body.len()) as u64)
        .sum();
    let response_bytes =
        (direct_response.len() + empty_response.len() + named_response.len()) as u64;
    assert_eq!(stats.legacy.bytes_up, origin_bytes + forwarded_bytes);
    assert_eq!(stats.legacy.bytes_down, response_bytes);
    let node = &stats.by_node["up"];
    assert_eq!(
        (node.sessions, node.succeeded, node.failed, node.cancelled),
        (1, 1, 0, 0)
    );
    assert_eq!(
        (node.bytes_up, node.bytes_down),
        (forwarded_bytes, named_response.len() as u64)
    );
    assert_eq!(
        (
            stats.by_protocol["http"].succeeded,
            stats.by_protocol["http"].bytes_up
        ),
        (1, forwarded_bytes)
    );
    assert_eq!(origin.hits.load(Ordering::SeqCst), 2);
    origin.handle.abort();
    gateway.handle.abort();
    stop(engine).await;
}
