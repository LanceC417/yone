use std::net::{Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::{timeout, Instant};

use yone_core::{parse_config, Action, Config};
use yone_runtime::{
    Engine, ObservationSink, ObservationSnapshot, ObservedOutcome, ResourceSnapshot,
    RuntimeObservation, StatsSnapshot, TokioEnv,
};

// Real TokioEnv tests. Every client operation and every wait for a terminal counter is
// bounded; progress is observed with cooperative yields, never a fixed sleep.
const IO_TIMEOUT: Duration = Duration::from_secs(5);
const ZERO_STATS: StatsSnapshot = StatsSnapshot {
    accepted: 0,
    active: 0,
    direct: 0,
    rejected: 0,
    unsupported: 0,
    failed: 0,
    cancelled: 0,
    bytes_up: 0,
    bytes_down: 0,
    proxied: 0,
    named_failed: 0,
    handshake_bytes_up: 0,
    handshake_bytes_down: 0,
};

#[derive(Default)]
struct RecordingSink {
    events: Mutex<Vec<RuntimeObservation>>,
}

impl ObservationSink for RecordingSink {
    fn record(&self, observation: RuntimeObservation) {
        self.events
            .lock()
            .expect("recording sink mutex")
            .push(observation);
    }
}

fn rule_config(port: u16) -> Config {
    parse_config(&format!(
        "mode: rule\nmixed-port: {port}\nbind-address: 127.0.0.1\nrules:\n  - IP-CIDR6,::1/128,REJECT,no-resolve\n  - DOMAIN,blocked.invalid,REJECT\n  - DOMAIN,named.invalid,Remote\n  - MATCH,DIRECT\nproxies:\n  - {{name: Remote, type: ss, password: hidden}}\n"
    ))
    .expect("test configuration must parse")
}

fn local_addr(port: u16) -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], port))
}

async fn start_proxy(engine: &Engine) -> SocketAddr {
    let status = timeout(IO_TIMEOUT, engine.start())
        .await
        .expect("engine start timed out")
        .expect("engine start failed");
    assert_eq!(status.state, "running");
    status
        .mixed_address
        .expect("running engine must publish its mixed address")
        .parse::<SocketAddr>()
        .expect("mixed address must be a numeric socket address")
}

async fn wait_for<T>(what: &str, mut probe: impl FnMut() -> Option<T>) -> T {
    let deadline = Instant::now() + IO_TIMEOUT;
    loop {
        if let Some(value) = probe() {
            return value;
        }
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        tokio::task::yield_now().await;
    }
}

async fn wait_for_stats(
    engine: &Engine,
    what: &str,
    predicate: impl Fn(&StatsSnapshot) -> bool,
) -> StatsSnapshot {
    wait_for(what, || {
        let status = engine.status();
        predicate(&status.stats).then_some(status.stats)
    })
    .await
}

async fn connect_proxy(proxy: SocketAddr) -> TcpStream {
    timeout(IO_TIMEOUT, TcpStream::connect(proxy))
        .await
        .expect("proxy connect timed out")
        .expect("proxy connect failed")
}

async fn send_all(stream: &mut TcpStream, bytes: &[u8]) {
    timeout(IO_TIMEOUT, stream.write_all(bytes))
        .await
        .expect("write timed out")
        .expect("write failed");
}

async fn read_eof(stream: &mut TcpStream) -> Vec<u8> {
    let mut bytes = Vec::new();
    timeout(IO_TIMEOUT, stream.read_to_end(&mut bytes))
        .await
        .expect("read to EOF timed out")
        .expect("read to EOF failed");
    bytes
}

async fn read_array<const N: usize>(stream: &mut TcpStream) -> [u8; N] {
    let mut bytes = [0u8; N];
    timeout(IO_TIMEOUT, stream.read_exact(&mut bytes))
        .await
        .expect("read_exact timed out")
        .expect("stream closed before expected bytes arrived");
    bytes
}

async fn read_n(stream: &mut TcpStream, len: usize) -> Vec<u8> {
    let mut bytes = vec![0u8; len];
    timeout(IO_TIMEOUT, stream.read_exact(&mut bytes))
        .await
        .expect("read_exact timed out")
        .expect("stream closed before expected bytes arrived");
    bytes
}

async fn http_exchange(proxy: SocketAddr, request: &[u8]) -> Vec<u8> {
    let mut client = connect_proxy(proxy).await;
    send_all(&mut client, request).await;
    read_eof(&mut client).await
}

fn expected_http_error(status: u16, reason: &str, detail: &str) -> Vec<u8> {
    let body = format!("Yone: {detail}\n");
    format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

fn socks_reply(code: u8) -> [u8; 10] {
    [5, code, 0, 1, 0, 0, 0, 0, 0, 0]
}

fn greeting(methods: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(methods.len() + 2);
    out.push(0x05);
    out.push(u8::try_from(methods.len()).expect("method list fits in one byte"));
    out.extend_from_slice(methods);
    out
}

async fn greet_raw(proxy: SocketAddr, methods: &[u8]) -> TcpStream {
    let mut client = connect_proxy(proxy).await;
    send_all(&mut client, &greeting(methods)).await;
    client
}

async fn open_socks(proxy: SocketAddr, methods: &[u8]) -> TcpStream {
    let mut client = greet_raw(proxy, methods).await;
    let selected = read_array::<2>(&mut client).await;
    assert_eq!(
        selected,
        [0x05, 0x00],
        "expected no-auth selection for methods {methods:?}"
    );
    client
}

async fn expect_socks_reply(stream: &mut TcpStream, code: u8, what: &str) {
    let reply = read_array::<10>(stream).await;
    assert_eq!(
        reply,
        socks_reply(code),
        "{what}: unexpected SOCKS5 reply code"
    );
    // A full-size request whose command is refused can leave request bytes unread, so
    // the peer may close with RST after the complete reply. Either close is terminal,
    // but no further bytes may be delivered after the 10-byte reply.
    let mut tail = Vec::new();
    match timeout(IO_TIMEOUT, stream.read_to_end(&mut tail)).await {
        Ok(Ok(_)) => {}
        Ok(Err(error))
            if matches!(
                error.kind(),
                std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionAborted
            ) => {}
        Ok(Err(error)) => panic!("{what}: reading close after SOCKS5 reply failed: {error}"),
        Err(_) => panic!("{what}: timed out waiting for close after SOCKS5 reply"),
    }
    assert!(
        tail.is_empty(),
        "{what}: unexpected bytes after SOCKS5 reply: {tail:?}"
    );
}

#[tokio::test]
async fn http_connect_authority_and_malformed_head_are_rejected_without_dial() {
    let engine = Engine::new(rule_config(0));
    let proxy = start_proxy(&engine).await;

    let authority_error =
        expected_http_error(400, "Bad Request", "CONNECT target must be host:port");
    let authority_targets: &[&str] = &[
        "127.0.0.1",
        ":80",
        "127.0.0.1:0",
        "127.0.0.1:65536",
        "127.0.0.1:http",
        "::1:80",
        "[::1:80",
        "[::1]",
        "[127.0.0.1]:80",
        "[::1]:0",
        "[::1]extra:80",
        "user@127.0.0.1:80",
        "bad/host:80",
        "bad\x01host:80",
    ];
    let mut cases: Vec<(Vec<u8>, Vec<u8>, bool)> = authority_targets
        .iter()
        .map(|target| {
            (
                format!("CONNECT {target} HTTP/1.1\r\nHost: ignored\r\n\r\n").into_bytes(),
                authority_error.clone(),
                false,
            )
        })
        .collect();

    // A syntactically valid authority whose hostname cannot be routed.
    cases.push((
        b"CONNECT bad..host:80 HTTP/1.1\r\nHost: ignored\r\n\r\n".to_vec(),
        expected_http_error(400, "Bad Request", "invalid CONNECT destination"),
        false,
    ));
    // Bracketed IPv6 reaches policy and is refused there, before any socket is dialed.
    cases.push((
        b"CONNECT [::1]:443 HTTP/1.1\r\nHost: ignored\r\n\r\n".to_vec(),
        expected_http_error(403, "Forbidden", "blocked by REJECT rule"),
        true,
    ));

    let malformed = expected_http_error(400, "Bad Request", "malformed proxy request");
    for request in [
        &b"GET http://127.0.0.1/ HTTP/1.1\r\n: value\r\n\r\n"[..],
        &b"GET http://127.0.0.1/ HTTP/1.1\r\nBad Header: value\r\n\r\n"[..],
        &b"GET http://127.0.0.1/ HTTP/1.1\r\nBad\x01Header: value\r\n\r\n"[..],
        &b"GET http://127.0.0.1/ HTTP/1.1\r\nBroken-Header\r\n\r\n"[..],
        &[0xff, b'\r', b'\n', b'\r', b'\n'][..],
        &b"GET / HTTP/1.1 extra\r\nHost: 127.0.0.1\r\n\r\n"[..],
        &b"GET / HTTP/2.0\r\nHost: 127.0.0.1\r\n\r\n"[..],
        &b"GET\r\n\r\n"[..],
    ] {
        cases.push((request.to_vec(), malformed.clone(), false));
    }

    let (mut failed, mut rejected) = (0u64, 0u64);
    for (index, (request, expected, is_rejected)) in cases.iter().enumerate() {
        let response = http_exchange(proxy, request).await;
        assert_eq!(
            response,
            *expected,
            "case {index} ({:?}) returned the wrong HTTP error",
            String::from_utf8_lossy(&request[..request.len().min(32)])
        );
        if *is_rejected {
            rejected += 1;
        } else {
            failed += 1;
        }
    }
    // CONNECT to a declared but unimplemented outbound is a typed 502, not a dial.
    let unsupported = http_exchange(
        proxy,
        b"CONNECT named.invalid:443 HTTP/1.1\r\nHost: ignored\r\n\r\n",
    )
    .await;
    assert_eq!(
        unsupported,
        expected_http_error(
            502,
            "Bad Gateway",
            "selected proxy target is not implemented in this build"
        )
    );
    assert_eq!((failed, rejected), (23, 1));
    let stats = wait_for_stats(&engine, "HTTP rejection accounting", |s| {
        s.accepted == failed + rejected + 1
            && s.active == 0
            && s.failed == failed
            && s.rejected == rejected
            && s.unsupported == 1
    })
    .await;
    assert_eq!(stats.direct, 0);
    assert_eq!(stats.cancelled, 0);
    assert_eq!(stats.bytes_up, 0);
    assert_eq!(stats.bytes_down, 0);

    let stopped = engine.stop().await;
    assert_eq!(stopped.state, "stopped");
    assert_eq!(stopped.mixed_address, None);
    assert_eq!(stopped.stats, stats);
}

#[tokio::test]
async fn http_forward_preserves_url_shapes_and_rejects_bad_targets_before_dial() {
    const ORIGIN_RESPONSE: &[u8] =
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
    let listener = TcpListener::bind(local_addr(0)).await.unwrap();
    let origin = listener.local_addr().unwrap();
    let captured = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
    let sink = Arc::clone(&captured);
    let origin_task = tokio::spawn(async move {
        for _ in 0..4 {
            let (mut stream, _) = listener.accept().await.expect("origin accept");
            let mut request = Vec::new();
            let mut chunk = [0u8; 512];
            loop {
                let n = timeout(IO_TIMEOUT, stream.read(&mut chunk))
                    .await
                    .expect("origin read timed out")
                    .expect("origin read failed");
                assert_ne!(n, 0, "origin saw EOF before a complete request head");
                request.extend_from_slice(&chunk[..n]);
                if request.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            sink.lock().expect("capture mutex").push(request);
            stream
                .write_all(ORIGIN_RESPONSE)
                .await
                .expect("origin write failed");
        }
    });

    let engine = Engine::new(rule_config(0));
    let proxy = start_proxy(&engine).await;
    let port = origin.port();
    let query_only = format!(
        "GET http://127.0.0.1:{port}?q=yone#frag HTTP/1.1\r\nHost: ignored.invalid\r\n\r\n"
    );
    let no_path = format!("GET http://127.0.0.1:{port} HTTP/1.1\r\nHost: ignored\r\n\r\n");
    let origin_form =
        format!("GET /origin?x=1 HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-Probe: yes\r\n\r\n");
    // HEAD is transparently forwarded; an explicit zero length is not treated as a body.
    let head_form =
        format!("HEAD /head HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Length: 0\r\n\r\n");
    for request in [&query_only, &no_path, &origin_form, &head_form] {
        let response = http_exchange(proxy, request.as_bytes()).await;
        assert_eq!(response.as_slice(), ORIGIN_RESPONSE, "request: {request:?}");
    }
    timeout(IO_TIMEOUT, origin_task)
        .await
        .expect("origin task timed out")
        .expect("origin task panicked");
    let seen = captured.lock().expect("capture mutex").clone();
    let expected_forwarded = vec![
        format!("GET /?q=yone HTTP/1.1\r\nhost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n").into_bytes(),
        format!("GET / HTTP/1.1\r\nhost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n").into_bytes(),
        format!(
            "GET /origin?x=1 HTTP/1.1\r\nhost: 127.0.0.1:{port}\r\nx-probe: yes\r\nConnection: close\r\n\r\n"
        )
        .into_bytes(),
        format!(
            "HEAD /head HTTP/1.1\r\nhost: 127.0.0.1:{port}\r\ncontent-length: 0\r\nConnection: close\r\n\r\n"
        )
        .into_bytes(),
    ];
    assert_eq!(seen, expected_forwarded);
    let forwarded_bytes: u64 = seen.iter().map(|request| request.len() as u64).sum();

    // The mock origin has finished and released its port; it is now a refusing backend.
    let bad_target = expected_http_error(
        400,
        "Bad Request",
        "expected an absolute http:// URL or origin-form with Host",
    );
    let invalid_destination = expected_http_error(400, "Bad Request", "invalid HTTP destination");
    let blocked = expected_http_error(403, "Forbidden", "blocked by REJECT rule");
    let dial_failed = expected_http_error(502, "Bad Gateway", "direct dial failed");
    let method_unsupported = expected_http_error(
        501,
        "Not Implemented",
        "plain HTTP forwarding currently supports GET and HEAD only",
    );
    let body_unsupported = expected_http_error(
        501,
        "Not Implemented",
        "request bodies are not supported by the plain HTTP forwarder",
    );
    let target_unsupported = expected_http_error(
        502,
        "Bad Gateway",
        "selected proxy target is not implemented in this build",
    );
    let error_cases: Vec<(String, Vec<u8>, bool)> = vec![
        (
            "GET /missing-host HTTP/1.1\r\n\r\n".to_owned(),
            bad_target.clone(),
            false,
        ),
        (
            "GET ftp://127.0.0.1/file HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".to_owned(),
            bad_target.clone(),
            false,
        ),
        (
            format!("GET / HTTP/1.1\r\nHost: user@127.0.0.1:{port}\r\n\r\n"),
            bad_target.clone(),
            false,
        ),
        (
            format!("GET http://[127.0.0.1]:{port}/ HTTP/1.1\r\nHost: ignored\r\n\r\n"),
            bad_target.clone(),
            false,
        ),
        (
            "GET / HTTP/1.1\r\nHost: bad..host\r\n\r\n".to_owned(),
            invalid_destination,
            false,
        ),
        (
            "GET /blocked HTTP/1.1\r\nHost: blocked.invalid\r\n\r\n".to_owned(),
            blocked.clone(),
            true,
        ),
        (
            "GET http://[::1]/v6 HTTP/1.1\r\nHost: ignored\r\n\r\n".to_owned(),
            blocked,
            true,
        ),
        (
            format!("GET http://127.0.0.1:{port}/closed HTTP/1.1\r\nHost: ignored\r\n\r\n"),
            dial_failed.clone(),
            false,
        ),
        (
            format!("CONNECT 127.0.0.1:{port} HTTP/1.1\r\nHost: ignored\r\n\r\n"),
            dial_failed,
            false,
        ),
        (
            "POST http://127.0.0.1/unsupported-method HTTP/1.1\r\nHost: ignored\r\nContent-Length: 0\r\n\r\n"
                .to_owned(),
            method_unsupported,
            false,
        ),
        (
            "GET http://127.0.0.1/body HTTP/1.1\r\nHost: ignored\r\nContent-Length: 1\r\n\r\n"
                .to_owned(),
            body_unsupported.clone(),
            false,
        ),
        (
            "HEAD http://127.0.0.1/chunked HTTP/1.1\r\nHost: ignored\r\nTransfer-Encoding: chunked\r\n\r\n"
                .to_owned(),
            body_unsupported,
            false,
        ),
    ];
    let (mut failed, mut rejected) = (0u64, 0u64);
    for (index, (request, expected, is_rejected)) in error_cases.iter().enumerate() {
        let response = http_exchange(proxy, request.as_bytes()).await;
        assert_eq!(response, *expected, "error case {index}: {request:?}");
        if *is_rejected {
            rejected += 1;
        } else {
            failed += 1;
        }
    }
    let unsupported_response = http_exchange(
        proxy,
        b"GET http://named.invalid/unsupported HTTP/1.1\r\nHost: ignored\r\n\r\n",
    )
    .await;
    assert_eq!(unsupported_response, target_unsupported);
    let unsupported = 1u64;
    assert_eq!((failed, rejected, unsupported), (10, 2, 1));
    let stats = wait_for_stats(&engine, "HTTP forwarding accounting", |s| {
        s.accepted == 4 + failed + rejected + unsupported
            && s.active == 0
            && s.direct == 4
            && s.failed == failed
            && s.rejected == rejected
            && s.unsupported == unsupported
    })
    .await;
    assert_eq!(stats.cancelled, 0);
    assert_eq!(stats.bytes_up, forwarded_bytes);
    assert_eq!(stats.bytes_down, 4 * ORIGIN_RESPONSE.len() as u64);

    let stopped = engine.stop().await;
    assert_eq!(stopped.state, "stopped");
    assert_eq!(stopped.mixed_address, None);
    assert_eq!(stopped.stats, stats);
}

#[tokio::test]
async fn http_head_limit_overflow_and_truncated_heads_fail_silently() {
    const MAX_HTTP_HEAD: usize = 32 * 1024;
    let engine = Engine::new(rule_config(0));
    let proxy = start_proxy(&engine).await;
    let prefix = b"GET / HTTP/1.1\r\nX-Pad: ";
    let ending = b"\r\n\r\n";

    // A terminator ending beyond the limit must be rejected as a whole.
    let mut oversized = Vec::with_capacity(MAX_HTTP_HEAD + 1);
    oversized.extend_from_slice(prefix);
    oversized.resize(MAX_HTTP_HEAD + 1 - ending.len(), b'a');
    oversized.extend_from_slice(ending);
    assert_eq!(oversized.len(), MAX_HTTP_HEAD + 1);
    assert!(!oversized[..oversized.len() - ending.len()]
        .windows(4)
        .any(|w| w == b"\r\n\r\n"));
    let mut overflow_client = connect_proxy(proxy).await;
    send_all(&mut overflow_client, &oversized).await;
    let reply = read_eof(&mut overflow_client).await;
    assert!(
        reply.is_empty(),
        "oversized HTTP head must be dropped without a response: {reply:?}"
    );
    drop(overflow_client);

    // A full limit's worth of bytes without a terminator is also refused.
    let mut at_limit = Vec::with_capacity(MAX_HTTP_HEAD);
    at_limit.extend_from_slice(prefix);
    at_limit.resize(MAX_HTTP_HEAD, b'a');
    assert_eq!(at_limit.len(), MAX_HTTP_HEAD);
    assert!(!at_limit.windows(4).any(|w| w == b"\r\n\r\n"));
    let mut at_limit_client = connect_proxy(proxy).await;
    send_all(&mut at_limit_client, &at_limit).await;
    let reply = read_eof(&mut at_limit_client).await;
    assert!(
        reply.is_empty(),
        "limit-sized HTTP head without terminator must be dropped: {reply:?}"
    );
    drop(at_limit_client);

    // EOF before the header terminator is a transport failure, not a 400.
    let partial = b"GET http://127.0.0.1/ HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Cut: missing-end";
    let mut eof_client = connect_proxy(proxy).await;
    send_all(&mut eof_client, partial).await;
    timeout(IO_TIMEOUT, eof_client.shutdown())
        .await
        .expect("client shutdown timed out")
        .expect("client shutdown failed");
    let reply = read_eof(&mut eof_client).await;
    assert!(
        reply.is_empty(),
        "truncated HTTP head must not receive a synthetic error: {reply:?}"
    );
    drop(eof_client);

    let stats = wait_for_stats(&engine, "silent HTTP head failures", |s| {
        s.accepted == 3 && s.active == 0 && s.failed == 3
    })
    .await;
    assert_eq!(stats.direct, 0);
    assert_eq!(stats.rejected, 0);
    assert_eq!(stats.unsupported, 0);
    assert_eq!(stats.cancelled, 0);
    assert_eq!(stats.bytes_up, 0);
    assert_eq!(stats.bytes_down, 0);

    let stopped = engine.stop().await;
    assert_eq!(stopped.state, "stopped");
    assert_eq!(stopped.mixed_address, None);
    assert_eq!(stopped.stats, stats);
}

#[tokio::test]
async fn socks5_negotiation_request_errors_and_dial_failures_use_protocol_replies() {
    let engine = Engine::new(rule_config(0));
    let proxy = start_proxy(&engine).await;
    let (mut failed, mut rejected, mut unsupported) = (0u64, 0u64, 0u64);

    // No acceptable authentication method: the server must select 0xff and close.
    for methods in [&[][..], &[2u8][..], &[1u8, 2u8][..]] {
        let mut client = greet_raw(proxy, methods).await;
        let reply = read_array::<2>(&mut client).await;
        assert_eq!(
            reply,
            [0x05, 0xff],
            "methods {methods:?} must be refused without selecting no-auth"
        );
        let tail = read_eof(&mut client).await;
        assert!(
            tail.is_empty(),
            "method rejection for {methods:?} left trailing bytes: {tail:?}"
        );
        failed += 1;
    }

    enum ExpectedReply {
        NoReply,
        Code(u8),
        Rejected,
        Unsupported,
    }
    struct RequestCase {
        label: &'static str,
        methods: &'static [u8],
        request: Vec<u8>,
        expected: ExpectedReply,
    }
    let mut ipv6_request = vec![0x05, 0x01, 0x00, 0x04];
    ipv6_request.extend_from_slice(&Ipv6Addr::LOCALHOST.octets());
    ipv6_request.extend_from_slice(&443u16.to_be_bytes());
    let mut named_request = vec![0x05, 0x01, 0x00, 0x03, 13];
    named_request.extend_from_slice(b"named.invalid");
    named_request.extend_from_slice(&443u16.to_be_bytes());
    let mut unroutable_request = vec![0x05, 0x01, 0x00, 0x03, 9];
    unroutable_request.extend_from_slice(b"bad..host");
    unroutable_request.extend_from_slice(&80u16.to_be_bytes());
    let cases = vec![
        RequestCase {
            label: "request version mismatch",
            methods: &[0],
            request: vec![0x04, 0x01, 0x00, 0x01],
            expected: ExpectedReply::NoReply,
        },
        RequestCase {
            label: "BIND command",
            methods: &[0],
            request: vec![5, 2, 0, 1, 127, 0, 0, 1, 0x1f, 0x90],
            expected: ExpectedReply::Code(7),
        },
        RequestCase {
            label: "UDP ASSOCIATE command",
            methods: &[0],
            request: vec![5, 3, 0, 1, 127, 0, 0, 1, 0x1f, 0x90],
            expected: ExpectedReply::Code(7),
        },
        RequestCase {
            label: "reserved address type",
            methods: &[0],
            request: vec![5, 1, 0, 2],
            expected: ExpectedReply::Code(8),
        },
        RequestCase {
            label: "zero-length domain",
            methods: &[0],
            request: vec![5, 1, 0, 3, 0],
            expected: ExpectedReply::Code(8),
        },
        RequestCase {
            label: "non-UTF-8 domain",
            methods: &[0],
            request: vec![5, 1, 0, 3, 2, 0xff, 0xfe],
            expected: ExpectedReply::Code(8),
        },
        RequestCase {
            label: "unroutable domain",
            methods: &[0],
            request: unroutable_request,
            expected: ExpectedReply::Code(1),
        },
        RequestCase {
            label: "IPv6 literal blocked by policy",
            methods: &[2, 0],
            request: ipv6_request,
            expected: ExpectedReply::Rejected,
        },
        RequestCase {
            label: "named outbound is unsupported",
            methods: &[0],
            request: named_request,
            expected: ExpectedReply::Unsupported,
        },
    ];
    for case in cases {
        let mut client = open_socks(proxy, case.methods).await;
        send_all(&mut client, &case.request).await;
        match case.expected {
            ExpectedReply::NoReply => {
                let tail = read_eof(&mut client).await;
                assert!(
                    tail.is_empty(),
                    "{}: expected a silent close, got {tail:?}",
                    case.label
                );
                failed += 1;
            }
            ExpectedReply::Code(code) => {
                expect_socks_reply(&mut client, code, case.label).await;
                failed += 1;
            }
            ExpectedReply::Rejected => {
                expect_socks_reply(&mut client, 2, case.label).await;
                rejected += 1;
            }
            ExpectedReply::Unsupported => {
                expect_socks_reply(&mut client, 2, case.label).await;
                unsupported += 1;
            }
        }
        drop(client);
    }

    // Occupy an ephemeral port with a non-accepting blocker, open the SOCKS greeting, then
    // release the port immediately before CONNECT so the dial receives a real refusal.
    let blocker = std::net::TcpListener::bind(local_addr(0)).expect("reserve closed port");
    let closed_port = blocker.local_addr().expect("blocker address").port();
    let mut client = open_socks(proxy, &[0]).await;
    let mut refused_request = vec![5, 1, 0, 1, 127, 0, 0, 1];
    refused_request.extend_from_slice(&closed_port.to_be_bytes());
    drop(blocker);
    send_all(&mut client, &refused_request).await;
    expect_socks_reply(&mut client, 5, "refused DIRECT dial").await;
    drop(client);
    failed += 1;

    assert_eq!((failed, rejected, unsupported), (11, 1, 1));
    let total = failed + rejected + unsupported;
    let stats = wait_for_stats(&engine, "SOCKS5 terminal accounting", |s| {
        s.accepted == total
            && s.active == 0
            && s.failed == failed
            && s.rejected == rejected
            && s.unsupported == unsupported
    })
    .await;
    assert_eq!(stats.accepted, 13);
    assert_eq!(stats.direct, 0);
    assert_eq!(stats.cancelled, 0);
    assert_eq!(stats.bytes_up, 0);
    assert_eq!(stats.bytes_down, 0);
    assert_eq!(
        stats.direct + stats.rejected + stats.unsupported + stats.failed + stats.cancelled,
        stats.accepted
    );

    let stopped = engine.stop().await;
    assert_eq!(stopped.state, "stopped");
    assert_eq!(stopped.mixed_address, None);
    assert_eq!(stopped.stats, stats);
}

#[tokio::test]
async fn bind_failure_is_typed_recoverable_and_clone_shares_control_plane() {
    let blocker = std::net::TcpListener::bind(local_addr(0)).expect("occupy loopback port");
    let port = blocker.local_addr().expect("blocker address").port();
    let engine = Engine::new(rule_config(port));

    let summary = engine.summary();
    assert_eq!(summary.mode, "rule");
    assert_eq!(summary.mixed_port, port);
    assert_eq!(summary.bind_address, "127.0.0.1");
    assert_eq!(summary.log_level, "info");
    assert_eq!(summary.rule_count, 4);
    assert_eq!(summary.rules.len(), 4);
    assert_eq!(summary.rules, engine.rules());
    assert_eq!(summary.declared_outbounds.len(), 1);
    assert_eq!(summary.declared_outbounds[0].name, "Remote");
    assert!(!summary.declared_outbounds[0].group);
    assert!(
        summary
            .warnings
            .iter()
            .any(|warning| warning.contains("UNSUPPORTED_TARGET")),
        "expected an explicit unsupported-target warning: {:?}",
        summary.warnings
    );
    let rules = engine.rules();
    assert_eq!(rules[0].index, 1);
    assert_eq!(rules[0].kind, "IP-CIDR6");
    assert_eq!(rules[0].value.as_deref(), Some("::1/128"));
    assert_eq!(rules[0].target, "REJECT");
    assert_eq!(rules[0].action, Action::Reject);
    assert!(rules[0].no_resolve);
    assert_eq!(rules[1].index, 2);
    assert_eq!(rules[1].kind, "DOMAIN");
    assert_eq!(rules[1].value.as_deref(), Some("blocked.invalid"));
    assert_eq!(rules[1].target, "REJECT");
    assert_eq!(rules[1].action, Action::Reject);
    assert!(!rules[1].no_resolve);
    assert_eq!(rules[2].index, 3);
    assert_eq!(rules[2].value.as_deref(), Some("named.invalid"));
    assert_eq!(rules[2].target, "Remote");
    assert_eq!(rules[2].action, Action::UnsupportedTarget);
    assert_eq!(rules[3].index, 4);
    assert_eq!(rules[3].kind, "MATCH");
    assert_eq!(rules[3].value, None);
    assert_eq!(rules[3].target, "DIRECT");
    assert_eq!(rules[3].action, Action::Direct);
    assert!(!rules[3].no_resolve);

    let blocked = engine.explain("BLOCKED.INVALID.", 443).unwrap();
    assert_eq!(blocked.action, Action::Reject);
    assert_eq!(blocked.target, "REJECT");
    assert_eq!(blocked.host, "blocked.invalid");
    assert_eq!(blocked.port, 443);
    assert_eq!(blocked.rule, "DOMAIN,blocked.invalid,REJECT");
    assert_eq!(blocked.rule_index, Some(2));
    let named = engine.explain("named.invalid", 443).unwrap();
    assert_eq!(named.action, Action::UnsupportedTarget);
    assert_eq!(named.target, "Remote");
    assert_eq!(named.rule_index, Some(3));
    let direct = engine.explain("127.0.0.1", 80).unwrap();
    assert_eq!(direct.action, Action::Direct);
    assert_eq!(direct.target, "DIRECT");
    assert_eq!(direct.rule, "MATCH,DIRECT");
    assert_eq!(direct.rule_index, Some(4));
    assert_eq!(direct.host, "127.0.0.1");
    let v6 = engine.explain("[::1]", 8443).unwrap();
    assert_eq!(v6.action, Action::Reject);
    assert_eq!(v6.host, "::1");
    assert_eq!(v6.port, 8443);
    assert_eq!(v6.rule_index, Some(1));
    let invalid = engine.explain("bad..host", 80).unwrap_err();
    assert_eq!(invalid.code, "INVALID_HOST");
    assert_eq!(
        invalid.to_string(),
        format!("{}: {}", invalid.code, invalid.message)
    );
    let invalid_port = engine.explain("example.invalid", 0).unwrap_err();
    assert_eq!(invalid_port.code, "INVALID_PORT");

    let idle = engine.status();
    assert_eq!(idle.state, "stopped");
    assert_eq!(idle.mixed_address, None);
    assert_eq!(idle.stats, ZERO_STATS);
    let idle_resources = ResourceSnapshot {
        limit: 1024,
        active: 0,
        peak: 0,
        waiting: 0,
        acquired_total: 0,
        released_total: 0,
    };
    assert_eq!(engine.resources(), idle_resources);
    let disabled_observer = ObservationSnapshot {
        capacity: 0,
        delivered: 0,
        dropped: 0,
        failed: 0,
    };
    assert_eq!(engine.observations(), disabled_observer);

    // A clone is another handle to the same lifecycle, stats, and budget.
    let clone = engine.clone();
    assert_eq!(clone.status(), idle);
    let error = engine
        .start()
        .await
        .expect_err("an occupied loopback port must not start");
    assert_eq!(error.code, "BIND_FAILED");
    let prefix = format!("cannot bind 127.0.0.1:{port}: ");
    assert!(
        error.message.starts_with(&prefix),
        "bind message must name the requested socket: {:?}",
        error.message
    );
    assert!(error.message.len() > prefix.len());
    assert_eq!(error.to_string(), format!("BIND_FAILED: {}", error.message));
    assert_eq!(engine.status(), idle);
    assert_eq!(clone.status(), idle);
    assert_eq!(engine.resources(), idle_resources);
    assert_eq!(engine.observations(), disabled_observer);

    // The failed startup leaves no listener; the same engine recovers once the port is free.
    drop(blocker);
    let expected_address = format!("127.0.0.1:{port}");
    let started = clone
        .start()
        .await
        .expect("start must succeed after the port is released");
    assert_eq!(started.state, "running");
    assert_eq!(
        started.mixed_address.as_deref(),
        Some(expected_address.as_str())
    );
    assert_eq!(started.stats, ZERO_STATS);
    assert_eq!(engine.status(), started);
    assert_eq!(
        clone.start().await.unwrap(),
        started,
        "clone start is idempotent"
    );
    assert_eq!(engine.resources(), idle_resources);

    let stopped = clone.stop().await;
    assert_eq!(stopped.state, "stopped");
    assert_eq!(stopped.mixed_address, None);
    assert_eq!(stopped.stats, ZERO_STATS);
    assert_eq!(
        engine.stop().await,
        stopped,
        "stop through another clone is idempotent"
    );
    assert_eq!(engine.resources(), idle_resources);
    assert_eq!(engine.observations(), disabled_observer);
    let rebound = std::net::TcpListener::bind(local_addr(port))
        .expect("stopped engine must release its mixed port");
    drop(rebound);
}

#[tokio::test]
async fn real_observer_records_outcomes_and_stop_cancels_a_stalled_handler() {
    let echo_listener = TcpListener::bind(local_addr(0)).await.unwrap();
    let echo_addr = echo_listener.local_addr().unwrap();
    let mut echo_task = tokio::spawn(async move {
        let (mut stream, _) = echo_listener.accept().await.expect("echo accept");
        let mut buffer = [0u8; 256];
        loop {
            match stream.read(&mut buffer).await {
                Ok(0) | Err(_) => break,
                Ok(n) => stream.write_all(&buffer[..n]).await.expect("echo write"),
            }
        }
    });

    let sink = Arc::new(RecordingSink::default());
    let env = TokioEnv::default()
        .with_session_limit(1)
        .with_observer(sink.clone(), 16);
    let engine = Engine::with_env(rule_config(0), env);
    let proxy = start_proxy(&engine).await;

    // 1. Invalid UTF-8 is a failed session and receives the parser's 400 response.
    let malformed = http_exchange(proxy, &[0xff, b'\r', b'\n', b'\r', b'\n']).await;
    assert_eq!(
        malformed,
        expected_http_error(400, "Bad Request", "malformed proxy request")
    );
    wait_for_stats(&engine, "failed session finalized", |s| {
        s.accepted == 1 && s.active == 0 && s.failed == 1
    })
    .await;

    // 2. A real SOCKS5 DIRECT echo session reports its relayed byte counts.
    let payload = b"observer-direct";
    let bytes = payload.len() as u64;
    let mut direct = connect_proxy(proxy).await;
    send_all(&mut direct, &[5, 1, 0]).await;
    assert_eq!(read_array::<2>(&mut direct).await, [0x05, 0x00]);
    let mut connect_request = vec![5, 1, 0, 1, 127, 0, 0, 1];
    connect_request.extend_from_slice(&echo_addr.port().to_be_bytes());
    send_all(&mut direct, &connect_request).await;
    assert_eq!(read_array::<10>(&mut direct).await, socks_reply(0));
    send_all(&mut direct, payload).await;
    assert_eq!(read_n(&mut direct, payload.len()).await.as_slice(), payload);
    drop(direct);
    let relayed = wait_for_stats(&engine, "direct session finalized", |s| {
        s.accepted == 2
            && s.active == 0
            && s.direct == 1
            && s.bytes_up == bytes
            && s.bytes_down == bytes
    })
    .await;
    assert_eq!(relayed.failed, 1);
    assert_eq!(relayed.cancelled, 0);
    timeout(IO_TIMEOUT, &mut echo_task)
        .await
        .expect("echo task did not finish")
        .expect("echo task panicked");

    // 3. A session stalled in the SOCKS greeting is cancelled by stop and its slot is released.
    let mut stalled = connect_proxy(proxy).await;
    send_all(&mut stalled, &[0x05]).await;
    let active = wait_for_stats(&engine, "stalled session attached", |s| {
        s.accepted == 3 && s.active == 1 && s.cancelled == 0 && s.direct == 1 && s.failed == 1
    })
    .await;
    assert_eq!(active.bytes_up, bytes);
    assert_eq!(active.bytes_down, bytes);
    let stopped = engine.stop().await;
    drop(stalled);
    let expected_stats = StatsSnapshot {
        accepted: 3,
        active: 0,
        direct: 1,
        rejected: 0,
        unsupported: 0,
        failed: 1,
        cancelled: 1,
        bytes_up: bytes,
        bytes_down: bytes,
        proxied: 0,
        named_failed: 0,
        handshake_bytes_up: 0,
        handshake_bytes_down: 0,
    };
    assert_eq!(stopped.state, "stopped");
    assert_eq!(stopped.mixed_address, None);
    assert_eq!(stopped.stats, expected_stats);
    assert_eq!(
        engine.resources(),
        ResourceSnapshot {
            limit: 1,
            active: 0,
            peak: 1,
            waiting: 0,
            acquired_total: 3,
            released_total: 3,
        }
    );

    let observed = wait_for("observer to deliver all terminal events", || {
        let snapshot = engine.observations();
        let recorded = sink.events.lock().expect("recording sink mutex").len() as u64;
        (snapshot.delivered == 5 && recorded == 5).then_some(snapshot)
    })
    .await;
    assert_eq!(
        observed,
        ObservationSnapshot {
            capacity: 16,
            delivered: 5,
            dropped: 0,
            failed: 0,
        }
    );
    let events = sink.events.lock().expect("recording sink mutex").clone();
    assert_eq!(
        events,
        vec![
            RuntimeObservation::RuntimeStarted { session_limit: 1 },
            RuntimeObservation::SessionFinished {
                session: 1,
                outcome: ObservedOutcome::Failed,
                bytes_up: 0,
                bytes_down: 0,
            },
            RuntimeObservation::SessionFinished {
                session: 2,
                outcome: ObservedOutcome::Direct,
                bytes_up: bytes,
                bytes_down: bytes,
            },
            RuntimeObservation::SessionFinished {
                session: 3,
                outcome: ObservedOutcome::Cancelled,
                bytes_up: 0,
                bytes_down: 0,
            },
            RuntimeObservation::RuntimeStopped,
        ]
    );

    // A second stop is a no-op: counters and the observation stream do not move.
    let repeated = engine.stop().await;
    assert_eq!(repeated, stopped);
    assert_eq!(engine.observations(), observed);
    assert_eq!(sink.events.lock().expect("recording sink mutex").len(), 5);
}

// A raw origin captures exactly the bytes forwarded by the real engine. It is
// intentionally independent of the proxy's request serializer.
async fn spawn_raw_http_origin(
    listener: TcpListener,
    response: &'static [u8],
) -> (
    SocketAddr,
    Arc<Mutex<Vec<Vec<u8>>>>,
    tokio::task::JoinHandle<()>,
) {
    let address = listener.local_addr().expect("origin local address");
    let captured = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
    let sink = Arc::clone(&captured);
    let task = tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.expect("origin accept");
            let mut head = Vec::new();
            let mut chunk = [0u8; 512];
            loop {
                let n = timeout(IO_TIMEOUT, stream.read(&mut chunk))
                    .await
                    .expect("origin read timed out")
                    .expect("origin read failed");
                assert_ne!(
                    n, 0,
                    "origin closed before receiving a complete request head"
                );
                head.extend_from_slice(&chunk[..n]);
                assert!(
                    head.len() <= 64 * 1024,
                    "origin head unexpectedly exceeded bound"
                );
                if head.windows(4).any(|window| window == b"\r\n\r\n") {
                    break;
                }
            }
            sink.lock().expect("origin capture mutex").push(head);
            timeout(IO_TIMEOUT, stream.write_all(response))
                .await
                .expect("origin write timed out")
                .expect("origin write failed");
            drop(stream);
        }
    });
    (address, captured, task)
}

#[tokio::test]
async fn plain_http_rejects_control_injection_and_ambiguous_framing_before_dial() {
    const ORIGIN_RESPONSE: &[u8] =
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
    let listener = TcpListener::bind(local_addr(0)).await.expect("origin bind");
    let (origin, captured, origin_task) = spawn_raw_http_origin(listener, ORIGIN_RESPONSE).await;
    let engine = Engine::new(rule_config(0));
    let proxy = start_proxy(&engine).await;
    let malformed = expected_http_error(400, "Bad Request", "malformed proxy request");

    let authority = origin.to_string();
    let mut cases: Vec<(&str, Vec<u8>)> = Vec::new();
    let mut with_extra = |label: &'static str, extra: &[u8]| {
        let mut request = format!("GET /control HTTP/1.1\r\nHost: {authority}\r\n").into_bytes();
        request.extend_from_slice(extra);
        request.extend_from_slice(b"\r\n\r\n");
        cases.push((label, request));
    };
    // Bare LF/CR, NUL and DEL in a field value were forwarded verbatim after
    // the old parser only checked field names. A raw peer can treat those as
    // new header/request lines even though the proxy policy saw a different
    // request.
    with_extra(
        "bare LF in a field value",
        b"X-Probe: left\nX-Injected: right",
    );
    with_extra(
        "bare CR in a field value",
        b"X-Probe: left\rX-Injected: right",
    );
    with_extra("NUL in a field value", b"X-Probe: left\0right");
    with_extra("DEL in a field value", b"X-Probe: left\x7fright");
    with_extra("non-token field name", b"Bad@Header: value");
    // Ambiguous routing/framing: the old first-header-only checks accepted
    // these requests and forwarded every copy to the origin.
    with_extra(
        "duplicate Host selecting two origins",
        b"Host: other.invalid",
    );
    with_extra(
        "duplicate zero Content-Length",
        b"Content-Length: 0\r\nContent-Length: 0",
    );
    with_extra(
        "zero then nonzero Content-Length",
        b"Content-Length: 0\r\nContent-Length: 5",
    );

    let mut request_line = |label: &'static str, target: &[u8]| {
        let mut request = b"GET ".to_vec();
        request.extend_from_slice(target);
        request.extend_from_slice(b" HTTP/1.1\r\nHost: ");
        request.extend_from_slice(authority.as_bytes());
        request.extend_from_slice(b"\r\n\r\n");
        cases.push((label, request));
    };
    request_line("NUL in a request target", b"/nul\0path");
    request_line("DEL in a request target", b"/del\x7fpath");
    cases.push((
        "deviating request-line whitespace",
        format!("GET  /double-space HTTP/1.1\r\nHost: {authority}\r\n\r\n").into_bytes(),
    ));

    let total = cases.len() as u64;
    for (index, (label, request)) in cases.iter().enumerate() {
        let response = http_exchange(proxy, request).await;
        assert_eq!(
            response, malformed,
            "case {index} ({label}) must be rejected before dialing"
        );
        let expected_failed = index as u64 + 1;
        wait_for_stats(&engine, label, |stats| {
            stats.accepted == expected_failed
                && stats.active == 0
                && stats.failed == expected_failed
                && stats.direct == 0
        })
        .await;
        assert!(
            captured.lock().expect("origin capture mutex").is_empty(),
            "case {index} ({label}) reached the origin"
        );
    }

    // A normal forwarded request is the only connection the origin sees. It
    // keeps ordinary header text and the supported zero-length representation.
    let forwarded = format!(
        "GET /ordinary?q=1 HTTP/1.1\r\nhost: {authority}\r\nx-probe: visible-tab\there\r\ncontent-length: 0\r\nConnection: close\r\n\r\n"
    );
    let request =
        format!("GET /ordinary?q=1 HTTP/1.1\r\nHost: {authority}\r\nX-Probe: visible-tab\there\r\nContent-Length: 0\r\n\r\n");
    let response = http_exchange(proxy, request.as_bytes()).await;
    assert_eq!(response.as_slice(), ORIGIN_RESPONSE);
    let stats = wait_for_stats(&engine, "normal forwarded request terminal", |stats| {
        stats.accepted == total + 1
            && stats.active == 0
            && stats.failed == total
            && stats.direct == 1
    })
    .await;
    assert_eq!(stats.bytes_up, forwarded.len() as u64);
    assert_eq!(stats.bytes_down, ORIGIN_RESPONSE.len() as u64);
    assert_eq!(stats.rejected, 0);
    assert_eq!(stats.unsupported, 0);
    assert_eq!(stats.cancelled, 0);
    assert_eq!(
        captured.lock().expect("origin capture mutex").as_slice(),
        &[forwarded.into_bytes()],
        "only the ordinary request may reach the raw origin"
    );

    let stopped = engine.stop().await;
    assert_eq!(stopped.state, "stopped");
    assert_eq!(stopped.mixed_address, None);
    assert_eq!(stopped.stats, stats);
    origin_task.abort();
    let _ = origin_task.await;
}

#[tokio::test]
async fn plain_http_removes_connection_nominated_fields_before_forwarding() {
    const ORIGIN_RESPONSE: &[u8] =
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
    let listener = TcpListener::bind(local_addr(0)).await.expect("origin bind");
    let (origin, captured, origin_task) = spawn_raw_http_origin(listener, ORIGIN_RESPONSE).await;
    let engine = Engine::new(rule_config(0));
    let proxy = start_proxy(&engine).await;
    let authority = origin.to_string();

    // Connection may list custom fields across more than one header. Those
    // fields apply only to this proxy hop; leaking them upstream would let
    // credentials or routing hints meant for this hop cross a trust boundary.
    let request = format!(
        "GET /strip HTTP/1.1\r\nHost: {authority}\r\nConnection: keep-alive, X-Hop-One, X-Hop-Two\r\nX-Hop-One: remove-me\r\nx-hop-two: also-removed\r\nConnection: X-Hop-Three\r\nX-Hop-Three: removed-too\r\nX-Keep: visible\r\nProxy-Authorization: Basic c2VjcmV0\r\n\r\n"
    );
    assert_eq!(
        http_exchange(proxy, request.as_bytes()).await,
        ORIGIN_RESPONSE
    );
    let stats = wait_for_stats(&engine, "nominated HTTP headers terminal", |stats| {
        stats.accepted == 1 && stats.direct == 1 && stats.active == 0
    })
    .await;
    assert_eq!(stats.failed, 0);
    assert_eq!(stats.cancelled, 0);
    let expected = format!(
        "GET /strip HTTP/1.1\r\nhost: {authority}\r\nx-keep: visible\r\nConnection: close\r\n\r\n"
    );
    let seen = captured.lock().expect("origin capture mutex").clone();
    assert_eq!(
        seen.as_slice(),
        &[expected.clone().into_bytes()],
        "raw origin must see only end-to-end fields and the proxy's framing"
    );
    assert!(
        !String::from_utf8_lossy(&seen.concat())
            .to_ascii_lowercase()
            .contains("remove-me"),
        "a Connection-nominated field value reached the upstream origin"
    );
    assert_eq!(stats.bytes_up, expected.len() as u64);
    assert_eq!(stats.bytes_down, ORIGIN_RESPONSE.len() as u64);

    let stopped = engine.stop().await;
    assert_eq!(stopped.state, "stopped");
    assert_eq!(stopped.mixed_address, None);
    assert_eq!(stopped.stats, stats);
    origin_task.abort();
    let _ = origin_task.await;
}

#[tokio::test]
async fn plain_http_rejects_invalid_or_routing_connection_options_before_dial() {
    let listener = TcpListener::bind(local_addr(0)).await.expect("origin bind");
    let (origin, captured, origin_task) =
        spawn_raw_http_origin(listener, b"unreachable origin response").await;
    let engine = Engine::new(rule_config(0));
    let proxy = start_proxy(&engine).await;
    let authority = origin.to_string();
    let expected = expected_http_error(400, "Bad Request", "malformed proxy request");
    let cases = [
        (
            "space inside an option",
            format!(
                "GET /one HTTP/1.1\r\nHost: {authority}\r\nConnection: X-Hop bad\r\nX-Hop: value\r\n\r\n"
            ),
        ),
        (
            "non-token option punctuation",
            format!(
                "GET /two HTTP/1.1\r\nHost: {authority}\r\nConnection: keep-alive, X@Hop\r\nX@Hop: value\r\n\r\n"
            ),
        ),
        (
            "host nominated as hop-by-hop",
            format!(
                "GET /three HTTP/1.1\r\nHost: {authority}\r\nConnection: Host\r\n\r\n"
            ),
        ),
        (
            "content-length nominated as hop-by-hop",
            format!(
                "GET /four HTTP/1.1\r\nHost: {authority}\r\nConnection: keep-alive, Content-Length\r\nContent-Length: 0\r\n\r\n"
            ),
        ),
        (
            "non-ASCII connection option",
            format!(
                "GET /five HTTP/1.1\r\nHost: {authority}\r\nConnection: x-hop,\u{00e9}\r\nX-Hop: value\r\n\r\n"
            ),
        ),
    ];
    for (index, (label, request)) in cases.iter().enumerate() {
        assert_eq!(
            http_exchange(proxy, request.as_bytes()).await,
            expected,
            "case {index} ({label})"
        );
        let expected_failed = index as u64 + 1;
        wait_for_stats(&engine, label, |stats| {
            stats.accepted == expected_failed
                && stats.failed == expected_failed
                && stats.active == 0
                && stats.direct == 0
        })
        .await;
        assert!(
            captured.lock().expect("origin capture mutex").is_empty(),
            "case {index} ({label}) must be rejected before the upstream dial"
        );
    }
    assert_eq!(
        engine.status().stats.bytes_up,
        0,
        "malformed Connection options must not publish forwarded bytes"
    );
    assert_eq!(engine.status().stats.bytes_down, 0);
    let stopped = engine.stop().await;
    assert_eq!(stopped.state, "stopped");
    assert_eq!(stopped.stats.failed, cases.len() as u64);
    assert_eq!(stopped.stats.direct, 0);
    assert_eq!(stopped.stats.cancelled, 0);
    origin_task.abort();
    let _ = origin_task.await;
}

#[tokio::test]
async fn plain_http_still_refuses_unsupported_body_forms_without_forwarding() {
    let listener = TcpListener::bind(local_addr(0)).await.expect("origin bind");
    let (origin, captured, origin_task) = spawn_raw_http_origin(listener, b"unreachable").await;
    let engine = Engine::new(rule_config(0));
    let proxy = start_proxy(&engine).await;
    let authority = origin.to_string();
    let cases = [
        (
            "nonzero content length",
            format!("POST /submit HTTP/1.1\r\nHost: {authority}\r\nContent-Length: 5\r\n\r\n"),
            expected_http_error(
                501,
                "Not Implemented",
                "plain HTTP forwarding currently supports GET and HEAD only",
            ),
        ),
        (
            "transfer encoding",
            format!(
                "GET /upload HTTP/1.1\r\nHost: {authority}\r\nTransfer-Encoding: chunked\r\n\r\n"
            ),
            expected_http_error(
                501,
                "Not Implemented",
                "request bodies are not supported by the plain HTTP forwarder",
            ),
        ),
        (
            "noncanonical zero content length",
            format!("GET /zero HTTP/1.1\r\nHost: {authority}\r\nContent-Length: 00\r\n\r\n"),
            expected_http_error(
                501,
                "Not Implemented",
                "request bodies are not supported by the plain HTTP forwarder",
            ),
        ),
    ];
    for (index, (label, request, expected)) in cases.iter().enumerate() {
        assert_eq!(
            http_exchange(proxy, request.as_bytes()).await,
            *expected,
            "case {index} ({label})"
        );
        let expected_failed = index as u64 + 1;
        wait_for_stats(&engine, label, |stats| {
            stats.accepted == expected_failed
                && stats.failed == expected_failed
                && stats.active == 0
        })
        .await;
    }
    assert!(
        captured.lock().expect("origin capture mutex").is_empty(),
        "unsupported body forms must not reach the origin"
    );
    let stopped = engine.stop().await;
    assert_eq!(stopped.state, "stopped");
    assert_eq!(stopped.stats.failed, cases.len() as u64);
    assert_eq!(stopped.stats.direct, 0);
    origin_task.abort();
    let _ = origin_task.await;
}

#[tokio::test]
async fn absolute_form_forwarding_derives_host_from_the_dialed_target() {
    const ORIGIN_RESPONSE: &[u8] =
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
    let listener = TcpListener::bind(local_addr(0)).await.expect("origin bind");
    let (origin, captured, origin_task) = spawn_raw_http_origin(listener, ORIGIN_RESPONSE).await;
    let engine = Engine::new(rule_config(0));
    let proxy = start_proxy(&engine).await;
    let port = origin.port();

    // A forward proxy must route and identify the origin from the validated
    // absolute request target. Forwarding an unrelated client Host header
    // would make policy and dialing concern one authority while the origin
    // could route by another.
    let mismatched = format!(
        "GET http://127.0.0.1:{port}/rewrite?q=1 HTTP/1.1\r\nHost: victim.internal\r\nX-Trace: keep\r\nProxy-Authorization: Basic c2VjcmV0\r\n\r\n"
    );
    let without_host =
        format!("GET http://127.0.0.1:{port}/missing HTTP/1.1\r\nX-Probe: ordinary\r\n\r\n");
    for (label, request) in [
        ("mismatched Host", mismatched),
        ("missing Host", without_host),
    ] {
        assert_eq!(
            http_exchange(proxy, request.as_bytes()).await,
            ORIGIN_RESPONSE,
            "{label}: the ordinary direct forward must still succeed"
        );
    }

    let expected = vec![
        format!(
            "GET /rewrite?q=1 HTTP/1.1\r\nhost: 127.0.0.1:{port}\r\nx-trace: keep\r\nConnection: close\r\n\r\n"
        )
        .into_bytes(),
        format!(
            "GET /missing HTTP/1.1\r\nhost: 127.0.0.1:{port}\r\nx-probe: ordinary\r\nConnection: close\r\n\r\n"
        )
        .into_bytes(),
    ];
    let stats = wait_for_stats(&engine, "two rewritten Host forwards", |stats| {
        stats.accepted == 2 && stats.direct == 2 && stats.active == 0
    })
    .await;
    let seen = captured.lock().expect("origin capture mutex").clone();
    assert_eq!(
        seen, expected,
        "raw origin must observe only derived Host fields"
    );
    assert!(
        !String::from_utf8_lossy(&seen.concat())
            .to_ascii_lowercase()
            .contains("victim.internal"),
        "an absolute-form request's untrusted Host must never reach the origin"
    );
    let forwarded_bytes: u64 = seen.iter().map(|request| request.len() as u64).sum();
    assert_eq!(stats.bytes_up, forwarded_bytes);
    assert_eq!(stats.bytes_down, (ORIGIN_RESPONSE.len() * 2) as u64);
    assert_eq!(stats.failed, 0);
    assert_eq!(stats.cancelled, 0);

    let stopped = engine.stop().await;
    assert_eq!(stopped.state, "stopped");
    assert_eq!(stopped.mixed_address, None);
    assert_eq!(stopped.stats, stats);
    origin_task.abort();
    let _ = origin_task.await;
}
