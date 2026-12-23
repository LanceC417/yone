use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;
use yone_core::{parse_config, Config};
use yone_runtime::{Engine, StatsSnapshot};

const IO: Duration = Duration::from_secs(5);
const SAFETY: Duration = Duration::from_secs(15);

fn named_config(proxy_yaml: &str, rules: &str) -> Config {
    let yaml = format!(
        "mode: rule\nmixed-port: 0\nbind-address: 127.0.0.1\ns5-outbound: named-tcp-v1\nproxies:\n{proxy_yaml}rules:\n{rules}"
    );
    parse_config(&yaml).unwrap_or_else(|err| panic!("named test config invalid: {err:?}"))
}

fn proxy_entry(name: &str, kind: &str, port: u16, credentials: Option<(&str, &str)>) -> String {
    let mut entry =
        format!("  - name: {name}\n    type: {kind}\n    server: 127.0.0.1\n    port: {port}\n");
    if let Some((username, password)) = credentials {
        entry.push_str(&format!(
            "    username: {username}\n    password: {password}\n"
        ));
    }
    entry
}

async fn start_engine(proxy_yaml: &str, rules: &str) -> (Engine, std::net::SocketAddr) {
    let engine = Engine::new(named_config(proxy_yaml, rules));
    let status = timeout(IO, engine.start()).await.unwrap().unwrap();
    let addr: std::net::SocketAddr = status.mixed_address.unwrap().parse().unwrap();
    (engine, addr)
}

async fn read_head_exact(stream: &mut TcpStream) -> Vec<u8> {
    let mut bytes = Vec::new();
    while !bytes.ends_with(b"\r\n\r\n") {
        assert!(bytes.len() < 32 * 1024, "head exceeded test bound");
        let byte = timeout(IO, stream.read_u8()).await.unwrap().unwrap();
        bytes.push(byte);
    }
    bytes
}

async fn wait_stats(
    engine: &Engine,
    label: &str,
    predicate: impl Fn(&StatsSnapshot) -> bool,
) -> StatsSnapshot {
    let deadline = tokio::time::Instant::now() + SAFETY;
    loop {
        let snapshot = engine.status().stats;
        if predicate(&snapshot) && snapshot.active == 0 {
            let resources = engine.resources();
            assert_eq!(resources.active, 0, "{label}: lease still active");
            assert_eq!(
                resources.acquired_total, resources.released_total,
                "{label}"
            );
            return snapshot;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "{label}: timeout waiting for stats: {snapshot:?}"
        );
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn named_http_plain_get_rewrites_once_delivers_prefetched_and_response_only() {
    let domain = "plain-origin.invalid";
    let port = 8080u16;
    let authority = format!("{domain}:{port}");
    let username = "upstream-user-synthetic";
    let password = "upstream-pass-synthetic";
    // base64("upstream-user-synthetic:upstream-pass-synthetic")
    let expected_basic = "dXBzdHJlYW0tdXNlci1zeW50aGV0aWM6dXBzdHJlYW0tcGFzcy1zeW50aGV0aWM=";
    let outbound_connect = format!(
        "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\nProxy-Authorization: Basic {expected_basic}\r\n\r\n"
    ).into_bytes();
    let prefetched = b"HTTP/1.1 200 OK\r\nX-Prefetched: yes\r\nContent-Length: 11\r\nConnection: close\r\n\r\nhello";
    let response_rest = b"-world";
    let full_response = [prefetched.as_slice(), response_rest.as_slice()].concat();
    let expected_forwarded = format!(
        "GET /a?x=1 HTTP/1.1\r\nhost: {authority}\r\nx-keep: One\r\nConnection: close\r\n\r\n"
    )
    .into_bytes();
    let expected_forwarded_for_upstream = expected_forwarded.clone();
    let outbound_head = b"HTTP/1.1 200 Connection Established\r\nX-Synthetic-Upstream: yes\r\n\r\n";
    let mut response_on_wire = outbound_head.to_vec();
    response_on_wire.extend_from_slice(prefetched);
    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream_listener.local_addr().unwrap();
    let upstream_task = tokio::spawn(async move {
        let (mut upstream, _) = timeout(IO, upstream_listener.accept())
            .await
            .unwrap()
            .unwrap();
        let got_connect = read_head_exact(&mut upstream).await;
        timeout(IO, upstream.write_all(&response_on_wire))
            .await
            .unwrap()
            .unwrap();
        let got_forwarded = read_head_exact(&mut upstream).await;
        timeout(IO, upstream.write_all(response_rest))
            .await
            .unwrap()
            .unwrap();
        timeout(IO, upstream.shutdown()).await.unwrap().unwrap();
        let mut unexpected = Vec::new();
        timeout(IO, upstream.read_to_end(&mut unexpected))
            .await
            .unwrap()
            .unwrap();
        (got_connect, got_forwarded, unexpected)
    });
    let (engine, proxy_addr) = start_engine(
        &proxy_entry(
            "plain-http",
            "http",
            upstream_addr.port(),
            Some((username, password)),
        ),
        "  - MATCH,plain-http\n",
    )
    .await;
    let client_extra = b"TRAILING-CLIENT-MUST-NOT-FORWARD-synthetic";
    let inbound_head = b"GET http://plain-origin.invalid:8080/a?x=1#ignored HTTP/1.1\r\nHost: ignored.invalid\r\nProxy-Authorization: Basic inbound-sentinel\r\nProxy-Connection: keep-alive\r\nX-Keep: One\r\nConnection: keep-alive, X-Remove\r\nX-Remove: no\r\n\r\n";
    let inbound_head_for_stats = inbound_head.to_vec();
    let client_task = tokio::spawn(async move {
        let mut client = timeout(IO, TcpStream::connect(proxy_addr))
            .await
            .unwrap()
            .unwrap();
        let mut send = inbound_head.to_vec();
        send.extend_from_slice(client_extra);
        timeout(IO, client.write_all(&send)).await.unwrap().unwrap();
        // Keep the client write half open: the response is delimited by upstream EOF.
        let mut response = Vec::new();
        timeout(SAFETY, client.read_to_end(&mut response))
            .await
            .unwrap()
            .unwrap();
        timeout(IO, client.shutdown()).await.unwrap().unwrap();
        response
    });
    let (got_connect, got_forwarded, unexpected) = timeout(SAFETY, upstream_task)
        .await
        .expect("upstream safety")
        .unwrap();
    let response = timeout(SAFETY, client_task)
        .await
        .expect("client safety")
        .unwrap();
    assert_eq!(got_connect, outbound_connect);
    assert_eq!(got_forwarded, expected_forwarded_for_upstream);
    assert_eq!(response, full_response);
    assert!(
        unexpected.is_empty(),
        "runtime forwarded bytes after the single rewritten request"
    );
    let wire_text =
        String::from_utf8_lossy(&[got_connect.as_slice(), got_forwarded.as_slice()].concat())
            .into_owned();
    for secret_or_client_marker in [
        username,
        password,
        expected_basic,
        "inbound-sentinel",
        "Proxy-Authorization",
        "TRAILING-CLIENT",
        "X-Remove",
        "ignored.invalid",
    ] {
        let allowed_outer = secret_or_client_marker == username
            || secret_or_client_marker == password
            || secret_or_client_marker == expected_basic
            || secret_or_client_marker == "Proxy-Authorization";
        if !allowed_outer {
            assert!(
                !wire_text.contains(secret_or_client_marker),
                "unexpected forwarded marker {secret_or_client_marker}"
            );
        }
        assert!(
            !String::from_utf8_lossy(&got_forwarded).contains(secret_or_client_marker),
            "forwarded tunnel request leaked {secret_or_client_marker}"
        );
        assert!(
            !String::from_utf8_lossy(&response).contains(secret_or_client_marker),
            "response leaked {secret_or_client_marker}"
        );
    }
    // The outer CONNECT is the only place upstream credentials may appear.
    assert_eq!(got_connect, outbound_connect);
    let stats = wait_stats(&engine, "named plain GET", |s| s.proxied == 1).await;
    assert_eq!(
        stats,
        StatsSnapshot {
            accepted: 1,
            active: 0,
            direct: 0,
            rejected: 0,
            unsupported: 0,
            failed: 0,
            cancelled: 0,
            bytes_up: expected_forwarded.len() as u64,
            bytes_down: full_response.len() as u64,
            proxied: 1,
            named_failed: 0,
            handshake_bytes_up: inbound_head_for_stats.len() as u64 + outbound_connect.len() as u64,
            handshake_bytes_down: outbound_head.len() as u64,
        }
    );
    let stopped = timeout(SAFETY, engine.stop()).await.expect("stop safety");
    assert_eq!(stopped.state, "stopped");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn named_socks5_plain_head_rewrites_headers_and_forwards_response_only() {
    let domain = "head-socks.invalid";
    let inbound_head = b"HEAD http://head-socks.invalid/path?h=1#ignored HTTP/1.1\r\nHost: ignored.invalid\r\nProxy-Authorization: Basic inbound-head-sentinel\r\nProxy-Connection: close\r\nConnection: keep-alive\r\nX-Test: Head\r\n\r\n";
    let expected_forwarded = b"HEAD /path?h=1 HTTP/1.1\r\nhost: head-socks.invalid\r\nx-test: Head\r\nConnection: close\r\n\r\n";
    let client_trailing = b"HEAD-TRAILING-CLIENT-MUST-NOT-REACH-UPSTREAM";
    let response_head = b"HTTP/1.1 200 OK\r\nContent-Length: 999\r\nX-Head-Method: synthetic\r\nConnection: close\r\n\r\n";
    let mut connect_request = vec![5u8, 1, 0, 3, domain.len() as u8];
    connect_request.extend_from_slice(domain.as_bytes());
    connect_request.extend_from_slice(&80u16.to_be_bytes());
    let mut success_reply = vec![5u8, 0, 0, 4];
    success_reply.extend_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    success_reply.extend_from_slice(&443u16.to_be_bytes());
    let connect_for_task = connect_request.clone();
    let reply_for_task = success_reply.clone();
    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream_listener.local_addr().unwrap();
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
        assert_eq!(
            greeting,
            [5, 1, 0],
            "unauthenticated upstream offers no-auth only"
        );
        timeout(IO, upstream.write_all(&[5, 0]))
            .await
            .unwrap()
            .unwrap();
        let mut got_request = vec![0u8; connect_for_task.len()];
        timeout(IO, upstream.read_exact(&mut got_request))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got_request, connect_for_task);
        timeout(IO, upstream.write_all(&reply_for_task))
            .await
            .unwrap()
            .unwrap();
        let got_forwarded = read_head_exact(&mut upstream).await;
        timeout(IO, upstream.write_all(response_head))
            .await
            .unwrap()
            .unwrap();
        timeout(IO, upstream.shutdown()).await.unwrap().unwrap();
        let mut unexpected = Vec::new();
        timeout(IO, upstream.read_to_end(&mut unexpected))
            .await
            .unwrap()
            .unwrap();
        (greeting, got_request, got_forwarded, unexpected)
    });
    let (engine, proxy_addr) = start_engine(
        &proxy_entry("plain-head-socks", "socks5", upstream_addr.port(), None),
        "  - MATCH,plain-head-socks\n",
    )
    .await;
    let mut request = inbound_head.to_vec();
    request.extend_from_slice(client_trailing);
    let client_task = tokio::spawn(async move {
        let mut client = timeout(IO, TcpStream::connect(proxy_addr))
            .await
            .unwrap()
            .unwrap();
        timeout(IO, client.write_all(&request))
            .await
            .unwrap()
            .unwrap();
        let mut got = Vec::new();
        timeout(SAFETY, client.read_to_end(&mut got))
            .await
            .unwrap()
            .unwrap();
        timeout(IO, client.shutdown()).await.unwrap().unwrap();
        got
    });
    let (greeting, got_request, got_forwarded, unexpected) = timeout(SAFETY, upstream_task)
        .await
        .expect("upstream safety")
        .unwrap();
    let response = timeout(SAFETY, client_task)
        .await
        .expect("client safety")
        .unwrap();
    assert_eq!(greeting, [5, 1, 0]);
    assert_eq!(got_request, connect_request);
    assert_eq!(got_forwarded, expected_forwarded);
    assert_eq!(response, response_head);
    assert!(
        unexpected.is_empty(),
        "runtime forwarded bytes after the single rewritten HEAD"
    );
    let response_text = String::from_utf8_lossy(&response);
    let forwarded_text = String::from_utf8_lossy(&got_forwarded);
    for marker in [
        "inbound-head-sentinel",
        "HEAD-TRAILING",
        "Proxy-Authorization",
        "Proxy-Connection",
        "ignored.invalid",
        "keep-alive",
    ] {
        assert!(
            !forwarded_text.contains(marker),
            "forwarded HEAD leaked {marker}"
        );
        assert!(
            !response_text.contains(marker),
            "HEAD response leaked {marker}"
        );
    }
    let stats = wait_stats(&engine, "named plain HEAD", |s| s.proxied == 1).await;
    assert_eq!(
        stats,
        StatsSnapshot {
            accepted: 1,
            active: 0,
            direct: 0,
            rejected: 0,
            unsupported: 0,
            failed: 0,
            cancelled: 0,
            bytes_up: expected_forwarded.len() as u64,
            bytes_down: response_head.len() as u64,
            proxied: 1,
            named_failed: 0,
            handshake_bytes_up: (inbound_head.len() + 3 + connect_request.len()) as u64,
            handshake_bytes_down: (2 + success_reply.len()) as u64,
        }
    );
    let stopped = timeout(SAFETY, engine.stop()).await.expect("stop safety");
    assert_eq!(stopped.state, "stopped");
}
