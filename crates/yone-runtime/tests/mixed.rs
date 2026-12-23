use std::net::IpAddr;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::{sleep, timeout, Duration};
use yone_core::parse_config;
use yone_runtime::Engine;

async fn echo_server() -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let join = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                while let Ok(n) = stream.read(&mut buf).await {
                    if n == 0 || stream.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    (addr, join)
}

async fn wait_for(
    engine: &Engine,
    predicate: impl Fn(&yone_runtime::StatsSnapshot) -> bool,
) -> yone_runtime::StatsSnapshot {
    for _ in 0..200 {
        let stats = engine.status().stats;
        if predicate(&stats) {
            return stats;
        }
        sleep(Duration::from_millis(10)).await;
    }
    panic!("stats never reached expected state: {:?}", engine.status());
}

fn addr_port(addr: SocketAddr) -> u16 {
    addr.port()
}

#[tokio::test]
async fn lifecycle_is_idempotent_and_direct_traffic_is_counted() {
    let (echo_addr, _echo) = echo_server().await;
    let cfg = parse_config("mode: rule\nmixed-port: 0\nrules:\n  - DOMAIN,blocked.invalid,REJECT\n  - DOMAIN,named.invalid,Auto\n  - MATCH,DIRECT\nproxy-groups:\n  - {name: Auto, type: select, proxies: []}\n").unwrap();
    let engine = Engine::new(cfg);
    assert_eq!(engine.status().state, "stopped");
    assert!(engine.start().await.unwrap().mixed_address.is_some());
    let first = engine.start().await.unwrap();
    assert_eq!(first.state, "running");
    let port = first
        .mixed_address
        .as_ref()
        .unwrap()
        .rsplit_once(':')
        .unwrap()
        .1
        .parse::<u16>()
        .unwrap();
    assert_eq!(
        engine.start().await.unwrap().mixed_address,
        first.mixed_address,
        "start is idempotent"
    );
    let proxy = SocketAddr::from(([127, 0, 0, 1], port));

    // HTTP CONNECT tunnel carrying raw bytes in both directions.
    for payload in [&b"ping-yone"[..], &b"second connection"[..]] {
        let mut client = TcpStream::connect(proxy).await.unwrap();
        let connect = format!(
            "CONNECT 127.0.0.1:{} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
            addr_port(echo_addr),
            addr_port(echo_addr)
        );
        client.write_all(connect.as_bytes()).await.unwrap();
        let mut head = vec![0u8; 1024];
        let n = client.read(&mut head).await.unwrap();
        assert!(String::from_utf8_lossy(&head[..n]).starts_with("HTTP/1.1 200 "));
        client.write_all(payload).await.unwrap();
        let mut echoed = vec![0u8; payload.len()];
        timeout(Duration::from_secs(2), client.read_exact(&mut echoed))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&echoed, payload);
    }
    let stats = wait_for(&engine, |s| s.active == 0 && s.direct == 2).await;
    assert_eq!(stats.accepted, 2);
    assert_eq!(
        stats.bytes_up,
        "ping-yone".len() as u64 + "second connection".len() as u64
    );
    assert_eq!(stats.bytes_down, stats.bytes_up);
    let stopped = engine.stop().await;
    assert_eq!(
        (stopped.state.as_str(), stopped.mixed_address.as_deref()),
        ("stopped", None)
    );
    assert_eq!(engine.stop().await, stopped, "stop is idempotent");
    assert!(
        TcpStream::connect(proxy).await.is_err(),
        "port stops accepting after stop"
    );
    // Counters survive lifecycle transitions. A fresh bind can reuse the same port.
    let cfg2 = parse_config("mode: direct\nmixed-port: 0\n").unwrap();
    let other = Engine::new(cfg2);
    assert_eq!(other.status().stats.accepted, 0);
}

#[tokio::test]
async fn http_forward_rewrites_origin_request_and_relays_body() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = listener.local_addr().unwrap();
    let observed = Arc::new(tokio::sync::Mutex::new(String::new()));
    let captured = observed.clone();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut buf = Vec::new();
        let mut chunk = [0u8; 1024];
        loop {
            let n = stream.read(&mut chunk).await.unwrap();
            buf.extend_from_slice(&chunk[..n]);
            if buf.windows(4).any(|w| w == b"\r\n\r\n") || n == 0 {
                break;
            }
        }
        *captured.lock().await = String::from_utf8_lossy(&buf).into_owned();
        stream
            .write_all(
                b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\nConnection: close\r\n\r\nhello world",
            )
            .await
            .unwrap();
    });
    let engine = Engine::new(parse_config("mixed-port: 0\nrules:\n  - DOMAIN,bad.invalid,REJECT\n  - DOMAIN,unsupported.invalid,Remote\n  - MATCH,DIRECT\nproxies:\n  - {name: Remote, type: ss, password: hidden}\n").unwrap());
    let port = engine
        .start()
        .await
        .unwrap()
        .mixed_address
        .unwrap()
        .parse::<SocketAddr>()
        .unwrap()
        .port();
    let mut client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let request = format!("GET http://127.0.0.1:{}/echo?q=yone HTTP/1.1\r\nHost: ignored-host.invalid\r\nProxy-Connection: keep-alive\r\nProxy-Authorization: Basic c2VjcmV0\r\nConnection: keep-alive\r\nX-Trace: ok\r\n\r\n", origin.port());
    client.write_all(request.as_bytes()).await.unwrap();
    let mut response = Vec::new();
    timeout(Duration::from_secs(2), client.read_to_end(&mut response))
        .await
        .unwrap()
        .unwrap();
    assert!(String::from_utf8(response.clone())
        .unwrap()
        .ends_with("\r\n\r\nhello world"));
    drop(client); // Half-closed client: the proxy finishes both relay directions.
    timeout(Duration::from_secs(2), server)
        .await
        .unwrap()
        .unwrap();
    let seen = observed.lock().await.clone();
    assert!(
        seen.starts_with("GET /echo?q=yone HTTP/1.1\r\n"),
        "{seen:?}"
    );
    assert!(seen.contains(&format!("host: 127.0.0.1:{}\r\n", origin.port())));
    assert!(seen.contains("x-trace: ok\r\n"));
    assert!(seen.contains("Connection: close\r\n"));
    for removed in [
        "proxy-connection",
        "proxy-authorization",
        "c2VjcmV0",
        "keep-alive",
    ] {
        assert!(
            !seen.to_ascii_lowercase().contains(removed),
            "request leaked {removed}: {seen:?}"
        );
    }
    let stats = wait_for(&engine, |s| s.active == 0 && s.direct == 1).await;
    // Accounting includes HTTP response headers plus the 11-byte body.
    assert_eq!(stats.bytes_down, response.len() as u64);
    assert_eq!(response.len(), 69);
    assert!(stats.bytes_up > 11);
    assert_eq!(stats.failed, 0);
    engine.stop().await;
}

#[tokio::test]
async fn http_reject_named_and_malformed_are_never_forwarded() {
    let engine = Engine::new(parse_config("mixed-port: 0\nrules:\n  - DOMAIN,blocked.invalid,REJECT\n  - DOMAIN,named.invalid,Remote\n  - MATCH,DIRECT\nproxies:\n  - {name: Remote, type: ss, password: hidden}\n").unwrap());
    let port = engine
        .start()
        .await
        .unwrap()
        .mixed_address
        .unwrap()
        .parse::<SocketAddr>()
        .unwrap()
        .port();
    let cases: &[(&str, &str, &str)] = &[
        (
            "CONNECT blocked.invalid:443 HTTP/1.1\r\nHost: blocked.invalid:443\r\n\r\n",
            "HTTP/1.1 403 ",
            "blocked",
        ),
        (
            "CONNECT named.invalid:443 HTTP/1.1\r\nHost: named.invalid:443\r\n\r\n",
            "HTTP/1.1 502 ",
            "unsupported",
        ),
        (
            "GET http://blocked.invalid/ HTTP/1.1\r\nHost: blocked.invalid\r\n\r\n",
            "HTTP/1.1 403 ",
            "blocked",
        ),
        (
            "GET http://named.invalid/ HTTP/1.1\r\nHost: named.invalid\r\n\r\n",
            "HTTP/1.1 502 ",
            "unsupported",
        ),
        (
            "POST http://127.0.0.1/ HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 0\r\n\r\n",
            "HTTP/1.1 501 ",
            "failed",
        ),
        (
            "GET http://127.0.0.1/ HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 5\r\n\r\nhello",
            "HTTP/1.1 501 ",
            "failed",
        ),
        (
            "garbage without a request line\r\n\r\n",
            "HTTP/1.1 400 ",
            "failed",
        ),
    ];
    let (mut blocked, mut unsupported, mut failed) = (0u64, 0u64, 0u64);
    for (request, expected, class) in cases {
        let mut client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        client.write_all(request.as_bytes()).await.unwrap();
        let mut response = Vec::new();
        timeout(Duration::from_secs(2), client.read_to_end(&mut response))
            .await
            .unwrap()
            .unwrap();
        drop(client);
        let response = String::from_utf8(response).unwrap();
        assert!(
            response.starts_with(expected),
            "{request:?} -> {response:?}"
        );
        // Outcome accounting runs after the response is flushed; wait for this connection's increment.
        match *class {
            "blocked" => {
                blocked += 1;
                wait_for(&engine, |s| s.active == 0 && s.rejected == blocked).await;
            }
            "unsupported" => {
                unsupported += 1;
                wait_for(&engine, |s| s.active == 0 && s.unsupported == unsupported).await;
            }
            "failed" => {
                failed += 1;
                wait_for(&engine, |s| s.active == 0 && s.failed == failed).await;
            }
            _ => unreachable!(),
        }
    }
    let final_stats = wait_for(&engine, |s| s.active == 0).await;
    assert_eq!(final_stats.direct, 0);
    assert_eq!(final_stats.accepted, 7);
    assert_eq!(final_stats.failed, 3);
    assert_eq!(final_stats.bytes_up, 0);
    engine.stop().await;
}

#[tokio::test]
async fn socks5_no_auth_connect_relays_direct_and_refuses_named_targets() {
    let (echo_addr, _echo) = echo_server().await;
    let engine = Engine::new(parse_config("mixed-port: 0\nrules:\n  - DOMAIN,blocked.invalid,REJECT\n  - DOMAIN,named.invalid,Remote\n  - MATCH,DIRECT\nproxies:\n  - {name: Remote, type: ss, password: hidden}\n").unwrap());
    let port = engine
        .start()
        .await
        .unwrap()
        .mixed_address
        .unwrap()
        .parse::<SocketAddr>()
        .unwrap()
        .port();
    let proxy = ("127.0.0.1", port);

    // SOCKS5 greeting: version 5, one method, no-authentication.
    let mut client = TcpStream::connect(proxy).await.unwrap();
    client.write_all(&[5, 1, 0]).await.unwrap();
    let mut method = [0u8; 2];
    timeout(Duration::from_secs(2), client.read_exact(&mut method))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(method, [5, 0]);
    // CONNECT to IPv4 echo peer. The reply has ATYP=IPv4 and a zero bind endpoint.
    let octets = match echo_addr.ip() {
        IpAddr::V4(v) => v.octets(),
        _ => unreachable!(),
    };
    let mut request = vec![5, 1, 0, 1];
    request.extend_from_slice(&octets);
    request.extend_from_slice(&echo_addr.port().to_be_bytes());
    client.write_all(&request).await.unwrap();
    let mut reply = [0u8; 10];
    timeout(Duration::from_secs(2), client.read_exact(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(reply, [5, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    let payload = b"socks5-direct-relay";
    client.write_all(payload).await.unwrap();
    let mut echoed = vec![0u8; payload.len()];
    timeout(Duration::from_secs(2), client.read_exact(&mut echoed))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(echoed, payload);
    drop(client);
    let stats = wait_for(&engine, |s| s.active == 0 && s.direct == 1).await;
    assert_eq!(
        (stats.accepted, stats.bytes_up, stats.bytes_down),
        (1, payload.len() as u64, payload.len() as u64)
    );

    // A rejected domain gets SOCKS5 reply 0x02 (not allowed) and no upstream dial.
    let mut blocked = TcpStream::connect(proxy).await.unwrap();
    blocked.write_all(&[5, 1, 0]).await.unwrap();
    timeout(Duration::from_secs(2), blocked.read_exact(&mut method))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(method, [5, 0]);
    let host = b"blocked.invalid";
    let mut rejected = vec![5, 1, 0, 3, host.len() as u8];
    rejected.extend_from_slice(host);
    rejected.extend_from_slice(&443u16.to_be_bytes());
    blocked.write_all(&rejected).await.unwrap();
    timeout(Duration::from_secs(2), blocked.read_exact(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(reply, [5, 2, 0, 1, 0, 0, 0, 0, 0, 0]);
    drop(blocked);
    let stats = wait_for(&engine, |s| s.active == 0 && s.rejected == 1).await;
    assert_eq!((stats.direct, stats.unsupported, stats.failed), (1, 0, 0));
    let stopped = engine.stop().await;
    assert_eq!(stopped.state, "stopped");
}
