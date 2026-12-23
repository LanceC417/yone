use std::collections::HashMap;
use std::future::Future;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::task::JoinHandle;
use tokio::time::timeout;
use yone_core::parse_config;
use yone_dns::{
    decode_message, encode_message, DnsMessage, DnsTransport, NameServer, RData, RecordClass,
    RecordType, ResourceRecord, ResponseCode, TransportContext, TransportError,
    MAX_WIRE_MESSAGE_BYTES,
};
use yone_runtime::{FullEngine, FullStatsSnapshot, ImportCollisionPolicy, ImportOptions};
use yone_transport::TrustAnchors;

const IO: Duration = Duration::from_secs(4);
const SAFETY: Duration = Duration::from_secs(15);
const FAILURE_IO: Duration = Duration::from_secs(12);

fn a6(text: &str) -> Ipv6Addr {
    text.parse().unwrap()
}

#[derive(Clone)]
enum DnsReply {
    Answer {
        v4: Vec<Ipv4Addr>,
        v6: Vec<Ipv6Addr>,
        ttl: u32,
    },
    Rcode(ResponseCode),
    Drop,
}

struct DnsState {
    records: HashMap<String, DnsReply>,
    queries: Vec<QueryLog>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct QueryLog {
    transport: &'static str,
    server: SocketAddr,
    name: String,
    qtype: RecordType,
}

/// Self-contained loopback DNS authority. It speaks real UDP and TCP framed
/// DNS on separate ephemeral loopback ports and never contacts a system server.
/// UDP and TCP are distinct sockets here so policy/transport selection is
/// observable; production configuration uses the same wire server address.
struct TestDns {
    udp_addr: SocketAddr,
    tcp_addr: SocketAddr,
    state: Arc<Mutex<DnsState>>,
    tasks: Vec<JoinHandle<()>>,
}

impl TestDns {
    async fn start() -> Self {
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let udp_addr = udp.local_addr().unwrap();
        let tcp_addr = tcp.local_addr().unwrap();
        let state = Arc::new(Mutex::new(DnsState {
            records: HashMap::new(),
            queries: Vec::new(),
        }));

        let udp_state = state.clone();
        let udp_task = tokio::spawn(async move {
            let mut buf = vec![0u8; MAX_WIRE_MESSAGE_BYTES];
            loop {
                let Ok((len, peer)) = udp.recv_from(&mut buf).await else {
                    break;
                };
                let answer = {
                    let mut guard = udp_state.lock().unwrap();
                    Self::response(&mut guard, "udp", udp_addr, &buf[..len])
                };
                if let Some(answer) = answer {
                    let _ = udp.send_to(&answer, peer).await;
                }
            }
        });

        let tcp_state = state.clone();
        let tcp_task = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = tcp.accept().await else {
                    break;
                };
                let state = tcp_state.clone();
                tokio::spawn(async move {
                    loop {
                        let mut prefix = [0u8; 2];
                        let read = timeout(SAFETY, stream.read_exact(&mut prefix)).await;
                        if !matches!(read, Ok(Ok(_))) {
                            break;
                        }
                        let len = usize::from(u16::from_be_bytes(prefix));
                        if len == 0 || len > MAX_WIRE_MESSAGE_BYTES {
                            break;
                        }
                        let mut query = vec![0u8; len];
                        let read = timeout(SAFETY, stream.read_exact(&mut query)).await;
                        if !matches!(read, Ok(Ok(_))) {
                            break;
                        }
                        let answer = {
                            let mut guard = state.lock().unwrap();
                            Self::response(&mut guard, "tcp", tcp_addr, &query)
                        };
                        let Some(answer) = answer else {
                            break;
                        };
                        let send = async {
                            stream
                                .write_all(&(answer.len() as u16).to_be_bytes())
                                .await?;
                            stream.write_all(&answer).await?;
                            stream.flush().await
                        };
                        if !matches!(timeout(SAFETY, send).await, Ok(Ok(()))) {
                            break;
                        }
                    }
                });
            }
        });

        Self {
            udp_addr,
            tcp_addr,
            state,
            tasks: vec![udp_task, tcp_task],
        }
    }

    fn response(
        state: &mut DnsState,
        transport: &'static str,
        server: SocketAddr,
        query: &[u8],
    ) -> Option<Vec<u8>> {
        let request = decode_message(query).ok()?;
        let question = request.questions.first()?.clone();
        let name = question.name.as_str().to_ascii_lowercase();
        state.queries.push(QueryLog {
            transport,
            server,
            name: name.clone(),
            qtype: question.qtype,
        });
        let configured = state
            .records
            .get(&name)
            .cloned()
            .unwrap_or(DnsReply::Rcode(ResponseCode::NxDomain));
        let (rcode, answers) = match configured {
            DnsReply::Drop => return None,
            DnsReply::Rcode(rcode) => (rcode, Vec::new()),
            DnsReply::Answer { v4, v6, ttl } => {
                let mut answers = Vec::new();
                if question.qtype == RecordType::A {
                    for ip in v4 {
                        answers.push(ResourceRecord {
                            name: question.name.clone(),
                            record_type: RecordType::A,
                            class: RecordClass::IN,
                            ttl,
                            rdata: RData::A(ip),
                        });
                    }
                } else if question.qtype == RecordType::AAAA {
                    for ip in v6 {
                        answers.push(ResourceRecord {
                            name: question.name.clone(),
                            record_type: RecordType::AAAA,
                            class: RecordClass::IN,
                            ttl,
                            rdata: RData::AAAA(ip),
                        });
                    }
                }
                (ResponseCode::NoError, answers)
            }
        };
        let mut response = DnsMessage::query(request.id, question.name, question.qtype);
        response.flags.set_qr(true);
        response.flags.set_authoritative(true);
        response.flags.set_recursion_available(true);
        response.set_rcode(rcode);
        response.answers = answers;
        encode_message(&response).ok()
    }

    fn set_answer(&self, name: &str, v4: &[Ipv4Addr], v6: &[Ipv6Addr], ttl: u32) {
        self.state.lock().unwrap().records.insert(
            name.to_string(),
            DnsReply::Answer {
                v4: v4.to_vec(),
                v6: v6.to_vec(),
                ttl,
            },
        );
    }

    fn set_rcode(&self, name: &str, rcode: ResponseCode) {
        self.state
            .lock()
            .unwrap()
            .records
            .insert(name.to_string(), DnsReply::Rcode(rcode));
    }

    fn set_drop(&self, name: &str) {
        self.state
            .lock()
            .unwrap()
            .records
            .insert(name.to_string(), DnsReply::Drop);
    }

    fn queries(&self) -> Vec<QueryLog> {
        self.state.lock().unwrap().queries.clone()
    }

    fn clear_queries(&self) {
        self.state.lock().unwrap().queries.clear();
    }

    fn close(self) {
        for task in self.tasks {
            task.abort();
        }
    }
}

fn source(proxies: &str, dns: &str, rules: &str) -> String {
    format!(
        "yone-profile: full-v2\nmode: rule\nmixed-port: 0\nbind-address: 127.0.0.1\nlog-level: info\n{proxies}{dns}rules:\n{rules}"
    )
}

fn dns_udp(address: SocketAddr, extra: &str) -> String {
    format!("dns:\n  enable: true\n  nameserver:\n    - udp://{address}\n{extra}")
}

fn direct_dns_source(address: SocketAddr) -> String {
    source("", &dns_udp(address, ""), "  - MATCH,DIRECT\n")
}

fn engine_for(source: &str) -> FullEngine {
    let config = parse_config(source)
        .unwrap_or_else(|error| panic!("fixture rejected {}: {}", error.code, error.message));
    FullEngine::new(config)
}

async fn started(source: &str) -> (FullEngine, SocketAddr) {
    let engine = engine_for(source);
    let status = timeout(IO, engine.start())
        .await
        .expect("start timeout")
        .expect("start failed");
    assert_eq!(status.state, "running");
    let address: SocketAddr = status
        .mixed_address
        .expect("mixed address")
        .parse()
        .unwrap();
    assert!(address.ip().is_loopback());
    (engine, address)
}

async fn stop(engine: FullEngine) {
    let status = timeout(IO, engine.stop()).await.expect("stop timeout");
    assert_eq!(status.state, "stopped");
    assert_eq!(engine.status().mixed_address, None);
}

async fn read_exact_timed(stream: &mut TcpStream, bytes: &mut [u8], limit: Duration) {
    timeout(limit, stream.read_exact(bytes))
        .await
        .expect("read timeout")
        .expect("unexpected EOF");
}

async fn read_head(stream: &mut TcpStream, limit: Duration) -> Vec<u8> {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        assert!(head.len() < 32 * 1024, "oversized response head");
        let mut one = [0u8; 1];
        read_exact_timed(stream, &mut one, limit).await;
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
    fn count(&self) -> usize {
        self.hits.load(Ordering::SeqCst)
    }

    fn close(self) {
        self.handle.abort();
    }
}

async fn http_connect(proxy: SocketAddr, authority: &str) -> (TcpStream, Vec<u8>) {
    http_connect_with_limit(proxy, authority, IO).await
}

async fn http_connect_with_limit(
    proxy: SocketAddr,
    authority: &str,
    limit: Duration,
) -> (TcpStream, Vec<u8>) {
    let mut stream = timeout(IO, TcpStream::connect(proxy))
        .await
        .unwrap()
        .unwrap();
    let request = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n");
    timeout(IO, stream.write_all(request.as_bytes()))
        .await
        .unwrap()
        .unwrap();
    let head = read_head(&mut stream, limit).await;
    (stream, head)
}

fn socks_address(host: &str, port: u16) -> Vec<u8> {
    let mut message = vec![5, 1, 0];
    if let Ok(ip) = host.parse::<Ipv4Addr>() {
        message.push(1);
        message.extend_from_slice(&ip.octets());
    } else {
        assert!(host.len() <= 255);
        message.push(3);
        message.push(host.len() as u8);
        message.extend_from_slice(host.as_bytes());
    }
    message.extend_from_slice(&port.to_be_bytes());
    message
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
    read_exact_timed(&mut stream, &mut greeting, IO).await;
    assert_eq!(greeting, [5, 0]);
    timeout(IO, stream.write_all(&socks_address(host, port)))
        .await
        .unwrap()
        .unwrap();
    let mut reply = [0u8; 10];
    read_exact_timed(&mut stream, &mut reply, IO).await;
    assert_eq!(reply[0], 5);
    assert_eq!(reply[2..], [0, 1, 0, 0, 0, 0, 0, 0]);
    (stream, reply)
}

/// Successful HTTP CONNECT tunnel through the mixed inbound, checks echoed
/// bytes, and returns only after the terminal direct/proxied/failed accounting
/// for this closed session is visible.
async fn tunnel_ping(
    engine: &FullEngine,
    proxy: SocketAddr,
    authority: &str,
    payload: &[u8],
    label: &str,
    done: impl Fn(&FullStatsSnapshot) -> bool,
) -> FullStatsSnapshot {
    let (mut tunnel, head) = http_connect(proxy, authority).await;
    assert!(
        head.starts_with(b"HTTP/1.1 200 "),
        "{label}: {}",
        String::from_utf8_lossy(&head)
    );
    timeout(IO, tunnel.write_all(payload))
        .await
        .unwrap()
        .unwrap();
    let mut echoed = vec![0u8; payload.len()];
    read_exact_timed(&mut tunnel, &mut echoed, IO).await;
    assert_eq!(echoed, payload, "{label}: echoed payload");
    let _ = tunnel.shutdown().await;
    drop(tunnel);
    wait_stats(engine, label, done).await
}

async fn socks_ping(
    engine: &FullEngine,
    proxy: SocketAddr,
    host: &str,
    port: u16,
    payload: &[u8],
    label: &str,
    done: impl Fn(&FullStatsSnapshot) -> bool,
) -> FullStatsSnapshot {
    let (mut tunnel, reply) = socks_connect(proxy, host, port).await;
    assert_eq!(reply[1], 0, "{label}: SOCKS5 connect failed");
    timeout(IO, tunnel.write_all(payload))
        .await
        .unwrap()
        .unwrap();
    let mut echoed = vec![0u8; payload.len()];
    read_exact_timed(&mut tunnel, &mut echoed, IO).await;
    assert_eq!(echoed, payload, "{label}: echoed payload");
    let _ = tunnel.shutdown().await;
    drop(tunnel);
    wait_stats(engine, label, done).await
}

async fn plain_http_ping(
    engine: &FullEngine,
    proxy: SocketAddr,
    authority: &str,
    path: &str,
    done: impl Fn(&FullStatsSnapshot) -> bool,
) -> FullStatsSnapshot {
    let mut client = timeout(IO, TcpStream::connect(proxy))
        .await
        .unwrap()
        .unwrap();
    let request = format!(
        "GET http://{authority}{path} HTTP/1.1\r\nHost: {authority}\r\nProxy-Connection: close\r\nConnection: close\r\n\r\n"
    );
    timeout(IO, client.write_all(request.as_bytes()))
        .await
        .unwrap()
        .unwrap();
    let _ = client.shutdown().await;
    let response = read_to_end_timed(&mut client).await;
    drop(client);
    let text = String::from_utf8_lossy(&response);
    assert!(
        text.starts_with(&format!("GET {path} HTTP/1.1\r\n")),
        "origin-form rewrite through DNS-resolved DIRECT: {text:?}"
    );
    assert!(
        text.to_ascii_lowercase()
            .contains(&format!("host: {}", authority.to_ascii_lowercase())),
        "rewritten Host header: {text:?}"
    );
    wait_stats(engine, "plain HTTP DIRECT after DNS lookup", done).await
}

fn assert_no_termination_fallback(
    stats: &FullStatsSnapshot,
    label: &str,
    expected: impl Fn(&FullStatsSnapshot) -> bool,
) {
    assert!(expected(stats), "{label}: wrong counters {stats:?}");
    assert!(stats.is_conserved(), "{label}: unconserved {stats:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dns_resolved_ip_drives_ip_rules_and_real_direct_dial_over_all_inbounds() {
    let dns = TestDns::start().await;
    dns.set_answer("direct.dns.test", &[Ipv4Addr::LOCALHOST], &[], 30);
    let echo = spawn_echo().await;
    let rules = "  - IP-CIDR,127.0.0.1/32,DIRECT\n  - MATCH,REJECT\n";
    let source = source("", &dns_udp(dns.udp_addr, ""), rules);
    let (engine, proxy) = started(&source).await;

    // explain is deliberately read-only: it cannot invent resolved_ips and
    // therefore leaves IP rules unavailable both before and after caching.
    let explain_before = engine.explain("direct.dns.test", 443).unwrap();
    assert_eq!(explain_before["reason"], "ROUTE_CONTEXT_UNAVAILABLE");
    assert_eq!(explain_before["executable"], false);
    assert_eq!(
        explain_before["unavailable_fields"],
        serde_json::json!(["resolved_ips"])
    );
    // The preliminary action can name the final fallback rule; the structured
    // reason, unavailable_fields and non-executable flag make clear that the
    // IP rule was not evaluated. No plan is offered.
    assert_eq!(explain_before["action"], "REJECT");
    assert!(explain_before["plan"].is_null());
    assert!(dns.queries().is_empty(), "explain performed DNS I/O");

    let port = echo.addr.port();
    let authority = format!("direct.dns.test:{port}");
    let stats = tunnel_ping(
        &engine,
        proxy,
        &authority,
        b"http-connect-via-resolved-ip",
        "HTTP CONNECT after DNS",
        |s| s.legacy.direct == 1,
    )
    .await;
    assert_eq!(stats.legacy.failed, 0);
    assert_eq!(stats.legacy.rejected, 0);
    assert_eq!(echo.count(), 1);

    let explain_after = engine.explain("direct.dns.test", 443).unwrap();
    assert_eq!(explain_after, explain_before);
    assert_eq!(dns.queries().len(), 1, "explain/recheck did not add I/O");

    let stats = socks_ping(
        &engine,
        proxy,
        "direct.dns.test",
        port,
        b"socks5-connect-via-resolved-ip",
        "SOCKS5 after DNS",
        |s| s.legacy.direct == 2,
    )
    .await;
    assert_eq!(stats.legacy.failed, 0);
    assert_eq!(echo.count(), 2);

    let stats = plain_http_ping(
        &engine,
        proxy,
        &authority,
        "/dns-resolved-origin-form?q=1",
        |s| s.legacy.direct == 3,
    )
    .await;
    assert_eq!(stats.legacy.direct, 3);
    assert_eq!(stats.legacy.failed, 0);
    assert_eq!(stats.legacy.rejected, 0);
    assert_eq!(stats.legacy.accepted, 3);
    assert_eq!(echo.count(), 3, "all three inbounds reached the real echo");

    let queries = dns.queries();
    assert_eq!(
        queries,
        vec![QueryLog {
            transport: "udp",
            server: dns.udp_addr,
            name: "direct.dns.test".to_string(),
            qtype: RecordType::A,
        }],
        "ipv6 defaults off and the positive cache serves the other sessions"
    );
    assert!(queries.iter().all(|query| query.qtype != RecordType::AAAA));

    stop(engine).await;
    echo.close();
    dns.close();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn resolved_ip_reject_rule_refuses_http_and_socks_before_dialing() {
    let dns = TestDns::start().await;
    dns.set_answer("blocked.dns.test", &[Ipv4Addr::LOCALHOST], &[], 30);
    let echo = spawn_echo().await;
    let rules = "  - IP-CIDR,127.0.0.1/32,REJECT\n  - MATCH,DIRECT\n";
    let source = source("", &dns_udp(dns.udp_addr, ""), rules);
    let (engine, proxy) = started(&source).await;

    let (blocked_http, head) =
        http_connect(proxy, &format!("blocked.dns.test:{}", echo.addr.port())).await;
    assert!(
        head.starts_with(b"HTTP/1.1 403 "),
        "IP rule must reject after DNS resolution: {}",
        String::from_utf8_lossy(&head)
    );
    drop(blocked_http);
    let stats = wait_stats(&engine, "HTTP IP REJECT", |s| s.legacy.rejected == 1).await;
    assert_no_termination_fallback(&stats, "HTTP IP REJECT", |s| {
        s.legacy.direct == 0 && s.legacy.failed == 0
    });

    let (blocked_socks, reply) = socks_connect(proxy, "blocked.dns.test", echo.addr.port()).await;
    assert_eq!(reply[1], 2, "SOCKS5 rule rejection is REP=2");
    drop(blocked_socks);
    let stats = wait_stats(&engine, "SOCKS IP REJECT", |s| s.legacy.rejected == 2).await;
    assert_no_termination_fallback(&stats, "SOCKS IP REJECT", |s| {
        s.legacy.direct == 0 && s.legacy.failed == 0
    });
    assert_eq!(stats.legacy.accepted, 2);

    assert_eq!(
        echo.count(),
        0,
        "rejected routes never reached the echo target"
    );
    assert_eq!(
        dns.queries(),
        vec![QueryLog {
            transport: "udp",
            server: dns.udp_addr,
            name: "blocked.dns.test".to_string(),
            qtype: RecordType::A,
        }],
        "the second session reused the positive cache"
    );

    stop(engine).await;
    echo.close();
    dns.close();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dns_exact_hosts_exact_policy_and_tcp_nameserver_are_executed() {
    let udp_default = TestDns::start().await;
    let tcp_policy = TestDns::start().await;
    let loopback = [Ipv4Addr::LOCALHOST];
    udp_default.set_answer("sub.policy.dns.test", &loopback, &[], 30);
    udp_default.set_answer("default.dns.test", &loopback, &[], 30);
    tcp_policy.set_answer("policy.dns.test", &loopback, &[], 30);
    let echo = spawn_echo().await;

    let dns = format!(
        "dns:\n  enable: true\n  nameserver:\n    - udp://{}\n  nameserver-policy:\n    \"policy.dns.test\":\n      - tcp://{}\n  hosts:\n    \"exact.hosts.dns.test\":\n      - 127.0.0.1\n",
        udp_default.udp_addr, tcp_policy.tcp_addr
    );
    let source = source("", &dns, "  - MATCH,DIRECT\n");
    let (engine, proxy) = started(&source).await;
    let port = echo.addr.port();

    // Exact hosts entry: no wire query at all.
    let stats = tunnel_ping(
        &engine,
        proxy,
        &format!("exact.hosts.dns.test:{port}"),
        b"exact-hosts-local-data",
        "exact hosts",
        |s| s.legacy.direct == 1,
    )
    .await;
    assert_eq!(stats.legacy.failed, 0);
    assert!(udp_default.queries().is_empty());
    assert!(tcp_policy.queries().is_empty());

    // Exact nameserver-policy entry routes that name to the TCP server.
    let stats = tunnel_ping(
        &engine,
        proxy,
        &format!("policy.dns.test:{port}"),
        b"exact-policy-tcp-data",
        "exact policy over TCP",
        |s| s.legacy.direct == 2,
    )
    .await;
    assert_eq!(stats.legacy.failed, 0);
    assert!(udp_default.queries().is_empty());
    assert_eq!(
        tcp_policy.queries(),
        vec![QueryLog {
            transport: "tcp",
            server: tcp_policy.tcp_addr,
            name: "policy.dns.test".to_string(),
            qtype: RecordType::A,
        }]
    );

    // The implemented policy scope is exact: a child name goes to default UDP.
    let stats = tunnel_ping(
        &engine,
        proxy,
        &format!("sub.policy.dns.test:{port}"),
        b"policy-exact-does-not-match-child",
        "policy non-match falls to default",
        |s| s.legacy.direct == 3,
    )
    .await;
    assert_eq!(stats.legacy.failed, 0);
    assert_eq!(
        tcp_policy.queries().len(),
        1,
        "policy server was not used for a non-exact name"
    );

    let stats = tunnel_ping(
        &engine,
        proxy,
        &format!("default.dns.test:{port}"),
        b"default-udp-server-data",
        "default UDP server",
        |s| s.legacy.direct == 4,
    )
    .await;
    assert_eq!(stats.legacy.direct, 4);
    assert_eq!(stats.legacy.failed, 0);
    assert_eq!(stats.legacy.rejected, 0);
    assert_eq!(echo.count(), 4);
    assert_eq!(
        udp_default.queries(),
        vec![
            QueryLog {
                transport: "udp",
                server: udp_default.udp_addr,
                name: "sub.policy.dns.test".to_string(),
                qtype: RecordType::A,
            },
            QueryLog {
                transport: "udp",
                server: udp_default.udp_addr,
                name: "default.dns.test".to_string(),
                qtype: RecordType::A,
            },
        ]
    );

    stop(engine).await;
    echo.close();
    udp_default.close();
    tcp_policy.close();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ipv6_switch_controls_aaaa_queries_and_filtered_results() {
    let dns = TestDns::start().await;
    dns.set_answer(
        "dual.dns.test",
        &[Ipv4Addr::LOCALHOST],
        &[a6("2001:db8::1")],
        30,
    );
    dns.set_answer("v6only.dns.test", &[], &[a6("2001:db8::1")], 30);
    let echo = spawn_echo().await;

    // ipv6: false is explicit here; it must never send AAAA and must not return
    // an IPv6-only answer as a usable direct destination.
    let source_off = source(
        "",
        &dns_udp(dns.udp_addr, "  ipv6: false\n"),
        "  - MATCH,DIRECT\n",
    );
    let (engine_off, proxy) = started(&source_off).await;
    let stats = tunnel_ping(
        &engine_off,
        proxy,
        &format!("dual.dns.test:{}", echo.addr.port()),
        b"dual-stack-record-v4-when-ipv6-off",
        "dual with ipv6 false",
        |s| s.legacy.direct == 1,
    )
    .await;
    assert_eq!(stats.legacy.failed, 0);

    let (refused, head) =
        http_connect(proxy, &format!("v6only.dns.test:{}", echo.addr.port())).await;
    assert!(
        head.starts_with(b"HTTP/1.1 502 "),
        "AAAA-only record cannot resolve with ipv6 disabled: {}",
        String::from_utf8_lossy(&head)
    );
    drop(refused);
    let stats = wait_stats(&engine_off, "AAAA-only with ipv6 false", |s| {
        s.legacy.failed == 1 && s.legacy.direct == 1
    })
    .await;
    assert_eq!(stats.legacy.active, 0);
    assert_eq!(echo.count(), 1);

    let measured = dns.queries();
    assert_eq!(
        measured,
        vec![
            QueryLog {
                transport: "udp",
                server: dns.udp_addr,
                name: "dual.dns.test".to_string(),
                qtype: RecordType::A,
            },
            QueryLog {
                transport: "udp",
                server: dns.udp_addr,
                name: "v6only.dns.test".to_string(),
                qtype: RecordType::A,
            },
        ],
        "ipv6:false sends A only, including for the AAAA-only name"
    );
    assert!(measured.iter().all(|query| query.qtype != RecordType::AAAA));
    stop(engine_off).await;

    // ipv6: true performs both lookups and carries the v4 A through to the
    // real dual-stack direct dial. The fixture echo is IPv4 loopback only.
    dns.clear_queries();
    let source_on = source(
        "",
        &dns_udp(dns.udp_addr, "  ipv6: true\n"),
        "  - MATCH,DIRECT\n",
    );
    let (engine_on, proxy_on) = started(&source_on).await;
    let stats = tunnel_ping(
        &engine_on,
        proxy_on,
        &format!("dual.dns.test:{}", echo.addr.port()),
        b"dual-stack-record-with-ipv6-on",
        "dual with ipv6 true",
        |s| s.legacy.direct == 1,
    )
    .await;
    assert_eq!(stats.legacy.failed, 0);
    assert_eq!(echo.count(), 2);
    let measured = dns.queries();
    assert_eq!(measured.len(), 2, "one A and one AAAA query: {measured:?}");
    assert!(measured.iter().all(|query| {
        query.transport == "udp" && query.server == dns.udp_addr && query.name == "dual.dns.test"
    }));
    assert!(measured.iter().any(|query| query.qtype == RecordType::A));
    assert!(measured.iter().any(|query| query.qtype == RecordType::AAAA));

    stop(engine_on).await;
    echo.close();
    dns.close();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dns_cache_lives_in_published_snapshot_and_cache_false_bypasses_it() {
    let dns = TestDns::start().await;
    dns.set_answer("cache.dns.test", &[Ipv4Addr::LOCALHOST], &[], 60);
    let echo = spawn_echo().await;
    let reload_source = direct_dns_source(dns.udp_addr);
    let (engine, proxy) = started(&reload_source).await;
    let address = format!("cache.dns.test:{}", echo.addr.port());

    let stats = tunnel_ping(
        &engine,
        proxy,
        &address,
        b"first-positive-cache-fill",
        "fill positive cache",
        |s| s.legacy.direct == 1,
    )
    .await;
    assert_eq!(stats.legacy.failed, 0);
    assert_eq!(dns.queries().len(), 1);

    // The real authority now says NXDOMAIN, while the cached positive record's
    // TTL is still live. A second session must use that cached answer.
    dns.set_rcode("cache.dns.test", ResponseCode::NxDomain);
    let stats = tunnel_ping(
        &engine,
        proxy,
        &address,
        b"second-session-served-from-cache",
        "positive cache hit",
        |s| s.legacy.direct == 2,
    )
    .await;
    assert_eq!(stats.legacy.failed, 0);
    assert_eq!(echo.count(), 2);
    assert_eq!(dns.queries().len(), 1, "cache hit went to the wire");

    // A successful reload builds a new resolver/cache with the new snapshot.
    let reload = engine.reload_config(&reload_source).unwrap();
    assert_eq!((reload.previous_generation, reload.generation), (1, 2));
    assert_eq!(engine.config_generation(), 2);
    assert_eq!(engine.status().generation, 2);
    assert_eq!(
        engine.status().mixed_address.as_deref(),
        Some(proxy.to_string().as_str())
    );

    let (third, head) = http_connect(proxy, &address).await;
    assert!(
        head.starts_with(b"HTTP/1.1 502 "),
        "fresh cache cannot reuse the previous snapshot's positive answer: {}",
        String::from_utf8_lossy(&head)
    );
    drop(third);
    let stats = wait_stats(&engine, "post-reload NXDOMAIN", |s| {
        s.legacy.failed == 1 && s.legacy.direct == 2
    })
    .await;
    assert_eq!(stats.legacy.active, 0);
    assert_eq!(echo.count(), 2, "NXDOMAIN did not dial the origin");
    let measured = dns.queries();
    assert_eq!(
        measured.len(),
        2,
        "fresh cache re-queried the authority: {measured:?}"
    );
    assert_eq!(measured[1].name, "cache.dns.test");
    stop(engine).await;

    // cache:false forwards each session's lookup; two successful requests need
    // two real queries and two real direct dials.
    dns.set_answer("cache.dns.test", &[Ipv4Addr::LOCALHOST], &[], 60);
    dns.clear_queries();
    let uncached_source = source(
        "",
        &dns_udp(dns.udp_addr, "  cache: false\n"),
        "  - MATCH,DIRECT\n",
    );
    let (uncached, proxy) = started(&uncached_source).await;
    let stats = tunnel_ping(
        &uncached,
        proxy,
        &address,
        b"uncached-first",
        "cache disabled first",
        |s| s.legacy.direct == 1,
    )
    .await;
    assert_eq!(stats.legacy.failed, 0);
    assert_eq!(dns.queries().len(), 1);
    let stats = tunnel_ping(
        &uncached,
        proxy,
        &address,
        b"uncached-second",
        "cache disabled second",
        |s| s.legacy.direct == 2,
    )
    .await;
    assert_eq!(stats.legacy.failed, 0);
    assert_eq!(stats.legacy.direct, 2);
    assert_eq!(echo.count(), 4);
    assert_eq!(
        dns.queries(),
        vec![
            QueryLog {
                transport: "udp",
                server: dns.udp_addr,
                name: "cache.dns.test".to_string(),
                qtype: RecordType::A,
            },
            QueryLog {
                transport: "udp",
                server: dns.udp_addr,
                name: "cache.dns.test".to_string(),
                qtype: RecordType::A,
            },
        ],
        "cache:false must query for every separately resolved session"
    );

    stop(uncached).await;
    echo.close();
    dns.close();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nxdomain_and_servfail_fail_closed_without_system_lookup_or_direct_dial() {
    let dns = TestDns::start().await;
    // System resolution of localhost would connect to the loopback echo. A
    // runtime that fell back to it after DNS failure would report success and
    // increment the echo counter.
    dns.set_rcode("localhost", ResponseCode::NxDomain);
    dns.set_rcode("nx.dns.test", ResponseCode::NxDomain);
    dns.set_rcode("servfail.dns.test", ResponseCode::ServFail);
    let echo = spawn_echo().await;
    let (engine, proxy) = started(&direct_dns_source(dns.udp_addr)).await;
    let echo_authority = format!("localhost:{}", echo.addr.port());

    let (first, head) = http_connect(proxy, &echo_authority).await;
    assert!(
        head.starts_with(b"HTTP/1.1 502 "),
        "NXDOMAIN for a locally resolvable name must not reach the OS resolver: {}",
        String::from_utf8_lossy(&head)
    );
    drop(first);
    let stats = wait_stats(&engine, "localhost NXDOMAIN", |s| s.legacy.failed == 1).await;
    assert_no_termination_fallback(&stats, "localhost NXDOMAIN", |s| {
        s.legacy.direct == 0 && s.legacy.proxied == 0
    });

    let (second, head) = http_connect(proxy, &format!("nx.dns.test:{}", echo.addr.port())).await;
    assert!(head.starts_with(b"HTTP/1.1 502 "));
    drop(second);
    let stats = wait_stats(&engine, "NXDOMAIN", |s| s.legacy.failed == 2).await;
    assert_eq!(stats.legacy.direct, 0);

    let (third, head) =
        http_connect(proxy, &format!("servfail.dns.test:{}", echo.addr.port())).await;
    assert!(head.starts_with(b"HTTP/1.1 502 "));
    drop(third);
    let stats = wait_stats(&engine, "SERVFAIL", |s| s.legacy.failed == 3).await;
    assert_eq!(stats.legacy.direct, 0);

    // SOCKS5 reports resolver errors as general failure REP=1 and never dials.
    let (fourth, reply) = socks_connect(proxy, "nx.dns.test", echo.addr.port()).await;
    assert_eq!(reply[1], 1, "SOCKS5 resolver failure is REP=1");
    drop(fourth);
    let stats = wait_stats(&engine, "SOCKS5 NXDOMAIN", |s| s.legacy.failed == 4).await;
    assert_no_termination_fallback(&stats, "SOCKS5 NXDOMAIN", |s| {
        s.legacy.direct == 0 && s.legacy.proxied == 0 && s.legacy.rejected == 0
    });
    assert_eq!(stats.legacy.accepted, 4);
    assert_eq!(echo.count(), 0, "failed DNS never dialed the loopback echo");

    let measured = dns.queries();
    assert!(measured.len() >= 3, "wire queries: {measured:?}");
    assert!(measured.iter().all(|query| {
        query.transport == "udp" && query.server == dns.udp_addr && query.qtype == RecordType::A
    }));
    for expected in ["localhost", "nx.dns.test", "servfail.dns.test"] {
        assert!(
            measured.iter().any(|query| query.name == expected),
            "missing wire query for {expected}: {measured:?}"
        );
    }

    stop(engine).await;
    echo.close();
    dns.close();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dns_request_timeout_fails_closed_without_system_lookup_or_direct_dial() {
    let dns = TestDns::start().await;
    // The resolver sends for localhost, but this authority deliberately drops
    // it. Only the runtime's own DNS timeout ends the wait.
    dns.set_drop("localhost");
    let echo = spawn_echo().await;
    let (engine, proxy) = started(&direct_dns_source(dns.udp_addr)).await;

    let began = Instant::now();
    let (mut refused, head) = http_connect_with_limit(
        proxy,
        &format!("localhost:{}", echo.addr.port()),
        FAILURE_IO,
    )
    .await;
    let elapsed = began.elapsed();
    assert!(
        head.starts_with(b"HTTP/1.1 502 "),
        "DNS timeout must fail rather than connect through OS resolution: {}",
        String::from_utf8_lossy(&head)
    );
    let _ = refused.shutdown().await;
    drop(refused);
    let stats = wait_stats(&engine, "DNS request timeout", |s| s.legacy.failed == 1).await;
    assert_eq!(stats.legacy.active, 0);
    assert_no_termination_fallback(&stats, "DNS request timeout", |s| {
        s.legacy.direct == 0 && s.legacy.proxied == 0 && s.legacy.rejected == 0
    });
    assert_eq!(
        echo.count(),
        0,
        "timed-out DNS never dialed the echo target"
    );
    assert!(
        elapsed >= Duration::from_secs(4) && elapsed < Duration::from_secs(10),
        "expected the configured DNS request timeout before failing, elapsed={elapsed:?}"
    );
    assert_eq!(
        dns.queries(),
        vec![QueryLog {
            transport: "udp",
            server: dns.udp_addr,
            name: "localhost".to_string(),
            qtype: RecordType::A,
        }],
        "the real DNS authority observed the query that was then dropped"
    );

    stop(engine).await;
    echo.close();
    dns.close();
}

fn dns_field(server: &str, extra: &str) -> String {
    format!("dns:\n  enable: true\n  nameserver:\n    - {server}\n{extra}")
}

fn rejected_dns_cases(server: SocketAddr) -> Vec<(&'static str, String, &'static str)> {
    let uri = format!("udp://{server}");
    let only = |entries: &[&str]| {
        let mut out = String::from("dns:\n  enable: true\n  nameserver:\n");
        for entry in entries {
            out.push_str(&format!("    - {entry}\n"));
        }
        out
    };
    let mut cases: Vec<(&'static str, String, &'static str)> = vec![
        (
            "fake-ip enhanced-mode",
            dns_field(&uri, "  enhanced-mode: fake-ip\n"),
            "UNSUPPORTED_DNS_FEATURE",
        ),
        (
            "redir-host enhanced-mode",
            dns_field(&uri, "  enhanced-mode: redir-host\n"),
            "UNSUPPORTED_DNS_FEATURE",
        ),
        (
            "respect-rules true",
            dns_field(&uri, "  respect-rules: true\n"),
            "UNSUPPORTED_DNS_FEATURE",
        ),
        (
            "default-nameserver bootstrap",
            dns_field(&uri, "  default-nameserver:\n    - 1.1.1.1\n"),
            "UNSUPPORTED_DNS_FEATURE",
        ),
        (
            "fallback list",
            dns_field(&uri, "  fallback:\n    - 1.1.1.1:53\n"),
            "UNSUPPORTED_DNS_FEATURE",
        ),
        (
            "fallback-filter geoip disabled",
            dns_field(&uri, "  fallback-filter:\n    geoip: false\n"),
            "UNSUPPORTED_DNS_FEATURE",
        ),
        (
            "fallback-filter geoip-code override",
            dns_field(&uri, "  fallback-filter:\n    geoip-code: US\n"),
            "UNSUPPORTED_DNS_FEATURE",
        ),
        (
            "fallback-filter ipcidr",
            dns_field(
                &uri,
                "  fallback-filter:\n    ipcidr:\n      - 10.0.0.0/8\n",
            ),
            "UNSUPPORTED_DNS_FEATURE",
        ),
        (
            "fallback-filter domain",
            dns_field(
                &uri,
                "  fallback-filter:\n    domain:\n      - '+.example.test'\n",
            ),
            "UNSUPPORTED_DNS_FEATURE",
        ),
        (
            "DNS listener override",
            dns_field(&uri, "  listen: 127.0.0.1:1054\n"),
            "UNSUPPORTED_DNS_FEATURE",
        ),
        (
            "quic nameserver",
            only(&["quic://127.0.0.1:853"]),
            "UNSUPPORTED_DNS_FEATURE",
        ),
        (
            "DoH hostname without bootstrap",
            only(&["https://dns.example.test/dns-query"]),
            "UNSUPPORTED_DNS_FEATURE",
        ),
        (
            "DoT hostname without bootstrap",
            only(&["tls://dns.example.test:853"]),
            "UNSUPPORTED_DNS_FEATURE",
        ),
        (
            "wildcard hosts",
            dns_field(&uri, "  hosts:\n    \"*.hosts.dns.test\":\n      - 127.0.0.1\n"),
            "UNSUPPORTED_DNS_FEATURE",
        ),
        (
            "policy server with DoH hostname",
            dns_field(
                &uri,
                "  nameserver-policy:\n    \"policy.dns.test\":\n      - https://dns.example.test/dns-query\n",
            ),
            "UNSUPPORTED_DNS_FEATURE",
        ),
        (
            "enabled without nameservers",
            "dns:\n  enable: true\n".to_owned(),
            "UNSUPPORTED_PROFILE_FEATURE",
        ),
    ];
    // Every one of these is valid core full-v2 input. This is a runtime
    // mapping decision, not a core parser rejection or a silent omission.
    for pattern in [
        "+.policy.dns.test",
        "*.policy.dns.test",
        ".policy.dns.test",
        "policy.dns.test*",
        "www.*",
        "rule-set:geosite-test",
    ] {
        cases.push((
            "non-exact nameserver-policy pattern",
            dns_field(
                &uri,
                &format!("  nameserver-policy:\n    \"{pattern}\":\n      - {uri}\n"),
            ),
            "UNSUPPORTED_DNS_FEATURE",
        ));
    }
    cases
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unsupported_dns_fields_are_rejected_atomically_at_start_and_reload() {
    let dns = TestDns::start().await;
    let cases = rejected_dns_cases(dns.udp_addr);
    assert!(cases.len() >= 20, "rejection matrix must stay broad");
    for (label, dns_yaml, expected) in &cases {
        let candidate = source("", dns_yaml, "  - MATCH,DIRECT\n");
        let config = parse_config(&candidate).unwrap_or_else(|error| {
            panic!(
                "core fixture for {label} must parse: {} {}",
                error.code, error.message
            )
        });
        let engine = FullEngine::new(config);
        let error = timeout(IO, engine.start())
            .await
            .unwrap_or_else(|_| panic!("{label}: start timed out"))
            .expect_err(&format!(
                "{label}: unsupported DNS field was silently accepted"
            ));
        assert_eq!(error.code, *expected, "{label}: {}", error.message);
        assert!(
            !error.message.contains("dns.example.test") && !error.message.contains("127.0.0.1"),
            "{label}: error message must not echo endpoint/config material: {}",
            error.message
        );
        let status = engine.status();
        assert_eq!(
            status.state, "stopped",
            "{label}: rejected start changed state"
        );
        assert_eq!(
            status.mixed_address, None,
            "{label}: rejected start bound mixed"
        );
    }
    assert!(
        dns.queries().is_empty(),
        "rejected starts never queried DNS"
    );

    let answered = "stable.dns.test";
    dns.set_answer(answered, &[Ipv4Addr::LOCALHOST], &[], 60);
    let echo = spawn_echo().await;
    let good_source = direct_dns_source(dns.udp_addr);
    let (engine, proxy) = started(&good_source).await;
    let authority = format!("{answered}:{}", echo.addr.port());
    let stats = tunnel_ping(
        &engine,
        proxy,
        &authority,
        b"before-rejected-reloads",
        "fill old snapshot cache before reload matrix",
        |s| s.legacy.direct == 1,
    )
    .await;
    assert_eq!(stats.legacy.failed, 0);
    assert_eq!(dns.queries().len(), 1);
    // The old resolver now has a live positive cache entry while the wire
    // authority answers NXDOMAIN. Preserving the old cache is observable.
    dns.set_rcode(answered, ResponseCode::NxDomain);
    let bridge = engine.status();
    assert_eq!((bridge.generation, engine.config_generation()), (1, 1));

    for (label, dns_yaml, expected) in &cases {
        let candidate = source("", dns_yaml, "  - MATCH,DIRECT\n");
        parse_config(&candidate).unwrap_or_else(|error| {
            panic!(
                "core fixture for reload {label} must parse: {} {}",
                error.code, error.message
            )
        });
        let error = engine.reload_config(&candidate).expect_err(&format!(
            "reload {label}: unsupported DNS field was published"
        ));
        assert_eq!(
            error.code, "RELOAD_INVALID_CONFIG",
            "{label}: {}",
            error.message
        );
        assert_eq!(
            error.message,
            format!("candidate configuration rejected: {expected}"),
            "{label}: stable digest-free reload rejection"
        );
        let status = engine.status();
        assert_eq!(
            status.state, "running",
            "{label}: rejected reload changed run state"
        );
        assert_eq!(
            status.generation, bridge.generation,
            "{label}: generation changed"
        );
        assert_eq!(
            status.mixed_address, bridge.mixed_address,
            "{label}: listener changed"
        );
        assert_eq!(
            engine.config_generation(),
            1,
            "{label}: config generation changed"
        );
    }

    // Same listener, same resolver, same positive cache, and same routing
    // snapshot remain usable after every failed candidate.
    let stats = tunnel_ping(
        &engine,
        proxy,
        &authority,
        b"after-rejected-reloads-from-old-cache",
        "old snapshot cache survives rejected reload matrix",
        |s| s.legacy.direct == 2,
    )
    .await;
    assert_eq!(stats.legacy.failed, 0);
    assert_eq!(
        dns.queries().len(),
        1,
        "failed reloads replaced or cleared the old cache"
    );
    assert_eq!(echo.count(), 2);
    assert_eq!(engine.status().generation, bridge.generation);
    assert_eq!(engine.config_generation(), 1);

    stop(engine).await;
    echo.close();
    dns.close();
}

#[derive(Clone, Debug)]
struct SeenExchange {
    server: String,
    name: String,
    qtype: RecordType,
    remaining: Duration,
    respect_rules: bool,
}

fn injected_server_key(server: &NameServer) -> String {
    match server {
        NameServer::Udp(addr) => format!("udp:{addr}"),
        NameServer::Tcp(addr) => format!("tcp:{addr}"),
        NameServer::Tls { addr, server_name } => format!("tls:{server_name}@{addr}"),
        NameServer::Https { url } => format!("https:{url}"),
    }
}

#[derive(Default)]
struct InjectedDns {
    seen: Mutex<Vec<SeenExchange>>,
}

impl DnsTransport for InjectedDns {
    #[allow(clippy::too_many_arguments)]
    fn exchange<'life0, 'life1, 'life2, 'life3, 'async_trait>(
        &'life0 self,
        server: &'life1 NameServer,
        query: &'life2 [u8],
        context: &'life3 TransportContext,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, TransportError>> + Send + 'async_trait>>
    where
        'life0: 'async_trait,
        'life1: 'async_trait,
        'life2: 'async_trait,
        'life3: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async move {
            let request = decode_message(query)
                .map_err(|_| TransportError::Protocol("invalid injected test query"))?;
            let question = request
                .questions
                .first()
                .cloned()
                .ok_or(TransportError::Protocol(
                    "injected test query has no question",
                ))?;
            self.seen.lock().unwrap().push(SeenExchange {
                server: injected_server_key(server),
                name: question.name.as_str().to_ascii_lowercase(),
                qtype: question.qtype,
                remaining: context.timeout,
                respect_rules: context.respect_rules,
            });
            let mut response = DnsMessage::query(request.id, question.name.clone(), question.qtype);
            response.flags.set_qr(true);
            response.flags.set_recursion_available(true);
            if question.qtype == RecordType::A {
                response.answers.push(ResourceRecord {
                    name: question.name,
                    record_type: RecordType::A,
                    class: RecordClass::IN,
                    ttl: 30,
                    rdata: RData::A(Ipv4Addr::LOCALHOST),
                });
            }
            encode_message(&response)
                .map_err(|_| TransportError::Protocol("failed to encode injected test answer"))
        })
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn injected_transport_is_used_after_yaml_mapping_for_all_builtin_endpoint_kinds() {
    let transport = Arc::new(InjectedDns::default());
    let dns = concat!(
        "dns:\n",
        "  enable: true\n",
        "  enhanced-mode: normal\n",
        "  listen: 127.0.0.1:1053\n",
        "  ipv6: false\n",
        "  cache: true\n",
        "  respect-rules: false\n",
        "  default-nameserver: []\n",
        "  fallback: []\n",
        "  fallback-filter:\n",
        "    geoip: true\n",
        "    geoip-code: CN\n",
        "  nameserver:\n",
        "    - 127.0.0.1\n",
        "  nameserver-policy:\n",
        "    \"udp.inject.test\":\n",
        "      - udp://127.0.0.1:5301\n",
        "    \"tcp.inject.test\":\n",
        "      - tcp://127.0.0.1:5302\n",
        "    \"tls.inject.test\":\n",
        "      - tls://127.0.0.1:853\n",
        "    \"https.inject.test\":\n",
        "      - https://127.0.0.1:8443/dns-query\n",
    );
    let config = parse_config(&source("", dns, "  - MATCH,DIRECT\n")).unwrap();
    let injected: Arc<dyn DnsTransport> = transport.clone();
    let engine = FullEngine::with_dns_transport(config, TrustAnchors::Webpki, Some(injected));
    let status = timeout(IO, engine.start()).await.unwrap().unwrap();
    assert_eq!(status.state, "running");
    let proxy: SocketAddr = status.mixed_address.unwrap().parse().unwrap();
    let echo = spawn_echo().await;

    let cases = [
        ("plain.inject.test", "udp:127.0.0.1:53"),
        ("udp.inject.test", "udp:127.0.0.1:5301"),
        ("tcp.inject.test", "tcp:127.0.0.1:5302"),
        ("tls.inject.test", "tls:127.0.0.1@127.0.0.1:853"),
        (
            "https.inject.test",
            "https:https://127.0.0.1:8443/dns-query",
        ),
    ];
    for (index, (name, _)) in cases.iter().enumerate() {
        let payload = format!("injected-transport-{name}");
        let stats = tunnel_ping(
            &engine,
            proxy,
            &format!("{name}:{}", echo.addr.port()),
            payload.as_bytes(),
            name,
            |s| s.legacy.direct == (index + 1) as u64,
        )
        .await;
        assert_eq!(
            stats.legacy.failed, 0,
            "{name}: injected DNS must resolve and dial"
        );
        assert_eq!(stats.legacy.proxied, 0);
    }

    let seen = transport.seen.lock().unwrap().clone();
    assert_eq!(
        seen.len(),
        cases.len(),
        "one lookup per unique name: {seen:?}"
    );
    let by_name: HashMap<&str, &SeenExchange> = seen
        .iter()
        .map(|record| (record.name.as_str(), record))
        .collect();
    for (name, expected_server) in cases {
        let record = by_name
            .get(name)
            .unwrap_or_else(|| panic!("injected transport never saw {name}: {seen:?}"));
        assert_eq!(record.server, expected_server, "{name}: mapped endpoint");
        assert_eq!(
            record.qtype,
            RecordType::A,
            "{name}: ipv6 false asks A only"
        );
        assert!(
            !record.respect_rules,
            "{name}: respect-rules false reaches transport"
        );
        assert!(
            record.remaining > Duration::ZERO && record.remaining <= Duration::from_secs(5),
            "{name}: resolver supplied bounded request context: {:?}",
            record.remaining
        );
    }
    assert_eq!(echo.count(), cases.len());

    stop(engine).await;
    echo.close();
}

struct NamedEchoProxy {
    addr: SocketAddr,
    seen: Arc<Mutex<Vec<String>>>,
    handle: JoinHandle<()>,
}

async fn spawn_named_http_echo() -> NamedEchoProxy {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let record = seen.clone();
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let record = record.clone();
            tokio::spawn(async move {
                let head = read_head(&mut stream, IO).await;
                let first_line = String::from_utf8_lossy(&head)
                    .lines()
                    .next()
                    .unwrap_or_default()
                    .to_owned();
                record.lock().unwrap().push(first_line);
                if stream
                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .await
                    .is_err()
                {
                    return;
                }
                let mut buf = [0u8; 4096];
                loop {
                    let Ok(Ok(n)) = timeout(SAFETY, stream.read(&mut buf)).await else {
                        break;
                    };
                    if n == 0 || stream.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
                let _ = stream.shutdown().await;
            });
        }
    });
    NamedEchoProxy { addr, seen, handle }
}

impl NamedEchoProxy {
    fn close(self) {
        self.handle.abort();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn named_proxy_keeps_domain_without_local_dns_and_no_resolve_stays_literal_only() {
    let dns = TestDns::start().await;
    // If either name were looked up, these records would make the no-resolve
    // IP-CIDR REJECT rule observable instead of silently staying literal-only.
    dns.set_answer("named.dns.test", &[Ipv4Addr::LOCALHOST], &[], 60);
    dns.set_answer("noresolve.dns.test", &[Ipv4Addr::LOCALHOST], &[], 60);
    let upstream = spawn_named_http_echo().await;
    let echo = spawn_echo().await;
    let proxies = format!(
        "proxies:\n  - {{name: named-upstream, type: http, server: 127.0.0.1, port: {}}}\n",
        upstream.addr.port()
    );
    let rules = concat!(
        "  - IP-CIDR,127.0.0.1/32,REJECT,no-resolve\n",
        "  - DOMAIN,named.dns.test,named-upstream\n",
        "  - DOMAIN,noresolve.dns.test,named-upstream\n",
        "  - MATCH,DIRECT\n",
    );
    let named_source = source(&proxies, &dns_udp(dns.udp_addr, ""), rules);
    let (engine, proxy) = started(&named_source).await;

    // HTTP CONNECT inbound: DOMAIN selects the named HTTP proxy. It must
    // receive the original hostname and port, with zero runtime DNS queries.
    let stats = tunnel_ping(
        &engine,
        proxy,
        "named.dns.test:8443",
        b"named-http-keeps-original-domain",
        "HTTP named proxy no local DNS",
        |s| s.legacy.proxied == 1,
    )
    .await;
    assert_eq!(stats.legacy.direct, 0);
    assert_eq!(stats.legacy.failed, 0);
    assert_eq!(stats.legacy.rejected, 0);
    assert!(
        dns.queries().is_empty(),
        "named HTTP CONNECT triggered local DNS"
    );

    // SOCKS5 inbound uses the same named outbound and also preserves the
    // original domain in its upstream CONNECT request.
    let stats = socks_ping(
        &engine,
        proxy,
        "named.dns.test",
        9443,
        b"named-socks-keeps-original-domain",
        "SOCKS5 named proxy no local DNS",
        |s| s.legacy.proxied == 2,
    )
    .await;
    assert_eq!(stats.legacy.direct, 0);
    assert_eq!(stats.legacy.failed, 0);
    assert_eq!(stats.legacy.rejected, 0);
    assert!(
        dns.queries().is_empty(),
        "named SOCKS5 session triggered local DNS"
    );

    // The leading IP-CIDR has no-resolve. Even though the authority has an A
    // record in 127.0.0.0/8, the rule stays literal-only and does not trigger
    // resolution or reject; the later DOMAIN rule selects the named proxy.
    let stats = tunnel_ping(
        &engine,
        proxy,
        "noresolve.dns.test:7443",
        b"no-resolve-domain-stays-on-named-path",
        "no-resolve domain rule is literal-only",
        |s| s.legacy.proxied == 3,
    )
    .await;
    assert_eq!(stats.legacy.direct, 0);
    assert_eq!(stats.legacy.failed, 0);
    assert_eq!(stats.legacy.rejected, 0);
    assert!(
        dns.queries().is_empty(),
        "IP-CIDR,no-resolve triggered local DNS"
    );

    // An actual IP literal still matches that same no-resolve IP-CIDR rule.
    let (mut literal, head) = http_connect(proxy, &format!("127.0.0.1:{}", echo.addr.port())).await;
    assert!(
        head.starts_with(b"HTTP/1.1 403 "),
        "no-resolve applies to IP literals: {}",
        String::from_utf8_lossy(&head)
    );
    let _ = literal.shutdown().await;
    drop(literal);
    let stats = wait_stats(&engine, "literal no-resolve REJECT", |s| {
        s.legacy.rejected == 1
    })
    .await;
    assert_no_termination_fallback(&stats, "literal no-resolve REJECT", |s| {
        s.legacy.direct == 0 && s.legacy.proxied == 3 && s.legacy.failed == 0
    });

    assert!(
        dns.queries().is_empty(),
        "DNS-enabled named and no-resolve flows must issue zero local queries: {:?}",
        dns.queries()
    );
    assert_eq!(
        echo.count(),
        0,
        "no local DIRECT dial occurred in named/no-resolve flows"
    );
    assert_eq!(
        *upstream.seen.lock().unwrap(),
        vec![
            "CONNECT named.dns.test:8443 HTTP/1.1".to_string(),
            "CONNECT named.dns.test:9443 HTTP/1.1".to_string(),
            "CONNECT noresolve.dns.test:7443 HTTP/1.1".to_string(),
        ],
        "the named upstream must receive the original domains and ports"
    );

    stop(engine).await;
    echo.close();
    upstream.close();
    dns.close();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn applied_import_rebuilds_published_dns_resolver_for_new_sessions() {
    let dns = TestDns::start().await;
    dns.set_answer("after-import.dns.test", &[Ipv4Addr::LOCALHOST], &[], 30);
    let echo = spawn_echo().await;
    let source = direct_dns_source(dns.udp_addr);
    let (engine, proxy) = started(&source).await;
    let port = echo.addr.port();
    let authority = format!("after-import.dns.test:{port}");

    // Populate generation 1's resolver cache and prove the real DIRECT path.
    let stats = tunnel_ping(
        &engine,
        proxy,
        &authority,
        b"dns-before-import",
        "DNS before import",
        |snapshot| snapshot.legacy.direct == 1,
    )
    .await;
    assert_eq!(stats.legacy.failed, 0);
    assert_eq!(echo.count(), 1);
    assert_eq!(dns.queries().len(), 1);

    let input = format!("http://imported:synthetic-only@127.0.0.1:{port}#imported-node\n");
    let receipt = timeout(
        IO,
        engine.apply_import(
            &source,
            input.as_bytes(),
            ImportOptions::strict(),
            ImportCollisionPolicy::Reject,
        ),
    )
    .await
    .expect("import completion timeout")
    .expect("valid import publication");
    assert_eq!(receipt.previous_generation, 1);
    assert_eq!(receipt.generation, 2);
    assert_eq!(receipt.imported_nodes, 1);
    assert_eq!(receipt.added_nodes, 1);
    assert_eq!(receipt.replaced_nodes, 0);
    assert_eq!(receipt.rejected_items, 0);
    assert_eq!(engine.config_generation(), 2);
    assert_eq!(engine.status().state, "running");

    // The publication must retain an executable resolver, not merely update
    // generation/config. The replacement snapshot has a fresh cache, so this
    // new session queries the same private synthetic authority again and then
    // dials the resolved literal for DIRECT.
    let stats = tunnel_ping(
        &engine,
        proxy,
        &authority,
        b"dns-after-import",
        "DNS after import",
        |snapshot| snapshot.legacy.direct == 2,
    )
    .await;
    assert_eq!(stats.legacy.failed, 0);
    assert_eq!(stats.legacy.rejected, 0);
    assert_eq!(echo.count(), 2);
    assert_eq!(dns.queries().len(), 2);
    assert_eq!(dns.queries()[1].name, "after-import.dns.test");
    assert_eq!(dns.queries()[1].qtype, RecordType::A);

    stop(engine).await;
    echo.close();
    dns.close();
}
