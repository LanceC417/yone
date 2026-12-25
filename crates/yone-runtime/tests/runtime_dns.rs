use std::collections::HashMap;
use std::future::Future;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::task::JoinHandle;
use tokio::time::timeout;
use yone_core::parse_config;
use yone_dns::{
    decode_message, encode_message, DnsMessage, DnsTransport, Name, NameServer, RData, RecordClass,
    RecordType, ResourceRecord, ResponseCode, TransportContext, TransportError,
    MAX_WIRE_MESSAGE_BYTES,
};
use yone_runtime::{
    FullDnsCacheSnapshot, FullEngine, FullStatsSnapshot, ImportCollisionPolicy, ImportOptions,
    RuntimeEngine,
};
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
    /// One answer carries the whole CNAME chain and its final A records.
    CnameChain {
        aliases: Vec<String>,
        v4: Vec<Ipv4Addr>,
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
            DnsReply::CnameChain { aliases, v4, ttl } => {
                let mut answers = Vec::new();
                if question.qtype == RecordType::A {
                    let mut owner = question.name.clone();
                    for alias in aliases {
                        let target = Name::parse_host(&alias).unwrap();
                        answers.push(ResourceRecord {
                            name: owner,
                            record_type: RecordType::CNAME,
                            class: RecordClass::IN,
                            ttl,
                            rdata: RData::CNAME(target.clone()),
                        });
                        owner = target;
                    }
                    for ip in v4 {
                        answers.push(ResourceRecord {
                            name: owner.clone(),
                            record_type: RecordType::A,
                            class: RecordClass::IN,
                            ttl,
                            rdata: RData::A(ip),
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

    fn set_cname_chain(&self, name: &str, aliases: &[&str], v4: &[Ipv4Addr], ttl: u32) {
        self.state.lock().unwrap().records.insert(
            name.to_string(),
            DnsReply::CnameChain {
                aliases: aliases.iter().map(|alias| (*alias).to_owned()).collect(),
                v4: v4.to_vec(),
                ttl,
            },
        );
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

fn empty_cache_snapshot(generation: u64, max_entries: usize) -> FullDnsCacheSnapshot {
    FullDnsCacheSnapshot {
        generation,
        entries: 0,
        max_entries,
        hits: 0,
        misses: 0,
        negative_hits: 0,
        insertions: 0,
        evictions: 0,
        expired: 0,
        invalidations: 0,
        stale_fills_dropped: 0,
    }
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
async fn wildcard_hosts_are_strict_with_exact_and_longest_suffix_precedence_and_no_fallback() {
    let dns = TestDns::start().await;
    dns.set_answer("wild.dns.test", &[Ipv4Addr::LOCALHOST], &[], 30);
    dns.set_answer("otherwild.dns.test", &[Ipv4Addr::LOCALHOST], &[], 30);
    let echo = spawn_echo().await;
    let port = echo.addr.port();
    let dns_yaml = format!(
        "dns:\n  enable: true\n  ipv6: false\n  nameserver:\n    - udp://{}\n  hosts:\n    \"*.wild.dns.test\":\n      - \"2001:db8::2\"\n    \"*.deep.wild.dns.test\":\n      - 127.0.0.1\n    exact.wild.dns.test:\n      - 127.0.0.1\n",
        dns.udp_addr
    );
    let source = source("", &dns_yaml, "  - MATCH,DIRECT\n");
    let (engine, proxy) = started(&source).await;

    // The suffix itself (the apex of *.wild.dns.test) is not a wildcard host.
    let stats = tunnel_ping(
        &engine,
        proxy,
        &format!("wild.dns.test:{port}"),
        b"wildcard-apex-uses-upstream",
        "wildcard apex upstream",
        |s| s.legacy.direct == 1,
    )
    .await;
    assert_eq!(stats.legacy.failed, 0);
    assert_eq!(
        dns.queries(),
        vec![QueryLog {
            transport: "udp",
            server: dns.udp_addr,
            name: "wild.dns.test".to_string(),
            qtype: RecordType::A,
        }]
    );

    // Exact wins over the broader wildcard entry (which holds IPv6 only and
    // would fail the A lookup under ipv6: false). No DNS query is made.
    let stats = tunnel_ping(
        &engine,
        proxy,
        &format!("exact.wild.dns.test:{port}"),
        b"exact-over-wildcard",
        "exact host priority",
        |s| s.legacy.direct == 2,
    )
    .await;
    assert_eq!(stats.legacy.failed, 0);
    assert_eq!(dns.queries().len(), 1);

    // The most specific suffix wins for a deeper child; the broader suffix's
    // IPv6-only answer is not selected or merged.
    let stats = tunnel_ping(
        &engine,
        proxy,
        &format!("leaf.deep.wild.dns.test:{port}"),
        b"longest-wildcard",
        "longest wildcard suffix",
        |s| s.legacy.direct == 3,
    )
    .await;
    assert_eq!(stats.legacy.failed, 0);
    assert_eq!(dns.queries().len(), 1);

    // A child of only the broad suffix has an IPv6-only hosts answer. With
    // ipv6 disabled that is no usable record: fail closed, no upstream query,
    // no OS resolver fallback, and no dial to the IPv4 echo.
    let (failed, head) = http_connect(proxy, &format!("child.wild.dns.test:{port}")).await;
    assert!(
        head.starts_with(b"HTTP/1.1 502 "),
        "IPv6-only wildcard hosts with ipv6 disabled: {}",
        String::from_utf8_lossy(&head)
    );
    drop(failed);
    let stats = wait_stats(&engine, "filtered wildcard hosts", |s| {
        s.legacy.failed == 1 && s.legacy.direct == 3
    })
    .await;
    assert_no_termination_fallback(&stats, "filtered wildcard hosts", |s| {
        s.legacy.proxied == 0 && s.legacy.rejected == 0 && s.legacy.accepted == 4
    });
    assert_eq!(dns.queries().len(), 1, "wildcard hosts never queried DNS");

    // A label-boundary non-match must still resolve through the configured
    // upstream rather than matching *.wild.dns.test by string suffix.
    let stats = tunnel_ping(
        &engine,
        proxy,
        &format!("otherwild.dns.test:{port}"),
        b"nonmatching-wildcard-label",
        "nonmatching wildcard label",
        |s| s.legacy.direct == 4,
    )
    .await;
    assert_eq!(stats.legacy.failed, 1);
    assert_eq!(stats.legacy.proxied, 0);
    assert_eq!(stats.legacy.rejected, 0);
    assert_eq!(stats.legacy.accepted, 5);
    assert_eq!(echo.count(), 4);
    assert_eq!(
        dns.queries(),
        vec![
            QueryLog {
                transport: "udp",
                server: dns.udp_addr,
                name: "wild.dns.test".to_string(),
                qtype: RecordType::A,
            },
            QueryLog {
                transport: "udp",
                server: dns.udp_addr,
                name: "otherwild.dns.test".to_string(),
                qtype: RecordType::A,
            },
        ]
    );

    stop(engine).await;
    echo.close();
    dns.close();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn plus_suffix_policy_routes_apex_subdomains_and_respects_longest_and_exact_precedence() {
    let base = TestDns::start().await;
    let suffix = TestDns::start().await;
    let deep = TestDns::start().await;
    let exact = TestDns::start().await;
    let loopback = [Ipv4Addr::LOCALHOST];
    let cases = [
        ("outside.test", "plain-primary-policy-not-matched"),
        ("notdns.test", "near-miss-label-boundary-primary"),
        ("dns.test", "suffix-policy-apex-itself"),
        ("www.dns.test", "suffix-policy-child-label"),
        ("zone.dns.test", "longest-suffix-apex-of-the-deep-zone"),
        ("child.zone.dns.test", "longest-suffix-child-in-deep-zone"),
        ("deepzone.dns.test", "suffix-does-not-match-inside-a-label"),
        ("exact.zone.dns.test", "exact-entry-wins-over-both-suffixes"),
        (
            "sub.exact.zone.dns.test",
            "exact-entry-does-not-cover-children",
        ),
    ];
    for (index, (host, _)) in cases.iter().enumerate() {
        let records = match *host {
            "outside.test" | "notdns.test" => &base,
            "dns.test" | "www.dns.test" | "deepzone.dns.test" => &suffix,
            "zone.dns.test" | "child.zone.dns.test" | "sub.exact.zone.dns.test" => &deep,
            "exact.zone.dns.test" => &exact,
            other => panic!("missing DNS authority for case {index}: {other}"),
        };
        records.set_answer(host, &loopback, &[], 30);
    }
    // A primary record that must not be consulted when the matched suffix
    // authority returns NXDOMAIN.
    base.set_answer("blocked.dns.test", &loopback, &[], 30);
    suffix.set_rcode("blocked.dns.test", ResponseCode::NxDomain);
    let echo = spawn_echo().await;

    let dns = format!(
        "dns:\n  enable: true\n  nameserver:\n    - udp://{}\n  nameserver-policy:\n    \"+.dns.test\":\n      - tcp://{}\n    \"+.zone.dns.test\":\n      - udp://{}\n    \"exact.zone.dns.test\":\n      - tcp://{}\n",
        base.udp_addr, suffix.tcp_addr, deep.udp_addr, exact.tcp_addr
    );
    let source = source("", &dns, "  - MATCH,DIRECT\n");
    let (engine, proxy) = started(&source).await;
    let port = echo.addr.port();

    for (index, (host, payload)) in cases.iter().enumerate() {
        let stats = tunnel_ping(
            &engine,
            proxy,
            &format!("{host}:{port}"),
            payload.as_bytes(),
            host,
            |s| s.legacy.direct == (index + 1) as u64,
        )
        .await;
        assert_eq!(stats.legacy.failed, 0, "{host}: unexpected failed session");
        assert_eq!(
            stats.legacy.proxied, 0,
            "{host}: unexpected proxied session"
        );
        assert_eq!(
            stats.legacy.rejected, 0,
            "{host}: unexpected rejected session"
        );
    }
    assert_eq!(echo.count(), cases.len());

    let (blocked, head) = http_connect(proxy, &format!("blocked.dns.test:{port}")).await;
    assert!(
        head.starts_with(b"HTTP/1.1 502 "),
        "NXDOMAIN from the selected suffix authority must fail closed: {}",
        String::from_utf8_lossy(&head)
    );
    drop(blocked);
    let stats = wait_stats(&engine, "blocked suffix policy", |s| s.legacy.failed == 1).await;
    assert_eq!(stats.legacy.direct, cases.len() as u64);
    assert_eq!(stats.legacy.proxied, 0);
    assert_eq!(stats.legacy.rejected, 0);
    assert_eq!(stats.legacy.accepted, cases.len() as u64 + 1);
    assert_eq!(
        echo.count(),
        cases.len(),
        "the failed lookup dialed no echo"
    );

    let query = |transport: &'static str, server: SocketAddr, name: &str| QueryLog {
        transport,
        server,
        name: name.to_string(),
        qtype: RecordType::A,
    };
    assert_eq!(
        base.queries(),
        vec![
            query("udp", base.udp_addr, "outside.test"),
            query("udp", base.udp_addr, "notdns.test"),
        ],
        "near misses use the primary; a failed matched suffix never falls back to it"
    );
    assert_eq!(
        suffix.queries(),
        vec![
            query("tcp", suffix.tcp_addr, "dns.test"),
            query("tcp", suffix.tcp_addr, "www.dns.test"),
            query("tcp", suffix.tcp_addr, "deepzone.dns.test"),
            query("tcp", suffix.tcp_addr, "blocked.dns.test"),
        ]
    );
    assert_eq!(
        deep.queries(),
        vec![
            query("udp", deep.udp_addr, "zone.dns.test"),
            query("udp", deep.udp_addr, "child.zone.dns.test"),
            query("udp", deep.udp_addr, "sub.exact.zone.dns.test"),
        ]
    );
    assert_eq!(
        exact.queries(),
        vec![query("tcp", exact.tcp_addr, "exact.zone.dns.test")]
    );

    stop(engine).await;
    echo.close();
    base.close();
    suffix.close();
    deep.close();
    exact.close();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn trailing_star_policy_routes_literal_and_dot_boundary_prefixes_before_default() {
    let base = TestDns::start().await;
    let suffix = TestDns::start().await;
    let shadowed = TestDns::start().await;
    let dot_prefix = TestDns::start().await;
    let literal = TestDns::start().await;
    let narrow = TestDns::start().await;
    let loopback = [Ipv4Addr::LOCALHOST];
    let cases = [
        ("unrelated.test", "primary-not-matched", &base),
        ("www2.prefix.test", "dot-boundary-right-near-miss", &base),
        ("xwww.prefix.test", "dot-boundary-left-near-miss", &base),
        ("www.prefix.test", "dot-boundary-child", &dot_prefix),
        ("www.other.test", "dot-boundary-other-zone", &dot_prefix),
        (
            "www.dns.test",
            "suffix-wins-over-longer-literal-and-dot-prefixes",
            &suffix,
        ),
        (
            "api.dns.test",
            "suffix-wins-over-exact-literal-prefix",
            &suffix,
        ),
        ("api.prefix.test", "literal-prefix-exact-text", &literal),
        (
            "api.prefix.testing",
            "literal-prefix-allows-adjacent-characters",
            &literal,
        ),
        (
            "api.prefix.test.sub.zone",
            "longest-literal-prefix-with-dot-boundary",
            &narrow,
        ),
    ];
    for (host, _, authority) in cases {
        authority.set_answer(host, &loopback, &[], 30);
    }
    // A prefix whose selected authority fails must not fall back to the
    // literal or default authority, even though both hold a usable answer.
    base.set_answer("api.prefix.test.sub.blocked", &loopback, &[], 30);
    literal.set_answer("api.prefix.test.sub.blocked", &loopback, &[], 30);
    narrow.set_answer("api.prefix.test.sub.blocked", &loopback, &[], 30);
    narrow.set_rcode("api.prefix.test.sub.blocked", ResponseCode::NxDomain);
    let echo = spawn_echo().await;

    let dns = format!(
        "dns:\n  enable: true\n  nameserver:\n    - udp://{}\n  nameserver-policy:\n    \"+.dns.test\":\n      - tcp://{}\n    \"WWW.*\":\n      - udp://{}\n    \"www.dns.test*\":\n      - udp://{}\n    \"api.dns.test*\":\n      - udp://{}\n    \"API.PREFIX.TEST*\":\n      - tcp://{}\n    \"api.prefix.test.*\":\n      - udp://{}\n",
        base.udp_addr,
        suffix.tcp_addr,
        dot_prefix.udp_addr,
        shadowed.udp_addr,
        shadowed.udp_addr,
        literal.tcp_addr,
        narrow.udp_addr
    );
    let source = source("", &dns, "  - MATCH,DIRECT\n");
    let (engine, proxy) = started(&source).await;
    let port = echo.addr.port();

    for (index, (host, payload, _)) in cases.iter().enumerate() {
        let stats = tunnel_ping(
            &engine,
            proxy,
            &format!("{host}:{port}"),
            payload.as_bytes(),
            host,
            |s| s.legacy.direct == (index + 1) as u64,
        )
        .await;
        assert_eq!(stats.legacy.failed, 0, "{host}: unexpected failed session");
        assert_eq!(
            stats.legacy.proxied, 0,
            "{host}: unexpected proxied session"
        );
        assert_eq!(
            stats.legacy.rejected, 0,
            "{host}: unexpected rejected session"
        );
    }
    assert_eq!(echo.count(), cases.len());

    let (blocked, head) = http_connect(proxy, &format!("api.prefix.test.sub.blocked:{port}")).await;
    assert!(
        head.starts_with(b"HTTP/1.1 502 "),
        "NXDOMAIN from the selected prefix authority must fail closed: {}",
        String::from_utf8_lossy(&head)
    );
    drop(blocked);
    let stats = wait_stats(&engine, "blocked prefix policy", |s| s.legacy.failed == 1).await;
    assert_eq!(stats.legacy.direct, cases.len() as u64);
    assert_eq!(stats.legacy.proxied, 0);
    assert_eq!(stats.legacy.rejected, 0);
    assert_eq!(stats.legacy.accepted, cases.len() as u64 + 1);
    assert_eq!(
        echo.count(),
        cases.len(),
        "the failed lookup dialed no echo"
    );

    let query = |transport: &'static str, server: SocketAddr, name: &str| QueryLog {
        transport,
        server,
        name: name.to_string(),
        qtype: RecordType::A,
    };
    assert_eq!(
        base.queries(),
        vec![
            query("udp", base.udp_addr, "unrelated.test"),
            query("udp", base.udp_addr, "www2.prefix.test"),
            query("udp", base.udp_addr, "xwww.prefix.test"),
        ],
        "dot-boundary near misses use the primary; a failed prefix never falls back"
    );
    assert_eq!(
        dot_prefix.queries(),
        vec![
            query("udp", dot_prefix.udp_addr, "www.prefix.test"),
            query("udp", dot_prefix.udp_addr, "www.other.test"),
        ]
    );
    assert_eq!(
        suffix.queries(),
        vec![
            query("tcp", suffix.tcp_addr, "www.dns.test"),
            query("tcp", suffix.tcp_addr, "api.dns.test"),
        ],
        "suffix policy is considered before the longest literal prefix"
    );
    assert_eq!(
        literal.queries(),
        vec![
            query("tcp", literal.tcp_addr, "api.prefix.test"),
            query("tcp", literal.tcp_addr, "api.prefix.testing"),
        ],
        "no-dot literal prefix also matches adjacent characters; policy keys canonicalize"
    );
    assert_eq!(
        narrow.queries(),
        vec![
            query("udp", narrow.udp_addr, "api.prefix.test.sub.zone"),
            query("udp", narrow.udp_addr, "api.prefix.test.sub.blocked"),
        ],
        "the longest matching canonical prefix is selected"
    );
    assert!(
        shadowed.queries().is_empty(),
        "suffix policy shadows literal prefixes for every matching name"
    );

    stop(engine).await;
    echo.close();
    base.close();
    suffix.close();
    shadowed.close();
    dot_prefix.close();
    literal.close();
    narrow.close();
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
async fn cache_control_reports_counters_and_clears_only_the_published_resolver() {
    let dns = TestDns::start().await;
    dns.set_answer("control.dns.test", &[Ipv4Addr::LOCALHOST], &[], 60);
    let echo = spawn_echo().await;
    let address = format!("control.dns.test:{}", echo.addr.port());
    let cached_source = source(
        "",
        &dns_udp(
            dns.udp_addr,
            "  cache:\n    enabled: true\n    max-entries: 7\n    min-ttl: 0\n    max-ttl: 60\n    negative-ttl: 30\n",
        ),
        "  - MATCH,DIRECT\n",
    );
    let engine = engine_for(&cached_source);
    assert_eq!(engine.dns_cache_stats(), None);
    assert!(!engine.clear_dns_cache());
    let status = timeout(IO, engine.start())
        .await
        .expect("start timeout")
        .expect("start failed");
    assert_eq!(status.state, "running");
    let mut proxy: SocketAddr = status
        .mixed_address
        .expect("mixed address")
        .parse()
        .unwrap();

    // The initial observation is bound to generation 1 and its configured
    // capacity, with no activity yet.
    let mut expected = empty_cache_snapshot(1, 7);
    assert_eq!(engine.dns_cache_stats(), Some(expected));

    // One wire lookup fills a positive entry. A cached follow-up served while
    // the authority now says NXDOMAIN proves the second request did not dial
    // the authority or the origin again.
    let stats = tunnel_ping(
        &engine,
        proxy,
        &address,
        b"cache-control-initial-fill",
        "cache control initial fill",
        |s| s.legacy.direct == 1,
    )
    .await;
    assert_eq!(stats.legacy.failed, 0);
    assert_eq!(dns.queries().len(), 1);
    expected.entries = 1;
    expected.misses = 1;
    expected.insertions = 1;
    assert_eq!(engine.dns_cache_stats(), Some(expected));

    dns.set_rcode("control.dns.test", ResponseCode::NxDomain);
    let stats = tunnel_ping(
        &engine,
        proxy,
        &address,
        b"cache-control-served-from-cache",
        "cache control cached positive",
        |s| s.legacy.direct == 2,
    )
    .await;
    assert_eq!(stats.legacy.failed, 0);
    assert_eq!(echo.count(), 2);
    assert_eq!(dns.queries().len(), 1);
    expected.hits = 1;
    assert_eq!(engine.dns_cache_stats(), Some(expected));

    // Clearing the live resolver empties positive entries without rewriting
    // its limit, resetting counters, or advancing the routing generation.
    assert!(engine.clear_dns_cache());
    expected.entries = 0;
    expected.invalidations = 1;
    assert_eq!(engine.dns_cache_stats(), Some(expected));
    // A clear on an already empty cache is still an explicit invalidation.
    assert!(engine.clear_dns_cache());
    expected.invalidations = 2;
    assert_eq!(engine.dns_cache_stats(), Some(expected));
    assert_eq!(engine.config_generation(), 1);

    // The first lookup after the clear reaches the authority, observes
    // NXDOMAIN, fails closed, and stores that negative answer as bounded by
    // negative-ttl. No old positive entry or system resolver is consulted.
    let (third, head) = http_connect(proxy, &address).await;
    assert!(head.starts_with(b"HTTP/1.1 502 "));
    drop(third);
    let stats = wait_stats(&engine, "negative after cache clear", |s| {
        s.legacy.failed == 1 && s.legacy.direct == 2
    })
    .await;
    assert_eq!(stats.legacy.active, 0);
    assert_eq!(dns.queries().len(), 2);
    expected.entries = 1;
    expected.misses = 2;
    expected.insertions = 2;
    assert_eq!(engine.dns_cache_stats(), Some(expected));

    // The next lookup hits that cached negative answer instead of querying
    // again. The result still fails closed at the proxy boundary.
    let (fourth, head) = http_connect(proxy, &address).await;
    assert!(head.starts_with(b"HTTP/1.1 502 "));
    drop(fourth);
    let stats = wait_stats(&engine, "cached negative answer", |s| {
        s.legacy.failed == 2 && s.legacy.direct == 2
    })
    .await;
    assert_eq!(stats.legacy.active, 0);
    assert_eq!(dns.queries().len(), 2);
    expected.hits = 2;
    expected.negative_hits = 1;
    assert_eq!(engine.dns_cache_stats(), Some(expected));
    assert_eq!(echo.count(), 2);

    // A second clear also discards the negative entry. Restoring the synthetic
    // authority then allows a fresh positive fill for the next session.
    assert!(engine.clear_dns_cache());
    expected.entries = 0;
    expected.invalidations = 3;
    assert_eq!(engine.dns_cache_stats(), Some(expected));
    dns.set_answer("control.dns.test", &[Ipv4Addr::LOCALHOST], &[], 60);
    let stats = tunnel_ping(
        &engine,
        proxy,
        &address,
        b"cache-control-refill-after-clear",
        "cache control refill",
        |s| s.legacy.direct == 3,
    )
    .await;
    // The two earlier negative sessions remain in cumulative client counters.
    assert_eq!(stats.legacy.failed, 2);
    assert_eq!(echo.count(), 3);
    assert_eq!(dns.queries().len(), 3);
    expected.entries = 1;
    expected.misses = 3;
    expected.insertions = 3;
    assert_eq!(engine.dns_cache_stats(), Some(expected));
    let observed_generation_one = expected;

    // A successful reload publishes generation 2 with a newly built cache.
    // Its aggregate counters start at zero and it uses the new capacity.
    let reloaded_source = source(
        "",
        &dns_udp(
            dns.udp_addr,
            "  cache:\n    enabled: true\n    max-entries: 5\n    min-ttl: 0\n    max-ttl: 60\n    negative-ttl: 30\n",
        ),
        "  - MATCH,DIRECT\n",
    );
    let reload = engine.reload_config(&reloaded_source).unwrap();
    assert_eq!((reload.previous_generation, reload.generation), (1, 2));
    expected = empty_cache_snapshot(2, 5);
    assert_eq!(engine.dns_cache_stats(), Some(expected));
    assert_eq!(observed_generation_one.generation, 1);
    assert_eq!(observed_generation_one.invalidations, 3);
    let stats = tunnel_ping(
        &engine,
        proxy,
        &address,
        b"cache-control-generation-two-fill",
        "cache control generation two",
        |s| s.legacy.direct == 4,
    )
    .await;
    assert_eq!(stats.legacy.failed, 2);
    assert_eq!(echo.count(), 4);
    assert_eq!(dns.queries().len(), 4);
    expected.entries = 1;
    expected.misses = 1;
    expected.insertions = 1;
    assert_eq!(engine.dns_cache_stats(), Some(expected));

    // Stopping withdraws the resolver. Restarting reuses routing generation 2
    // but builds a fresh resolver/cache: counters reset and the first lookup
    // goes to the authority rather than inheriting the stopped cache.
    stop(engine.clone()).await;
    assert_eq!(engine.dns_cache_stats(), None);
    assert!(!engine.clear_dns_cache());
    let status = timeout(IO, engine.start())
        .await
        .expect("restart timeout")
        .expect("restart failed");
    assert_eq!(status.state, "running");
    assert_eq!(status.generation, 2);
    proxy = status
        .mixed_address
        .expect("restarted mixed address")
        .parse()
        .unwrap();
    expected = empty_cache_snapshot(2, 5);
    assert_eq!(engine.dns_cache_stats(), Some(expected));
    assert!(engine.clear_dns_cache());
    expected.invalidations = 1;
    assert_eq!(engine.dns_cache_stats(), Some(expected));
    let stats = tunnel_ping(
        &engine,
        proxy,
        &address,
        b"cache-control-restarted-run-fill",
        "cache control restarted run",
        |s| s.legacy.direct == 5,
    )
    .await;
    assert_eq!(stats.legacy.failed, 2);
    assert_eq!(echo.count(), 5);
    assert_eq!(dns.queries().len(), 5);
    expected.entries = 1;
    expected.misses = 1;
    expected.insertions = 1;
    assert_eq!(engine.dns_cache_stats(), Some(expected));
    stop(engine).await;

    // cache:false still owns a published resolver with its configured limit.
    // It neither records hits/misses/insertions nor replays old answers; a
    // clear is accepted and accounted, but there are no entries to remove.
    let disabled_cache_source = source(
        "",
        &dns_udp(
            dns.udp_addr,
            "  cache:\n    enabled: false\n    max-entries: 6\n",
        ),
        "  - MATCH,DIRECT\n",
    );
    let (uncached, uncached_proxy) = started(&disabled_cache_source).await;
    expected = empty_cache_snapshot(1, 6);
    assert_eq!(uncached.dns_cache_stats(), Some(expected));
    assert!(uncached.clear_dns_cache());
    expected.invalidations = 1;
    assert_eq!(uncached.dns_cache_stats(), Some(expected));
    let stats = tunnel_ping(
        &uncached,
        uncached_proxy,
        &address,
        b"cache-control-disabled-cache",
        "cache control disabled cache",
        |s| s.legacy.direct == 1,
    )
    .await;
    assert_eq!(stats.legacy.failed, 0);
    assert_eq!(echo.count(), 6);
    assert_eq!(dns.queries().len(), 6);
    assert_eq!(uncached.dns_cache_stats(), Some(expected));
    stop(uncached).await;

    // DNS disabled entirely publishes no resolver. Legacy RuntimeEngine also
    // has no DNS cache control surface and must not synthesize zero counters.
    let dns_disabled_source = source("", "dns:\n  enable: false\n", "  - MATCH,DIRECT\n");
    let (disabled, _) = started(&dns_disabled_source).await;
    assert_eq!(disabled.dns_cache_stats(), None);
    assert!(!disabled.clear_dns_cache());
    stop(disabled).await;
    let legacy = RuntimeEngine::from_config(
        parse_config("mixed-port: 0\nmode: rule\nrules:\n  - MATCH,DIRECT\n").unwrap(),
    );
    assert!(!legacy.is_full());
    assert_eq!(legacy.dns_cache_stats(), None);
    assert!(!legacy.clear_dns_cache());
    assert_eq!(echo.count(), 6);
    echo.close();
    dns.close();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn selective_invalidation_reports_disabled_empty_and_restarted_caches_honestly() {
    let dns = TestDns::start().await;
    dns.set_answer("target.dns.test", &[Ipv4Addr::LOCALHOST], &[], 60);
    let echo = spawn_echo().await;
    let address = format!("target.dns.test:{}", echo.addr.port());
    let disabled_source = source(
        "",
        &dns_udp(
            dns.udp_addr,
            "  cache:\n    enabled: false\n    max-entries: 6\n    min-ttl: 1\n    max-ttl: 60\n    negative-ttl: 15\n",
        ),
        "  - MATCH,DIRECT\n",
    );
    let engine = engine_for(&disabled_source);
    let invalid = engine.invalidate_dns_host("*.dns.test").unwrap_err();
    assert_eq!(invalid.code, "INVALID_DNS_HOST");
    assert_eq!(engine.invalidate_dns_host("TARGET.DNS.TEST."), Ok(false));
    assert_eq!(engine.dns_cache_stats(), None);
    let status = timeout(IO, engine.start())
        .await
        .expect("start timeout")
        .expect("start failed");
    let proxy: SocketAddr = status.mixed_address.unwrap().parse().unwrap();
    // Disabling storage preserves the configured bounds in the observation.
    let mut expected = empty_cache_snapshot(1, 6);
    assert_eq!(engine.dns_cache_stats(), Some(expected));
    for host in [
        "",
        ".",
        "*.dns.test",
        "target.*.dns.test",
        "bad host",
        "cache..dns.test",
    ] {
        let error = engine.invalidate_dns_host(host).unwrap_err();
        assert_eq!(error.code, "INVALID_DNS_HOST");
        assert_eq!(error.message, invalid.message);
        assert_eq!(engine.dns_cache_stats(), Some(expected));
    }

    // A valid empty or not-yet-cached name is still an explicit resolver
    // invalidation. It does not imply that an entry was stored or removed.
    assert_eq!(engine.invalidate_dns_host("TARGET.DNS.TEST."), Ok(true));
    expected.invalidations = 1;
    assert_eq!(engine.dns_cache_stats(), Some(expected));
    assert_eq!(
        engine.invalidate_dns_host("never-looked-up.dns.test"),
        Ok(true)
    );
    expected.invalidations = 2;
    assert_eq!(engine.dns_cache_stats(), Some(expected));
    assert_eq!(engine.config_generation(), 1);
    assert!(dns.queries().is_empty());

    let stats = tunnel_ping(
        &engine,
        proxy,
        &address,
        b"disabled-cache-requery",
        "disabled cache resolves but stores nothing",
        |s| s.legacy.direct == 1,
    )
    .await;
    assert_eq!(stats.legacy.failed, 0);
    assert_eq!(echo.count(), 1);
    assert_eq!(dns.queries().len(), 1);
    assert_eq!(engine.dns_cache_stats(), Some(expected));
    assert_eq!(
        expected,
        FullDnsCacheSnapshot {
            generation: 1,
            entries: 0,
            max_entries: 6,
            hits: 0,
            misses: 0,
            negative_hits: 0,
            insertions: 0,
            evictions: 0,
            expired: 0,
            invalidations: 2,
            stale_fills_dropped: 0,
        }
    );
    // Another wire lookup confirms the disabled cache did not retain the
    // first answer even though its invalidation counter advanced.
    let stats = tunnel_ping(
        &engine,
        proxy,
        &address,
        b"disabled-cache-requery-again",
        "disabled cache still stores nothing",
        |s| s.legacy.direct == 2,
    )
    .await;
    assert_eq!(stats.legacy.failed, 0);
    assert_eq!(echo.count(), 2);
    assert_eq!(dns.queries().len(), 2);
    assert_eq!(engine.dns_cache_stats(), Some(expected));

    stop(engine.clone()).await;
    assert_eq!(engine.dns_cache_stats(), None);
    assert!(!engine.clear_dns_cache());
    assert_eq!(engine.invalidate_dns_host("target.dns.test"), Ok(false));
    assert_eq!(
        engine.invalidate_dns_host("bad host").unwrap_err().code,
        "INVALID_DNS_HOST"
    );

    // Restarting constructs a fresh resolver with fresh counters, even when
    // its initial generation number happens to match the previous instance.
    let status = timeout(IO, engine.start())
        .await
        .expect("restart timeout")
        .expect("restart failed");
    let _proxy: SocketAddr = status.mixed_address.unwrap().parse().unwrap();
    expected = empty_cache_snapshot(1, 6);
    assert_eq!(engine.dns_cache_stats(), Some(expected));
    assert_eq!(engine.invalidate_dns_host("other.dns.test"), Ok(true));
    expected.invalidations = 1;
    assert_eq!(engine.dns_cache_stats(), Some(expected));
    stop(engine).await;

    // An explicit full-v2 runtime without an enabled DNS resolver exposes no
    // cache and treats every valid host as having nothing to invalidate.
    let no_dns_source = source("", "dns:\n  enable: false\n", "  - MATCH,DIRECT\n");
    let (without_dns, _) = started(&no_dns_source).await;
    assert_eq!(without_dns.dns_cache_stats(), None);
    assert_eq!(
        without_dns.invalidate_dns_host("target.dns.test"),
        Ok(false)
    );
    assert_eq!(
        without_dns
            .invalidate_dns_host("bad host")
            .unwrap_err()
            .code,
        "INVALID_DNS_HOST"
    );
    assert_eq!(echo.count(), 2);
    stop(without_dns).await;
    assert_eq!(echo.count(), 2);

    // The generic embedding facade selects the backend explicitly: legacy
    // returns its own fixed unsupported error and never touches this surface.
    let legacy = RuntimeEngine::from_config(
        parse_config("mixed-port: 0\nrules:\n  - MATCH,DIRECT\n").unwrap(),
    );
    let unsupported = legacy.invalidate_dns_host("target.dns.test").unwrap_err();
    assert_eq!(unsupported.code, "UNSUPPORTED_PROFILE_FEATURE");
    assert_eq!(
        unsupported.message,
        "selective DNS cache invalidation requires yone-profile: full-v2"
    );
    assert_eq!(
        legacy.invalidate_dns_host("bad host").unwrap_err().code,
        "INVALID_DNS_HOST"
    );

    echo.close();
    dns.close();
}

#[derive(Default)]
struct GatedDnsState {
    started: tokio::sync::Notify,
    release: tokio::sync::Notify,
    calls: AtomicUsize,
    gate_first: AtomicBool,
}

struct GatedInjectedDns {
    state: Arc<GatedDnsState>,
}

impl GatedInjectedDns {
    fn new() -> (Self, Arc<GatedDnsState>) {
        let state = Arc::new(GatedDnsState {
            gate_first: AtomicBool::new(true),
            ..GatedDnsState::default()
        });
        (
            Self {
                state: state.clone(),
            },
            state,
        )
    }
}

// A local injected transport pauses only its first exchange. This gives the
// runtime test a deterministic in-flight lookup without timing assumptions.
impl DnsTransport for GatedInjectedDns {
    #[allow(clippy::too_many_arguments)]
    fn exchange<'life0, 'life1, 'life2, 'life3, 'async_trait>(
        &'life0 self,
        _server: &'life1 NameServer,
        query: &'life2 [u8],
        _context: &'life3 TransportContext,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, TransportError>> + Send + 'async_trait>>
    where
        'life0: 'async_trait,
        'life1: 'async_trait,
        'life2: 'async_trait,
        'life3: 'async_trait,
        Self: Send + 'async_trait,
    {
        Box::pin(async move {
            let request = decode_message(query)
                .map_err(|_| TransportError::Protocol("invalid gated test query"))?;
            let question = request
                .questions
                .first()
                .cloned()
                .ok_or(TransportError::Protocol("gated test query has no question"))?;
            self.state.calls.fetch_add(1, Ordering::SeqCst);
            if self.state.gate_first.load(Ordering::SeqCst) {
                self.state.started.notify_one();
                self.state.release.notified().await;
            }
            let mut response = DnsMessage::query(request.id, question.name.clone(), question.qtype);
            response.flags.set_qr(true);
            response.flags.set_recursion_available(true);
            if question.qtype == RecordType::A {
                response.answers.push(ResourceRecord {
                    name: question.name,
                    record_type: RecordType::A,
                    class: RecordClass::IN,
                    ttl: 60,
                    rdata: RData::A(Ipv4Addr::LOCALHOST),
                });
            }
            encode_message(&response)
                .map_err(|_| TransportError::Protocol("failed to encode gated test answer"))
        })
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn subtree_invalidation_drops_a_late_descendant_fill_without_cancelling_the_requesters_answer(
) {
    let (transport, gate) = GatedInjectedDns::new();
    let injected: Arc<dyn DnsTransport> = Arc::new(transport);
    let dns = concat!(
        "dns:\n",
        "  enable: true\n",
        "  ipv6: false\n",
        "  cache:\n",
        "    enabled: true\n",
        "    max-entries: 4\n",
        "    min-ttl: 0\n",
        "    max-ttl: 60\n",
        "    negative-ttl: 30\n",
        "  nameserver:\n",
        "    - udp://127.0.0.1:5301\n",
    );
    let config = parse_config(&source("", dns, "  - MATCH,DIRECT\n")).unwrap();
    let engine = FullEngine::with_dns_transport(config, TrustAnchors::Webpki, Some(injected));
    let status = timeout(IO, engine.start())
        .await
        .expect("start timeout")
        .expect("start failed");
    let proxy: SocketAddr = status.mixed_address.unwrap().parse().unwrap();
    let echo = spawn_echo().await;
    let address = format!("leaf.branch.inject.test:{}", echo.addr.port());
    let mut expected = empty_cache_snapshot(1, 4);
    assert_eq!(engine.dns_cache_stats(), Some(expected));

    // A CONNECT for a descendant waits in the injected resolver. Its miss is
    // counted, but no cache entry exists until that exchange completes.
    let mut client = TcpStream::connect(proxy).await.unwrap();
    let request = format!("CONNECT {address} HTTP/1.1\r\nHost: {address}\r\n\r\n");
    timeout(IO, client.write_all(request.as_bytes()))
        .await
        .unwrap()
        .unwrap();
    timeout(IO, gate.started.notified())
        .await
        .expect("the injected transport never started");
    assert_eq!(gate.calls.load(Ordering::SeqCst), 1);
    expected.misses = 1;
    assert_eq!(engine.dns_cache_stats(), Some(expected));

    // Invalidate an ancestor while the descendant lookup is in flight. The
    // whole subtree advances the cache epoch once without awaiting or
    // cancelling the original lookup.
    assert_eq!(
        engine.invalidate_dns_subtree("BRANCH.inject.test."),
        Ok(true)
    );
    expected.invalidations = 1;
    assert_eq!(engine.dns_cache_stats(), Some(expected));
    gate.release.notify_one();

    // The requester still receives and uses the answer, which is not stored.
    let head = timeout(IO, read_head(&mut client, IO)).await.unwrap();
    assert!(
        head.starts_with(b"HTTP/1.1 200 "),
        "{:?}",
        String::from_utf8_lossy(&head)
    );
    let payload = b"late-descendant-fill-not-cached";
    timeout(IO, client.write_all(payload))
        .await
        .unwrap()
        .unwrap();
    let mut returned = vec![0u8; payload.len()];
    timeout(IO, client.read_exact(&mut returned))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&returned, payload);
    drop(client);
    let stats = wait_stats(&engine, "in-flight descendant after invalidation", |s| {
        s.legacy.direct == 1
    })
    .await;
    assert_eq!(stats.legacy.failed, 0);
    assert_eq!(stats.legacy.active, 0);
    assert_eq!(echo.count(), 1);
    assert_eq!(gate.calls.load(Ordering::SeqCst), 1);
    expected.stale_fills_dropped = 1;
    assert_eq!(engine.dns_cache_stats(), Some(expected));
    assert_eq!(engine.config_generation(), 1);

    // Later exchanges bypass the gate. The same descendant must reach the
    // transport again because its earlier completion was refused on insert.
    gate.gate_first.store(false, Ordering::SeqCst);
    let stats = tunnel_ping(
        &engine,
        proxy,
        &address,
        b"fresh-descendant-after-subtree-invalidation",
        "fresh descendant fill commits after late fill was dropped",
        |s| s.legacy.direct == 2,
    )
    .await;
    assert_eq!(stats.legacy.failed, 0);
    assert_eq!(gate.calls.load(Ordering::SeqCst), 2);
    expected.entries = 1;
    expected.misses = 2;
    expected.insertions = 1;
    assert_eq!(engine.dns_cache_stats(), Some(expected));

    // The fresh descendant entry is usable without another upstream exchange.
    let stats = tunnel_ping(
        &engine,
        proxy,
        &address,
        b"fresh-descendant-serves-next-request",
        "fresh descendant fill is cached after invalidation",
        |s| s.legacy.direct == 3,
    )
    .await;
    assert_eq!(stats.legacy.failed, 0);
    assert_eq!(gate.calls.load(Ordering::SeqCst), 2);
    expected.hits = 1;
    assert_eq!(engine.dns_cache_stats(), Some(expected));
    assert_eq!(echo.count(), 3);

    stop(engine).await;
    echo.close();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn explicit_expired_purge_leaves_in_flight_fills_on_the_unchanged_epoch() {
    let (transport, gate) = GatedInjectedDns::new();
    let injected: Arc<dyn DnsTransport> = Arc::new(transport);
    let dns = concat!(
        "dns:\n",
        "  enable: true\n",
        "  ipv6: false\n",
        "  cache:\n",
        "    enabled: true\n",
        "    max-entries: 4\n",
        "    min-ttl: 0\n",
        "    max-ttl: 60\n",
        "    negative-ttl: 30\n",
        "  nameserver:\n",
        "    - udp://127.0.0.1:5301\n",
    );
    let config = parse_config(&source("", dns, "  - MATCH,DIRECT\n")).unwrap();
    let engine = FullEngine::with_dns_transport(config, TrustAnchors::Webpki, Some(injected));
    let status = timeout(IO, engine.start())
        .await
        .expect("start timeout")
        .expect("start failed");
    let proxy: SocketAddr = status.mixed_address.unwrap().parse().unwrap();
    let echo = spawn_echo().await;
    let address = format!("leaf.branch.inject.test:{}", echo.addr.port());
    let mut expected = empty_cache_snapshot(1, 4);
    assert_eq!(engine.dns_cache_stats(), Some(expected));
    assert_eq!(engine.purge_expired_dns_cache(), Some(0));

    // An in-flight completion is paused in the injected transport. Purging
    // while it waits must not advance the epoch or cancel the completion.
    let mut client = TcpStream::connect(proxy).await.unwrap();
    let request = format!("CONNECT {address} HTTP/1.1\r\nHost: {address}\r\n\r\n");
    timeout(IO, client.write_all(request.as_bytes()))
        .await
        .unwrap()
        .unwrap();
    timeout(IO, gate.started.notified())
        .await
        .expect("the injected transport never started");
    assert_eq!(gate.calls.load(Ordering::SeqCst), 1);
    expected.misses = 1;
    assert_eq!(engine.purge_expired_dns_cache(), Some(0));
    assert_eq!(engine.dns_cache_stats(), Some(expected));
    gate.release.notify_one();

    let head = timeout(IO, read_head(&mut client, IO)).await.unwrap();
    assert!(
        head.starts_with(b"HTTP/1.1 200 "),
        "{:?}",
        String::from_utf8_lossy(&head)
    );
    let payload = b"late-expired-purge-fill-is-not-stale";
    timeout(IO, client.write_all(payload))
        .await
        .unwrap()
        .unwrap();
    let mut returned = vec![0u8; payload.len()];
    timeout(IO, client.read_exact(&mut returned))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&returned, payload);
    drop(client);
    let stats = wait_stats(&engine, "in-flight fill after expired purge", |s| {
        s.legacy.direct == 1
    })
    .await;
    assert_eq!(stats.legacy.failed, 0);
    assert_eq!(stats.legacy.active, 0);
    assert_eq!(echo.count(), 1);
    assert_eq!(gate.calls.load(Ordering::SeqCst), 1);
    expected.entries = 1;
    expected.insertions = 1;
    assert_eq!(expected.stale_fills_dropped, 0);
    assert_eq!(expected.expired, 0);
    assert_eq!(expected.invalidations, 0);
    assert_eq!(engine.dns_cache_stats(), Some(expected));

    // The completion admitted under the unchanged epoch is a cache hit.
    let stats = tunnel_ping(
        &engine,
        proxy,
        &address,
        b"unchanged-epoch-entry-serves-next-request",
        "in-flight fill remains cached after expired purge",
        |s| s.legacy.direct == 2,
    )
    .await;
    assert_eq!(stats.legacy.failed, 0);
    assert_eq!(gate.calls.load(Ordering::SeqCst), 1);
    expected.hits = 1;
    assert_eq!(engine.dns_cache_stats(), Some(expected));
    assert_eq!(engine.config_generation(), 1);
    assert_eq!(echo.count(), 2);
    stop(engine).await;
    echo.close();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn host_invalidation_drops_a_late_fill_without_cancelling_the_requesters_answer() {
    let (transport, gate) = GatedInjectedDns::new();
    let injected: Arc<dyn DnsTransport> = Arc::new(transport);
    let dns = concat!(
        "dns:\n",
        "  enable: true\n",
        "  ipv6: false\n",
        "  cache:\n",
        "    enabled: true\n",
        "    max-entries: 4\n",
        "    min-ttl: 0\n",
        "    max-ttl: 60\n",
        "    negative-ttl: 30\n",
        "  nameserver:\n",
        "    - udp://127.0.0.1:5301\n",
    );
    let config = parse_config(&source("", dns, "  - MATCH,DIRECT\n")).unwrap();
    let engine = FullEngine::with_dns_transport(config, TrustAnchors::Webpki, Some(injected));
    let status = timeout(IO, engine.start())
        .await
        .expect("start timeout")
        .expect("start failed");
    let proxy: SocketAddr = status.mixed_address.unwrap().parse().unwrap();
    let echo = spawn_echo().await;
    let address = format!("target.inject.test:{}", echo.addr.port());
    let mut expected = empty_cache_snapshot(1, 4);
    assert_eq!(engine.dns_cache_stats(), Some(expected));

    // Send one CONNECT for a domain, but do not read its head: it is waiting
    // for the injected resolver exchange. The miss is already accounted for,
    // but no cache entry or insertion exists yet.
    let mut client = TcpStream::connect(proxy).await.unwrap();
    let request = format!("CONNECT {address} HTTP/1.1\r\nHost: {address}\r\n\r\n");
    timeout(IO, client.write_all(request.as_bytes()))
        .await
        .unwrap()
        .unwrap();
    timeout(IO, gate.started.notified())
        .await
        .expect("the injected transport never started");
    assert_eq!(gate.calls.load(Ordering::SeqCst), 1);
    expected.misses = 1;
    assert_eq!(engine.dns_cache_stats(), Some(expected));

    // Invalidate while that lookup is in flight. Selective invalidation does
    // not wait for or cancel the exchange; it advances the cache epoch.
    assert_eq!(engine.invalidate_dns_host("TARGET.inject.test."), Ok(true));
    expected.invalidations = 1;
    assert_eq!(engine.dns_cache_stats(), Some(expected));
    gate.release.notify_one();

    // The original requester still receives the resolver answer and can use
    // its tunnel. That answer is not inserted into the newly invalidated cache.
    let head = timeout(IO, read_head(&mut client, IO)).await.unwrap();
    assert!(
        head.starts_with(b"HTTP/1.1 200 "),
        "{:?}",
        String::from_utf8_lossy(&head)
    );
    let payload = b"stale-fill-was-not-cached";
    timeout(IO, client.write_all(payload))
        .await
        .unwrap()
        .unwrap();
    let mut returned = vec![0u8; payload.len()];
    timeout(IO, client.read_exact(&mut returned))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&returned, payload);
    drop(client);
    let stats = wait_stats(&engine, "in-flight answer after invalidation", |s| {
        s.legacy.direct == 1
    })
    .await;
    assert_eq!(stats.legacy.failed, 0);
    assert_eq!(stats.legacy.active, 0);
    assert_eq!(echo.count(), 1);
    assert_eq!(gate.calls.load(Ordering::SeqCst), 1);
    expected.misses = 1;
    expected.stale_fills_dropped = 1;
    assert_eq!(engine.dns_cache_stats(), Some(expected));
    assert_eq!(engine.config_generation(), 1);

    // Later exchanges need no gate. The same host must reach the transport
    // again, because the late answer was discarded rather than committed.
    gate.gate_first.store(false, Ordering::SeqCst);
    let stats = tunnel_ping(
        &engine,
        proxy,
        &address,
        b"fresh-fill-after-invalidation",
        "fresh fill commits after late fill was dropped",
        |s| s.legacy.direct == 2,
    )
    .await;
    assert_eq!(stats.legacy.failed, 0);
    assert_eq!(gate.calls.load(Ordering::SeqCst), 2);
    expected.entries = 1;
    expected.misses = 2;
    expected.insertions = 1;
    expected.hits = 0;
    assert_eq!(engine.dns_cache_stats(), Some(expected));

    // That fresh fill is usable without another exchange.
    let stats = tunnel_ping(
        &engine,
        proxy,
        &address,
        b"fresh-fill-serves-next-request",
        "fresh fill is cached after invalidation",
        |s| s.legacy.direct == 3,
    )
    .await;
    assert_eq!(stats.legacy.failed, 0);
    assert_eq!(gate.calls.load(Ordering::SeqCst), 2);
    expected.hits = 1;
    assert_eq!(engine.dns_cache_stats(), Some(expected));
    assert_eq!(echo.count(), 3);

    stop(engine).await;
    echo.close();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn host_invalidation_evicts_only_exact_positive_and_negative_entries() {
    let dns = TestDns::start().await;
    for name in ["target.dns.test", "other.dns.test", "sub.target.dns.test"] {
        dns.set_answer(name, &[Ipv4Addr::LOCALHOST], &[], 60);
    }
    let echo = spawn_echo().await;
    let port = echo.addr.port();
    let target = format!("target.dns.test:{port}");
    let other = format!("other.dns.test:{port}");
    let subtarget = format!("sub.target.dns.test:{port}");
    let cached_source = source(
        "",
        &dns_udp(
            dns.udp_addr,
            "  cache:\n    enabled: true\n    max-entries: 8\n    min-ttl: 0\n    max-ttl: 60\n    negative-ttl: 30\n",
        ),
        "  - MATCH,DIRECT\n",
    );
    let engine = engine_for(&cached_source);
    // Validity is checked before availability, and a valid host probes no
    // resolver before start, so no cache or counter is fabricated.
    assert_eq!(engine.invalidate_dns_host("TARGET.dns.test."), Ok(false));
    let invalid = engine.invalidate_dns_host("*.dns.test").unwrap_err();
    assert_eq!(invalid.code, "INVALID_DNS_HOST");
    assert_eq!(
        invalid.message,
        "DNS cache invalidation requires a valid non-root ASCII lookup host without wildcard labels"
    );
    assert_eq!(engine.dns_cache_stats(), None);
    let status = timeout(IO, engine.start())
        .await
        .expect("start timeout")
        .expect("start failed");
    let proxy: SocketAddr = status.mixed_address.unwrap().parse().unwrap();
    let mut expected = empty_cache_snapshot(1, 8);
    assert_eq!(engine.dns_cache_stats(), Some(expected));

    // Fill three independent positive entries.
    for (index, (address, payload, label)) in [
        (
            &target,
            b"invalidate-target-first".as_slice(),
            "target first fill",
        ),
        (
            &other,
            b"invalidate-other-first".as_slice(),
            "other first fill",
        ),
        (
            &subtarget,
            b"invalidate-sub-first".as_slice(),
            "subdomain first fill",
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let direct = index as u64 + 1;
        let stats = tunnel_ping(&engine, proxy, address, payload, label, |s| {
            s.legacy.direct == direct
        })
        .await;
        assert_eq!(stats.legacy.failed, 0);
        expected.entries = direct as usize;
        expected.misses = direct;
        expected.insertions = direct;
        assert_eq!(engine.dns_cache_stats(), Some(expected), "{label}");
    }
    assert_eq!(dns.queries().len(), 3);

    // Cached positive answers survive an authority-side NXDOMAIN until the
    // host is explicitly invalidated.
    dns.set_rcode("target.dns.test", ResponseCode::NxDomain);
    let stats = tunnel_ping(
        &engine,
        proxy,
        &target,
        b"invalidate-target-positive-hit",
        "target cached positive",
        |s| s.legacy.direct == 4,
    )
    .await;
    assert_eq!(stats.legacy.failed, 0);
    assert_eq!(echo.count(), 4);
    assert_eq!(dns.queries().len(), 3);
    expected.hits = 1;
    assert_eq!(engine.dns_cache_stats(), Some(expected));

    // Case and one trailing dot are canonicalized by the resolver hostname
    // parser. Only the target entry is removed; other hosts remain cached.
    assert_eq!(engine.invalidate_dns_host("TARGET.DNS.TEST."), Ok(true));
    expected.entries = 2;
    expected.invalidations = 1;
    assert_eq!(engine.dns_cache_stats(), Some(expected));
    assert_eq!(engine.config_generation(), 1);
    assert_eq!(dns.queries().len(), 3);
    assert_eq!(echo.count(), 4);

    // The next target lookup reaches the authority, observes NXDOMAIN, and
    // stores a bounded negative entry. It does not fail over to DIRECT.
    let (third, head) = http_connect(proxy, &target).await;
    assert!(head.starts_with(b"HTTP/1.1 502 "));
    drop(third);
    let stats = wait_stats(&engine, "negative after host invalidation", |s| {
        s.legacy.failed == 1 && s.legacy.direct == 4
    })
    .await;
    assert_eq!(stats.legacy.active, 0);
    expected.entries = 3;
    expected.misses = 4;
    expected.insertions = 4;
    assert_eq!(engine.dns_cache_stats(), Some(expected));
    assert_eq!(dns.queries().len(), 4);
    assert_eq!(echo.count(), 4);

    // A cached negative answer is also a hit, with no wire query or dial.
    let (fourth, head) = http_connect(proxy, &target).await;
    assert!(head.starts_with(b"HTTP/1.1 502 "));
    drop(fourth);
    let stats = wait_stats(&engine, "cached negative host answer", |s| {
        s.legacy.failed == 2 && s.legacy.direct == 4
    })
    .await;
    assert_eq!(stats.legacy.active, 0);
    expected.hits = 2;
    expected.negative_hits = 1;
    assert_eq!(engine.dns_cache_stats(), Some(expected));
    assert_eq!(dns.queries().len(), 4);
    assert_eq!(echo.count(), 4);

    // The untouched sibling subdomain and unrelated host still hit the cache.
    let stats = tunnel_ping(
        &engine,
        proxy,
        &other,
        b"invalidate-other-still-cached",
        "other survives target invalidation",
        |s| s.legacy.direct == 5,
    )
    .await;
    assert_eq!(stats.legacy.failed, 2);
    expected.hits = 3;
    assert_eq!(engine.dns_cache_stats(), Some(expected));
    assert_eq!(dns.queries().len(), 4);
    assert_eq!(echo.count(), 5);

    // Selectively invalidating the negative entry forces a new resolution.
    // With the positive authority answer restored, the recovered lookup dials
    // again and stores a fresh positive entry in the same slots.
    assert_eq!(engine.invalidate_dns_host("target.dns.test"), Ok(true));
    expected.entries = 2;
    expected.invalidations = 2;
    assert_eq!(engine.dns_cache_stats(), Some(expected));
    dns.set_answer("target.dns.test", &[Ipv4Addr::LOCALHOST], &[], 60);
    let stats = tunnel_ping(
        &engine,
        proxy,
        &target,
        b"invalidate-target-negative-gone",
        "target recovered after negative invalidation",
        |s| s.legacy.direct == 6,
    )
    .await;
    assert_eq!(stats.legacy.failed, 2);
    expected.entries = 3;
    expected.misses = 5;
    expected.insertions = 5;
    assert_eq!(engine.dns_cache_stats(), Some(expected));
    assert_eq!(dns.queries().len(), 5);
    assert_eq!(echo.count(), 6);

    let stats = tunnel_ping(
        &engine,
        proxy,
        &subtarget,
        b"invalidate-subdomain-still-cached",
        "subdomain survives parent invalidation",
        |s| s.legacy.direct == 7,
    )
    .await;
    assert_eq!(stats.legacy.failed, 2);
    expected.hits = 4;
    assert_eq!(engine.dns_cache_stats(), Some(expected));
    assert_eq!(dns.queries().len(), 5);
    assert_eq!(echo.count(), 7);

    // Malformed names, suffix/wildcard forms, whitespace, non-ASCII text,
    // and overlong labels are rejected without side effects or reflection.
    let overlong = format!("{}.dns.test", "a".repeat(64));
    for host in [
        "",
        ".",
        "*.dns.test",
        "target.*.dns.test",
        "target.dns.test.*",
        "bad\\name",
        "bad name",
        ".target.dns.test",
        "target.dns.test..",
        "münchen.dns.test",
        overlong.as_str(),
    ] {
        let error = engine.invalidate_dns_host(host).unwrap_err();
        assert_eq!(error.code, "INVALID_DNS_HOST", "host length {}", host.len());
        assert_eq!(error.message, invalid.message);
        assert_eq!(engine.dns_cache_stats(), Some(expected));
    }
    assert_eq!(engine.config_generation(), 1);
    assert_eq!(dns.queries().len(), 5);
    assert_eq!(echo.count(), 7);

    // A syntactically valid host with no cached entry is still an explicit
    // invalidation. It advances the resolver epoch for late fills but leaves
    // existing cached hosts usable and does not send DNS traffic.
    assert_eq!(engine.invalidate_dns_host("Absent.DNS.Test."), Ok(true));
    expected.invalidations = 3;
    assert_eq!(engine.dns_cache_stats(), Some(expected));
    assert_eq!(dns.queries().len(), 5);
    let stats = tunnel_ping(
        &engine,
        proxy,
        &other,
        b"invalidate-absent-preserves-other",
        "other cached after absent host invalidation",
        |s| s.legacy.direct == 8,
    )
    .await;
    assert_eq!(stats.legacy.failed, 2);
    expected.hits = 5;
    assert_eq!(engine.dns_cache_stats(), Some(expected));
    assert_eq!(echo.count(), 8);
    assert_eq!(
        expected,
        FullDnsCacheSnapshot {
            generation: 1,
            entries: 3,
            max_entries: 8,
            hits: 5,
            misses: 5,
            negative_hits: 1,
            insertions: 5,
            evictions: 0,
            expired: 0,
            invalidations: 3,
            stale_fills_dropped: 0,
        }
    );
    let queries = dns.queries();
    assert_eq!(
        queries.iter().map(|q| q.name.as_str()).collect::<Vec<_>>(),
        vec![
            "target.dns.test",
            "other.dns.test",
            "sub.target.dns.test",
            "target.dns.test",
            "target.dns.test",
        ]
    );
    assert!(
        queries
            .iter()
            .all(|q| q.transport == "udp" && q.server == dns.udp_addr && q.qtype == RecordType::A),
        "only the synthetic local UDP authority was queried: {queries:?}"
    );

    stop(engine).await;
    echo.close();
    dns.close();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn subtree_invalidation_evicts_apex_descendants_and_negatives_without_touching_neighbors() {
    let dns = TestDns::start().await;
    let removed_positive = [
        "tree.cache.test",
        "child.tree.cache.test",
        "deep.child.tree.cache.test",
    ];
    let preserved = [
        "cache.test",
        "other.cache.test",
        "mytree.cache.test",
        "tree.cache.test.example",
    ];
    for name in removed_positive.into_iter().chain(preserved) {
        dns.set_answer(name, &[Ipv4Addr::LOCALHOST], &[], 60);
    }
    let blocked = "blocked.child.tree.cache.test";
    dns.set_rcode(blocked, ResponseCode::NxDomain);
    let echo = spawn_echo().await;
    let port = echo.addr.port();
    let cached_source = source(
        "",
        &dns_udp(
            dns.udp_addr,
            "  cache:\n    enabled: true\n    max-entries: 16\n    min-ttl: 0\n    max-ttl: 60\n    negative-ttl: 30\n",
        ),
        "  - MATCH,DIRECT\n",
    );
    let engine = engine_for(&cached_source);
    // Canonicalization and fixed invalid-name handling also apply before start.
    assert_eq!(engine.invalidate_dns_subtree("TREE.CACHE.TEST."), Ok(false));
    let invalid = engine.invalidate_dns_subtree("bad host").unwrap_err();
    assert_eq!(invalid.code, "INVALID_DNS_HOST");
    assert_eq!(
        invalid.message,
        "DNS cache invalidation requires a valid non-root ASCII lookup host without wildcard labels"
    );
    assert_eq!(engine.dns_cache_stats(), None);
    let status = timeout(IO, engine.start())
        .await
        .expect("start timeout")
        .expect("start failed");
    let proxy: SocketAddr = status.mixed_address.unwrap().parse().unwrap();
    let mut expected = empty_cache_snapshot(1, 16);
    assert_eq!(engine.dns_cache_stats(), Some(expected));

    // Populate seven positive cache entries: three in the target subtree and
    // four neighbors that share parent, sibling, lookalike or prefix names.
    for (index, name) in removed_positive.into_iter().chain(preserved).enumerate() {
        let address = format!("{name}:{port}");
        let payload = format!("subtree-first-fill-{index}");
        let direct = index as u64 + 1;
        let stats = tunnel_ping(&engine, proxy, &address, payload.as_bytes(), name, |s| {
            s.legacy.direct == direct
        })
        .await;
        assert_eq!(stats.legacy.failed, 0, "{name}");
        expected.entries = direct as usize;
        expected.misses = direct;
        expected.insertions = direct;
        assert_eq!(engine.dns_cache_stats(), Some(expected), "{name}");
    }
    assert_eq!(dns.queries().len(), 7);
    assert_eq!(echo.count(), 7);

    // An NXDOMAIN below a cached child is also cached as a negative entry.
    let blocked_authority = format!("{blocked}:{port}");
    let (attempt, head) = http_connect(proxy, &blocked_authority).await;
    assert!(head.starts_with(b"HTTP/1.1 502 "));
    drop(attempt);
    let stats = wait_stats(&engine, "negative descendant first fill", |s| {
        s.legacy.failed == 1 && s.legacy.direct == 7
    })
    .await;
    assert_eq!(stats.legacy.active, 0);
    expected.entries = 8;
    expected.misses = 8;
    expected.insertions = 8;
    assert_eq!(engine.dns_cache_stats(), Some(expected));
    assert_eq!(dns.queries().len(), 8);
    assert_eq!(echo.count(), 7);

    // The same negative descendant is a cache hit with no wire query or dial.
    let (attempt, head) = http_connect(proxy, &blocked_authority).await;
    assert!(head.starts_with(b"HTTP/1.1 502 "));
    drop(attempt);
    let stats = wait_stats(&engine, "negative descendant cached hit", |s| {
        s.legacy.failed == 2 && s.legacy.direct == 7
    })
    .await;
    assert_eq!(stats.legacy.active, 0);
    expected.hits = 1;
    expected.negative_hits = 1;
    assert_eq!(engine.dns_cache_stats(), Some(expected));
    assert_eq!(dns.queries().len(), 8);
    assert_eq!(echo.count(), 7);

    // Flip the synthetic authority: cached positives now face NXDOMAIN and
    // the cached negative descendant now has a positive answer. Answers only
    // change after eviction, so this distinguishes stale cache from live DNS.
    for name in removed_positive.into_iter().chain(preserved) {
        dns.set_rcode(name, ResponseCode::NxDomain);
    }
    dns.set_answer(blocked, &[Ipv4Addr::LOCALHOST], &[], 60);

    let overlong = format!("{}.cache.test", "a".repeat(64));
    for apex in [
        "",
        ".",
        "*.cache.test",
        "tree.cache.test.*",
        "bad\\name",
        "bad host",
        ".tree.cache.test",
        "tree.cache.test..",
        "münchen.cache.test",
        overlong.as_str(),
    ] {
        let error = engine.invalidate_dns_subtree(apex).unwrap_err();
        assert_eq!(error.code, "INVALID_DNS_HOST", "apex length {}", apex.len());
        assert_eq!(error.message, invalid.message);
        assert_eq!(engine.dns_cache_stats(), Some(expected));
    }

    // One explicit subtree call removes the apex's positive entries and the
    // negative descendant together, but retains all four neighboring names.
    assert_eq!(engine.invalidate_dns_subtree("TREE.CACHE.TEST."), Ok(true));
    expected.entries = 4;
    expected.invalidations = 1;
    assert_eq!(engine.dns_cache_stats(), Some(expected));
    assert_eq!(engine.config_generation(), 1);
    assert_eq!(dns.queries().len(), 8);
    assert_eq!(echo.count(), 7);
    assert_eq!(engine.stats().legacy.failed, 2);
    assert_eq!(engine.stats().legacy.direct, 7);

    // Each evicted positive must query the authority again and observes the
    // new NXDOMAIN. Those three misses store fresh negative entries only.
    for (step, name) in removed_positive.into_iter().enumerate() {
        let authority = format!("{name}:{port}");
        let (attempt, head) = http_connect(proxy, &authority).await;
        assert!(
            head.starts_with(b"HTTP/1.1 502 "),
            "{name}: {:?}",
            String::from_utf8_lossy(&head)
        );
        drop(attempt);
        let failed = 3 + step as u64;
        let stats = wait_stats(&engine, name, |s| {
            s.legacy.failed == failed && s.legacy.direct == 7
        })
        .await;
        assert_eq!(stats.legacy.active, 0);
        expected.entries += 1;
        expected.misses += 1;
        expected.insertions += 1;
        assert_eq!(engine.dns_cache_stats(), Some(expected), "{name}");
        assert_eq!(dns.queries().len(), 8 + step + 1);
        assert_eq!(echo.count(), 7);
    }

    // The old negative answer is gone too: the same descendant now resolves
    // and dials the new positive authority without another invalidation.
    let stats = tunnel_ping(
        &engine,
        proxy,
        &blocked_authority,
        b"subtree-negative-answer-evicted",
        "positive authority after negative descendant eviction",
        |s| s.legacy.direct == 8,
    )
    .await;
    assert_eq!(stats.legacy.failed, 5);
    expected.entries += 1;
    expected.misses += 1;
    expected.insertions += 1;
    assert_eq!(engine.dns_cache_stats(), Some(expected));
    assert_eq!(dns.queries().len(), 12);
    assert_eq!(echo.count(), 8);

    // The authority still returns NXDOMAIN for every neighbor. Their cached
    // positive answers nevertheless serve four connections with no wire query.
    for (step, name) in preserved.into_iter().enumerate() {
        let authority = format!("{name}:{port}");
        let payload = format!("subtree-neighbor-still-cached-{step}");
        let direct = 9 + step as u64;
        let stats = tunnel_ping(
            &engine,
            proxy,
            &authority,
            payload.as_bytes(),
            "preserved neighbor cached hit",
            |s| s.legacy.direct == direct,
        )
        .await;
        assert_eq!(stats.legacy.failed, 5, "{name}");
        expected.hits += 1;
        assert_eq!(engine.dns_cache_stats(), Some(expected), "{name}");
    }
    assert_eq!(dns.queries().len(), 12);
    assert_eq!(echo.count(), 12);
    assert_eq!(expected.entries, 8);

    // Even within the old subtree an absent apex is still one explicit
    // invalidation event, and repeating it neither removes neighbors nor
    // sends traffic. The whole-resolver clear remains a distinct operation.
    for invalidations in [2, 3] {
        assert_eq!(
            engine.invalidate_dns_subtree("Absent.Tree.Cache.Test."),
            Ok(true)
        );
        expected.invalidations = invalidations;
        assert_eq!(engine.dns_cache_stats(), Some(expected));
    }
    assert_eq!(dns.queries().len(), 12);
    assert_eq!(echo.count(), 12);
    assert!(engine.clear_dns_cache());
    expected.entries = 0;
    expected.invalidations = 4;
    assert_eq!(engine.dns_cache_stats(), Some(expected));

    stop(engine).await;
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
            "fallback-filter geoip disabled",
            dns_field(&uri, "  fallback-filter:\n    geoip: false\n"),
            "UNSUPPORTED_DNS_FEATURE",
        ),
        (
            "fallback-filter explicit default placeholder",
            dns_field(&uri, "  fallback-filter:\n    geoip: true\n    geoip-code: CN\n"),
            "UNSUPPORTED_DNS_FEATURE",
        ),
        (
            "fallback-filter empty explicit mapping",
            dns_field(&uri, "  fallback-filter: {}\n"),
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
            "DoH hostname without explicit bootstrap mapping",
            only(&["https://dns.example.test/dns-query"]),
            "INVALID_DNS_CONFIG",
        ),
        (
            "DoT hostname without bootstrap",
            only(&["tls://dns.example.test:853"]),
            "INVALID_DNS_CONFIG",
        ),
        (
            "DoT hostname with multiple bootstrap addresses",
            dns_field(
                "tls://multi.dot.test:853",
                "  bootstrap-hosts:\n    multi.dot.test:\n      - 192.0.2.53\n      - 2001:db8::53\n",
            ),
            "INVALID_DNS_CONFIG",
        ),
        (
            "policy server with unmapped DoH hostname",
            dns_field(
                &uri,
                "  nameserver-policy:\n    \"policy.dns.test\":\n      - https://dns.example.test/dns-query\n",
            ),
            "INVALID_DNS_CONFIG",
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
        "+",
        "+.",
        "+.policy..dns.test",
        "+.policy.dns.test*",
        "+.bad@host.dns.test",
        "+.policy.dns.test-",
        "+.policy.-dns.test",
        "*.policy.dns.test",
        ".policy.dns.test",
        "*",
        "policy.dns.test**",
        "policy..dns.test*",
        ".policy.dns.test*",
        "-policy.dns.test*",
        "policy.dns.test-*",
        "policy.dns.test*.",
        "policy.dns.test.*.",
        "bad@host*",
        "rule-set:geosite-test",
    ] {
        cases.push((
            "unsupported nameserver-policy pattern",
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
        "  bootstrap-hosts:\n",
        "    named.dot.test: 127.0.0.1\n",
        "    explicit.dot.test: 127.0.0.2\n",
        "    numeric.identity.test: 192.0.2.99\n",
        "  nameserver:\n",
        "    - 127.0.0.1\n",
        "  nameserver-policy:\n",
        "    \"udp.inject.test\":\n",
        "      - udp://127.0.0.1:5301\n",
        "    \"tcp.inject.test\":\n",
        "      - tcp://127.0.0.1:5302\n",
        "    \"tls.inject.test\":\n",
        "      - tls://127.0.0.1:853\n",
        "    \"dot-name.inject.test\":\n",
        "      - tls://127.0.0.1:8853?server_name=Dot.Identity.TEST\n",
        "    \"https.inject.test\":\n",
        "      - https://127.0.0.1:8443/dns-query\n",
        "    \"named-dot.inject.test\":\n",
        "      - tls://Named.Dot.Test\n",
        "    \"named-dot-high.inject.test\":\n",
        "      - tls://named.dot.test:8854\n",
        "    \"explicit-dot.inject.test\":\n",
        "      - tls://explicit.dot.test:8855?server_name=Explicit.Identity.TEST\n",
        "    \"numeric-identity.inject.test\":\n",
        "      - tls://127.0.0.1:8856?server_name=numeric.identity.test\n",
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
        // The injected transport observes post-parser identity only; actual
        // trusted-CA and wrong-name TLS behavior is exercised by yone-dns
        // encrypted.rs against a synthetic loopback DoT server.
        (
            "dot-name.inject.test",
            "tls:dot.identity.test@127.0.0.1:8853",
        ),
        (
            "https.inject.test",
            "https:https://127.0.0.1:8443/dns-query",
        ),
        ("named-dot.inject.test", "tls:named.dot.test@127.0.0.1:853"),
        (
            "named-dot-high.inject.test",
            "tls:named.dot.test@127.0.0.1:8854",
        ),
        (
            "explicit-dot.inject.test",
            "tls:explicit.identity.test@127.0.0.2:8855",
        ),
        // The mapping is keyed by numeric.identity.test, but a numeric DoT
        // peer already parsed by yone-dns is never rewritten to that address.
        (
            "numeric-identity.inject.test",
            "tls:numeric.identity.test@127.0.0.1:8856",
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn explicit_cache_policy_applies_min_ttl_to_zero_ttl_answers() {
    let dns = TestDns::start().await;
    dns.set_answer("zero.dns.test", &[Ipv4Addr::LOCALHOST], &[], 0);
    let echo = spawn_echo().await;
    let source = source(
        "",
        &dns_udp(
            dns.udp_addr,
            "  cache:\n    max-entries: 4\n    min-ttl: 60\n    max-ttl: 120\n    negative-ttl: 30\n",
        ),
        "  - MATCH,DIRECT\n",
    );
    let (engine, proxy) = started(&source).await;
    let authority = format!("zero.dns.test:{}", echo.addr.port());
    for (round, payload) in ["min-ttl-first", "min-ttl-second"].into_iter().enumerate() {
        let stats = tunnel_ping(
            &engine,
            proxy,
            &authority,
            payload.as_bytes(),
            "min-ttl zero-TTL answer",
            |snapshot| snapshot.legacy.direct == (round + 1) as u64,
        )
        .await;
        assert_eq!(stats.legacy.failed, 0);
        assert_eq!(stats.legacy.proxied, 0);
        assert_eq!(stats.legacy.direct, (round + 1) as u64);
        assert_eq!(
            dns.queries().len(),
            1,
            "zero TTL raised to the configured minimum is cached for the second session"
        );
    }
    assert_eq!(echo.count(), 2);
    assert_eq!(dns.queries()[0].name, "zero.dns.test");
    stop(engine).await;
    echo.close();
    dns.close();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn explicit_cache_policy_bounds_lru_capacity_to_two_entries() {
    let dns = TestDns::start().await;
    for host in ["a.dns.test", "b.dns.test", "c.dns.test"] {
        dns.set_answer(host, &[Ipv4Addr::LOCALHOST], &[], 30);
    }
    let echo = spawn_echo().await;
    let source = source(
        "",
        &dns_udp(dns.udp_addr, "  cache:\n    max-entries: 2\n"),
        "  - MATCH,DIRECT\n",
    );
    let (engine, proxy) = started(&source).await;
    let sequence = [
        "a.dns.test",
        "b.dns.test",
        "a.dns.test",
        "c.dns.test",
        "a.dns.test",
        "b.dns.test",
    ];
    for (round, host) in sequence.into_iter().enumerate() {
        let authority = format!("{host}:{}", echo.addr.port());
        let payload = format!("cache-capacity-{round}");
        let stats = tunnel_ping(
            &engine,
            proxy,
            &authority,
            payload.as_bytes(),
            host,
            |snapshot| snapshot.legacy.direct == (round + 1) as u64,
        )
        .await;
        assert_eq!(stats.legacy.failed, 0, "{host}");
        assert_eq!(stats.legacy.proxied, 0, "{host}");
        assert_eq!(stats.legacy.direct, (round + 1) as u64, "{host}");
    }
    assert_eq!(echo.count(), sequence.len());
    let recorded = dns.queries();
    let queried: Vec<&str> = recorded.iter().map(|q| q.name.as_str()).collect();
    assert_eq!(
        queried,
        ["a.dns.test", "b.dns.test", "c.dns.test", "b.dns.test"],
        "the configured capacity evicts b after a is refreshed; a remains cached and b must re-query"
    );
    stop(engine).await;
    echo.close();
    dns.close();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn explicit_cache_policy_max_ttl_expires_a_long_lived_answer() {
    let dns = TestDns::start().await;
    dns.set_answer("cap.dns.test", &[Ipv4Addr::LOCALHOST], &[], 3600);
    let echo = spawn_echo().await;
    let source = source(
        "",
        &dns_udp(dns.udp_addr, "  cache:\n    max-ttl: 1\n"),
        "  - MATCH,DIRECT\n",
    );
    let (engine, proxy) = started(&source).await;
    let authority = format!("cap.dns.test:{}", echo.addr.port());
    let stats = tunnel_ping(
        &engine,
        proxy,
        &authority,
        b"max-ttl-first",
        "max-ttl initial lookup",
        |snapshot| snapshot.legacy.direct == 1,
    )
    .await;
    assert_eq!(stats.legacy.failed, 0);
    assert_eq!(dns.queries().len(), 1);
    // A one-hour wire TTL must expire after the explicitly much shorter
    // one-second bound. The margin only extends the wait; it is not a
    // boundary assertion, so delayed scheduling cannot invalidate the check.
    tokio::time::sleep(Duration::from_millis(1200)).await;
    let stats = tunnel_ping(
        &engine,
        proxy,
        &authority,
        b"max-ttl-second",
        "max-ttl after expiry",
        |snapshot| snapshot.legacy.direct == 2,
    )
    .await;
    assert_eq!(stats.legacy.failed, 0);
    assert_eq!(echo.count(), 2);
    assert_eq!(
        dns.queries().len(),
        2,
        "the answer was re-queried after the configured maximum TTL elapsed"
    );
    stop(engine).await;
    echo.close();
    dns.close();
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn explicit_expired_purge_reclaims_only_due_entries_and_is_not_an_invalidation() {
    let dns = TestDns::start().await;
    dns.set_answer("expire.purge.test", &[Ipv4Addr::LOCALHOST], &[], 1);
    dns.set_answer("live.purge.test", &[Ipv4Addr::LOCALHOST], &[], 60);
    let echo = spawn_echo().await;
    let source = source(
        "",
        &dns_udp(
            dns.udp_addr,
            "  cache:\n    enabled: true\n    max-entries: 8\n    min-ttl: 0\n    max-ttl: 60\n    negative-ttl: 30\n",
        ),
        "  - MATCH,DIRECT\n",
    );
    let (engine, proxy) = started(&source).await;
    assert_eq!(engine.purge_expired_dns_cache(), Some(0));
    for (round, host, payload) in [
        (1, "expire.purge.test", b"due-before-purge".as_slice()),
        (2, "live.purge.test", b"live-before-purge".as_slice()),
    ] {
        let authority = format!("{host}:{}", echo.addr.port());
        let stats = tunnel_ping(&engine, proxy, &authority, payload, host, |s| {
            s.legacy.direct == round
        })
        .await;
        assert_eq!(stats.legacy.failed, 0);
        assert_eq!(stats.legacy.proxied, 0);
        assert_eq!(stats.legacy.rejected, 0);
    }
    assert_eq!(echo.count(), 2);
    assert_eq!(dns.queries().len(), 2);
    let mut expected = empty_cache_snapshot(1, 8);
    expected.entries = 2;
    expected.misses = 2;
    expected.insertions = 2;
    assert_eq!(engine.dns_cache_stats(), Some(expected));

    // One answer expires after its one-second wire TTL; the other answer
    // stays live. The margin extends the wait rather than asserting a timer
    // boundary. Do not inspect stats here: that observation also purges.
    tokio::time::sleep(Duration::from_millis(1200)).await;
    assert_eq!(engine.purge_expired_dns_cache(), Some(1));
    expected.entries = 1;
    expected.expired = 1;
    assert_eq!(engine.dns_cache_stats(), Some(expected));
    assert_eq!(engine.purge_expired_dns_cache(), Some(0));
    assert_eq!(engine.dns_cache_stats(), Some(expected));
    assert_eq!(expected.invalidations, 0);
    assert_eq!(expected.stale_fills_dropped, 0);
    assert_eq!(engine.config_generation(), 1);

    // The reclaimed name is looked up again; the live name still hits cache.
    let stats = tunnel_ping(
        &engine,
        proxy,
        &format!("expire.purge.test:{}", echo.addr.port()),
        b"due-after-purge",
        "requery the expired name after explicit purge",
        |s| s.legacy.direct == 3,
    )
    .await;
    assert_eq!(stats.legacy.failed, 0);
    expected.entries = 2;
    expected.misses = 3;
    expected.insertions = 3;
    assert_eq!(engine.dns_cache_stats(), Some(expected));
    let stats = tunnel_ping(
        &engine,
        proxy,
        &format!("live.purge.test:{}", echo.addr.port()),
        b"live-after-purge",
        "live name survives explicit expired purge",
        |s| s.legacy.direct == 4,
    )
    .await;
    assert_eq!(stats.legacy.failed, 0);
    expected.hits = 1;
    assert_eq!(engine.dns_cache_stats(), Some(expected));
    assert_eq!(echo.count(), 4);
    let queried: Vec<String> = dns.queries().into_iter().map(|q| q.name).collect();
    assert_eq!(
        queried,
        ["expire.purge.test", "live.purge.test", "expire.purge.test"]
    );
    stop(engine).await;
    echo.close();
    dns.close();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fallback_chain_fails_over_on_transport_and_server_failures_but_not_negative_answers() {
    let primary = TestDns::start().await;
    let fallback = TestDns::start().await;
    primary.set_drop("timeout.fallback.test");
    primary.set_rcode("servfail.fallback.test", ResponseCode::ServFail);
    primary.set_rcode("nxdomain.fallback.test", ResponseCode::NxDomain);
    primary.set_answer("nodata.fallback.test", &[], &[], 30);
    primary.set_rcode("negative.fallback.test", ResponseCode::ServFail);
    for name in [
        "timeout.fallback.test",
        "servfail.fallback.test",
        "nxdomain.fallback.test",
        "nodata.fallback.test",
    ] {
        fallback.set_answer(name, &[Ipv4Addr::LOCALHOST], &[], 30);
    }
    fallback.set_rcode("negative.fallback.test", ResponseCode::NxDomain);

    let echo = spawn_echo().await;
    let extra = format!(
        "  ipv6: false\n  fallback:\n    - tcp://{}\n",
        fallback.tcp_addr
    );
    let (engine, proxy) = started(&source(
        "",
        &dns_udp(primary.udp_addr, &extra),
        "  - MATCH,DIRECT\n",
    ))
    .await;

    // The primary deliberately stays silent. Only its configured timeout may
    // trigger the fallback, which answers over an independently mapped TCP URI.
    let began = Instant::now();
    let (mut tunnel, head) = http_connect_with_limit(
        proxy,
        &format!("timeout.fallback.test:{}", echo.addr.port()),
        FAILURE_IO,
    )
    .await;
    assert!(
        head.starts_with(b"HTTP/1.1 200 "),
        "transport-failure failover: {}",
        String::from_utf8_lossy(&head)
    );
    assert!(
        began.elapsed() >= Duration::from_secs(4) && began.elapsed() < Duration::from_secs(10),
        "fallback must follow the configured primary timeout, elapsed={:?}",
        began.elapsed()
    );
    timeout(IO, tunnel.write_all(b"timeout-failover"))
        .await
        .unwrap()
        .unwrap();
    let mut echoed = [0u8; 16];
    read_exact_timed(&mut tunnel, &mut echoed, IO).await;
    assert_eq!(&echoed, b"timeout-failover");
    let _ = tunnel.shutdown().await;
    drop(tunnel);
    let stats = wait_stats(&engine, "transport-failure failover", |snapshot| {
        snapshot.legacy.direct == 1
    })
    .await;
    assert_eq!(stats.legacy.failed, 0);
    assert_eq!(stats.legacy.proxied, 0);
    assert_eq!(stats.legacy.rejected, 0);

    let stats = tunnel_ping(
        &engine,
        proxy,
        &format!("servfail.fallback.test:{}", echo.addr.port()),
        b"servfail-failover",
        "server-failure failover",
        |snapshot| snapshot.legacy.direct == 2,
    )
    .await;
    assert_eq!(stats.legacy.failed, 0);
    assert_eq!(stats.legacy.proxied, 0);
    assert_eq!(stats.legacy.rejected, 0);
    assert_eq!(echo.count(), 2);

    for (offset, (host, label)) in [
        ("nxdomain.fallback.test", "NXDOMAIN"),
        ("nodata.fallback.test", "NODATA"),
        ("negative.fallback.test", "failed fallback"),
    ]
    .into_iter()
    .enumerate()
    {
        let (refused, head) = http_connect(proxy, &format!("{host}:{}", echo.addr.port())).await;
        assert!(
            head.starts_with(b"HTTP/1.1 502 "),
            "{label} must fail closed without DIRECT: {}",
            String::from_utf8_lossy(&head)
        );
        drop(refused);
        let stats = wait_stats(&engine, label, |snapshot| {
            snapshot.legacy.failed == offset as u64 + 1
        })
        .await;
        assert_eq!(stats.legacy.direct, 2, "{label}");
        assert_eq!(stats.legacy.proxied, 0, "{label}");
        assert_eq!(stats.legacy.rejected, 0, "{label}");
        assert_eq!(echo.count(), 2, "{label} dialed the echo target");
    }

    let primary_queries = primary.queries();
    let queried: Vec<&str> = primary_queries
        .iter()
        .map(|query| query.name.as_str())
        .collect();
    assert_eq!(
        queried,
        [
            "timeout.fallback.test",
            "servfail.fallback.test",
            "nxdomain.fallback.test",
            "nodata.fallback.test",
            "negative.fallback.test",
        ],
        "each lookup reaches the primary once without client-side retry"
    );
    for query in primary_queries {
        assert_eq!(query.transport, "udp");
        assert_eq!(query.server, primary.udp_addr);
        assert_eq!(query.qtype, RecordType::A);
    }
    let fallback_queries = fallback.queries();
    let queried: Vec<&str> = fallback_queries
        .iter()
        .map(|query| query.name.as_str())
        .collect();
    assert_eq!(
        queried,
        [
            "timeout.fallback.test",
            "servfail.fallback.test",
            "negative.fallback.test",
        ],
        "default filtering omits NXDOMAIN and NODATA but consults fallback after transport/server errors"
    );
    for query in fallback_queries {
        assert_eq!(query.transport, "tcp");
        assert_eq!(query.server, fallback.tcp_addr);
        assert_eq!(query.qtype, RecordType::A);
    }

    stop(engine).await;
    echo.close();
    primary.close();
    fallback.close();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn explicit_fallback_on_replaces_defaults_in_the_runtime_resolver() {
    let primary = TestDns::start().await;
    let fallback = TestDns::start().await;
    for name in [
        "nxdomain.explicit.test",
        "nodata.explicit.test",
        "servfail.explicit.test",
    ] {
        fallback.set_answer(name, &[Ipv4Addr::LOCALHOST], &[], 30);
    }
    primary.set_rcode("nxdomain.explicit.test", ResponseCode::NxDomain);
    primary.set_answer("nodata.explicit.test", &[], &[], 30);
    primary.set_rcode("servfail.explicit.test", ResponseCode::ServFail);
    let echo = spawn_echo().await;
    let authority = |host: &str| format!("{host}:{}", echo.addr.port());
    let named = |queries: &[QueryLog]| -> Vec<String> {
        queries.iter().map(|query| query.name.clone()).collect()
    };

    // Listing only negative-answer classes replaces the default. NXDOMAIN and
    // NODATA now fail over; SERVFAIL no longer consults the fallback servers.
    let selected_negative = format!(
        "  ipv6: false\n  fallback:\n    - tcp://{}\n  fallback-on: [nxdomain, empty]\n",
        fallback.tcp_addr
    );
    let negative_source = source(
        "",
        &dns_udp(primary.udp_addr, &selected_negative),
        "  - MATCH,DIRECT\n",
    );
    let (engine, proxy) = started(&negative_source).await;
    for (count, host, payload) in [
        (1, "nxdomain.explicit.test", b"nx-trigger".as_slice()),
        (2, "nodata.explicit.test", b"nodata-trigger".as_slice()),
    ] {
        let stats = tunnel_ping(
            &engine,
            proxy,
            &authority(host),
            payload,
            host,
            move |snapshot| snapshot.legacy.direct == count,
        )
        .await;
        assert_eq!(stats.legacy.failed, 0, "{host}");
        assert_eq!(stats.legacy.proxied, 0, "{host}");
        assert_eq!(stats.legacy.rejected, 0, "{host}");
    }
    assert_eq!(echo.count(), 2);
    let (refused, head) = http_connect(proxy, &authority("servfail.explicit.test")).await;
    assert!(
        head.starts_with(b"HTTP/1.1 502 "),
        "omitted server-failure trigger must not consult the fallback: {}",
        String::from_utf8_lossy(&head)
    );
    drop(refused);
    let stats = wait_stats(&engine, "omitted server-failure trigger", |snapshot| {
        snapshot.legacy.failed == 1
    })
    .await;
    assert_eq!(stats.legacy.direct, 2);
    assert_eq!(stats.legacy.proxied, 0);
    assert_eq!(stats.legacy.rejected, 0);
    assert_eq!(echo.count(), 2);
    assert_eq!(
        named(&primary.queries()),
        [
            "nxdomain.explicit.test",
            "nodata.explicit.test",
            "servfail.explicit.test",
        ]
    );
    assert_eq!(
        named(&fallback.queries()),
        ["nxdomain.explicit.test", "nodata.explicit.test"]
    );
    for query in fallback.queries() {
        assert_eq!(query.transport, "tcp");
        assert_eq!(query.server, fallback.tcp_addr);
        assert_eq!(query.qtype, RecordType::A);
    }
    stop(engine).await;

    // A new generation selects only server-failure: SERVFAIL now falls over,
    // while the previously selected negative answers must not do so.
    primary.clear_queries();
    fallback.clear_queries();
    let selected_server = format!(
        "  ipv6: false\n  fallback:\n    - tcp://{}\n  fallback-on: [server-failure]\n",
        fallback.tcp_addr
    );
    let server_source = source(
        "",
        &dns_udp(primary.udp_addr, &selected_server),
        "  - MATCH,DIRECT\n",
    );
    let (engine, proxy) = started(&server_source).await;
    let stats = tunnel_ping(
        &engine,
        proxy,
        &authority("servfail.explicit.test"),
        b"server-only",
        "explicit server-failure",
        |snapshot| snapshot.legacy.direct == 1,
    )
    .await;
    assert_eq!(stats.legacy.failed, 0);
    assert_eq!(stats.legacy.proxied, 0);
    assert_eq!(stats.legacy.rejected, 0);
    assert_eq!(echo.count(), 3);
    for (host, label) in [
        (
            "nxdomain.explicit.test",
            "NXDOMAIN with server-failure only",
        ),
        ("nodata.explicit.test", "NODATA with server-failure only"),
    ] {
        let (refused, head) = http_connect(proxy, &authority(host)).await;
        assert!(
            head.starts_with(b"HTTP/1.1 502 "),
            "{label}: {}",
            String::from_utf8_lossy(&head)
        );
        drop(refused);
    }
    let stats = wait_stats(&engine, "omitted negative triggers", |snapshot| {
        snapshot.legacy.failed == 2
    })
    .await;
    assert_eq!(stats.legacy.direct, 1);
    assert_eq!(stats.legacy.proxied, 0);
    assert_eq!(stats.legacy.rejected, 0);
    assert_eq!(echo.count(), 3);
    assert_eq!(
        named(&primary.queries()),
        [
            "servfail.explicit.test",
            "nxdomain.explicit.test",
            "nodata.explicit.test",
        ]
    );
    assert_eq!(named(&fallback.queries()), ["servfail.explicit.test"]);
    assert_eq!(fallback.queries()[0].transport, "tcp");
    assert_eq!(fallback.queries()[0].server, fallback.tcp_addr);

    stop(engine).await;
    echo.close();
    primary.close();
    fallback.close();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn configured_per_exchange_timeout_fails_closed_without_system_lookup_or_direct_dial() {
    let dns = TestDns::start().await;
    let host = "short-timeout.dns.test";
    dns.set_drop(host);
    let echo = spawn_echo().await;
    let extra = "  request-timeout-ms: 250\n";
    let (engine, proxy) = started(&source(
        "",
        &dns_udp(dns.udp_addr, extra),
        "  - MATCH,DIRECT\n",
    ))
    .await;

    let began = Instant::now();
    let (mut refused, head) =
        http_connect_with_limit(proxy, &format!("{host}:{}", echo.addr.port()), FAILURE_IO).await;
    let elapsed = began.elapsed();
    assert!(
        head.starts_with(b"HTTP/1.1 502 "),
        "configured DNS timeout must fail closed: {}",
        String::from_utf8_lossy(&head)
    );
    let _ = refused.shutdown().await;
    drop(refused);
    let stats = wait_stats(&engine, "configured DNS timeout", |s| s.legacy.failed == 1).await;
    assert_eq!(stats.legacy.active, 0);
    assert_eq!(stats.legacy.accepted, 1);
    assert_no_termination_fallback(&stats, "configured DNS timeout", |s| {
        s.legacy.direct == 0 && s.legacy.proxied == 0 && s.legacy.rejected == 0
    });
    assert_eq!(
        echo.count(),
        0,
        "timed-out DNS never dialed the echo target"
    );
    assert!(
        elapsed >= Duration::from_millis(150) && elapsed < Duration::from_secs(4),
        "250 ms per-exchange timeout should fire well before the 5 s default, elapsed={elapsed:?}"
    );
    assert_eq!(
        dns.queries(),
        vec![QueryLog {
            transport: "udp",
            server: dns.udp_addr,
            name: host.to_string(),
            qtype: RecordType::A,
        }]
    );

    stop(engine).await;
    echo.close();
    dns.close();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn configured_cname_depth_follows_bounded_chain_and_rejects_a_deeper_answer() {
    let dns = TestDns::start().await;
    let allowed = "two-links.cname.test";
    dns.set_cname_chain(
        allowed,
        &["middle.cname.test", "end.cname.test"],
        &[Ipv4Addr::LOCALHOST],
        30,
    );
    let too_deep = "three-links.cname.test";
    dns.set_cname_chain(
        too_deep,
        &["first.cname.test", "second.cname.test", "end.cname.test"],
        &[Ipv4Addr::LOCALHOST],
        30,
    );
    let echo = spawn_echo().await;
    let extra = "  max-cname-depth: 2\n";
    let (engine, proxy) = started(&source(
        "",
        &dns_udp(dns.udp_addr, extra),
        "  - MATCH,DIRECT\n",
    ))
    .await;

    let payload = b"two-cnames";
    let stats = tunnel_ping(
        &engine,
        proxy,
        &format!("{allowed}:{}", echo.addr.port()),
        payload,
        "two-link CNAME chain within configured depth",
        |s| s.legacy.direct == 1,
    )
    .await;
    assert_eq!(stats.legacy.failed, 0);
    assert_eq!(stats.legacy.proxied, 0);
    assert_eq!(stats.legacy.rejected, 0);
    assert_eq!(stats.legacy.active, 0);
    assert_eq!(echo.count(), 1);

    let (mut refused, head) =
        http_connect(proxy, &format!("{too_deep}:{}", echo.addr.port())).await;
    assert!(
        head.starts_with(b"HTTP/1.1 502 "),
        "CNAME chain deeper than max-cname-depth must fail closed: {}",
        String::from_utf8_lossy(&head)
    );
    let _ = refused.shutdown().await;
    drop(refused);
    let stats = wait_stats(&engine, "over-depth CNAME chain", |s| s.legacy.failed == 1).await;
    assert_eq!(stats.legacy.active, 0);
    assert_eq!(stats.legacy.accepted, 2);
    assert_eq!(stats.legacy.direct, 1);
    assert_eq!(stats.legacy.proxied, 0);
    assert_eq!(stats.legacy.rejected, 0);
    assert_eq!(
        echo.count(),
        1,
        "over-depth DNS failure never reached the echo target"
    );
    assert_eq!(
        dns.queries(),
        [allowed, too_deep]
            .into_iter()
            .map(|name| QueryLog {
                transport: "udp",
                server: dns.udp_addr,
                name: name.to_string(),
                qtype: RecordType::A,
            })
            .collect::<Vec<_>>(),
        "the resolver reads each complete chain from its original query's answer"
    );

    stop(engine).await;
    echo.close();
    dns.close();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn typed_invalidation_evicts_only_the_selected_family_and_preserves_other_entries() {
    const TYPE_INVALID: &str = "DNS cache invalidation record_type must be exactly A or AAAA";
    const HOST_INVALID: &str =
        "DNS cache invalidation requires a valid non-root ASCII lookup host without wildcard labels";
    let dns = TestDns::start().await;
    let host = "dual.typed.cache.test";
    dns.set_answer(host, &[Ipv4Addr::LOCALHOST], &[Ipv6Addr::LOCALHOST], 60);
    let echo = spawn_echo().await;
    let address = format!("{host}:{}", echo.addr.port());
    let config = source(
        "",
        &dns_udp(
            dns.udp_addr,
            "  ipv6: true\n  cache:\n    enabled: true\n    max-entries: 8\n    min-ttl: 0\n    max-ttl: 60\n    negative-ttl: 30\n",
        ),
        "  - MATCH,DIRECT\n",
    );
    let engine = FullEngine::new(parse_config(&config).unwrap());
    let mut expected = empty_cache_snapshot(1, 8);

    // Before start validation is shared, but a valid selector is a successful
    // no-resolver no-op and does not implicitly publish a resolver.
    let invalid = engine
        .invalidate_dns_host_type("*.cache.test", "aaaa")
        .unwrap_err();
    assert_eq!(invalid.code, "INVALID_DNS_RECORD_TYPE");
    assert_eq!(invalid.message, TYPE_INVALID);
    assert!(!invalid.message.contains("cache.test"));
    let invalid = engine
        .invalidate_dns_host_type("*.cache.test", "AAAA")
        .unwrap_err();
    assert_eq!(invalid.code, "INVALID_DNS_HOST");
    assert_eq!(invalid.message, HOST_INVALID);
    assert_eq!(engine.invalidate_dns_host_type(host, "A"), Ok(false));
    assert_eq!(engine.dns_cache_stats(), None);
    assert!(dns.queries().is_empty());

    let status = timeout(IO, engine.start())
        .await
        .expect("start timeout")
        .expect("start failed");
    let proxy: SocketAddr = status.mixed_address.unwrap().parse().unwrap();
    assert_eq!(engine.dns_cache_stats(), Some(expected));
    let counts = |queries: &[QueryLog]| {
        (
            queries.iter().filter(|q| q.qtype == RecordType::A).count(),
            queries
                .iter()
                .filter(|q| q.qtype == RecordType::AAAA)
                .count(),
        )
    };

    // First lookup misses both families. The synthetic authority answers each
    // type separately; both positive records enter the same generation cache.
    let stats = tunnel_ping(
        &engine,
        proxy,
        &address,
        b"typed-first-both-families",
        "first dual-stack typed lookup",
        |s| s.legacy.direct == 1,
    )
    .await;
    assert_eq!(stats.legacy.failed, 0);
    expected.entries = 2;
    expected.misses = 2;
    expected.insertions = 2;
    assert_eq!(engine.dns_cache_stats(), Some(expected));
    assert_eq!(counts(&dns.queries()), (1, 1));
    assert_eq!(echo.count(), 1);

    // Both records serve the next lookup without another question.
    tunnel_ping(
        &engine,
        proxy,
        &address,
        b"typed-both-family-cache-hit",
        "second dual-stack typed lookup",
        |s| s.legacy.direct == 2,
    )
    .await;
    expected.hits = 2;
    assert_eq!(engine.dns_cache_stats(), Some(expected));
    assert_eq!(counts(&dns.queries()), (1, 1));

    // A is selected by canonical case and trailing dot. AAAA stays cached.
    assert_eq!(
        engine.invalidate_dns_host_type("DUAL.TYPED.CACHE.TEST.", "A"),
        Ok(true)
    );
    expected.entries = 1;
    expected.invalidations = 1;
    assert_eq!(engine.dns_cache_stats(), Some(expected));
    assert!(dns.queries().iter().all(|query| query.name == host
        && query.transport == "udp"
        && query.server == dns.udp_addr));
    let stats = tunnel_ping(
        &engine,
        proxy,
        &address,
        b"typed-a-miss-aaaa-hit",
        "A refills independently of retained AAAA",
        |s| s.legacy.direct == 3,
    )
    .await;
    assert_eq!(stats.legacy.failed, 0);
    expected.entries = 2;
    expected.misses = 3;
    expected.hits = 3;
    expected.insertions = 3;
    assert_eq!(engine.dns_cache_stats(), Some(expected));
    assert_eq!(counts(&dns.queries()), (2, 1));

    // The repopulated A and retained AAAA make the next lookup a double hit.
    tunnel_ping(
        &engine,
        proxy,
        &address,
        b"typed-refilled-both-hit",
        "both families cached after A refill",
        |s| s.legacy.direct == 4,
    )
    .await;
    expected.hits = 5;
    assert_eq!(engine.dns_cache_stats(), Some(expected));
    assert_eq!(counts(&dns.queries()), (2, 1));

    // Evict only AAAA now. A hits, only AAAA reaches the wire, and the
    // aggregate counters do not lose the invalidation history.
    assert_eq!(engine.invalidate_dns_host_type(host, "AAAA"), Ok(true));
    expected.entries = 1;
    expected.invalidations = 2;
    assert_eq!(engine.dns_cache_stats(), Some(expected));
    tunnel_ping(
        &engine,
        proxy,
        &address,
        b"typed-aaaa-miss-a-hit",
        "AAAA refills independently of retained A",
        |s| s.legacy.direct == 5,
    )
    .await;
    expected.entries = 2;
    expected.misses = 4;
    expected.hits = 6;
    expected.insertions = 4;
    assert_eq!(engine.dns_cache_stats(), Some(expected));
    assert_eq!(counts(&dns.queries()), (2, 2));

    // A valid selector for a name with no entries is a counted typed event.
    assert_eq!(
        engine.invalidate_dns_host_type("ABSENT.TYPED.CACHE.TEST.", "AAAA"),
        Ok(true)
    );
    expected.invalidations = 3;
    assert_eq!(engine.dns_cache_stats(), Some(expected));
    tunnel_ping(
        &engine,
        proxy,
        &address,
        b"typed-neighbor-remains-cached",
        "both families retained after unrelated host invalidation",
        |s| s.legacy.direct == 6,
    )
    .await;
    expected.hits = 8;
    assert_eq!(engine.dns_cache_stats(), Some(expected));
    assert_eq!(counts(&dns.queries()), (2, 2));

    // Invalid grammar never changes counters or reaches the resolver. Selector
    // validation precedes host validation and neither diagnostic reflects it.
    for selector in [
        "",
        "a",
        "aaaa",
        "A ",
        " A",
        "A/AAAA",
        "CNAME",
        "AAAA-sentinel",
    ] {
        for target in [host, "*.typed-host-sentinel.invalid"] {
            let error = engine
                .invalidate_dns_host_type(target, selector)
                .unwrap_err();
            assert_eq!(
                error.code, "INVALID_DNS_RECORD_TYPE",
                "{selector:?} {target:?}"
            );
            assert_eq!(error.message, TYPE_INVALID);
            assert!(!error.message.contains("AAAA-sentinel"));
            assert!(!error.message.contains("typed-host-sentinel"));
        }
    }
    for target in ["", ".", "*.cache.test", "typed host sentinel"] {
        for selector in ["A", "AAAA"] {
            let error = engine
                .invalidate_dns_host_type(target, selector)
                .unwrap_err();
            assert_eq!(error.code, "INVALID_DNS_HOST");
            assert_eq!(error.message, HOST_INVALID);
        }
    }
    assert_eq!(engine.dns_cache_stats(), Some(expected));
    assert_eq!(counts(&dns.queries()), (2, 2));
    assert_eq!(echo.count(), 6);
    assert_eq!(engine.config_generation(), 1);

    // Stop retires the resolver: validation still runs first, valid typed
    // requests are no-ops, and nothing is sent to the fixture.
    stop(engine.clone()).await;
    assert_eq!(engine.invalidate_dns_host_type(host, "A"), Ok(false));
    let error = engine.invalidate_dns_host_type(host, "a").unwrap_err();
    assert_eq!(error.code, "INVALID_DNS_RECORD_TYPE");
    assert_eq!(error.message, TYPE_INVALID);
    assert_eq!(engine.dns_cache_stats(), None);
    assert_eq!(counts(&dns.queries()), (2, 2));
    echo.close();
    dns.close();
}
