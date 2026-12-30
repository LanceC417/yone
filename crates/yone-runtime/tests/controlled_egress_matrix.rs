#![allow(dead_code)]

//! Permanent controlled-egress matrix tests for the eight named upstream
//! transports. Every peer is a real loopback fixture from the existing full
//! suites; the only test overlay is ControlledNetwork approval/rejection and
//! the deterministic connect/connected barriers.

#[cfg(feature = "controlled-egress")]
#[path = "support/engine_fixtures.rs"]
mod engine;
#[cfg(feature = "controlled-egress")]
#[path = "support/secure_fixtures.rs"]
mod secure;
#[cfg(feature = "controlled-egress")]
#[path = "support/transports_fixtures.rs"]
mod transports;

#[cfg(feature = "controlled-egress")]
mod enabled {
    use super::{engine, secure, transports};

    use std::net::{Ipv4Addr, SocketAddr};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::time::Duration;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream, UdpSocket};
    use tokio::sync::{mpsc, Semaphore};
    use tokio::task::JoinHandle;
    use tokio::time::timeout;
    use yone_core::parse_config;
    use yone_dns::{
        decode_message, encode_message, DnsMessage, RData, RecordClass, RecordType, ResourceRecord,
        ResponseCode,
    };
    use yone_runtime::{
        ControlledEgressPurpose as Purpose, ControlledNetwork, ControlledRequest, FullEngine,
        TrustAnchors,
    };
    use yone_transport::controlled_egress::ConnectHook;

    const BASIC_TOKEN: &str = "YWxpY2U6czNjcjN0LXN5bnRoZXRpYw=="; // alice:s3cr3t-synthetic
    const PASSWORD: &str = "synthetic-ss-secret";

    /// Reads a client connection to close. A peer reset with no leaked bytes
    /// is a valid closed connection; the caller still asserts the byte count.
    async fn read_client_close(client: &mut TcpStream, reply: &mut Vec<u8>, label: &str) -> usize {
        match timeout(Duration::from_secs(3), client.read_to_end(reply)).await {
            Ok(Ok(count)) => count,
            Ok(Err(error))
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionAborted
                ) =>
            {
                reply.len()
            }
            Ok(Err(error)) => panic!("{label}: client close read: {error:?}"),
            Err(_) => panic!("{label}: client close timeout"),
        }
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Kind {
        HttpAuth,
        SocksAuth,
        Ss,
        VlessTcp,
        VlessTls,
        VlessWs,
        VlessWss,
        TrojanWss,
    }

    const KINDS: [Kind; 8] = [
        Kind::HttpAuth,
        Kind::SocksAuth,
        Kind::Ss,
        Kind::VlessTcp,
        Kind::VlessTls,
        Kind::VlessWs,
        Kind::VlessWss,
        Kind::TrojanWss,
    ];

    impl Kind {
        fn name(self) -> &'static str {
            match self {
                Kind::HttpAuth => "http-auth",
                Kind::SocksAuth => "socks-auth",
                Kind::Ss => "ss-chacha20-ietf-poly1305",
                Kind::VlessTcp => "vless-tcp",
                Kind::VlessTls => "vless-tls",
                Kind::VlessWs => "vless-ws",
                Kind::VlessWss => "vless-wss",
                Kind::TrojanWss => "trojan-wss",
            }
        }

        fn purpose(self) -> Purpose {
            match self {
                Kind::HttpAuth | Kind::SocksAuth | Kind::Ss | Kind::VlessTcp => Purpose::NamedTcp,
                Kind::VlessTls | Kind::VlessWss | Kind::TrojanWss => Purpose::NamedTls,
                Kind::VlessWs => Purpose::WebSocket,
            }
        }

        /// Protocol options for peers that only need to reach a raw TCP listener.
        fn raw_opts(self) -> String {
            match self {
            Kind::HttpAuth => "type: http, username: alice, password: s3cr3t-synthetic".to_owned(),
            Kind::SocksAuth => {
                "type: socks5, username: alice, password: s3cr3t-synthetic".to_owned()
            }
            Kind::Ss => format!(
                "type: ss, cipher: chacha20-ietf-poly1305, password: {PASSWORD}"
            ),
            Kind::VlessTcp => format!("type: vless, uuid: {}, tls: false", secure::UUID),
            Kind::VlessTls => {
                format!("type: vless, uuid: {}, tls: true, sni: localhost", secure::UUID)
            }
            Kind::VlessWs => format!(
                "type: vless, uuid: {}, tls: false, network: ws, ws-opts: {{path: /local}}",
                secure::UUID
            ),
            Kind::VlessWss => format!(
                "type: vless, uuid: {}, tls: true, sni: localhost, network: ws, ws-opts: {{path: /local}}",
                secure::UUID
            ),
            Kind::TrojanWss => format!(
                "type: trojan, password: {}, tls: true, sni: localhost, network: ws, ws-opts: {{path: /local}}",
                secure::TROJAN_PASSWORD
            ),
        }
        }
    }

    fn proxy_source(port: u16, opts: &str) -> String {
        format!(
        "yone-profile: full-v2\nmode: rule\nmixed-port: 0\nbind-address: 127.0.0.1\nproxies:\n  - {{name: upstream, server: 127.0.0.1, port: {port}, {opts}}}\nrules:\n  - MATCH,upstream\n"
    )
    }

    const DIRECT_SOURCE: &str = "yone-profile: full-v2\nmode: rule\nmixed-port: 0\nbind-address: 127.0.0.1\nrules:\n  - MATCH,DIRECT\n";

    fn start_controlled(
        source: &str,
        network: Arc<ControlledNetwork>,
        trust: TrustAnchors,
    ) -> FullEngine {
        FullEngine::with_controlled_network(
            parse_config(source).expect("matrix config parses"),
            trust,
            network,
        )
    }

    async fn start_mixed(engine: &FullEngine) -> SocketAddr {
        timeout(Duration::from_secs(4), engine.start())
            .await
            .expect("engine start timeout")
            .expect("engine start failed")
            .mixed_address
            .expect("mixed address")
            .parse()
            .expect("mixed socket address")
    }

    async fn stop_engine(engine: &FullEngine) {
        let stopped = timeout(Duration::from_secs(5), engine.stop())
            .await
            .expect("engine stop timeout");
        assert_eq!(stopped.state, "stopped");
    }

    fn assert_request_fields(
        request: &ControlledRequest,
        network: &ControlledNetwork,
        label: &str,
        purpose: Purpose,
        peer: SocketAddr,
    ) {
        assert_eq!(request.purpose, purpose, "{label}: purpose");
        assert_eq!(request.peer, Some(peer), "{label}: peer");
        assert_eq!(
            request.instance_id,
            network.instance_id(),
            "{label}: instance"
        );
        assert_eq!(request.config_generation, 1, "{label}: config generation");
        // The exact live generation is asserted by spawn_approver at observation
        // time; stop() legitimately advances the network generation afterwards.
        assert!(
            request.network_generation > 0,
            "{label}: network generation"
        );
        assert!(request.object_serial > 0, "{label}: object serial");
        if let Some(local) = request.object_local_addr {
            assert!(local.ip().is_loopback(), "{label}: local address {local}");
        }
    }

    fn assert_idle(network: &ControlledNetwork, label: &str) {
        let stats = network.stats();
        assert_eq!(stats.pending, 0, "{label}: pending {}", stats.pending);
        assert_eq!(
            stats.held_sockets, 0,
            "{label}: held {}",
            stats.held_sockets
        );
        assert_eq!(
            stats.approved_unleased, 0,
            "{label}: approved_unleased {}",
            stats.approved_unleased
        );
        assert_eq!(stats.active, 0, "{label}: active {}", stats.active);
    }

    #[derive(Clone, Copy, Debug)]
    enum Decision {
        Approve,
        Reject,
    }

    /// Approve or reject each newly pending request in arrival order. The returned
    /// task finishes after issuing all expected decisions and returns every request
    /// so tests can assert exact purpose/instance/generation/peer metadata.
    fn spawn_approver(
        network: Arc<ControlledNetwork>,
        expected: usize,
        decisions: Vec<Decision>,
    ) -> JoinHandle<Vec<ControlledRequest>> {
        tokio::spawn(async move {
            let mut handled: Vec<u64> = Vec::new();
            let mut requests = Vec::new();
            for index in 0..expected {
                let request = timeout(Duration::from_secs(8), async {
                    loop {
                        if let Some(found) = network
                            .pending_requests()
                            .into_iter()
                            .find(|r| !handled.contains(&r.socket_id))
                        {
                            break found;
                        }
                        tokio::time::sleep(Duration::from_millis(2)).await;
                    }
                })
                .await
                .unwrap_or_else(|_| panic!("approver request {} timeout", index + 1));
                assert_eq!(
                    request.network_generation,
                    network.stats().network_generation,
                    "approver: live network generation at request {}",
                    request.socket_id
                );
                assert_eq!(request.config_generation, 1, "approver: config generation");
                handled.push(request.socket_id);
                requests.push(request.clone());
                match decisions.get(index).copied().unwrap_or(Decision::Approve) {
                    Decision::Approve => network.approve(request.socket_id).expect("approve"),
                    Decision::Reject => network.reject(request.socket_id).expect("reject"),
                }
            }
            requests
        })
    }

    async fn finish_approver(handle: JoinHandle<Vec<ControlledRequest>>) -> Vec<ControlledRequest> {
        timeout(Duration::from_secs(8), handle)
            .await
            .expect("approver timeout")
            .expect("approver panicked")
    }

    fn blocking_hook(sender: mpsc::UnboundedSender<u64>, gate: Arc<Semaphore>) -> ConnectHook {
        Arc::new(move |socket_id| {
            let sender = sender.clone();
            let gate = gate.clone();
            Box::pin(async move {
                let _ = sender.send(socket_id);
                let permit = gate.acquire().await.expect("gate semaphore open");
                drop(permit);
            })
        })
    }

    async fn await_hook(receiver: &mut mpsc::UnboundedReceiver<u64>, label: &str) -> u64 {
        timeout(Duration::from_secs(4), receiver.recv())
            .await
            .unwrap_or_else(|_| panic!("{label}: hook not reached"))
            .expect("hook channel closed")
    }

    async fn connect_client(proxy: SocketAddr, authority: &str) -> (TcpStream, Vec<u8>) {
        engine::http_connect(proxy, authority).await
    }

    async fn assert_echo_roundtrip(stream: &mut TcpStream, label: &str) {
        let payload: Vec<u8> = (0..(512usize + label.len()))
            .map(|i| ((i * 31 + 17) % 256) as u8)
            .collect();
        timeout(Duration::from_secs(4), stream.write_all(&payload))
            .await
            .unwrap_or_else(|_| panic!("{label}: echo write timeout"))
            .expect("echo write");
        let mut echoed = vec![0u8; payload.len()];
        timeout(Duration::from_secs(4), stream.read_exact(&mut echoed))
            .await
            .unwrap_or_else(|_| panic!("{label}: echo read timeout"))
            .expect("echo read");
        assert_eq!(echoed, payload, "{label}: echo payload changed");
    }

    struct UdpDns {
        addr: SocketAddr,
        queries: Arc<AtomicUsize>,
        task: JoinHandle<()>,
    }

    impl UdpDns {
        async fn start(answer: Vec<Ipv4Addr>) -> Self {
            let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let addr = socket.local_addr().unwrap();
            let queries = Arc::new(AtomicUsize::new(0));
            let counter = queries.clone();
            let task = tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                loop {
                    let Ok((len, peer)) = socket.recv_from(&mut buf).await else {
                        break;
                    };
                    let Ok(request) = decode_message(&buf[..len]) else {
                        continue;
                    };
                    let Some(question) = request.questions.first().cloned() else {
                        continue;
                    };
                    counter.fetch_add(1, Ordering::SeqCst);
                    let mut response =
                        DnsMessage::query(request.id, question.name.clone(), question.qtype);
                    response.flags.set_qr(true);
                    response.flags.set_authoritative(true);
                    response.flags.set_recursion_available(true);
                    response.set_rcode(ResponseCode::NoError);
                    if question.qtype == RecordType::A {
                        response.answers = answer
                            .iter()
                            .map(|ip| ResourceRecord {
                                name: question.name.clone(),
                                record_type: RecordType::A,
                                class: RecordClass::IN,
                                ttl: 30,
                                rdata: RData::A(*ip),
                            })
                            .collect();
                    }
                    if let Ok(wire) = encode_message(&response) {
                        let _ = socket.send_to(&wire, peer).await;
                    }
                }
            });
            Self {
                addr,
                queries,
                task,
            }
        }

        fn close(self) {
            self.task.abort();
        }
    }

    fn dns_direct_source(dns: SocketAddr) -> String {
        format!(
        "yone-profile: full-v2\nmode: rule\nmixed-port: 0\nbind-address: 127.0.0.1\ndns:\n  enable: true\n  nameserver:\n    - udp://{dns}\nrules:\n  - MATCH,DIRECT\n"
    )
    }

    // ---------------------------------------------------------------------------
    // 1. Eight named methods: approval reaches the real peer and carries a
    //    bidirectional echo round trip.
    // ---------------------------------------------------------------------------

    enum PosFixture {
        Http {
            proxy: engine::FakeHttpProxy,
        },
        Socks {
            proxy: engine::FakeSocksProxy,
        },
        Ss {
            peer: transports::SyntheticSs,
            echo: engine::EchoServer,
        },
        Vless {
            peer: transports::SyntheticVless,
            echo: engine::EchoServer,
        },
        VlessWs {
            peer: secure::SecurePeer,
            echo: engine::EchoServer,
        },
        Secure {
            peer: secure::SecurePeer,
            kind: secure::SecureKind,
            echo: engine::EchoServer,
        },
    }

    async fn spawn_positive(kind: Kind) -> PosFixture {
        match kind {
            Kind::HttpAuth => PosFixture::Http {
                proxy: engine::spawn_http_proxy(Some(BASIC_TOKEN)).await,
            },
            Kind::SocksAuth => PosFixture::Socks {
                proxy: engine::spawn_socks_proxy(Some(("alice", "s3cr3t-synthetic"))).await,
            },
            Kind::Ss => {
                let echo = engine::spawn_echo().await;
                let peer = transports::spawn_synthetic_ss(
                    "chacha20-ietf-poly1305",
                    PASSWORD,
                    transports::SsBehavior::Echo,
                )
                .await;
                PosFixture::Ss { peer, echo }
            }
            Kind::VlessTcp => {
                let echo = engine::spawn_echo().await;
                let peer = transports::spawn_synthetic_vless(
                    secure::UUID_RAW,
                    transports::VlessReply::Echo,
                )
                .await;
                PosFixture::Vless { peer, echo }
            }
            Kind::VlessTls => {
                let echo = engine::spawn_echo().await;
                let peer = secure::spawn_secure_peer(secure::SecureKind::Tls, echo.addr).await;
                PosFixture::Secure {
                    peer,
                    kind: secure::SecureKind::Tls,
                    echo,
                }
            }
            Kind::VlessWs => {
                let echo = engine::spawn_echo().await;
                let peer = secure::spawn_plain_vless_ws_peer(echo.addr).await;
                PosFixture::VlessWs { peer, echo }
            }
            Kind::VlessWss => {
                let echo = engine::spawn_echo().await;
                let peer = secure::spawn_secure_peer(secure::SecureKind::Wss, echo.addr).await;
                PosFixture::Secure {
                    peer,
                    kind: secure::SecureKind::Wss,
                    echo,
                }
            }
            Kind::TrojanWss => {
                let echo = engine::spawn_echo().await;
                let peer =
                    secure::spawn_secure_peer(secure::SecureKind::TrojanWss, echo.addr).await;
                PosFixture::Secure {
                    peer,
                    kind: secure::SecureKind::TrojanWss,
                    echo,
                }
            }
        }
    }

    impl PosFixture {
        fn proxy_addr(&self) -> SocketAddr {
            match self {
                PosFixture::Http { proxy } => proxy.addr,
                PosFixture::Socks { proxy } => proxy.addr,
                PosFixture::Ss { peer, .. } => peer.addr,
                PosFixture::Vless { peer, .. } => peer.addr,
                PosFixture::VlessWs { peer, .. } | PosFixture::Secure { peer, .. } => peer.addr,
            }
        }

        fn trust(&self) -> TrustAnchors {
            match self {
                PosFixture::Secure { .. } => TrustAnchors::Custom(vec![secure::TEST_CA.to_vec()]),
                _ => TrustAnchors::Webpki,
            }
        }

        fn opts(&self, kind: Kind) -> String {
            match self {
            PosFixture::Http { .. } => {
                "type: http, username: alice, password: s3cr3t-synthetic".to_owned()
            }
            PosFixture::Socks { .. } => {
                "type: socks5, username: alice, password: s3cr3t-synthetic".to_owned()
            }
            PosFixture::Ss { .. } => format!(
                "type: ss, cipher: chacha20-ietf-poly1305, password: {PASSWORD}"
            ),
            PosFixture::Vless { .. } => {
                format!("type: vless, uuid: {}, tls: false", secure::UUID)
            }
            PosFixture::VlessWs { .. } => format!(
                "type: vless, uuid: {}, tls: false, network: ws, ws-opts: {{path: {}}}",
                secure::UUID,
                secure::WS_PATH
            ),
            PosFixture::Secure { .. } => match kind {
                Kind::VlessTls => format!(
                    "type: vless, uuid: {}, tls: true, sni: localhost",
                    secure::UUID
                ),
                Kind::VlessWss => format!(
                    "type: vless, uuid: {}, tls: true, sni: localhost, network: ws, ws-opts: {{path: {}}}",
                    secure::UUID,
                    secure::WS_PATH
                ),
                Kind::TrojanWss => format!(
                    "type: trojan, password: {}, tls: true, sni: localhost, network: ws, ws-opts: {{path: {}}}",
                    secure::TROJAN_PASSWORD,
                    secure::TROJAN_WS_PATH
                ),
                _ => unreachable!(),
            },
        }
        }

        fn echo_addr(&self) -> Option<SocketAddr> {
            match self {
                PosFixture::Http { .. } | PosFixture::Socks { .. } => None,
                PosFixture::Ss { echo, .. }
                | PosFixture::Vless { echo, .. }
                | PosFixture::VlessWs { echo, .. }
                | PosFixture::Secure { echo, .. } => Some(echo.addr),
            }
        }

        async fn open_tunnel(&self, mixed: SocketAddr, label: &str) -> TcpStream {
            match self {
                PosFixture::Http { .. } => {
                    let (stream, head) = connect_client(mixed, "matrix-http.test:443").await;
                    assert!(
                        head.starts_with(b"HTTP/1.1 200 "),
                        "{label}: {:?}",
                        String::from_utf8_lossy(&head)
                    );
                    stream
                }
                PosFixture::Socks { .. } => {
                    let (stream, reply) =
                        engine::socks_connect(mixed, "matrix-socks.test", 443).await;
                    assert_eq!(reply[1], 0, "{label}: socks reply {reply:?}");
                    stream
                }
                _ => {
                    let echo_addr = self.echo_addr().expect("echo peer");
                    let (stream, head) = connect_client(mixed, &echo_addr.to_string()).await;
                    assert!(
                        head.starts_with(b"HTTP/1.1 200 "),
                        "{label}: {:?}",
                        String::from_utf8_lossy(&head)
                    );
                    stream
                }
            }
        }

        async fn assert_peer(&self, kind: Kind, label: &str) {
            match self {
                PosFixture::Http { proxy } => {
                    let seen = proxy.seen.lock().unwrap().clone();
                    assert!(!seen.is_empty(), "{label}: http proxy saw nothing");
                    let text = String::from_utf8_lossy(&seen[0]).to_string();
                    assert!(
                        text.starts_with("CONNECT matrix-http.test:443 HTTP/1.1"),
                        "{label}: {text}"
                    );
                    assert!(
                        text.contains(&format!("Proxy-Authorization: Basic {BASIC_TOKEN}")),
                        "{label}: auth missing {text}"
                    );
                    assert!(
                        text.contains("\r\nHost: matrix-http.test:443"),
                        "{label}: {text}"
                    );
                }
                PosFixture::Socks { proxy } => {
                    let seen = proxy.seen.lock().unwrap().clone();
                    assert_eq!(seen.len(), 1, "{label}: socks records {seen:?}");
                    assert_eq!(
                        (seen[0].host.as_str(), seen[0].port, seen[0].authenticated),
                        ("matrix-socks.test", 443, true),
                        "{label}: {seen:?}"
                    );
                }
                PosFixture::Ss { peer, echo } => {
                    assert_eq!(
                        peer.accepted.load(Ordering::SeqCst),
                        1,
                        "{label}: peer accepted"
                    );
                    assert_eq!(
                        peer.authenticated.load(Ordering::SeqCst),
                        1,
                        "{label}: ss auth"
                    );
                    assert_eq!(echo.hits.load(Ordering::SeqCst), 1, "{label}: echo hits");
                }
                PosFixture::Vless { peer, echo } => {
                    assert_eq!(
                        peer.accepted.load(Ordering::SeqCst),
                        1,
                        "{label}: peer accepted"
                    );
                    assert_eq!(
                        peer.headers_ok.load(Ordering::SeqCst),
                        1,
                        "{label}: vless headers"
                    );
                    assert_eq!(echo.hits.load(Ordering::SeqCst), 1, "{label}: echo hits");
                }
                PosFixture::VlessWs { peer, echo } => {
                    secure::wait_counter(&peer.state.headers_ok, 1, label).await;
                    secure::wait_counter(&peer.state.protocol_completed, 1, label).await;
                    assert_eq!(
                        peer.state.tcp_accepted.load(Ordering::SeqCst),
                        1,
                        "{label}: tcp accepted"
                    );
                    assert_eq!(
                        peer.state.tls_completed.load(Ordering::SeqCst),
                        0,
                        "{label}: no TLS on ws"
                    );
                    assert_eq!(
                        peer.state.ws_handshake_completed.load(Ordering::SeqCst),
                        1,
                        "{label}: ws upgrade"
                    );
                    assert_eq!(
                        peer.state.headers_ok.load(Ordering::SeqCst),
                        1,
                        "{label}: headers"
                    );
                    assert_eq!(echo.hits.load(Ordering::SeqCst), 1, "{label}: echo hits");
                    peer.state.assert_clean();
                }
                PosFixture::Secure {
                    peer,
                    kind: secure_kind,
                    echo,
                } => {
                    secure::wait_counter(&peer.state.headers_ok, 1, label).await;
                    secure::wait_counter(&peer.state.protocol_completed, 1, label).await;
                    assert_eq!(
                        peer.state.tcp_accepted.load(Ordering::SeqCst),
                        1,
                        "{label}: tcp accepted"
                    );
                    assert_eq!(
                        peer.state.tls_completed.load(Ordering::SeqCst),
                        1,
                        "{label}: tls"
                    );
                    let expected_ws = if matches!(secure_kind, secure::SecureKind::Tls) {
                        0
                    } else {
                        1
                    };
                    assert_eq!(
                        peer.state.ws_handshake_completed.load(Ordering::SeqCst),
                        expected_ws,
                        "{label}: ws handshake"
                    );
                    assert_eq!(
                        peer.state.headers_ok.load(Ordering::SeqCst),
                        1,
                        "{label}: headers"
                    );
                    assert_eq!(
                        peer.state.protocol_completed.load(Ordering::SeqCst),
                        1,
                        "{label}: protocol"
                    );
                    assert_eq!(echo.hits.load(Ordering::SeqCst), 1, "{label}: echo hits");
                    peer.state.assert_clean();
                }
            }
            let _ = kind;
        }

        fn close(self) {
            match self {
                PosFixture::Http { proxy } => proxy.close(),
                PosFixture::Socks { proxy } => proxy.close(),
                PosFixture::Ss { peer, echo } => {
                    peer.close();
                    echo.close();
                }
                PosFixture::Vless { peer, echo } => {
                    peer.close();
                    echo.close();
                }
                PosFixture::VlessWs { peer, echo } => {
                    peer.close();
                    echo.close();
                }
                PosFixture::Secure { peer, echo, .. } => {
                    peer.close();
                    echo.close();
                }
            }
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn approved_named_matrix_reaches_each_real_peer_and_carries_bidirectional_echo() {
        for kind in KINDS {
            let label = kind.name();
            let fixture = spawn_positive(kind).await;
            let network = Arc::new(ControlledNetwork::new());
            let approver = spawn_approver(network.clone(), 1, vec![Decision::Approve]);
            let source = proxy_source(fixture.proxy_addr().port(), &fixture.opts(kind));
            let engine = start_controlled(&source, network.clone(), fixture.trust());
            let mixed = start_mixed(&engine).await;
            let mut tunnel = fixture.open_tunnel(mixed, label).await;
            assert_echo_roundtrip(&mut tunnel, label).await;
            drop(tunnel);
            let stats = engine::wait_stats(&engine, label, |s| s.legacy.proxied == 1).await;
            assert_eq!(
                (
                    stats.legacy.accepted,
                    stats.legacy.direct,
                    stats.legacy.proxied,
                    stats.legacy.failed,
                    stats.legacy.named_failed,
                    stats.legacy.cancelled,
                ),
                (1, 0, 1, 0, 0, 0),
                "{label}: {stats:?}"
            );
            stop_engine(&engine).await;
            let requests = finish_approver(approver).await;
            assert_eq!(requests.len(), 1, "{label}: approvals");
            assert_request_fields(
                &requests[0],
                &network,
                label,
                kind.purpose(),
                fixture.proxy_addr(),
            );
            let net = network.stats();
            assert_eq!(
                (
                    net.created,
                    net.approved,
                    net.rejected,
                    net.connected,
                    net.revoked,
                    net.released_sockets,
                ),
                (1, 1, 0, 1, 0, 1),
                "{label}: {net:?}"
            );
            assert_idle(&network, label);
            fixture.assert_peer(kind, label).await;
            fixture.close();
        }
    }

    // ---------------------------------------------------------------------------
    // 2. Eight named methods: rejection returns 502, touches neither the proxy nor
    //    the requested origin, and leaves no reserved/held resource.
    // ---------------------------------------------------------------------------

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn denied_named_matrix_returns_502_without_reaching_proxy_or_origin() {
        for kind in KINDS {
            let label = kind.name();
            let peer = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let network = Arc::new(ControlledNetwork::new());
            let approver = spawn_approver(network.clone(), 1, vec![Decision::Reject]);
            let source = proxy_source(peer.local_addr().unwrap().port(), &kind.raw_opts());
            let engine = start_controlled(&source, network.clone(), TrustAnchors::Webpki);
            let mixed = start_mixed(&engine).await;
            let (client, head) =
                connect_client(mixed, &origin.local_addr().unwrap().to_string()).await;
            assert!(
                head.starts_with(b"HTTP/1.1 502 "),
                "{label}: expected 502, got {:?}",
                String::from_utf8_lossy(&head)
            );
            drop(client);
            let stats = engine::wait_stats(&engine, label, |s| s.legacy.failed == 1).await;
            assert_eq!(
                (
                    stats.legacy.accepted,
                    stats.legacy.direct,
                    stats.legacy.proxied,
                    stats.legacy.failed,
                    stats.legacy.named_failed,
                    stats.legacy.cancelled,
                ),
                (1, 0, 0, 1, 1, 0),
                "{label}: {stats:?}"
            );
            stop_engine(&engine).await;
            let requests = finish_approver(approver).await;
            assert_eq!(requests.len(), 1, "{label}: approvals");
            assert_request_fields(
                &requests[0],
                &network,
                label,
                kind.purpose(),
                peer.local_addr().unwrap(),
            );
            assert!(
                timeout(Duration::from_millis(60), peer.accept())
                    .await
                    .is_err(),
                "{label}: proxy was dialed after rejection"
            );
            assert!(
                timeout(Duration::from_millis(60), origin.accept())
                    .await
                    .is_err(),
                "{label}: origin was dialed directly after rejection"
            );
            let net = network.stats();
            assert_eq!(
                (
                    net.created,
                    net.approved,
                    net.rejected,
                    net.connected,
                    net.revoked,
                    net.released_sockets,
                ),
                (1, 0, 1, 0, 0, 0),
                "{label}: {net:?}"
            );
            assert_idle(&network, label);
        }
    }

    // ---------------------------------------------------------------------------
    // 3. Eight named methods: approved but revoked before the connect right is
    //    acquired (connect hook runs after approval consumption and before take).
    // ---------------------------------------------------------------------------

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn approved_named_matrix_revoked_before_connect_never_dials_proxy_or_origin() {
        for kind in KINDS {
            let label = kind.name();
            let peer = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let network = Arc::new(ControlledNetwork::new());
            let (tx, mut rx) = mpsc::unbounded_channel();
            let gate = Arc::new(Semaphore::new(0));
            network.set_connect_hook(Some(blocking_hook(tx, gate.clone())));
            let approver = spawn_approver(network.clone(), 1, vec![Decision::Approve]);
            let source = proxy_source(peer.local_addr().unwrap().port(), &kind.raw_opts());
            let engine = start_controlled(&source, network.clone(), TrustAnchors::Webpki);
            let mixed = start_mixed(&engine).await;
            let origin_addr = origin.local_addr().unwrap();
            let mut client = TcpStream::connect(mixed).await.unwrap();
            client
                .write_all(
                    format!("CONNECT {origin_addr} HTTP/1.1\r\nHost: {origin_addr}\r\n\r\n")
                        .as_bytes(),
                )
                .await
                .unwrap();
            let requests = finish_approver(approver).await;
            assert_eq!(requests.len(), 1, "{label}: approvals");
            let hook_id = await_hook(&mut rx, label).await;
            assert_eq!(hook_id, requests[0].socket_id, "{label}: hook id");
            assert_request_fields(
                &requests[0],
                &network,
                label,
                kind.purpose(),
                peer.local_addr().unwrap(),
            );
            tokio::time::sleep(Duration::from_millis(40)).await;
            assert!(
                timeout(Duration::from_millis(40), peer.accept())
                    .await
                    .is_err(),
                "{label}: proxy reached before connect right"
            );
            assert!(
                timeout(Duration::from_millis(40), origin.accept())
                    .await
                    .is_err(),
                "{label}: origin reached before connect right"
            );
            let paused = network.stats();
            assert_eq!(
                paused.connected, 0,
                "{label}: connected before connect right"
            );
            network.revoke(hook_id).expect("revoke approved lease");
            gate.add_permits(1);
            let head = engine::read_head(&mut client).await;
            assert!(
                head.starts_with(b"HTTP/1.1 502 "),
                "{label}: expected 502, got {:?}",
                String::from_utf8_lossy(&head)
            );
            drop(client);
            let stats = engine::wait_stats(&engine, label, |s| s.legacy.failed == 1).await;
            assert_eq!(
                (
                    stats.legacy.accepted,
                    stats.legacy.direct,
                    stats.legacy.proxied,
                    stats.legacy.failed,
                    stats.legacy.named_failed,
                    stats.legacy.cancelled,
                ),
                (1, 0, 0, 1, 1, 0),
                "{label}: {stats:?}"
            );
            stop_engine(&engine).await;
            assert!(
                timeout(Duration::from_millis(40), peer.accept())
                    .await
                    .is_err(),
                "{label}: proxy reached after revoked lease"
            );
            assert!(
                timeout(Duration::from_millis(40), origin.accept())
                    .await
                    .is_err(),
                "{label}: origin reached after revoked lease"
            );
            let net = network.stats();
            assert_eq!(
                (
                    net.created,
                    net.approved,
                    net.rejected,
                    net.connected,
                    net.revoked,
                    net.released_sockets,
                ),
                (1, 1, 0, 0, 1, 1),
                "{label}: {net:?}"
            );
            assert_idle(&network, label);
        }
    }

    // ---------------------------------------------------------------------------
    // 4. Eight named methods: TCP already connected, revoked before the first
    //    protocol write (TLS ClientHello, WS/WSS upgrade, SOCKS greeting, SS salt,
    //    VLESS/Trojan header). The peer must accept the connection and observe zero
    //    application bytes.
    // ---------------------------------------------------------------------------

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn connected_named_matrix_revoked_before_first_write_sends_no_protocol_bytes() {
        for kind in KINDS {
            let label = kind.name();
            let peer = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let network = Arc::new(ControlledNetwork::new());
            let (tx, mut rx) = mpsc::unbounded_channel();
            let gate = Arc::new(Semaphore::new(0));
            network.set_connected_hook(Some(blocking_hook(tx, gate.clone())));
            let approver = spawn_approver(network.clone(), 1, vec![Decision::Approve]);
            let source = proxy_source(peer.local_addr().unwrap().port(), &kind.raw_opts());
            let engine = start_controlled(&source, network.clone(), TrustAnchors::Webpki);
            let mixed = start_mixed(&engine).await;
            let origin_addr = origin.local_addr().unwrap();
            let mut client = TcpStream::connect(mixed).await.unwrap();
            client
                .write_all(
                    format!("CONNECT {origin_addr} HTTP/1.1\r\nHost: {origin_addr}\r\n\r\n")
                        .as_bytes(),
                )
                .await
                .unwrap();
            let requests = finish_approver(approver).await;
            assert_eq!(requests.len(), 1, "{label}: approvals");
            let hook_id = await_hook(&mut rx, label).await;
            assert_eq!(hook_id, requests[0].socket_id, "{label}: hook id");
            assert_request_fields(
                &requests[0],
                &network,
                label,
                kind.purpose(),
                peer.local_addr().unwrap(),
            );
            let (mut accepted, _) = timeout(Duration::from_secs(3), peer.accept())
                .await
                .unwrap_or_else(|_| panic!("{label}: peer was not connected before hook"))
                .expect("peer accept");
            let mut probe = [0u8; 64];
            assert!(
                timeout(Duration::from_millis(80), accepted.read(&mut probe))
                    .await
                    .is_err(),
                "{label}: protocol wrote bytes before the connected barrier released"
            );
            assert!(
                timeout(Duration::from_millis(40), origin.accept())
                    .await
                    .is_err(),
                "{label}: origin reached despite upstream-only route"
            );
            let paused = network.stats();
            assert_eq!(paused.connected, 1, "{label}: expected connected lease");
            network.revoke(hook_id).expect("revoke live lease");
            gate.add_permits(1);
            let head = engine::read_head(&mut client).await;
            if kind == Kind::Ss {
                // Shadowsocks deliberately writes nothing during connect (its
                // salt and target address are prepended to the first payload), so
                // the mixed CONNECT head is already 200. The revoked lease must
                // reject that first payload write and close without echoing.
                assert!(
                    head.starts_with(b"HTTP/1.1 200 "),
                    "{label}: expected deferred 200 before first payload, got {:?}",
                    String::from_utf8_lossy(&head)
                );
                client
                    .write_all(b"matrix-first-write-probe")
                    .await
                    .expect("client first payload write");
                let mut downstream = Vec::new();
                let count = read_client_close(&mut client, &mut downstream, label).await;
                assert_eq!(count, 0, "{label}: revoked first payload was echoed");
                assert!(downstream.is_empty(), "{label}: downstream {downstream:?}");
            } else {
                assert!(
                    head.starts_with(b"HTTP/1.1 502 "),
                    "{label}: expected 502, got {:?}",
                    String::from_utf8_lossy(&head)
                );
            }
            let mut tail = Vec::new();
            let count = timeout(Duration::from_secs(3), accepted.read_to_end(&mut tail))
                .await
                .unwrap_or_else(|_| panic!("{label}: peer did not observe EOF"))
                .expect("peer EOF read");
            assert_eq!(
                count, 0,
                "{label}: leaked bytes after first-write revocation"
            );
            assert!(tail.is_empty(), "{label}: leaked tail {tail:?}");
            drop(accepted);
            drop(client);
            let stats = engine::wait_stats(&engine, label, |s| s.legacy.failed == 1).await;
            assert_eq!(
                (
                    stats.legacy.accepted,
                    stats.legacy.direct,
                    stats.legacy.proxied,
                    stats.legacy.failed,
                    stats.legacy.named_failed,
                    stats.legacy.cancelled,
                ),
                (1, 0, 0, 1, 1, 0),
                "{label}: {stats:?}"
            );
            stop_engine(&engine).await;
            assert!(
                timeout(Duration::from_millis(40), origin.accept())
                    .await
                    .is_err(),
                "{label}: origin reached after first-write revocation"
            );
            let net = network.stats();
            assert_eq!(
                (
                    net.created,
                    net.approved,
                    net.rejected,
                    net.connected,
                    net.revoked,
                    net.released_sockets,
                ),
                (1, 1, 0, 1, 1, 1),
                "{label}: {net:?}"
            );
            assert_idle(&network, label);
        }
    }

    // ---------------------------------------------------------------------------
    // 5. DIRECT has the same pre-connect and post-connect first-write barriers and
    //    never falls back to the host target on revocation.
    // ---------------------------------------------------------------------------

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn direct_connect_and_first_write_revocation_never_reach_target() {
        for connected_stage in [false, true] {
            let label = if connected_stage {
                "direct-connected-hook"
            } else {
                "direct-connect-hook"
            };
            let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let target_addr = target.local_addr().unwrap();
            let network = Arc::new(ControlledNetwork::new());
            let (tx, mut rx) = mpsc::unbounded_channel();
            let gate = Arc::new(Semaphore::new(0));
            if connected_stage {
                network.set_connected_hook(Some(blocking_hook(tx, gate.clone())));
            } else {
                network.set_connect_hook(Some(blocking_hook(tx, gate.clone())));
            }
            let approver = spawn_approver(network.clone(), 1, vec![Decision::Approve]);
            let engine = start_controlled(DIRECT_SOURCE, network.clone(), TrustAnchors::Webpki);
            let mixed = start_mixed(&engine).await;
            let mut client = TcpStream::connect(mixed).await.unwrap();
            client
                .write_all(
                    format!("CONNECT {target_addr} HTTP/1.1\r\nHost: {target_addr}\r\n\r\n")
                        .as_bytes(),
                )
                .await
                .unwrap();
            let requests = finish_approver(approver).await;
            assert_eq!(requests.len(), 1, "{label}: approvals");
            let hook_id = await_hook(&mut rx, label).await;
            assert_eq!(hook_id, requests[0].socket_id, "{label}: hook id");
            assert_request_fields(
                &requests[0],
                &network,
                label,
                Purpose::DirectTcp,
                target_addr,
            );
            if connected_stage {
                let (mut accepted, _) = timeout(Duration::from_secs(3), target.accept())
                    .await
                    .unwrap_or_else(|_| panic!("{label}: target was not connected before hook"))
                    .expect("target accept");
                let mut probe = [0u8; 64];
                assert!(
                    timeout(Duration::from_millis(80), accepted.read(&mut probe))
                        .await
                        .is_err(),
                    "{label}: target received bytes before connected barrier"
                );
                network.revoke(hook_id).expect("revoke live direct lease");
                gate.add_permits(1);
                // DIRECT provisioning returns the tunnel before any payload is
                // written, so revocation is observed on the first client payload
                // write rather than on CONNECT establishment.
                let head = engine::read_head(&mut client).await;
                assert!(
                    head.starts_with(b"HTTP/1.1 200 "),
                    "{label}: expected deferred 200, got {:?}",
                    String::from_utf8_lossy(&head)
                );
                let _ = client.write_all(b"matrix-first-write-probe").await;
                let mut reply = Vec::new();
                let echoed = read_client_close(&mut client, &mut reply, label).await;
                assert_eq!(echoed, 0, "{label}: leaked server bytes");
                assert!(reply.is_empty(), "{label}: client tail {reply:?}");
                let mut tail = Vec::new();
                let count = timeout(Duration::from_secs(3), accepted.read_to_end(&mut tail))
                    .await
                    .unwrap_or_else(|_| panic!("{label}: target EOF timeout"))
                    .expect("target EOF read");
                assert_eq!(count, 0, "{label}: leaked target bytes");
                assert!(tail.is_empty(), "{label}: target tail {tail:?}");
            } else {
                tokio::time::sleep(Duration::from_millis(40)).await;
                assert!(
                    timeout(Duration::from_millis(40), target.accept())
                        .await
                        .is_err(),
                    "{label}: target reached before connect right"
                );
                assert_eq!(network.stats().connected, 0, "{label}: connected early");
                network
                    .revoke(hook_id)
                    .expect("revoke approved direct lease");
                gate.add_permits(1);
                let head = engine::read_head(&mut client).await;
                assert!(
                    head.starts_with(b"HTTP/1.1 502 "),
                    "{label}: expected 502, got {:?}",
                    String::from_utf8_lossy(&head)
                );
                assert!(
                    timeout(Duration::from_millis(40), target.accept())
                        .await
                        .is_err(),
                    "{label}: target reached after revoked direct lease"
                );
            }
            drop(client);
            let stats = engine::wait_stats(&engine, label, |s| s.legacy.failed == 1).await;
            // Even though the tunnel head was provisioned before the client sent a
            // first payload byte, the revoked relay fails before delivering any
            // data and is accounted as failed rather than a completed DIRECT hop.
            assert_eq!(
                (
                    stats.legacy.accepted,
                    stats.legacy.direct,
                    stats.legacy.proxied,
                    stats.legacy.failed,
                    stats.legacy.named_failed,
                    stats.legacy.cancelled,
                ),
                (1, 0, 0, 1, 0, 0),
                "{label}: {stats:?}"
            );
            stop_engine(&engine).await;
            let net = network.stats();
            let expected = if connected_stage {
                (1, 1, 0, 1, 1, 1)
            } else {
                (1, 1, 0, 0, 1, 1)
            };
            assert_eq!(
                (
                    net.created,
                    net.approved,
                    net.rejected,
                    net.connected,
                    net.revoked,
                    net.released_sockets,
                ),
                expected,
                "{label}: {net:?}"
            );
            assert_idle(&network, label);
        }
    }

    // ---------------------------------------------------------------------------
    // 6. Trust verification and protocol failure: approved named connection fails
    //    closed with 502 and never falls back to DIRECT.
    // ---------------------------------------------------------------------------

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn trust_and_protocol_failures_return_502_without_direct_fallback() {
        // Untrusted custom CA: TLS verification fails after TCP connect.
        {
            let label = "vless-tls-untrusted";
            let echo = engine::spawn_echo().await;
            let peer = secure::spawn_secure_peer(secure::SecureKind::Tls, echo.addr).await;
            let opts = format!(
                "type: vless, uuid: {}, tls: true, sni: localhost",
                secure::UUID
            );
            let network = Arc::new(ControlledNetwork::new());
            let approver = spawn_approver(network.clone(), 1, vec![Decision::Approve]);
            let source = proxy_source(peer.addr.port(), &opts);
            let engine = start_controlled(&source, network.clone(), TrustAnchors::Webpki);
            let mixed = start_mixed(&engine).await;
            let (client, head) = connect_client(mixed, &echo.addr.to_string()).await;
            assert!(
                head.starts_with(b"HTTP/1.1 502 "),
                "{label}: expected 502, got {:?}",
                String::from_utf8_lossy(&head)
            );
            drop(client);
            let stats = engine::wait_stats(&engine, label, |s| s.legacy.failed == 1).await;
            assert_eq!(
                (
                    stats.legacy.accepted,
                    stats.legacy.direct,
                    stats.legacy.proxied,
                    stats.legacy.failed,
                    stats.legacy.unsupported,
                    stats.legacy.named_failed,
                    stats.legacy.cancelled,
                ),
                (1, 0, 0, 1, 0, 1, 0),
                "{label}: {stats:?}"
            );
            stop_engine(&engine).await;
            let requests = finish_approver(approver).await;
            assert_eq!(
                requests.len(),
                1,
                "{label}: approvals (no fallback request)"
            );
            assert_request_fields(&requests[0], &network, label, Purpose::NamedTls, peer.addr);
            let net = network.stats();
            assert_eq!(
                (
                    net.created,
                    net.approved,
                    net.rejected,
                    net.connected,
                    net.revoked,
                    net.released_sockets,
                ),
                (1, 1, 0, 1, 0, 1),
                "{label}: {net:?}"
            );
            assert_idle(&network, label);
            assert_eq!(
                peer.state.tcp_accepted.load(Ordering::SeqCst),
                1,
                "{label}: tcp"
            );
            assert_eq!(
                peer.state.tls_completed.load(Ordering::SeqCst),
                0,
                "{label}: tls must fail"
            );
            assert_eq!(
                peer.state.headers_ok.load(Ordering::SeqCst),
                0,
                "{label}: headers"
            );
            assert_eq!(
                peer.state.protocol_completed.load(Ordering::SeqCst),
                0,
                "{label}: protocol"
            );
            assert_eq!(echo.hits.load(Ordering::SeqCst), 0, "{label}: echo");
            peer.close();
            echo.close();
        }

        // VLESS protocol reply failure after the tunnel was approved and connected.
        {
            let label = "vless-protocol-bad-reply";
            let echo = engine::spawn_echo().await;
            let bad = transports::spawn_synthetic_vless(
                secure::UUID_RAW,
                transports::VlessReply::BadVersion,
            )
            .await;
            let opts = format!("type: vless, uuid: {}, tls: false", secure::UUID);
            let network = Arc::new(ControlledNetwork::new());
            let approver = spawn_approver(network.clone(), 1, vec![Decision::Approve]);
            let source = proxy_source(bad.addr.port(), &opts);
            let engine = start_controlled(&source, network.clone(), TrustAnchors::Webpki);
            let mixed = start_mixed(&engine).await;
            let (client, head) = connect_client(mixed, &echo.addr.to_string()).await;
            assert!(
                head.starts_with(b"HTTP/1.1 502 "),
                "{label}: expected 502, got {:?}",
                String::from_utf8_lossy(&head)
            );
            drop(client);
            let stats = engine::wait_stats(&engine, label, |s| s.legacy.failed == 1).await;
            assert_eq!(
                (
                    stats.legacy.accepted,
                    stats.legacy.direct,
                    stats.legacy.proxied,
                    stats.legacy.failed,
                    stats.legacy.unsupported,
                    stats.legacy.named_failed,
                    stats.legacy.cancelled,
                ),
                (1, 0, 0, 1, 0, 1, 0),
                "{label}: {stats:?}"
            );
            stop_engine(&engine).await;
            let requests = finish_approver(approver).await;
            assert_eq!(
                requests.len(),
                1,
                "{label}: approvals (no fallback request)"
            );
            assert_request_fields(&requests[0], &network, label, Purpose::NamedTcp, bad.addr);
            let net = network.stats();
            assert_eq!(
                (
                    net.created,
                    net.approved,
                    net.rejected,
                    net.connected,
                    net.revoked,
                    net.released_sockets,
                ),
                (1, 1, 0, 1, 0, 1),
                "{label}: {net:?}"
            );
            assert_idle(&network, label);
            assert_eq!(bad.accepted.load(Ordering::SeqCst), 1, "{label}: accepted");
            assert_eq!(
                bad.headers_ok.load(Ordering::SeqCst),
                1,
                "{label}: headers parsed"
            );
            assert_eq!(echo.hits.load(Ordering::SeqCst), 0, "{label}: echo");
            bad.close();
            echo.close();
        }
    }

    // ---------------------------------------------------------------------------
    // 7. Health probes through a named proxy: approval completes one real probe,
    //    rejection opens no transport and leaves no pending request.
    // ---------------------------------------------------------------------------

    async fn spawn_health_proxy(accepted: Arc<AtomicUsize>) -> (SocketAddr, JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                accepted.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut head = Vec::new();
                    while !head.ends_with(b"\r\n\r\n") && head.len() < 8192 {
                        let mut byte = [0u8; 1];
                        if stream.read_exact(&mut byte).await.is_err() {
                            return;
                        }
                        head.push(byte[0]);
                    }
                    if stream
                        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                        .await
                        .is_err()
                    {
                        return;
                    }
                    let mut request = Vec::new();
                    while !request.ends_with(b"\r\n\r\n") && request.len() < 8192 {
                        let mut byte = [0u8; 1];
                        if stream.read_exact(&mut byte).await.is_err() {
                            return;
                        }
                        request.push(byte[0]);
                    }
                    let _ = stream
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                        )
                        .await;
                });
            }
        });
        (addr, task)
    }

    fn health_config(proxy_port: u16) -> String {
        format!(
        "yone-profile: full-v2\nmode: rule\nmixed-port: 0\nbind-address: 127.0.0.1\nproxies:\n  - {{name: alpha, type: http, server: 127.0.0.1, port: {proxy_port}}}\nproxy-groups:\n  - {{name: auto, type: url-test, url: http://127.0.0.1:9/health, interval: 300, timeout: 4, tolerance: 0, lazy: false, proxies: [alpha]}}\nrules:\n  - MATCH,auto\n"
    )
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn health_probe_requires_approval_and_honors_rejection() {
        // Positive probe.
        {
            let label = "health-approved";
            let accepted = Arc::new(AtomicUsize::new(0));
            let (proxy_addr, proxy_task) = spawn_health_proxy(accepted.clone()).await;
            let network = Arc::new(ControlledNetwork::new());
            let approver = spawn_approver(network.clone(), 1, vec![Decision::Approve]);
            let engine = start_controlled(
                &health_config(proxy_addr.port()),
                network.clone(),
                TrustAnchors::Webpki,
            );
            start_mixed(&engine).await;
            let requests = finish_approver(approver).await;
            assert_eq!(requests.len(), 1, "{label}: approvals");
            assert_request_fields(
                &requests[0],
                &network,
                label,
                Purpose::HealthProbe,
                proxy_addr,
            );
            let mut successful = false;
            for _ in 0..300 {
                let health = engine.health();
                if health.groups["auto"].completed_rounds >= 1 {
                    let node = &health.groups["auto"].nodes["alpha"];
                    successful = node.alive && node.outcome == "HEALTH_OK";
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            assert!(
                successful,
                "{label}: approved probe must complete HEALTH_OK"
            );
            assert_eq!(accepted.load(Ordering::SeqCst), 1, "{label}: accepted");
            stop_engine(&engine).await;
            let net = network.stats();
            assert_eq!(
                (
                    net.created,
                    net.approved,
                    net.rejected,
                    net.connected,
                    net.revoked,
                    net.released_sockets,
                ),
                (1, 1, 0, 1, 0, 1),
                "{label}: {net:?}"
            );
            assert_idle(&network, label);
            proxy_task.abort();
        }
        // Rejected probe.
        {
            let label = "health-rejected";
            let accepted = Arc::new(AtomicUsize::new(0));
            let (proxy_addr, proxy_task) = spawn_health_proxy(accepted.clone()).await;
            let network = Arc::new(ControlledNetwork::new());
            let approver = spawn_approver(network.clone(), 1, vec![Decision::Reject]);
            let engine = start_controlled(
                &health_config(proxy_addr.port()),
                network.clone(),
                TrustAnchors::Webpki,
            );
            start_mixed(&engine).await;
            let requests = finish_approver(approver).await;
            assert_eq!(requests.len(), 1, "{label}: approvals");
            assert_request_fields(
                &requests[0],
                &network,
                label,
                Purpose::HealthProbe,
                proxy_addr,
            );
            tokio::time::sleep(Duration::from_millis(150)).await;
            assert_eq!(accepted.load(Ordering::SeqCst), 0, "{label}: proxy touched");
            assert_eq!(network.pending_count(), 0, "{label}: pending");
            assert_eq!(network.stats().connected, 0, "{label}: connected");
            let health = engine.health();
            assert!(
                !health.groups["auto"].nodes["alpha"].alive
                    && health.groups["auto"].nodes["alpha"].outcome != "HEALTH_OK",
                "{label}: rejected probe reported healthy"
            );
            stop_engine(&engine).await;
            let net = network.stats();
            assert_eq!(
                (
                    net.created,
                    net.approved,
                    net.rejected,
                    net.connected,
                    net.revoked,
                    net.released_sockets,
                ),
                (1, 0, 1, 0, 0, 0),
                "{label}: {net:?}"
            );
            assert_idle(&network, label);
            proxy_task.abort();
        }
    }

    // ---------------------------------------------------------------------------
    // 8. Runtime DNS/gate + DIRECT dial: configured UDP DNS only, rejection fails
    //    closed without direct/system fallback, and multi-address retry stays within
    //    approved ControlledNetwork requests.
    // ---------------------------------------------------------------------------

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn runtime_dns_success_and_rejection_never_use_system_resolution_or_direct_fallback() {
        // Positive: DNS query then DIRECT connection to the resolved address.
        {
            let label = "runtime-dns-positive";
            let dns = UdpDns::start(vec![Ipv4Addr::LOCALHOST]).await;
            let echo = engine::spawn_echo().await;
            let network = Arc::new(ControlledNetwork::new());
            let approver = spawn_approver(
                network.clone(),
                2,
                vec![Decision::Approve, Decision::Approve],
            );
            let engine = start_controlled(
                &dns_direct_source(dns.addr),
                network.clone(),
                TrustAnchors::Webpki,
            );
            let mixed = start_mixed(&engine).await;
            let authority = format!("direct.matrix.test:{}", echo.addr.port());
            let (mut tunnel, head) = connect_client(mixed, &authority).await;
            assert!(
                head.starts_with(b"HTTP/1.1 200 "),
                "{label}: {:?}",
                String::from_utf8_lossy(&head)
            );
            assert_echo_roundtrip(&mut tunnel, label).await;
            drop(tunnel);
            let stats = engine::wait_stats(&engine, label, |s| s.legacy.direct == 1).await;
            assert_eq!(
                (
                    stats.legacy.accepted,
                    stats.legacy.direct,
                    stats.legacy.proxied,
                    stats.legacy.failed,
                    stats.legacy.named_failed,
                    stats.legacy.cancelled,
                ),
                (1, 1, 0, 0, 0, 0),
                "{label}: {stats:?}"
            );
            stop_engine(&engine).await;
            let requests = finish_approver(approver).await;
            assert_eq!(requests.len(), 2, "{label}: approvals");
            assert_request_fields(&requests[0], &network, label, Purpose::DnsUdp, dns.addr);
            assert_request_fields(&requests[1], &network, label, Purpose::DirectTcp, echo.addr);
            assert!(
                dns.queries.load(Ordering::SeqCst) >= 1,
                "{label}: configured DNS queried"
            );
            assert_eq!(echo.hits.load(Ordering::SeqCst), 1, "{label}: echo hops");
            let net = network.stats();
            assert_eq!(
                (
                    net.created,
                    net.approved,
                    net.rejected,
                    net.connected,
                    net.revoked,
                    net.released_sockets,
                ),
                (2, 2, 0, 2, 0, 2),
                "{label}: {net:?}"
            );
            assert_idle(&network, label);
            dns.close();
            echo.close();
        }

        // Rejected DNS: no target dial and no second approval request.
        {
            let label = "runtime-dns-rejected";
            let dns = UdpDns::start(vec![Ipv4Addr::LOCALHOST]).await;
            let echo = engine::spawn_echo().await;
            let network = Arc::new(ControlledNetwork::new());
            let approver = spawn_approver(network.clone(), 1, vec![Decision::Reject]);
            let engine = start_controlled(
                &dns_direct_source(dns.addr),
                network.clone(),
                TrustAnchors::Webpki,
            );
            let mixed = start_mixed(&engine).await;
            let authority = format!("blocked.matrix.test:{}", echo.addr.port());
            let (client, head) = connect_client(mixed, &authority).await;
            assert!(
                head.starts_with(b"HTTP/1.1 502 "),
                "{label}: expected 502, got {:?}",
                String::from_utf8_lossy(&head)
            );
            drop(client);
            tokio::time::sleep(Duration::from_millis(80)).await;
            assert_eq!(echo.hits.load(Ordering::SeqCst), 0, "{label}: echo touched");
            assert_eq!(
                network.stats().created,
                1,
                "{label}: unexpected fallback request"
            );
            let stats = engine::wait_stats(&engine, label, |s| s.legacy.failed == 1).await;
            assert_eq!(
                (
                    stats.legacy.accepted,
                    stats.legacy.direct,
                    stats.legacy.proxied,
                    stats.legacy.failed,
                    stats.legacy.named_failed,
                    stats.legacy.cancelled,
                ),
                (1, 0, 0, 1, 0, 0),
                "{label}: {stats:?}"
            );
            stop_engine(&engine).await;
            let requests = finish_approver(approver).await;
            assert_eq!(requests.len(), 1, "{label}: approvals");
            assert_request_fields(&requests[0], &network, label, Purpose::DnsUdp, dns.addr);
            assert_eq!(
                dns.queries.load(Ordering::SeqCst),
                0,
                "{label}: rejected DNS must not send a query"
            );
            assert_eq!(echo.hits.load(Ordering::SeqCst), 0, "{label}: echo hops");
            let net = network.stats();
            assert_eq!(
                (
                    net.created,
                    net.approved,
                    net.rejected,
                    net.connected,
                    net.revoked,
                    net.released_sockets,
                ),
                (1, 0, 1, 0, 0, 0),
                "{label}: {net:?}"
            );
            assert_idle(&network, label);
            dns.close();
            echo.close();
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn runtime_dns_retry_matrix_uses_only_resolved_addresses_and_honors_rejection() {
        // First resolved address fails at connect, second succeeds.
        {
            let label = "runtime-dns-retry-positive";
            // Broadcast fails synchronously at connect on loopback hosts, so the
            // first approved DirectTcp attempt is guaranteed to consume its lease
            // without connecting before the resolver's second address is tried.
            let dns = UdpDns::start(vec![Ipv4Addr::BROADCAST, Ipv4Addr::LOCALHOST]).await;
            let echo = engine::spawn_echo().await;
            let network = Arc::new(ControlledNetwork::new());
            let approver = spawn_approver(
                network.clone(),
                3,
                vec![Decision::Approve, Decision::Approve, Decision::Approve],
            );
            let engine = start_controlled(
                &dns_direct_source(dns.addr),
                network.clone(),
                TrustAnchors::Webpki,
            );
            let mixed = start_mixed(&engine).await;
            let port = echo.addr.port();
            let authority = format!("retry.matrix.test:{port}");
            let (mut tunnel, head) = connect_client(mixed, &authority).await;
            assert!(
                head.starts_with(b"HTTP/1.1 200 "),
                "{label}: {:?}",
                String::from_utf8_lossy(&head)
            );
            assert_echo_roundtrip(&mut tunnel, label).await;
            drop(tunnel);
            let stats = engine::wait_stats(&engine, label, |s| s.legacy.direct == 1).await;
            assert_eq!(
                (
                    stats.legacy.accepted,
                    stats.legacy.direct,
                    stats.legacy.proxied,
                    stats.legacy.failed,
                    stats.legacy.named_failed,
                    stats.legacy.cancelled,
                ),
                (1, 1, 0, 0, 0, 0),
                "{label}: {stats:?}"
            );
            stop_engine(&engine).await;
            let requests = finish_approver(approver).await;
            assert_eq!(requests.len(), 3, "{label}: approvals");
            assert_request_fields(&requests[0], &network, label, Purpose::DnsUdp, dns.addr);
            assert_request_fields(
                &requests[1],
                &network,
                label,
                Purpose::DirectTcp,
                SocketAddr::new(Ipv4Addr::BROADCAST.into(), port),
            );
            assert_request_fields(&requests[2], &network, label, Purpose::DirectTcp, echo.addr);
            assert!(
                dns.queries.load(Ordering::SeqCst) >= 1,
                "{label}: configured DNS queried"
            );
            assert_eq!(echo.hits.load(Ordering::SeqCst), 1, "{label}: echo hops");
            let net = network.stats();
            assert_eq!(
                (
                    net.created,
                    net.approved,
                    net.rejected,
                    net.connected,
                    net.revoked,
                    net.released_sockets,
                ),
                // DNS release + failed first-address lease release + second connected release.
                (3, 3, 0, 2, 0, 3),
                "{label}: {net:?}"
            );
            assert_idle(&network, label);
            dns.close();
            echo.close();
        }

        // Second resolved address is rejected: no third address, no direct fallback.
        {
            let label = "runtime-dns-retry-rejected";
            let dns = UdpDns::start(vec![Ipv4Addr::BROADCAST, Ipv4Addr::LOCALHOST]).await;
            let echo = engine::spawn_echo().await;
            let network = Arc::new(ControlledNetwork::new());
            let approver = spawn_approver(
                network.clone(),
                3,
                vec![Decision::Approve, Decision::Approve, Decision::Reject],
            );
            let engine = start_controlled(
                &dns_direct_source(dns.addr),
                network.clone(),
                TrustAnchors::Webpki,
            );
            let mixed = start_mixed(&engine).await;
            let port = echo.addr.port();
            let authority = format!("retry-reject.matrix.test:{port}");
            let (client, head) = connect_client(mixed, &authority).await;
            assert!(
                head.starts_with(b"HTTP/1.1 502 "),
                "{label}: expected 502, got {:?}",
                String::from_utf8_lossy(&head)
            );
            drop(client);
            tokio::time::sleep(Duration::from_millis(80)).await;
            assert_eq!(echo.hits.load(Ordering::SeqCst), 0, "{label}: echo touched");
            assert_eq!(
                network.stats().created,
                3,
                "{label}: unexpected extra fallback request"
            );
            let stats = engine::wait_stats(&engine, label, |s| s.legacy.failed == 1).await;
            assert_eq!(
                (
                    stats.legacy.accepted,
                    stats.legacy.direct,
                    stats.legacy.proxied,
                    stats.legacy.failed,
                    stats.legacy.named_failed,
                    stats.legacy.cancelled,
                ),
                (1, 0, 0, 1, 0, 0),
                "{label}: {stats:?}"
            );
            stop_engine(&engine).await;
            let requests = finish_approver(approver).await;
            assert_eq!(requests.len(), 3, "{label}: approvals");
            assert_request_fields(&requests[0], &network, label, Purpose::DnsUdp, dns.addr);
            assert_request_fields(
                &requests[1],
                &network,
                label,
                Purpose::DirectTcp,
                SocketAddr::new(Ipv4Addr::BROADCAST.into(), port),
            );
            assert_request_fields(&requests[2], &network, label, Purpose::DirectTcp, echo.addr);
            assert_eq!(echo.hits.load(Ordering::SeqCst), 0, "{label}: echo hops");
            let net = network.stats();
            assert_eq!(
                (
                    net.created,
                    net.approved,
                    net.rejected,
                    net.connected,
                    net.revoked,
                    net.released_sockets,
                ),
                (3, 2, 1, 1, 0, 2),
                "{label}: {net:?}"
            );
            assert_idle(&network, label);
            dns.close();
            echo.close();
        }
    }
}

#[cfg(not(feature = "controlled-egress"))]
#[test]
fn controlled_egress_matrix_feature_disabled_in_default_build() {}
