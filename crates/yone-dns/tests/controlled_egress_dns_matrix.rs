#![allow(dead_code, unused_imports)]

//! Permanent controlled-egress matrix for the five DNS transports (UDP, TCP,
//! DoT, DoH, DoH with bootstrap). Positive approval/rejection/rollover is
//! covered by controlled_egress_dns.rs; this matrix asserts the two-stage
//! revocation barriers: approved but revoked before the connect right, and
//! connected but revoked before the first datagram / TLS ClientHello / HTTP
//! request byte is written.

#[cfg(feature = "controlled-egress")]
mod common;

#[cfg(feature = "controlled-egress")]
mod enabled {
    use std::net::SocketAddr;
    use std::sync::Arc;
    use std::time::Duration;

    use super::common::*;
    use tokio::io::AsyncReadExt;
    use tokio::net::{TcpListener, TcpStream, UdpSocket};
    use tokio::sync::{mpsc, Semaphore};
    use tokio::time::timeout;
    use yone_dns::transport::NetworkTransport;
    use yone_dns::*;
    use yone_transport::controlled_egress::{
        ConnectHook, ControlledNetwork, ControlledRequest, EgressPurpose,
    };
    use yone_transport::EgressPolicy;

    const TARGET: &str = "matrix.controlled.test";
    const KINDS: [&str; 5] = ["udp", "tcp", "dot", "doh", "doh-bootstrap"];

    fn base_config() -> DnsConfig {
        DnsConfig::builder()
            .nameserver("udp://127.0.0.1:1")
            .tls_root_ca_pem(CA_PEM)
            .request_timeout(Duration::from_secs(2))
            .build()
            .unwrap()
    }

    fn query_wire() -> Vec<u8> {
        encode_message(&DnsMessage::query(7, name(TARGET), RecordType::A)).unwrap()
    }

    enum RawPeer {
        Udp(UdpSocket),
        Tcp(TcpListener),
    }

    impl RawPeer {
        fn addr(&self) -> SocketAddr {
            match self {
                RawPeer::Udp(socket) => socket.local_addr().unwrap(),
                RawPeer::Tcp(listener) => listener.local_addr().unwrap(),
            }
        }

        async fn assert_silent(&mut self, label: &str, what: &str) {
            match self {
                RawPeer::Udp(socket) => {
                    let mut buf = [0u8; 512];
                    assert!(
                        timeout(Duration::from_millis(80), socket.recv_from(&mut buf))
                            .await
                            .is_err(),
                        "{label}: unexpected datagram {what}"
                    );
                }
                RawPeer::Tcp(listener) => {
                    assert!(
                        timeout(Duration::from_millis(80), listener.accept())
                            .await
                            .is_err(),
                        "{label}: unexpected TCP connection {what}"
                    );
                }
            }
        }
    }

    struct Fixture {
        raw: RawPeer,
        spec: NameServer,
        config: DnsConfig,
    }

    async fn fixture(kind: &str) -> Fixture {
        let raw = if kind == "udp" {
            RawPeer::Udp(UdpSocket::bind("127.0.0.1:0").await.unwrap())
        } else {
            RawPeer::Tcp(TcpListener::bind("127.0.0.1:0").await.unwrap())
        };
        let addr = raw.addr();
        let (spec, config) = match kind {
            "udp" => (NameServer::Udp(addr), base_config()),
            "tcp" => (NameServer::Tcp(addr), base_config()),
            "dot" => (
                NameServer::Tls {
                    addr,
                    server_name: "localhost".to_owned(),
                },
                base_config(),
            ),
            "doh" => (
                NameServer::Https {
                    url: format!("https://127.0.0.1:{}/dns-query", addr.port())
                        .parse()
                        .unwrap(),
                },
                base_config(),
            ),
            "doh-bootstrap" => {
                let config = DnsConfig::builder()
                    .nameserver(&format!("https://localhost:{}/dns-query", addr.port()))
                    .bootstrap_host("localhost", addr)
                    .tls_root_ca_pem(CA_PEM)
                    .request_timeout(Duration::from_secs(2))
                    .build()
                    .unwrap();
                (
                    NameServer::Https {
                        url: format!("https://localhost:{}/dns-query", addr.port())
                            .parse()
                            .unwrap(),
                    },
                    config,
                )
            }
            other => panic!("unknown DNS matrix kind {other}"),
        };
        Fixture { raw, spec, config }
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

    fn assert_request(
        request: &ControlledRequest,
        network: &ControlledNetwork,
        expected_generation: u64,
        label: &str,
        kind: &str,
        expected_peer: SocketAddr,
    ) {
        let expected_purpose = match kind {
            "udp" => EgressPurpose::DnsUdp,
            "tcp" => EgressPurpose::DnsTcp,
            "dot" => EgressPurpose::DnsTls,
            _ => EgressPurpose::DnsHttps,
        };
        assert_eq!(request.purpose, expected_purpose, "{label}: purpose");
        assert_eq!(request.peer, Some(expected_peer), "{label}: peer");
        assert_eq!(
            request.instance_id,
            network.instance_id(),
            "{label}: instance"
        );
        assert_eq!(request.config_generation, 1, "{label}: config generation");
        assert_eq!(
            request.network_generation, expected_generation,
            "{label}: network generation"
        );
        assert!(request.object_serial > 0, "{label}: serial");
        if let Some(local) = request.object_local_addr {
            assert!(local.ip().is_loopback(), "{label}: local {local}");
        }
    }

    fn assert_idle(network: &ControlledNetwork, label: &str) {
        let stats = network.stats();
        assert_eq!(stats.pending, 0, "{label}: pending");
        assert_eq!(stats.held_sockets, 0, "{label}: held");
        assert_eq!(stats.approved_unleased, 0, "{label}: approved_unleased");
        assert_eq!(stats.active, 0, "{label}: active");
    }

    fn assert_counters(
        network: &ControlledNetwork,
        label: &str,
        expected: (u64, u64, u64, u64, u64, u64),
    ) {
        let stats = network.stats();
        assert_eq!(
            (
                stats.created,
                stats.approved,
                stats.rejected,
                stats.connected,
                stats.revoked,
                stats.released_sockets,
            ),
            expected,
            "{label}: {stats:?}"
        );
        assert_idle(network, label);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn dns_connect_matrix_approved_then_revoked_never_reaches_any_server() {
        for kind in KINDS {
            let label = format!("dns-connect-revoked-{kind}");
            let mut fx = fixture(kind).await;
            let server_addr = fx.raw.addr();
            let network = Arc::new(ControlledNetwork::new());
            let ctx = network.allocate_generation(1);
            let expected_generation = ctx.network_generation();
            network.activate_epoch(&ctx, true).unwrap();
            let (tx, mut rx) = mpsc::unbounded_channel();
            let gate = Arc::new(Semaphore::new(0));
            network.set_connect_hook(Some(blocking_hook(tx, gate.clone())));
            let transport =
                NetworkTransport::with_policy(&fx.config, EgressPolicy::controlled(ctx)).unwrap();
            let spec = fx.spec.clone();
            let query = query_wire();
            let task = tokio::spawn(async move {
                transport
                    .exchange(
                        &spec,
                        &query,
                        &TransportContext::new(false, Duration::from_secs(2)),
                    )
                    .await
            });
            network.wait_for_pending(1).await;
            let request = network.pending_requests().remove(0);
            assert_request(
                &request,
                &network,
                expected_generation,
                &label,
                kind,
                server_addr,
            );
            network.approve(request.socket_id).unwrap();
            let hook_id = timeout(Duration::from_secs(3), rx.recv())
                .await
                .unwrap_or_else(|_| panic!("{label}: connect hook not reached"))
                .unwrap();
            assert_eq!(hook_id, request.socket_id, "{label}: hook id");
            assert_eq!(
                network.stats().connected,
                0,
                "{label}: connected before right"
            );
            fx.raw.assert_silent(&label, "before connect right").await;
            network.revoke(hook_id).unwrap();
            gate.add_permits(1);
            assert!(
                timeout(Duration::from_secs(3), task)
                    .await
                    .unwrap_or_else(|_| panic!("{label}: exchange task timeout"))
                    .unwrap()
                    .is_err(),
                "{label}: revoked DNS exchange must fail"
            );
            fx.raw
                .assert_silent(&label, "after revoked connect right")
                .await;
            assert_counters(&network, &label, (1, 1, 0, 0, 1, 1));
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn dns_connected_matrix_revoked_before_first_write_leaks_no_datagram_or_bytes() {
        for kind in KINDS {
            let label = format!("dns-first-write-revoked-{kind}");
            let mut fx = fixture(kind).await;
            let server_addr = fx.raw.addr();
            let network = Arc::new(ControlledNetwork::new());
            let ctx = network.allocate_generation(1);
            let expected_generation = ctx.network_generation();
            network.activate_epoch(&ctx, true).unwrap();
            let (tx, mut rx) = mpsc::unbounded_channel();
            let gate = Arc::new(Semaphore::new(0));
            network.set_connected_hook(Some(blocking_hook(tx, gate.clone())));
            let transport =
                NetworkTransport::with_policy(&fx.config, EgressPolicy::controlled(ctx)).unwrap();
            let spec = fx.spec.clone();
            let query = query_wire();
            let task = tokio::spawn(async move {
                transport
                    .exchange(
                        &spec,
                        &query,
                        &TransportContext::new(false, Duration::from_secs(2)),
                    )
                    .await
            });
            network.wait_for_pending(1).await;
            let request = network.pending_requests().remove(0);
            assert_request(
                &request,
                &network,
                expected_generation,
                &label,
                kind,
                server_addr,
            );
            network.approve(request.socket_id).unwrap();
            let hook_id = timeout(Duration::from_secs(3), rx.recv())
                .await
                .unwrap_or_else(|_| panic!("{label}: connected hook not reached"))
                .unwrap();
            assert_eq!(hook_id, request.socket_id, "{label}: hook id");
            assert_eq!(
                network.stats().connected,
                1,
                "{label}: connected while paused"
            );

            match &mut fx.raw {
                RawPeer::Udp(socket) => {
                    // UDP connected means the socket is connected to the resolver,
                    // but no datagram may have been written while paused.
                    let mut buf = [0u8; 512];
                    assert!(
                        timeout(Duration::from_millis(80), socket.recv_from(&mut buf))
                            .await
                            .is_err(),
                        "{label}: UDP datagram wrote before first-write barrier"
                    );
                    network.revoke(hook_id).unwrap();
                    gate.add_permits(1);
                    assert!(
                        timeout(Duration::from_secs(3), task)
                            .await
                            .unwrap_or_else(|_| panic!("{label}: exchange task timeout"))
                            .unwrap()
                            .is_err(),
                        "{label}: revoked DNS exchange must fail"
                    );
                    assert!(
                        timeout(Duration::from_millis(80), socket.recv_from(&mut buf))
                            .await
                            .is_err(),
                        "{label}: UDP datagram leaked after first-write revocation"
                    );
                }
                RawPeer::Tcp(listener) => {
                    let (mut accepted, _) = timeout(Duration::from_secs(3), listener.accept())
                        .await
                        .unwrap_or_else(|_| panic!("{label}: server accept before revoke"))
                        .unwrap();
                    let mut probe = [0u8; 512];
                    assert!(
                        timeout(Duration::from_millis(80), accepted.read(&mut probe))
                            .await
                            .is_err(),
                        "{label}: protocol bytes written before first-write barrier"
                    );
                    network.revoke(hook_id).unwrap();
                    gate.add_permits(1);
                    let mut leaked = Vec::new();
                    let count = timeout(Duration::from_secs(3), accepted.read_to_end(&mut leaked))
                        .await
                        .unwrap_or_else(|_| panic!("{label}: server EOF timeout"))
                        .unwrap();
                    assert_eq!(count, 0, "{label}: leaked wire bytes");
                    assert!(leaked.is_empty(), "{label}: leaked {leaked:?}");
                    assert!(
                        timeout(Duration::from_secs(3), task)
                            .await
                            .unwrap_or_else(|_| panic!("{label}: exchange task timeout"))
                            .unwrap()
                            .is_err(),
                        "{label}: revoked DNS exchange must fail"
                    );
                }
            }
            assert_counters(&network, &label, (1, 1, 0, 1, 1, 1));
        }
    }
}

#[cfg(not(feature = "controlled-egress"))]
#[test]
fn controlled_egress_dns_matrix_feature_disabled_in_default_build() {}
