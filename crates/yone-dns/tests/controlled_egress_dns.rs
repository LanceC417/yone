#[cfg(feature = "controlled-egress")]
mod common;

#[cfg(feature = "controlled-egress")]
mod enabled {

    use std::convert::Infallible;
    use std::net::SocketAddr;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::time::Duration;

    use super::common::*;
    use http::header::{CONTENT_LENGTH, CONTENT_TYPE};
    use http::{Method, Request, Response, StatusCode};
    use http_body_util::{BodyExt, Full};
    use hyper::body::{Bytes, Incoming};
    use hyper::service::service_fn;
    use hyper_util::rt::{TokioExecutor, TokioIo};
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use rustls::ServerConfig;
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;
    use yone_dns::transport::NetworkTransport;
    use yone_dns::*;
    use yone_transport::controlled_egress::{ControlledRequest, EgressPurpose};
    use yone_transport::EgressPolicy;

    const TARGET: &str = "secure.test";

    fn server_tls_config(alpn: Vec<Vec<u8>>) -> Arc<ServerConfig> {
        let certificates: Vec<CertificateDer<'static>> =
            CertificateDer::pem_slice_iter(SERVER_CERT_PEM)
                .collect::<Result<_, _>>()
                .expect("test certificate PEM");
        let key = PrivateKeyDer::Pkcs8(
            PrivatePkcs8KeyDer::from_pem_slice(SERVER_KEY_PEM).expect("test key PEM"),
        );
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut config = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(certificates, key)
            .unwrap();
        config.alpn_protocols = alpn;
        Arc::new(config)
    }

    fn answer_handler(counter: Arc<AtomicUsize>) -> Handler {
        Arc::new(move |query| {
            counter.fetch_add(1, Ordering::SeqCst);
            let q = &query.questions[0];
            if q.name.as_str() != TARGET {
                return Some(response(query, ResponseCode::Refused, vec![], vec![]));
            }
            Some(response(
                query,
                ResponseCode::NoError,
                vec![a(TARGET, 120, [198, 51, 100, 53])],
                vec![],
            ))
        })
    }

    async fn dot_server(handler: Handler) -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let acceptor = TlsAcceptor::from(server_tls_config(Vec::new()));
        let task = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let acceptor = acceptor.clone();
                let handler = handler.clone();
                tokio::spawn(async move {
                    if let Ok(mut tls) = acceptor.accept(stream).await {
                        let _ = serve_framed(&mut tls, handler).await;
                    }
                });
            }
        });
        (addr, task)
    }

    fn full_response(status: StatusCode, body: Vec<u8>) -> Response<Full<Bytes>> {
        Response::builder()
            .status(status)
            .header(CONTENT_TYPE, "application/dns-message")
            .header(CONTENT_LENGTH, body.len())
            .body(Full::new(Bytes::from(body)))
            .unwrap()
    }

    async fn handle_doh(request: Request<Incoming>, handler: Handler) -> Response<Full<Bytes>> {
        if request.method() != Method::POST || request.uri().path() != "/dns-query" {
            return Response::builder()
                .status(StatusCode::NOT_FOUND)
                .body(Full::new(Bytes::new()))
                .unwrap();
        }
        let Ok(collected) = request.into_body().collect().await else {
            return Response::builder()
                .status(StatusCode::BAD_REQUEST)
                .body(Full::new(Bytes::new()))
                .unwrap();
        };
        let body = collected.to_bytes();
        let Ok(query) = decode_message(&body) else {
            return Response::builder()
                .status(StatusCode::BAD_REQUEST)
                .body(Full::new(Bytes::new()))
                .unwrap();
        };
        match handler(&query) {
            Some(answer) => full_response(StatusCode::OK, answer),
            None => Response::builder()
                .status(StatusCode::INTERNAL_SERVER_ERROR)
                .body(Full::new(Bytes::new()))
                .unwrap(),
        }
    }

    async fn doh_server(
        alpn: &[u8],
        handler: Handler,
    ) -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let acceptor = TlsAcceptor::from(server_tls_config(vec![alpn.to_vec()]));
        let h2 = alpn == b"h2";
        let task = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let acceptor = acceptor.clone();
                let handler = handler.clone();
                tokio::spawn(async move {
                    let Ok(tls) = acceptor.accept(stream).await else {
                        return;
                    };
                    let service = service_fn(move |request: Request<Incoming>| {
                        let handler = handler.clone();
                        async move { Ok::<_, Infallible>(handle_doh(request, handler).await) }
                    });
                    let io = TokioIo::new(tls);
                    if h2 {
                        let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                            .serve_connection(io, service)
                            .await;
                    } else {
                        let _ = hyper::server::conn::http1::Builder::new()
                            .serve_connection(io, service)
                            .await;
                    }
                });
            }
        });
        (addr, task)
    }

    fn query_wire() -> Vec<u8> {
        encode_message(&DnsMessage::query(7, name(TARGET), RecordType::A)).unwrap()
    }

    fn base_config() -> DnsConfig {
        DnsConfig::builder()
            .nameserver("udp://127.0.0.1:1")
            .tls_root_ca_pem(CA_PEM)
            .request_timeout(Duration::from_secs(2))
            .build()
            .unwrap()
    }

    #[tokio::test(flavor = "current_thread")]
    async fn dns_udp_tcp_dot_doh_require_epoch_approval_and_rollover_never_queries() {
        // (expected purpose, server kind) are exercised in one deterministic loop.
        for kind in ["udp", "tcp", "dot", "doh", "doh-bootstrap"] {
            let counter = Arc::new(AtomicUsize::new(0));
            let handler = answer_handler(counter.clone());
            let (addr, server) = match kind {
                "udp" => {
                    let (a, t) = udp_server(handler.clone()).await;
                    (a, t)
                }
                "tcp" => {
                    let (a, t) = tcp_server(handler.clone()).await;
                    (a, t)
                }
                "dot" => {
                    let (a, t) = dot_server(handler.clone()).await;
                    (a, t)
                }
                _ => {
                    let (a, t) = doh_server(b"h2", handler.clone()).await;
                    (a, t)
                }
            };
            let (server_spec, expected_peer, expected_purpose) = match kind {
                "udp" => (NameServer::Udp(addr), addr, EgressPurpose::DnsUdp),
                "tcp" => (NameServer::Tcp(addr), addr, EgressPurpose::DnsTcp),
                "dot" => (
                    NameServer::Tls {
                        addr,
                        server_name: "localhost".to_owned(),
                    },
                    addr,
                    EgressPurpose::DnsTls,
                ),
                "doh" => (
                    NameServer::Https {
                        url: format!("https://127.0.0.1:{}/dns-query", addr.port())
                            .parse()
                            .unwrap(),
                    },
                    addr,
                    EgressPurpose::DnsHttps,
                ),
                _ => (
                    NameServer::Https {
                        url: format!("https://localhost:{}/dns-query", addr.port())
                            .parse()
                            .unwrap(),
                    },
                    addr,
                    EgressPurpose::DnsHttps,
                ),
            };
            let mut cfg = base_config();
            if kind == "doh-bootstrap" {
                cfg = DnsConfig::builder()
                    .nameserver(&format!("https://localhost:{}/dns-query", addr.port()))
                    .bootstrap_host("localhost", addr)
                    .tls_root_ca_pem(CA_PEM)
                    .request_timeout(Duration::from_secs(2))
                    .build()
                    .unwrap();
            }
            let query = query_wire();
            let tctx = || TransportContext::new(false, Duration::from_secs(2));

            // Positive: pending request names the exact purpose/peer/epoch; approval permits the exchange.
            let network = Arc::new(yone_transport::controlled_egress::ControlledNetwork::new());
            let ctx = network.allocate_generation(1);
            network.activate_epoch(&ctx, true).unwrap();
            let expected_net_gen = ctx.network_generation();
            assert!(expected_net_gen >= 1);
            let transport =
                NetworkTransport::with_policy(&cfg, EgressPolicy::controlled(ctx.clone())).unwrap();
            let spec = server_spec.clone();
            let q = query.clone();
            let task = tokio::spawn(async move { transport.exchange(&spec, &q, &tctx()).await });
            network.wait_for_pending(1).await;
            let request: ControlledRequest = network.pending_requests().remove(0);
            assert_eq!(request.purpose, expected_purpose, "{kind}");
            assert_eq!(request.peer, Some(expected_peer), "{kind}");
            assert_eq!(request.instance_id, network.instance_id(), "{kind}");
            assert_eq!(request.config_generation, 1, "{kind}");
            assert_eq!(request.network_generation, expected_net_gen, "{kind}");
            tokio::time::sleep(Duration::from_millis(25)).await;
            assert_eq!(
                counter.load(Ordering::SeqCst),
                0,
                "{kind} must not reach server before approval"
            );
            network.approve(request.socket_id).unwrap();
            let response = tokio::time::timeout(Duration::from_secs(3), task)
                .await
                .unwrap_or_else(|_| panic!("{kind} exchange timeout"))
                .unwrap()
                .unwrap_or_else(|e| panic!("{kind} exchange failed: {e:?}"));
            assert!(!response.is_empty(), "{kind} response");
            assert!(decode_message(&response).is_ok(), "{kind} wire");
            assert_eq!(counter.load(Ordering::SeqCst), 1, "{kind} server queries");
            let stats = network.stats();
            assert_eq!(stats.pending, 0);
            assert_eq!(
                stats.held_sockets, 0,
                "{kind} sockets must be released after exchange"
            );
            assert_eq!(stats.released_sockets, 1, "{kind} released socket count");

            // Reject: zero server queries and zero held sockets.
            counter.store(0, Ordering::SeqCst);
            let network = Arc::new(yone_transport::controlled_egress::ControlledNetwork::new());
            let ctx = network.allocate_generation(1);
            network.activate_epoch(&ctx, true).unwrap();
            let transport =
                NetworkTransport::with_policy(&cfg, EgressPolicy::controlled(ctx)).unwrap();
            let spec = server_spec.clone();
            let q = query.clone();
            let task = tokio::spawn(async move { transport.exchange(&spec, &q, &tctx()).await });
            network.wait_for_pending(1).await;
            let id = network.pending_requests()[0].socket_id;
            network.reject(id).unwrap();
            assert!(task.await.unwrap().is_err(), "{kind} rejected exchange");
            assert_eq!(
                counter.load(Ordering::SeqCst),
                0,
                "{kind} rejected zero queries"
            );
            assert_eq!(network.stats().held_sockets, 0);
            assert_eq!(network.stats().released_sockets, 0);

            // Rollover immediately after approval (before the task can resume) must make approval stale.
            counter.store(0, Ordering::SeqCst);
            let network = Arc::new(yone_transport::controlled_egress::ControlledNetwork::new());
            let ctx = network.allocate_generation(1);
            network.activate_epoch(&ctx, true).unwrap();
            let transport =
                NetworkTransport::with_policy(&cfg, EgressPolicy::controlled(ctx)).unwrap();
            let spec = server_spec;
            let q = query;
            let task = tokio::spawn(async move { transport.exchange(&spec, &q, &tctx()).await });
            network.wait_for_pending(1).await;
            let id = network.pending_requests()[0].socket_id;
            network.approve(id).unwrap();
            network.advance_generation(2);
            assert!(
                task.await.unwrap().is_err(),
                "{kind} stale approval must fail"
            );
            assert_eq!(
                counter.load(Ordering::SeqCst),
                0,
                "{kind} stale approval zero queries"
            );
            let stats = network.stats();
            assert_eq!(stats.pending, 0, "{kind}");
            assert_eq!(stats.held_sockets, 0, "{kind}");
            assert_eq!(stats.released_sockets, 0, "{kind}");
            assert!(
                stats.cancelled + stats.invalidated + stats.revoked >= 1,
                "{kind} invalidation accounted: {stats:?}"
            );
            server.abort();
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn ordinary_dns_transport_is_unchanged_when_feature_is_compiled() {
        let counter = Arc::new(AtomicUsize::new(0));
        let (addr, server) = udp_server(answer_handler(counter.clone())).await;
        let cfg = DnsConfig::builder()
            .nameserver(&format!("udp://{addr}"))
            .request_timeout(Duration::from_secs(2))
            .build()
            .unwrap();
        let transport = NetworkTransport::new(&cfg).unwrap();
        let response = transport
            .exchange(
                &NameServer::Udp(addr),
                &query_wire(),
                &TransportContext::new(false, Duration::from_secs(2)),
            )
            .await
            .unwrap();
        assert!(!response.is_empty());
        assert_eq!(counter.load(Ordering::SeqCst), 1);
        server.abort();
    }
}

#[cfg(not(feature = "controlled-egress"))]
#[test]
fn controlled_egress_dns_feature_disabled_in_default_build() {}
