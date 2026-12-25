mod common;

use std::convert::Infallible;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use common::*;
use http::header::{CONTENT_LENGTH, CONTENT_TYPE};
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::{Body, Bytes, Frame, Incoming, SizeHint};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::ServerConfig;
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;
use yone_dns::*;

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

fn secure_handler(counter: Arc<AtomicUsize>) -> Handler {
    Arc::new(move |query| {
        counter.fetch_add(1, Ordering::SeqCst);
        let question = &query.questions[0];
        let answer = match (question.name.as_str(), question.qtype) {
            ("secure.test", RecordType::A) => response(
                query,
                ResponseCode::NoError,
                vec![a("secure.test", 120, [198, 51, 100, 53])],
                vec![],
            ),
            ("secure.test", RecordType::AAAA) => response(
                query,
                ResponseCode::NoError,
                vec![aaaa("secure.test", 120, 0x53)],
                vec![],
            ),
            ("absent.secure.test", _) => response(
                query,
                ResponseCode::NxDomain,
                vec![],
                vec![soa("secure.test", 30, 30)],
            ),
            _ => response(query, ResponseCode::Refused, vec![], vec![]),
        };
        Some(answer)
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

type BoxBodyBytes = http_body_util::combinators::BoxBody<Bytes, Infallible>;

struct ChunkedBytes {
    remaining: usize,
    chunk: usize,
}

impl Body for ChunkedBytes {
    type Data = Bytes;
    type Error = Infallible;
    fn poll_frame(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        if self.remaining == 0 {
            return Poll::Ready(None);
        }
        let length = self.remaining.min(self.chunk);
        self.remaining -= length;
        Poll::Ready(Some(Ok(Frame::data(Bytes::from(vec![b'x'; length])))))
    }
    fn is_end_stream(&self) -> bool {
        self.remaining == 0
    }
    fn size_hint(&self) -> SizeHint {
        SizeHint::default()
    }
}

#[derive(Clone)]
enum Reply {
    Dns(Handler),
    /// Valid DNS body whose declared Content-Length is one byte over the bound.
    OversizedHeader,
    /// Oversized response streamed in chunks with no Content-Length.
    OversizedStream,
    /// HTTP 500 carrying application/dns-message.
    WrongStatus,
    /// HTTP 200 with a non-DNS media type.
    WrongType,
    /// HTTP 200 application/dns-message with a malformed DNS payload.
    InvalidDns,
}

fn full_response(
    status: StatusCode,
    media_type: &'static str,
    body: Vec<u8>,
    declared: Option<usize>,
) -> Response<BoxBodyBytes> {
    let mut builder = Response::builder()
        .status(status)
        .header(CONTENT_TYPE, media_type);
    if let Some(length) = declared {
        builder = builder.header(CONTENT_LENGTH, length);
    }
    builder.body(Full::new(Bytes::from(body)).boxed()).unwrap()
}

async fn handle_doh(request: Request<Incoming>, reply: Reply) -> Response<BoxBodyBytes> {
    if request.method() != Method::POST || request.uri().path() != "/dns-query" {
        return full_response(StatusCode::NOT_FOUND, "text/plain", Vec::new(), None);
    }
    let body = match request.into_body().collect().await {
        Ok(collected) => collected.to_bytes(),
        Err(_) => return full_response(StatusCode::BAD_REQUEST, "text/plain", Vec::new(), None),
    };
    let Ok(query) = decode_message(&body) else {
        return full_response(StatusCode::BAD_REQUEST, "text/plain", Vec::new(), None);
    };
    match reply {
        Reply::Dns(handler) => match handler(&query) {
            Some(answer) => full_response(StatusCode::OK, "application/dns-message", answer, None),
            None => full_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "text/plain",
                Vec::new(),
                None,
            ),
        },
        Reply::OversizedHeader => {
            let length = MAX_WIRE_MESSAGE_BYTES + 1;
            full_response(
                StatusCode::OK,
                "application/dns-message",
                vec![0u8; length],
                Some(length),
            )
        }
        Reply::OversizedStream => {
            let body = ChunkedBytes {
                remaining: MAX_WIRE_MESSAGE_BYTES + 1,
                chunk: 1024,
            }
            .boxed();
            Response::builder()
                .status(StatusCode::OK)
                .header(CONTENT_TYPE, "application/dns-message")
                .body(body)
                .unwrap()
        }
        Reply::WrongStatus => full_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "application/dns-message",
            Vec::new(),
            None,
        ),
        Reply::WrongType => full_response(StatusCode::OK, "text/plain", Vec::new(), None),
        Reply::InvalidDns => full_response(
            StatusCode::OK,
            "application/dns-message",
            vec![0, 1, 2],
            None,
        ),
    }
}

async fn serve_doh_connection(stream: TcpStream, acceptor: TlsAcceptor, h2: bool, reply: Reply) {
    let Ok(tls) = acceptor.accept(stream).await else {
        return;
    };
    let service = service_fn(move |request: Request<Incoming>| {
        let reply = reply.clone();
        async move { Ok::<_, Infallible>(handle_doh(request, reply).await) }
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
}

/// `alpn` contains exactly one protocol: b"h2" or b"http/1.1". The server
/// only speaks the selected protocol, so a successful exchange proves which.
async fn doh_server(alpn: &[u8], reply: Reply) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let h2 = alpn == b"h2";
    let acceptor = TlsAcceptor::from(server_tls_config(vec![alpn.to_vec()]));
    let task = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            let reply = reply.clone();
            tokio::spawn(serve_doh_connection(stream, acceptor, h2, reply));
        }
    });
    (addr, task)
}

fn trusted_doh_config(addr: SocketAddr) -> DnsConfig {
    DnsConfig::builder()
        .nameserver(&format!("https://127.0.0.1:{}/dns-query", addr.port()))
        .tls_root_ca_pem(CA_PEM)
        .request_timeout(Duration::from_secs(2))
        .build()
        .unwrap()
}

fn secure_addresses(port: u16) -> Vec<SocketAddr> {
    vec![
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 53)), port),
        SocketAddr::new(
            IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x53)),
            port,
        ),
    ]
}

#[tokio::test]
async fn dot_with_trusted_test_ca_resolves_caches_and_handles_negative_answers() {
    let counter = Arc::new(AtomicUsize::new(0));
    let (addr, server) = dot_server(secure_handler(counter.clone())).await;
    let cfg = DnsConfig::builder()
        .nameserver(&format!("tls://{addr}?server_name=localhost"))
        .tls_root_ca_pem(CA_PEM)
        .request_timeout(Duration::from_secs(2))
        .build()
        .unwrap();
    let resolver = DnsResolver::new(cfg).unwrap();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(3), resolver.resolve("secure.test", 853))
            .await
            .expect("DoT timeout")
            .unwrap(),
        secure_addresses(853)
    );
    assert_eq!(counter.load(Ordering::SeqCst), 2);
    assert_eq!(resolver.cache_stats().hits, 0);
    let cached = resolver.lookup("secure.test", RecordType::A).await.unwrap();
    assert!(cached.from_cache);
    assert_eq!(counter.load(Ordering::SeqCst), 2);
    assert_eq!(resolver.cache_stats().hits, 1);

    assert_eq!(
        resolver.lookup("absent.secure.test", RecordType::A).await,
        Err(DnsError::Negative(ResponseCode::NxDomain))
    );
    assert_eq!(counter.load(Ordering::SeqCst), 3);
    assert_eq!(
        resolver.lookup("absent.secure.test", RecordType::A).await,
        Err(DnsError::Negative(ResponseCode::NxDomain))
    );
    assert_eq!(counter.load(Ordering::SeqCst), 3);
    assert_eq!(resolver.cache_stats().negative_hits, 1);
    server.abort();
}

#[tokio::test]
async fn dot_fails_closed_for_untrusted_ca_and_wrong_server_name() {
    let counter = Arc::new(AtomicUsize::new(0));
    let (addr, server) = dot_server(secure_handler(counter.clone())).await;

    // Default production trust store: webpki roots only. The test CA is not trusted.
    let untrusted = DnsConfig::builder()
        .nameserver(&format!("tls://{addr}?server_name=localhost"))
        .request_timeout(Duration::from_secs(2))
        .build()
        .unwrap();
    assert!(
        !untrusted.tls_roots.is_empty(),
        "default roots must be present"
    );
    let resolver = DnsResolver::new(untrusted).unwrap();
    assert_eq!(
        resolver.lookup("secure.test", RecordType::A).await,
        Err(DnsError::Transport(TransportError::Tls))
    );
    assert_eq!(resolver.cache_stats().entries, 0);

    // The CA is trusted, but the certificate is only valid for localhost / 127.0.0.1.
    let mismatch = DnsConfig::builder()
        .nameserver(&format!("tls://{addr}?server_name=wrong.test"))
        .tls_root_ca_pem(CA_PEM)
        .request_timeout(Duration::from_secs(2))
        .build()
        .unwrap();
    let resolver = DnsResolver::new(mismatch).unwrap();
    assert_eq!(
        resolver.lookup("secure.test", RecordType::A).await,
        Err(DnsError::Transport(TransportError::Tls))
    );
    assert_eq!(resolver.cache_stats().entries, 0);
    assert_eq!(
        counter.load(Ordering::SeqCst),
        0,
        "no DNS query may reach an unauthenticated server"
    );
    server.abort();
}

async fn exercise_doh(alpn: &[u8]) {
    let counter = Arc::new(AtomicUsize::new(0));
    let (addr, server) = doh_server(alpn, Reply::Dns(secure_handler(counter.clone()))).await;
    let resolver = DnsResolver::new(trusted_doh_config(addr)).unwrap();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(4), resolver.resolve("secure.test", 443))
            .await
            .expect("DoH timeout")
            .unwrap(),
        secure_addresses(443)
    );
    assert_eq!(counter.load(Ordering::SeqCst), 2);
    assert_eq!(resolver.cache_stats().hits, 0);
    let cached = resolver.lookup("secure.test", RecordType::A).await.unwrap();
    assert!(cached.from_cache);
    assert_eq!(counter.load(Ordering::SeqCst), 2);
    assert_eq!(resolver.cache_stats().hits, 1);
    assert_eq!(
        resolver.lookup("absent.secure.test", RecordType::A).await,
        Err(DnsError::Negative(ResponseCode::NxDomain))
    );
    assert_eq!(counter.load(Ordering::SeqCst), 3);
    assert_eq!(
        resolver.lookup("absent.secure.test", RecordType::A).await,
        Err(DnsError::Negative(ResponseCode::NxDomain))
    );
    assert_eq!(counter.load(Ordering::SeqCst), 3);
    assert_eq!(resolver.cache_stats().negative_hits, 1);
    server.abort();
}

#[tokio::test]
async fn doh_over_negotiated_http2_resolves_and_uses_cache() {
    exercise_doh(b"h2").await;
}

#[tokio::test]
async fn doh_over_negotiated_http1_resolves_and_uses_cache() {
    exercise_doh(b"http/1.1").await;
}

#[tokio::test]
async fn doh_fails_closed_for_untrusted_ca_hostname_mismatch_and_missing_bootstrap() {
    let counter = Arc::new(AtomicUsize::new(0));
    let (addr, server) = doh_server(b"h2", Reply::Dns(secure_handler(counter.clone()))).await;

    let untrusted = DnsConfig::builder()
        .nameserver(&format!("https://127.0.0.1:{}/dns-query", addr.port()))
        .request_timeout(Duration::from_secs(2))
        .build()
        .unwrap();
    let resolver = DnsResolver::new(untrusted).unwrap();
    assert_eq!(
        resolver.lookup("secure.test", RecordType::A).await,
        Err(DnsError::Transport(TransportError::Tls))
    );
    assert_eq!(resolver.cache_stats().entries, 0);

    // Bootstrap maps the URL host to our server, but the certificate is not
    // issued for that host, so strict SNI/chain validation must reject it.
    let mismatch = DnsConfig::builder()
        .nameserver(&format!("https://wrong.test:{}/dns-query", addr.port()))
        .bootstrap_host("wrong.test", addr)
        .tls_root_ca_pem(CA_PEM)
        .request_timeout(Duration::from_secs(2))
        .build()
        .unwrap();
    let resolver = DnsResolver::new(mismatch).unwrap();
    assert_eq!(
        resolver.lookup("secure.test", RecordType::A).await,
        Err(DnsError::Transport(TransportError::Tls))
    );
    assert_eq!(resolver.cache_stats().entries, 0);
    assert_eq!(
        counter.load(Ordering::SeqCst),
        0,
        "no DNS query may reach an unauthenticated server"
    );
    server.abort();

    // Built-in transport never uses system DNS to bootstrap a DoH hostname.
    let no_bootstrap = DnsConfig::builder()
        .nameserver("https://unresolved.invalid/dns-query")
        .tls_root_ca_pem(CA_PEM)
        .request_timeout(Duration::from_secs(2))
        .build()
        .unwrap();
    let resolver = DnsResolver::new(no_bootstrap).unwrap();
    assert_eq!(
        resolver.lookup("secure.test", RecordType::A).await,
        Err(DnsError::Transport(TransportError::EndpointUnresolved))
    );
    assert_eq!(resolver.cache_stats().entries, 0);
}

async fn exercise_doh_hostname_bootstrap(alpn: &[u8]) {
    let counter = Arc::new(AtomicUsize::new(0));
    let (addr, server) = doh_server(alpn, Reply::Dns(secure_handler(counter.clone()))).await;
    let host = "localhost";
    let cfg = DnsConfig::builder()
        .nameserver(&format!("https://{host}:{}/dns-query", addr.port()))
        .bootstrap_host(host, addr)
        .tls_root_ca_pem(CA_PEM)
        .request_timeout(Duration::from_secs(2))
        .build()
        .unwrap();
    let resolver = DnsResolver::new(cfg).unwrap();
    let peers = [addr];
    assert_eq!(
        resolver.config().bootstrap_for(host),
        Some(peers.as_slice())
    );
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(4), resolver.resolve("secure.test", 443))
            .await
            .expect("bootstrapped DoH timeout")
            .unwrap(),
        secure_addresses(443)
    );
    assert_eq!(counter.load(Ordering::SeqCst), 2);
    assert_eq!(resolver.cache_stats().hits, 0);
    let cached = resolver.lookup("secure.test", RecordType::A).await.unwrap();
    assert!(cached.from_cache);
    assert_eq!(counter.load(Ordering::SeqCst), 2);
    assert_eq!(resolver.cache_stats().hits, 1);
    server.abort();
}

#[tokio::test]
async fn doh_explicit_hostname_bootstrap_uses_mapped_peer_and_verifies_name_over_http2() {
    exercise_doh_hostname_bootstrap(b"h2").await;
}

#[tokio::test]
async fn doh_explicit_hostname_bootstrap_uses_mapped_peer_and_verifies_name_over_http1() {
    exercise_doh_hostname_bootstrap(b"http/1.1").await;
}

async fn doh_error(alpn: &[u8], reply: Reply) -> DnsError {
    let (addr, server) = doh_server(alpn, reply).await;
    let resolver = DnsResolver::new(trusted_doh_config(addr)).unwrap();
    let result = tokio::time::timeout(
        Duration::from_secs(4),
        resolver.lookup("secure.test", RecordType::A),
    )
    .await
    .expect("malicious/broken DoH peer caused a hang");
    assert_eq!(
        resolver.cache_stats().entries,
        0,
        "rejected responses must never enter cache"
    );
    server.abort();
    result.expect_err("invalid DoH response must be rejected")
}

#[tokio::test]
async fn doh_rejects_oversized_responses_http_errors_bad_media_type_and_malformed_dns() {
    assert_eq!(
        doh_error(b"h2", Reply::OversizedHeader).await,
        DnsError::Transport(TransportError::ResponseTooLarge)
    );
    assert_eq!(
        doh_error(b"http/1.1", Reply::OversizedStream).await,
        DnsError::Transport(TransportError::ResponseTooLarge)
    );
    assert_eq!(
        doh_error(b"h2", Reply::WrongStatus).await,
        DnsError::Transport(TransportError::Http)
    );
    assert_eq!(
        doh_error(b"http/1.1", Reply::WrongType).await,
        DnsError::Transport(TransportError::Http)
    );
    assert_eq!(
        doh_error(b"http/1.1", Reply::OversizedHeader).await,
        DnsError::Transport(TransportError::ResponseTooLarge)
    );
    assert!(matches!(
        doh_error(b"h2", Reply::InvalidDns).await,
        DnsError::MalformedResponse(_)
    ));
}
