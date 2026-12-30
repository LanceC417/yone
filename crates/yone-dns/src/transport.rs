//! Transport abstraction and built-in UDP, TCP, DoT, and DoH exchanges.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use http::header::{ACCEPT, CONTENT_TYPE, HOST};
use http::{Method, Request};
use http_body_util::{BodyExt, Full};
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::net::UdpSocket;
use tokio_rustls::TlsConnector;
use url::{Host, Url};

use crate::config::{DnsConfig, NameServer};
use crate::error::{DnsError, TransportError};
use crate::wire::MAX_WIRE_MESSAGE_BYTES;

/// Maximum DNS-over-HTTPS response body accepted by the built-in transport.
pub const MAX_DOH_RESPONSE_BYTES: usize = MAX_WIRE_MESSAGE_BYTES;
const DOH_HEADER_LIMIT: u32 = 16 * 1024;
const DOH_MAX_HEADERS: usize = 32;

#[derive(Clone, Copy)]
enum DnsPurpose {
    Tcp,
    Tls,
    Https,
}

/// Per-exchange context supplied to every transport. Custom transports can
/// implement respect-rules routing using their own interface/rule database and
/// must fail closed when routing is unavailable.
#[derive(Clone, Debug)]
pub struct TransportContext {
    /// True when the caller requested routing through configured rules rather
    /// than the process/system network namespace. The built-in transport does
    /// not guess interface routes and returns RoutingUnavailable.
    pub respect_rules: bool,
    /// Total request deadline supplied by the resolver.
    pub timeout: Duration,
}

impl TransportContext {
    pub fn new(respect_rules: bool, timeout: Duration) -> Self {
        Self {
            respect_rules,
            timeout,
        }
    }
}

/// Injectable DNS wire exchange. Implementations receive the exact query wire
/// bytes and return one complete response message. No query/response contents
/// are logged by the crate.
#[async_trait]
pub trait DnsTransport: Send + Sync {
    async fn exchange(
        &self,
        server: &NameServer,
        query: &[u8],
        context: &TransportContext,
    ) -> Result<Vec<u8>, TransportError>;
}

/// Object-safe stream alias so ordinary and controlled sockets share the DNS
/// framing/TLS code without changing the ordinary concrete path.
trait DnsIo: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> DnsIo for T {}
type BoxIo = Box<dyn DnsIo>;

enum DnsDatagram {
    Plain(UdpSocket),
    #[cfg(feature = "controlled-egress")]
    Controlled(yone_transport::controlled_egress::ControlledUdpSocket),
}

impl DnsDatagram {
    async fn send(&self, bytes: &[u8]) -> std::io::Result<usize> {
        match self {
            Self::Plain(socket) => socket.send(bytes).await,
            #[cfg(feature = "controlled-egress")]
            Self::Controlled(socket) => socket.send(bytes).await,
        }
    }
    async fn recv(&self, bytes: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Self::Plain(socket) => socket.recv(bytes).await,
            #[cfg(feature = "controlled-egress")]
            Self::Controlled(socket) => socket.recv(bytes).await,
        }
    }
}

/// Built-in transport: UDP/TCP/TLS/HTTPS with strict rustls verification.
#[derive(Clone)]
pub struct NetworkTransport {
    tls_dns: Arc<ClientConfig>,
    tls_https: Arc<ClientConfig>,
    bootstrap: std::collections::HashMap<String, Vec<SocketAddr>>,
    /// Explicit per-instance policy. Compiling the controlled feature never
    /// changes an ordinary transport: only an explicit Controlled policy may
    /// dial through the approved epoch, and ordinary always keeps OS dialing.
    #[cfg(feature = "controlled-egress")]
    policy: yone_transport::EgressPolicy,
}

impl std::fmt::Debug for NetworkTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NetworkTransport")
            .field("bootstrap_hosts", &self.bootstrap.len())
            .finish_non_exhaustive()
    }
}

fn build_tls_config(roots: &RootCertStore, alpn: &[&[u8]]) -> Result<ClientConfig, DnsError> {
    #[allow(deprecated)] // ring's builder; post-quantum providers are not used here.
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|_| {
            DnsError::Config("TLS provider does not support required protocol versions")
        })?;
    let mut config = builder
        .with_root_certificates(roots.clone())
        .with_no_client_auth();
    config.alpn_protocols = alpn.iter().map(|protocol| protocol.to_vec()).collect();
    Ok(config)
}

impl NetworkTransport {
    pub fn new(config: &DnsConfig) -> Result<Self, DnsError> {
        let tls_dns = build_tls_config(&config.tls_roots, &[])?;
        let tls_https = build_tls_config(&config.tls_roots, &[b"h2", b"http/1.1"])?;
        Ok(Self {
            tls_dns: Arc::new(tls_dns),
            tls_https: Arc::new(tls_https),
            bootstrap: config.bootstrap.clone(),
            #[cfg(feature = "controlled-egress")]
            policy: yone_transport::EgressPolicy::ordinary(),
        })
    }

    /// Build a transport with an explicit ordinary or controlled policy. The
    /// policy is fixed for the lifetime of this transport/resolver instance.
    #[cfg(feature = "controlled-egress")]
    pub fn with_policy(
        config: &DnsConfig,
        policy: yone_transport::EgressPolicy,
    ) -> Result<Self, DnsError> {
        let mut transport = Self::new(config)?;
        transport.policy = policy;
        Ok(transport)
    }

    #[cfg(feature = "controlled-egress")]
    async fn connect_udp(&self, addr: SocketAddr) -> Result<DnsDatagram, TransportError> {
        if let Some(context) = self.policy.controlled_context() {
            let socket = yone_transport::controlled_egress::connect_udp_addr_with_context(
                context,
                addr,
                yone_transport::controlled_egress::EgressPurpose::DnsUdp,
            )
            .await
            .map_err(|_| TransportError::Network)?;
            return Ok(DnsDatagram::Controlled(socket));
        }
        let bind: SocketAddr = if addr.is_ipv4() {
            SocketAddr::from(([0, 0, 0, 0], 0))
        } else {
            SocketAddr::from(([0u16; 8], 0))
        };
        let socket = UdpSocket::bind(bind)
            .await
            .map_err(|_| TransportError::Network)?;
        socket
            .connect(addr)
            .await
            .map_err(|_| TransportError::Network)?;
        Ok(DnsDatagram::Plain(socket))
    }

    #[cfg(not(feature = "controlled-egress"))]
    async fn connect_udp(&self, addr: SocketAddr) -> Result<DnsDatagram, TransportError> {
        let bind: SocketAddr = if addr.is_ipv4() {
            SocketAddr::from(([0, 0, 0, 0], 0))
        } else {
            SocketAddr::from(([0u16; 8], 0))
        };
        let socket = UdpSocket::bind(bind)
            .await
            .map_err(|_| TransportError::Network)?;
        socket
            .connect(addr)
            .await
            .map_err(|_| TransportError::Network)?;
        Ok(DnsDatagram::Plain(socket))
    }

    async fn connect_tcp(
        &self,
        addr: SocketAddr,
        purpose: DnsPurpose,
    ) -> Result<BoxIo, TransportError> {
        #[cfg(feature = "controlled-egress")]
        if let Some(context) = self.policy.controlled_context() {
            let purpose = match purpose {
                DnsPurpose::Tcp => yone_transport::controlled_egress::EgressPurpose::DnsTcp,
                DnsPurpose::Tls => yone_transport::controlled_egress::EgressPurpose::DnsTls,
                DnsPurpose::Https => yone_transport::controlled_egress::EgressPurpose::DnsHttps,
            };
            let stream = yone_transport::controlled_egress::connect_tcp_addr_with_context(
                context, addr, purpose,
            )
            .await
            .map_err(|_| TransportError::Network)?;
            return Ok(Box::new(stream));
        }
        #[cfg(not(feature = "controlled-egress"))]
        let _ = purpose;
        let stream = TcpStream::connect(addr)
            .await
            .map_err(|_| TransportError::Network)?;
        Ok(Box::new(stream))
    }

    fn bootstrap_addresses(
        &self,
        url: &Url,
    ) -> Result<(Vec<SocketAddr>, ServerName<'static>), TransportError> {
        let port = url
            .port_or_known_default()
            .ok_or(TransportError::EndpointUnresolved)?;
        match url.host().ok_or(TransportError::EndpointUnresolved)? {
            Host::Ipv4(ip) => {
                let server_name =
                    ServerName::try_from(ip.to_string()).map_err(|_| TransportError::Tls)?;
                Ok((vec![SocketAddr::new(IpAddr::V4(ip), port)], server_name))
            }
            Host::Ipv6(ip) => {
                let server_name =
                    ServerName::try_from(ip.to_string()).map_err(|_| TransportError::Tls)?;
                Ok((vec![SocketAddr::new(IpAddr::V6(ip), port)], server_name))
            }
            Host::Domain(domain) => {
                let addresses = self
                    .bootstrap
                    .get(&domain.to_ascii_lowercase())
                    .filter(|addresses| !addresses.is_empty())
                    .cloned()
                    .ok_or(TransportError::EndpointUnresolved)?;
                let server_name = ServerName::try_from(domain.to_ascii_lowercase())
                    .map_err(|_| TransportError::Tls)?;
                Ok((addresses, server_name))
            }
        }
    }
}

#[async_trait]
impl DnsTransport for NetworkTransport {
    async fn exchange(
        &self,
        server: &NameServer,
        query: &[u8],
        context: &TransportContext,
    ) -> Result<Vec<u8>, TransportError> {
        if context.respect_rules {
            return Err(TransportError::RoutingUnavailable);
        }
        if query.len() > u16::MAX as usize {
            return Err(TransportError::Protocol(
                "DNS query exceeds two-byte framing limit",
            ));
        }
        match tokio::time::timeout(context.timeout, self.exchange_inner(server, query)).await {
            Ok(result) => result,
            Err(_) => Err(TransportError::Timeout),
        }
    }
}

impl NetworkTransport {
    async fn exchange_inner(
        &self,
        server: &NameServer,
        query: &[u8],
    ) -> Result<Vec<u8>, TransportError> {
        match server {
            NameServer::Udp(addr) => {
                let response = self.udp_exchange(*addr, query).await?;
                if response.get(2).is_some_and(|flags| flags & 0x02 != 0) {
                    self.tcp_exchange(*addr, query).await
                } else {
                    Ok(response)
                }
            }
            NameServer::Tcp(addr) => self.tcp_exchange(*addr, query).await,
            NameServer::Tls { addr, server_name } => {
                let (stream, _) = self
                    .tls_connect(*addr, server_name, &self.tls_dns, false)
                    .await?;
                framed_exchange(stream, query).await
            }
            NameServer::Https { url } => self.doh_exchange(url, query).await,
        }
    }

    async fn udp_exchange(
        &self,
        addr: SocketAddr,
        query: &[u8],
    ) -> Result<Vec<u8>, TransportError> {
        let socket = self.connect_udp(addr).await?;
        socket
            .send(query)
            .await
            .map_err(|_| TransportError::Network)?;
        let mut buffer = vec![0u8; MAX_WIRE_MESSAGE_BYTES];
        let length = socket
            .recv(&mut buffer)
            .await
            .map_err(|_| TransportError::Network)?;
        buffer.truncate(length);
        Ok(buffer)
    }

    async fn tcp_exchange(
        &self,
        addr: SocketAddr,
        query: &[u8],
    ) -> Result<Vec<u8>, TransportError> {
        let stream = self.connect_tcp(addr, DnsPurpose::Tcp).await?;
        framed_exchange(stream, query).await
    }

    async fn tls_connect(
        &self,
        addr: SocketAddr,
        server_name: &str,
        config: &Arc<ClientConfig>,
        doh: bool,
    ) -> Result<(BoxIo, bool), TransportError> {
        let purpose = if doh {
            DnsPurpose::Https
        } else {
            DnsPurpose::Tls
        };
        let tcp = self.connect_tcp(addr, purpose).await?;
        let name = ServerName::try_from(server_name.to_owned()).map_err(|_| TransportError::Tls)?;
        let connector = TlsConnector::from(Arc::clone(config));
        let stream = connector
            .connect(name, tcp)
            .await
            .map_err(|_| TransportError::Tls)?;
        let uses_h2 = stream.get_ref().1.alpn_protocol() == Some(b"h2");
        Ok((Box::new(stream), uses_h2))
    }

    async fn doh_exchange(&self, url: &Url, query: &[u8]) -> Result<Vec<u8>, TransportError> {
        let (addresses, server_name) = self.bootstrap_addresses(url)?;
        let mut last_error = TransportError::Network;
        let mut stream = None;
        for address in addresses {
            match self
                .tls_connect(address, &server_name.to_str(), &self.tls_https, true)
                .await
            {
                Ok((candidate, h2)) => {
                    stream = Some((candidate, h2));
                    break;
                }
                Err(TransportError::Tls) => last_error = TransportError::Tls,
                Err(error) => last_error = error,
            }
        }
        let (stream, uses_h2) = stream.ok_or(last_error)?;
        let path = {
            let raw = url.path();
            if raw.is_empty() {
                "/"
            } else {
                raw
            }
        };
        let path_and_query = match url.query() {
            Some(query) => format!("{path}?{query}"),
            None => path.to_owned(),
        };
        let authority = match url.host() {
            Some(Host::Domain(domain)) => match url.port() {
                Some(port) => format!("{domain}:{port}"),
                None => domain.to_owned(),
            },
            Some(Host::Ipv4(ip)) => match url.port() {
                Some(port) => format!("{ip}:{port}"),
                None => ip.to_string(),
            },
            Some(Host::Ipv6(ip)) => match url.port() {
                Some(port) => format!("[{ip}]:{port}"),
                None => format!("[{ip}]"),
            },
            None => return Err(TransportError::EndpointUnresolved),
        };
        let body = Full::new(Bytes::copy_from_slice(query));
        let request = Request::builder()
            .method(Method::POST)
            .uri(path_and_query)
            .header(HOST, authority)
            .header(CONTENT_TYPE, "application/dns-message")
            .header(ACCEPT, "application/dns-message")
            .body(body)
            .map_err(|_| TransportError::Protocol("invalid DoH request"))?;

        if uses_h2 {
            let mut builder = hyper::client::conn::http2::Builder::new(TokioExecutor::new());
            builder
                .initial_stream_window_size(Some(32 * 1024))
                .max_frame_size(Some(16 * 1024))
                .max_header_list_size(DOH_HEADER_LIMIT);
            let (mut sender, connection) = builder
                .handshake(TokioIo::new(stream))
                .await
                .map_err(|_| TransportError::Http)?;
            let connection_task = tokio::spawn(async move {
                let _ = connection.await;
            });
            let result = async {
                let response = sender
                    .send_request(request)
                    .await
                    .map_err(|_| TransportError::Http)?;
                collect_doh_response(response).await
            }
            .await;
            drop(sender);
            connection_task.abort();
            result
        } else {
            let builder = hyper::client::conn::http1::Builder::new();
            // Builder methods return &mut Self; configure through a local fork.
            let mut builder = builder;
            builder.max_headers(DOH_MAX_HEADERS).max_buf_size(16 * 1024);
            let (mut sender, connection) = builder
                .handshake(TokioIo::new(stream))
                .await
                .map_err(|_| TransportError::Http)?;
            let connection_task = tokio::spawn(async move {
                let _ = connection.await;
            });
            let result = async {
                let response = sender
                    .send_request(request)
                    .await
                    .map_err(|_| TransportError::Http)?;
                collect_doh_response(response).await
            }
            .await;
            drop(sender);
            connection_task.abort();
            result
        }
    }
}

async fn framed_exchange<S>(mut stream: S, query: &[u8]) -> Result<Vec<u8>, TransportError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    if query.len() > u16::MAX as usize {
        return Err(TransportError::Protocol(
            "DNS query exceeds two-byte framing limit",
        ));
    }
    stream
        .write_all(&(query.len() as u16).to_be_bytes())
        .await
        .map_err(|_| TransportError::Network)?;
    stream
        .write_all(query)
        .await
        .map_err(|_| TransportError::Network)?;
    stream.flush().await.map_err(|_| TransportError::Network)?;
    let mut length_bytes = [0u8; 2];
    stream
        .read_exact(&mut length_bytes)
        .await
        .map_err(|_| TransportError::Network)?;
    let length = u16::from_be_bytes(length_bytes) as usize;
    if length == 0 {
        return Err(TransportError::Protocol("empty framed DNS response"));
    }
    let mut response = vec![0u8; length];
    stream
        .read_exact(&mut response)
        .await
        .map_err(|_| TransportError::Network)?;
    Ok(response)
}

async fn collect_doh_response(
    response: hyper::Response<hyper::body::Incoming>,
) -> Result<Vec<u8>, TransportError> {
    if response.status() != http::StatusCode::OK {
        return Err(TransportError::Http);
    }
    let content_type = response
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("");
    let media_type = content_type.split(';').next().unwrap_or("").trim();
    if !media_type.eq_ignore_ascii_case("application/dns-message") {
        return Err(TransportError::Http);
    }
    if let Some(length) = response
        .headers()
        .get(http::header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.trim().parse::<u64>().ok())
    {
        if length > MAX_DOH_RESPONSE_BYTES as u64 {
            return Err(TransportError::ResponseTooLarge);
        }
    }
    let mut body = response.into_body();
    let mut output = Vec::new();
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|_| TransportError::Http)?;
        if let Ok(data) = frame.into_data() {
            if output.len() + data.len() > MAX_DOH_RESPONSE_BYTES {
                return Err(TransportError::ResponseTooLarge);
            }
            output.extend_from_slice(&data);
        }
    }
    Ok(output)
}
