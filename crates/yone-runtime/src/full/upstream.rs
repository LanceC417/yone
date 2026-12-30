//! Named upstream transport establishment for the full-v2 runtime.
//!
//! Secrets are consumed only to build wire credentials and are never logged,
//! embedded in errors or reflected in statistics. Unsupported protocol or
//! transport combinations are rejected before any socket is opened.
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use yone_core::Transport as CoreTransport;
use yone_core::{ProtocolProfile, ProxyNode, TlsOptions, VlessFlow};
use yone_transport::{
    BoxStream, OutboundProtocol, ShadowsocksConfig, TargetAddr, TlsClient, TlsClientBuilder,
    TransportConfig, TrojanConfig, TrustAnchors, VlessConfig, WebSocketConfig,
};

use super::stats::SessionGuard;

const MAX_UPSTREAM_HTTP_HEAD: usize = 32 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum UpstreamError {
    Unsupported(&'static str),
    Failed(&'static str),
}
impl UpstreamError {
    pub(crate) fn code(self) -> &'static str {
        match self {
            Self::Unsupported(c) | Self::Failed(c) => c,
        }
    }
    pub(crate) fn unsupported(self) -> bool {
        matches!(self, Self::Unsupported(_))
    }
}

pub(crate) struct NamedTunnel {
    pub(crate) stream: BoxStream,
    /// Bytes received after a plaintext upstream HTTP CONNECT response head.
    pub(crate) prefetched: Vec<u8>,
}

/// Upstream handshake byte accounting. Client sessions feed the legacy/full
/// statistics through `SessionGuard`; isolated health probes intentionally use
/// `NoopMeter` so probe traffic never appears in client counters.
pub(crate) trait UpstreamMeter {
    fn handshake_up(&mut self, bytes: usize);
    fn handshake_down(&mut self, bytes: usize);
}

impl UpstreamMeter for SessionGuard {
    fn handshake_up(&mut self, bytes: usize) {
        SessionGuard::handshake_up(self, bytes);
    }
    fn handshake_down(&mut self, bytes: usize) {
        SessionGuard::handshake_down(self, bytes);
    }
}

pub(crate) struct NoopMeter;
impl UpstreamMeter for NoopMeter {
    fn handshake_up(&mut self, _bytes: usize) {}
    fn handshake_down(&mut self, _bytes: usize) {}
}

fn tls_fail(error: yone_transport::TransportError) -> UpstreamError {
    UpstreamError::Failed(error.code())
}

fn websocket_config(
    server: &str,
    port: u16,
    path: &str,
    headers: &std::collections::BTreeMap<String, String>,
) -> Result<WebSocketConfig, UpstreamError> {
    let config = WebSocketConfig::for_host(path, server, port).map_err(tls_fail)?;
    if headers.is_empty() {
        return Ok(config);
    }
    config
        .with_headers(
            headers
                .iter()
                .map(|(name, value)| (name.as_str(), value.as_str())),
        )
        .map_err(|_| UpstreamError::Unsupported("WEBSOCKET_HEADERS_UNSUPPORTED"))
}

fn strict_tls(
    server: &str,
    opts: &TlsOptions,
    trust: &TrustAnchors,
) -> Result<TlsClient, UpstreamError> {
    // This runtime only speaks HTTP/1.x proxy control and opaque stream
    // relay. Do not negotiate h2 (or any other protocol) we cannot frame:
    // reject the profile before opening a socket. Empty ALPN is unchanged.
    if opts.alpn.iter().any(|protocol| protocol != "http/1.1") {
        return Err(UpstreamError::Unsupported("TLS_ALPN_UNSUPPORTED"));
    }
    let mut builder = TlsClientBuilder::new(server)
        .map_err(tls_fail)?
        .trust_anchors(trust.clone());
    if let Some(sni) = opts.sni.as_deref() {
        builder = builder.server_name(sni).map_err(tls_fail)?;
    }
    if !opts.alpn.is_empty() {
        builder = builder.alpn_protocols(opts.alpn.iter()).map_err(tls_fail)?;
    }
    builder.build().map_err(tls_fail)
}

fn map_connect_io(error: std::io::Error) -> UpstreamError {
    let message = error.to_string();
    if message.contains("UNRESOLVED_HOST") {
        UpstreamError::Failed("UNPROTECTED_IMPLICIT_DNS")
    } else if message.contains("CONTROLLED_EGRESS_") {
        UpstreamError::Failed("UPSTREAM_PROTECTION_DENIED")
    } else {
        UpstreamError::Failed("UPSTREAM_TCP_CONNECT_FAILED")
    }
}

fn map_transport_connect(error: yone_transport::TransportError) -> UpstreamError {
    let message = error.to_string();
    if message.contains("UNRESOLVED_HOST") {
        UpstreamError::Failed("UNPROTECTED_IMPLICIT_DNS")
    } else if message.contains("CONTROLLED_EGRESS_") {
        UpstreamError::Failed("UPSTREAM_PROTECTION_DENIED")
    } else if let yone_transport::TransportError::Io(io) = &error {
        map_connect_io(std::io::Error::new(io.kind(), io.to_string()))
    } else {
        UpstreamError::Failed(error.code())
    }
}

async fn finish_tcp_tls<S>(tcp: S, tls: Option<TlsClient>) -> Result<BoxStream, UpstreamError>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    match tls {
        Some(client) => {
            let stream = client.connect(tcp).await.map_err(tls_fail)?;
            Ok(Box::new(stream))
        }
        None => Ok(Box::new(tcp)),
    }
}

async fn dial_tcp_tls(
    server: &str,
    port: u16,
    tls: Option<TlsClient>,
    policy: &yone_transport::EgressPolicy,
    health_probe: bool,
) -> Result<BoxStream, UpstreamError> {
    #[cfg(feature = "controlled-egress")]
    let purpose = if health_probe {
        yone_transport::controlled_egress::EgressPurpose::HealthProbe
    } else if tls.is_some() {
        yone_transport::controlled_egress::EgressPurpose::NamedTls
    } else {
        yone_transport::controlled_egress::EgressPurpose::NamedTcp
    };
    #[cfg(not(feature = "controlled-egress"))]
    let _ = (policy, health_probe);
    #[cfg(feature = "controlled-egress")]
    match policy.controlled_context() {
        None => {
            let tcp = tokio::net::TcpStream::connect((server, port))
                .await
                .map_err(|_| UpstreamError::Failed("UPSTREAM_TCP_CONNECT_FAILED"))?;
            finish_tcp_tls(tcp, tls).await
        }
        Some(context) => {
            let tcp = yone_transport::controlled_egress::connect_tcp_host_with_context(
                context, server, port, purpose,
            )
            .await
            .map_err(map_connect_io)?;
            finish_tcp_tls(tcp, tls).await
        }
    }
    #[cfg(not(feature = "controlled-egress"))]
    {
        let tcp = tokio::net::TcpStream::connect((server, port))
            .await
            .map_err(|_| UpstreamError::Failed("UPSTREAM_TCP_CONNECT_FAILED"))?;
        finish_tcp_tls(tcp, tls).await
    }
}

fn valid_credential(value: &str) -> bool {
    !value.is_empty() && value.len() <= 255 && !value.bytes().any(|b| b.is_ascii_control())
}

fn credential_pair<'a>(
    username: Option<&'a str>,
    password: Option<&'a str>,
) -> Result<Option<(&'a str, &'a str)>, UpstreamError> {
    match (username, password) {
        (None, None) => Ok(None),
        (Some(u), Some(p)) if valid_credential(u) && valid_credential(p) => Ok(Some((u, p))),
        _ => Err(UpstreamError::Failed("UPSTREAM_INVALID_CREDENTIAL")),
    }
}

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn base64_encode(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let a = chunk[0] as u32;
        let b = chunk.get(1).copied().unwrap_or(0) as u32;
        let c = chunk.get(2).copied().unwrap_or(0) as u32;
        let bits = (a << 16) | (b << 8) | c;
        out.push(B64[((bits >> 18) & 63) as usize] as char);
        out.push(B64[((bits >> 12) & 63) as usize] as char);
        out.push(if chunk.len() > 1 {
            B64[((bits >> 6) & 63) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            B64[(bits & 63) as usize] as char
        } else {
            '='
        });
    }
    out
}

fn basic_authorization(
    username: Option<&str>,
    password: Option<&str>,
) -> Result<Option<String>, UpstreamError> {
    let Some((username, password)) = credential_pair(username, password)? else {
        return Ok(None);
    };
    // RFC 7617 user-id cannot contain ':'. Core stores the opaque pair; the
    // HTTP wire grammar is stricter, so refuse rather than encode ambiguously.
    if username.contains(':') {
        return Err(UpstreamError::Failed("UPSTREAM_INVALID_CREDENTIAL"));
    }
    let mut raw = Vec::with_capacity(username.len() + 1 + password.len());
    raw.extend_from_slice(username.as_bytes());
    raw.push(b':');
    raw.extend_from_slice(password.as_bytes());
    Ok(Some(format!("Basic {}", base64_encode(&raw))))
}

fn target_authority(target: &TargetAddr) -> String {
    match target.ip_addr() {
        Some(std::net::IpAddr::V6(v6)) => format!("[{v6}]:{}", target.port()),
        _ => format!("{}:{}", target.host(), target.port()),
    }
}

async fn write_handshake<M: UpstreamMeter>(
    stream: &mut BoxStream,
    bytes: &[u8],
    guard: &mut M,
) -> Result<(), UpstreamError> {
    let mut offset = 0;
    while offset < bytes.len() {
        let n = stream
            .write(&bytes[offset..])
            .await
            .map_err(|_| UpstreamError::Failed("UPSTREAM_WRITE_FAILED"))?;
        if n == 0 {
            return Err(UpstreamError::Failed("UPSTREAM_WRITE_FAILED"));
        }
        offset += n;
        guard.handshake_up(n);
    }
    stream
        .flush()
        .await
        .map_err(|_| UpstreamError::Failed("UPSTREAM_WRITE_FAILED"))
}

async fn read_handshake_exact<M: UpstreamMeter>(
    stream: &mut BoxStream,
    buffer: &mut [u8],
    guard: &mut M,
) -> Result<(), UpstreamError> {
    let mut offset = 0;
    while offset < buffer.len() {
        let n = stream
            .read(&mut buffer[offset..])
            .await
            .map_err(|_| UpstreamError::Failed("UPSTREAM_READ_FAILED"))?;
        if n == 0 {
            return Err(UpstreamError::Failed("UPSTREAM_UNEXPECTED_EOF"));
        }
        offset += n;
        guard.handshake_down(n);
    }
    Ok(())
}

fn is_token_byte(byte: u8) -> bool {
    matches!(
        byte,
        b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^' | b'_'
            | b'|' | b'~' | b'0'..=b'9' | b'A'..=b'Z' | b'a'..=b'z'
    )
}

fn parse_connect_response(head: &[u8]) -> Result<(), UpstreamError> {
    let text = std::str::from_utf8(head)
        .map_err(|_| UpstreamError::Failed("UPSTREAM_HTTP_INVALID_RESPONSE"))?;
    let mut lines = text.split("\r\n");
    let status = lines
        .next()
        .ok_or(UpstreamError::Failed("UPSTREAM_HTTP_INVALID_RESPONSE"))?;
    let mut parts = status.split(' ');
    let version = parts.next().unwrap_or("");
    let code = parts.next().unwrap_or("");
    if (version != "HTTP/1.1" && version != "HTTP/1.0")
        || code.len() != 3
        || !code.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(UpstreamError::Failed("UPSTREAM_HTTP_INVALID_RESPONSE"));
    }
    if let Some(reason) = parts.next() {
        if reason
            .bytes()
            .any(|b| (b < 0x20 && b != b'\t') || b == 0x7f)
        {
            return Err(UpstreamError::Failed("UPSTREAM_HTTP_INVALID_RESPONSE"));
        }
    }
    let mut saw_end = false;
    for line in lines {
        if line.is_empty() {
            saw_end = true;
            break;
        }
        let (name, value) = line
            .split_once(':')
            .ok_or(UpstreamError::Failed("UPSTREAM_HTTP_INVALID_RESPONSE"))?;
        if name.is_empty() || !name.bytes().all(is_token_byte) {
            return Err(UpstreamError::Failed("UPSTREAM_HTTP_INVALID_RESPONSE"));
        }
        if value.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7f) {
            return Err(UpstreamError::Failed("UPSTREAM_HTTP_INVALID_RESPONSE"));
        }
    }
    if !saw_end {
        return Err(UpstreamError::Failed("UPSTREAM_HTTP_INVALID_RESPONSE"));
    }
    let status: u16 = code.parse().unwrap_or(0);
    match status {
        200..=299 => Ok(()),
        100..=199 => Err(UpstreamError::Failed("UPSTREAM_HTTP_INTERIM")),
        300..=399 => Err(UpstreamError::Failed("UPSTREAM_HTTP_REDIRECT")),
        400..=499 => Err(UpstreamError::Failed("UPSTREAM_HTTP_CLIENT_ERROR")),
        500..=599 => Err(UpstreamError::Failed("UPSTREAM_HTTP_SERVER_ERROR")),
        _ => Err(UpstreamError::Failed("UPSTREAM_HTTP_INVALID_STATUS")),
    }
}

async fn read_connect_response<M: UpstreamMeter>(
    stream: &mut BoxStream,
    guard: &mut M,
) -> Result<(Vec<u8>, Vec<u8>), UpstreamError> {
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let n = match stream.read(&mut chunk).await {
            Ok(0) => {
                guard.handshake_down(buffer.len());
                return Err(UpstreamError::Failed("UPSTREAM_UNEXPECTED_EOF"));
            }
            Ok(n) => n,
            Err(_) => {
                guard.handshake_down(buffer.len());
                return Err(UpstreamError::Failed("UPSTREAM_READ_FAILED"));
            }
        };
        buffer.extend_from_slice(&chunk[..n]);
        if let Some(pos) = buffer.windows(4).position(|w| w == b"\r\n\r\n") {
            let head_len = pos + 4;
            if head_len > MAX_UPSTREAM_HTTP_HEAD {
                guard.handshake_down(head_len);
                return Err(UpstreamError::Failed("UPSTREAM_HTTP_HEAD_TOO_LARGE"));
            }
            guard.handshake_down(head_len);
            let prefetched = buffer.split_off(head_len);
            parse_connect_response(&buffer)?;
            return Ok((buffer, prefetched));
        }
        if buffer.len() >= MAX_UPSTREAM_HTTP_HEAD {
            guard.handshake_down(buffer.len());
            return Err(UpstreamError::Failed("UPSTREAM_HTTP_HEAD_TOO_LARGE"));
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn open_http<M: UpstreamMeter>(
    server: &str,
    port: u16,
    tls: Option<TlsClient>,
    auth: Option<String>,
    target: &TargetAddr,
    guard: &mut M,
    policy: &yone_transport::EgressPolicy,
    health_probe: bool,
) -> Result<NamedTunnel, UpstreamError> {
    let mut stream = dial_tcp_tls(server, port, tls, policy, health_probe).await?;
    let authority = target_authority(target);
    let mut request = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n").into_bytes();
    if let Some(auth) = auth {
        request.extend_from_slice(b"Proxy-Authorization: ");
        request.extend_from_slice(auth.as_bytes());
        request.extend_from_slice(b"\r\n");
    }
    request.extend_from_slice(b"\r\n");
    write_handshake(&mut stream, &request, guard).await?;
    let (_head, prefetched) = read_connect_response(&mut stream, guard).await?;
    Ok(NamedTunnel { stream, prefetched })
}

fn socks_reply_error(code: u8) -> UpstreamError {
    let code = match code {
        1 => "UPSTREAM_SOCKS_GENERAL_FAILURE",
        2 => "UPSTREAM_SOCKS_NOT_ALLOWED",
        3 => "UPSTREAM_SOCKS_NETWORK_UNREACHABLE",
        4 => "UPSTREAM_SOCKS_HOST_UNREACHABLE",
        5 => "UPSTREAM_SOCKS_CONNECTION_REFUSED",
        6 => "UPSTREAM_SOCKS_TTL_EXPIRED",
        7 => "UPSTREAM_SOCKS_COMMAND_UNSUPPORTED",
        8 => "UPSTREAM_SOCKS_ADDRESS_TYPE_UNSUPPORTED",
        _ => "UPSTREAM_SOCKS_REPLY_ERROR",
    };
    UpstreamError::Failed(code)
}

fn encode_socks_target(target: &TargetAddr) -> Result<Vec<u8>, UpstreamError> {
    let mut out = Vec::new();
    match target.ip_addr() {
        Some(std::net::IpAddr::V4(v4)) => {
            out.push(1);
            out.extend_from_slice(&v4.octets());
        }
        Some(std::net::IpAddr::V6(v6)) => {
            out.push(4);
            out.extend_from_slice(&v6.octets());
        }
        None => {
            let bytes = target.host().as_bytes();
            if bytes.is_empty() || bytes.len() > 255 {
                return Err(UpstreamError::Failed("UPSTREAM_INVALID_TARGET"));
            }
            out.push(3);
            out.push(bytes.len() as u8);
            out.extend_from_slice(bytes);
        }
    }
    out.extend_from_slice(&target.port().to_be_bytes());
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
async fn open_socks5<M: UpstreamMeter>(
    server: &str,
    port: u16,
    tls: Option<TlsClient>,
    creds: Option<(&str, &str)>,
    target: &TargetAddr,
    guard: &mut M,
    policy: &yone_transport::EgressPolicy,
    health_probe: bool,
) -> Result<NamedTunnel, UpstreamError> {
    let encoded_target = encode_socks_target(target)?;
    let mut stream = dial_tcp_tls(server, port, tls, policy, health_probe).await?;
    let method = if creds.is_some() { 2 } else { 0 };
    write_handshake(&mut stream, &[5, 1, method], guard).await?;
    let mut selected = [0u8; 2];
    read_handshake_exact(&mut stream, &mut selected, guard).await?;
    if selected[0] != 5 {
        return Err(UpstreamError::Failed("UPSTREAM_SOCKS_INVALID_VERSION"));
    }
    if selected[1] != method {
        return Err(UpstreamError::Failed("UPSTREAM_SOCKS_METHOD_REJECTED"));
    }
    if let Some((username, password)) = creds {
        let u = username.as_bytes();
        let p = password.as_bytes();
        if u.is_empty() || p.is_empty() || u.len() > 255 || p.len() > 255 {
            return Err(UpstreamError::Failed("UPSTREAM_INVALID_CREDENTIAL"));
        }
        let mut auth = Vec::with_capacity(3 + u.len() + p.len());
        auth.push(1);
        auth.push(u.len() as u8);
        auth.extend_from_slice(u);
        auth.push(p.len() as u8);
        auth.extend_from_slice(p);
        write_handshake(&mut stream, &auth, guard).await?;
        let mut reply = [0u8; 2];
        read_handshake_exact(&mut stream, &mut reply, guard).await?;
        if reply[0] != 1 {
            return Err(UpstreamError::Failed("UPSTREAM_SOCKS_AUTH_PROTOCOL_ERROR"));
        }
        if reply[1] != 0 {
            return Err(UpstreamError::Failed("UPSTREAM_SOCKS_AUTH_FAILED"));
        }
    }
    let mut request = Vec::with_capacity(3 + encoded_target.len());
    request.extend_from_slice(&[5, 1, 0]);
    request.extend_from_slice(&encoded_target);
    write_handshake(&mut stream, &request, guard).await?;
    let mut reply = [0u8; 4];
    read_handshake_exact(&mut stream, &mut reply, guard).await?;
    if reply[0] != 5 {
        return Err(UpstreamError::Failed("UPSTREAM_SOCKS_INVALID_VERSION"));
    }
    if reply[1] != 0 {
        return Err(socks_reply_error(reply[1]));
    }
    if reply[2] != 0 {
        return Err(UpstreamError::Failed("UPSTREAM_SOCKS_INVALID_RESERVED"));
    }
    let address_len = match reply[3] {
        1 => 4,
        4 => 16,
        3 => {
            let mut length = [0u8; 1];
            read_handshake_exact(&mut stream, &mut length, guard).await?;
            if length[0] == 0 {
                return Err(UpstreamError::Failed("UPSTREAM_SOCKS_EMPTY_DOMAIN"));
            }
            length[0] as usize
        }
        _ => {
            return Err(UpstreamError::Failed(
                "UPSTREAM_SOCKS_ADDRESS_TYPE_UNSUPPORTED",
            ))
        }
    };
    let mut tail = vec![0u8; address_len + 2];
    read_handshake_exact(&mut stream, &mut tail, guard).await?;
    Ok(NamedTunnel {
        stream,
        prefetched: Vec::new(),
    })
}

fn is_supported_ss_cipher(name: &str) -> bool {
    matches!(
        name,
        "aes-128-gcm" | "aes-256-gcm" | "chacha20-ietf-poly1305"
    )
}

fn build_transport(
    node: &ProxyNode,
    protocol: &ProtocolProfile,
    target: &TargetAddr,
    trust: &TrustAnchors,
) -> Result<TransportConfig, UpstreamError> {
    let server = node.server();
    let port = node.port();
    let transport = match protocol {
        ProtocolProfile::Ss(options) => {
            let name = options.cipher.as_str();
            if !is_supported_ss_cipher(name) {
                return Err(UpstreamError::Unsupported("SHADOWSOCKS_CIPHER_UNSUPPORTED"));
            }
            let config =
                ShadowsocksConfig::new(name, options.password.expose_secret()).map_err(tls_fail)?;
            TransportConfig::new(
                server,
                port,
                OutboundProtocol::Shadowsocks {
                    config,
                    target: target.clone(),
                },
            )
            .map_err(tls_fail)?
        }
        ProtocolProfile::Trojan(options) => {
            if !options.tls.enabled {
                return Err(UpstreamError::Unsupported("TROJAN_REQUIRES_TLS"));
            }
            if options.grpc.is_some() {
                return Err(UpstreamError::Unsupported("TROJAN_TRANSPORT_UNSUPPORTED"));
            }
            let websocket = match (options.transport, options.ws.as_ref()) {
                (CoreTransport::Tcp, None) => None,
                (CoreTransport::Ws, Some(ws)) => Some(ws),
                _ => return Err(UpstreamError::Unsupported("TROJAN_TRANSPORT_UNSUPPORTED")),
            };
            let config = TrojanConfig::new(options.password.expose_secret()).map_err(tls_fail)?;
            let base = TransportConfig::new(
                server,
                port,
                OutboundProtocol::Trojan {
                    config,
                    target: target.clone(),
                },
            )
            .map_err(tls_fail)?;
            let tls = strict_tls(server, &options.tls, trust)?;
            let mut transport = base.with_tls(tls).map_err(tls_fail)?;
            if let Some(ws) = websocket {
                let ws_config = websocket_config(server, port, &ws.path, &ws.headers)?;
                transport = transport.with_websocket(ws_config).map_err(tls_fail)?;
            }
            transport
        }
        ProtocolProfile::Vless(options) => {
            if options.flow != VlessFlow::None {
                return Err(UpstreamError::Unsupported("VLESS_FLOW_UNSUPPORTED"));
            }
            if options.grpc.is_some() || options.h2.is_some() {
                return Err(UpstreamError::Unsupported("VLESS_TRANSPORT_UNSUPPORTED"));
            }
            if !matches!(options.transport, CoreTransport::Tcp | CoreTransport::Ws) {
                return Err(UpstreamError::Unsupported("VLESS_TRANSPORT_UNSUPPORTED"));
            }
            if !options.tls.enabled && (options.tls.sni.is_some() || !options.tls.alpn.is_empty()) {
                return Err(UpstreamError::Unsupported("VLESS_TLS_OPTIONS_WITHOUT_TLS"));
            }
            let config = VlessConfig::new(options.uuid.expose_secret()).map_err(tls_fail)?;
            let base = TransportConfig::new(
                server,
                port,
                OutboundProtocol::Vless {
                    config,
                    target: target.clone(),
                },
            )
            .map_err(tls_fail)?;
            let mut transport = if options.tls.enabled {
                let tls = strict_tls(server, &options.tls, trust)?;
                base.with_tls(tls).map_err(tls_fail)?
            } else {
                base.without_tls().map_err(tls_fail)?
            };
            if options.transport == CoreTransport::Ws {
                let ws = options
                    .ws
                    .as_ref()
                    .ok_or(UpstreamError::Unsupported("VLESS_WS_OPTIONS_REQUIRED"))?;
                let ws_config = websocket_config(server, port, &ws.path, &ws.headers)?;
                transport = transport.with_websocket(ws_config).map_err(tls_fail)?;
            } else if options.ws.is_some() {
                return Err(UpstreamError::Unsupported("VLESS_TRANSPORT_UNSUPPORTED"));
            }
            transport
        }
        _ => return Err(UpstreamError::Unsupported("PROTOCOL_TRANSPORT_UNSUPPORTED")),
    };
    Ok(transport)
}

/// Validate all node-side configuration and transport compatibility without
/// opening a socket. Used before selection publication and before dialing.
pub(crate) fn preflight_named(node: &ProxyNode, trust: &TrustAnchors) -> Result<(), UpstreamError> {
    let server = node.server();
    let port = node.port();
    if server.is_empty() || port == 0 {
        return Err(UpstreamError::Failed("UPSTREAM_INVALID_CONFIG"));
    }
    match node.protocol() {
        ProtocolProfile::Http(options) => {
            basic_authorization(
                options.username.as_ref().map(|v| v.expose_secret()),
                options.password.as_ref().map(|v| v.expose_secret()),
            )?;
            if options.tls.enabled {
                strict_tls(server, &options.tls, trust)?;
            } else if options.tls.sni.is_some() || !options.tls.alpn.is_empty() {
                return Err(UpstreamError::Unsupported("HTTP_TLS_OPTIONS_WITHOUT_TLS"));
            }
            Ok(())
        }
        ProtocolProfile::Socks5(options) => {
            credential_pair(
                options.username.as_ref().map(|v| v.expose_secret()),
                options.password.as_ref().map(|v| v.expose_secret()),
            )?;
            if options.tls.enabled {
                strict_tls(server, &options.tls, trust)?;
            } else if options.tls.sni.is_some() || !options.tls.alpn.is_empty() {
                return Err(UpstreamError::Unsupported("SOCKS5_TLS_OPTIONS_WITHOUT_TLS"));
            }
            Ok(())
        }
        protocol @ (ProtocolProfile::Ss(_)
        | ProtocolProfile::Trojan(_)
        | ProtocolProfile::Vless(_)) => {
            let target = TargetAddr::from_host("127.0.0.1", 1)
                .map_err(|_| UpstreamError::Failed("UPSTREAM_INVALID_TARGET"))?;
            build_transport(node, protocol, &target, trust).map(|_| ())
        }
        _ => Err(UpstreamError::Unsupported("PROTOCOL_TRANSPORT_UNSUPPORTED")),
    }
}

/// Dial and handshake one configured node toward the original requested
/// destination. All validation happens before opening any socket.
pub(crate) async fn open_named<M: UpstreamMeter>(
    node: &ProxyNode,
    target_host: &str,
    target_port: u16,
    trust: &TrustAnchors,
    guard: &mut M,
    policy: &yone_transport::EgressPolicy,
) -> Result<NamedTunnel, UpstreamError> {
    open_named_with_origin(node, target_host, target_port, trust, guard, policy, false).await
}

/// Health probes use the same protected named path but report the distinct
/// approval purpose `HealthProbe` to the instance host.
pub(crate) async fn open_named_probe<M: UpstreamMeter>(
    node: &ProxyNode,
    target_host: &str,
    target_port: u16,
    trust: &TrustAnchors,
    guard: &mut M,
    policy: &yone_transport::EgressPolicy,
) -> Result<NamedTunnel, UpstreamError> {
    open_named_with_origin(node, target_host, target_port, trust, guard, policy, true).await
}

async fn open_named_with_origin<M: UpstreamMeter>(
    node: &ProxyNode,
    target_host: &str,
    target_port: u16,
    trust: &TrustAnchors,
    guard: &mut M,
    policy: &yone_transport::EgressPolicy,
    health_probe: bool,
) -> Result<NamedTunnel, UpstreamError> {
    preflight_named(node, trust)?;
    let target = TargetAddr::from_host(target_host, target_port)
        .map_err(|_| UpstreamError::Failed("UPSTREAM_INVALID_TARGET"))?;
    let server = node.server();
    let port = node.port();
    if port == 0 || server.is_empty() {
        return Err(UpstreamError::Failed("UPSTREAM_INVALID_CONFIG"));
    }
    match node.protocol() {
        ProtocolProfile::Http(options) => {
            let auth = basic_authorization(
                options.username.as_ref().map(|v| v.expose_secret()),
                options.password.as_ref().map(|v| v.expose_secret()),
            )?;
            let tls = if options.tls.enabled {
                Some(strict_tls(server, &options.tls, trust)?)
            } else {
                if options.tls.sni.is_some() || !options.tls.alpn.is_empty() {
                    return Err(UpstreamError::Unsupported("HTTP_TLS_OPTIONS_WITHOUT_TLS"));
                }
                None
            };
            open_http(
                server,
                port,
                tls,
                auth,
                &target,
                guard,
                policy,
                health_probe,
            )
            .await
        }
        ProtocolProfile::Socks5(options) => {
            let creds = credential_pair(
                options.username.as_ref().map(|v| v.expose_secret()),
                options.password.as_ref().map(|v| v.expose_secret()),
            )?;
            let tls = if options.tls.enabled {
                Some(strict_tls(server, &options.tls, trust)?)
            } else {
                if options.tls.sni.is_some() || !options.tls.alpn.is_empty() {
                    return Err(UpstreamError::Unsupported("SOCKS5_TLS_OPTIONS_WITHOUT_TLS"));
                }
                None
            };
            open_socks5(
                server,
                port,
                tls,
                creds,
                &target,
                guard,
                policy,
                health_probe,
            )
            .await
        }
        protocol @ (ProtocolProfile::Ss(_)
        | ProtocolProfile::Trojan(_)
        | ProtocolProfile::Vless(_)) => {
            let transport = build_transport(node, protocol, &target, trust)?;
            #[cfg(feature = "controlled-egress")]
            let connected = if health_probe {
                transport
                    .connect_with_policy_purpose(
                        policy,
                        Some(yone_transport::controlled_egress::EgressPurpose::HealthProbe),
                        &[],
                    )
                    .await
            } else {
                transport.connect_with_policy(policy).await
            };
            #[cfg(not(feature = "controlled-egress"))]
            let connected = {
                let _ = (policy, health_probe);
                transport.connect().await
            };
            let stream = connected.map_err(map_transport_connect)?;
            Ok(NamedTunnel {
                stream,
                prefetched: Vec::new(),
            })
        }
        _ => Err(UpstreamError::Unsupported("PROTOCOL_TRANSPORT_UNSUPPORTED")),
    }
}
