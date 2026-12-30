//! RFC 6455 client WebSocket byte stream (plain `ws` or wrapped over TLS for `wss`).
//!
//! [`WebSocketStream`] exposes a single binary byte stream: application bytes
//! written through `AsyncWrite` are sent as masked binary data frames; incoming
//! text and binary messages (including continuation frames) are delivered as
//! bytes through `AsyncRead`. Ping, Pong and Close control frames are handled
//! automatically. No extensions or subprotocols are negotiated.

use std::fmt;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use ring::rand::SystemRandom;
use sha1::{Digest, Sha1};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;

use crate::address::{validate_authority, TargetAddr};
use crate::error::{Result, TransportError, WebSocketError};
use crate::stream::{box_stream, BoxStream};
use crate::tls::{TlsClient, TlsClientBuilder};

const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

/// Default maximum incoming frame payload (16 MiB).
pub const DEFAULT_MAX_FRAME_SIZE: usize = 16 * 1024 * 1024;
/// Default maximum incoming (possibly fragmented) message size (64 MiB).
pub const DEFAULT_MAX_MESSAGE_SIZE: usize = 64 * 1024 * 1024;
/// Default maximum HTTP handshake response header size (16 KiB).
pub const DEFAULT_MAX_HANDSHAKE_SIZE: usize = 16 * 1024;

const MAX_FRAME_SIZE_LIMIT: usize = 256 * 1024 * 1024;
const MAX_MESSAGE_SIZE_LIMIT: usize = 1024 * 1024 * 1024;
const MAX_HANDSHAKE_SIZE_LIMIT: usize = 1024 * 1024;
const MAX_PATH_LEN: usize = 8192;
const MAX_CUSTOM_HEADERS: usize = 16;
const MAX_CUSTOM_HEADER_NAME_BYTES: usize = 64;
const MAX_CUSTOM_HEADER_VALUE_BYTES: usize = 256;
const RESERVED_CUSTOM_HEADER_NAMES: [&str; 10] = [
    "host",
    "upgrade",
    "connection",
    "content-length",
    "transfer-encoding",
    "proxy-authorization",
    "proxy-connection",
    "keep-alive",
    "te",
    "trailer",
];
/// Application bytes accepted per `poll_write` (one complete masked binary frame).
const WRITE_CHUNK_SIZE: usize = 16 * 1024;
const IO_BUFFER_SIZE: usize = 8 * 1024;
/// Maximum underlying reads performed by one `poll_read` that yielded no
/// application bytes. Exceeding it cooperatively yields to the executor so a
/// peer streaming only control frames cannot starve other tasks.
const MAX_CONTROL_ONLY_READS_PER_POLL: usize = 8;

/// Validated WebSocket client configuration (request target, Host authority and
/// resource limits).
///
/// Construct with [`WebSocketConfig::new`] or [`WebSocketConfig::for_host`];
/// the fields are private so invalid paths/Host values cannot be injected later.
#[derive(Clone, PartialEq, Eq)]
pub struct WebSocketConfig {
    path: String,
    host_header: String,
    headers: Vec<(String, String)>,
    max_frame_size: usize,
    max_message_size: usize,
    max_handshake_size: usize,
}

impl fmt::Debug for WebSocketConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Custom header values can carry credentials. Keep their names
        // observable for diagnostics without rendering any value bytes.
        f.debug_struct("WebSocketConfig")
            .field("path", &self.path)
            .field("host_header", &self.host_header)
            .field(
                "custom_header_names",
                &self
                    .headers
                    .iter()
                    .map(|(name, _)| name)
                    .collect::<Vec<_>>(),
            )
            .field("custom_header_values", &"<redacted>")
            .field("max_frame_size", &self.max_frame_size)
            .field("max_message_size", &self.max_message_size)
            .field("max_handshake_size", &self.max_handshake_size)
            .finish()
    }
}

impl WebSocketConfig {
    /// Create a configuration from a request path (origin-form, starting with
    /// `/`, optionally including a `?query`) and an ASCII `host[:port]` Host
    /// header authority.
    ///
    /// Path and Host are strictly validated against CRLF/control characters,
    /// whitespace, fragments, backslashes, non-ASCII bytes and encoded NUL/CR/LF.
    pub fn new(path: impl AsRef<str>, host_header: impl AsRef<str>) -> Result<Self> {
        let path = path.as_ref();
        let host_header = host_header.as_ref();
        validate_request_path(path)?;
        if !validate_authority(host_header) {
            return Err(WebSocketError::InvalidHostHeader.into());
        }
        Ok(Self {
            path: path.to_owned(),
            host_header: host_header.to_owned(),
            headers: Vec::new(),
            max_frame_size: DEFAULT_MAX_FRAME_SIZE,
            max_message_size: DEFAULT_MAX_MESSAGE_SIZE,
            max_handshake_size: DEFAULT_MAX_HANDSHAKE_SIZE,
        })
    }

    /// Create a configuration whose Host header is derived from `host` and
    /// `port` (`host:port` for DNS/IPv4, `[ipv6]:port` for IPv6).
    pub fn for_host(path: impl AsRef<str>, host: &str, port: u16) -> Result<Self> {
        let target =
            TargetAddr::from_host(host, port).map_err(|_| WebSocketError::InvalidHostHeader)?;
        let host_header = match target.ip_addr() {
            Some(std::net::IpAddr::V6(v6)) => format!("[{v6}]:{port}"),
            _ => format!("{}:{port}", target.host()),
        };
        Self::new(path, host_header)
    }

    /// Request path including optional query.
    pub fn path(&self) -> &str {
        &self.path
    }

    /// Host header authority exactly as supplied for [`WebSocketConfig::new`]
    /// (or the derived canonical authority from [`WebSocketConfig::for_host`]).
    pub fn host_header(&self) -> &str {
        &self.host_header
    }

    /// Replace the optional custom headers sent after the fixed RFC 6455
    /// opening handshake headers.
    ///
    /// At most 16 entries are accepted. Names are 1..=64 ASCII alphanumeric
    /// or `-` bytes and must be unique ignoring ASCII case. Values are
    /// 0..=256 bytes with no ASCII control bytes or DEL; bytes >= 0x80 are
    /// passed through unchanged. The fixed handshake headers, the
    /// `Sec-WebSocket-` namespace and hop-by-hop/proxy management names are
    /// reserved and rejected. Each `name: value` pair is appended in iteration
    /// order after `Sec-WebSocket-Version: 13`. Header values can contain
    /// secrets, so `Debug` redacts them and validation errors never echo input.
    /// Calling this again replaces, rather than extends, the previous set.
    pub fn with_headers<I, K, V>(mut self, headers: I) -> Result<Self>
    where
        I: IntoIterator<Item = (K, V)>,
        K: AsRef<str>,
        V: AsRef<str>,
    {
        let headers: Vec<(String, String)> = headers
            .into_iter()
            .map(|(name, value)| (name.as_ref().to_owned(), value.as_ref().to_owned()))
            .collect();
        validate_custom_headers(&headers)?;
        self.headers = headers;
        Ok(self)
    }

    /// Maximum incoming frame payload size in bytes.
    pub fn max_frame_size(&self) -> usize {
        self.max_frame_size
    }

    /// Maximum incoming message size in bytes across fragments.
    pub fn max_message_size(&self) -> usize {
        self.max_message_size
    }

    /// Maximum HTTP response header bytes, including the terminating CRLFCRLF.
    pub fn max_handshake_size(&self) -> usize {
        self.max_handshake_size
    }

    /// Set the maximum incoming frame payload size (1 byte..=256 MiB).
    pub fn with_max_frame_size(mut self, bytes: usize) -> Result<Self> {
        self.max_frame_size = bytes;
        self.validate_limits()?;
        Ok(self)
    }

    /// Set the maximum incoming message size across fragments (must be at least
    /// the maximum frame size; at most 1 GiB).
    pub fn with_max_message_size(mut self, bytes: usize) -> Result<Self> {
        self.max_message_size = bytes;
        self.validate_limits()?;
        Ok(self)
    }

    /// Set the maximum HTTP handshake response header size (4 bytes..=1 MiB).
    pub fn with_max_handshake_size(mut self, bytes: usize) -> Result<Self> {
        self.max_handshake_size = bytes;
        self.validate_limits()?;
        Ok(self)
    }

    fn validate_limits(&self) -> Result<()> {
        let valid = self.max_frame_size > 0
            && self.max_frame_size <= MAX_FRAME_SIZE_LIMIT
            && self.max_message_size >= self.max_frame_size
            && self.max_message_size <= MAX_MESSAGE_SIZE_LIMIT
            && self.max_handshake_size >= 4
            && self.max_handshake_size <= MAX_HANDSHAKE_SIZE_LIMIT;
        if valid {
            Ok(())
        } else {
            Err(WebSocketError::InvalidLimits.into())
        }
    }
}

/// Strict validation for a WebSocket request-target in origin-form.
///
/// Rules: non-empty, at most 8192 bytes, starts with `/`, not `//`; printable
/// ASCII only (0x21..=0x7E); rejects `#`, `\`, whitespace and controls; rejects
/// percent-encoded NUL/CR/LF (`%00`, `%0d`, `%0a`, case-insensitive). Queries
/// after `?` are allowed but subject to the same character restrictions.
fn validate_request_path(path: &str) -> std::result::Result<(), WebSocketError> {
    if path.is_empty()
        || path.len() > MAX_PATH_LEN
        || !path.starts_with('/')
        || path.starts_with("//")
    {
        return Err(WebSocketError::InvalidPath);
    }
    let bytes = path.as_bytes();
    for &b in bytes {
        if !(0x21..=0x7E).contains(&b) || b == b'#' || b == b'\\' {
            return Err(WebSocketError::InvalidPath);
        }
    }
    let lower = path.to_ascii_lowercase();
    if lower.contains("%00") || lower.contains("%0d") || lower.contains("%0a") {
        return Err(WebSocketError::InvalidPath);
    }
    Ok(())
}

fn validate_custom_headers(
    headers: &[(String, String)],
) -> std::result::Result<(), WebSocketError> {
    if headers.len() > MAX_CUSTOM_HEADERS {
        return Err(WebSocketError::InvalidCustomHeaders);
    }
    let mut seen: Vec<&str> = Vec::with_capacity(headers.len());
    for (name, value) in headers {
        let valid_name = !name.is_empty()
            && name.len() <= MAX_CUSTOM_HEADER_NAME_BYTES
            && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-');
        let lower = name.to_ascii_lowercase();
        let reserved = lower.starts_with("sec-websocket-")
            || RESERVED_CUSTOM_HEADER_NAMES.contains(&lower.as_str());
        if !valid_name || reserved || seen.iter().any(|prev| prev.eq_ignore_ascii_case(name)) {
            return Err(WebSocketError::InvalidCustomHeaders);
        }
        if value.len() > MAX_CUSTOM_HEADER_VALUE_BYTES
            || !value.bytes().all(|b| b >= 0x20 && b != 0x7f)
        {
            return Err(WebSocketError::InvalidCustomHeaders);
        }
        seen.push(name);
    }
    Ok(())
}

/// Compute the RFC 6455 `Sec-WebSocket-Accept` value for a key.
pub fn websocket_accept(key: &str) -> String {
    let mut hasher = Sha1::new();
    hasher.update(key.as_bytes());
    hasher.update(WS_GUID.as_bytes());
    BASE64.encode(hasher.finalize())
}

fn generate_client_key() -> std::result::Result<String, WebSocketError> {
    let mut bytes = [0u8; 16];
    let rng = SystemRandom::new();
    ring::rand::SecureRandom::fill(&rng, &mut bytes).map_err(|_| WebSocketError::RngFailed)?;
    Ok(BASE64.encode(bytes))
}

/// Validate a complete HTTP handshake response header (including CRLFCRLF).
fn validate_handshake_response(
    raw: &[u8],
    sent_key: &str,
) -> std::result::Result<(), WebSocketError> {
    if !raw.ends_with(b"\r\n\r\n") || !raw.is_ascii() {
        return Err(WebSocketError::HandshakeMalformed);
    }
    let text = std::str::from_utf8(raw).map_err(|_| WebSocketError::HandshakeMalformed)?;
    let header_text = &text[..text.len() - 4];
    let mut lines = header_text.split("\r\n");
    let status_line = lines.next().ok_or(WebSocketError::HandshakeMalformed)?;
    let mut status_parts = status_line.splitn(3, ' ');
    if status_parts.next() != Some("HTTP/1.1") {
        return Err(WebSocketError::HandshakeMalformed);
    }
    let code = status_parts
        .next()
        .ok_or(WebSocketError::HandshakeMalformed)?;
    if code.len() != 3 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return Err(WebSocketError::HandshakeMalformed);
    }
    if code != "101" {
        return Err(WebSocketError::HandshakeRejected);
    }
    let reason = status_parts.next().unwrap_or("");
    if !reason
        .bytes()
        .all(|b| b == b'\t' || (0x20..=0x7E).contains(&b))
    {
        return Err(WebSocketError::HandshakeMalformed);
    }

    let mut upgrade_ok = false;
    let mut connection_upgrade = false;
    let mut accept: Option<&str> = None;
    for line in lines {
        if line.is_empty() || line.starts_with(' ') || line.starts_with('\t') {
            return Err(WebSocketError::HandshakeMalformed);
        }
        let (name, value) = line
            .split_once(':')
            .ok_or(WebSocketError::HandshakeMalformed)?;
        if name.is_empty() || !name.bytes().all(is_http_token_char) {
            return Err(WebSocketError::HandshakeMalformed);
        }
        let value = value.trim_matches(|c| c == ' ' || c == '\t');
        if !value
            .bytes()
            .all(|b| b == b'\t' || (0x20..=0x7E).contains(&b))
        {
            return Err(WebSocketError::HandshakeMalformed);
        }
        if name.eq_ignore_ascii_case("upgrade") {
            if upgrade_ok || !value.eq_ignore_ascii_case("websocket") {
                return Err(WebSocketError::HandshakeInvalidUpgrade);
            }
            upgrade_ok = true;
        } else if name.eq_ignore_ascii_case("connection") {
            if connection_upgrade {
                return Err(WebSocketError::HandshakeInvalidConnection);
            }
            let mut found = false;
            for token in value.split(',') {
                let token = token.trim_matches(|c| c == ' ' || c == '\t');
                if token.is_empty() {
                    return Err(WebSocketError::HandshakeInvalidConnection);
                }
                if token.eq_ignore_ascii_case("upgrade") {
                    found = true;
                }
            }
            if !found {
                return Err(WebSocketError::HandshakeInvalidConnection);
            }
            connection_upgrade = true;
        } else if name.eq_ignore_ascii_case("sec-websocket-accept") {
            if accept.is_some() {
                return Err(WebSocketError::HandshakeInvalidAccept);
            }
            accept = Some(value);
        } else if name.eq_ignore_ascii_case("sec-websocket-extensions") {
            return Err(WebSocketError::HandshakeUnsupportedExtension);
        } else if name.eq_ignore_ascii_case("sec-websocket-protocol") {
            return Err(WebSocketError::HandshakeUnsupportedSubprotocol);
        }
    }
    if !upgrade_ok {
        return Err(WebSocketError::HandshakeInvalidUpgrade);
    }
    if !connection_upgrade {
        return Err(WebSocketError::HandshakeInvalidConnection);
    }
    let accept = accept.ok_or(WebSocketError::HandshakeInvalidAccept)?;
    let expected = websocket_accept(sent_key);
    if !bool::from(expected.as_bytes().ct_eq(accept.as_bytes())) {
        return Err(WebSocketError::HandshakeInvalidAccept);
    }
    Ok(())
}

fn is_http_token_char(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

/// Connect to a WebSocket (or secure WebSocket) server by DNS name/IP and
/// return a boxed framed byte stream.
///
/// By default this establishes `wss` with strict TLS certificate and hostname
/// verification against the platform's WebPKI trust store. Use
/// [`WebSocketConnector::with_tls`] to replace that policy (for example with a
/// private trust anchor or ALPN list); plain `ws` requires the explicit
/// [`WebSocketConnector::without_tls`] call.
pub struct WebSocketConnector {
    host: String,
    port: u16,
    config: WebSocketConfig,
    tls: Option<TlsClient>,
}

impl fmt::Debug for WebSocketConnector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebSocketConnector")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("config", &self.config)
            .field("tls", &self.tls.is_some())
            .finish()
    }
}

impl WebSocketConnector {
    /// Build a connector for `host:port` and request `path`.
    ///
    /// The Host header is derived as `host:port` (bracketed IPv6), including
    /// the port even when it is the scheme default. Invalid host or path fails
    /// immediately. TLS is enabled by default with strict WebPKI verification
    /// for `host`. No network I/O occurs until [`WebSocketConnector::connect`].
    pub fn new(host: impl AsRef<str>, port: u16, path: impl AsRef<str>) -> Result<Self> {
        let target = TargetAddr::from_host(host.as_ref(), port)
            .map_err(|_| WebSocketError::InvalidHostHeader)?;
        let authority = match target.ip_addr() {
            Some(std::net::IpAddr::V6(v6)) => format!("[{v6}]:{port}"),
            _ => format!("{}:{port}", target.host()),
        };
        let config = WebSocketConfig::new(path.as_ref(), authority)?;
        let tls = TlsClientBuilder::new(target.host())?.build()?;
        Ok(Self {
            host: target.host().to_owned(),
            port,
            config,
            tls: Some(tls),
        })
    }

    /// Replace the WebSocket configuration (for example to change the Host
    /// header or limits) while keeping the TCP destination and TLS choice.
    pub fn with_config(mut self, config: WebSocketConfig) -> Self {
        self.config = config;
        self
    }

    /// Enable TLS using a caller-built strict [`TlsClient`]. For `wss`, the
    /// caller is responsible for creating the client for the correct server
    /// name; the connection fails closed if validation fails.
    pub fn with_tls(mut self, tls: TlsClient) -> Self {
        self.tls = Some(tls);
        self
    }

    /// Explicitly connect without TLS (plain `ws`).
    pub fn without_tls(mut self) -> Self {
        self.tls = None;
        self
    }

    /// TCP destination host (canonical).
    pub fn host(&self) -> &str {
        &self.host
    }

    /// TCP destination port.
    pub fn port(&self) -> u16 {
        self.port
    }

    /// Whether this connector will establish TLS (`wss`) before WebSocket.
    pub fn has_tls(&self) -> bool {
        self.tls.is_some()
    }

    /// Effective WebSocket handshake/limit configuration.
    pub fn config(&self) -> &WebSocketConfig {
        &self.config
    }

    async fn establish<S>(&self, tcp: S) -> Result<BoxStream>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        match &self.tls {
            Some(tls) => {
                let tls_stream = tls.connect(tcp).await?;
                let ws = WebSocketStream::handshake(tls_stream, &self.config).await?;
                Ok(box_stream(ws))
            }
            None => {
                let ws = WebSocketStream::handshake(tcp, &self.config).await?;
                Ok(box_stream(ws))
            }
        }
    }

    /// Connect, optionally perform strict TLS, perform the WebSocket handshake
    /// and return a boxed stream. Ordinary entry point: always OS TCP dial.
    pub async fn connect(&self) -> Result<BoxStream> {
        let tcp = TcpStream::connect((self.host.as_str(), self.port)).await?;
        self.establish(tcp).await
    }

    /// Explicit-policy WebSocket connect.
    #[cfg(feature = "controlled-egress")]
    pub async fn connect_with_policy(
        &self,
        policy: &crate::egress::EgressPolicy,
    ) -> Result<BoxStream> {
        self.connect_with_policy_purpose(policy, None).await
    }

    /// Explicit-policy WebSocket connect with optional purpose override.
    #[cfg(feature = "controlled-egress")]
    pub async fn connect_with_policy_purpose(
        &self,
        policy: &crate::egress::EgressPolicy,
        purpose: Option<crate::controlled_egress::EgressPurpose>,
    ) -> Result<BoxStream> {
        match policy {
            crate::egress::EgressPolicy::Ordinary => self.connect().await,
            crate::egress::EgressPolicy::Controlled(context) => {
                let purpose = purpose.unwrap_or(if self.tls.is_some() {
                    crate::controlled_egress::EgressPurpose::NamedTls
                } else {
                    crate::controlled_egress::EgressPurpose::WebSocket
                });
                let tcp = crate::controlled_egress::connect_tcp_host_with_context(
                    context, &self.host, self.port, purpose,
                )
                .await?;
                self.establish(tcp).await
            }
        }
    }
}

/// Masked client-to-server WebSocket byte stream wrapping `S`.
///
/// Implements `AsyncRead`/`AsyncWrite`. Read/write errors wrap a
/// [`TransportError`] retrievable via [`TransportError::code_of_io`].
pub struct WebSocketStream<S> {
    inner: S,
    max_frame_size: usize,
    max_message_size: usize,
    read_buf: Vec<u8>,
    read_pos: usize,
    frame_buf: Vec<u8>,
    frame_meta: Option<FrameMeta>,
    out_buf: Vec<u8>,
    out_pos: usize,
    write_queue: Vec<u8>,
    write_pos: usize,
    fragmented: Option<FragmentState>,
    received_close: bool,
    close_sent: bool,
    shutdown: bool,
    failed: bool,
}

#[derive(Debug, Clone, Copy)]
struct FrameMeta {
    fin: bool,
    opcode: u8,
    len: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DataKind {
    Text,
    Binary,
}

struct FragmentState {
    kind: DataKind,
    total_len: usize,
    utf8: Utf8Validator,
}

impl<S> fmt::Debug for WebSocketStream<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebSocketStream")
            .field("max_frame_size", &self.max_frame_size)
            .field("max_message_size", &self.max_message_size)
            .field("buffered_out", &self.out_buf.len())
            .field("received_close", &self.received_close)
            .field("close_sent", &self.close_sent)
            .field("failed", &self.failed)
            .finish_non_exhaustive()
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> WebSocketStream<S> {
    /// Perform the RFC 6455 client opening handshake over `stream` and return a
    /// framed WebSocket stream over the same transport.
    ///
    /// Sends `GET <path> HTTP/1.1` with exactly the required WebSocket headers
    /// (`Host`, `Upgrade: websocket`, `Connection: Upgrade`, random
    /// `Sec-WebSocket-Key` and `Sec-WebSocket-Version: 13`), optionally followed
    /// by the validated custom headers supplied through
    /// [`WebSocketConfig::with_headers`], then strictly
    /// validates the `101 Switching Protocols` response. Bytes received after
    /// the HTTP header are retained as the start of the frame stream.
    pub async fn handshake(mut stream: S, config: &WebSocketConfig) -> Result<Self>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        config.validate_limits()?;
        validate_request_path(&config.path)?;
        if !validate_authority(&config.host_header) {
            return Err(WebSocketError::InvalidHostHeader.into());
        }
        validate_custom_headers(&config.headers)?;
        let key = generate_client_key()?;
        let mut request = Vec::with_capacity(256);
        request.extend_from_slice(b"GET ");
        request.extend_from_slice(config.path.as_bytes());
        request.extend_from_slice(b" HTTP/1.1\r\nHost: ");
        request.extend_from_slice(config.host_header.as_bytes());
        request.extend_from_slice(
            b"\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: ",
        );
        request.extend_from_slice(key.as_bytes());
        request.extend_from_slice(b"\r\nSec-WebSocket-Version: 13\r\n");
        for (name, value) in &config.headers {
            request.extend_from_slice(name.as_bytes());
            request.extend_from_slice(b": ");
            request.extend_from_slice(value.as_bytes());
            request.extend_from_slice(b"\r\n");
        }
        request.extend_from_slice(b"\r\n");
        stream.write_all(&request).await?;
        stream.flush().await?;

        let max_header = config.max_handshake_size;
        let mut raw = Vec::new();
        let mut tmp = [0u8; 4096];
        let header_end = loop {
            if let Some(idx) = find_header_end(&raw) {
                let end = idx + 4;
                if end > max_header {
                    return Err(WebSocketError::HandshakeHeaderTooLarge.into());
                }
                break end;
            }
            if raw.len() >= max_header {
                return Err(WebSocketError::HandshakeHeaderTooLarge.into());
            }
            let n = stream.read(&mut tmp).await?;
            if n == 0 {
                return Err(WebSocketError::HandshakeTruncated.into());
            }
            raw.extend_from_slice(&tmp[..n]);
        };
        let leftover = raw.split_off(header_end);
        validate_handshake_response(&raw, &key)?;
        Ok(Self::from_inner(stream, config, leftover))
    }

    fn from_inner(inner: S, config: &WebSocketConfig, buffered: Vec<u8>) -> Self {
        Self {
            inner,
            max_frame_size: config.max_frame_size,
            max_message_size: config.max_message_size,
            read_buf: buffered,
            read_pos: 0,
            frame_buf: Vec::new(),
            frame_meta: None,
            out_buf: Vec::new(),
            out_pos: 0,
            write_queue: Vec::new(),
            write_pos: 0,
            fragmented: None,
            received_close: false,
            close_sent: false,
            shutdown: false,
            failed: false,
        }
    }

    /// Borrow the underlying transport.
    pub fn get_ref(&self) -> &S {
        &self.inner
    }

    fn copy_out(&mut self, buf: &mut ReadBuf<'_>) -> usize {
        let remaining = &self.out_buf[self.out_pos..];
        let n = remaining.len().min(buf.remaining());
        if n > 0 {
            buf.put_slice(&remaining[..n]);
            self.out_pos += n;
            if self.out_pos == self.out_buf.len() {
                self.out_buf.clear();
                self.out_pos = 0;
            }
        }
        n
    }

    fn push_out(&mut self, payload: &[u8]) {
        if payload.is_empty() {
            return;
        }
        if self.out_pos == self.out_buf.len() {
            self.out_buf.clear();
            self.out_pos = 0;
        }
        self.out_buf.extend_from_slice(payload);
    }

    fn fill_read(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<usize>> {
        if self.read_pos == self.read_buf.len() {
            self.read_buf.clear();
            self.read_pos = 0;
        } else if self.read_pos >= IO_BUFFER_SIZE {
            self.read_buf.drain(..self.read_pos);
            self.read_pos = 0;
        }
        let mut tmp = [0u8; IO_BUFFER_SIZE];
        let mut rb = ReadBuf::new(&mut tmp);
        match Pin::new(&mut self.inner).poll_read(cx, &mut rb) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
            Poll::Ready(Ok(())) => {
                let n = rb.filled().len();
                if n > 0 {
                    self.read_buf.extend_from_slice(rb.filled());
                }
                Poll::Ready(Ok(n))
            }
        }
    }

    fn queued_len(&self) -> usize {
        self.write_queue.len() - self.write_pos
    }

    fn enqueue_wire(&mut self, bytes: &[u8]) {
        if self.write_pos == self.write_queue.len() {
            self.write_queue.clear();
            self.write_pos = 0;
        } else if self.write_pos >= 64 * 1024 {
            self.write_queue.drain(..self.write_pos);
            self.write_pos = 0;
        }
        self.write_queue.extend_from_slice(bytes);
    }

    fn enqueue_frame(
        &mut self,
        opcode: u8,
        payload: &[u8],
    ) -> std::result::Result<(), WebSocketError> {
        let frame = encode_client_frame(opcode, payload, true)?;
        self.enqueue_wire(&frame);
        Ok(())
    }

    fn poll_write_queued(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.write_pos < self.write_queue.len() {
            match Pin::new(&mut self.inner).poll_write(cx, &self.write_queue[self.write_pos..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "websocket transport write returned zero",
                    )));
                }
                Poll::Ready(Ok(n)) => self.write_pos += n,
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
            }
        }
        self.write_queue.clear();
        self.write_pos = 0;
        Poll::Ready(Ok(()))
    }

    /// Parse as many complete frames as possible from `read_buf`, dispatching
    /// data into `out_buf` and queueing control replies.
    fn process_buffered(&mut self) -> std::result::Result<(), WebSocketError> {
        loop {
            if self.received_close || self.failed {
                return Ok(());
            }
            if let Some(meta) = self.frame_meta {
                let avail = self.read_buf.len() - self.read_pos;
                if avail == 0 {
                    return Ok(());
                }
                let need = meta.len - self.frame_buf.len();
                let take = avail.min(need);
                self.frame_buf
                    .extend_from_slice(&self.read_buf[self.read_pos..self.read_pos + take]);
                self.read_pos += take;
                if self.frame_buf.len() < meta.len {
                    return Ok(());
                }
                self.frame_meta = None;
                let mut payload = core::mem::take(&mut self.frame_buf);
                let result = self.handle_frame(meta, &payload);
                payload.clear();
                self.frame_buf = payload;
                result?;
                continue;
            }
            let avail = self.read_buf.len() - self.read_pos;
            if avail < 2 {
                return Ok(());
            }
            let b0 = self.read_buf[self.read_pos];
            let b1 = self.read_buf[self.read_pos + 1];
            let fin = b0 & 0x80 != 0;
            let opcode = b0 & 0x0F;
            if b0 & 0x70 != 0 {
                return Err(WebSocketError::ReservedBits);
            }
            if !matches!(opcode, 0x0 | 0x1 | 0x2 | 0x8 | 0x9 | 0xA) {
                return Err(WebSocketError::InvalidOpcode);
            }
            // RFC 6455 section 5.1: a server MUST NOT mask frames sent to a client.
            if b1 & 0x80 != 0 {
                return Err(WebSocketError::MaskedServerFrame);
            }
            let is_control = opcode & 0x08 != 0;
            if is_control && !fin {
                return Err(WebSocketError::FragmentedControlFrame);
            }
            let len_code = b1 & 0x7F;
            let (header_len, payload_len_u64) = match len_code {
                0..=125 => (2usize, len_code as u64),
                126 => {
                    if avail < 4 {
                        return Ok(());
                    }
                    let raw = u16::from_be_bytes([
                        self.read_buf[self.read_pos + 2],
                        self.read_buf[self.read_pos + 3],
                    ]);
                    if raw < 126 {
                        return Err(WebSocketError::NonCanonicalLength);
                    }
                    (4usize, raw as u64)
                }
                127 => {
                    if avail < 10 {
                        return Ok(());
                    }
                    let mut raw = [0u8; 8];
                    raw.copy_from_slice(&self.read_buf[self.read_pos + 2..self.read_pos + 10]);
                    let raw = u64::from_be_bytes(raw);
                    if raw & (1u64 << 63) != 0 {
                        return Err(WebSocketError::InvalidLength);
                    }
                    if raw <= 0xFFFF {
                        return Err(WebSocketError::NonCanonicalLength);
                    }
                    (10usize, raw)
                }
                _ => unreachable!(),
            };
            let payload_len =
                usize::try_from(payload_len_u64).map_err(|_| WebSocketError::FrameTooLarge)?;
            if is_control && payload_len > 125 {
                return Err(WebSocketError::FragmentedControlFrame);
            }
            if payload_len > self.max_frame_size {
                return Err(WebSocketError::FrameTooLarge);
            }
            self.read_pos += header_len;
            let meta = FrameMeta {
                fin,
                opcode,
                len: payload_len,
            };
            if payload_len == 0 {
                self.handle_frame(meta, &[])?;
                continue;
            }
            self.frame_buf.clear();
            // The declared length is untrusted until its bytes arrive. Never
            // reserve it up front: frame_buf grows only from bytes actually
            // received (already bounded by max_frame_size).
            self.frame_meta = Some(meta);
        }
    }

    fn handle_frame(
        &mut self,
        meta: FrameMeta,
        payload: &[u8],
    ) -> std::result::Result<(), WebSocketError> {
        match meta.opcode {
            0x0 => self.handle_continuation(meta.fin, payload),
            0x1 => self.handle_new_data(meta.fin, DataKind::Text, payload),
            0x2 => self.handle_new_data(meta.fin, DataKind::Binary, payload),
            0x8 => {
                let reply = parse_close_payload(payload)?;
                self.received_close = true;
                if !self.close_sent {
                    self.close_sent = true;
                    self.enqueue_frame(0x8, &reply)?;
                }
                Ok(())
            }
            0x9 => {
                // Auto-pong; do not send anything after close has started.
                if !self.close_sent && !self.received_close {
                    self.enqueue_frame(0xA, payload)?;
                }
                Ok(())
            }
            0xA => Ok(()),
            _ => Err(WebSocketError::InvalidOpcode),
        }
    }

    fn handle_new_data(
        &mut self,
        fin: bool,
        kind: DataKind,
        payload: &[u8],
    ) -> std::result::Result<(), WebSocketError> {
        if self.fragmented.is_some() {
            return Err(WebSocketError::ExpectedContinuation);
        }
        if payload.len() > self.max_message_size {
            return Err(WebSocketError::MessageTooLarge);
        }
        if kind == DataKind::Text {
            let mut validator = Utf8Validator::new();
            validator
                .feed(payload, fin)
                .map_err(|_| WebSocketError::InvalidText)?;
            if !fin {
                self.fragmented = Some(FragmentState {
                    kind,
                    total_len: payload.len(),
                    utf8: validator,
                });
            }
        } else if !fin {
            self.fragmented = Some(FragmentState {
                kind,
                total_len: payload.len(),
                utf8: Utf8Validator::new(),
            });
        }
        self.push_out(payload);
        Ok(())
    }

    fn handle_continuation(
        &mut self,
        fin: bool,
        payload: &[u8],
    ) -> std::result::Result<(), WebSocketError> {
        let Some(fragment) = self.fragmented.as_mut() else {
            return Err(WebSocketError::UnexpectedContinuation);
        };
        let total = fragment
            .total_len
            .checked_add(payload.len())
            .ok_or(WebSocketError::MessageTooLarge)?;
        if total > self.max_message_size {
            return Err(WebSocketError::MessageTooLarge);
        }
        if fragment.kind == DataKind::Text {
            fragment
                .utf8
                .feed(payload, fin)
                .map_err(|_| WebSocketError::InvalidText)?;
        }
        fragment.total_len = total;
        self.push_out(payload);
        if fin {
            self.fragmented = None;
        }
        Ok(())
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for WebSocketStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let mut reads_without_data = 0usize;
        loop {
            if this.failed {
                return Poll::Ready(Err(closed_io()));
            }
            if this.copy_out(buf) > 0 {
                return Poll::Ready(Ok(()));
            }
            if this.received_close {
                if this.queued_len() > 0 {
                    match this.poll_write_queued(cx) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                        Poll::Ready(Ok(())) => {}
                    }
                }
                return Poll::Ready(Ok(()));
            }
            if let Err(err) = this.process_buffered() {
                this.failed = true;
                return Poll::Ready(Err(TransportError::from(err).into_io()));
            }
            // Opportunistically send queued pong/close replies. A pending write
            // only registers the write waker; reading may still proceed.
            let mut control_write_pending = false;
            if this.queued_len() > 0 {
                match this.poll_write_queued(cx) {
                    Poll::Pending => control_write_pending = true,
                    Poll::Ready(Err(err)) => {
                        this.failed = true;
                        return Poll::Ready(Err(err));
                    }
                    Poll::Ready(Ok(())) => {}
                }
            }
            if this.copy_out(buf) > 0 {
                return Poll::Ready(Ok(()));
            }
            if control_write_pending {
                // Writes registered the task waker. Stop ingesting more
                // control frames until queued replies drain, bounding memory.
                return Poll::Pending;
            }
            if this.received_close {
                continue;
            }
            match this.fill_read(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(0)) => {
                    this.failed = true;
                    return Poll::Ready(Err(
                        TransportError::from(WebSocketError::UnexpectedEof).into_io()
                    ));
                }
                Poll::Ready(Ok(_)) => {
                    reads_without_data += 1;
                    if reads_without_data >= MAX_CONTROL_ONLY_READS_PER_POLL {
                        cx.waker().wake_by_ref();
                        return Poll::Pending;
                    }
                }
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for WebSocketStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.as_mut().get_mut();
        if this.failed || this.close_sent || this.received_close || this.shutdown {
            return Poll::Ready(Err(closed_io()));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if this.queued_len() > 0 {
            match this.poll_write_queued(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(err)) => {
                    this.failed = true;
                    return Poll::Ready(Err(err));
                }
                Poll::Ready(Ok(())) => {}
            }
        }
        let n = buf.len().min(WRITE_CHUNK_SIZE);
        let frame = match encode_client_frame(0x2, &buf[..n], true) {
            Ok(frame) => frame,
            Err(err) => {
                this.failed = true;
                return Poll::Ready(Err(TransportError::from(err).into_io()));
            }
        };
        this.enqueue_wire(&frame);
        if let Poll::Ready(Err(err)) = this.poll_write_queued(cx) {
            // The underlying transport failed; the frame was not accepted.
            this.write_queue.clear();
            this.write_pos = 0;
            this.failed = true;
            return Poll::Ready(Err(err));
        }
        Poll::Ready(Ok(n))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        if this.failed {
            return Poll::Ready(Err(closed_io()));
        }
        match this.poll_write_queued(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(err)) => {
                this.failed = true;
                return Poll::Ready(Err(err));
            }
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        if this.failed {
            return Poll::Ready(Err(closed_io()));
        }
        if this.shutdown {
            return Poll::Ready(Ok(()));
        }
        if !this.close_sent {
            // Normal closure status 1000, empty reason.
            let frame = match encode_client_frame(0x8, &[0x03, 0xE8], true) {
                Ok(frame) => frame,
                Err(err) => return Poll::Ready(Err(TransportError::from(err).into_io())),
            };
            this.enqueue_wire(&frame);
            this.close_sent = true;
        }
        match this.poll_write_queued(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(err)) => {
                this.failed = true;
                return Poll::Ready(Err(err));
            }
            Poll::Ready(Ok(())) => {}
        }
        match Pin::new(&mut this.inner).poll_shutdown(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(())) => {
                this.shutdown = true;
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
        }
    }
}

fn closed_io() -> io::Error {
    TransportError::WebSocket(WebSocketError::Closed).into_io()
}

/// Encode one masked client frame with an explicit masking key.
fn encode_client_frame_with_key(
    opcode: u8,
    payload: &[u8],
    fin: bool,
    mask_key: [u8; 4],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + 8 + 4 + payload.len());
    out.push((if fin { 0x80 } else { 0 }) | (opcode & 0x0F));
    let len = payload.len();
    if len <= 125 {
        out.push(0x80 | len as u8);
    } else if len <= u16::MAX as usize {
        out.push(0x80 | 126);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        out.push(0x80 | 127);
        out.extend_from_slice(&(len as u64).to_be_bytes());
    }
    out.extend_from_slice(&mask_key);
    for (i, &byte) in payload.iter().enumerate() {
        out.push(byte ^ mask_key[i % 4]);
    }
    out
}

fn encode_client_frame(
    opcode: u8,
    payload: &[u8],
    fin: bool,
) -> std::result::Result<Vec<u8>, WebSocketError> {
    let mut mask_key = [0u8; 4];
    let rng = SystemRandom::new();
    ring::rand::SecureRandom::fill(&rng, &mut mask_key).map_err(|_| WebSocketError::RngFailed)?;
    Ok(encode_client_frame_with_key(opcode, payload, fin, mask_key))
}

fn valid_close_code(code: u16) -> bool {
    matches!(code, 1000..=1003 | 1007..=1014 | 3000..=4999)
}

fn parse_close_payload(payload: &[u8]) -> std::result::Result<Vec<u8>, WebSocketError> {
    match payload.len() {
        0 => Ok(Vec::new()),
        1 => Err(WebSocketError::InvalidClosePayload),
        _ => {
            let code = u16::from_be_bytes([payload[0], payload[1]]);
            if !valid_close_code(code) || std::str::from_utf8(&payload[2..]).is_err() {
                return Err(WebSocketError::InvalidClosePayload);
            }
            Ok(payload[..2].to_vec())
        }
    }
}

/// Incremental UTF-8 validator for text messages spanning frames.
struct Utf8Validator {
    pending: [u8; 4],
    pending_len: usize,
}

impl Utf8Validator {
    fn new() -> Self {
        Self {
            pending: [0; 4],
            pending_len: 0,
        }
    }

    fn feed(&mut self, mut bytes: &[u8], final_chunk: bool) -> std::result::Result<(), ()> {
        if self.pending_len > 0 {
            let need = match self.pending[0] {
                b if b < 0x80 => 1,
                0xC2..=0xDF => 2,
                0xE0..=0xEF => 3,
                0xF0..=0xF4 => 4,
                _ => return Err(()),
            };
            let take = (need - self.pending_len).min(bytes.len());
            self.pending[self.pending_len..self.pending_len + take].copy_from_slice(&bytes[..take]);
            self.pending_len += take;
            bytes = &bytes[take..];
            if self.pending_len < need {
                if final_chunk {
                    return Err(());
                }
                return Ok(());
            }
            if std::str::from_utf8(&self.pending[..need]).is_err() {
                return Err(());
            }
            self.pending_len = 0;
        }
        while !bytes.is_empty() {
            match std::str::from_utf8(bytes) {
                Ok(_) => bytes = &[],
                Err(err) => {
                    let valid = err.valid_up_to();
                    bytes = &bytes[valid..];
                    match err.error_len() {
                        Some(_) => return Err(()),
                        None => {
                            if final_chunk || bytes.len() > 3 {
                                return Err(());
                            }
                            self.pending[..bytes.len()].copy_from_slice(bytes);
                            self.pending_len = bytes.len();
                            return Ok(());
                        }
                    }
                }
            }
        }
        if final_chunk && self.pending_len != 0 {
            return Err(());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const RFC_KEY: &str = "dGhlIHNhbXBsZSBub25jZQ==";
    const RFC_ACCEPT: &str = "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=";

    fn response(extra: &str) -> Vec<u8> {
        format!("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {RFC_ACCEPT}\r\n{extra}\r\n").into_bytes()
    }

    #[test]
    fn accept_vector_matches_rfc6455() {
        assert_eq!(websocket_accept(RFC_KEY), RFC_ACCEPT);
    }

    #[test]
    fn handshake_response_validation() {
        assert!(validate_handshake_response(&response(""), RFC_KEY).is_ok());
        let custom = b"HTTP/1.1 101\r\nupgrade: WebSocket\r\nconnection: keep-alive, UPGRADE\r\nSEC-WEBSOCKET-ACCEPT: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\nServer: test\r\n\r\n";
        assert!(validate_handshake_response(custom, RFC_KEY).is_ok());
        assert_eq!(
            validate_handshake_response(b"HTTP/1.1 200 OK\r\n\r\n", RFC_KEY).unwrap_err(),
            WebSocketError::HandshakeRejected
        );
        assert_eq!(
            validate_handshake_response(b"HTTP/1.1 101 Switching Protocols\n\n", RFC_KEY)
                .unwrap_err(),
            WebSocketError::HandshakeMalformed
        );
        assert_eq!(
            validate_handshake_response(b"HTTP/1.0 101 Switching Protocols\r\n\r\n", RFC_KEY)
                .unwrap_err(),
            WebSocketError::HandshakeMalformed
        );
        let wrong_accept = String::from_utf8(response(""))
            .unwrap()
            .replace(RFC_ACCEPT, "AAAAAAAAAAAAAAAAAAAAAAAAAAA=");
        assert_eq!(
            validate_handshake_response(wrong_accept.as_bytes(), RFC_KEY).unwrap_err(),
            WebSocketError::HandshakeInvalidAccept
        );
        assert_eq!(
            validate_handshake_response(
                &response("Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n"),
                RFC_KEY
            )
            .unwrap_err(),
            WebSocketError::HandshakeInvalidAccept
        );
    }

    #[test]
    fn handshake_rejects_missing_or_ambiguous_headers() {
        let base = String::from_utf8(response("")).unwrap();
        let cases = [
            (
                base.replace("Upgrade: websocket\r\n", ""),
                "TRANSPORT_WS_HANDSHAKE_INVALID_UPGRADE",
            ),
            (
                base.replace("Upgrade: websocket\r\n", "Upgrade: h2c\r\n"),
                "TRANSPORT_WS_HANDSHAKE_INVALID_UPGRADE",
            ),
            (
                base.replace(
                    "Upgrade: websocket\r\n",
                    "Upgrade: websocket\r\nUpgrade: websocket\r\n",
                ),
                "TRANSPORT_WS_HANDSHAKE_INVALID_UPGRADE",
            ),
            (
                base.replace("Connection: Upgrade\r\n", ""),
                "TRANSPORT_WS_HANDSHAKE_INVALID_CONNECTION",
            ),
            (
                base.replace("Connection: Upgrade\r\n", "Connection: keep-alive\r\n"),
                "TRANSPORT_WS_HANDSHAKE_INVALID_CONNECTION",
            ),
            (
                base.replace("Connection: Upgrade\r\n", "Connection: Upgrade, \r\n"),
                "TRANSPORT_WS_HANDSHAKE_INVALID_CONNECTION",
            ),
            (
                base.replace(
                    "Connection: Upgrade\r\n",
                    "Connection: Upgrade\r\nConnection: Upgrade\r\n",
                ),
                "TRANSPORT_WS_HANDSHAKE_INVALID_CONNECTION",
            ),
            (
                String::from_utf8(response("Sec-WebSocket-Extensions: permessage-deflate\r\n"))
                    .unwrap(),
                "TRANSPORT_WS_HANDSHAKE_UNSUPPORTED_EXTENSION",
            ),
            (
                String::from_utf8(response("Sec-WebSocket-Protocol: chat\r\n")).unwrap(),
                "TRANSPORT_WS_HANDSHAKE_UNSUPPORTED_SUBPROTOCOL",
            ),
            (
                base.replace("Upgrade: websocket", "Upgrade : websocket"),
                "TRANSPORT_WS_HANDSHAKE_MALFORMED",
            ),
            (
                base.replace(
                    "Connection: Upgrade\r\n",
                    "Connection: Upgrade\r\n folded\r\n",
                ),
                "TRANSPORT_WS_HANDSHAKE_MALFORMED",
            ),
            (
                base.replace(
                    "Upgrade: websocket\r\n",
                    "Upgrade: websocket\r\nBad@Name: x\r\n",
                ),
                "TRANSPORT_WS_HANDSHAKE_MALFORMED",
            ),
        ];
        for (raw, expected) in cases {
            let err = validate_handshake_response(raw.as_bytes(), RFC_KEY).unwrap_err();
            assert_eq!(err.code(), expected, "response: {raw:?}");
        }
    }

    #[test]
    fn path_and_host_validation() {
        for good in ["/", "/chat", "/chat?room=1&x=%20", "/a-b_c~d/", "/ws?q=a/b"] {
            assert!(
                WebSocketConfig::new(good, "example.com:443").is_ok(),
                "rejected {good:?}"
            );
        }
        for bad in [
            "",
            "chat",
            "//evil",
            "/a b",
            "/a\r\nX: y",
            "/a\t",
            "/a#frag",
            "/a\\b",
            "/%0d%0aX:y",
            "/ws?x=%0A",
            "/ws?x=%00",
            "/café",
            "/\x7f",
        ] {
            assert!(
                matches!(
                    WebSocketConfig::new(bad, "example.com"),
                    Err(TransportError::WebSocket(WebSocketError::InvalidPath))
                ),
                "accepted {bad:?}"
            );
        }
        assert!(WebSocketConfig::new("/", "example.com\r\nX: y").is_err());
        assert!(WebSocketConfig::new("/", "example.com:0").is_err());
        let cfg = WebSocketConfig::for_host("/ws", "[2001:db8::1]", 443).unwrap();
        assert_eq!(cfg.host_header(), "[2001:db8::1]:443");
        let cfg = WebSocketConfig::for_host("/ws", "Example.com", 80).unwrap();
        assert_eq!(cfg.host_header(), "example.com:80");
    }

    #[test]
    fn limits_validation() {
        let base = WebSocketConfig::new("/", "example.com").unwrap();
        assert_eq!(base.max_frame_size(), DEFAULT_MAX_FRAME_SIZE);
        assert_eq!(base.max_message_size(), DEFAULT_MAX_MESSAGE_SIZE);
        assert!(base.clone().with_max_frame_size(0).is_err());
        assert!(base
            .clone()
            .with_max_frame_size(MAX_FRAME_SIZE_LIMIT + 1)
            .is_err());
        assert!(base
            .clone()
            .with_max_frame_size(16)
            .unwrap()
            .with_max_message_size(8)
            .is_err());
        let small = base
            .clone()
            .with_max_frame_size(16)
            .unwrap()
            .with_max_message_size(16)
            .unwrap();
        assert_eq!(small.max_frame_size(), 16);
        assert!(base.clone().with_max_handshake_size(3).is_err());
        assert!(base
            .clone()
            .with_max_handshake_size(MAX_HANDSHAKE_SIZE_LIMIT + 1)
            .is_err());
    }

    #[test]
    fn custom_headers_are_bounded_validated_and_redacted() {
        let base = WebSocketConfig::new("/ws", "example.com:443").unwrap();
        let default = base
            .clone()
            .with_headers(Vec::<(String, String)>::new())
            .unwrap();
        assert_eq!(default, base);
        assert_eq!(format!("{default:?}").matches("<redacted>").count(), 1);

        let long_name = format!("X-{}", "a".repeat(62));
        let long_value = "v".repeat(MAX_CUSTOM_HEADER_VALUE_BYTES);
        assert_eq!(long_name.len(), MAX_CUSTOM_HEADER_NAME_BYTES);
        let full: Vec<(String, String)> = (0..MAX_CUSTOM_HEADERS)
            .map(|i| (format!("X-H{i:02}"), long_value.clone()))
            .collect();
        let valid = base.clone().with_headers(full).unwrap();
        assert_eq!(valid.headers.len(), MAX_CUSTOM_HEADERS);
        assert!(base
            .clone()
            .with_headers([(long_name.as_str(), long_value.as_str())])
            .is_ok());
        // Non-ASCII UTF-8 bytes >= 0x80 are passed through, matching the
        // runtime header model; ASCII controls and DEL remain forbidden.
        assert!(base.clone().with_headers([("X-Unicode", "café")]).is_ok());
        assert!(base
            .clone()
            .with_headers([("X-Padded", "  padded value ")])
            .is_ok());
        assert!(base.clone().with_headers([("X-Empty", "")]).is_ok());

        let secret = "Bearer synthetic-ws-header-secret";
        let marked = base
            .clone()
            .with_headers([("Authorization", secret), ("X-Trace", "trace-marker")])
            .unwrap();
        let debug = format!("{marked:?}");
        assert!(debug.contains("Authorization") && debug.contains("X-Trace"));
        assert!(debug.contains("<redacted>") && debug.contains("custom_header_names"));
        assert!(!debug.contains(secret) && !debug.contains("trace-marker"));
        let replaced = marked.clone().with_headers([("X-New", "fresh")]).unwrap();
        assert_eq!(replaced.headers.len(), 1);
        assert_eq!(replaced.headers[0].0, "X-New");
        assert_eq!(
            replaced,
            base.clone().with_headers([("X-New", "fresh")]).unwrap()
        );

        let check_rejected = |headers: Vec<(String, String)>, label: &str| {
            let err = base.clone().with_headers(headers).unwrap_err();
            assert_eq!(err.code(), "TRANSPORT_WS_INVALID_CUSTOM_HEADERS", "{label}");
            assert!(matches!(
                err,
                TransportError::WebSocket(WebSocketError::InvalidCustomHeaders)
            ));
            assert!(
                !format!("{err:?}").contains("synthetic-secret"),
                "{label}: leaked"
            );
        };
        let pair = |name: String, value: String| vec![(name, value)];
        for name in [
            String::new(),
            "Bad Header".into(),
            "X:Bad".into(),
            "X_Bad".into(),
            "X-é".into(),
            "X-Tab\t".into(),
            format!("X-{}", "a".repeat(63)),
        ] {
            check_rejected(pair(name, "synthetic-secret".into()), "invalid name");
        }
        for value in [
            "synthetic-secret\r\nX-Injected: yes".into(),
            "synthetic-secret\n".into(),
            "synthetic-secret\tvalue".into(),
            "synthetic-secret\u{7f}".into(),
            "synthetic-secret\u{1f}".into(),
            format!(
                "synthetic-secret{}",
                "v".repeat(MAX_CUSTOM_HEADER_VALUE_BYTES)
            ),
        ] {
            check_rejected(pair("X-Value".into(), value), "invalid value");
        }
        check_rejected(
            vec![
                ("X-Duplicate".into(), "synthetic-secret".into()),
                ("x-duplicate".into(), "other".into()),
            ],
            "duplicate ignoring ASCII case",
        );
        let mut too_many: Vec<(String, String)> = (0..=MAX_CUSTOM_HEADERS)
            .map(|i| (format!("X-Many-{i}"), "synthetic-secret".into()))
            .collect();
        check_rejected(too_many.clone(), "too many");
        too_many.truncate(MAX_CUSTOM_HEADERS);
        for reserved in [
            "Host",
            "UPGRADE",
            "connection",
            "Content-Length",
            "transfer-encoding",
            "Proxy-Authorization",
            "Proxy-Connection",
            "Keep-Alive",
            "TE",
            "Trailer",
            "Sec-WebSocket-Key",
            "sec-websocket-version",
            "Sec-WebSocket-Extensions",
            "Sec-WebSocket-Protocol",
            "Sec-WebSocket-Origin",
        ] {
            check_rejected(pair(reserved.into(), "synthetic-secret".into()), reserved);
        }
    }

    #[tokio::test]
    async fn handshake_appends_validated_custom_headers_after_fixed_headers() {
        let (client, mut server) = tokio::io::duplex(4096);
        let config = WebSocketConfig::new("/ws?room=1", "example.com:80")
            .unwrap()
            .with_headers([
                ("Authorization", "Bearer synthetic-ws-secret"),
                ("X-Trace", "alpha  beta"),
                ("X-Empty", ""),
            ])
            .unwrap();
        let peer = tokio::spawn(async move {
            let mut raw = Vec::new();
            let mut buf = [0u8; 512];
            while find_header_end(&raw).is_none() {
                let n = server.read(&mut buf).await.unwrap();
                assert_ne!(n, 0, "client closed before completing request headers");
                raw.extend_from_slice(&buf[..n]);
            }
            assert_eq!(
                find_header_end(&raw).map(|idx| idx + 4),
                Some(raw.len()),
                "unexpected bytes after client request headers"
            );
            let text = std::str::from_utf8(&raw).unwrap();
            let key = text
                .split("\r\n")
                .find_map(|line| line.strip_prefix("Sec-WebSocket-Key: "))
                .expect("Sec-WebSocket-Key request header");
            let response = format!(
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {}\r\n\r\n",
                websocket_accept(key)
            );
            server.write_all(response.as_bytes()).await.unwrap();
            server.flush().await.unwrap();
            raw
        });
        let deadline = std::time::Duration::from_secs(2);
        let _stream = tokio::time::timeout(deadline, WebSocketStream::handshake(client, &config))
            .await
            .expect("client handshake timed out")
            .expect("client handshake failed");
        let raw = tokio::time::timeout(deadline, peer)
            .await
            .expect("peer timed out")
            .unwrap();
        let actual = std::str::from_utf8(&raw).unwrap();
        let prefix = concat!(
            "GET /ws?room=1 HTTP/1.1\r\n",
            "Host: example.com:80\r\n",
            "Upgrade: websocket\r\n",
            "Connection: Upgrade\r\n",
            "Sec-WebSocket-Key: "
        );
        let rest = actual.strip_prefix(prefix).expect("fixed handshake prefix");
        let (key, tail) = rest.split_once("\r\n").expect("generated key line");
        assert_eq!(key.len(), 24);
        assert_eq!(
            tail,
            concat!(
                "Sec-WebSocket-Version: 13\r\n",
                "Authorization: Bearer synthetic-ws-secret\r\n",
                "X-Trace: alpha  beta\r\n",
                "X-Empty: \r\n\r\n"
            )
        );
    }

    #[test]
    fn client_frame_masking_and_lengths() {
        let key = [0x37, 0xfa, 0x21, 0x3d];
        // RFC 6455 section 5.7 masked "Hello" example.
        let frame = encode_client_frame_with_key(0x1, b"Hello", true, key);
        assert_eq!(
            frame,
            vec![0x81, 0x85, 0x37, 0xfa, 0x21, 0x3d, 0x7f, 0x9f, 0x4d, 0x51, 0x58]
        );
        // Empty masked frame still carries MASK bit and 4-byte key.
        let empty = encode_client_frame_with_key(0x2, b"", true, [1, 2, 3, 4]);
        assert_eq!(empty, vec![0x82, 0x80, 1, 2, 3, 4]);
        // 16-bit length and 64-bit length paths plus per-frame masking.
        let payload126 = vec![0xAB; 126];
        let f126 = encode_client_frame_with_key(0x2, &payload126, true, key);
        assert_eq!(&f126[..4], &[0x82, 0xFE, 0x00, 0x7E]);
        for (i, &b) in f126[8..].iter().enumerate() {
            assert_eq!(b ^ key[i % 4], 0xAB);
        }
        let payload70k = vec![0x5A; 70_000];
        let f127 = encode_client_frame_with_key(0x2, &payload70k, true, key);
        assert_eq!(&f127[..2], &[0x82, 0xFF]);
        assert_eq!(&f127[2..10], &(70_000u64).to_be_bytes());
        assert_eq!(f127.len(), 10 + 4 + 70_000);
        // Fragmented FIN=0 opcode preserved.
        let cont = encode_client_frame_with_key(0x0, b"a", false, key);
        assert_eq!(&cont[..2], &[0x00, 0x81]);
    }

    #[test]
    fn close_payload_validation() {
        assert_eq!(parse_close_payload(&[]).unwrap(), Vec::<u8>::new());
        assert_eq!(
            parse_close_payload(&[0x03, 0xE8]).unwrap(),
            vec![0x03, 0xE8]
        );
        assert_eq!(
            parse_close_payload(&[0x03, 0xE8, b'o', b'k']).unwrap(),
            vec![0x03, 0xE8]
        );
        assert!(parse_close_payload(&[0x03]).is_err());
        assert!(parse_close_payload(&[0x03, 0xED]).is_err()); // 1005 forbidden
        assert!(parse_close_payload(&[0x03, 0xEE]).is_err()); // 1006 forbidden
        assert!(parse_close_payload(&[0x03, 0xF7]).is_err()); // 1015 forbidden
        assert!(parse_close_payload(&[0x00, 0x00]).is_err()); // 0 invalid
        assert!(parse_close_payload(&[0x13, 0x88]).is_err()); // 5000 invalid
        assert!(parse_close_payload(&[0x0B, 0xB8, 0xFF]).is_err()); // invalid UTF-8 reason
        assert_eq!(
            parse_close_payload(&[0x0B, 0xB8, b'o', b'k']).unwrap(),
            vec![0x0B, 0xB8]
        );
    }

    #[test]
    fn incremental_utf8_validator_handles_split_code_points() {
        let euro = "€".as_bytes(); // E2 82 AC
        let mut v = Utf8Validator::new();
        assert!(v.feed(&euro[..1], false).is_ok());
        assert!(v.feed(&euro[1..2], false).is_ok());
        assert!(v.feed(&euro[2..], true).is_ok());
        let mut v = Utf8Validator::new();
        assert!(v.feed(&euro[..1], false).is_ok());
        assert!(v.feed(&euro[1..], false).is_ok());
        assert!(v.feed(&[], true).is_ok());
        let mut v = Utf8Validator::new();
        assert!(v.feed(&euro[..2], true).is_err());
        let mut v = Utf8Validator::new();
        assert!(v.feed(&euro[..2], false).is_ok());
        assert!(v.feed(&[], true).is_err());
        for bad in [
            &[0xC0u8, 0x80][..],
            &[0x80],
            &[0xE0, 0x80, 0x80],
            &[0xF4, 0x90, 0x80, 0x80],
            &[0xED, 0xA0, 0x80],
            &[0xFF],
        ] {
            let mut v = Utf8Validator::new();
            assert!(v.feed(bad, true).is_err(), "accepted {bad:?}");
        }
        let mut v = Utf8Validator::new();
        // ED A0 is already an invalid surrogate prefix; reject without waiting.
        assert!(v.feed(&[0xED, 0xA0], false).is_err());
    }

    #[tokio::test]
    async fn declared_frame_size_does_not_preallocate_absent_payload() {
        let (inner, mut peer) = tokio::io::duplex(1024);
        let config = WebSocketConfig::new("/ws", "example.com:80").unwrap();
        assert_eq!(config.max_frame_size(), DEFAULT_MAX_FRAME_SIZE);
        let mut stream = WebSocketStream::from_inner(inner, &config, Vec::new());
        let mut header = vec![0x82, 0x7F]; // unmasked server binary frame, 64-bit length
        header.extend_from_slice(&(DEFAULT_MAX_FRAME_SIZE as u64).to_be_bytes());
        peer.write_all(&header).await.unwrap();
        let mut byte = [0u8; 1];
        let outcome =
            tokio::time::timeout(std::time::Duration::from_millis(20), stream.read(&mut byte))
                .await;
        assert!(
            outcome.is_err(),
            "header-only frame must wait for payload bytes"
        );
        assert_eq!(stream.frame_buf.len(), 0);
        assert!(
            stream.frame_buf.capacity() < 64 * 1024,
            "untrusted declared length preallocated {} bytes",
            stream.frame_buf.capacity()
        );
        assert_eq!(
            stream.frame_meta.map(|meta| meta.len),
            Some(DEFAULT_MAX_FRAME_SIZE)
        );
    }

    struct FloodControlFrames;
    impl AsyncRead for FloodControlFrames {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            while buf.remaining() >= 2 {
                buf.put_slice(&[0x8A, 0x00]); // unmasked empty Pong control frame
            }
            Poll::Ready(Ok(()))
        }
    }
    impl AsyncWrite for FloodControlFrames {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(buf.len()))
        }
        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }
    struct CountingWake(std::sync::atomic::AtomicUsize);
    impl std::task::Wake for CountingWake {
        fn wake(self: std::sync::Arc<Self>) {
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
        fn wake_by_ref(self: &std::sync::Arc<Self>) {
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
    }

    #[test]
    fn endless_control_frames_yield_and_wake_instead_of_spinning_in_poll_read() {
        let config = WebSocketConfig::new("/ws", "example.com:80").unwrap();
        let mut stream = WebSocketStream::from_inner(FloodControlFrames, &config, Vec::new());
        let wake = std::sync::Arc::new(CountingWake(std::sync::atomic::AtomicUsize::new(0)));
        let waker = std::task::Waker::from(wake.clone());
        let mut cx = Context::from_waker(&waker);
        let mut storage = [0u8; 64];
        let mut buf = ReadBuf::new(&mut storage);
        let polled = Pin::new(&mut stream).poll_read(&mut cx, &mut buf);
        assert!(
            polled.is_pending(),
            "control-only input must cooperatively yield"
        );
        assert!(buf.filled().is_empty());
        assert!(
            wake.0.load(std::sync::atomic::Ordering::SeqCst) > 0,
            "yield must schedule a wake"
        );
    }
}
