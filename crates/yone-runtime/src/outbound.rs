//! Named upstream outbound handshakes (HTTP CONNECT and SOCKS5).
//!
//! This module is deliberately independent from the inbound HTTP/SOCKS5
//! state machines. It only dials the configured upstream node, speaks the
//! selected upstream protocol for one target authority, and returns the
//! established stream plus any tunnel bytes prefetched together with an HTTP
//! CONNECT response. Every wire read is bounded by an exact size or by
//! `MAX_HTTP_RESPONSE_HEAD`; the caller's handshake timer wraps the whole
//! exchange.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use yone_core::{OutboundCredentials, OutboundEndpoint, OutboundProtocol};

use crate::RuntimeEnv;

/// Absolute response-head limit for the upstream HTTP CONNECT handshake.
pub(crate) const MAX_HTTP_RESPONSE_HEAD: usize = 32 * 1024;

/// Additive handshake-byte counters owned by the runtime stats block.
///
/// Upstream HTTP CONNECT / SOCKS5 bytes are added only after an actual
/// successful socket read or write, not for intended messages; a timeout,
/// cancellation or partial operation retains only bytes actually accepted by
/// the corresponding read/write. Client-facing handshake replies are counted
/// only after their complete write succeeds; the inbound SOCKS5 method
/// selection is not counted. Every byte read with a validated HTTP 2xx reply,
/// including coalesced prefetched payload, remains in handshake-down here.
/// Only a successful Named terminal reclassifies the exact prefetched length
/// into business bytes_down; if the client write or relay fails, or the
/// session is cancelled or panics, those bytes remain in handshake-down.
/// Non-2xx or malformed replies never expose prefetch and stay in
/// handshake-down too. Established-tunnel business bytes are committed only
/// on successful Named completion, never by NamedFailed or cancelled sessions.
pub(crate) struct HandshakeMeter<'a> {
    up: &'a AtomicU64,
    down: &'a AtomicU64,
}

impl<'a> HandshakeMeter<'a> {
    pub(crate) fn new(up: &'a AtomicU64, down: &'a AtomicU64) -> Self {
        Self { up, down }
    }

    fn add_up(&self, bytes: u64) {
        if bytes != 0 {
            self.up.fetch_add(bytes, Ordering::Relaxed);
        }
    }

    fn add_down(&self, bytes: u64) {
        if bytes != 0 {
            self.down.fetch_add(bytes, Ordering::Relaxed);
        }
    }

    pub(crate) fn add_client_handshake_up(&self, bytes: u64) {
        self.add_up(bytes);
    }

    pub(crate) fn add_client_handshake_down(&self, bytes: u64) {
        self.add_down(bytes);
    }
}

/// Established upstream tunnel.
pub(crate) struct Tunnel<S> {
    pub(crate) stream: S,
    /// Bytes read after the upstream success head in the same read, e.g. a
    /// target banner racing with an HTTP CONNECT 200. They are candidates for
    /// business delivery and must be forwarded once, in order, before reading
    /// the socket again. Their bytes remain in handshake-down until a
    /// successful Named terminal commits them; failure/cancel never drops them.
    pub(crate) prefetched: Vec<u8>,
}

/// Closed, sanitized failure taxonomy. It contains no remote bytes, headers,
/// reason phrases, bound addresses or credentials; `Debug`/`Display` can
/// therefore never echo attacker-controlled upstream data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OutboundErrorKind {
    InvalidCredentials,
    InvalidTarget,
    ResolveFailed,
    DialRefused,
    DialFailed,
    DialTimeout,
    HandshakeTimeout,
    UpstreamClosed,
    UpstreamIo,
    HttpMalformedHead,
    HttpHeadTooLarge,
    HttpTruncatedHead,
    HttpInterimResponse,
    HttpRedirectStatus,
    HttpClientErrorStatus,
    HttpServerErrorStatus,
    HttpInvalidStatus,
    Socks5GreetingVersion,
    Socks5NoAcceptableMethods,
    Socks5MethodNotOffered,
    Socks5AuthVersion,
    Socks5AuthRejected,
    Socks5ReplyVersion,
    Socks5ReplyReserved,
    Socks5UnknownReply,
    Socks5ReplyAddressType,
    Socks5ReplyMalformed,
    Socks5ReplyGeneralFailure,
    Socks5ReplyConnectionNotAllowed,
    Socks5ReplyNetworkUnreachable,
    Socks5ReplyHostUnreachable,
    Socks5ReplyConnectionRefused,
    Socks5ReplyTtlExpired,
    Socks5ReplyCommandNotSupported,
    Socks5ReplyAddressTypeNotSupported,
}

impl OutboundErrorKind {
    /// Stable uppercase code safe to expose through FFI/diagnostics. It is
    /// deliberately generic and never interpolates remote data.
    pub(crate) const fn code(self) -> &'static str {
        match self {
            Self::InvalidCredentials => "UPSTREAM_INVALID_CREDENTIALS",
            Self::InvalidTarget => "UPSTREAM_INVALID_TARGET",
            Self::ResolveFailed => "UPSTREAM_RESOLVE_FAILED",
            Self::DialRefused => "UPSTREAM_DIAL_REFUSED",
            Self::DialFailed => "UPSTREAM_DIAL_FAILED",
            Self::DialTimeout => "UPSTREAM_DIAL_TIMEOUT",
            Self::HandshakeTimeout => "UPSTREAM_HANDSHAKE_TIMEOUT",
            Self::UpstreamClosed => "UPSTREAM_CONNECTION_CLOSED",
            Self::UpstreamIo => "UPSTREAM_IO_ERROR",
            Self::HttpMalformedHead => "UPSTREAM_HTTP_MALFORMED_RESPONSE",
            Self::HttpHeadTooLarge => "UPSTREAM_HTTP_RESPONSE_TOO_LARGE",
            Self::HttpTruncatedHead => "UPSTREAM_HTTP_TRUNCATED_RESPONSE",
            Self::HttpInterimResponse => "UPSTREAM_HTTP_INTERIM_RESPONSE",
            Self::HttpRedirectStatus => "UPSTREAM_HTTP_REDIRECT_RESPONSE",
            Self::HttpClientErrorStatus => "UPSTREAM_HTTP_CLIENT_ERROR_RESPONSE",
            Self::HttpServerErrorStatus => "UPSTREAM_HTTP_SERVER_ERROR_RESPONSE",
            Self::HttpInvalidStatus => "UPSTREAM_HTTP_INVALID_STATUS",
            Self::Socks5GreetingVersion => "UPSTREAM_SOCKS5_GREETING_VERSION",
            Self::Socks5NoAcceptableMethods => "UPSTREAM_SOCKS5_NO_ACCEPTABLE_METHODS",
            Self::Socks5MethodNotOffered => "UPSTREAM_SOCKS5_METHOD_NOT_OFFERED",
            Self::Socks5AuthVersion => "UPSTREAM_SOCKS5_AUTH_VERSION",
            Self::Socks5AuthRejected => "UPSTREAM_SOCKS5_AUTH_REJECTED",
            Self::Socks5ReplyVersion => "UPSTREAM_SOCKS5_REPLY_VERSION",
            Self::Socks5ReplyReserved => "UPSTREAM_SOCKS5_REPLY_RESERVED",
            Self::Socks5UnknownReply => "UPSTREAM_SOCKS5_UNKNOWN_REPLY",
            Self::Socks5ReplyAddressType => "UPSTREAM_SOCKS5_REPLY_ADDRESS_TYPE",
            Self::Socks5ReplyMalformed => "UPSTREAM_SOCKS5_REPLY_MALFORMED",
            Self::Socks5ReplyGeneralFailure => "UPSTREAM_SOCKS5_REPLY_GENERAL_FAILURE",
            Self::Socks5ReplyConnectionNotAllowed => "UPSTREAM_SOCKS5_REPLY_CONNECTION_NOT_ALLOWED",
            Self::Socks5ReplyNetworkUnreachable => "UPSTREAM_SOCKS5_REPLY_NETWORK_UNREACHABLE",
            Self::Socks5ReplyHostUnreachable => "UPSTREAM_SOCKS5_REPLY_HOST_UNREACHABLE",
            Self::Socks5ReplyConnectionRefused => "UPSTREAM_SOCKS5_REPLY_CONNECTION_REFUSED",
            Self::Socks5ReplyTtlExpired => "UPSTREAM_SOCKS5_REPLY_TTL_EXPIRED",
            Self::Socks5ReplyCommandNotSupported => "UPSTREAM_SOCKS5_REPLY_COMMAND_NOT_SUPPORTED",
            Self::Socks5ReplyAddressTypeNotSupported => {
                "UPSTREAM_SOCKS5_REPLY_ADDRESS_TYPE_NOT_SUPPORTED"
            }
        }
    }
}

/// Sanitized outbound handshake error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct OutboundError {
    kind: OutboundErrorKind,
}

impl OutboundError {
    const fn new(kind: OutboundErrorKind) -> Self {
        Self { kind }
    }

    pub(crate) const fn code(self) -> &'static str {
        self.kind.code()
    }
}

impl fmt::Display for OutboundError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

impl std::error::Error for OutboundError {}

fn classify_dial_error(error: &std::io::Error) -> OutboundErrorKind {
    match error.kind() {
        std::io::ErrorKind::ConnectionRefused => OutboundErrorKind::DialRefused,
        std::io::ErrorKind::TimedOut => OutboundErrorKind::DialTimeout,
        _ => OutboundErrorKind::DialFailed,
    }
}

async fn dial_endpoint<E: RuntimeEnv>(
    env: &E,
    endpoint: &OutboundEndpoint,
) -> Result<E::Stream, OutboundErrorKind> {
    let port = endpoint.port();
    if port == 0 {
        return Err(OutboundErrorKind::InvalidTarget);
    }
    // Only the configured node is resolved and connected here. The target
    // authority is carried inside the upstream protocol request and is never
    // resolved or dialed locally.
    if let Ok(ip) = endpoint.host().parse::<IpAddr>() {
        return env
            .connect(SocketAddr::new(ip, port))
            .await
            .map_err(|error| classify_dial_error(&error));
    }
    let addresses = env
        .resolve(endpoint.host(), port)
        .await
        .map_err(|_| OutboundErrorKind::ResolveFailed)?;
    if addresses.is_empty() {
        return Err(OutboundErrorKind::DialFailed);
    }
    let mut last = OutboundErrorKind::DialFailed;
    for address in addresses {
        match env.connect(address).await {
            Ok(stream) => return Ok(stream),
            Err(error) => last = classify_dial_error(&error),
        }
    }
    Err(last)
}

fn valid_domain_name(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 255
        && host
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}

fn connect_authority(target_host: &str, target_port: u16) -> Result<String, OutboundErrorKind> {
    if target_port == 0 {
        return Err(OutboundErrorKind::InvalidTarget);
    }
    if let Ok(ipv4) = target_host.parse::<Ipv4Addr>() {
        return Ok(format!("{ipv4}:{target_port}"));
    }
    if let Ok(ipv6) = target_host.parse::<Ipv6Addr>() {
        return Ok(format!("[{ipv6}]:{target_port}"));
    }
    if !valid_domain_name(target_host) {
        return Err(OutboundErrorKind::InvalidTarget);
    }
    Ok(format!("{target_host}:{target_port}"))
}

fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut output = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let first = chunk[0];
        let second = *chunk.get(1).unwrap_or(&0);
        let third = *chunk.get(2).unwrap_or(&0);
        let combined = ((first as u32) << 16) | ((second as u32) << 8) | third as u32;
        output.push(TABLE[((combined >> 18) & 0x3f) as usize] as char);
        output.push(TABLE[((combined >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            output.push(TABLE[((combined >> 6) & 0x3f) as usize] as char);
        } else {
            output.push('=');
        }
        if chunk.len() > 2 {
            output.push(TABLE[(combined & 0x3f) as usize] as char);
        } else {
            output.push('=');
        }
    }
    output
}

fn basic_authorization(credentials: &OutboundCredentials) -> Result<String, OutboundErrorKind> {
    let username = credentials.username().as_bytes();
    let password = credentials.password().as_bytes();
    if username.is_empty()
        || password.is_empty()
        || username.contains(&b':')
        || username.len() > 255
        || password.len() > 255
    {
        return Err(OutboundErrorKind::InvalidCredentials);
    }
    let mut user_pass = Vec::with_capacity(username.len() + 1 + password.len());
    user_pass.extend_from_slice(username);
    user_pass.push(b':');
    user_pass.extend_from_slice(password);
    let encoded = base64_encode(&user_pass);
    user_pass.fill(0);
    Ok(encoded)
}

fn http_connect_request(
    target_host: &str,
    target_port: u16,
    credentials: Option<&OutboundCredentials>,
) -> Result<Vec<u8>, OutboundErrorKind> {
    let authority = connect_authority(target_host, target_port)?;
    let authorization = match credentials {
        Some(credentials) => Some(basic_authorization(credentials)?),
        None => None,
    };
    let mut request = Vec::with_capacity(96 + authorization.as_ref().map_or(0, String::len));
    request.extend_from_slice(b"CONNECT ");
    request.extend_from_slice(authority.as_bytes());
    request.extend_from_slice(b" HTTP/1.1\r\nHost: ");
    request.extend_from_slice(authority.as_bytes());
    request.extend_from_slice(b"\r\n");
    if let Some(value) = authorization {
        request.extend_from_slice(b"Proxy-Authorization: Basic ");
        request.extend_from_slice(value.as_bytes());
        request.extend_from_slice(b"\r\n");
    }
    request.extend_from_slice(b"\r\n");
    Ok(request)
}

fn valid_http_token(token: &[u8]) -> bool {
    !token.is_empty()
        && token
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(byte))
}

fn valid_http_field_bytes(bytes: &[u8]) -> bool {
    bytes
        .iter()
        .all(|&byte| byte == b'\t' || (byte >= 0x20 && byte != 0x7f))
}

fn parse_http_connect_response(head: &[u8]) -> Result<(), OutboundErrorKind> {
    let body = head
        .strip_suffix(b"\r\n\r\n")
        .ok_or(OutboundErrorKind::HttpMalformedHead)?;
    let mut lines = body.split(|&byte| byte == b'\n').peekable();
    let raw_status = lines.next().ok_or(OutboundErrorKind::HttpMalformedHead)?;
    let status_line = if lines.peek().is_some() {
        raw_status
            .strip_suffix(b"\r")
            .ok_or(OutboundErrorKind::HttpMalformedHead)?
    } else {
        raw_status
    };
    let rest = if let Some(rest) = status_line.strip_prefix(b"HTTP/1.1") {
        rest
    } else if let Some(rest) = status_line.strip_prefix(b"HTTP/1.0") {
        rest
    } else {
        return Err(OutboundErrorKind::HttpMalformedHead);
    };
    let rest = rest
        .strip_prefix(b" ")
        .ok_or(OutboundErrorKind::HttpMalformedHead)?;
    if rest.len() < 3 || !rest[..3].iter().all(u8::is_ascii_digit) {
        return Err(OutboundErrorKind::HttpMalformedHead);
    }
    let after_digits = &rest[3..];
    match after_digits.first() {
        None => {}
        Some(b' ') if !valid_http_field_bytes(&after_digits[1..]) => {
            return Err(OutboundErrorKind::HttpMalformedHead);
        }
        Some(b' ') => {}
        Some(_) => return Err(OutboundErrorKind::HttpMalformedHead),
    }
    let status = rest[..3]
        .iter()
        .fold(0u16, |acc, digit| acc * 10 + u16::from(digit - b'0'));
    while let Some(raw_line) = lines.next() {
        let line = if lines.peek().is_some() {
            raw_line
                .strip_suffix(b"\r")
                .ok_or(OutboundErrorKind::HttpMalformedHead)?
        } else {
            raw_line
        };
        if line.is_empty() {
            return Err(OutboundErrorKind::HttpMalformedHead);
        }
        let colon = line
            .iter()
            .position(|&byte| byte == b':')
            .ok_or(OutboundErrorKind::HttpMalformedHead)?;
        if !valid_http_token(&line[..colon]) {
            return Err(OutboundErrorKind::HttpMalformedHead);
        }
        if !valid_http_field_bytes(&line[colon + 1..]) {
            return Err(OutboundErrorKind::HttpMalformedHead);
        }
    }
    match status {
        200..=299 => Ok(()),
        100..=199 => Err(OutboundErrorKind::HttpInterimResponse),
        300..=399 => Err(OutboundErrorKind::HttpRedirectStatus),
        400..=499 => Err(OutboundErrorKind::HttpClientErrorStatus),
        500..=599 => Err(OutboundErrorKind::HttpServerErrorStatus),
        _ => Err(OutboundErrorKind::HttpInvalidStatus),
    }
}

async fn write_all_metered<S: AsyncWrite + Unpin>(
    stream: &mut S,
    mut bytes: &[u8],
    meter: &HandshakeMeter<'_>,
) -> Result<(), OutboundErrorKind> {
    while !bytes.is_empty() {
        match stream.write(bytes).await {
            Ok(0) => return Err(OutboundErrorKind::UpstreamClosed),
            Ok(written) => {
                meter.add_up(written as u64);
                bytes = &bytes[written..];
            }
            Err(_) => return Err(OutboundErrorKind::UpstreamIo),
        }
    }
    Ok(())
}

async fn read_exact_metered<S: AsyncRead + Unpin>(
    stream: &mut S,
    buffer: &mut [u8],
    meter: &HandshakeMeter<'_>,
) -> Result<(), OutboundErrorKind> {
    let mut filled = 0;
    while filled < buffer.len() {
        match stream.read(&mut buffer[filled..]).await {
            Ok(0) => return Err(OutboundErrorKind::UpstreamClosed),
            Ok(read) => {
                meter.add_down(read as u64);
                filled += read;
            }
            Err(_) => return Err(OutboundErrorKind::UpstreamIo),
        }
    }
    Ok(())
}

fn find_head_end(buffer: &[u8]) -> Option<usize> {
    buffer.windows(4).position(|window| window == b"\r\n\r\n")
}

async fn read_http_response_head<S: AsyncRead + Unpin>(
    stream: &mut S,
    meter: &HandshakeMeter<'_>,
) -> Result<(Vec<u8>, Vec<u8>), OutboundErrorKind> {
    let mut buffer = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];
    loop {
        if let Some(position) = find_head_end(&buffer) {
            let head_length = position + 4;
            let head = buffer[..head_length].to_vec();
            let prefetched = buffer[head_length..].to_vec();
            return Ok((head, prefetched));
        }
        if buffer.len() >= MAX_HTTP_RESPONSE_HEAD {
            return Err(OutboundErrorKind::HttpHeadTooLarge);
        }
        let wanted = (MAX_HTTP_RESPONSE_HEAD - buffer.len()).min(chunk.len());
        match stream.read(&mut chunk[..wanted]).await {
            Ok(0) => return Err(OutboundErrorKind::HttpTruncatedHead),
            Ok(read) => {
                // Count every received handshake byte immediately, so a later
                // timeout/cancellation dropping this future loses nothing.
                meter.add_down(read as u64);
                buffer.extend_from_slice(&chunk[..read]);
            }
            Err(_) => return Err(OutboundErrorKind::UpstreamIo),
        }
    }
}

async fn http_connect_handshake<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    target_host: &str,
    target_port: u16,
    credentials: Option<&OutboundCredentials>,
    meter: &HandshakeMeter<'_>,
) -> Result<Vec<u8>, OutboundError> {
    let request =
        http_connect_request(target_host, target_port, credentials).map_err(OutboundError::new)?;
    write_all_metered(stream, &request, meter)
        .await
        .map_err(OutboundError::new)?;
    let (head, prefetched) = read_http_response_head(stream, meter)
        .await
        .map_err(OutboundError::new)?;
    parse_http_connect_response(&head).map_err(OutboundError::new)?;
    // Only a validated 2xx CONNECT reply establishes a tunnel. Bytes that
    // arrived after that head become business candidates, but the meter keeps
    // them in handshake-down until the session reaches a successful Named
    // terminal and reclassifies exactly this length. Early subtraction here
    // would lose these bytes when a later client write, relay, cancellation or
    // panic prevents success. On non-2xx or malformed heads every byte stays
    // handshake-down and nothing is forwarded to the client.
    Ok(prefetched)
}

fn validate_socks_credentials(credentials: &OutboundCredentials) -> Result<(), OutboundError> {
    let username = credentials.username().as_bytes();
    let password = credentials.password().as_bytes();
    if username.is_empty() || password.is_empty() || username.len() > 255 || password.len() > 255 {
        return Err(OutboundError::new(OutboundErrorKind::InvalidCredentials));
    }
    Ok(())
}

fn socks5_connect_request(target_host: &str, target_port: u16) -> Result<Vec<u8>, OutboundError> {
    if target_port == 0 {
        return Err(OutboundError::new(OutboundErrorKind::InvalidTarget));
    }
    let mut request = Vec::with_capacity(262);
    request.extend_from_slice(&[0x05, 0x01, 0x00]);
    if let Ok(ipv4) = target_host.parse::<Ipv4Addr>() {
        request.push(0x01);
        request.extend_from_slice(&ipv4.octets());
    } else if let Ok(ipv6) = target_host.parse::<Ipv6Addr>() {
        request.push(0x04);
        request.extend_from_slice(&ipv6.octets());
    } else {
        if !valid_domain_name(target_host) {
            return Err(OutboundError::new(OutboundErrorKind::InvalidTarget));
        }
        let bytes = target_host.as_bytes();
        request.push(0x03);
        request.push(
            u8::try_from(bytes.len())
                .map_err(|_| OutboundError::new(OutboundErrorKind::InvalidTarget))?,
        );
        request.extend_from_slice(bytes);
    }
    request.extend_from_slice(&target_port.to_be_bytes());
    Ok(request)
}

fn socks5_auth_request(credentials: &OutboundCredentials) -> Result<Vec<u8>, OutboundError> {
    validate_socks_credentials(credentials)?;
    let username = credentials.username().as_bytes();
    let password = credentials.password().as_bytes();
    let mut request = Vec::with_capacity(3 + username.len() + password.len());
    request.push(0x01);
    request.push(username.len() as u8);
    request.extend_from_slice(username);
    request.push(password.len() as u8);
    request.extend_from_slice(password);
    Ok(request)
}

fn socks5_reply_error(reply: u8) -> OutboundError {
    let kind = match reply {
        0x01 => OutboundErrorKind::Socks5ReplyGeneralFailure,
        0x02 => OutboundErrorKind::Socks5ReplyConnectionNotAllowed,
        0x03 => OutboundErrorKind::Socks5ReplyNetworkUnreachable,
        0x04 => OutboundErrorKind::Socks5ReplyHostUnreachable,
        0x05 => OutboundErrorKind::Socks5ReplyConnectionRefused,
        0x06 => OutboundErrorKind::Socks5ReplyTtlExpired,
        0x07 => OutboundErrorKind::Socks5ReplyCommandNotSupported,
        0x08 => OutboundErrorKind::Socks5ReplyAddressTypeNotSupported,
        _ => OutboundErrorKind::Socks5UnknownReply,
    };
    OutboundError::new(kind)
}

fn valid_reply_domain(bytes: &[u8]) -> bool {
    !bytes.is_empty()
        && bytes
            .iter()
            .all(|&byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}

async fn socks5_connect_handshake<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    target_host: &str,
    target_port: u16,
    credentials: Option<&OutboundCredentials>,
    meter: &HandshakeMeter<'_>,
) -> Result<Vec<u8>, OutboundError> {
    // Build both protocol messages before touching the wire so malformed
    // credentials/targets never dial or send a partial greeting.
    let connect_request = socks5_connect_request(target_host, target_port)?;
    let auth_request = match credentials {
        Some(credentials) => Some(socks5_auth_request(credentials)?),
        None => None,
    };
    // With credentials configured, user/password is the only offered method:
    // selecting no-auth (or any unoffered method) is rejected, never downgraded.
    let greeting: &[u8] = if credentials.is_some() {
        &[0x05, 0x01, 0x02]
    } else {
        &[0x05, 0x01, 0x00]
    };
    write_all_metered(stream, greeting, meter)
        .await
        .map_err(OutboundError::new)?;
    let mut method = [0u8; 2];
    read_exact_metered(stream, &mut method, meter)
        .await
        .map_err(OutboundError::new)?;
    if method[0] != 0x05 {
        return Err(OutboundError::new(OutboundErrorKind::Socks5GreetingVersion));
    }
    match method[1] {
        0x00 if auth_request.is_none() => {}
        0x02 if auth_request.is_some() => {
            let request = auth_request.as_ref().expect("checked above");
            write_all_metered(stream, request, meter)
                .await
                .map_err(OutboundError::new)?;
            let mut auth_reply = [0u8; 2];
            read_exact_metered(stream, &mut auth_reply, meter)
                .await
                .map_err(OutboundError::new)?;
            if auth_reply[0] != 0x01 {
                return Err(OutboundError::new(OutboundErrorKind::Socks5AuthVersion));
            }
            if auth_reply[1] != 0x00 {
                return Err(OutboundError::new(OutboundErrorKind::Socks5AuthRejected));
            }
        }
        0xff => {
            return Err(OutboundError::new(
                OutboundErrorKind::Socks5NoAcceptableMethods,
            ));
        }
        _ => {
            return Err(OutboundError::new(
                OutboundErrorKind::Socks5MethodNotOffered,
            ));
        }
    }
    write_all_metered(stream, &connect_request, meter)
        .await
        .map_err(OutboundError::new)?;
    let mut reply_head = [0u8; 4];
    read_exact_metered(stream, &mut reply_head, meter)
        .await
        .map_err(OutboundError::new)?;
    if reply_head[0] != 0x05 {
        return Err(OutboundError::new(OutboundErrorKind::Socks5ReplyVersion));
    }
    if reply_head[2] != 0x00 {
        return Err(OutboundError::new(OutboundErrorKind::Socks5ReplyReserved));
    }
    if reply_head[1] != 0x00 {
        return Err(socks5_reply_error(reply_head[1]));
    }
    match reply_head[3] {
        0x01 => {
            let mut address = [0u8; 4];
            read_exact_metered(stream, &mut address, meter)
                .await
                .map_err(OutboundError::new)?;
        }
        0x04 => {
            let mut address = [0u8; 16];
            read_exact_metered(stream, &mut address, meter)
                .await
                .map_err(OutboundError::new)?;
        }
        0x03 => {
            let mut length = [0u8; 1];
            read_exact_metered(stream, &mut length, meter)
                .await
                .map_err(OutboundError::new)?;
            let mut domain = vec![0u8; usize::from(length[0])];
            read_exact_metered(stream, &mut domain, meter)
                .await
                .map_err(OutboundError::new)?;
            if !valid_reply_domain(&domain) {
                return Err(OutboundError::new(OutboundErrorKind::Socks5ReplyMalformed));
            }
        }
        _ => {
            return Err(OutboundError::new(
                OutboundErrorKind::Socks5ReplyAddressType,
            ));
        }
    }
    let mut bound_port = [0u8; 2];
    read_exact_metered(stream, &mut bound_port, meter)
        .await
        .map_err(OutboundError::new)?;
    // Deliberately never read more than the exact reply. Any first payload
    // stays in the socket and is copied by the established tunnel path.
    Ok(Vec::new())
}

fn validate_before_dial(
    endpoint: &OutboundEndpoint,
    target_host: &str,
    target_port: u16,
) -> Result<(), OutboundError> {
    match endpoint.protocol() {
        OutboundProtocol::HttpConnect => {
            http_connect_request(target_host, target_port, endpoint.credentials())
                .map(|_| ())
                .map_err(OutboundError::new)
        }
        OutboundProtocol::Socks5 => {
            if let Some(credentials) = endpoint.credentials() {
                validate_socks_credentials(credentials)?;
            }
            socks5_connect_request(target_host, target_port).map(|_| ())
        }
    }
}

/// Resolve/connect only the configured named node, run the selected upstream
/// handshake to the requested target authority, and return the established
/// stream. There is no fallback: any error is final for this named session.
pub(crate) async fn connect_named<E: RuntimeEnv>(
    env: &E,
    endpoint: &OutboundEndpoint,
    target_host: &str,
    target_port: u16,
    meter: &HandshakeMeter<'_>,
) -> Result<Tunnel<E::Stream>, OutboundError> {
    validate_before_dial(endpoint, target_host, target_port)?;
    let dialed = env
        .timeout(crate::DIAL_TIMEOUT, dial_endpoint(env, endpoint))
        .await;
    let mut stream = match dialed {
        Ok(Ok(stream)) => stream,
        Ok(Err(kind)) => return Err(OutboundError::new(kind)),
        Err(_) => return Err(OutboundError::new(OutboundErrorKind::DialTimeout)),
    };
    let protocol = endpoint.protocol();
    let credentials = endpoint.credentials();
    let handshake = env
        .timeout(crate::HANDSHAKE_TIMEOUT, async {
            match protocol {
                OutboundProtocol::HttpConnect => {
                    http_connect_handshake(
                        &mut stream,
                        target_host,
                        target_port,
                        credentials,
                        meter,
                    )
                    .await
                }
                OutboundProtocol::Socks5 => {
                    socks5_connect_handshake(
                        &mut stream,
                        target_host,
                        target_port,
                        credentials,
                        meter,
                    )
                    .await
                }
            }
        })
        .await;
    let prefetched = match handshake {
        Ok(Ok(prefetched)) => prefetched,
        Ok(Err(error)) => return Err(error),
        Err(_) => {
            return Err(OutboundError::new(OutboundErrorKind::HandshakeTimeout));
        }
    };
    Ok(Tunnel { stream, prefetched })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_encodes_rfc7617_user_pass() {
        assert_eq!(
            base64_encode(b"Aladdin:open sesame"),
            "QWxhZGRpbjpvcGVuIHNlc2FtZQ=="
        );
    }

    #[test]
    fn authorities_bracket_ipv6_and_reject_bad_targets() {
        assert_eq!(
            connect_authority("example.com", 443).unwrap(),
            "example.com:443"
        );
        assert_eq!(connect_authority("127.0.0.1", 80).unwrap(), "127.0.0.1:80");
        assert_eq!(
            connect_authority("2001:db8::1", 443).unwrap(),
            "[2001:db8::1]:443"
        );
        assert_eq!(
            connect_authority("bad host", 443),
            Err(OutboundErrorKind::InvalidTarget)
        );
        assert_eq!(
            connect_authority("example.com", 0),
            Err(OutboundErrorKind::InvalidTarget)
        );
    }

    #[test]
    fn http_response_parser_is_strict_and_sanitized() {
        assert_eq!(
            parse_http_connect_response(
                b"HTTP/1.1 200 Connection Established\r\nX-Test: ok\r\n\r\n"
            ),
            Ok(())
        );
        for malformed in [
            &b""[..],
            &b"HTTP/1.1 200 OK\n\r\n"[..],
            &b"HTTP/2 200 OK\r\n\r\n"[..],
            &b"HTTP/1.1 2000 OK\r\n\r\n"[..],
            &b"HTTP/1.1 200 OK\r\nBad Header: x\r\n\r\n"[..],
            &b"HTTP/1.1 200 OK\r\nX: a\x00b\r\n\r\n"[..],
        ] {
            assert_eq!(
                parse_http_connect_response(malformed),
                Err(OutboundErrorKind::HttpMalformedHead)
            );
        }
        assert_eq!(
            parse_http_connect_response(b"HTTP/1.1 101 Switching Protocols\r\n\r\n"),
            Err(OutboundErrorKind::HttpInterimResponse)
        );
        assert_eq!(
            parse_http_connect_response(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n"),
            Err(OutboundErrorKind::HttpClientErrorStatus)
        );
    }

    #[test]
    fn socks_request_uses_domain_literal_and_no_resolution() {
        assert_eq!(
            socks5_connect_request("example.com", 80).unwrap(),
            b"\x05\x01\x00\x03\x0bexample.com\x00\x50".to_vec()
        );
        assert_eq!(
            socks5_connect_request("127.0.0.1", 8080).unwrap(),
            b"\x05\x01\x00\x01\x7f\x00\x00\x01\x1f\x90".to_vec()
        );
    }

    #[test]
    fn reply_mapping_is_distinct_and_unknown_is_not_success() {
        let codes: Vec<&str> = (1..=9)
            .map(|reply| socks5_reply_error(reply).code())
            .collect();
        let mut unique = codes.clone();
        unique.sort_unstable();
        unique.dedup();
        assert_eq!(unique.len(), codes.len());
        assert_eq!(codes[8], "UPSTREAM_SOCKS5_UNKNOWN_REPLY");
    }

    async fn http_wire(
        response: &[u8],
        fragment: usize,
    ) -> (Result<Vec<u8>, OutboundError>, u64, u64) {
        // Large enough to hold a coalesced head plus prefetched payload in one
        // write, so the fixture itself never truncates buffered data.
        let (mut client, mut peer) = tokio::io::duplex(4096);
        let response = response.to_vec();
        let peer_task = tokio::spawn(async move {
            let expected = http_connect_request("target.invalid", 443, None).unwrap();
            let mut got = vec![0u8; expected.len()];
            peer.read_exact(&mut got).await.unwrap();
            assert_eq!(got, expected);
            // Deliver the payload together with the final head bytes, as a
            // coalesced upstream packet; earlier head bytes remain fragmented.
            let mut pieces: Vec<Vec<u8>> = Vec::new();
            if let Some(position) = find_head_end(&response) {
                let split = position + 4;
                pieces.extend(response[..split].chunks(fragment).map(|part| part.to_vec()));
                if let Some(last) = pieces.last_mut() {
                    last.extend_from_slice(&response[split..]);
                }
            } else {
                pieces.extend(response.chunks(fragment).map(|part| part.to_vec()));
            }
            for part in pieces {
                if peer.write_all(&part).await.is_err() {
                    break;
                }
                tokio::task::yield_now().await;
            }
        });
        let up = AtomicU64::new(0);
        let down = AtomicU64::new(0);
        let meter = HandshakeMeter::new(&up, &down);
        let result = http_connect_handshake(&mut client, "target.invalid", 443, None, &meter).await;
        drop(client);
        peer_task.await.unwrap();
        (
            result,
            up.load(Ordering::Relaxed),
            down.load(Ordering::Relaxed),
        )
    }

    #[tokio::test]
    async fn fragmented_http_reply_preserves_payload_once_and_retains_read_bytes_until_terminal() {
        let head = b"HTTP/1.1 200 Connection Established\r\nX-Synthetic: one\r\n\r\n";
        let payload = b"PREFETCH-ONCE-synthetic";
        let response = [head.as_slice(), payload.as_slice()].concat();
        let request_len = http_connect_request("target.invalid", 443, None)
            .unwrap()
            .len() as u64;
        for fragment in [1, 3, 7, 64] {
            let (result, up, down) = http_wire(&response, fragment).await;
            assert_eq!(result, Ok(payload.to_vec()), "fragment {fragment}");
            assert_eq!(up, request_len, "fragment {fragment}");
            assert_eq!(
                down,
                response.len() as u64,
                "every actual read stays handshake-down until the Named terminal commits prefetch"
            );
        }
    }

    #[tokio::test]
    async fn http_failure_classes_and_bounds_are_distinct_and_sanitized() {
        let cases: &[(&[u8], OutboundErrorKind)] = &[
            (b"HTTP/1.1 101 Switching Protocols\r\n\r\n", OutboundErrorKind::HttpInterimResponse),
            (b"HTTP/1.1 302 Found\r\nLocation: secret-upstream-marker\r\n\r\n", OutboundErrorKind::HttpRedirectStatus),
            (b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: secret-upstream-marker\r\n\r\n", OutboundErrorKind::HttpClientErrorStatus),
            (b"HTTP/1.1 500 Internal Server Error\r\nX-Secret: secret-upstream-marker\r\n\r\n", OutboundErrorKind::HttpServerErrorStatus),
            (b"HTTP/1.1 600 Unknown\r\n\r\n", OutboundErrorKind::HttpInvalidStatus),
            (b"HTTP/2 200 OK\r\n\r\n", OutboundErrorKind::HttpMalformedHead),
            (b"HTTP/1.1 200 OK\r\nBad Header\r\n\r\n", OutboundErrorKind::HttpMalformedHead),
            (b"HTTP/1.1 200 OK\r\n", OutboundErrorKind::HttpTruncatedHead),
        ];
        for (response, expected) in cases {
            let (result, _, _) = http_wire(response, 1).await;
            let error = result.expect_err("every non-success response must fail");
            assert_eq!(error.kind, *expected);
            let rendered = format!("{error} {error:?}");
            assert!(!rendered.contains("secret-upstream-marker"), "{rendered}");
            assert!(!rendered.contains("Proxy-Authenticate"), "{rendered}");
        }
        let mut oversized = b"HTTP/1.1 200 Connection Established\r\nX-Pad: ".to_vec();
        oversized.resize(MAX_HTTP_RESPONSE_HEAD + 32, b'a');
        let (result, _, down) = http_wire(&oversized, 509).await;
        assert_eq!(
            result.unwrap_err().kind,
            OutboundErrorKind::HttpHeadTooLarge
        );
        assert_eq!(
            down, MAX_HTTP_RESPONSE_HEAD as u64,
            "the read bound is exact"
        );
    }

    #[tokio::test]
    async fn fragmented_socks5_reply_delivers_bound_address_and_leaves_first_payload_unread() {
        let (mut client, mut peer) = tokio::io::duplex(64);
        let peer_task = tokio::spawn(async move {
            let mut greeting = [0u8; 3];
            peer.read_exact(&mut greeting).await.unwrap();
            assert_eq!(greeting, [5, 1, 0]);
            for byte in [5, 0] {
                peer.write_all(&[byte]).await.unwrap();
                tokio::task::yield_now().await;
            }
            let expected = socks5_connect_request("fragmented.invalid", 8080).unwrap();
            let mut got = vec![0u8; expected.len()];
            peer.read_exact(&mut got).await.unwrap();
            assert_eq!(got, expected);
            let mut reply = vec![5, 0, 0, 3, 11];
            reply.extend_from_slice(b"relay.local");
            reply.extend_from_slice(&[0x12, 0x34]);
            let payload = b"PAYLOAD-STAYS-IN-SOCKET";
            reply.extend_from_slice(payload);
            for byte in reply {
                peer.write_all(&[byte]).await.unwrap();
                tokio::task::yield_now().await;
            }
            greeting
        });
        let up = AtomicU64::new(0);
        let down = AtomicU64::new(0);
        let meter = HandshakeMeter::new(&up, &down);
        let prefetched =
            socks5_connect_handshake(&mut client, "fragmented.invalid", 8080, None, &meter)
                .await
                .unwrap();
        assert!(
            prefetched.is_empty(),
            "SOCKS must never overread the first payload"
        );
        let mut payload = [0u8; 23];
        client.read_exact(&mut payload).await.unwrap();
        assert_eq!(&payload, b"PAYLOAD-STAYS-IN-SOCKET");
        peer_task.await.unwrap();
        assert_eq!(
            up.load(Ordering::Relaxed),
            3 + socks5_connect_request("fragmented.invalid", 8080)
                .unwrap()
                .len() as u64
        );
        assert_eq!(
            down.load(Ordering::Relaxed),
            2 + 4 + 1 + 11 + 2,
            "payload is not handshake-down"
        );
    }

    async fn socks_wire(
        reply: &'static [u8],
        credential_mode: bool,
        fragment: usize,
    ) -> (Result<Vec<u8>, OutboundError>, u64, u64, Vec<u8>) {
        let (mut client, mut peer) = tokio::io::duplex(64);
        let peer_task = tokio::spawn(async move {
            let expected_greeting: &[u8] = if credential_mode {
                &[5, 1, 2]
            } else {
                &[5, 1, 0]
            };
            let mut greeting = vec![0u8; expected_greeting.len()];
            peer.read_exact(&mut greeting).await.unwrap();
            assert_eq!(greeting, expected_greeting);
            for part in reply.chunks(fragment) {
                if peer.write_all(part).await.is_err() {
                    break;
                }
                tokio::task::yield_now().await;
            }
            // A truncated reply needs a real EOF, not a writer kept alive by
            // returning its handle to the test driver.
            if reply.len() < 2 {
                drop(peer);
                return None;
            }
            Some(peer)
        });
        let up = AtomicU64::new(0);
        let down = AtomicU64::new(0);
        let meter = HandshakeMeter::new(&up, &down);
        let result = socks5_connect_handshake(&mut client, "unit.invalid", 80, None, &meter).await;
        drop(client);
        let mut peer = peer_task.await.unwrap();
        let mut after = Vec::new();
        if let Some(peer) = peer.as_mut() {
            peer.read_to_end(&mut after).await.unwrap();
        }
        (
            result,
            up.load(Ordering::Relaxed),
            down.load(Ordering::Relaxed),
            after,
        )
    }

    #[tokio::test]
    async fn socks5_method_and_reply_failures_never_send_connect_and_keep_codes_distinct() {
        for reply in [&[5u8, 0xff][..], &[5, 2][..], &[5, 1][..]] {
            for fragment in [1, 2] {
                let (result, up, down, after) = socks_wire(reply, false, fragment).await;
                let expected = if reply[1] == 0xff {
                    OutboundErrorKind::Socks5NoAcceptableMethods
                } else {
                    OutboundErrorKind::Socks5MethodNotOffered
                };
                assert_eq!(result.unwrap_err().kind, expected);
                assert_eq!(up, 3, "only greeting sent");
                assert_eq!(down, 2);
                assert!(after.is_empty(), "no CONNECT may follow a rejected method");
            }
        }
        let cases: &[(&[u8], OutboundErrorKind)] = &[
            (&[4, 0], OutboundErrorKind::Socks5GreetingVersion),
            (&[5, 0xff], OutboundErrorKind::Socks5NoAcceptableMethods),
            (&[5], OutboundErrorKind::UpstreamClosed),
        ];
        for (reply, expected) in cases {
            // For replies beyond the 2-byte method frame the scripted peer
            // needs to read the CONNECT before emitting them.
            let result = match reply.len() {
                0..=2 => socks_wire(reply, false, 1).await.0.unwrap_err().kind,
                _ => socks_reply_wire(reply, 1).await.unwrap_err().kind,
            };
            assert_eq!(result, *expected, "reply {reply:?}");
        }
    }

    async fn socks_reply_wire(reply: &[u8], fragment: usize) -> Result<Vec<u8>, OutboundError> {
        let reply = reply.to_vec();
        let (mut client, mut peer) = tokio::io::duplex(64);
        let peer_task = tokio::spawn(async move {
            let mut greeting = [0u8; 3];
            peer.read_exact(&mut greeting).await.unwrap();
            assert_eq!(greeting, [5, 1, 0]);
            peer.write_all(&[5, 0]).await.unwrap();
            let expected = socks5_connect_request("unit.invalid", 80).unwrap();
            let mut got = vec![0u8; expected.len()];
            peer.read_exact(&mut got).await.unwrap();
            assert_eq!(got, expected);
            for part in reply.chunks(fragment) {
                if peer.write_all(part).await.is_err() {
                    break;
                }
                tokio::task::yield_now().await;
            }
        });
        let up = AtomicU64::new(0);
        let down = AtomicU64::new(0);
        let meter = HandshakeMeter::new(&up, &down);
        let result = socks5_connect_handshake(&mut client, "unit.invalid", 80, None, &meter).await;
        drop(client);
        peer_task.await.unwrap();
        result
    }

    #[tokio::test]
    async fn socks5_connect_reply_errors_are_distinct_and_parse_only_exact_frame() {
        let v4 = [127u8, 0, 0, 1, 0, 80];
        let cases: Vec<(Vec<u8>, OutboundErrorKind)> = vec![
            (
                [&[5, 0, 1, 1], &v4[..]].concat(),
                OutboundErrorKind::Socks5ReplyReserved,
            ),
            (
                [&[4, 0, 0, 1], &v4[..]].concat(),
                OutboundErrorKind::Socks5ReplyVersion,
            ),
            (
                [&[5, 0, 0, 9], &v4[..]].concat(),
                OutboundErrorKind::Socks5ReplyAddressType,
            ),
            (vec![5, 0, 0, 1, 127, 0], OutboundErrorKind::UpstreamClosed),
            (
                vec![5, 0, 0, 3, 2, b'a', b' '],
                OutboundErrorKind::Socks5ReplyMalformed,
            ),
            (
                [&[5, 9, 0, 1], &v4[..]].concat(),
                OutboundErrorKind::Socks5UnknownReply,
            ),
            (
                [&[5, 5, 0, 1], &v4[..]].concat(),
                OutboundErrorKind::Socks5ReplyConnectionRefused,
            ),
            (
                [&[5, 6, 0, 4], &[0u8; 18][..]].concat(),
                OutboundErrorKind::Socks5ReplyTtlExpired,
            ),
        ];
        for (reply, expected) in cases {
            for fragment in [1, 3, 64] {
                let error = socks_reply_wire(&reply, fragment)
                    .await
                    .expect_err("non-success reply");
                assert_eq!(error.kind, expected, "reply {reply:?} fragment {fragment}");
                let rendered = format!("{error} {error:?}");
                assert!(
                    rendered.starts_with("UPSTREAM_") && rendered.is_ascii(),
                    "reply {reply:?} fragment {fragment}: {rendered}"
                );
                assert!(!rendered.contains("127.0.0.1"), "{rendered}");
            }
        }
    }
}
