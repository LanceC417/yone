//! Stable error types and machine-readable error codes for `yone-transport`.
//!
//! Every error's `Display` and `code` output is a fixed, secret-free code.
//! Remote payloads, passwords, UUIDs, salts and key material are never included.

use std::fmt;
use std::io;

/// Convenience result alias used by the crate.
pub type Result<T> = std::result::Result<T, TransportError>;

/// Top-level error returned by establishing and wrapping transports.
///
/// Safety-critical failures are fail-closed: a stream is never returned after a
/// failed handshake or authentication check.
#[derive(Debug)]
#[non_exhaustive]
pub enum TransportError {
    /// Invalid higher-level configuration (for example a connector host).
    Config(ConfigError),
    /// Invalid target address or host encoding.
    Address(AddressError),
    /// TLS configuration or strict certificate/hostname validation failure.
    Tls(TlsError),
    /// WebSocket handshake or framing failure.
    WebSocket(WebSocketError),
    /// Shadowsocks cipher/configuration/authentication failure.
    Shadowsocks(ShadowsocksError),
    /// Trojan configuration failure.
    Trojan(TrojanError),
    /// VLESS UUID or response header failure.
    Vless(VlessError),
    /// Underlying transport I/O error.
    Io(io::Error),
}

impl TransportError {
    /// Stable, machine-readable error code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Config(e) => e.code(),
            Self::Address(e) => e.code(),
            Self::Tls(e) => e.code(),
            Self::WebSocket(e) => e.code(),
            Self::Shadowsocks(e) => e.code(),
            Self::Trojan(e) => e.code(),
            Self::Vless(e) => e.code(),
            Self::Io(_) => "TRANSPORT_IO_ERROR",
        }
    }

    /// Extract the stable transport error code from an `io::Error` returned by
    /// `AsyncRead`/`AsyncWrite` on a transport stream.
    ///
    /// Returns `None` for plain operating-system I/O errors.
    pub fn code_of_io(err: &io::Error) -> Option<&'static str> {
        err.get_ref()
            .and_then(|inner| inner.downcast_ref::<TransportError>())
            .map(Self::code)
    }

    /// Convert into an `io::Error` suitable for `AsyncRead`/`AsyncWrite`.
    ///
    /// Plain I/O errors are returned unchanged. Transport errors keep their
    /// concrete type as the inner error so [`TransportError::code_of_io`] works.
    pub fn into_io(self) -> io::Error {
        match self {
            Self::Io(err) => err,
            other => {
                let kind = match &other {
                    Self::WebSocket(WebSocketError::Closed)
                    | Self::Shadowsocks(ShadowsocksError::Closed) => io::ErrorKind::BrokenPipe,
                    _ => io::ErrorKind::InvalidData,
                };
                io::Error::new(kind, other)
            }
        }
    }
}

impl fmt::Display for TransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

impl std::error::Error for TransportError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            _ => None,
        }
    }
}

impl From<io::Error> for TransportError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

impl From<ConfigError> for TransportError {
    fn from(err: ConfigError) -> Self {
        Self::Config(err)
    }
}
impl From<AddressError> for TransportError {
    fn from(err: AddressError) -> Self {
        Self::Address(err)
    }
}
impl From<TlsError> for TransportError {
    fn from(err: TlsError) -> Self {
        Self::Tls(err)
    }
}
impl From<WebSocketError> for TransportError {
    fn from(err: WebSocketError) -> Self {
        Self::WebSocket(err)
    }
}
impl From<ShadowsocksError> for TransportError {
    fn from(err: ShadowsocksError) -> Self {
        Self::Shadowsocks(err)
    }
}
impl From<TrojanError> for TransportError {
    fn from(err: TrojanError) -> Self {
        Self::Trojan(err)
    }
}
impl From<VlessError> for TransportError {
    fn from(err: VlessError) -> Self {
        Self::Vless(err)
    }
}

/// Higher-level configuration errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ConfigError {
    /// A connector destination host was empty, bracketed incorrectly or not a
    /// valid DNS name / IP literal.
    InvalidHost,
    /// The requested protocol/transport combination is not supported by the
    /// unified connector (for example Trojan without TLS, or WebSocket around
    /// Shadowsocks).
    UnsupportedCombination,
}

impl ConfigError {
    /// Stable error code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidHost => "TRANSPORT_INVALID_HOST",
            Self::UnsupportedCombination => "TRANSPORT_UNSUPPORTED_CONFIG",
        }
    }
}
impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}
impl std::error::Error for ConfigError {}

/// Target address validation errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum AddressError {
    /// Host was neither a valid IP literal nor a valid DNS name (1..=253 bytes,
    /// ASCII letters/digits/hyphens per label, no empty/leading/trailing hyphen
    /// labels, no underscores or whitespace).
    InvalidHost,
    /// A fallible target constructor was given destination port zero.
    InvalidPort,
}

impl AddressError {
    /// Stable error code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidHost => "TRANSPORT_ADDRESS_INVALID_HOST",
            Self::InvalidPort => "TRANSPORT_ADDRESS_INVALID_PORT",
        }
    }
}
impl fmt::Display for AddressError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}
impl std::error::Error for AddressError {}

/// TLS configuration and strict verification errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum TlsError {
    /// Target host or SNI/server name override is not a valid DNS name/IP.
    InvalidServerName,
    /// An ALPN protocol identifier was empty or longer than 255 bytes.
    InvalidAlpnProtocol,
    /// No usable trust anchors were available.
    NoTrustAnchors,
    /// A caller-supplied trust anchor could not be parsed as an X.509 certificate.
    InvalidTrustAnchor,
    /// Platform trust store loading yielded no usable roots.
    PlatformRootsUnavailable,
    /// The rustls client configuration could not be constructed.
    ConfigBuildFailed,
    /// The peer presented an untrusted, malformed, expired or otherwise invalid
    /// certificate chain.
    CertificateInvalid,
    /// The peer certificate did not match the requested server name.
    HostnameMismatch,
    /// ALPN negotiation failed (for example no overlapping protocol).
    AlpnFailed,
    /// TLS handshake failed for another protocol reason.
    HandshakeFailed,
}

impl TlsError {
    /// Stable error code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidServerName => "TRANSPORT_TLS_INVALID_SERVER_NAME",
            Self::InvalidAlpnProtocol => "TRANSPORT_TLS_INVALID_ALPN_PROTOCOL",
            Self::NoTrustAnchors => "TRANSPORT_TLS_NO_TRUST_ANCHORS",
            Self::InvalidTrustAnchor => "TRANSPORT_TLS_INVALID_TRUST_ANCHOR",
            Self::PlatformRootsUnavailable => "TRANSPORT_TLS_PLATFORM_ROOTS_UNAVAILABLE",
            Self::ConfigBuildFailed => "TRANSPORT_TLS_CONFIG_BUILD_FAILED",
            Self::CertificateInvalid => "TRANSPORT_TLS_CERTIFICATE_INVALID",
            Self::HostnameMismatch => "TRANSPORT_TLS_HOSTNAME_MISMATCH",
            Self::AlpnFailed => "TRANSPORT_TLS_ALPN_FAILED",
            Self::HandshakeFailed => "TRANSPORT_TLS_HANDSHAKE_FAILED",
        }
    }
}
impl fmt::Display for TlsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}
impl std::error::Error for TlsError {}

/// WebSocket handshake, framing and configuration errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum WebSocketError {
    /// Request path is empty, does not start with `/`, contains a fragment,
    /// whitespace/control bytes, backslashes or is otherwise unsafe.
    InvalidPath,
    /// Host header is not an ASCII `host[:port]` authority.
    InvalidHostHeader,
    /// Custom WebSocket request headers exceeded the configured count or byte
    /// bounds, used a non-token name or reserved handshake header, or carried
    /// a non-printable value. Diagnostics never include header values.
    InvalidCustomHeaders,
    /// Frame/message size limits are zero or inconsistent (maximum frame must
    /// not exceed maximum message size).
    InvalidLimits,
    /// The operating system RNG failed while generating a masking key.
    RngFailed,
    /// The server did not answer with HTTP 101 Switching Protocols.
    HandshakeRejected,
    /// The HTTP response header block exceeded the configured limit.
    HandshakeHeaderTooLarge,
    /// The HTTP handshake response was syntactically invalid.
    HandshakeMalformed,
    /// `Sec-WebSocket-Accept` was missing, duplicated or did not match.
    HandshakeInvalidAccept,
    /// `Upgrade` header missing/duplicated/not `websocket`.
    HandshakeInvalidUpgrade,
    /// `Connection` header missing/duplicated/does not contain `upgrade`.
    HandshakeInvalidConnection,
    /// Server selected an extension the client did not offer.
    HandshakeUnsupportedExtension,
    /// Server selected a subprotocol the client did not offer.
    HandshakeUnsupportedSubprotocol,
    /// Connection ended before the HTTP handshake response completed.
    HandshakeTruncated,
    /// A frame had RSV1/RSV2/RSV3 set without a negotiated extension.
    ReservedBits,
    /// A server-to-client frame was masked (RFC 6455 section 5.1 forbids it).
    MaskedServerFrame,
    /// A client-to-server frame was expected to be masked.
    UnmaskedClientFrame,
    /// Unknown or reserved opcode.
    InvalidOpcode,
    /// A control frame was fragmented (FIN=0) or longer than 125 bytes.
    FragmentedControlFrame,
    /// A frame used a non-minimal length encoding (e.g. 16-bit length < 126 or
    /// 64-bit length < 65536).
    NonCanonicalLength,
    /// The 64-bit length had its most significant bit set (RFC 6455 section 5.2).
    InvalidLength,
    /// A single frame exceeded the configured maximum frame size.
    FrameTooLarge,
    /// A fragmented message exceeded the configured maximum message size.
    MessageTooLarge,
    /// A continuation frame arrived while no fragmented message was open.
    UnexpectedContinuation,
    /// A new data frame arrived while a fragmented message was incomplete.
    ExpectedContinuation,
    /// Text message (including fragmented text) was not valid UTF-8.
    InvalidText,
    /// Close frame payload was malformed (length 1, invalid status, bad reason).
    InvalidClosePayload,
    /// Peer closed the TCP/TLS stream before sending a Close frame.
    UnexpectedEof,
    /// The stream was already closed; reads return EOF and writes fail closed.
    Closed,
}

impl WebSocketError {
    /// Stable error code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidPath => "TRANSPORT_WS_INVALID_PATH",
            Self::InvalidHostHeader => "TRANSPORT_WS_INVALID_HOST_HEADER",
            Self::InvalidCustomHeaders => "TRANSPORT_WS_INVALID_CUSTOM_HEADERS",
            Self::InvalidLimits => "TRANSPORT_WS_INVALID_LIMITS",
            Self::RngFailed => "TRANSPORT_WS_RNG_FAILED",
            Self::HandshakeRejected => "TRANSPORT_WS_HANDSHAKE_REJECTED",
            Self::HandshakeHeaderTooLarge => "TRANSPORT_WS_HANDSHAKE_HEADER_TOO_LARGE",
            Self::HandshakeMalformed => "TRANSPORT_WS_HANDSHAKE_MALFORMED",
            Self::HandshakeInvalidAccept => "TRANSPORT_WS_HANDSHAKE_INVALID_ACCEPT",
            Self::HandshakeInvalidUpgrade => "TRANSPORT_WS_HANDSHAKE_INVALID_UPGRADE",
            Self::HandshakeInvalidConnection => "TRANSPORT_WS_HANDSHAKE_INVALID_CONNECTION",
            Self::HandshakeUnsupportedExtension => "TRANSPORT_WS_HANDSHAKE_UNSUPPORTED_EXTENSION",
            Self::HandshakeUnsupportedSubprotocol => {
                "TRANSPORT_WS_HANDSHAKE_UNSUPPORTED_SUBPROTOCOL"
            }
            Self::HandshakeTruncated => "TRANSPORT_WS_HANDSHAKE_TRUNCATED",
            Self::ReservedBits => "TRANSPORT_WS_RESERVED_BITS",
            Self::MaskedServerFrame => "TRANSPORT_WS_MASKED_SERVER_FRAME",
            Self::UnmaskedClientFrame => "TRANSPORT_WS_UNMASKED_CLIENT_FRAME",
            Self::InvalidOpcode => "TRANSPORT_WS_INVALID_OPCODE",
            Self::FragmentedControlFrame => "TRANSPORT_WS_FRAGMENTED_CONTROL_FRAME",
            Self::NonCanonicalLength => "TRANSPORT_WS_NON_CANONICAL_LENGTH",
            Self::InvalidLength => "TRANSPORT_WS_INVALID_LENGTH",
            Self::FrameTooLarge => "TRANSPORT_WS_FRAME_TOO_LARGE",
            Self::MessageTooLarge => "TRANSPORT_WS_MESSAGE_TOO_LARGE",
            Self::UnexpectedContinuation => "TRANSPORT_WS_UNEXPECTED_CONTINUATION",
            Self::ExpectedContinuation => "TRANSPORT_WS_EXPECTED_CONTINUATION",
            Self::InvalidText => "TRANSPORT_WS_INVALID_UTF8",
            Self::InvalidClosePayload => "TRANSPORT_WS_INVALID_CLOSE_PAYLOAD",
            Self::UnexpectedEof => "TRANSPORT_WS_UNEXPECTED_EOF",
            Self::Closed => "TRANSPORT_WS_CLOSED",
        }
    }
}
impl fmt::Display for WebSocketError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}
impl std::error::Error for WebSocketError {}

/// Shadowsocks AEAD configuration and crypto errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ShadowsocksError {
    /// Cipher name is not one of the supported SIP004 AEAD ciphers. Plaintext
    /// fallback is never attempted.
    UnsupportedCipher,
    /// Password was empty or too long (the password is never included in errors).
    InvalidPassword,
    /// Key derivation or AEAD initialization failed unexpectedly.
    CryptoFailure,
    /// OS RNG failure while creating a salt.
    RngFailed,
    /// AEAD authentication of a server chunk failed (tampered, truncated or
    /// encrypted under the wrong key). The stream is closed fail-closed.
    AuthFailed,
    /// Decrypted chunk length was zero or greater than 0x3FFF.
    InvalidLength,
    /// Peer ended the stream in the middle of a chunk or truncated payload.
    Truncated,
    /// Nonce space for this direction was exhausted.
    NonceExhausted,
    /// Stream previously failed or closed and cannot be used.
    Closed,
}

impl ShadowsocksError {
    /// Stable error code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::UnsupportedCipher => "TRANSPORT_SS_UNSUPPORTED_CIPHER",
            Self::InvalidPassword => "TRANSPORT_SS_INVALID_PASSWORD",
            Self::CryptoFailure => "TRANSPORT_SS_CRYPTO_FAILURE",
            Self::RngFailed => "TRANSPORT_SS_RNG_FAILED",
            Self::AuthFailed => "TRANSPORT_SS_AUTH_FAILED",
            Self::InvalidLength => "TRANSPORT_SS_INVALID_LENGTH",
            Self::Truncated => "TRANSPORT_SS_TRUNCATED",
            Self::NonceExhausted => "TRANSPORT_SS_NONCE_EXHAUSTED",
            Self::Closed => "TRANSPORT_SS_CLOSED",
        }
    }
}
impl fmt::Display for ShadowsocksError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}
impl std::error::Error for ShadowsocksError {}

/// Trojan configuration errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum TrojanError {
    /// Password must be non-empty (it is hashed with SHA-224 before sending).
    InvalidPassword,
}

impl TrojanError {
    /// Stable error code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidPassword => "TRANSPORT_TROJAN_INVALID_PASSWORD",
        }
    }
}
impl fmt::Display for TrojanError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}
impl std::error::Error for TrojanError {}

/// VLESS UUID and response errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum VlessError {
    /// UUID text was not in strict canonical 8-4-4-4-12 hexadecimal form.
    InvalidUuid,
    /// Response version byte was not zero.
    InvalidResponseVersion,
    /// Stream ended before the VLESS response header completed.
    TruncatedResponse,
}

impl VlessError {
    /// Stable error code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidUuid => "TRANSPORT_VLESS_INVALID_UUID",
            Self::InvalidResponseVersion => "TRANSPORT_VLESS_INVALID_RESPONSE_VERSION",
            Self::TruncatedResponse => "TRANSPORT_VLESS_TRUNCATED_RESPONSE",
        }
    }
}
impl fmt::Display for VlessError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}
impl std::error::Error for VlessError {}
