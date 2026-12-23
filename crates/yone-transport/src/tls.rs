//! Strict TLS client construction over any asynchronous byte stream.
//!
//! There is intentionally no API to disable certificate verification, skip
//! hostname checks or accept arbitrary server certificates.

use std::fmt;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use rustls::pki_types::{CertificateDer, ServerName};
use rustls::CertificateError;
use rustls::{AlertDescription, ClientConfig, Error as RustlsError, RootCertStore};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;

use crate::error::{Result, TlsError, TransportError};

/// Source of trust anchors for strict certificate validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrustAnchors {
    /// Mozilla roots bundled by `webpki-roots` (the default).
    Webpki,
    /// OS trust store loaded through `rustls-native-certs`.
    Platform,
    /// One or more DER-encoded X.509 CA certificates supplied by the caller,
    /// useful for private CAs and loopback tests.
    Custom(Vec<Vec<u8>>),
}

/// Builder for a strict rustls-backed TLS client.
///
/// The default verifies the peer certificate chain against `webpki-roots` and
/// requires the certificate to match the target server name. Subsequent calls
/// to [`TlsClientBuilder::with_custom_root`] or
/// [`TlsClientBuilder::with_custom_roots`] replace the defaults with the given
/// anchors; explicit [`TlsClientBuilder::trust_anchors`] selects one source.
pub struct TlsClientBuilder {
    server_name: ServerName<'static>,
    alpn: Vec<Vec<u8>>,
    anchors: TrustAnchors,
}

impl fmt::Debug for TlsClientBuilder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TlsClientBuilder")
            .field("server_name", &self.server_name)
            .field("alpn", &self.alpn)
            .field("anchors", &self.anchors)
            .finish()
    }
}

impl TlsClientBuilder {
    /// Start a builder for `target_host`, which may be a DNS name, IPv4 literal
    /// or IPv6 literal (brackets around IPv6 are accepted).
    ///
    /// Invalid names fail immediately with
    /// [`TlsError::InvalidServerName`].
    pub fn new(target_host: impl AsRef<str>) -> Result<Self> {
        let server_name = parse_server_name(target_host.as_ref())?;
        Ok(Self {
            server_name,
            alpn: Vec::new(),
            anchors: TrustAnchors::Webpki,
        })
    }

    /// Override the verification and SNI server name independently of the
    /// target host (for example when connecting to an IP address whose
    /// certificate carries a DNS name). Still strictly verified against this
    /// name. Passing an IP literal is allowed and disables SNI on the wire.
    pub fn server_name(mut self, name: impl AsRef<str>) -> Result<Self> {
        self.server_name = parse_server_name(name.as_ref())?;
        Ok(self)
    }

    /// Set the ALPN protocol identifiers offered during the handshake.
    ///
    /// Empty or overlong (more than 255 bytes) identifiers are rejected with
    /// [`TlsError::InvalidAlpnProtocol`]. Passing an empty list leaves ALPN
    /// unconfigured (no ALPN extension).
    pub fn alpn_protocols<I, S>(mut self, protocols: I) -> Result<Self>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<[u8]>,
    {
        let mut alpn = Vec::new();
        for protocol in protocols {
            let bytes = protocol.as_ref();
            if bytes.is_empty() || bytes.len() > 255 {
                return Err(TlsError::InvalidAlpnProtocol.into());
            }
            alpn.push(bytes.to_vec());
        }
        self.alpn = alpn;
        Ok(self)
    }

    /// Append a DER-encoded trusted root certificate. The first custom root
    /// replaces the default public roots; further custom roots are appended.
    /// The certificate is validated when [`TlsClientBuilder::build`] runs.
    pub fn with_custom_root(mut self, der: impl AsRef<[u8]>) -> Self {
        self.add_custom_roots(core::iter::once(der.as_ref().to_vec()));
        self
    }

    /// Append DER-encoded trusted root certificates. The first call replaces
    /// the default public roots; further calls append.
    pub fn with_custom_roots<I, T>(mut self, roots: I) -> Self
    where
        I: IntoIterator<Item = T>,
        T: AsRef<[u8]>,
    {
        self.add_custom_roots(roots.into_iter().map(|r| r.as_ref().to_vec()));
        self
    }

    fn add_custom_roots(&mut self, roots: impl IntoIterator<Item = Vec<u8>>) {
        if !matches!(self.anchors, TrustAnchors::Custom(_)) {
            self.anchors = TrustAnchors::Custom(Vec::new());
        }
        if let TrustAnchors::Custom(existing) = &mut self.anchors {
            existing.extend(roots);
        }
    }

    /// Select the complete source of trust anchors explicitly.
    pub fn trust_anchors(mut self, anchors: TrustAnchors) -> Self {
        self.anchors = anchors;
        self
    }

    /// Use the bundled Mozilla root store (the default).
    pub fn with_webpki_roots(mut self) -> Self {
        self.anchors = TrustAnchors::Webpki;
        self
    }

    /// Use roots loaded from the platform trust store at build time.
    pub fn with_platform_roots(mut self) -> Self {
        self.anchors = TrustAnchors::Platform;
        self
    }

    /// Validate all configuration and construct a reusable TLS client.
    ///
    /// Certificate and hostname verification are always enabled using the
    /// `ring` provider's safe defaults; client certificate authentication is
    /// not configured. There is no insecure toggle.
    pub fn build(self) -> Result<TlsClient> {
        // Re-check because the fields are private but this keeps the invariant
        // local and obvious if construction changes later.
        if self.alpn.iter().any(|p| p.is_empty() || p.len() > 255) {
            return Err(TlsError::InvalidAlpnProtocol.into());
        }
        let roots = build_root_store(&self.anchors)?;
        #[allow(
            deprecated,
            reason = "ring provider avoids an aws-lc native dependency"
        )]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let config = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|_| TlsError::ConfigBuildFailed)?
            .with_root_certificates(roots)
            .with_no_client_auth();
        let mut config = config;
        config.alpn_protocols = self.alpn;
        // Keep rustls' strict defaults explicit in spirit: no dangerous custom
        // verifier is ever installed and resumption uses the same validation.
        let connector = TlsConnector::from(Arc::new(config));
        Ok(TlsClient {
            connector,
            server_name: self.server_name,
        })
    }
}

fn parse_server_name(raw: &str) -> std::result::Result<ServerName<'static>, TlsError> {
    if raw.is_empty() || raw != raw.trim() {
        return Err(TlsError::InvalidServerName);
    }
    let unbracketed = if let Some(rest) = raw.strip_prefix('[') {
        let Some(inner) = rest.strip_suffix(']') else {
            return Err(TlsError::InvalidServerName);
        };
        // Only a real IPv6 literal may carry brackets.
        if inner.parse::<std::net::Ipv6Addr>().is_err() {
            return Err(TlsError::InvalidServerName);
        }
        inner
    } else {
        if raw.contains('[') || raw.contains(']') {
            return Err(TlsError::InvalidServerName);
        }
        raw
    };
    if unbracketed.is_empty() {
        return Err(TlsError::InvalidServerName);
    }
    // Reject non-canonical DNS (underscores, wildcards, whitespace, non-ASCII,
    // dangling dots) before handing the name to rustls for final validation.
    if unbracketed.parse::<std::net::IpAddr>().is_err()
        && (unbracketed.contains(':') || !crate::address::is_valid_dns_name(unbracketed))
    {
        return Err(TlsError::InvalidServerName);
    }
    ServerName::try_from(unbracketed.to_owned()).map_err(|_| TlsError::InvalidServerName)
}

fn build_root_store(anchors: &TrustAnchors) -> std::result::Result<RootCertStore, TlsError> {
    let mut store = RootCertStore::empty();
    match anchors {
        TrustAnchors::Webpki => {
            store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        }
        TrustAnchors::Platform => {
            let loaded = rustls_native_certs::load_native_certs();
            for cert in loaded.certs {
                // Ignore individual malformed platform entries; fail if none work.
                let _ = store.add(cert);
            }
            if store.is_empty() {
                return Err(TlsError::PlatformRootsUnavailable);
            }
        }
        TrustAnchors::Custom(certs) => {
            if certs.is_empty() {
                return Err(TlsError::NoTrustAnchors);
            }
            for der in certs {
                store
                    .add(CertificateDer::from(der.clone()))
                    .map_err(|_| TlsError::InvalidTrustAnchor)?;
            }
        }
    }
    if store.is_empty() {
        return Err(TlsError::NoTrustAnchors);
    }
    Ok(store)
}

/// Reusable strict TLS client: a validated rustls configuration plus the
/// server name used for SNI and certificate verification.
#[derive(Clone)]
pub struct TlsClient {
    connector: TlsConnector,
    server_name: ServerName<'static>,
}

impl fmt::Debug for TlsClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TlsClient")
            .field("server_name", &self.server_name)
            .finish_non_exhaustive()
    }
}

impl TlsClient {
    /// Perform a strict TLS handshake over an arbitrary stream.
    ///
    /// Any `AsyncRead + AsyncWrite + Unpin + Send + 'static` stream can be
    /// wrapped, including a `TcpStream` or an in-memory duplex stream.
    pub async fn connect<S>(&self, stream: S) -> Result<TokioRustlsStream<S>>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let inner = self
            .connector
            .connect(self.server_name.clone(), stream)
            .await
            .map_err(classify_connect_error)?;
        Ok(TokioRustlsStream { inner })
    }

    /// Perform a strict TLS handshake over an established TCP connection.
    pub async fn connect_tcp(&self, stream: TcpStream) -> Result<TokioRustlsStream<TcpStream>> {
        self.connect(stream).await
    }
}

/// TLS stream wrapping any inner `S`.
pub struct TokioRustlsStream<S> {
    inner: TlsStream<S>,
}

impl<S> fmt::Debug for TokioRustlsStream<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TokioRustlsStream").finish_non_exhaustive()
    }
}

impl<S> TokioRustlsStream<S> {
    /// Borrow the underlying `tokio_rustls` stream.
    pub fn get_ref(&self) -> &TlsStream<S> {
        &self.inner
    }

    /// Mutably borrow the underlying `tokio_rustls` stream.
    pub fn get_mut(&mut self) -> &mut TlsStream<S> {
        &mut self.inner
    }

    /// Consume the wrapper and return the underlying `tokio_rustls` stream.
    pub fn into_inner(self) -> TlsStream<S> {
        self.inner
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for TokioRustlsStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for TokioRustlsStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Turn a handshake I/O error into a stable transport error without copying
/// any peer-controlled text into the error.
fn classify_connect_error(err: io::Error) -> TransportError {
    // `io::Error::source()` intentionally skips the custom payload itself, so
    // inspect `get_ref()` first (tokio-rustls wraps `rustls::Error` in an
    // `io::Error`), then walk any remaining source chain.
    let mut current: Option<&(dyn std::error::Error + 'static)> = err
        .get_ref()
        .map(|inner| inner as &(dyn std::error::Error + 'static));
    while let Some(source) = current {
        if let Some(tls_error) = source.downcast_ref::<RustlsError>() {
            return classify_rustls_error(tls_error);
        }
        current = source.source();
    }
    TransportError::Io(err)
}

fn classify_rustls_error(err: &RustlsError) -> TransportError {
    match err {
        RustlsError::InvalidCertificate(cert_error) => match cert_error {
            CertificateError::NotValidForName | CertificateError::NotValidForNameContext { .. } => {
                TransportError::Tls(TlsError::HostnameMismatch)
            }
            _ => TransportError::Tls(TlsError::CertificateInvalid),
        },
        RustlsError::AlertReceived(alert) => match alert {
            AlertDescription::BadCertificate
            | AlertDescription::UnsupportedCertificate
            | AlertDescription::CertificateRevoked
            | AlertDescription::CertificateExpired
            | AlertDescription::CertificateUnknown
            | AlertDescription::UnknownCA
            | AlertDescription::AccessDenied => TransportError::Tls(TlsError::CertificateInvalid),
            AlertDescription::NoApplicationProtocol => TransportError::Tls(TlsError::AlpnFailed),
            _ => TransportError::Tls(TlsError::HandshakeFailed),
        },
        RustlsError::NoApplicationProtocol => TransportError::Tls(TlsError::AlpnFailed),
        _ => TransportError::Tls(TlsError::HandshakeFailed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn server_name_validation_accepts_dns_and_ip() {
        assert!(TlsClientBuilder::new("example.com").is_ok());
        assert!(TlsClientBuilder::new("localhost").is_ok());
        assert!(TlsClientBuilder::new("127.0.0.1").is_ok());
        assert!(TlsClientBuilder::new("::1").is_ok());
        assert!(TlsClientBuilder::new("[::1]").is_ok());
        for bad in [
            "",
            " example.com",
            "example.com\r\n",
            "*.example.com",
            "user@example.com",
            "example.com.",
            "[example.com]",
            "[127.0.0.1]",
            "::1%eth0",
            "256.0.0.1",
            "bad_host.example",
            "a/b",
        ] {
            assert!(TlsClientBuilder::new(bad).is_err(), "accepted {bad:?}");
        }
    }

    #[test]
    fn alpn_validation_is_strict() {
        assert!(TlsClientBuilder::new("example.com")
            .unwrap()
            .alpn_protocols(["http/1.1".as_bytes(), b"h2"])
            .is_ok());
        assert!(TlsClientBuilder::new("example.com")
            .unwrap()
            .alpn_protocols([b"".as_slice()])
            .is_err());
        assert!(TlsClientBuilder::new("example.com")
            .unwrap()
            .alpn_protocols([vec![b'x'; 256]])
            .is_err());
    }

    #[test]
    fn empty_and_invalid_custom_roots_are_rejected() {
        let builder = TlsClientBuilder::new("example.com").unwrap();
        assert_eq!(
            TlsClientBuilder::new("example.com")
                .unwrap()
                .trust_anchors(TrustAnchors::Custom(vec![]))
                .build()
                .unwrap_err()
                .code(),
            "TRANSPORT_TLS_NO_TRUST_ANCHORS"
        );
        assert_eq!(
            builder
                .with_custom_root([0u8; 8])
                .build()
                .unwrap_err()
                .code(),
            "TRANSPORT_TLS_INVALID_TRUST_ANCHOR"
        );
    }

    #[test]
    fn default_and_platform_builders_do_not_panic() {
        let webpki = TlsClientBuilder::new("example.com")
            .unwrap()
            .alpn_protocols(["h2"])
            .unwrap()
            .build()
            .unwrap();
        assert!(format!("{webpki:?}").contains("TlsClient"));
        // Platform roots exist on desktop macOS/Linux; if a bare environment has
        // none, the builder must fail explicitly rather than accept anything.
        match TlsClientBuilder::new("example.com")
            .unwrap()
            .with_platform_roots()
            .build()
        {
            Ok(_) => {}
            Err(err) => assert_eq!(err.code(), "TRANSPORT_TLS_PLATFORM_ROOTS_UNAVAILABLE"),
        }
    }

    #[test]
    fn rustls_error_classification() {
        let mismatch = io::Error::new(
            io::ErrorKind::InvalidData,
            RustlsError::InvalidCertificate(CertificateError::NotValidForName),
        );
        assert_eq!(
            classify_connect_error(mismatch).code(),
            "TRANSPORT_TLS_HOSTNAME_MISMATCH"
        );
        let bad = io::Error::new(
            io::ErrorKind::InvalidData,
            RustlsError::InvalidCertificate(CertificateError::UnknownIssuer),
        );
        assert_eq!(
            classify_connect_error(bad).code(),
            "TRANSPORT_TLS_CERTIFICATE_INVALID"
        );
        let alert = io::Error::new(
            io::ErrorKind::InvalidData,
            RustlsError::AlertReceived(AlertDescription::UnknownCA),
        );
        assert_eq!(
            classify_connect_error(alert).code(),
            "TRANSPORT_TLS_CERTIFICATE_INVALID"
        );
        let alpn = io::Error::new(
            io::ErrorKind::InvalidData,
            RustlsError::NoApplicationProtocol,
        );
        assert_eq!(
            classify_connect_error(alpn).code(),
            "TRANSPORT_TLS_ALPN_FAILED"
        );
        let reset = io::Error::from(io::ErrorKind::ConnectionReset);
        assert_eq!(classify_connect_error(reset).code(), "TRANSPORT_IO_ERROR");
        assert_eq!(
            TransportError::Tls(TlsError::CertificateInvalid).to_string(),
            "TRANSPORT_TLS_CERTIFICATE_INVALID"
        );
    }
}
