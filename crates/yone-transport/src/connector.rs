//! Unified outbound configuration and connection builder.
//!
//! [`TransportConfig`] combines a server destination with an optional strict TLS
//! layer, an optional RFC 6455 WebSocket layer and one of the supported
//! outbound protocols. Supported combinations:
//!
//! | Protocol | Transport layers |
//! | --- | --- |
//! | Shadowsocks AEAD | direct TCP (AEAD is the encryption layer) |
//! | Trojan | TCP + strict TLS, optionally inside RFC 6455 WebSocket |
//! | VLESS | TCP + TLS (default), raw TCP (explicit `without_tls`), plain WebSocket, or WebSocket + TLS (WSS) |
//!
//! TLS is enabled by default for Trojan and VLESS and always uses WebPKI roots
//! unless the caller supplies a [`TlsClient`] built by [`crate::TlsClientBuilder`].
//! There is no insecure switch. Unsupported combinations (for example Trojan
//! without TLS, or WebSocket around Shadowsocks) are rejected with
//! `TRANSPORT_UNSUPPORTED_CONFIG`.

use std::fmt;

use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::address::TargetAddr;
#[cfg(feature = "controlled-egress")]
use crate::egress::EgressPolicy;
use crate::error::{ConfigError, Result, TransportError};
use crate::shadowsocks::{ShadowsocksConfig, ShadowsocksStream};
use crate::stream::{box_stream, BoxStream};
use crate::tls::{TlsClient, TlsClientBuilder};
use crate::trojan::{self, TrojanConfig};
use crate::vless::{self, VlessConfig};
use crate::websocket::{WebSocketConfig, WebSocketStream};

/// Application protocol to negotiate after the transport layers are ready.
#[derive(Debug, Clone)]
pub enum OutboundProtocol {
    /// Shadowsocks SIP004 AEAD to `target` through a Shadowsocks server.
    Shadowsocks {
        /// Cipher and password-derived master key.
        config: ShadowsocksConfig,
        /// Final destination embedded in the first encrypted chunk.
        target: TargetAddr,
    },
    /// Trojan to `target` over strict TLS with an optional WebSocket layer.
    Trojan {
        /// Pre-derived authentication credential.
        config: TrojanConfig,
        /// Final destination embedded in the Trojan request.
        target: TargetAddr,
    },
    /// VLESS TCP (version 0, command CONNECT) to `target`.
    Vless {
        /// Validated UUID.
        config: VlessConfig,
        /// Final destination embedded in the VLESS request.
        target: TargetAddr,
    },
}

impl OutboundProtocol {
    /// Final destination requested through the proxy protocol.
    pub fn target(&self) -> &TargetAddr {
        match self {
            Self::Shadowsocks { target, .. }
            | Self::Trojan { target, .. }
            | Self::Vless { target, .. } => target,
        }
    }

    /// Short protocol name for diagnostics (`shadowsocks`, `trojan`, `vless`).
    pub fn name(&self) -> &'static str {
        match self {
            Self::Shadowsocks { .. } => "shadowsocks",
            Self::Trojan { .. } => "trojan",
            Self::Vless { .. } => "vless",
        }
    }
}

/// Unified outbound transport configuration and connector.
///
/// Construct with [`TransportConfig::new`], optionally customise TLS or
/// WebSocket layers with the builder methods, then call [`TransportConfig::connect`]
/// or [`TransportConfig::connect_with_payload`].
pub struct TransportConfig {
    server_host: String,
    server_port: u16,
    tls: Option<TlsClient>,
    websocket: Option<WebSocketConfig>,
    protocol: OutboundProtocol,
}

/// Alias for callers that prefer the connector naming.
pub type TransportConnector = TransportConfig;

impl fmt::Debug for TransportConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TransportConfig")
            .field("server_host", &self.server_host)
            .field("server_port", &self.server_port)
            .field("tls", &self.tls.is_some())
            .field("websocket", &self.websocket)
            .field("protocol", &self.protocol)
            .finish()
    }
}

impl TransportConfig {
    /// Create a configuration connecting to `server_host:server_port` for
    /// `protocol`.
    ///
    /// Security defaults: Trojan and VLESS use strict TLS verified against
    /// WebPKI roots with `server_host` as SNI; Shadowsocks uses its native AEAD
    /// cipher directly over TCP. Invalid server host returns
    /// `TRANSPORT_INVALID_HOST`.
    pub fn new(
        server_host: impl AsRef<str>,
        server_port: u16,
        protocol: OutboundProtocol,
    ) -> Result<Self> {
        let server = TargetAddr::from_host(server_host.as_ref(), server_port)
            .map_err(|_| ConfigError::InvalidHost)?;
        let tls = match protocol {
            OutboundProtocol::Shadowsocks { .. } => None,
            OutboundProtocol::Trojan { .. } | OutboundProtocol::Vless { .. } => {
                let client = TlsClientBuilder::new(server.host())?.build()?;
                Some(client)
            }
        };
        let config = Self {
            server_host: server.host().to_owned(),
            server_port,
            tls,
            websocket: None,
            protocol,
        };
        config.validate()?;
        Ok(config)
    }

    /// Use a caller-supplied strict TLS client (for example with a custom SNI,
    /// ALPN list or private trust anchor). Rejected for Shadowsocks.
    pub fn with_tls(mut self, tls: TlsClient) -> Result<Self> {
        if matches!(self.protocol, OutboundProtocol::Shadowsocks { .. }) {
            return Err(ConfigError::UnsupportedCombination.into());
        }
        self.tls = Some(tls);
        self.validate()?;
        Ok(self)
    }

    /// Explicitly disable TLS for VLESS raw TCP or plain `ws://`.
    ///
    /// Only VLESS may run without TLS; Trojan and Shadowsocks are rejected.
    /// This is an explicit cleartext choice and must not be used where
    /// transport confidentiality is required (VLESS itself is not encrypted).
    pub fn without_tls(mut self) -> Result<Self> {
        if !matches!(self.protocol, OutboundProtocol::Vless { .. }) {
            return Err(ConfigError::UnsupportedCombination.into());
        }
        self.tls = None;
        Ok(self)
    }

    /// Wrap the transport in an RFC 6455 WebSocket layer using `config`.
    ///
    /// Supported for VLESS and Trojan. With TLS, both yield a WebSocket
    /// upgrade inside the encrypted connection (WSS). VLESS may also use plain
    /// WebSocket after [`TransportConfig::without_tls`]. Trojan always keeps
    /// its mandatory TLS layer; Shadowsocks rejects WebSocket wrapping.
    pub fn with_websocket(mut self, config: WebSocketConfig) -> Result<Self> {
        if !matches!(
            self.protocol,
            OutboundProtocol::Vless { .. } | OutboundProtocol::Trojan { .. }
        ) {
            return Err(ConfigError::UnsupportedCombination.into());
        }
        self.websocket = Some(config);
        Ok(self)
    }

    /// WebSocket convenience: request `path` with a Host header derived from
    /// the configured server host and port (`host:port`, IPv6 bracketed).
    pub fn with_websocket_path(self, path: impl AsRef<str>) -> Result<Self> {
        let config = WebSocketConfig::for_host(path, &self.server_host, self.server_port)?;
        self.with_websocket(config)
    }

    /// Validate protocol/layer compatibility.
    pub fn validate(&self) -> Result<()> {
        let ok = match &self.protocol {
            OutboundProtocol::Shadowsocks { .. } => self.tls.is_none() && self.websocket.is_none(),
            OutboundProtocol::Trojan { .. } => self.tls.is_some(),
            OutboundProtocol::Vless { .. } => true,
        };
        if ok {
            Ok(())
        } else {
            Err(ConfigError::UnsupportedCombination.into())
        }
    }

    /// Canonical proxy server host (without IPv6 brackets).
    pub fn server_host(&self) -> &str {
        &self.server_host
    }

    /// Proxy server port.
    pub fn server_port(&self) -> u16 {
        self.server_port
    }

    /// Whether a TLS layer is configured.
    pub fn has_tls(&self) -> bool {
        self.tls.is_some()
    }

    /// Configured strict TLS client, if any.
    pub fn tls_client(&self) -> Option<&TlsClient> {
        self.tls.as_ref()
    }

    /// Configured WebSocket layer, if any.
    pub fn websocket_config(&self) -> Option<&WebSocketConfig> {
        self.websocket.as_ref()
    }

    /// Selected protocol and final target.
    pub fn protocol(&self) -> &OutboundProtocol {
        &self.protocol
    }
}

async fn connect_base<S>(
    tcp: S,
    tls: &Option<TlsClient>,
    websocket: &Option<WebSocketConfig>,
) -> Result<BoxStream>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    match (tls, websocket) {
        (Some(tls), Some(ws)) => {
            let secure = tls.connect(tcp).await?;
            let ws = WebSocketStream::handshake(secure, ws).await?;
            Ok(box_stream(ws))
        }
        (Some(tls), None) => {
            let secure = tls.connect(tcp).await?;
            Ok(box_stream(secure))
        }
        (None, Some(ws)) => {
            let ws = WebSocketStream::handshake(tcp, ws).await?;
            Ok(box_stream(ws))
        }
        (None, None) => Ok(box_stream(tcp)),
    }
}

impl TransportConfig {
    async fn establish<S>(&self, tcp: S, initial_payload: &[u8]) -> Result<BoxStream>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let base = connect_base(tcp, &self.tls, &self.websocket).await?;
        match &self.protocol {
            OutboundProtocol::Shadowsocks { config, target } => {
                let mut stream = ShadowsocksStream::new(base, config.clone(), target.clone());
                if !initial_payload.is_empty() {
                    stream.write_all(initial_payload).await?;
                    stream.flush().await?;
                }
                Ok(box_stream(stream))
            }
            OutboundProtocol::Trojan { config, target } => {
                let stream = trojan::establish(base, config, target, initial_payload).await?;
                Ok(box_stream(stream))
            }
            OutboundProtocol::Vless { config, target } => {
                let stream = vless::establish(base, config, target, initial_payload).await?;
                Ok(box_stream(stream))
            }
        }
    }

    #[cfg(feature = "controlled-egress")]
    fn default_controlled_purpose(&self) -> crate::controlled_egress::EgressPurpose {
        use crate::controlled_egress::EgressPurpose;
        if self.tls.is_some() {
            EgressPurpose::NamedTls
        } else if self.websocket.is_some() {
            EgressPurpose::WebSocket
        } else {
            EgressPurpose::NamedTcp
        }
    }

    /// Connect to the configured server and establish the selected protocol.
    ///
    /// Order of operations: TCP connect, optional strict TLS handshake, optional
    /// WebSocket handshake, then the protocol handshake. For Shadowsocks no
    /// bytes are sent until the first application write (which prepends the
    /// target address). For Trojan the request header is flushed before return.
    /// For VLESS the request is sent and the response header validated before
    /// return. Any failure closes the connection and returns a coded error.
    pub async fn connect(&self) -> Result<BoxStream> {
        self.connect_with_payload(&[]).await
    }

    /// Like [`TransportConfig::connect`], but sends `initial_payload` together
    /// with the protocol handshake:
    ///
    /// - Shadowsocks: encrypted in the same first chunk as the target address.
    /// - Trojan: appended to the request header in the same write.
    /// - VLESS: appended to the request header in the same write.
    ///
    /// Returns a byte stream positioned after the protocol handshake.
    pub async fn connect_with_payload(&self, initial_payload: &[u8]) -> Result<BoxStream> {
        self.validate()?;
        let tcp = TcpStream::connect((self.server_host.as_str(), self.server_port)).await?;
        self.establish(tcp, initial_payload).await
    }

    /// Explicit-policy connect. Ordinary always uses the original OS dial
    /// path; Controlled dials only under the pinned epoch.
    #[cfg(feature = "controlled-egress")]
    pub async fn connect_with_policy(&self, policy: &EgressPolicy) -> Result<BoxStream> {
        self.connect_with_policy_purpose(policy, None, &[]).await
    }

    /// Explicit-policy connect with an optional purpose override (for example
    /// HealthProbe) and optional payload sent with the protocol handshake.
    #[cfg(feature = "controlled-egress")]
    pub async fn connect_with_policy_purpose(
        &self,
        policy: &EgressPolicy,
        purpose: Option<crate::controlled_egress::EgressPurpose>,
        initial_payload: &[u8],
    ) -> Result<BoxStream> {
        self.validate()?;
        match policy {
            EgressPolicy::Ordinary => self.connect_with_payload(initial_payload).await,
            EgressPolicy::Controlled(context) => {
                let purpose = purpose.unwrap_or_else(|| self.default_controlled_purpose());
                let tcp = crate::controlled_egress::connect_tcp_host_with_context(
                    context,
                    &self.server_host,
                    self.server_port,
                    purpose,
                )
                .await?;
                self.establish(tcp, initial_payload).await
            }
        }
    }
}

impl TransportError {
    /// True when this error is the unified connector's unsupported combination.
    pub fn is_unsupported_config(&self) -> bool {
        matches!(self, Self::Config(ConfigError::UnsupportedCombination))
    }
}
