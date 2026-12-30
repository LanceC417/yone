//! `yone-transport`: reusable outbound protocol and transport building blocks.
//!
//! - Strict TLS client builder ([`TlsClientBuilder`]) with certificate and
//!   hostname verification always enabled; no insecure/skip-verify API exists.
//! - RFC 6455 WebSocket client byte stream ([`WebSocketStream`]) with optional
//!   TLS via [`WebSocketConnector`].
//! - Shadowsocks SIP004 AEAD client streams ([`ShadowsocksStream`]) for
//!   `aes-128-gcm`, `aes-256-gcm` and `chacha20-ietf-poly1305`.
//! - Trojan handshake builder/establishment on caller-provided TLS streams.
//! - VLESS v0 TCP request builder and strict response-header reader.
//! - Unified [`TransportConfig`] combining TCP, strict TLS, WebSocket and
//!   protocol handshakes.
//!
//! All streams implement Tokio `AsyncRead`/`AsyncWrite`; use [`box_stream`] to
//! erase a concrete stream into [`BoxStream`]. I/O errors raised by framed
//! streams retain a [`TransportError`] retrievable with
//! [`TransportError::code_of_io`]. Error codes are stable, machine-readable
//! and never contain passwords, UUIDs, salts, keys or remote data.
//!
//! Out of scope: REALITY, Vision/VLESS encryption and flow handling, UDP
//! proxying, server-side listeners, HTTP CONNECT, non-TCP protocols, legacy
//! Shadowsocks stream ciphers, WebSocket extensions/subprotocols, and
//! multiplexing. Only TCP-style byte streams are provided.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod address;
pub mod connector;
#[cfg(feature = "controlled-egress")]
pub mod controlled_egress;
pub mod egress;
pub mod error;
pub mod shadowsocks;
pub mod stream;
pub mod tls;
pub mod trojan;
pub mod vless;
pub mod websocket;

pub use address::TargetAddr;
pub use connector::{OutboundProtocol, TransportConfig, TransportConnector};
#[cfg(feature = "controlled-egress")]
pub use controlled_egress::{
    ControlledEgressContext, ControlledNetwork, ControlledRequest, ControlledStats,
    ControlledTcpStream, ControlledUdpSocket, EgressPurpose, ProtectionError,
};
pub use egress::EgressPolicy;
pub use error::{
    AddressError, ConfigError, Result, ShadowsocksError, TlsError, TransportError, TrojanError,
    VlessError, WebSocketError,
};
pub use shadowsocks::{
    derive_session_key, evp_bytes_to_key, ShadowsocksCipher, ShadowsocksConfig,
    ShadowsocksConnector, ShadowsocksStream, SHADOWSOCKS_MAX_CHUNK_SIZE, SHADOWSOCKS_TAG_LEN,
};
pub use stream::{box_stream, AsyncStream, BoxStream};
pub use tls::{TlsClient, TlsClientBuilder, TokioRustlsStream, TrustAnchors};
pub use trojan::{
    build_trojan_request, establish as establish_trojan, TrojanConfig, TROJAN_CMD_TCP,
};
pub use vless::{
    build_vless_request, establish as establish_vless, read_vless_response, write_vless_request,
    Uuid, VlessConfig, VlessResponse, VLESS_CMD_TCP, VLESS_VERSION,
};
pub use websocket::{
    websocket_accept, WebSocketConfig, WebSocketConnector, WebSocketStream, DEFAULT_MAX_FRAME_SIZE,
    DEFAULT_MAX_HANDSHAKE_SIZE, DEFAULT_MAX_MESSAGE_SIZE,
};
