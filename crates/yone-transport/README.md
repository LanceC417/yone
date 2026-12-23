# yone-transport

Independent, reusable outbound byte-stream transport library for Yone. It provides strict TLS, RFC 6455 WebSocket/WSS, Shadowsocks SIP004 AEAD, Trojan and VLESS TCP clients, plus a unified connector. All streams implement Tokio AsyncRead/AsyncWrite; erase concrete types with BoxStream.

## Security model

- TLS always verifies the certificate chain, hostname/IP SAN and configured ALPN through rustls. The default root set is webpki-roots; TrustAnchors::Platform uses platform roots and TrustAnchors::Custom/with_custom_root supports private CAs. No API disables certificate or hostname checks.
- Trojan and VLESS through TransportConfig use strict WebPKI TLS by default. Shadowsocks is a standalone encrypted protocol and uses plain TCP by default. WebSocketConnector::new also uses strict WebPKI TLS by default.
- Passwords, UUIDs, keys and salts are redacted from Debug output. Error Display contains only a stable error code; it does not include peer bytes, decrypted data, credentials or cryptographic material. I/O errors from framed streams retain TransportError through TransportError::code_of_io.
- Broker/router logic must reject unsupported VLESS flow values before calling this crate.

## Public API and usage

| Area | Entry points |
| --- | --- |
| Stream | AsyncStream, BoxStream, box_stream |
| Address | TargetAddr::domain / from_host / ip; encode_socks, encode_vless_addr |
| TLS | TlsClientBuilder, TlsClient, TrustAnchors, TokioRustlsStream, box_stream |
| WebSocket | WebSocketConfig, WebSocketConnector, WebSocketStream, websocket_accept |
| Shadowsocks | ShadowsocksCipher, ShadowsocksConfig, ShadowsocksStream, ShadowsocksConnector, evp_bytes_to_key, derive_session_key |
| Trojan | TrojanConfig, build_trojan_request, establish_trojan |
| VLESS | Uuid, VlessConfig, VlessResponse, build_vless_request, write_vless_request, read_vless_response, establish_vless |
| Unified | TransportConfig (alias TransportConnector), OutboundProtocol |

### Strict TLS

```rust,no_run
use yone_transport::{box_stream, BoxStream, TargetAddr, TlsClientBuilder};

async fn example(root_der: &[u8]) -> Result<BoxStream, Box<dyn std::error::Error>> {
    let tls = TlsClientBuilder::new("example.com")?
        .alpn_protocols(["http/1.1"])?
        // First custom root replaces the default store; more roots may be appended.
        .with_custom_root(root_der)
        .build()?;
    let tcp = tokio::net::TcpStream::connect(("example.com", 443)).await?;
    let stream = tls.connect(tcp).await?;
    Ok(box_stream(stream))
}
```

TlsClientBuilder::new accepts a DNS name or IP literal. .server_name(...) overrides the verified name explicitly. It does not disable verification. TlsClient::connect<S>(stream) wraps any S: AsyncRead + AsyncWrite + Unpin + Send + 'static and returns TokioRustlsStream<S>; no TCP stack is required. TlsClient::connect_tcp(TcpStream) is also provided. The default trust set is WebPKI; use .with_platform_roots() or .trust_anchors(TrustAnchors::Platform) for the OS trust store.

### WebSocket and WSS

```rust,no_run
use yone_transport::{BoxStream, WebSocketConfig, WebSocketConnector, WebSocketStream};

async fn wrap<S>(stream: S, host: &str, port: u16) -> Result<WebSocketStream<S>, Box<dyn std::error::Error>>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let config = WebSocketConfig::for_host("/chat", host, port)?;
    let ws = WebSocketStream::handshake(stream, &config).await?;
    Ok(ws)
}

async fn connect_wss() -> Result<BoxStream, Box<dyn std::error::Error>> {
    let stream = WebSocketConnector::new("example.com", 443, "/chat")?.connect().await?;
    Ok(stream)
}
```

WebSocketConfig::new takes an explicit request path and Host header; both are strictly validated against CRLF/request smuggling and invalid authorities. The client sends a random Sec-WebSocket-Key and strictly checks the 101 response, Upgrade, Connection, and constant-time Sec-WebSocket-Accept. It rejects extensions and subprotocols it did not offer. Outgoing frames are masked and chunked into binary frames. Incoming binary, text and continuation data are delivered as an ordered byte stream; ping receives an automatic masked pong, pong is ignored, close is echoed and terminates the stream, and masked server frames, reserved bits, non-canonical lengths and oversized frames/messages fail closed. WebSocketConnector has explicit .without_tls() for ws:// and .with_tls(custom_client) for private CAs. Per RFC 6455 clients reject masked server frames; see the note below.

### Shadowsocks AEAD

```rust,no_run
use yone_transport::{BoxStream, ShadowsocksConfig, ShadowsocksConnector, TargetAddr};

async fn example() -> Result<BoxStream, Box<dyn std::error::Error>> {
    let config = ShadowsocksConfig::new("chacha20-ietf-poly1305", "password")?;
    let target = TargetAddr::domain("upstream.example", 443)?;
    let stream = ShadowsocksConnector::new("proxy.example", 8388, config)?.connect(&target).await?;
    Ok(stream)
}
```

The three supported names are aes-128-gcm, aes-256-gcm and chacha20-ietf-poly1305. Unknown ciphers (including case variants and legacy stream ciphers) are rejected with TRANSPORT_SS_UNSUPPORTED_CIPHER; there is no plaintext fallback. The client derives the master key with standard EVP_BytesToKey MD5, generates a fresh random salt per direction, derives subkeys with HKDF-SHA1 (info ss-subkey), and uses little-endian 96-bit nonce starting at zero. Each first write carries ATYP+address+port followed by payload without extra padding. Subsequent writes split into independently sealed chunks of at most 0x3fff bytes, each preceded by a sealed two-byte big-endian length. Reads validate lengths, tags, bounds and truncation; authentication failure or invalid length closes the stream permanently.

ShadowsocksStream::new(inner, config, target) is available for already-connected streams. AEAD chunks are independently authenticated: bytes from earlier valid chunks may already have been returned before a later corrupted chunk is detected; no bytes from the failing chunk are released.

### Trojan

```rust,no_run
use yone_transport::{establish_trojan, TargetAddr, TlsClientBuilder, TrojanConfig};

async fn example() -> Result<(), Box<dyn std::error::Error>> {
    let tls = TlsClientBuilder::new("front.example")?.build()?;
    let tcp = tokio::net::TcpStream::connect(("front.example", 443)).await?;
    let secure = tls.connect(tcp).await?;
    let config = TrojanConfig::new("password")?;
    let target = TargetAddr::domain("upstream.example", 80)?;
    let mut stream = establish_trojan(secure, &config, &target, b"early data").await?;
    use tokio::io::AsyncWriteExt;
    stream.write_all(b" later data").await?;
    Ok(())
}
```

build_trojan_request(password, target, initial_payload) returns the wire prefix: lowercase SHA224(password) as 56 hex bytes, CRLF, command 0x01, SOCKS-style target address and port, CRLF, then optional initial payload. establish_trojan writes prefix+initial payload in one write, flushes and returns the stream. Trojan has no server response header. Callers use TLS above it; the unified connector enforces that automatically.

### VLESS

```rust,no_run
use yone_transport::{establish_vless, TargetAddr, VlessConfig};

async fn example<S>(base: S) -> Result<S, Box<dyn std::error::Error>>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let config = VlessConfig::new("b831381d-6324-4d53-ad4f-8cda48b30811")?;
    let target = TargetAddr::domain("upstream.example", 443)?;
    Ok(establish_vless(base, &config, &target, b"early data").await?)
}
```

Uuid parsing accepts only canonical 8-4-4-4-12 hexadecimal text (upper or lower case); braces, URN prefixes, whitespace and non-hex are rejected. VLESS version 0 request layout is version=0, 16-byte UUID, addons length 0, command 1 (TCP), big-endian port, ATYP+address (IPv4=1, domain=2 with length prefix, IPv6=3 without a length prefix). The response reader requires version 0, reads addons length and skips those bytes, fails closed on nonzero version or truncation, and leaves application data unread. establish_vless sends request+initial payload, consumes the response header and returns the stream positioned at application bytes. Use establish_vless on plain TCP, TLS, WS or WSS streams; no REALITY/Vision or flow handling is implemented.

### Unified connector

```rust,no_run
use yone_transport::{OutboundProtocol, TargetAddr, TransportConfig, TrojanConfig, VlessConfig};

fn examples(host: &str, port: u16) -> Result<(), Box<dyn std::error::Error>> {
    let target = TargetAddr::domain("upstream.example", 443)?;
    // TCP -> strict TLS -> Trojan handshake. Default WebPKI trust.
    let trojan = TransportConfig::new(host, port, OutboundProtocol::Trojan {
        config: TrojanConfig::new("password")?,
        target: target.clone(),
    })?;
    let _trojan = trojan;
    // TCP -> optional strict TLS -> optional WS -> VLESS handshake.
    let vless = TransportConfig::new(host, port, OutboundProtocol::Vless {
        config: VlessConfig::new("b831381d-6324-4d53-ad4f-8cda48b30811")?,
        target,
    })?
    .without_tls() // remove default TLS for raw TCP or plain WS
    .with_websocket_path("/ws")?;
    vless.validate()?;
    let _vless = vless;
    Ok(())
}
```

## Tests

From the workspace worktree, with the shared target directory:

```sh
CARGO_TARGET_DIR="$PWD/target" cargo test -p yone-transport --offline
CARGO_TARGET_DIR="$PWD/target" cargo clippy -p yone-transport --all-targets --offline -- -D warnings
CARGO_TARGET_DIR="$PWD/target" cargo fmt -p yone-transport -- --check
```

The suite uses only local Tokio TCP/DuplexStream loopback peers and test-only certificates under tests/fixtures (server and CA certificates plus test-only server keys; production code embeds no certificates or private keys). It covers 35 unit tests and 39 integration tests:

- tests/tls.rs (7): strict custom-root TLS+ALPN echo, arbitrary-stream wrapping and IP SAN, explicit SNI override verification, untrusted chain rejection, WebPKI default rejection of private CA, hostname mismatch, ALPN mismatch.
- tests/websocket.rs (9): masked client framing and fragmented binary/text echo with short reads/writes, ping/pong and close handshake, 7/16/64-bit length boundaries, strict 101 validation, malformed frame rejection, plain WS and WSS echo, WSS default-trust rejection.
- tests/shadowsocks.rs (11): independent reference peer implemented directly on md5/hkdf/sha1/ring; EVP/HKDF vectors, all three ciphers with 70KB payload and awkward chunk splits, fresh salts, strict cipher rejection, tamper/truncation/invalid-length fail-closed checks, direct TCP connector echo, unified connector with initial payload for all three ciphers.
- tests/protocols.rs (12): independent SHA224 and wire vectors for Trojan, Trojan over TLS, VLESS strict UUID/layout/addons/truncation checks, direct VLESS establishment, unified Trojan over strict TLS and rejection of a private CA under default trust, unified VLESS over raw TCP/custom-root TLS/WSS, unsupported layer combinations and invalid host rejection.

No test contacts the public Internet.

## Known limitations and non-claims

- Independent local peers validate wire behavior; there is no external interoperability certification against third-party Shadowsocks/Trojan/VLESS servers. Only the specified TCP byte-stream profiles are claimed.
- Only Shadowsocks SIP004 AEAD with aes-128-gcm, aes-256-gcm and chacha20-ietf-poly1305 is supported. Legacy stream ciphers, other AEAD ciphers, UDP, SIP003 plugins and server implementations are out of scope. SIP004 latest generic-EIH/PSK options are not implemented. SIP004 does not define response-salt replay rejection: the client sends fresh random salts per direction and rejects nonce reuse within a connection, but maintains no cross-connection response-salt cache and claims no anti-replay against a captured response stream.
- VLESS supports version 0 with TCP command and no addons in requests. Response addons are skipped. REALITY, Vision, VLESS encryption, flow negotiation/rejection (caller must reject unsupported flow in its own configuration layer), UDP and MUX are not implemented.
- Trojan is the classic SHA224 password request over TLS; no extra transport obfuscation or server implementation.
- WebSocket supports client masking, binary/text/continuation data, ping/pong/close, optional strict TLS, and bounded frames/messages. Extensions (permessage-deflate), subprotocol negotiation, WebSocket servers and HTTP/2 extended CONNECT are not implemented. Text is UTF-8 validated incrementally across fragments. RFC 6455 requires clients to reject *masked* server frames, and this client does; unmasked server frames are accepted as required. The assignment text said "reject unmasked server frames", which conflicts with RFC 6455; we followed the RFC.
- TLS client certificates (mTLS) and custom cryptographic providers beyond the default ring provider are not exposed. ALPN is offered and checked by the peer; this library does not force a particular application protocol beyond the configured list.
- No HTTP CONNECT helper, DNS resolution abstraction, proxy chaining, UDP, multiplexing, server listeners, or Yone runtime/FFI integration code lives in this crate. The unified connector uses tokio TCP hostname resolution.
- Errors intentionally expose stable codes and no secrets/remote payload; callers logging std::error::Error::source chain should still treat it as sensitive diagnostic information.
