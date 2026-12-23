//! Test-only helpers: independent protocol peers and certificate fixtures.
//! Nothing here is compiled into the library.
#![allow(dead_code)]

use std::sync::Arc;

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::ServerConfig;
use sha1::{Digest, Sha1};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio_rustls::TlsAcceptor;

// Test-only self-signed CA and leaf certificates/keys generated with OpenSSL.
// None of these credentials are trusted by production code or real services.
pub const CA_DER: &[u8] = include_bytes!("../fixtures/certs/test_ca.der");
pub const UNTRUSTED_CA_DER: &[u8] = include_bytes!("../fixtures/certs/untrusted_ca.der");
pub const LOCALHOST_CERT_DER: &[u8] = include_bytes!("../fixtures/certs/server_localhost.der");
pub const LOCALHOST_KEY_DER: &[u8] = include_bytes!("../fixtures/certs/server_localhost.key.der");
pub const IP_CERT_DER: &[u8] = include_bytes!("../fixtures/certs/server_ip.der");
pub const IP_KEY_DER: &[u8] = include_bytes!("../fixtures/certs/server_ip.key.der");
pub const UNTRUSTED_CERT_DER: &[u8] = include_bytes!("../fixtures/certs/server_untrusted.der");
pub const UNTRUSTED_KEY_DER: &[u8] = include_bytes!("../fixtures/certs/server_untrusted.key.der");

/// Build a TLS server acceptor with explicit test certificate, key and ALPN list.
#[allow(deprecated)] // ring provider without aws-lc native build dependencies
pub fn tls_acceptor(cert_der: &[u8], key_der: &[u8], alpn: &[&[u8]]) -> TlsAcceptor {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("ring supports default protocol versions")
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(cert_der.to_vec())],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_der.to_vec())),
        )
        .expect("valid test certificate and key");
    config.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    TlsAcceptor::from(Arc::new(config))
}

pub fn localhost_acceptor(alpn: &[&[u8]]) -> TlsAcceptor {
    tls_acceptor(LOCALHOST_CERT_DER, LOCALHOST_KEY_DER, alpn)
}

/// Read up to and including CRLFCRLF, one byte at a time, to exercise partial reads.
pub async fn read_http_head<S: AsyncRead + Unpin>(stream: &mut S) -> Result<Vec<u8>, String> {
    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        let n = stream
            .read(&mut byte)
            .await
            .map_err(|e| format!("read header: {e}"))?;
        if n == 0 {
            return Err("EOF while reading HTTP header".into());
        }
        buf.push(byte[0]);
        if buf.ends_with(b"\r\n\r\n") {
            return Ok(buf);
        }
        if buf.len() > 32 * 1024 {
            return Err("HTTP header too large".into());
        }
    }
}

#[derive(Debug, Clone)]
pub struct ClientHandshake {
    pub method: String,
    pub target: String,
    pub version: String,
    pub headers: Vec<(String, String)>,
    pub key: String,
    pub raw: Vec<u8>,
}

impl ClientHandshake {
    pub fn values(&self, name: &str) -> Vec<&str> {
        self.headers
            .iter()
            .filter(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
            .collect()
    }

    pub fn single(&self, name: &str) -> Result<&str, String> {
        let values = self.values(name);
        if values.len() == 1 {
            Ok(values[0])
        } else {
            Err(format!(
                "expected exactly one {name} header, got {values:?}"
            ))
        }
    }
}

/// Parse and strictly validate a WebSocket client opening request. Independent
/// of the library's encoder/validator.
pub fn parse_client_handshake(raw: &[u8]) -> Result<ClientHandshake, String> {
    if !raw.ends_with(b"\r\n\r\n") || !raw.is_ascii() {
        return Err("request header must be ASCII ending in CRLFCRLF".into());
    }
    let text = std::str::from_utf8(raw).map_err(|_| "non-ASCII request".to_string())?;
    let mut lines = text[..text.len() - 4].split("\r\n");
    let request_line = lines.next().ok_or("missing request line")?;
    let parts: Vec<&str> = request_line.split(' ').collect();
    if parts.len() != 3 {
        return Err(format!("malformed request line: {request_line:?}"));
    }
    if parts[0] != "GET" || parts[2] != "HTTP/1.1" {
        return Err(format!("unexpected method/version: {request_line:?}"));
    }
    if !parts[1].starts_with('/') || parts[1].starts_with("//") {
        return Err(format!("request target is not origin-form: {:?}", parts[1]));
    }
    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            return Err("unexpected empty header line".into());
        }
        let (name, value) = line.split_once(':').ok_or("header without colon")?;
        if name.is_empty()
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
        {
            return Err(format!("invalid header name {name:?}"));
        }
        let value = value.trim_matches([' ', '\t']);
        if !value
            .bytes()
            .all(|b| b == b'\t' || (0x20..=0x7e).contains(&b))
        {
            return Err(format!("invalid header value for {name}"));
        }
        headers.push((name.to_string(), value.to_string()));
    }
    let mut handshake = ClientHandshake {
        method: parts[0].to_string(),
        target: parts[1].to_string(),
        version: parts[2].to_string(),
        headers,
        key: String::new(),
        raw: raw.to_vec(),
    };
    let key = handshake.single("sec-websocket-key")?.to_string();
    let decoded = BASE64
        .decode(key.as_bytes())
        .map_err(|_| "Sec-WebSocket-Key is not base64")?;
    if decoded.len() != 16 {
        return Err("Sec-WebSocket-Key does not decode to 16 bytes".into());
    }
    if handshake.single("sec-websocket-version")? != "13" {
        return Err("Sec-WebSocket-Version must be 13".into());
    }
    if !handshake
        .single("upgrade")?
        .eq_ignore_ascii_case("websocket")
    {
        return Err("Upgrade must be websocket".into());
    }
    let connection = handshake.single("connection")?;
    if !connection
        .split(',')
        .any(|token| token.trim().eq_ignore_ascii_case("upgrade"))
    {
        return Err("Connection must contain Upgrade".into());
    }
    if handshake.single("host")?.is_empty() {
        return Err("Host must be nonempty".into());
    }
    if !handshake.values("sec-websocket-extensions").is_empty()
        || !handshake.values("sec-websocket-protocol").is_empty()
    {
        return Err("client unexpectedly offered an extension or subprotocol".into());
    }
    handshake.key = key;
    Ok(handshake)
}

/// Independent RFC 6455 accept computation (SHA-1 + Base64).
pub fn accept_for_key(key: &str) -> String {
    let mut sha1 = Sha1::new();
    sha1.update(key.as_bytes());
    sha1.update(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    BASE64.encode(sha1.finalize())
}

/// Read and validate a client request, then send a fragmented 101 response.
pub async fn accept_client_handshake<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
) -> Result<ClientHandshake, String> {
    let raw = read_http_head(stream).await?;
    let request = parse_client_handshake(&raw)?;
    let response = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: keep-alive, Upgrade\r\nServer: yone-test-peer\r\nSec-WebSocket-Accept: {}\r\n\r\n",
        accept_for_key(&request.key)
    );
    for chunk in response.as_bytes().chunks(3) {
        stream
            .write_all(chunk)
            .await
            .map_err(|e| format!("write 101: {e}"))?;
    }
    stream
        .flush()
        .await
        .map_err(|e| format!("flush 101: {e}"))?;
    Ok(request)
}

/// Encode an unmasked server-to-client frame with minimal length encoding.
pub fn encode_server_frame(fin: bool, opcode: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 10);
    out.push((if fin { 0x80 } else { 0 }) | (opcode & 0x0f));
    let len = payload.len();
    if len <= 125 {
        out.push(len as u8);
    } else if len <= u16::MAX as usize {
        out.push(126);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        out.push(127);
        out.extend_from_slice(&(len as u64).to_be_bytes());
    }
    out.extend_from_slice(payload);
    out
}

#[derive(Debug)]
pub struct ClientFrame {
    pub fin: bool,
    pub opcode: u8,
    pub payload: Vec<u8>,
    pub mask: [u8; 4],
}

/// Read and unmask a client-to-server frame, enforcing the RFC masking rule.
pub async fn read_client_frame<S: AsyncRead + Unpin>(
    stream: &mut S,
) -> Result<ClientFrame, String> {
    let mut head = [0u8; 2];
    stream
        .read_exact(&mut head)
        .await
        .map_err(|e| format!("read frame header: {e}"))?;
    if head[0] & 0x70 != 0 {
        return Err("client frame has reserved bits set".into());
    }
    let fin = head[0] & 0x80 != 0;
    let opcode = head[0] & 0x0f;
    let masked = head[1] & 0x80 != 0;
    if !masked {
        return Err("client frame is not masked".into());
    }
    let short_len = head[1] & 0x7f;
    let len: usize = match short_len {
        0..=125 => short_len as usize,
        126 => {
            let mut ext = [0u8; 2];
            stream
                .read_exact(&mut ext)
                .await
                .map_err(|e| format!("read 126 length: {e}"))?;
            let len = u16::from_be_bytes(ext) as usize;
            if len < 126 {
                return Err("client used non-minimal 126 length".into());
            }
            len
        }
        127 => {
            let mut ext = [0u8; 8];
            stream
                .read_exact(&mut ext)
                .await
                .map_err(|e| format!("read 127 length: {e}"))?;
            let len_u64 = u64::from_be_bytes(ext);
            if len_u64 & (1 << 63) != 0 {
                return Err("client frame length has high bit set".into());
            }
            let len = usize::try_from(len_u64).map_err(|_| "length does not fit usize")?;
            if len < 65536 {
                return Err("client used non-minimal 127 length".into());
            }
            len
        }
        _ => unreachable!(),
    };
    if len > 16 * 1024 * 1024 {
        return Err(format!("unexpectedly large client frame: {len}"));
    }
    let mut mask = [0u8; 4];
    stream
        .read_exact(&mut mask)
        .await
        .map_err(|e| format!("read mask: {e}"))?;
    let mut payload = vec![0u8; len];
    stream
        .read_exact(&mut payload)
        .await
        .map_err(|e| format!("read payload: {e}"))?;
    for (i, byte) in payload.iter_mut().enumerate() {
        *byte ^= mask[i % 4];
    }
    Ok(ClientFrame {
        fin,
        opcode,
        payload,
        mask,
    })
}

/// Read one complete WebSocket-framed application byte count from binary server frames.
pub async fn send_server_binary<S: AsyncWrite + Unpin>(
    stream: &mut S,
    payload: &[u8],
) -> Result<(), String> {
    stream
        .write_all(&encode_server_frame(true, 0x2, payload))
        .await
        .map_err(|e| format!("write binary frame: {e}"))?;
    stream
        .flush()
        .await
        .map_err(|e| format!("flush binary frame: {e}"))
}
