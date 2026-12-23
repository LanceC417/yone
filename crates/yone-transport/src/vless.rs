//! VLESS client protocol (version 0, TCP command only).
//!
//! Supports composing with caller-provided transports such as raw TCP, strict
//! TLS or WebSocket/TLS. No REALITY, Vision, encryption layer or flow handling
//! is implemented: callers must reject non-empty/unsupported `flow` values
//! before connecting this crate.

use std::fmt;
use std::str::FromStr;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::address::TargetAddr;
use crate::error::{Result, VlessError};

/// VLESS protocol version implemented here.
pub const VLESS_VERSION: u8 = 0x00;
/// VLESS command for TCP.
pub const VLESS_CMD_TCP: u8 = 0x01;

/// Strict 128-bit VLESS user identifier.
///
/// Only canonical hyphenated RFC 4122 text form is accepted (`8-4-4-4-12`
/// hexadecimal digits, ASCII case-insensitive). Braces, `urn:` prefixes,
/// missing/extra hyphens, whitespace and non-hex characters are rejected.
/// `Debug` is redacted because a VLESS UUID is a bearer credential.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Uuid([u8; 16]);

impl Uuid {
    /// Strictly parse a 36-character hyphenated UUID.
    pub fn parse_str(text: &str) -> std::result::Result<Self, VlessError> {
        let bytes = text.as_bytes();
        if bytes.len() != 36 {
            return Err(VlessError::InvalidUuid);
        }
        let mut out = [0u8; 16];
        let mut nibble_index = 0usize;
        for (i, &b) in bytes.iter().enumerate() {
            if matches!(i, 8 | 13 | 18 | 23) {
                if b != b'-' {
                    return Err(VlessError::InvalidUuid);
                }
                continue;
            }
            let nibble = match b {
                b'0'..=b'9' => b - b'0',
                b'a'..=b'f' => b - b'a' + 10,
                b'A'..=b'F' => b - b'A' + 10,
                _ => return Err(VlessError::InvalidUuid),
            };
            if nibble_index.is_multiple_of(2) {
                out[nibble_index / 2] = nibble << 4;
            } else {
                out[nibble_index / 2] |= nibble;
            }
            nibble_index += 1;
        }
        if nibble_index != 32 {
            return Err(VlessError::InvalidUuid);
        }
        Ok(Self(out))
    }

    /// Raw 16-byte UUID value.
    pub fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }

    /// Canonical lowercase hyphenated text form.
    pub fn to_canonical_string(&self) -> String {
        let mut out = String::with_capacity(36);
        for (i, byte) in self.0.iter().enumerate() {
            if matches!(i, 4 | 6 | 8 | 10) {
                out.push('-');
            }
            use std::fmt::Write as _;
            let _ = write!(out, "{byte:02x}");
        }
        out
    }
}

impl fmt::Debug for Uuid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Uuid(<redacted>)")
    }
}

impl FromStr for Uuid {
    type Err = VlessError;

    fn from_str(text: &str) -> std::result::Result<Self, Self::Err> {
        Self::parse_str(text)
    }
}

/// Validated VLESS client configuration. The UUID is never printed.
#[derive(Clone)]
pub struct VlessConfig {
    uuid: Uuid,
}

impl fmt::Debug for VlessConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("VlessConfig { uuid: <redacted> }")
    }
}

impl VlessConfig {
    /// Parse and validate a VLESS UUID.
    pub fn new(uuid: impl AsRef<str>) -> Result<Self> {
        Ok(Self {
            uuid: Uuid::parse_str(uuid.as_ref())?,
        })
    }

    /// Build from an already parsed UUID.
    pub fn from_uuid(uuid: Uuid) -> Self {
        Self { uuid }
    }

    /// Build a VLESS TCP request header (without payload).
    pub fn request(&self, target: &TargetAddr) -> Vec<u8> {
        build_vless_request(&self.uuid, target)
    }
}

/// Pure builder for a VLESS TCP request:
/// `version(0) || uuid(16) || addons_len(0) || command(1=TCP) || port(BE u16) || ATYP+address`.
///
/// VLESS encodes IPv4 as ATYP 1, domains as ATYP 2 (length-prefixed) and IPv6
/// as ATYP 3; the port precedes the address. No payload is appended here.
pub fn build_vless_request(uuid: &Uuid, target: &TargetAddr) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + 16 + 1 + 1 + 2 + 1 + 1 + 255);
    out.push(VLESS_VERSION);
    out.extend_from_slice(uuid.as_bytes());
    out.push(0); // addons length = 0
    out.push(VLESS_CMD_TCP);
    out.extend_from_slice(&target.port().to_be_bytes());
    target.encode_vless_addr(&mut out);
    out
}

/// Accepted VLESS response header metadata (the addon bytes are discarded).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VlessResponse {
    /// Response version; always 0 when accepted.
    pub version: u8,
    /// Number of addon bytes skipped after the length byte.
    pub addons_len: u8,
}

/// Read and strictly validate a VLESS response header from `stream`:
/// version must be `0`, then one addon-length byte and that many addon bytes
/// are consumed and discarded. Extra application bytes are left unread in the
/// stream. EOF/truncation yields [`VlessError::TruncatedResponse`]; a non-zero
/// version yields [`VlessError::InvalidResponseVersion`].
pub async fn read_vless_response<S: AsyncRead + Unpin>(stream: &mut S) -> Result<VlessResponse> {
    let mut version = [0u8; 1];
    stream.read_exact(&mut version).await.map_err(|err| {
        if err.kind() == std::io::ErrorKind::UnexpectedEof {
            VlessError::TruncatedResponse.into()
        } else {
            crate::error::TransportError::Io(err)
        }
    })?;
    if version[0] != VLESS_VERSION {
        return Err(VlessError::InvalidResponseVersion.into());
    }
    let mut addons_len = [0u8; 1];
    stream.read_exact(&mut addons_len).await.map_err(|err| {
        if err.kind() == std::io::ErrorKind::UnexpectedEof {
            VlessError::TruncatedResponse.into()
        } else {
            crate::error::TransportError::Io(err)
        }
    })?;
    if addons_len[0] > 0 {
        let mut discarded = [0u8; 255];
        stream
            .read_exact(&mut discarded[..addons_len[0] as usize])
            .await
            .map_err(|err| {
                if err.kind() == std::io::ErrorKind::UnexpectedEof {
                    VlessError::TruncatedResponse.into()
                } else {
                    crate::error::TransportError::Io(err)
                }
            })?;
    }
    Ok(VlessResponse {
        version: version[0],
        addons_len: addons_len[0],
    })
}

/// Write the VLESS request header (plus optional initial payload in the same
/// write) to `stream` and flush it.
pub async fn write_vless_request<S: AsyncWrite + Unpin>(
    stream: &mut S,
    config: &VlessConfig,
    target: &TargetAddr,
    initial_payload: &[u8],
) -> Result<()> {
    let header = config.request(target);
    if initial_payload.is_empty() {
        stream.write_all(&header).await?;
    } else {
        let mut first_write = Vec::with_capacity(header.len() + initial_payload.len());
        first_write.extend_from_slice(&header);
        first_write.extend_from_slice(initial_payload);
        stream.write_all(&first_write).await?;
    }
    stream.flush().await?;
    Ok(())
}

/// Establish a VLESS session over an already-connected transport: send the
/// request for `target` (and optional initial payload), read/validate the
/// server response header, and return the stream positioned at application
/// data. Fails closed on unexpected version or truncated response.
pub async fn establish<S>(
    mut stream: S,
    config: &VlessConfig,
    target: &TargetAddr,
    initial_payload: &[u8],
) -> Result<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    write_vless_request(&mut stream, config, target, initial_payload).await?;
    let _response = read_vless_response(&mut stream).await?;
    Ok(stream)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "b831381d-6324-4d53-ad4f-8cda48b30811";

    #[test]
    fn uuid_strict_parsing() {
        let uuid = Uuid::parse_str(SAMPLE).unwrap();
        assert_eq!(uuid.as_bytes()[0], 0xb8);
        assert_eq!(uuid.as_bytes()[15], 0x11);
        assert_eq!(uuid.to_canonical_string(), SAMPLE);
        let upper = SAMPLE.to_ascii_uppercase();
        assert_eq!(Uuid::parse_str(&upper).unwrap(), uuid);
        assert_eq!(SAMPLE.parse::<Uuid>().unwrap(), uuid);
        let debug = format!("{uuid:?}");
        assert!(!debug.contains("b831381d") && debug.contains("redacted"));
        let cfg = VlessConfig::new(SAMPLE).unwrap();
        assert!(!format!("{cfg:?}").contains("b831381d"));
    }

    #[test]
    fn uuid_rejects_every_non_canonical_form() {
        let mut invalid = vec![
            "".to_string(),
            "b831381d63244d53ad4f8cda48b30811".to_string(),
            "{b831381d-6324-4d53-ad4f-8cda48b30811}".to_string(),
            "urn:uuid:b831381d-6324-4d53-ad4f-8cda48b30811".to_string(),
            format!("{SAMPLE} "),
            format!(" {SAMPLE}"),
            format!("0x{SAMPLE}"),
            format!("{SAMPLE}0"),
            SAMPLE.replace('-', "").replacen("b831381d", "b831381d-", 1),
        ];
        for pos in [8usize, 13, 18, 23] {
            let mut chars: Vec<char> = SAMPLE.chars().collect();
            chars[pos] = '_';
            invalid.push(chars.into_iter().collect());
        }
        invalid.push(SAMPLE.replacen('b', "g", 1));
        invalid.push(SAMPLE.replacen('1', "１", 1)); // full-width digit
        for bad in invalid {
            let err = Uuid::parse_str(&bad).unwrap_err();
            assert_eq!(
                err.code(),
                "TRANSPORT_VLESS_INVALID_UUID",
                "accepted {bad:?}"
            );
            assert_eq!(
                VlessConfig::new(&bad).unwrap_err().code(),
                "TRANSPORT_VLESS_INVALID_UUID"
            );
        }
    }

    #[test]
    fn request_bytes_layout_for_ipv4_domain_ipv6() {
        let uuid = Uuid::parse_str(SAMPLE).unwrap();
        // IPv4
        let target = TargetAddr::ip("1.2.3.4".parse().unwrap(), 8080).unwrap();
        let req = build_vless_request(&uuid, &target);
        let mut expected = vec![0u8];
        expected.extend_from_slice(uuid.as_bytes());
        expected.extend_from_slice(&[0, 1, 0x1f, 0x90, 1, 1, 2, 3, 4]);
        assert_eq!(req, expected);
        // Domain (ATYP 2)
        let target = TargetAddr::domain("example.com", 443).unwrap();
        let req = build_vless_request(&uuid, &target);
        let mut expected = vec![0u8];
        expected.extend_from_slice(uuid.as_bytes());
        expected.extend_from_slice(&[0, 1, 0x01, 0xbb, 2, 11]);
        expected.extend_from_slice(b"example.com");
        assert_eq!(req, expected);
        // IPv6 (ATYP 3) followed by port already preceding
        let target = TargetAddr::ip("2001:db8::1".parse().unwrap(), 443).unwrap();
        let req = build_vless_request(&uuid, &target);
        assert_eq!(req[0], 0);
        // VLESS IPv6 addresses are ATYP 3 followed directly by 16 raw octets.
        assert_eq!(&req[17..22], &[0, 1, 0x01, 0xbb, 3]);
        assert_eq!(
            &req[22..],
            &"2001:db8::1"
                .parse::<std::net::Ipv6Addr>()
                .unwrap()
                .octets()
        );
        assert_eq!(req.len(), 1 + 16 + 1 + 1 + 2 + 1 + 16);
    }

    #[tokio::test]
    async fn response_header_reads_and_skips_addons_then_leaves_payload() {
        let mut wire = Vec::new();
        wire.extend_from_slice(&[0u8, 3, b'a', b'b', b'c']);
        wire.extend_from_slice(b"hello payload");
        let mut cursor = std::io::Cursor::new(wire);
        let response = read_vless_response(&mut cursor).await.unwrap();
        assert_eq!(
            response,
            VlessResponse {
                version: 0,
                addons_len: 3
            }
        );
        let mut rest = Vec::new();
        cursor.read_to_end(&mut rest).await.unwrap();
        assert_eq!(rest, b"hello payload");

        let mut zero_addons = std::io::Cursor::new(vec![0u8, 0, b'x', b'y']);
        assert_eq!(
            read_vless_response(&mut zero_addons).await.unwrap(),
            VlessResponse {
                version: 0,
                addons_len: 0
            }
        );
        let mut rest = Vec::new();
        zero_addons.read_to_end(&mut rest).await.unwrap();
        assert_eq!(rest, b"xy");
    }

    #[tokio::test]
    async fn response_rejects_bad_version_and_truncation() {
        let mut bad = std::io::Cursor::new(vec![1u8, 0]);
        assert_eq!(
            read_vless_response(&mut bad).await.unwrap_err().code(),
            "TRANSPORT_VLESS_INVALID_RESPONSE_VERSION"
        );
        let mut bad2 = std::io::Cursor::new(vec![2u8, 200]);
        assert_eq!(
            read_vless_response(&mut bad2).await.unwrap_err().code(),
            "TRANSPORT_VLESS_INVALID_RESPONSE_VERSION"
        );
        for truncated in [vec![], vec![0u8], vec![0u8, 3, b'a', b'b'], vec![0u8, 200]] {
            let mut cursor = std::io::Cursor::new(truncated);
            assert_eq!(
                read_vless_response(&mut cursor).await.unwrap_err().code(),
                "TRANSPORT_VLESS_TRUNCATED_RESPONSE"
            );
        }
    }

    #[tokio::test]
    async fn establish_writes_request_and_parses_response_over_duplex() {
        let uuid = SAMPLE;
        let cfg = VlessConfig::new(uuid).unwrap();
        let target = TargetAddr::domain("example.com", 80).unwrap();
        let (client, mut server) = tokio::io::duplex(1024);
        let target_clone = target.clone();
        let server_task = tokio::spawn(async move {
            let mut received = vec![0u8; 1 + 16 + 1 + 1 + 2 + 1 + 1 + 11];
            server.read_exact(&mut received).await.unwrap();
            let mut expected = vec![0u8];
            expected.extend_from_slice(Uuid::parse_str(uuid).unwrap().as_bytes());
            expected.extend_from_slice(&[0, 1, 0, 80, 2, 11]);
            expected.extend_from_slice(b"example.com");
            assert_eq!(received, expected);
            let mut payload = vec![0u8; 4];
            server.read_exact(&mut payload).await.unwrap();
            assert_eq!(payload, b"ping");
            server
                .write_all(&[0, 2, b'o', b'k', b'p', b'o', b'n', b'g'])
                .await
                .unwrap();
            server.flush().await.unwrap();
        });
        let mut stream = establish(client, &cfg, &target_clone, b"ping")
            .await
            .unwrap();
        server_task.await.unwrap();
        let mut rest = Vec::new();
        stream.read_to_end(&mut rest).await.unwrap();
        assert_eq!(rest, b"pong");
    }
}
