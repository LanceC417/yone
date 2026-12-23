//! Trojan client handshake. Trojan runs on top of TLS; this module sends the
//! authentication/target header and returns the established byte stream.

use std::fmt;

use sha2::{Digest, Sha224};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use zeroize::Zeroizing;

use crate::address::TargetAddr;
use crate::error::{Result, TrojanError};

/// Trojan request command byte for TCP stream (`CONNECT`).
pub const TROJAN_CMD_TCP: u8 = 0x01;
const SHA224_HEX_LEN: usize = 56;

fn sha224_hex(password: &[u8]) -> Zeroizing<Vec<u8>> {
    let digest = Sha224::digest(password);
    let mut out = Zeroizing::new(vec![0u8; SHA224_HEX_LEN]);
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for (i, byte) in digest.iter().enumerate() {
        out[i * 2] = HEX[(byte >> 4) as usize];
        out[i * 2 + 1] = HEX[(byte & 0x0F) as usize];
    }
    out
}

/// Pure Trojan request builder:
/// `hex(SHA224(password)) || CRLF || 0x01 || SOCKS5-style address || CRLF || initial_payload`.
///
/// The address is encoded as ATYP + address + big-endian port (exactly as in
/// SOCKS5/SIP004). An empty password is rejected. No extra bytes or padding are
/// inserted; `initial_payload` is appended verbatim and may be empty.
pub fn build_trojan_request(
    password: &str,
    target: &TargetAddr,
    initial_payload: &[u8],
) -> Result<Vec<u8>> {
    if password.is_empty() {
        return Err(TrojanError::InvalidPassword.into());
    }
    let hash = sha224_hex(password.as_bytes());
    let mut out = Vec::with_capacity(SHA224_HEX_LEN + 2 + 1 + 259 + 2 + initial_payload.len());
    out.extend_from_slice(&hash);
    out.extend_from_slice(b"\r\n");
    out.push(TROJAN_CMD_TCP);
    target.encode_socks(&mut out);
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(initial_payload);
    Ok(out)
}

/// Sentinel bytes that begin every Trojan request header.
pub const TROJAN_CRLF: &[u8; 2] = b"\r\n";

/// Validated Trojan client authentication material.
///
/// Holds only the SHA-224 hex credential (zeroized on drop) and never exposes
/// it through `Debug`, `Display` or errors.
#[derive(Clone)]
pub struct TrojanConfig {
    auth_hex: Zeroizing<Vec<u8>>,
}

impl fmt::Debug for TrojanConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TrojanConfig { password: <redacted> }")
    }
}

impl TrojanConfig {
    /// Validate and derive the authentication credential from `password`.
    /// An empty password returns [`TrojanError::InvalidPassword`].
    pub fn new(password: impl AsRef<str>) -> Result<Self> {
        let password = password.as_ref();
        if password.is_empty() {
            return Err(TrojanError::InvalidPassword.into());
        }
        Ok(Self {
            auth_hex: sha224_hex(password.as_bytes()),
        })
    }

    /// Build the Trojan request bytes (header plus optional initial payload).
    pub fn request(&self, target: &TargetAddr, initial_payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(SHA224_HEX_LEN + 2 + 1 + 259 + 2 + initial_payload.len());
        out.extend_from_slice(&self.auth_hex);
        out.extend_from_slice(b"\r\n");
        out.push(TROJAN_CMD_TCP);
        target.encode_socks(&mut out);
        out.extend_from_slice(b"\r\n");
        out.extend_from_slice(initial_payload);
        out
    }
}

/// Send the Trojan request for `target` over an already-established transport
/// (normally a verified TLS stream) and return that same stream.
///
/// `initial_payload` is appended after the request header and written in the
/// same `write_all` call so header and first application bytes can share one
/// write. Trojan has no server acknowledgement: success means the request was
/// flushed to the transport, not that the remote target accepted the data.
pub async fn establish<S>(
    mut stream: S,
    config: &TrojanConfig,
    target: &TargetAddr,
    initial_payload: &[u8],
) -> Result<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let request = config.request(target, initial_payload);
    stream.write_all(&request).await?;
    stream.flush().await?;
    Ok(stream)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha224_known_vectors() {
        // NIST SHA-224("abc") = 23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7
        let abc = sha224_hex(b"abc");
        assert_eq!(abc.len(), 56);
        assert_eq!(
            &abc[..],
            b"23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7"
        );
        // SHA-224("password") = d63dc919e201d7bc4c825630d2cf25fdc93d4b2f0d46706d29038d01
        let pwd = sha224_hex(b"password");
        assert_eq!(
            &pwd[..],
            b"d63dc919e201d7bc4c825630d2cf25fdc93d4b2f0d46706d29038d01"
        );
    }

    #[test]
    fn request_layout_for_domain_ipv4_ipv6() {
        let pwd = "password";
        let hash = "d63dc919e201d7bc4c825630d2cf25fdc93d4b2f0d46706d29038d01";
        let target = TargetAddr::domain("example.com", 443).unwrap();
        let req = build_trojan_request(pwd, &target, b"").unwrap();
        let mut expected = Vec::new();
        expected.extend_from_slice(hash.as_bytes());
        expected.extend_from_slice(b"\r\n");
        expected.push(1);
        expected.push(3);
        expected.push(11);
        expected.extend_from_slice(b"example.com");
        expected.extend_from_slice(&443u16.to_be_bytes());
        expected.extend_from_slice(b"\r\n");
        assert_eq!(req, expected);
        assert_eq!(req.len(), 56 + 2 + 1 + 1 + 1 + 11 + 2 + 2);

        let v4 = TargetAddr::ip("93.184.216.34".parse().unwrap(), 80).unwrap();
        let req4 = build_trojan_request(pwd, &v4, b"hello").unwrap();
        let mut expected4 = Vec::new();
        expected4.extend_from_slice(hash.as_bytes());
        expected4.extend_from_slice(b"\r\n\x01\x01");
        expected4.extend_from_slice(&[93, 184, 216, 34]);
        expected4.extend_from_slice(&80u16.to_be_bytes());
        expected4.extend_from_slice(b"\r\nhello");
        assert_eq!(req4, expected4);

        let v6 = TargetAddr::ip("2001:db8::1".parse().unwrap(), 8443).unwrap();
        let req6 = build_trojan_request(pwd, &v6, b"").unwrap();
        let mut expected6 = Vec::new();
        expected6.extend_from_slice(hash.as_bytes());
        expected6.extend_from_slice(b"\r\n\x01\x04");
        expected6.extend_from_slice(
            &"2001:db8::1"
                .parse::<std::net::Ipv6Addr>()
                .unwrap()
                .octets(),
        );
        expected6.extend_from_slice(&8443u16.to_be_bytes());
        expected6.extend_from_slice(b"\r\n");
        assert_eq!(req6, expected6);
    }

    #[test]
    fn config_matches_pure_builder_and_redacts_password() {
        let cfg = TrojanConfig::new("password").unwrap();
        let target = TargetAddr::domain("example.com", 80).unwrap();
        assert_eq!(
            cfg.request(&target, b"xyz"),
            build_trojan_request("password", &target, b"xyz").unwrap()
        );
        let debug = format!("{cfg:?}");
        assert!(!debug.contains("d63dc919"));
        assert!(debug.contains("redacted"));
        assert_eq!(
            TrojanConfig::new("").unwrap_err().code(),
            "TRANSPORT_TROJAN_INVALID_PASSWORD"
        );
        assert_eq!(
            build_trojan_request("", &target, b"").unwrap_err().code(),
            "TRANSPORT_TROJAN_INVALID_PASSWORD"
        );
    }
}
