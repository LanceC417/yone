//! Validated target addresses and protocol address encodings.

use std::fmt;
use std::net::{IpAddr, Ipv6Addr};

use crate::error::{AddressError, Result};

/// A validated host before being paired with a port.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ParsedHost {
    Ip(IpAddr),
    Domain(String),
}

/// Returns true when the last DNS label ends in at least one ASCII letter.
///
/// Rejecting all-numeric final labels avoids ambiguity between DNS names and
/// abbreviated IPv4 literals (for example `2130706433` or `127.1`), which
/// resolver libraries may interpret as addresses.
fn has_alpha_tld(name: &str) -> bool {
    name.rsplit('.')
        .next()
        .is_some_and(|label| label.bytes().any(|b| b.is_ascii_alphabetic()))
}

/// Strict DNS hostname validation (ASCII, dot-separated LDH labels).
///
/// * 1..=253 bytes total, labels 1..=63 bytes
/// * only ASCII alphanumeric and hyphen inside labels
/// * labels start and end with an alphanumeric character
/// * no empty labels (thus no leading/trailing dot or `..`)
/// * final label must contain an ASCII letter (not an abbreviated IPv4 form)
pub(crate) fn is_valid_dns_name(name: &str) -> bool {
    if name.is_empty() || name.len() > 253 || !name.is_ascii() {
        return false;
    }
    for label in name.split('.') {
        let bytes = label.as_bytes();
        if bytes.is_empty() || bytes.len() > 63 {
            return false;
        }
        if !bytes[0].is_ascii_alphanumeric() || !bytes[bytes.len() - 1].is_ascii_alphanumeric() {
            return false;
        }
        if !bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
        {
            return false;
        }
    }
    has_alpha_tld(name)
}

/// Normalize a DNS name to lowercase ASCII after strict validation.
pub(crate) fn normalize_dns(name: &str) -> std::result::Result<String, AddressError> {
    if !is_valid_dns_name(name) {
        return Err(AddressError::InvalidHost);
    }
    Ok(name.to_ascii_lowercase())
}

/// Parse a DNS name or IPv4/IPv6 literal, accepting brackets around IPv6.
///
/// IPv6 zone identifiers are rejected. DNS results are lowercased.
pub(crate) fn parse_host(raw: &str) -> std::result::Result<ParsedHost, AddressError> {
    if raw.is_empty() || raw != raw.trim() {
        return Err(AddressError::InvalidHost);
    }
    let inner = if let Some(rest) = raw.strip_prefix('[') {
        let Some(inner) = rest.strip_suffix(']') else {
            return Err(AddressError::InvalidHost);
        };
        // Brackets are only legal around an IPv6 literal.
        if inner.parse::<Ipv6Addr>().is_err() {
            return Err(AddressError::InvalidHost);
        }
        inner
    } else {
        if raw.contains('[') || raw.contains(']') {
            return Err(AddressError::InvalidHost);
        }
        raw
    };
    if let Ok(ip) = inner.parse::<IpAddr>() {
        return Ok(ParsedHost::Ip(ip));
    }
    // Any colon left here means a malformed IPv6 literal, not a DNS name.
    if inner.contains(':') {
        return Err(AddressError::InvalidHost);
    }
    Ok(ParsedHost::Domain(normalize_dns(inner)?))
}

/// Validate an ASCII HTTP authority (`host[:port]`) for use in a WebSocket
/// `Host` header. IPv6 literals must be bracketed.
///
/// The port, when present, must be `1..=65535` in decimal without a leading
/// plus sign or redundant leading zeros.
pub(crate) fn validate_authority(authority: &str) -> bool {
    if authority.is_empty() || authority.len() > 255 || !authority.is_ascii() {
        return false;
    }
    let host_part = if let Some(rest) = authority.strip_prefix('[') {
        let Some(end) = rest.find(']') else {
            return false;
        };
        let (inside, tail) = rest.split_at(end);
        if inside.parse::<Ipv6Addr>().is_err() {
            return false;
        }
        // `tail` starts with `]`.
        let after = &tail[1..];
        if after.is_empty() {
            return true;
        }
        let Some(port) = after.strip_prefix(':') else {
            return false;
        };
        return valid_port_text(port);
    } else {
        if authority.contains('[') || authority.contains(']') {
            return false;
        }
        match authority.split_once(':') {
            Some((h, p)) => {
                if h.is_empty() || h.contains(':') || !valid_port_text(p) {
                    return false;
                }
                h
            }
            None => authority,
        }
    };
    if host_part.is_empty() {
        return false;
    }
    // For the authority we accept DNS names (lowercased) and IPv4; an unbracketed
    // IPv6 has already been split at ':' and rejected above.
    let parsed = parse_host(host_part);
    matches!(
        parsed,
        Ok(ParsedHost::Ip(IpAddr::V4(_))) | Ok(ParsedHost::Domain(_))
    )
}

fn valid_port_text(text: &str) -> bool {
    if text.is_empty() || text.len() > 5 || !text.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    if text.len() > 1 && text.starts_with('0') {
        return false;
    }
    matches!(text.parse::<u16>(), Ok(1..=u16::MAX))
}

/// A validated proxy destination: IPv4, IPv6 or ASCII DNS name plus a port.
///
/// Domain names are normalized to lowercase; IP literals are stored in their
/// canonical textual form. Use [`TargetAddr::from_host`] for untrusted input.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct TargetAddr {
    host: String,
    ip: Option<IpAddr>,
    port: u16,
}

impl TargetAddr {
    /// Build a target from an IP address and a nonzero port. Port zero is
    /// rejected with [`AddressError::InvalidPort`], consistently with
    /// [`TargetAddr::domain`] and [`TargetAddr::from_host`].
    pub fn ip(ip: IpAddr, port: u16) -> Result<Self> {
        if port == 0 {
            return Err(AddressError::InvalidPort.into());
        }
        Ok(Self {
            host: ip.to_string(),
            ip: Some(ip),
            port,
        })
    }

    /// Build a target from a DNS name and port. Rejects IP literals; use
    /// [`TargetAddr::from_host`] or [`TargetAddr::ip`] for those. Port zero is
    /// rejected with [`AddressError::InvalidPort`].
    pub fn domain(host: &str, port: u16) -> Result<Self> {
        if port == 0 {
            return Err(AddressError::InvalidPort.into());
        }
        let normalized = normalize_dns(host)?;
        Ok(Self {
            host: normalized,
            ip: None,
            port,
        })
    }

    /// Build a target from an untrusted host string (DNS name, IPv4 or IPv6,
    /// brackets allowed around IPv6) and port. Port zero is rejected with
    /// [`AddressError::InvalidPort`].
    pub fn from_host(host: &str, port: u16) -> Result<Self> {
        if port == 0 {
            return Err(AddressError::InvalidPort.into());
        }
        match parse_host(host)? {
            ParsedHost::Ip(ip) => Self::ip(ip, port),
            ParsedHost::Domain(domain) => Ok(Self {
                host: domain,
                ip: None,
                port,
            }),
        }
    }

    /// Destination port.
    pub fn port(&self) -> u16 {
        self.port
    }

    /// Canonical host text (lowercase DNS name or IP literal without brackets).
    pub fn host(&self) -> &str {
        &self.host
    }

    /// IP address when the target is an IP literal.
    pub fn ip_addr(&self) -> Option<IpAddr> {
        self.ip
    }

    /// DNS name when the target is a domain name.
    pub fn domain_name(&self) -> Option<&str> {
        if self.ip.is_none() {
            Some(&self.host)
        } else {
            None
        }
    }

    /// Encode as SOCKS5 `ATYP + DST.ADDR + DST.PORT` (used by Shadowsocks and
    /// Trojan). IPv4 = 1, domain = 3, IPv6 = 4; port is big-endian.
    pub fn encode_socks(&self, out: &mut Vec<u8>) {
        match self.ip {
            Some(IpAddr::V4(v4)) => {
                out.push(0x01);
                out.extend_from_slice(&v4.octets());
            }
            Some(IpAddr::V6(v6)) => {
                out.push(0x04);
                out.extend_from_slice(&v6.octets());
            }
            None => {
                let bytes = self.host.as_bytes();
                debug_assert!(bytes.len() <= 253);
                out.push(0x03);
                out.push(bytes.len() as u8);
                out.extend_from_slice(bytes);
            }
        }
        out.extend_from_slice(&self.port.to_be_bytes());
    }

    /// Encode VLESS `ATYP + ADDR` without the port. VLESS writes the port
    /// before this address and uses different type numbers: IPv4 = 1,
    /// domain = 2, IPv6 = 3.
    pub fn encode_vless_addr(&self, out: &mut Vec<u8>) {
        match self.ip {
            Some(IpAddr::V4(v4)) => {
                out.push(0x01);
                out.extend_from_slice(&v4.octets());
            }
            Some(IpAddr::V6(v6)) => {
                out.push(0x03);
                out.extend_from_slice(&v6.octets());
            }
            None => {
                let bytes = self.host.as_bytes();
                debug_assert!(bytes.len() <= 253);
                out.push(0x02);
                out.push(bytes.len() as u8);
                out.extend_from_slice(bytes);
            }
        }
    }
}

impl fmt::Display for TargetAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.ip {
            Some(IpAddr::V6(v6)) => write!(f, "[{v6}]:{}", self.port),
            _ => write!(f, "{}:{}", self.host, self.port),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn encode_socks(target: &TargetAddr) -> Vec<u8> {
        let mut out = Vec::new();
        target.encode_socks(&mut out);
        out
    }

    fn encode_vless(target: &TargetAddr) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&target.port().to_be_bytes());
        target.encode_vless_addr(&mut out);
        out
    }

    #[test]
    fn target_validation_accepts_dns_and_ip_literals() {
        let dns = TargetAddr::from_host("Example.COM", 443).unwrap();
        assert_eq!(dns.host(), "example.com");
        assert_eq!(dns.port(), 443);
        assert_eq!(dns.domain_name(), Some("example.com"));
        assert_eq!(dns.ip_addr(), None);

        let v4 = TargetAddr::from_host("192.0.2.10", 8080).unwrap();
        assert_eq!(v4.ip_addr(), Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10))));
        assert_eq!(v4.domain_name(), None);
        assert!(TargetAddr::domain("192.0.2.10", 80).is_err());

        let v6 = TargetAddr::from_host("[2001:db8::1]", 53).unwrap();
        assert_eq!(v6.host(), "2001:db8::1");
        assert_eq!(
            v6.ip_addr(),
            Some(IpAddr::V6("2001:db8::1".parse().unwrap()))
        );
        assert_eq!(v6.to_string(), "[2001:db8::1]:53");
        assert_eq!(TargetAddr::from_host("2001:db8::1", 53).unwrap(), v6);
        assert_eq!(
            TargetAddr::domain("example.com", 80).unwrap().host(),
            "example.com"
        );
    }

    #[test]
    fn target_validation_rejects_unsafe_hosts() {
        for ip in [
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
            IpAddr::V6("2001:db8::1".parse().unwrap()),
        ] {
            assert!(
                TargetAddr::ip(ip, 0).is_err(),
                "IP target accepted port zero: {ip}"
            );
        }
        let bad = [
            "",
            " example.com",
            "example.com ",
            "example.com\r\nX: y",
            "exa mple.com",
            "-bad.example",
            "bad-.example",
            "bad..example",
            ".example.com",
            "example.com.",
            "under_score.example",
            "a/b.example",
            "user@example.com",
            "*.example.com",
            "[example.com]",
            "[::1",
            "::1%eth0",
            "[fe80::1%25eth0]",
            "256.1.1.1",
            "99999",
            "1.2.3",
            "例子.example",
        ];
        for host in bad {
            assert!(
                TargetAddr::from_host(host, 443).is_err(),
                "accepted {host:?}"
            );
        }
        let long = format!("{}.com", "a".repeat(64));
        assert!(TargetAddr::from_host(&long, 443).is_err());
        let too_long = format!(
            "{}.com",
            [
                "a".repeat(63),
                "b".repeat(63),
                "c".repeat(63),
                "d".repeat(63)
            ]
            .join(".")
        );
        assert!(too_long.len() > 253);
        assert!(TargetAddr::from_host(&too_long, 443).is_err());
        // Single-label hostnames and max-length labels are legal.
        assert!(TargetAddr::from_host("localhost", 80).is_ok());
        assert!(TargetAddr::from_host(&format!("{}.example", "a".repeat(63)), 80).is_ok());
    }

    #[test]
    fn socks_encoding_vectors() {
        let v4 = TargetAddr::ip(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)), 0x1234).unwrap();
        assert_eq!(encode_socks(&v4), vec![0x01, 1, 2, 3, 4, 0x12, 0x34]);

        let v6 = TargetAddr::ip(IpAddr::V6("2001:db8::1".parse().unwrap()), 443).unwrap();
        let mut expected = vec![0x04];
        expected.extend_from_slice(&"2001:db8::1".parse::<Ipv6Addr>().unwrap().octets());
        expected.extend_from_slice(&[0x01, 0xbb]);
        assert_eq!(encode_socks(&v6), expected);

        let domain = TargetAddr::domain("example.com", 80).unwrap();
        assert_eq!(encode_socks(&domain), b"\x03\x0bexample.com\x00\x50");
    }

    #[test]
    fn vless_encoding_vectors() {
        // VLESS type numbers/order differ from SOCKS: port first, IPv6 type is 3.
        let v4 = TargetAddr::ip(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)), 0x1234).unwrap();
        assert_eq!(encode_vless(&v4), vec![0x12, 0x34, 0x01, 1, 2, 3, 4]);

        let v6 = TargetAddr::ip(IpAddr::V6("2001:db8::1".parse().unwrap()), 443).unwrap();
        let mut expected = vec![0x01, 0xbb, 0x03];
        expected.extend_from_slice(&"2001:db8::1".parse::<Ipv6Addr>().unwrap().octets());
        assert_eq!(encode_vless(&v6), expected);

        let domain = TargetAddr::domain("example.com", 80).unwrap();
        assert_eq!(encode_vless(&domain), b"\x00\x50\x02\x0bexample.com");
    }

    #[test]
    fn authority_validation_is_strict() {
        for good in [
            "example.com",
            "example.com:443",
            "example.com:80",
            "localhost:8080",
            "127.0.0.1:443",
            "127.0.0.1",
            "[::1]",
            "[::1]:443",
            "[2001:db8::1]:65535",
        ] {
            assert!(validate_authority(good), "rejected {good:?}");
        }
        for bad in [
            "",
            " example.com",
            "example.com ",
            "example.com:0",
            "example.com:65536",
            "example.com:0443",
            "example.com:443:80",
            "example.com:",
            ":443",
            "example.com\r\nInjected: yes",
            "example.com:443/path",
            "user@example.com",
            "[::1",
            "::1:443",
            "[::1]:",
            "[::1]x",
            "[example.com]:443",
            "[127.0.0.1]:443",
            "example.com:+443",
            "example.com:44a",
        ] {
            assert!(!validate_authority(bad), "accepted {bad:?}");
        }
    }
}
