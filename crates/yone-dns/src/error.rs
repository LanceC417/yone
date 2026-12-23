//! Stable resolver error categories. Errors never carry raw DNS payloads,
//! server headers, certificate bytes, or credentials.

use std::fmt;

use crate::wire::{ResponseCode, WireError};

/// Transport-layer failure category. All payloads are intentionally discarded.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TransportError {
    Timeout,
    Network,
    Tls,
    Http,
    Protocol(&'static str),
    ResponseTooLarge,
    RoutingUnavailable,
    EndpointUnresolved,
    Unsupported,
}

impl fmt::Display for TransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Timeout => f.write_str("DNS transport timed out"),
            Self::Network => f.write_str("DNS transport I/O failure"),
            Self::Tls => f.write_str("DNS TLS handshake or certificate validation failed"),
            Self::Http => f.write_str("DNS-over-HTTPS exchange failed"),
            Self::Protocol(reason) => write!(f, "DNS transport protocol failure: {reason}"),
            Self::ResponseTooLarge => f.write_str("DNS transport response exceeds size bound"),
            Self::RoutingUnavailable => {
                f.write_str("respect-rules requires a routing transport; built-in transport has no routing engine")
            }
            Self::EndpointUnresolved => {
                f.write_str("DoH endpoint hostname has no configured bootstrap address")
            }
            Self::Unsupported => f.write_str("DNS transport is not supported"),
        }
    }
}

/// Resolver error with stable, payload-free classifications.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DnsError {
    /// Invalid static configuration. The static string is authored by this crate.
    Config(&'static str),
    /// The supplied host was not a valid ASCII DNS name.
    InvalidName(WireError),
    /// Built-in transport failure or custom transport failure.
    Transport(TransportError),
    /// Upstream returned a non-NXDOMAIN failure RCODE (for example SERVFAIL).
    ResponseCode(ResponseCode),
    /// Valid negative DNS answer (NXDOMAIN or NODATA).
    Negative(ResponseCode),
    /// Successful lookup contained no records of the requested type.
    NoRecords,
    /// Protocol violation in an upstream response or a follow-up limit.
    Protocol(&'static str),
    /// Cache invalidation raced with an in-flight fill; the stale fill was dropped.
    CacheLoop,
    /// All fake-IP addresses are currently bound.
    FakeIpExhausted,
    /// Attempted to bind an address or name already owned by a different mapping.
    FakeIpConflict,
    /// No fake-IP pool was configured.
    NoFakeIp,
    /// DNS wire encoding or decoding error.
    MalformedResponse(WireError),
    /// Input rejected before use by the resolver or cache API.
    InvalidInput(&'static str),
}

impl fmt::Display for DnsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Config(reason) => write!(f, "invalid DNS configuration: {reason}"),
            Self::InvalidName(error) => write!(f, "invalid DNS host name: {error}"),
            Self::Transport(error) => error.fmt(f),
            Self::ResponseCode(code) => write!(f, "upstream DNS failure RCODE {}", code.as_u16()),
            Self::Negative(code) => write!(f, "negative DNS answer RCODE {}", code.as_u16()),
            Self::NoRecords => {
                f.write_str("DNS response contains no records of the requested type")
            }
            Self::Protocol(reason) => write!(f, "DNS protocol error: {reason}"),
            Self::CacheLoop => {
                f.write_str("stale in-flight fill discarded after cache invalidation")
            }
            Self::FakeIpExhausted => f.write_str("fake-IP address pool is exhausted"),
            Self::FakeIpConflict => {
                f.write_str("fake-IP address or name is already bound differently")
            }
            Self::NoFakeIp => f.write_str("no fake-IP pool is configured"),
            Self::MalformedResponse(error) => write!(f, "malformed DNS message: {error}"),
            Self::InvalidInput(reason) => write!(f, "invalid input: {reason}"),
        }
    }
}

impl std::error::Error for DnsError {}

impl From<WireError> for DnsError {
    fn from(value: WireError) -> Self {
        Self::MalformedResponse(value)
    }
}

impl From<TransportError> for DnsError {
    fn from(value: TransportError) -> Self {
        Self::Transport(value)
    }
}
