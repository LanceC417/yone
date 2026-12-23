//! Standalone production DNS wire codec, caching stub resolver, encrypted
//! transports (DoT/DoH), policy routing, and fake-IP allocation.
//!
//! Security defaults: TLS uses rustls with the Mozilla root store (webpki-roots)
//! and hostname verification. There is deliberately no skip-verification option.
//! System DNS is never consulted: plain nameserver addresses and DoH bootstrap
//! endpoints must be IP literals, or supplied via config bootstrap_host entries.
//! Custom transports can supply policy-aware routing (respect_rules); the
//! built-in transport fails closed with RoutingUnavailable when respect_rules is on.

pub mod cache;
pub mod config;
pub mod error;
pub mod fake_ip;
pub mod resolver;
pub mod transport;
pub mod wire;

pub use cache::{CacheConfig, CacheKey, CacheStats};
pub use config::{DnsConfig, DnsConfigBuilder, FallbackFilter, NameServer, PolicyPattern};
pub use error::{DnsError, TransportError};
pub use fake_ip::{FakeIpConfig, FakeIpPool, FakeIpv4Range, FakeIpv6Range};
pub use resolver::{DnsResolver, Lookup};
pub use transport::{DnsTransport, NetworkTransport, TransportContext, MAX_DOH_RESPONSE_BYTES};
pub use wire::{
    decode_message, decode_message_with_limits, encode_message, encode_message_with_limits,
    DecodeLimits, DnsMessage, DnsQuestion, Edns, EdnsOption, EncodeLimits, Flags, Name, RData,
    RecordClass, RecordType, ResourceRecord, ResponseCode, SvcParam, WireError, MAX_DNS_NAME_BYTES,
    MAX_LABEL_BYTES, MAX_WIRE_MESSAGE_BYTES,
};
