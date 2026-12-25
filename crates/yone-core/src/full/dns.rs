//! DNS, provider and listener configuration models for the full-v2 profile.
//! Parsing is pure: this module never reads files, opens sockets or resolves
//! names. File and HTTPS providers are descriptions for a runtime importer.

use crate::full::proxy::{parse_proxies, ProxyNode, MAX_PROXIES};
use crate::full::regex::SafeRegex;
use crate::{
    canonical_named_server, get, valid_named_outbound_name, ConfigError, IpNetwork, Mapping, Value,
};
use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::str::FromStr;

pub const MAX_DNS_ENTRIES: usize = 128;
pub const MAX_DNS_URL_LEN: usize = 512;
pub const MAX_PROVIDERS: usize = 64;
pub const MAX_PROVIDER_PAYLOAD_ENTRIES: usize = 4096;
pub const MAX_PROVIDER_URL_LEN: usize = 2048;
/// Largest cache entry budget admitted by the bounded runtime DNS model.
pub const MAX_DNS_CACHE_ENTRIES: usize = 4096;
/// Largest positive, minimum or negative TTL (seconds) admitted by that model.
pub const MAX_DNS_CACHE_TTL_SECONDS: u32 = 86_400;
/// Default per-exchange resolver timeout in milliseconds.
pub const DEFAULT_DNS_REQUEST_TIMEOUT_MS: u32 = 5_000;
/// Shortest per-exchange resolver timeout admitted by the bounded model.
pub const MIN_DNS_REQUEST_TIMEOUT_MS: u32 = 100;
/// Longest per-exchange resolver timeout admitted by the bounded model.
pub const MAX_DNS_REQUEST_TIMEOUT_MS: u32 = 30_000;
/// Default number of CNAME links followed inside one DNS answer.
pub const DEFAULT_DNS_CNAME_DEPTH: usize = 8;
/// Shortest accepted CNAME-chain depth inside one answer.
pub const MIN_DNS_CNAME_DEPTH: usize = 1;
/// Deepest accepted CNAME-chain depth inside one answer.
pub const MAX_DNS_CNAME_DEPTH: usize = 32;
/// Largest static DoH endpoint-host mapping admitted by dns.bootstrap-hosts.
pub const MAX_DNS_BOOTSTRAP_HOSTS: usize = 32;
/// Largest number of explicit IP addresses admitted for one DoH bootstrap host.
pub const MAX_DNS_BOOTSTRAP_ADDRESSES_PER_HOST: usize = 8;

/// Bounded tuning for the generation-local resolver cache. These are data only:
/// core does not create a cache, read a clock or observe cached answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DnsCachePolicy {
    /// Maximum stored positive and negative entries (1..=MAX_DNS_CACHE_ENTRIES).
    pub max_entries: usize,
    /// Lower TTL clamp in seconds (0..=max_ttl); zero permits zero-TTL upstream answers to skip storage.
    pub min_ttl: u32,
    /// Upper TTL clamp in seconds (1..=MAX_DNS_CACHE_TTL_SECONDS, at least min_ttl).
    pub max_ttl: u32,
    /// Negative-answer fallback TTL in seconds (1..=MAX_DNS_CACHE_TTL_SECONDS) when no SOA supplies one.
    pub negative_ttl: u32,
}

impl Default for DnsCachePolicy {
    fn default() -> Self {
        Self {
            max_entries: 1024,
            min_ttl: 0,
            max_ttl: MAX_DNS_CACHE_TTL_SECONDS,
            negative_ttl: 60,
        }
    }
}

/// Explicit primary-answer failure classes that may enter the shared resolver's
/// fallback chain. Omitted or null `dns.fallback-on` keeps the historical
/// transport-error/server-failure policy; a non-empty list replaces it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DnsFallbackPolicy {
    /// Timeouts and other transport failures, malformed replies or protocol errors.
    pub on_transport_error: bool,
    /// DNS error response codes (for example SERVFAIL or REFUSED), not NXDOMAIN.
    pub on_server_failure: bool,
    /// Primary NXDOMAIN answers. Core never synthesizes or resolves a negative answer.
    pub on_nxdomain: bool,
    /// Primary NOERROR answers with no matching records (NODATA).
    pub on_empty: bool,
}

impl Default for DnsFallbackPolicy {
    fn default() -> Self {
        Self {
            on_transport_error: true,
            on_server_failure: true,
            on_nxdomain: false,
            on_empty: false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnhancedMode {
    Normal,
    FakeIp,
    RedirHost,
}

impl EnhancedMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Normal => "normal",
            Self::FakeIp => "fake-ip",
            Self::RedirHost => "redir-host",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FallbackFilter {
    pub geoip: bool,
    pub geoip_code: String,
    pub ipcidr: Vec<IpNetwork>,
    pub domain: Vec<String>,
}

impl Default for FallbackFilter {
    fn default() -> Self {
        Self {
            geoip: true,
            geoip_code: "CN".to_owned(),
            ipcidr: Vec::new(),
            domain: Vec::new(),
        }
    }
}

/// Complete validated DNS policy description. Missing dns section yields
/// DnsConfig::default() with enable false. Field values are data for yone-dns;
/// core performs no probing, resolution or DNS server I/O.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsConfig {
    pub enable: bool,
    pub listen: String,
    pub ipv6: bool,
    pub enhanced_mode: EnhancedMode,
    pub default_nameserver: Vec<String>,
    /// Explicit static IP addresses for DoH endpoint host names. These are
    /// transport peers, not answers returned to clients; no system DNS, DoT
    /// identity change or implicit fallback is implied.
    pub bootstrap_hosts: BTreeMap<String, Vec<IpAddr>>,
    pub nameserver: Vec<String>,
    pub nameserver_policy: BTreeMap<String, Vec<String>>,
    pub fallback: Vec<String>,
    pub fallback_filter: FallbackFilter,
    /// Selected bounded fallback triggers; default if `fallback-on` is omitted or null.
    pub fallback_on: DnsFallbackPolicy,
    /// True only when a non-null `dns.fallback-on` list is present.
    pub fallback_on_explicit: bool,
    /// True only when a non-null `fallback-filter` section is present.
    /// The fields are modeled for validation, not executed by every runtime.
    pub fallback_filter_explicit: bool,
    pub hosts: BTreeMap<String, Vec<String>>,
    /// Effective enabled flag. Boolean and null YAML shorthands and the
    /// optional `enabled` key inside a cache mapping update this field.
    pub cache: bool,
    /// Validated cache bounds, retained even while `cache` is false.
    pub cache_policy: DnsCachePolicy,
    /// Per-transport-exchange resolver timeout in milliseconds
    /// (`MIN_DNS_REQUEST_TIMEOUT_MS..=MAX_DNS_REQUEST_TIMEOUT_MS`). This is
    /// not an end-to-end deadline for a lookup over several servers.
    pub request_timeout_ms: u32,
    /// Maximum CNAME links the resolver follows inside one upstream answer
    /// (`MIN_DNS_CNAME_DEPTH..=MAX_DNS_CNAME_DEPTH`). Separate queries are
    /// not a CNAME chain and loops remain protocol errors at every depth.
    pub max_cname_depth: usize,
    pub respect_rules: bool,
}

impl Default for DnsConfig {
    fn default() -> Self {
        Self {
            enable: false,
            listen: "127.0.0.1:1053".to_owned(),
            ipv6: false,
            enhanced_mode: EnhancedMode::Normal,
            default_nameserver: Vec::new(),
            bootstrap_hosts: BTreeMap::new(),
            nameserver: Vec::new(),
            nameserver_policy: BTreeMap::new(),
            fallback: Vec::new(),
            fallback_filter: FallbackFilter::default(),
            fallback_on: DnsFallbackPolicy::default(),
            fallback_on_explicit: false,
            fallback_filter_explicit: false,
            hosts: BTreeMap::new(),
            cache: true,
            cache_policy: DnsCachePolicy::default(),
            request_timeout_ms: DEFAULT_DNS_REQUEST_TIMEOUT_MS,
            max_cname_depth: DEFAULT_DNS_CNAME_DEPTH,
            respect_rules: false,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TunConfig {
    pub enable: bool,
}

pub const MAX_LISTENERS: usize = 16;

/// Public listener schema placeholder. No listener entry is accepted by the
/// full-v2 parser today: non-empty listeners fail with UNSUPPORTED_LISTENERS
/// rather than pretending the core can bind or forward them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListenerConfig {
    pub name: String,
    pub listen: String,
    pub protocol: String,
    pub proxy: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProviderKind {
    Http,
    File,
    Inline,
}

impl ProviderKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::File => "file",
            Self::Inline => "inline",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProviderFormat {
    Yaml,
    Text,
}

impl ProviderFormat {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Yaml => "yaml",
            Self::Text => "text",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProviderBehavior {
    Domain,
    Ipcidr,
    Classical,
}

impl ProviderBehavior {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::Ipcidr => "ipcidr",
            Self::Classical => "classical",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleProviderConfig {
    pub name: String,
    pub kind: ProviderKind,
    pub behavior: ProviderBehavior,
    pub format: ProviderFormat,
    pub url: Option<String>,
    pub path: Option<String>,
    pub interval: Option<u32>,
    pub proxy: Option<String>,
    pub payload: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyProviderConfig {
    pub name: String,
    pub kind: ProviderKind,
    pub url: Option<String>,
    pub path: Option<String>,
    pub interval: Option<u32>,
    pub proxy: Option<String>,
    pub filter: Option<SafeRegex>,
    pub exclude_filter: Option<SafeRegex>,
    /// Validated inline proxy nodes; empty for file and http providers.
    pub nodes: Vec<ProxyNode>,
}

fn err(code: &str, msg: impl Into<String>) -> ConfigError {
    ConfigError::new(code, msg)
}

pub(super) fn parse_dns(map: &Mapping) -> Result<DnsConfig, ConfigError> {
    let Some(value) = get(map, "dns") else {
        return Ok(DnsConfig::default());
    };
    if value.is_null() {
        return Ok(DnsConfig::default());
    }
    let m = value.as_mapping().ok_or_else(|| {
        err(
            "INVALID_DNS_CONFIG",
            "dns must be a mapping when present in the full-v2 profile",
        )
    })?;
    const ALLOWED: [&str; 16] = [
        "enable",
        "listen",
        "ipv6",
        "enhanced-mode",
        "default-nameserver",
        "bootstrap-hosts",
        "nameserver",
        "nameserver-policy",
        "fallback",
        "fallback-filter",
        "fallback-on",
        "hosts",
        "cache",
        "request-timeout-ms",
        "max-cname-depth",
        "respect-rules",
    ];
    for key in m.keys() {
        if !key.as_str().is_some_and(|k| ALLOWED.contains(&k)) {
            return Err(err(
                "UNSUPPORTED_DNS_FIELD",
                "dns contains a field not supported by the full-v2 model",
            ));
        }
    }
    let enable = optional_bool(m, "enable", true)?;
    let listen = match get(m, "listen") {
        None | Some(Value::Null) => "127.0.0.1:1053".to_owned(),
        Some(Value::String(s)) => {
            let addr = SocketAddr::from_str(s).map_err(|_| {
                err(
                    "INVALID_DNS_CONFIG",
                    "dns.listen must be an IP literal with port, such as 127.0.0.1:1053",
                )
            })?;
            if addr.port() == 0 {
                return Err(err(
                    "INVALID_DNS_CONFIG",
                    "dns.listen port must be between 1 and 65535",
                ));
            }
            addr.to_string()
        }
        Some(_) => {
            return Err(err(
                "INVALID_DNS_CONFIG",
                "dns.listen must be an IP literal with port",
            ))
        }
    };
    let ipv6 = optional_bool(m, "ipv6", false)?;
    let enhanced_mode = match get(m, "enhanced-mode") {
        None | Some(Value::Null) => EnhancedMode::Normal,
        Some(Value::String(s)) if s == "normal" => EnhancedMode::Normal,
        Some(Value::String(s)) if s == "fake-ip" => EnhancedMode::FakeIp,
        Some(Value::String(s)) if s == "redir-host" => EnhancedMode::RedirHost,
        Some(_) => {
            return Err(err(
                "INVALID_DNS_CONFIG",
                "dns.enhanced-mode must be normal, fake-ip or redir-host",
            ))
        }
    };
    let default_nameserver = match get(m, "default-nameserver") {
        None | Some(Value::Null) => Vec::new(),
        Some(v) => parse_dns_server_list(v, true)?,
    };
    let bootstrap_hosts = parse_bootstrap_hosts(m)?;
    let nameserver = match get(m, "nameserver") {
        None | Some(Value::Null) => Vec::new(),
        Some(v) => parse_dns_server_list(v, false)?,
    };
    let fallback = match get(m, "fallback") {
        None | Some(Value::Null) => Vec::new(),
        Some(v) => parse_dns_server_list(v, false)?,
    };
    let nameserver_policy = match get(m, "nameserver-policy") {
        None | Some(Value::Null) => BTreeMap::new(),
        Some(Value::Mapping(policy)) => {
            if policy.len() > MAX_DNS_ENTRIES {
                return Err(err(
                    "INVALID_DNS_CONFIG",
                    format!("dns.nameserver-policy accepts at most {MAX_DNS_ENTRIES} entries"),
                ));
            }
            let mut out = BTreeMap::new();
            for (key, value) in policy {
                let domain = key.as_str().ok_or_else(|| {
                    err(
                        "INVALID_DNS_CONFIG",
                        "dns.nameserver-policy keys must be strings",
                    )
                })?;
                if !valid_dns_policy_key(domain) {
                    return Err(err(
                        "INVALID_DNS_CONFIG",
                        "dns.nameserver-policy key must be 1 to 256 printable ASCII characters",
                    ));
                }
                let servers = parse_dns_server_list(value, false)?;
                if servers.is_empty() {
                    return Err(err(
                        "INVALID_DNS_CONFIG",
                        "dns.nameserver-policy values must list at least one nameserver",
                    ));
                }
                out.insert(domain.to_owned(), servers);
            }
            out
        }
        Some(_) => {
            return Err(err(
                "INVALID_DNS_CONFIG",
                "dns.nameserver-policy must be a mapping",
            ))
        }
    };
    let fallback_filter = parse_fallback_filter(m)?;
    let (fallback_on, fallback_on_explicit) = parse_fallback_on(m, &fallback)?;
    let fallback_filter_explicit = !matches!(get(m, "fallback-filter"), None | Some(Value::Null));
    let hosts = parse_hosts(m)?;
    let (cache, cache_policy) = parse_dns_cache(m)?;
    let request_timeout_ms = u32::try_from(dns_bounded_integer(
        m,
        "request-timeout-ms",
        u64::from(DEFAULT_DNS_REQUEST_TIMEOUT_MS),
        u64::from(MIN_DNS_REQUEST_TIMEOUT_MS),
        u64::from(MAX_DNS_REQUEST_TIMEOUT_MS),
    )?)
    .map_err(|_| {
        err(
            "INVALID_DNS_CONFIG",
            "dns.request-timeout-ms is out of range",
        )
    })?;
    let max_cname_depth = usize::try_from(dns_bounded_integer(
        m,
        "max-cname-depth",
        DEFAULT_DNS_CNAME_DEPTH as u64,
        MIN_DNS_CNAME_DEPTH as u64,
        MAX_DNS_CNAME_DEPTH as u64,
    )?)
    .map_err(|_| err("INVALID_DNS_CONFIG", "dns.max-cname-depth is out of range"))?;
    let respect_rules = optional_bool(m, "respect-rules", false)?;
    Ok(DnsConfig {
        enable,
        listen,
        ipv6,
        enhanced_mode,
        default_nameserver,
        bootstrap_hosts,
        nameserver,
        nameserver_policy,
        fallback,
        fallback_filter,
        fallback_on,
        fallback_on_explicit,
        fallback_filter_explicit,
        hosts,
        cache,
        cache_policy,
        request_timeout_ms,
        max_cname_depth,
        respect_rules,
    })
}
/// Parse an omitted/null default or an unsigned YAML integer in an inclusive
/// bounded range. Diagnostics name the field and bounds, never the input.
fn dns_bounded_integer(
    m: &Mapping,
    field: &str,
    default: u64,
    minimum: u64,
    maximum: u64,
) -> Result<u64, ConfigError> {
    match get(m, field) {
        None | Some(Value::Null) => Ok(default),
        Some(Value::Number(number)) => match number.as_u64() {
            Some(value) if (minimum..=maximum).contains(&value) => Ok(value),
            _ => Err(err(
                "INVALID_DNS_CONFIG",
                format!("dns.{field} must be an integer between {minimum} and {maximum}"),
            )),
        },
        Some(_) => Err(err(
            "INVALID_DNS_CONFIG",
            format!("dns.{field} must be an integer between {minimum} and {maximum}"),
        )),
    }
}

fn parse_dns_cache(m: &Mapping) -> Result<(bool, DnsCachePolicy), ConfigError> {
    let defaults = DnsCachePolicy::default();
    match get(m, "cache") {
        None | Some(Value::Null) => Ok((true, defaults)),
        Some(Value::Bool(enabled)) => Ok((*enabled, defaults)),
        Some(Value::Mapping(cache)) => {
            const ALLOWED: [&str; 5] = [
                "enabled",
                "max-entries",
                "min-ttl",
                "max-ttl",
                "negative-ttl",
            ];
            for key in cache.keys() {
                if !key.as_str().is_some_and(|k| ALLOWED.contains(&k)) {
                    return Err(err(
                        "UNSUPPORTED_DNS_FIELD",
                        "dns.cache contains a field not supported by the bounded cache policy",
                    ));
                }
            }
            let enabled = match get(cache, "enabled") {
                None | Some(Value::Null) => true,
                Some(Value::Bool(enabled)) => *enabled,
                Some(_) => {
                    return Err(err(
                        "INVALID_DNS_CONFIG",
                        "dns.cache.enabled must be a boolean",
                    ))
                }
            };
            let max_entries = match cache_u32(cache, "max-entries")? {
                None => defaults.max_entries,
                Some(0) => {
                    return Err(err(
                        "INVALID_DNS_CONFIG",
                        format!(
                            "dns.cache.max-entries must be between 1 and {MAX_DNS_CACHE_ENTRIES}"
                        ),
                    ))
                }
                Some(value) if value <= MAX_DNS_CACHE_ENTRIES as u64 => value as usize,
                Some(_) => {
                    return Err(err(
                        "INVALID_DNS_CONFIG",
                        format!(
                            "dns.cache.max-entries must be between 1 and {MAX_DNS_CACHE_ENTRIES}"
                        ),
                    ))
                }
            };
            let min_ttl = cache_ttl_field(cache, "min-ttl", defaults.min_ttl, 0)?;
            let max_ttl = cache_ttl_field(cache, "max-ttl", defaults.max_ttl, 1)?;
            let negative_ttl = cache_ttl_field(cache, "negative-ttl", defaults.negative_ttl, 1)?;
            if min_ttl > max_ttl {
                return Err(err(
                    "INVALID_DNS_CONFIG",
                    "dns.cache.min-ttl must not exceed dns.cache.max-ttl",
                ));
            }
            Ok((
                enabled,
                DnsCachePolicy {
                    max_entries,
                    min_ttl,
                    max_ttl,
                    negative_ttl,
                },
            ))
        }
        Some(_) => Err(err(
            "INVALID_DNS_CONFIG",
            "dns.cache must be a boolean or a mapping of bounded cache settings",
        )),
    }
}

fn cache_u32(cache: &Mapping, field: &str) -> Result<Option<u64>, ConfigError> {
    match get(cache, field) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(number)) => number.as_u64().map(Some).ok_or_else(|| {
            err(
                "INVALID_DNS_CONFIG",
                format!("dns.cache.{field} must be a nonnegative integer within its bounds"),
            )
        }),
        Some(_) => Err(err(
            "INVALID_DNS_CONFIG",
            format!("dns.cache.{field} must be an integer within its bounds"),
        )),
    }
}

fn cache_ttl_field(
    cache: &Mapping,
    field: &str,
    default: u32,
    minimum: u32,
) -> Result<u32, ConfigError> {
    match cache_u32(cache, field)? {
        None => Ok(default),
        Some(value) if value >= u64::from(minimum) && value <= u64::from(MAX_DNS_CACHE_TTL_SECONDS) => {
            Ok(value as u32)
        }
        Some(_) => Err(err(
            "INVALID_DNS_CONFIG",
            format!(
                "dns.cache.{field} must be between {minimum} and {MAX_DNS_CACHE_TTL_SECONDS} seconds"
            ),
        )),
    }
}

fn optional_bool(m: &Mapping, field: &str, default: bool) -> Result<bool, ConfigError> {
    match get(m, field) {
        None | Some(Value::Null) => Ok(default),
        Some(Value::Bool(b)) => Ok(*b),
        Some(_) => Err(err(
            "INVALID_DNS_CONFIG",
            format!("dns.{field} must be a boolean"),
        )),
    }
}

fn parse_fallback_filter(m: &Mapping) -> Result<FallbackFilter, ConfigError> {
    let Some(value) = get(m, "fallback-filter") else {
        return Ok(FallbackFilter::default());
    };
    if value.is_null() {
        return Ok(FallbackFilter::default());
    }
    let fm = value.as_mapping().ok_or_else(|| {
        err(
            "INVALID_DNS_CONFIG",
            "dns.fallback-filter must be a mapping",
        )
    })?;
    for key in fm.keys() {
        if !key
            .as_str()
            .is_some_and(|k| ["geoip", "geoip-code", "ipcidr", "domain"].contains(&k))
        {
            return Err(err(
                "UNSUPPORTED_DNS_FIELD",
                "dns.fallback-filter contains an unsupported field",
            ));
        }
    }
    let geoip = optional_bool(fm, "geoip", true).map_err(|_| {
        err(
            "INVALID_DNS_CONFIG",
            "dns.fallback-filter.geoip must be a boolean",
        )
    })?;
    let geoip_code = match get(fm, "geoip-code") {
        None | Some(Value::Null) => "CN".to_owned(),
        Some(Value::String(s)) if s.len() == 2 && s.bytes().all(|b| b.is_ascii_uppercase()) => {
            s.clone()
        }
        Some(_) => {
            return Err(err(
                "INVALID_DNS_CONFIG",
                "dns.fallback-filter.geoip-code must be two uppercase ASCII letters",
            ))
        }
    };
    let ipcidr = match get(fm, "ipcidr") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Sequence(items)) if items.len() <= MAX_DNS_ENTRIES => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                let cidr = item.as_str().and_then(IpNetwork::parse).ok_or_else(|| {
                    err(
                        "INVALID_DNS_CONFIG",
                        "dns.fallback-filter.ipcidr entries must be valid IP CIDRs",
                    )
                })?;
                out.push(cidr);
            }
            out
        }
        Some(_) => {
            return Err(err(
                "INVALID_DNS_CONFIG",
                format!(
                "dns.fallback-filter.ipcidr must be a sequence of at most {MAX_DNS_ENTRIES} CIDRs"
            ),
            ))
        }
    };
    let domain = match get(fm, "domain") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Sequence(items)) if items.len() <= MAX_DNS_ENTRIES => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                let s = item.as_str().ok_or_else(|| {
                    err(
                        "INVALID_DNS_CONFIG",
                        "dns.fallback-filter.domain entries must be strings",
                    )
                })?;
                if !valid_dns_policy_key(s) {
                    return Err(err(
                        "INVALID_DNS_CONFIG",
                        "dns.fallback-filter.domain contains an invalid pattern",
                    ));
                }
                out.push(s.to_owned());
            }
            out
        }
        Some(_) => {
            return Err(err(
                "INVALID_DNS_CONFIG",
                format!("dns.fallback-filter.domain must be a sequence of at most {MAX_DNS_ENTRIES} strings"),
            ))
        }
    };
    Ok(FallbackFilter {
        geoip,
        geoip_code,
        ipcidr,
        domain,
    })
}

fn parse_fallback_on(
    m: &Mapping,
    fallback: &[String],
) -> Result<(DnsFallbackPolicy, bool), ConfigError> {
    let Some(value) = get(m, "fallback-on") else {
        return Ok((DnsFallbackPolicy::default(), false));
    };
    if value.is_null() {
        return Ok((DnsFallbackPolicy::default(), false));
    }
    let invalid = |message: &'static str| err("INVALID_DNS_CONFIG", message);
    let items = value.as_sequence().ok_or_else(|| {
        invalid("dns.fallback-on must be a non-empty sequence of supported trigger names")
    })?;
    if items.is_empty() || items.len() > 4 {
        return Err(invalid(
            "dns.fallback-on must list between one and four distinct trigger names",
        ));
    }
    if fallback.is_empty() {
        return Err(invalid(
            "dns.fallback-on requires at least one explicit dns.fallback nameserver",
        ));
    }
    let mut policy = DnsFallbackPolicy {
        on_transport_error: false,
        on_server_failure: false,
        on_nxdomain: false,
        on_empty: false,
    };
    let mut seen = BTreeSet::new();
    for item in items {
        let name = item
            .as_str()
            .ok_or_else(|| invalid("dns.fallback-on entries must be trigger name strings"))?;
        if !seen.insert(name) {
            return Err(invalid(
                "dns.fallback-on must list between one and four distinct trigger names",
            ));
        }
        match name {
            "transport-error" => policy.on_transport_error = true,
            "server-failure" => policy.on_server_failure = true,
            "nxdomain" => policy.on_nxdomain = true,
            "empty" => policy.on_empty = true,
            _ => return Err(invalid(
                "dns.fallback-on accepts only transport-error, server-failure, nxdomain and empty",
            )),
        }
    }
    Ok((policy, true))
}

fn parse_bootstrap_hosts(m: &Mapping) -> Result<BTreeMap<String, Vec<IpAddr>>, ConfigError> {
    let Some(value) = get(m, "bootstrap-hosts") else {
        return Ok(BTreeMap::new());
    };
    if value.is_null() {
        return Ok(BTreeMap::new());
    }
    let hm = value.as_mapping().ok_or_else(|| {
        err(
            "INVALID_DNS_CONFIG",
            "dns.bootstrap-hosts must be a mapping of ASCII DNS hostnames to IP literals",
        )
    })?;
    if hm.len() > MAX_DNS_BOOTSTRAP_HOSTS {
        return Err(err(
            "INVALID_DNS_CONFIG",
            format!("dns.bootstrap-hosts accepts at most {MAX_DNS_BOOTSTRAP_HOSTS} entries"),
        ));
    }
    let mut out = BTreeMap::new();
    for (key, value) in hm {
        let raw = key.as_str().ok_or_else(|| {
            err(
                "INVALID_DNS_CONFIG",
                "dns.bootstrap-hosts keys must be strings",
            )
        })?;
        let host = normalize_bootstrap_host(raw).ok_or_else(|| {
            err(
                "INVALID_DNS_CONFIG",
                "dns.bootstrap-hosts keys must be bounded ASCII DNS hostnames without wildcards, IP literals, ports or a trailing dot",
            )
        })?;
        let raw_values: Vec<&Value> = match value {
            Value::String(_) => vec![value],
            Value::Sequence(items)
                if !items.is_empty() && items.len() <= MAX_DNS_BOOTSTRAP_ADDRESSES_PER_HOST =>
            {
                items.iter().collect()
            }
            _ => {
                return Err(err(
                    "INVALID_DNS_CONFIG",
                    "dns.bootstrap-hosts values must be an IP literal or a sequence of 1 to 8 IP literals",
                ))
            }
        };
        let mut ips = Vec::with_capacity(raw_values.len());
        for item in raw_values {
            let raw_ip = item.as_str().ok_or_else(|| {
                err(
                    "INVALID_DNS_CONFIG",
                    "dns.bootstrap-hosts values must contain only IP literals",
                )
            })?;
            let ip = IpAddr::from_str(raw_ip).map_err(|_| {
                err(
                    "INVALID_DNS_CONFIG",
                    "dns.bootstrap-hosts values must contain only IP literals",
                )
            })?;
            if ips.contains(&ip) {
                return Err(err(
                    "INVALID_DNS_CONFIG",
                    "dns.bootstrap-hosts addresses must be unique within each host",
                ));
            }
            ips.push(ip);
        }
        if out.insert(host, ips).is_some() {
            return Err(err(
                "INVALID_DNS_CONFIG",
                "dns.bootstrap-hosts host names must be unique ignoring ASCII case",
            ));
        }
    }
    Ok(out)
}

fn normalize_bootstrap_host(raw: &str) -> Option<String> {
    if raw.is_empty() || raw.len() > 253 || raw.ends_with('.') {
        return None;
    }
    if !raw
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.'))
    {
        return None;
    }
    let labels: Vec<&str> = raw.split('.').collect();
    if labels.iter().any(|label| {
        label.is_empty() || label.len() > 63 || label.starts_with('-') || label.ends_with('-')
    }) {
        return None;
    }
    if !labels.last()?.bytes().any(|b| b.is_ascii_alphabetic()) {
        return None;
    }
    Some(raw.to_ascii_lowercase())
}

fn parse_hosts(m: &Mapping) -> Result<BTreeMap<String, Vec<String>>, ConfigError> {
    let Some(value) = get(m, "hosts") else {
        return Ok(BTreeMap::new());
    };
    if value.is_null() {
        return Ok(BTreeMap::new());
    }
    let hm = value
        .as_mapping()
        .ok_or_else(|| err("INVALID_DNS_CONFIG", "dns.hosts must be a mapping"))?;
    if hm.len() > MAX_DNS_ENTRIES {
        return Err(err(
            "INVALID_DNS_CONFIG",
            format!("dns.hosts accepts at most {MAX_DNS_ENTRIES} entries"),
        ));
    }
    let mut out = BTreeMap::new();
    for (key, value) in hm {
        let raw = key
            .as_str()
            .ok_or_else(|| err("INVALID_DNS_CONFIG", "dns.hosts keys must be strings"))?;
        let domain = normalize_hosts_key(raw).ok_or_else(|| {
            err(
                "INVALID_DNS_CONFIG",
                "dns.hosts keys must be lowercase ASCII domain names, optionally prefixed with *.",
            )
        })?;
        let raw_values: Vec<&Value> =
            match value {
                Value::String(_) => vec![value],
                Value::Sequence(items) if !items.is_empty() && items.len() <= 16 => {
                    items.iter().collect()
                }
                _ => return Err(err(
                    "INVALID_DNS_CONFIG",
                    "dns.hosts values must be an IP literal or a sequence of 1 to 16 IP literals",
                )),
            };
        let mut ips = Vec::with_capacity(raw_values.len());
        for item in raw_values {
            let raw_ip = item.as_str().ok_or_else(|| {
                err(
                    "INVALID_DNS_CONFIG",
                    "dns.hosts values must contain IP literals",
                )
            })?;
            let ip = IpAddr::from_str(raw_ip).map_err(|_| {
                err(
                    "INVALID_DNS_CONFIG",
                    "dns.hosts values must contain IP literals",
                )
            })?;
            ips.push(ip.to_string());
        }
        out.insert(domain, ips);
    }
    Ok(out)
}

fn normalize_hosts_key(raw: &str) -> Option<String> {
    let (wildcard, rest) = match raw.strip_prefix("*.") {
        Some(rest) => (true, rest),
        None => (false, raw),
    };
    let domain = validate_domain_name(rest)?;
    if wildcard {
        Some(format!("*.{domain}"))
    } else {
        Some(domain)
    }
}

fn validate_domain_name(raw: &str) -> Option<String> {
    let trimmed = raw.trim_end_matches('.');
    if trimmed.is_empty()
        || trimmed.len() > 253
        || trimmed.contains("..")
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return None;
    }
    if trimmed.split('.').any(|label| {
        label.is_empty() || label.len() > 63 || label.starts_with('-') || label.ends_with('-')
    }) {
        return None;
    }
    Some(trimmed.to_ascii_lowercase())
}

fn valid_dns_policy_key(raw: &str) -> bool {
    !raw.is_empty()
        && raw.len() <= 256
        && raw.bytes().all(|b| (0x21..=0x7e).contains(&b) && b != b',')
}

fn parse_dns_server_list(value: &Value, ip_only: bool) -> Result<Vec<String>, ConfigError> {
    let items = value.as_sequence().ok_or_else(|| {
        err(
            "INVALID_DNS_CONFIG",
            "DNS server lists must be sequences of strings",
        )
    })?;
    if items.len() > MAX_DNS_ENTRIES {
        return Err(err(
            "INVALID_DNS_CONFIG",
            format!("DNS server lists accept at most {MAX_DNS_ENTRIES} entries"),
        ));
    }
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let raw = item
            .as_str()
            .ok_or_else(|| err("INVALID_DNS_CONFIG", "DNS server entries must be strings"))?;
        let canonical = if ip_only {
            validate_plain_dns_ip(raw)
        } else {
            validate_dns_server(raw)
        }
        .ok_or_else(|| {
            err(
                "INVALID_DNS_SERVER",
                if ip_only {
                    "default-nameserver entries must be IP literals with an optional port"
                } else {
                    "nameserver entries must be a bounded supported DNS address: IP[:port], udp/tcp/tls/quic://host[:port] or https://host[:port][/path]"
                },
            )
        })?;
        out.push(canonical);
    }
    Ok(out)
}

fn validate_plain_dns_ip(raw: &str) -> Option<String> {
    if raw.is_empty() || raw.len() > MAX_DNS_URL_LEN || raw.bytes().any(|b| b.is_ascii_control()) {
        return None;
    }
    if let Ok(ip) = IpAddr::from_str(raw) {
        return Some(ip.to_string());
    }
    let (ip, port) = split_host_port(raw)?;
    let ip = IpAddr::from_str(ip).ok()?;
    Some(format!("{}", SocketAddr::new(ip, parse_port(port)?)))
}

fn validate_dns_server(raw: &str) -> Option<String> {
    if raw.is_empty() || raw.len() > MAX_DNS_URL_LEN || raw.bytes().any(|b| b.is_ascii_control()) {
        return None;
    }
    let trimmed = raw.trim();
    if trimmed != raw {
        return None;
    }
    if raw.contains("://") {
        let (scheme, rest) = raw.split_once("://")?;
        match scheme {
            "udp" | "tcp" | "quic" => {
                validate_scheme_host_port(rest).map(|(h, p)| format!("{scheme}://{h}{p}"))
            }
            "tls" => validate_tls_server(rest),
            "https" => {
                validate_https_like(rest).map(|(h, p, path)| format!("https://{h}{p}{path}"))
            }
            _ => None,
        }
    } else {
        validate_plain_dns_ip(raw)
    }
}

fn canonical_authority(host: &str, port: u16) -> Option<String> {
    let host = canonical_named_server(host)?;
    match host.parse::<Ipv6Addr>() {
        Ok(ip) => Some(format!("[{ip}]:{port}")),
        Err(_) => Some(format!("{host}:{port}")),
    }
}

fn validate_scheme_host_port(rest: &str) -> Option<(String, String)> {
    if rest.contains('/') || rest.contains('?') || rest.contains('#') || rest.contains('@') {
        return None;
    }
    let (host, port) = split_host_port(rest)?;
    let port = parse_port(port)?;
    let authority = canonical_authority(host, port)?;
    Some((authority, String::new()))
}

/// DoT uses the same authority grammar as other scheme endpoints, with the
/// DNS-over-TLS default port 853, and may name the certificate identity with
/// exactly one `?server_name=<DNS host>` query. The server name is an ASCII
/// LDH hostname without a root dot, not an IP literal, and is canonicalized
/// to lowercase. No other query, path, credentials or fragment is admitted.
/// The runtime separately requires a numeric connection endpoint, optionally
/// rewriting a named DoT URI through a single static dns.bootstrap-hosts IP,
/// and leaves TLS trust and SNI enforcement to the resolver transport; this
/// parser only produces the canonical URI.
fn validate_tls_server(rest: &str) -> Option<String> {
    let (authority, query) = match rest.split_once('?') {
        Some((authority, query)) => (authority, Some(query)),
        None => (rest, None),
    };
    if authority.contains('?') {
        return None;
    }
    let (host, port) = split_host_port_with_default(authority, "853")?;
    let port = parse_port(port)?;
    let authority = canonical_authority(host, port)?;
    let suffix = match query {
        None => String::new(),
        Some(query) => {
            let raw_name = query.strip_prefix("server_name=")?;
            let name = canonical_named_server(raw_name)?;
            if name.parse::<IpAddr>().is_ok() {
                return None;
            }
            format!("?server_name={name}")
        }
    };
    Some(format!("tls://{authority}{suffix}"))
}

fn validate_https_like(rest: &str) -> Option<(String, String, String)> {
    if rest.is_empty() || rest.contains('@') || rest.contains('#') || rest.contains('\\') {
        return None;
    }
    let (authority, tail) = match rest.find(['/', '?']) {
        Some(pos) => (&rest[..pos], &rest[pos..]),
        None => (rest, ""),
    };
    // DoH defaults to 443 rather than the cleartext DNS port.
    let (host, port) = split_host_port_with_default(authority, "443")?;
    let port = parse_port(port)?;
    let authority = canonical_authority(host, port)?;
    if !tail.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
        return None;
    }
    Some((authority, String::new(), tail.to_owned()))
}

fn split_host_port(raw: &str) -> Option<(&str, &str)> {
    split_host_port_with_default(raw, "53")
}

fn split_host_port_with_default<'a>(
    raw: &'a str,
    default_port: &'a str,
) -> Option<(&'a str, &'a str)> {
    if raw.starts_with('[') {
        let end = raw.find(']')?;
        let host = &raw[1..end];
        if host.is_empty() {
            return None;
        }
        let rest = &raw[end + 1..];
        if rest.is_empty() {
            return Some((host, default_port));
        }
        let port = rest.strip_prefix(':')?;
        if port.is_empty() || port.contains(']') {
            return None;
        }
        return Some((host, port));
    }
    match raw.split_once(':') {
        Some((host, port)) if !host.contains(':') && !port.contains(':') => Some((host, port)),
        Some(_) => None,
        None => Some((raw, default_port)),
    }
}

fn parse_port(raw: &str) -> Option<u16> {
    if raw.is_empty() || raw.len() > 5 || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let port: u16 = raw.parse().ok()?;
    (port != 0).then_some(port)
}

pub(super) fn parse_rule_providers(
    map: &Mapping,
    known_targets: &BTreeSet<String>,
) -> Result<Vec<RuleProviderConfig>, ConfigError> {
    let Some(value) = get(map, "rule-providers") else {
        return Ok(Vec::new());
    };
    if value.is_null() {
        return Ok(Vec::new());
    }
    let providers = value.as_mapping().ok_or_else(|| {
        err(
            "INVALID_PROVIDER_CONFIG",
            "rule-providers must be a mapping from provider names to provider definitions",
        )
    })?;
    if providers.len() > MAX_PROVIDERS {
        return Err(err(
            "INVALID_PROVIDER_CONFIG",
            format!("rule-providers accepts at most {MAX_PROVIDERS} providers"),
        ));
    }
    let mut out = Vec::with_capacity(providers.len());
    for (key, value) in providers {
        let name = key.as_str().ok_or_else(|| {
            err(
                "INVALID_PROVIDER_CONFIG",
                "rule-providers keys must be strings",
            )
        })?;
        if !valid_named_outbound_name(name) {
            return Err(err(
                "INVALID_PROVIDER_CONFIG",
                "rule-providers names must be 1 to 64 ASCII graphic characters without whitespace or commas",
            ));
        }
        out.push(parse_rule_provider(name, value, known_targets)?);
    }
    Ok(out)
}

const RULE_PROVIDER_FIELDS: [&str; 8] = [
    "type", "behavior", "format", "url", "path", "interval", "proxy", "payload",
];

fn parse_rule_provider(
    name: &str,
    value: &Value,
    known_targets: &BTreeSet<String>,
) -> Result<RuleProviderConfig, ConfigError> {
    let m = value.as_mapping().ok_or_else(|| {
        err(
            "INVALID_PROVIDER_CONFIG",
            "each rule-providers entry must be a mapping",
        )
    })?;
    for key in m.keys() {
        if !key
            .as_str()
            .is_some_and(|k| RULE_PROVIDER_FIELDS.contains(&k))
        {
            return Err(err(
                "UNSUPPORTED_PROVIDER_FIELD",
                "rule-providers entry contains an unsupported field",
            ));
        }
    }
    let kind = parse_provider_kind(m, "rule")?;
    let behavior = match get(m, "behavior").and_then(Value::as_str) {
        Some("domain") => ProviderBehavior::Domain,
        Some("ipcidr") => ProviderBehavior::Ipcidr,
        Some("classical") => ProviderBehavior::Classical,
        _ => {
            return Err(err(
                "INVALID_PROVIDER_CONFIG",
                "rule-providers behavior must be domain, ipcidr or classical",
            ))
        }
    };
    let format = parse_provider_format(m)?;
    let url = optional_https_url(m, "url")?;
    let path = optional_provider_path(m, "path")?;
    let mut interval = optional_provider_interval(m)?;
    let proxy = optional_provider_proxy(m, known_targets)?;
    let payload = match get(m, "payload") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::String(text)) => {
            let lines: Vec<String> = text
                .lines()
                .map(str::trim)
                .filter(|line| !line.is_empty())
                .map(str::to_owned)
                .collect();
            if lines.len() > MAX_PROVIDER_PAYLOAD_ENTRIES {
                return Err(err(
                    "INVALID_PROVIDER_CONFIG",
                    format!("rule-providers inline payload accepts at most {MAX_PROVIDER_PAYLOAD_ENTRIES} entries"),
                ));
            }
            validate_payload_lines(&lines)?;
            lines
        }
        Some(Value::Sequence(items)) => {
            if items.is_empty() || items.len() > MAX_PROVIDER_PAYLOAD_ENTRIES {
                return Err(err(
                    "INVALID_PROVIDER_CONFIG",
                    format!("rule-providers inline payload must contain 1 to {MAX_PROVIDER_PAYLOAD_ENTRIES} entries"),
                ));
            }
            let mut lines = Vec::with_capacity(items.len());
            for item in items {
                let raw = item.as_str().ok_or_else(|| {
                    err(
                        "INVALID_PROVIDER_CONFIG",
                        "rule-providers inline payload entries must be strings",
                    )
                })?;
                if raw.is_empty() || raw.len() > 4096 {
                    return Err(err(
                        "INVALID_PROVIDER_CONFIG",
                        "rule-providers inline payload entries must be non-empty strings of at most 4096 bytes",
                    ));
                }
                lines.push(raw.to_owned());
            }
            validate_payload_lines(&lines)?;
            lines
        }
        Some(_) => {
            return Err(err(
                "INVALID_PROVIDER_CONFIG",
                "rule-providers payload must be a string or sequence of strings",
            ))
        }
    };
    match kind {
        ProviderKind::Http => {
            if interval.is_none() {
                interval = Some(3600);
            }
            if url.is_none() {
                return Err(err(
                    "INVALID_PROVIDER_URL",
                    "rule-providers type http requires an https url",
                ));
            }
            if !payload.is_empty() {
                return Err(err(
                    "INVALID_PROVIDER_CONFIG",
                    "rule-providers type http must not carry an inline payload",
                ));
            }
        }
        ProviderKind::File => {
            if path.is_none() {
                return Err(err(
                    "INVALID_PROVIDER_CONFIG",
                    "rule-providers type file requires a safe relative path",
                ));
            }
            if url.is_some() || interval.is_some() || proxy.is_some() || !payload.is_empty() {
                return Err(err(
                    "INVALID_PROVIDER_CONFIG",
                    "rule-providers type file only accepts type, behavior, format and path",
                ));
            }
        }
        ProviderKind::Inline => {
            if payload.is_empty() {
                return Err(err(
                    "INVALID_PROVIDER_CONFIG",
                    "rule-providers type inline requires a non-empty payload",
                ));
            }
            if url.is_some() || path.is_some() || interval.is_some() || proxy.is_some() {
                return Err(err(
                    "INVALID_PROVIDER_CONFIG",
                    "rule-providers type inline only accepts type, behavior, format and payload",
                ));
            }
        }
    }
    Ok(RuleProviderConfig {
        name: name.to_owned(),
        kind,
        behavior,
        format,
        url,
        path,
        interval,
        proxy,
        payload,
    })
}

fn validate_payload_lines(lines: &[String]) -> Result<(), ConfigError> {
    for line in lines {
        if line.is_empty() || line.len() > 4096 || line.bytes().any(|b| b.is_ascii_control()) {
            return Err(err(
                "INVALID_PROVIDER_CONFIG",
                "provider payload entries must be 1 to 4096 printable bytes without ASCII controls",
            ));
        }
    }
    Ok(())
}

const PROXY_PROVIDER_FIELDS: [&str; 10] = [
    "type",
    "url",
    "path",
    "interval",
    "proxy",
    "filter",
    "exclude-filter",
    "payload",
    "format",
    "behavior",
];

pub(super) fn parse_proxy_providers(
    map: &Mapping,
    known_targets: &BTreeSet<String>,
) -> Result<(Vec<ProxyProviderConfig>, Vec<ProxyNode>), ConfigError> {
    let Some(value) = get(map, "proxy-providers") else {
        return Ok((Vec::new(), Vec::new()));
    };
    if value.is_null() {
        return Ok((Vec::new(), Vec::new()));
    }
    let providers = value.as_mapping().ok_or_else(|| {
        err(
            "INVALID_PROVIDER_CONFIG",
            "proxy-providers must be a mapping from provider names to provider definitions",
        )
    })?;
    if providers.len() > MAX_PROVIDERS {
        return Err(err(
            "INVALID_PROVIDER_CONFIG",
            format!("proxy-providers accepts at most {MAX_PROVIDERS} providers"),
        ));
    }
    let mut out = Vec::with_capacity(providers.len());
    let mut all_inline_nodes: Vec<ProxyNode> = Vec::new();
    for (key, value) in providers {
        let name = key.as_str().ok_or_else(|| {
            err(
                "INVALID_PROVIDER_CONFIG",
                "proxy-providers keys must be strings",
            )
        })?;
        if !valid_named_outbound_name(name) {
            return Err(err(
                "INVALID_PROVIDER_CONFIG",
                "proxy-providers names must be 1 to 64 ASCII graphic characters without whitespace or commas",
            ));
        }
        let provider = parse_proxy_provider(name, value, known_targets)?;
        if provider.nodes.iter().any(|node| {
            known_targets.contains(node.name())
                || all_inline_nodes
                    .iter()
                    .any(|prev| prev.name() == node.name())
        }) {
            return Err(err(
                "DUPLICATE_OUTBOUND",
                "inline proxy-providers declare duplicate proxy node names",
            ));
        }
        all_inline_nodes.extend(provider.nodes.iter().cloned());
        out.push(provider);
    }
    Ok((out, all_inline_nodes))
}

fn parse_proxy_provider(
    name: &str,
    value: &Value,
    known_targets: &BTreeSet<String>,
) -> Result<ProxyProviderConfig, ConfigError> {
    let m = value.as_mapping().ok_or_else(|| {
        err(
            "INVALID_PROVIDER_CONFIG",
            "each proxy-providers entry must be a mapping",
        )
    })?;
    for key in m.keys() {
        if !key
            .as_str()
            .is_some_and(|k| PROXY_PROVIDER_FIELDS.contains(&k))
        {
            return Err(err(
                "UNSUPPORTED_PROVIDER_FIELD",
                "proxy-providers entry contains an unsupported field",
            ));
        }
    }
    if get(m, "format").is_some() || get(m, "behavior").is_some() {
        return Err(err(
            "INVALID_PROVIDER_CONFIG",
            "formats and behaviors are rule-provider fields, not proxy-provider fields",
        ));
    }
    let kind = parse_provider_kind(m, "proxy")?;
    let url = optional_https_url(m, "url")?;
    let path = optional_provider_path(m, "path")?;
    let mut interval = optional_provider_interval(m)?;
    let proxy = optional_provider_proxy(m, known_targets)?;
    let filter = optional_provider_filter(m, "filter")?;
    let exclude_filter = optional_provider_filter(m, "exclude-filter")?;
    let payload = get(m, "payload");
    let mut nodes = Vec::new();
    match kind {
        ProviderKind::Http => {
            if interval.is_none() {
                interval = Some(3600);
            }
            if url.is_none() {
                return Err(err(
                    "INVALID_PROVIDER_URL",
                    "proxy-providers type http requires an https url",
                ));
            }
            if payload.is_some() {
                return Err(err(
                    "INVALID_PROVIDER_CONFIG",
                    "proxy-providers type http must not carry an inline payload",
                ));
            }
        }
        ProviderKind::File => {
            if path.is_none() {
                return Err(err(
                    "INVALID_PROVIDER_CONFIG",
                    "proxy-providers type file requires a safe relative path",
                ));
            }
            if url.is_some() || interval.is_some() || proxy.is_some() || payload.is_some() {
                return Err(err(
                    "INVALID_PROVIDER_CONFIG",
                    "proxy-providers type file only accepts type, path, filter and exclude-filter",
                ));
            }
        }
        ProviderKind::Inline => {
            if url.is_some() || path.is_some() || interval.is_some() || proxy.is_some() {
                return Err(err(
                    "INVALID_PROVIDER_CONFIG",
                    "proxy-providers type inline only accepts type, payload, filter and exclude-filter",
                ));
            }
            let items = payload.and_then(Value::as_sequence).ok_or_else(|| {
                err(
                    "INVALID_PROVIDER_CONFIG",
                    "proxy-providers type inline requires a payload sequence of proxy mappings",
                )
            })?;
            if items.is_empty() || items.len() > MAX_PROXIES {
                return Err(err(
                    "INVALID_PROVIDER_CONFIG",
                    format!(
                        "proxy-providers inline payload must contain 1 to {MAX_PROXIES} proxies"
                    ),
                ));
            }
            let mut wrapper = Mapping::new();
            wrapper.insert(
                Value::String("proxies".to_owned()),
                Value::Sequence(items.clone()),
            );
            nodes = parse_proxies(&wrapper)?;
        }
    }
    Ok(ProxyProviderConfig {
        name: name.to_owned(),
        kind,
        url,
        path,
        interval,
        proxy,
        filter,
        exclude_filter,
        nodes,
    })
}

fn parse_provider_kind(m: &Mapping, what: &str) -> Result<ProviderKind, ConfigError> {
    match get(m, "type").and_then(Value::as_str) {
        Some("http") => Ok(ProviderKind::Http),
        Some("file") => Ok(ProviderKind::File),
        Some("inline") => Ok(ProviderKind::Inline),
        _ => Err(err(
            "INVALID_PROVIDER_CONFIG",
            format!("{what}-providers type must be http, file or inline"),
        )),
    }
}

fn parse_provider_format(m: &Mapping) -> Result<ProviderFormat, ConfigError> {
    match get(m, "format") {
        None | Some(Value::Null) => Ok(ProviderFormat::Yaml),
        Some(Value::String(s)) if s == "yaml" => Ok(ProviderFormat::Yaml),
        Some(Value::String(s)) if s == "text" => Ok(ProviderFormat::Text),
        Some(_) => Err(err(
            "INVALID_PROVIDER_FORMAT",
            "rule-providers format must be yaml or text",
        )),
    }
}

fn optional_https_url(m: &Mapping, field: &str) -> Result<Option<String>, ConfigError> {
    match get(m, field) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => {
            if !valid_https_url(s) {
                return Err(err(
                    "INVALID_PROVIDER_URL",
                    "provider url must be an https URL without credentials, of at most 2048 printable ASCII characters",
                ));
            }
            Ok(Some(s.clone()))
        }
        Some(_) => Err(err(
            "INVALID_PROVIDER_URL",
            "provider url must be an https URL string",
        )),
    }
}

pub(super) fn valid_https_url(url: &str) -> bool {
    if url.is_empty()
        || url.len() > MAX_PROVIDER_URL_LEN
        || !url.bytes().all(|b| (0x21..=0x7e).contains(&b))
        || url.contains('@')
        || url.contains('#')
        || url.contains('\\')
    {
        return false;
    }
    let Some(rest) = url.strip_prefix("https://") else {
        return false;
    };
    validate_https_like(rest).is_some_and(|(host, _, _)| !host.is_empty())
}

fn optional_provider_path(m: &Mapping, field: &str) -> Result<Option<String>, ConfigError> {
    match get(m, field) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => {
            if !valid_relative_path(s) {
                return Err(err(
                    "INVALID_PROVIDER_PATH",
                    "provider path must be a safe relative path of 1 to 256 bytes without NUL, controls, backslashes, empty segments or ..",
                ));
            }
            Ok(Some(s.clone()))
        }
        Some(_) => Err(err(
            "INVALID_PROVIDER_PATH",
            "provider path must be a string",
        )),
    }
}

pub(super) fn valid_relative_path(path: &str) -> bool {
    if path.is_empty()
        || path.len() > 256
        || path.starts_with('/')
        || path.ends_with('/')
        || path.contains('\\')
        || path.contains(':')
        || !path.bytes().all(|b| (0x20..=0x7e).contains(&b))
    {
        return false;
    }
    path.split('/').all(|segment| {
        !segment.is_empty()
            && segment != "."
            && segment != ".."
            && segment.bytes().all(|b| (0x21..=0x7e).contains(&b))
    })
}

fn optional_provider_interval(m: &Mapping) -> Result<Option<u32>, ConfigError> {
    match get(m, "interval") {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v
            .as_u64()
            .filter(|n| (60..=86400).contains(n))
            .map(|n| Some(n as u32))
            .ok_or_else(|| {
                err(
                    "INVALID_PROVIDER_CONFIG",
                    "provider interval must be an integer from 60 to 86400 seconds",
                )
            }),
    }
}

fn optional_provider_proxy(
    m: &Mapping,
    known_targets: &BTreeSet<String>,
) -> Result<Option<String>, ConfigError> {
    match get(m, "proxy") {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) if valid_named_outbound_name(s) && known_targets.contains(s) => {
            Ok(Some(s.clone()))
        }
        Some(_) => Err(err(
            "INVALID_PROVIDER_CONFIG",
            "provider proxy must name a configured proxy or group",
        )),
    }
}

fn optional_provider_filter(m: &Mapping, field: &str) -> Result<Option<SafeRegex>, ConfigError> {
    match get(m, field) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(pattern)) => SafeRegex::compile(pattern).map(Some).map_err(|_| {
            err(
                "INVALID_PROVIDER_FILTER",
                format!("provider {field} is not a valid bounded regular expression"),
            )
        }),
        Some(_) => Err(err(
            "INVALID_PROVIDER_FILTER",
            format!("provider {field} must be a regular expression string"),
        )),
    }
}

pub(super) fn parse_tun(map: &Mapping) -> Result<TunConfig, ConfigError> {
    let Some(value) = get(map, "tun") else {
        return Ok(TunConfig::default());
    };
    if value.is_null() {
        return Ok(TunConfig::default());
    }
    let m = value.as_mapping().ok_or_else(|| {
        err(
            "INVALID_TUN_CONFIG",
            "tun must be a mapping when present in the full-v2 profile",
        )
    })?;
    for key in m.keys() {
        if key.as_str() != Some("enable") {
            return Err(err(
                "UNSUPPORTED_TUN_FIELD",
                "tun only accepts enable: false; TUN device options are not modelled",
            ));
        }
    }
    let enable = match get(m, "enable") {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(_) => return Err(err("INVALID_TUN_CONFIG", "tun.enable must be a boolean")),
    };
    if enable {
        return Err(err(
            "UNSUPPORTED_TUN",
            "tun.enable: true is not executable in yone-core full-v2; disable TUN or use an external data plane",
        ));
    }
    Ok(TunConfig { enable: false })
}

pub(super) fn parse_listeners(map: &Mapping) -> Result<Vec<ListenerConfig>, ConfigError> {
    let Some(value) = get(map, "listeners") else {
        return Ok(Vec::new());
    };
    if value.is_null() {
        return Ok(Vec::new());
    }
    let items = value.as_sequence().ok_or_else(|| {
        err(
            "INVALID_LISTENER_CONFIG",
            "listeners must be a sequence when present in the full-v2 profile",
        )
    })?;
    if items.is_empty() {
        return Ok(Vec::new());
    }
    Err(err(
        "UNSUPPORTED_LISTENERS",
        "listeners are not executable in yone-core full-v2; omit listeners or use an empty sequence",
    ))
}
