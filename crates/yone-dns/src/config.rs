//! Resolver configuration, nameserver URIs, policy patterns, and TLS roots.

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::CertificateDer;
use rustls::RootCertStore;
use url::{Host, Url};

use crate::cache::CacheConfig;
use crate::error::DnsError;
use crate::fake_ip::FakeIpConfig;
use crate::wire::Name;

/// A configured DNS server endpoint.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NameServer {
    /// Classic DNS over UDP; truncated replies retry TCP to the same address.
    Udp(SocketAddr),
    /// DNS over TCP with two-byte length framing.
    Tcp(SocketAddr),
    /// DNS over TLS (RFC 7858), always with strict rustls certificate and
    /// server-name verification.
    Tls {
        addr: SocketAddr,
        server_name: String,
    },
    /// DNS over HTTPS (RFC 8484), strict TLS and bounded HTTP/1.1 or HTTP/2.
    Https { url: Url },
}

impl NameServer {
    /// Parses `udp://ip:port`, `tcp://ip:port`, `tls://ip:port?server_name=host`,
    /// or `https://host[:port]/path`.
    ///
    /// Plain UDP/TCP/TLS endpoints require an IP literal so endpoint resolution
    /// can never recursively call the resolver. HTTPS hostnames use only an
    /// explicit bootstrap mapping or an IP literal and never invoke the system
    /// resolver.
    pub fn parse(input: &str) -> Result<Self, DnsError> {
        let url = Url::parse(input).map_err(|_| DnsError::Config("invalid nameserver URI"))?;
        if !url.username().is_empty() || url.password().is_some() {
            return Err(DnsError::Config(
                "nameserver URI must not contain credentials",
            ));
        }
        if url.fragment().is_some() {
            return Err(DnsError::Config(
                "nameserver URI must not contain a fragment",
            ));
        }
        match url.scheme() {
            "udp" | "tcp" => {
                if !matches!(url.path(), "" | "/") {
                    return Err(DnsError::Config(
                        "plain nameserver URI must not contain a path",
                    ));
                }
                if url.query().is_some() {
                    return Err(DnsError::Config(
                        "plain nameserver URI must not contain a query",
                    ));
                }
                let ip = url_ip(&url)?;
                let port = url.port().unwrap_or(53);
                if port == 0 {
                    return Err(DnsError::Config("nameserver port must not be zero"));
                }
                let addr = SocketAddr::new(ip, port);
                if url.scheme() == "udp" {
                    Ok(Self::Udp(addr))
                } else {
                    Ok(Self::Tcp(addr))
                }
            }
            "tls" => {
                if !matches!(url.path(), "" | "/") {
                    return Err(DnsError::Config(
                        "TLS nameserver URI must not contain a path",
                    ));
                }
                let port = url.port().unwrap_or(853);
                if port == 0 {
                    return Err(DnsError::Config("nameserver port must not be zero"));
                }
                let addr = SocketAddr::new(url_ip(&url)?, port);
                let mut query_name: Option<String> = None;
                for (key, value) in url.query_pairs() {
                    if key != "server_name" || query_name.is_some() {
                        return Err(DnsError::Config(
                            "TLS nameserver URI supports only one server_name parameter",
                        ));
                    }
                    if value.is_empty() || value.len() > 253 {
                        return Err(DnsError::Config("invalid TLS server_name parameter"));
                    }
                    query_name = Some(value.to_ascii_lowercase());
                }
                let server_name = match query_name {
                    Some(name) => name,
                    None => match url.host() {
                        Some(Host::Domain(domain)) => domain.to_ascii_lowercase(),
                        Some(Host::Ipv4(ip)) => ip.to_string(),
                        Some(Host::Ipv6(ip)) => ip.to_string(),
                        None => return Err(DnsError::Config("TLS nameserver requires a host")),
                    },
                };
                Ok(Self::Tls { addr, server_name })
            }
            "https" => {
                let Some(host) = url.host() else {
                    return Err(DnsError::Config("DoH URI requires a host"));
                };
                if let Some(port) = url.port() {
                    if port == 0 {
                        return Err(DnsError::Config("nameserver port must not be zero"));
                    }
                }
                let _ = host;
                Ok(Self::Https { url })
            }
            _ => Err(DnsError::Config(
                "nameserver URI scheme must be udp, tcp, tls, or https",
            )),
        }
    }
}

fn url_ip(url: &Url) -> Result<IpAddr, DnsError> {
    match url.host() {
        Some(Host::Ipv4(ip)) => Ok(IpAddr::V4(ip)),
        Some(Host::Ipv6(ip)) => Ok(IpAddr::V6(ip)),
        // The `url` crate represents hosts of non-special schemes such as
        // `udp://127.0.0.1:53` as opaque domains. Parse only an IP literal
        // here, never a DNS hostname (which would require resolution).
        Some(Host::Domain(host)) => host
            .parse::<IpAddr>()
            .map_err(|_| DnsError::Config("plain nameserver endpoint must use an IP literal")),
        None => Err(DnsError::Config("nameserver URI requires an IP address")),
    }
}

/// How a nameserver-policy key matches a canonical query name.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PolicyPattern {
    /// Matches only the exact name.
    Exact(Name),
    /// Matches the apex and all subdomains.
    Suffix(Name),
    /// Matches canonical names beginning with this literal lowercase prefix.
    Prefix(String),
}

impl PolicyPattern {
    /// Supported keys: example.test (exact), .example.test or *.example.test
    /// (suffix including apex), and www.example.test* or www.* (prefix).
    pub fn parse(input: &str) -> Result<Self, DnsError> {
        if input.is_empty() {
            return Err(DnsError::Config(
                "nameserver policy pattern must not be empty",
            ));
        }
        if let Some(rest) = input.strip_prefix('=') {
            let name =
                Name::parse(rest).map_err(|_| DnsError::Config("invalid exact policy domain"))?;
            if name.is_root() {
                return Err(DnsError::Config(
                    "policy root domain must be written as a suffix pattern",
                ));
            }
            return Ok(Self::Exact(name));
        }
        if let Some(rest) = input.strip_prefix("*.").or_else(|| input.strip_prefix('.')) {
            let name =
                Name::parse(rest).map_err(|_| DnsError::Config("invalid suffix policy domain"))?;
            if name.is_root() {
                return Err(DnsError::Config("suffix policy requires a non-root domain"));
            }
            return Ok(Self::Suffix(name));
        }
        if let Some(without_star) = input.strip_suffix('*') {
            if without_star.is_empty() || without_star.contains('*') {
                return Err(DnsError::Config(
                    "prefix policy must end with exactly one wildcard",
                ));
            }
            let boundary = without_star.ends_with('.');
            let base_text = without_star.trim_end_matches('.');
            let base = Name::parse(base_text)
                .map_err(|_| DnsError::Config("invalid prefix policy domain"))?;
            if base.is_root() {
                return Err(DnsError::Config("prefix policy requires a non-root domain"));
            }
            let prefix = if boundary || without_star.ends_with("*.") {
                format!("{}.", base.as_str())
            } else {
                base.as_str().to_owned()
            };
            return Ok(Self::Prefix(prefix));
        }
        let name =
            Name::parse(input).map_err(|_| DnsError::Config("invalid exact policy domain"))?;
        if name.is_root() {
            return Err(DnsError::Config("exact policy requires a non-root domain"));
        }
        Ok(Self::Exact(name))
    }

    pub fn matches(&self, name: &Name) -> bool {
        match self {
            Self::Exact(expected) => name == expected,
            Self::Suffix(suffix) => name.is_subdomain_of(suffix),
            Self::Prefix(prefix) => name.as_str().starts_with(prefix),
        }
    }
}

impl fmt::Display for PolicyPattern {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Exact(name) => write!(f, "={name}"),
            Self::Suffix(name) => write!(f, "*.{name}"),
            Self::Prefix(prefix) => write!(f, "{prefix}*"),
        }
    }
}

/// Controls when a valid primary answer or failure triggers fallback.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FallbackFilter {
    /// Fall back after primary transport failures (including timeouts).
    pub on_transport_error: bool,
    /// Fall back after SERVFAIL, REFUSED, FORMERR, NOTIMP, or other error RCODE.
    pub on_server_failure: bool,
    /// Fall back when every primary nameserver answered NXDOMAIN.
    pub on_nxdomain: bool,
    /// Fall back when every primary nameserver answered NODATA (empty).
    pub on_empty: bool,
}

impl Default for FallbackFilter {
    fn default() -> Self {
        Self {
            on_transport_error: true,
            on_server_failure: true,
            on_nxdomain: false,
            on_empty: false,
        }
    }
}

/// Fully validated resolver configuration.
#[derive(Clone)]
pub struct DnsConfig {
    pub nameservers: Vec<NameServer>,
    pub fallback: Vec<NameServer>,
    pub hosts: BTreeMap<Name, Vec<IpAddr>>,
    /// Wildcard hosts suffixes. Each entry matches only strict subdomains of
    /// its key; the suffix itself is not matched. Exact `hosts` take priority,
    /// then the most specific matching suffix.
    pub wildcard_hosts: BTreeMap<Name, Vec<IpAddr>>,
    pub policies: BTreeMap<PolicyPattern, Vec<NameServer>>,
    pub fallback_filter: FallbackFilter,
    pub respect_rules: bool,
    pub fake_ip: Option<FakeIpConfig>,
    pub fake_ip_capacity: usize,
    pub cache: CacheConfig,
    pub cache_enabled: bool,
    pub request_timeout: Duration,
    pub tls_roots: Arc<RootCertStore>,
    pub bootstrap: HashMap<String, Vec<SocketAddr>>,
    pub max_cname_depth: usize,
    pub ipv6: bool,
}

impl fmt::Debug for DnsConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DnsConfig")
            .field("nameservers", &self.nameservers)
            .field("fallback", &self.fallback)
            .field("hosts", &self.hosts)
            .field("wildcard_hosts", &self.wildcard_hosts)
            .field("policies", &self.policies)
            .field("fallback_filter", &self.fallback_filter)
            .field("respect_rules", &self.respect_rules)
            .field("fake_ip", &self.fake_ip)
            .field("fake_ip_capacity", &self.fake_ip_capacity)
            .field("cache", &self.cache)
            .field("cache_enabled", &self.cache_enabled)
            .field("request_timeout", &self.request_timeout)
            .field("bootstrap", &self.bootstrap)
            .field("max_cname_depth", &self.max_cname_depth)
            .finish_non_exhaustive()
    }
}

impl DnsConfig {
    pub fn builder() -> DnsConfigBuilder {
        DnsConfigBuilder::default()
    }

    /// Chooses nameservers using policy specificity: exact, then longest
    /// matching suffix, then longest matching prefix, otherwise primary list.
    pub fn nameservers_for(&self, name: &Name) -> Vec<NameServer> {
        if let Some(servers) = self.policies.get(&PolicyPattern::Exact(name.clone())) {
            return servers.clone();
        }
        let suffix_best = self
            .policies
            .iter()
            .filter_map(|(pattern, servers)| match pattern {
                PolicyPattern::Suffix(suffix) if name.is_subdomain_of(suffix) => {
                    Some((suffix.label_count(), servers))
                }
                _ => None,
            })
            .max_by_key(|(labels, _)| *labels);
        if let Some((_, servers)) = suffix_best {
            return servers.clone();
        }
        let prefix_best = self
            .policies
            .iter()
            .filter_map(|(pattern, servers)| match pattern {
                PolicyPattern::Prefix(prefix) if name.as_str().starts_with(prefix) => {
                    Some((prefix.len(), servers))
                }
                _ => None,
            })
            .max_by_key(|(length, _)| *length);
        if let Some((_, servers)) = prefix_best {
            return servers.clone();
        }
        self.nameservers.clone()
    }

    /// Returns explicit hosts first, otherwise the addresses under the most
    /// specific wildcard suffix that is a proper parent of `name`.
    pub fn hosts_for(&self, name: &Name) -> Option<&[IpAddr]> {
        if let Some(addresses) = self.hosts.get(name) {
            return Some(addresses.as_slice());
        }
        self.wildcard_hosts
            .iter()
            .filter(|(suffix, _)| name.is_strict_subdomain_of(suffix))
            .max_by_key(|(suffix, _)| suffix.label_count())
            .map(|(_, addresses)| addresses.as_slice())
    }

    pub fn bootstrap_for(&self, host: &str) -> Option<&[SocketAddr]> {
        self.bootstrap
            .get(&host.to_ascii_lowercase())
            .map(Vec::as_slice)
    }

    pub fn validate(&self) -> Result<(), DnsError> {
        if self.nameservers.is_empty() {
            return Err(DnsError::Config("at least one nameserver is required"));
        }
        self.cache.validate()?;
        if self.request_timeout.is_zero() {
            return Err(DnsError::Config("request_timeout must be positive"));
        }
        if self.fake_ip_capacity == 0 {
            return Err(DnsError::Config("fake_ip_capacity must be positive"));
        }
        if !(1..=32).contains(&self.max_cname_depth) {
            return Err(DnsError::Config("max_cname_depth must be between 1 and 32"));
        }
        Ok(())
    }
}

/// Chained builder for DnsConfig. Invalid entries are retained as a static
/// configuration error and reported by build(); builder methods never panic.
pub struct DnsConfigBuilder {
    config: DnsConfig,
    error: Option<&'static str>,
}

impl Default for DnsConfigBuilder {
    fn default() -> Self {
        let mut tls_roots = RootCertStore::empty();
        tls_roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        Self {
            config: DnsConfig {
                nameservers: Vec::new(),
                fallback: Vec::new(),
                hosts: BTreeMap::new(),
                wildcard_hosts: BTreeMap::new(),
                policies: BTreeMap::new(),
                fallback_filter: FallbackFilter::default(),
                respect_rules: false,
                fake_ip: None,
                fake_ip_capacity: 4096,
                cache: CacheConfig::default(),
                cache_enabled: true,
                request_timeout: Duration::from_secs(5),
                tls_roots: Arc::new(tls_roots),
                bootstrap: HashMap::new(),
                max_cname_depth: 8,
                ipv6: true,
            },
            error: None,
        }
    }
}

impl DnsConfigBuilder {
    fn record<T>(&mut self, result: Result<T, DnsError>) -> Option<T> {
        match result {
            Ok(value) => Some(value),
            Err(DnsError::Config(reason)) => {
                if self.error.is_none() {
                    self.error = Some(reason);
                }
                None
            }
            Err(_) => {
                if self.error.is_none() {
                    self.error = Some("invalid resolver configuration value");
                }
                None
            }
        }
    }

    pub fn nameserver(mut self, uri: &str) -> Self {
        match NameServer::parse(uri) {
            Ok(server) => self.config.nameservers.push(server),
            Err(DnsError::Config(reason)) => {
                if self.error.is_none() {
                    self.error = Some(reason);
                }
            }
            Err(_) => {
                if self.error.is_none() {
                    self.error = Some("invalid nameserver URI");
                }
            }
        }
        self
    }

    pub fn nameservers<I, S>(mut self, uris: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        for uri in uris {
            self = self.nameserver(uri.as_ref());
        }
        self
    }

    pub fn fallback_uri(mut self, uri: &str) -> Self {
        match NameServer::parse(uri) {
            Ok(server) => self.config.fallback.push(server),
            Err(DnsError::Config(reason)) => {
                if self.error.is_none() {
                    self.error = Some(reason);
                }
            }
            Err(_) => {
                if self.error.is_none() {
                    self.error = Some("invalid fallback nameserver URI");
                }
            }
        }
        self
    }

    pub fn fallback<I, S>(mut self, uris: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        for uri in uris {
            self = self.fallback_uri(uri.as_ref());
        }
        self
    }

    pub fn fallback_filter(mut self, filter: FallbackFilter) -> Self {
        self.config.fallback_filter = filter;
        self
    }

    pub fn hosts_entry(mut self, host: &str, ip: IpAddr) -> Self {
        match Name::parse_host(host) {
            Ok(name) => {
                self.config.hosts.entry(name).or_default().push(ip);
            }
            Err(_) => {
                if self.error.is_none() {
                    self.error = Some("invalid hosts entry host name");
                }
            }
        }
        self
    }

    /// Adds one address for strict subdomains of `suffix`. The suffix itself
    /// is not matched. Exact `hosts_entry` names take priority over wildcard
    /// entries, and the most specific matching suffix supplies the addresses.
    pub fn wildcard_hosts_entry(mut self, suffix: &str, ip: IpAddr) -> Self {
        match Name::parse_host(suffix) {
            Ok(name) => {
                self.config.wildcard_hosts.entry(name).or_default().push(ip);
            }
            Err(_) => {
                if self.error.is_none() {
                    self.error = Some("invalid wildcard hosts suffix");
                }
            }
        }
        self
    }

    pub fn nameserver_policy<I, S>(mut self, pattern: &str, uris: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let parsed = match PolicyPattern::parse(pattern) {
            Ok(pattern) => pattern,
            Err(DnsError::Config(reason)) => {
                if self.error.is_none() {
                    self.error = Some(reason);
                }
                return self;
            }
            Err(_) => {
                if self.error.is_none() {
                    self.error = Some("invalid nameserver policy pattern");
                }
                return self;
            }
        };
        let mut servers = Vec::new();
        for uri in uris {
            match NameServer::parse(uri.as_ref()) {
                Ok(server) => servers.push(server),
                Err(DnsError::Config(reason)) => {
                    if self.error.is_none() {
                        self.error = Some(reason);
                    }
                    return self;
                }
                Err(_) => {
                    if self.error.is_none() {
                        self.error = Some("invalid nameserver policy URI");
                    }
                    return self;
                }
            }
        }
        if servers.is_empty() {
            if self.error.is_none() {
                self.error = Some("nameserver policy requires at least one nameserver");
            }
            return self;
        }
        self.config
            .policies
            .entry(parsed)
            .or_default()
            .extend(servers);
        self
    }

    pub fn respect_rules(mut self, enabled: bool) -> Self {
        self.config.respect_rules = enabled;
        self
    }

    /// Configures a single deterministic fake-IP family range in CIDR form.
    pub fn fake_ip(mut self, cidr: &str) -> Self {
        if self.config.fake_ip.is_some() {
            if self.error.is_none() {
                self.error =
                    Some("fake_ip may be configured only once (use IPv4 or IPv6, not both)");
            }
            return self;
        }
        if let Some(config) = self.record(FakeIpConfig::parse(cidr)) {
            self.config.fake_ip = Some(config);
        }
        self
    }

    pub fn fake_ip_capacity(mut self, capacity: usize) -> Self {
        self.config.fake_ip_capacity = capacity;
        self
    }

    pub fn cache_ttl(mut self, min_ttl: u32, max_ttl: u32) -> Self {
        self.config.cache.min_ttl = min_ttl;
        self.config.cache.max_ttl = max_ttl;
        self
    }

    pub fn cache_capacity(mut self, max_entries: usize) -> Self {
        self.config.cache.max_entries = max_entries;
        self
    }

    /// Enables or disables the resolver cache. Disabling skips cache reads and
    /// writes while retaining in-flight request coalescing.
    pub fn cache_enabled(mut self, enabled: bool) -> Self {
        self.config.cache_enabled = enabled;
        self
    }

    /// Enables or disables IPv6 lookups and results. When false, AAAA is
    /// neither queried nor returned by resolve or lookup.
    pub fn ipv6(mut self, enabled: bool) -> Self {
        self.config.ipv6 = enabled;
        self
    }

    pub fn negative_ttl(mut self, seconds: u32) -> Self {
        self.config.cache.negative_ttl = seconds;
        self
    }

    pub fn request_timeout(mut self, timeout: Duration) -> Self {
        self.config.request_timeout = timeout;
        self
    }

    pub fn max_cname_depth(mut self, depth: usize) -> Self {
        self.config.max_cname_depth = depth;
        self
    }

    /// Adds one PEM-encoded CA certificate to the trust store. The built-in
    /// webpki roots remain trusted. There is deliberately no verification
    /// bypass option.
    pub fn tls_root_ca_pem(mut self, pem: &[u8]) -> Self {
        let mut certificates: Vec<CertificateDer<'static>> = Vec::new();
        for item in CertificateDer::pem_slice_iter(pem) {
            match item {
                Ok(certificate) => certificates.push(certificate.into_owned()),
                Err(_) => {
                    if self.error.is_none() {
                        self.error = Some("invalid PEM in TLS root CA bundle");
                    }
                    return self;
                }
            }
        }
        if certificates.is_empty() {
            if self.error.is_none() {
                self.error = Some("TLS root CA PEM contains no certificates");
            }
            return self;
        }
        let mut roots = (*self.config.tls_roots).clone();
        for certificate in certificates {
            if roots.add(certificate).is_err() {
                if self.error.is_none() {
                    self.error = Some("TLS root CA certificate is not a valid CA certificate");
                }
                return self;
            }
        }
        self.config.tls_roots = Arc::new(roots);
        self
    }

    /// Maps a DoH endpoint hostname to an explicit socket address. Built-in
    /// DoH never calls the system resolver. Multiple calls append addresses.
    pub fn bootstrap_host(mut self, host: &str, addr: SocketAddr) -> Self {
        let key = host.trim().trim_matches(['[', ']']).to_ascii_lowercase();
        if key.is_empty()
            || key.len() > 253
            || key.bytes().any(|b| b.is_ascii_whitespace() || b == b'/')
        {
            if self.error.is_none() {
                self.error = Some("invalid DoH bootstrap host name");
            }
            return self;
        }
        self.config.bootstrap.entry(key).or_default().push(addr);
        self
    }

    pub fn build(self) -> Result<DnsConfig, DnsError> {
        if let Some(reason) = self.error {
            return Err(DnsError::Config(reason));
        }
        // Rebuild the root store through validation-independent checks: TLS
        // roots are already populated by default() or tls_root_ca_pem().
        self.config.validate()?;
        // Validate TLS server names eagerly so bad configuration never waits
        // until a live connection attempt.
        for server in self
            .config
            .nameservers
            .iter()
            .chain(self.config.fallback.iter())
        {
            if let NameServer::Tls { server_name, .. } = server {
                rustls::pki_types::ServerName::try_from(server_name.clone()).map_err(|_| {
                    DnsError::Config("invalid TLS server_name for certificate verification")
                })?;
            }
        }
        for servers in self.config.policies.values() {
            for server in servers {
                if let NameServer::Tls { server_name, .. } = server {
                    rustls::pki_types::ServerName::try_from(server_name.clone()).map_err(|_| {
                        DnsError::Config("invalid TLS server_name for certificate verification")
                    })?;
                }
            }
        }
        Ok(self.config)
    }
}
