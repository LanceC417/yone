//! Mapping from the validated full-v2 DNS model into the shared resolver.
//!
//! Only policy fields with executable semantics are admitted. Unsupported
//! fields fail before a run or snapshot is published; none is ignored.
use crate::RuntimeError;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use yone_core::{Config, EnhancedMode, FallbackFilter};
use yone_dns::{DnsConfigBuilder, DnsResolver, DnsTransport, NameServer, PolicyPattern};

pub(crate) const DEFAULT_DNS_LISTEN: &str = "127.0.0.1:1053";

fn unsupported_dns(message: &'static str) -> RuntimeError {
    RuntimeError::new("UNSUPPORTED_DNS_FEATURE", message)
}

fn invalid_dns(message: &'static str) -> RuntimeError {
    RuntimeError::new("INVALID_DNS_CONFIG", message)
}

/// Normalize one core DNS endpoint into the URI accepted by yone-dns. Plain
/// IP literals use UDP port 53, as in Clash. Only numeric endpoints and
/// literal-IP DoH URLs are admitted: resolving a nameserver hostname would
/// itself require DNS and the runtime intentionally configures no bootstrap
/// or system resolver fallback.
fn map_nameserver(raw: &str) -> Result<String, RuntimeError> {
    let uri = if let Ok(ip) = raw.parse::<IpAddr>() {
        format!("udp://{}", SocketAddr::new(ip, 53))
    } else if let Ok(addr) = raw.parse::<SocketAddr>() {
        format!("udp://{addr}")
    } else if raw.contains("://") {
        raw.to_owned()
    } else {
        return Err(unsupported_dns(
            "DNS nameserver must use an IP literal, optionally with an explicit port",
        ));
    };
    let parsed = NameServer::parse(&uri)
        .map_err(|_| unsupported_dns("DNS nameserver URI or transport is unsupported"))?;
    match parsed {
        NameServer::Udp(_) | NameServer::Tcp(_) => Ok(uri),
        NameServer::Tls { addr, server_name } => {
            if server_name != addr.ip().to_string() {
                return Err(unsupported_dns(
                    "DoT server_name overrides are unsupported; only IP-address identity is executable",
                ));
            }
            Ok(uri)
        }
        NameServer::Https { url } => {
            let host = url.host_str().unwrap_or_default();
            let unbracketed = host
                .strip_prefix('[')
                .and_then(|value| value.strip_suffix(']'))
                .unwrap_or(host);
            if unbracketed.parse::<IpAddr>().is_err() {
                return Err(unsupported_dns(
                    "DoH nameserver hostnames, bootstrap and system resolution are unsupported; use an IP-literal URL",
                ));
            }
            Ok(uri)
        }
    }
}

/// Admit only plain exact ASCII host names in `nameserver-policy`.
/// Clash-style wildcard/suffix/geosite/rule-set keys cannot all be mapped to
/// the resolver's pattern grammar without changing their meaning, so they are
/// rejected instead of being misread as an exact name (for example `+.a.test`).
fn map_policy_pattern(pattern: &str) -> Result<(), RuntimeError> {
    let trimmed = pattern.strip_suffix('.').unwrap_or(pattern);
    let labels_ok = !trimmed.is_empty()
        && trimmed.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || byte == b'.' || byte == b'-' || byte == b'_'
        })
        && trimmed
            .split('.')
            .all(|label| !label.is_empty() && !label.starts_with('-') && !label.ends_with('-'));
    if !labels_ok {
        return Err(unsupported_dns(
            "only plain exact ASCII host names are supported in dns.nameserver-policy; wildcard, suffix and rule-set patterns are unsupported",
        ));
    }
    match PolicyPattern::parse(pattern) {
        Ok(PolicyPattern::Exact(_)) => Ok(()),
        _ => Err(unsupported_dns(
            "only plain exact ASCII host names are supported in dns.nameserver-policy",
        )),
    }
}

/// Construct the runtime resolver for one published configuration.
/// Disabled DNS keeps the historical system-resolution path. Enabled DNS
/// requires explicit endpoints and uses only yone-dns (strict WebPKI for
/// built-in DoT/DoH; a custom transport is an embedding API, never YAML/CLI).
pub(crate) fn build_dns_runtime(
    config: &Config,
    transport: Option<Arc<dyn DnsTransport>>,
) -> Result<Option<Arc<DnsResolver>>, RuntimeError> {
    let dns = config.dns();
    if !dns.enable {
        return Ok(None);
    }
    if dns.enhanced_mode != EnhancedMode::Normal {
        return Err(unsupported_dns(
            "non-normal enhanced-mode (fake-ip/redir-host) is unsupported",
        ));
    }
    if dns.respect_rules {
        return Err(unsupported_dns(
            "DNS respect-rules routing is unsupported in this outbound runtime",
        ));
    }
    if !dns.default_nameserver.is_empty() {
        return Err(unsupported_dns(
            "DNS default-nameserver bootstrap lists are unsupported",
        ));
    }
    if !dns.fallback.is_empty() {
        return Err(unsupported_dns("DNS fallback nameservers are unsupported"));
    }
    if dns.fallback_filter != FallbackFilter::default() {
        return Err(unsupported_dns(
            "custom DNS fallback-filter settings are unsupported",
        ));
    }
    if dns.listen != DEFAULT_DNS_LISTEN {
        return Err(unsupported_dns(
            "dns.listen is unsupported: this runtime has no inbound DNS server and does not bind a DNS listener",
        ));
    }
    if dns.nameserver.is_empty() {
        // Keep the established full-v2 profile rejection for an enabled DNS
        // section without any explicit resolver endpoint.
        return Err(RuntimeError::new(
            "UNSUPPORTED_PROFILE_FEATURE",
            "full-v2 DNS requires at least one explicit nameserver when enabled",
        ));
    }

    let mut builder = DnsConfigBuilder::default()
        .cache_enabled(dns.cache)
        .ipv6(dns.ipv6);
    for raw in &dns.nameserver {
        builder = builder.nameserver(&map_nameserver(raw)?);
    }
    for (pattern, servers) in &dns.nameserver_policy {
        map_policy_pattern(pattern)?;
        let mut mapped = Vec::with_capacity(servers.len());
        for server in servers {
            mapped.push(map_nameserver(server)?);
        }
        builder = builder.nameserver_policy(pattern, mapped);
    }
    for (host, ips) in &dns.hosts {
        if host.contains('*') {
            return Err(unsupported_dns(
                "wildcard dns.hosts entries are unsupported; only exact host entries are executable",
            ));
        }
        if yone_dns::Name::parse_host(host).is_err() {
            return Err(unsupported_dns(
                "dns.hosts key is not an exact host name supported by the resolver",
            ));
        }
        for ip in ips {
            let parsed = ip
                .parse::<IpAddr>()
                .map_err(|_| invalid_dns("dns.hosts contains an invalid IP literal"))?;
            builder = builder.hosts_entry(host, parsed);
        }
    }
    let mapped = builder
        .build()
        .map_err(|_| invalid_dns("full-v2 DNS configuration could not be built"))?;
    let resolver = match transport {
        Some(transport) => DnsResolver::with_transport(mapped, transport),
        None => DnsResolver::new(mapped),
    }
    .map_err(|_| invalid_dns("full-v2 DNS resolver could not be initialized"))?;
    Ok(Some(Arc::new(resolver)))
}
