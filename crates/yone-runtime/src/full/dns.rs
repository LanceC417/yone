//! Mapping from the validated full-v2 DNS model into the shared resolver.
//!
//! Only policy fields with executable semantics are admitted. Unsupported
//! fields fail before a run or snapshot is published; none is ignored.
use crate::RuntimeError;
use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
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
/// IP literals use UDP port 53, as in Clash. UDP/TCP/TLS connection peers and
/// DoH IP-literal URLs remain numeric. A DoH hostname is admitted only with
/// an explicit static dns.bootstrap-hosts mapping; its TLS identity and HTTP
/// authority remain that hostname, while its peer addresses come only from
/// that map. System DNS and implicit resolver bootstrap are never used. A DoT
/// endpoint's optional `server_name` changes certificate identity and SNI only;
/// it never selects or resolves the connection peer. A named DoT endpoint is
/// admitted only when its URI host maps to exactly one static bootstrap IP;
/// that IP and the URI port become the numeric peer before yone-dns sees it.
fn map_nameserver(
    raw: &str,
    bootstrap_hosts: &BTreeMap<String, Vec<IpAddr>>,
) -> Result<(String, Option<(String, u16)>), RuntimeError> {
    let mut uri = if let Ok(ip) = raw.parse::<IpAddr>() {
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
    let parsed = match NameServer::parse(&uri) {
        Ok(parsed) => parsed,
        Err(_) => {
            let Some(rewritten) = rewrite_named_dot_endpoint(&uri, bootstrap_hosts)? else {
                return Err(unsupported_dns(
                    "DNS nameserver URI or transport is unsupported",
                ));
            };
            uri = rewritten;
            NameServer::parse(&uri)
                .map_err(|_| unsupported_dns("DNS nameserver URI or transport is unsupported"))?
        }
    };
    match parsed {
        NameServer::Udp(_) | NameServer::Tcp(_) => Ok((uri, None)),
        NameServer::Tls { addr, server_name } => {
            let default_identity = addr.ip().to_string();
            let explicitly_named = uri.contains('?');
            if explicitly_named {
                // An explicit IP is not a DNS identity; the default no-query
                // IP certificate identity remains unchanged.
                if server_name == default_identity || !is_ascii_dot_server_name(&server_name) {
                    return Err(unsupported_dns(
                        "DoT server_name must be a bounded ASCII DNS hostname; explicit IP identities and other query forms are unsupported",
                    ));
                }
            } else if server_name != default_identity {
                return Err(unsupported_dns(
                    "DoT server_name must be a bounded ASCII DNS hostname or the default IP identity",
                ));
            }
            Ok((uri, None))
        }
        NameServer::Https { url } => {
            let host = url.host_str().unwrap_or_default();
            let unbracketed = host
                .strip_prefix('[')
                .and_then(|value| value.strip_suffix(']'))
                .unwrap_or(host);
            if unbracketed.parse::<IpAddr>().is_ok() {
                return Ok((uri, None));
            }
            if !is_ascii_dot_server_name(host) {
                return Err(unsupported_dns(
                    "DoH nameserver hostname must be a bounded ASCII DNS hostname without a trailing dot",
                ));
            }
            if bootstrap_hosts
                .get(host)
                .is_none_or(|addresses| addresses.is_empty())
            {
                return Err(invalid_dns(
                    "DoH nameserver hostnames require an explicit dns.bootstrap-hosts mapping; system resolution and implicit bootstrap are unsupported",
                ));
            }
            let port = url
                .port_or_known_default()
                .ok_or_else(|| invalid_dns("DoH nameserver URL has no effective port"))?;
            Ok((uri, Some((host.to_owned(), port))))
        }
    }
}

/// Rewrite a validated named DoT endpoint into the numeric-peer form already
/// understood by yone-dns. The bootstrap map is keyed by the URI hostname;
/// the TLS identity is the explicit `server_name` query or that hostname.
/// Numeric DoT peers and all other URI forms return `None` unchanged.
fn rewrite_named_dot_endpoint(
    uri: &str,
    bootstrap_hosts: &BTreeMap<String, Vec<IpAddr>>,
) -> Result<Option<String>, RuntimeError> {
    let Some(rest) = uri.strip_prefix("tls://") else {
        return Ok(None);
    };
    let (authority, query) = match rest.split_once('?') {
        Some((authority, query)) => (authority, Some(query)),
        None => (rest, None),
    };
    if authority.is_empty()
        || authority.contains(['?', '#', '@', '/', '['])
        || authority.matches(':').count() > 1
    {
        return Ok(None);
    }
    let (host, port) = match authority.rsplit_once(':') {
        Some((host, port)) => match port.parse::<u16>() {
            Ok(port) if port > 0 => (host, port),
            _ => return Ok(None),
        },
        None => (authority, 853),
    };
    if !is_ascii_dot_server_name(host) {
        return Ok(None);
    }
    let identity = match query {
        None => host,
        Some(query) => match query.strip_prefix("server_name=") {
            Some(identity) if !identity.contains('&') && is_ascii_dot_server_name(identity) => {
                identity
            }
            _ => return Ok(None),
        },
    };
    let host = host.to_ascii_lowercase();
    let identity = identity.to_ascii_lowercase();
    let Some(addresses) = bootstrap_hosts.get(&host) else {
        return Err(invalid_dns(
            "DoT nameserver hostnames require an explicit single-address dns.bootstrap-hosts mapping; system resolution and implicit bootstrap are unsupported",
        ));
    };
    let [ip] = addresses.as_slice() else {
        return Err(invalid_dns(
            "DoT nameserver hostnames require exactly one mapped IP address in dns.bootstrap-hosts",
        ));
    };
    let peer = SocketAddr::new(*ip, port);
    Ok(Some(format!("tls://{peer}?server_name={identity}")))
}

fn register_doh_bootstrap(
    endpoint: Option<(String, u16)>,
    ports: &mut BTreeMap<String, u16>,
) -> Result<(), RuntimeError> {
    let Some((host, port)) = endpoint else {
        return Ok(());
    };
    if ports
        .insert(host, port)
        .is_some_and(|previous| previous != port)
    {
        return Err(invalid_dns(
            "a DoH bootstrap hostname must use one effective port across nameserver, fallback and nameserver-policy",
        ));
    }
    Ok(())
}

/// The resolver owns SNI and certificate verification. This additional
/// boundary admits only an ASCII LDH hostname for an explicit DoT identity:
/// at most 253 bytes, labels of 1..=63 bytes, no leading/trailing hyphen, no
/// root dot, and a final label containing a letter (never an IP or numeric
/// shorthand). The parsed URI has already lowercased the server name.
fn is_ascii_dot_server_name(raw: &str) -> bool {
    if raw.is_empty() || raw.len() > 253 {
        return false;
    }
    let Some(last) = raw.rsplit('.').next() else {
        return false;
    };
    if last.bytes().all(|byte| byte.is_ascii_digit()) {
        return false;
    }
    raw.split('.').all(|label| {
        let bytes = label.as_bytes();
        !bytes.is_empty()
            && bytes.len() <= 63
            && bytes[0] != b'-'
            && bytes[bytes.len() - 1] != b'-'
            && bytes
                .iter()
                .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'-')
    })
}

fn is_ascii_policy_hostname(raw: &str) -> bool {
    let trimmed = raw.strip_suffix('.').unwrap_or(raw);
    !trimmed.is_empty()
        && trimmed.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || byte == b'.' || byte == b'-' || byte == b'_'
        })
        && trimmed
            .split('.')
            .all(|label| !label.is_empty() && !label.starts_with('-') && !label.ends_with('-'))
}

/// Admit plain ASCII exact host names, `+.` suffix keys (the named domain and
/// its subdomains), and a single trailing `*` for the resolver's canonical
/// literal-prefix policy. `www.*` keeps its dot boundary; `api.dns.test*` is a
/// literal prefix and can also match adjacent characters. Leading wildcards,
/// geosite and rule-set keys have other grammars or boundary rules and are
/// rejected rather than approximated.
fn map_policy_pattern(pattern: &str) -> Result<String, RuntimeError> {
    let unsupported = || {
        unsupported_dns(
            "only plain ASCII exact host names, '+.' suffix patterns and trailing-'*' literal prefixes are supported in dns.nameserver-policy; other wildcard and rule-set patterns are unsupported",
        )
    };
    let (candidate, expected) = match pattern.strip_prefix("+.") {
        Some(domain) => {
            if !is_ascii_policy_hostname(domain) {
                return Err(unsupported());
            }
            (format!("*.{domain}"), "suffix")
        }
        None => match pattern.strip_suffix('*') {
            Some(prefix) => {
                if !is_ascii_policy_hostname(prefix) {
                    return Err(unsupported());
                }
                (pattern.to_owned(), "prefix")
            }
            None => {
                if !is_ascii_policy_hostname(pattern) {
                    return Err(unsupported());
                }
                (pattern.to_owned(), "exact")
            }
        },
    };
    let matches_kind = matches!(
        (expected, PolicyPattern::parse(&candidate)),
        ("exact", Ok(PolicyPattern::Exact(_)))
            | ("suffix", Ok(PolicyPattern::Suffix(_)))
            | ("prefix", Ok(PolicyPattern::Prefix(_)))
    );
    if matches_kind {
        Ok(candidate)
    } else {
        Err(unsupported())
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
    build_dns_runtime_with_policy(config, transport, yone_transport::EgressPolicy::ordinary())
}

/// Construct the resolver under the instance's explicit egress policy.
/// Compiling the controlled feature never changes the ordinary path: only a
/// policy carrying a pinned controlled epoch dials through approved sockets.
pub(crate) fn build_dns_runtime_with_policy(
    config: &Config,
    transport: Option<Arc<dyn DnsTransport>>,
    policy: yone_transport::EgressPolicy,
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
    if dns.fallback_filter_explicit || dns.fallback_filter != FallbackFilter::default() {
        return Err(unsupported_dns(
            "explicit dns.fallback-filter sections (including default-valued placeholders) are unsupported; omit the field or set it to null",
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

    let cache = dns.cache_policy;
    let triggers = dns.fallback_on;
    let mut builder = DnsConfigBuilder::default()
        .fallback_filter(yone_dns::FallbackFilter {
            on_transport_error: triggers.on_transport_error,
            on_server_failure: triggers.on_server_failure,
            on_nxdomain: triggers.on_nxdomain,
            on_empty: triggers.on_empty,
        })
        .cache_enabled(dns.cache)
        .cache_capacity(cache.max_entries)
        .cache_ttl(cache.min_ttl, cache.max_ttl)
        .negative_ttl(cache.negative_ttl)
        .request_timeout(Duration::from_millis(u64::from(dns.request_timeout_ms)))
        .max_cname_depth(dns.max_cname_depth)
        .ipv6(dns.ipv6);
    let mut doh_ports = BTreeMap::new();
    for raw in &dns.nameserver {
        let (uri, bootstrap) = map_nameserver(raw, &dns.bootstrap_hosts)?;
        register_doh_bootstrap(bootstrap, &mut doh_ports)?;
        builder = builder.nameserver(&uri);
    }
    for raw in &dns.fallback {
        let (uri, bootstrap) = map_nameserver(raw, &dns.bootstrap_hosts)?;
        register_doh_bootstrap(bootstrap, &mut doh_ports)?;
        builder = builder.fallback_uri(&uri);
    }
    for (pattern, servers) in &dns.nameserver_policy {
        let mapped_pattern = map_policy_pattern(pattern)?;
        let mut mapped = Vec::with_capacity(servers.len());
        for server in servers {
            let (uri, bootstrap) = map_nameserver(server, &dns.bootstrap_hosts)?;
            register_doh_bootstrap(bootstrap, &mut doh_ports)?;
            mapped.push(uri);
        }
        builder = builder.nameserver_policy(&mapped_pattern, mapped);
    }
    for (host, port) in &doh_ports {
        let Some(addresses) = dns.bootstrap_hosts.get(host) else {
            return Err(invalid_dns(
                "DoH nameserver hostnames require an explicit dns.bootstrap-hosts mapping; system resolution and implicit bootstrap are unsupported",
            ));
        };
        for address in addresses {
            builder = builder.bootstrap_host(host, SocketAddr::new(*address, *port));
        }
    }
    for (host, ips) in &dns.hosts {
        let suffix = match host.strip_prefix("*.") {
            Some(suffix) => Some(yone_dns::Name::parse_host(suffix).map_err(|_| {
                unsupported_dns(
                    "dns.hosts wildcard suffix must be a host name supported by the resolver",
                )
            })?),
            None if host.contains('*') => {
                return Err(unsupported_dns(
                    "dns.hosts supports only a leading *. suffix wildcard or an exact host",
                ));
            }
            None => {
                if yone_dns::Name::parse_host(host).is_err() {
                    return Err(unsupported_dns(
                        "dns.hosts key is not an exact host name supported by the resolver",
                    ));
                }
                None
            }
        };
        for ip in ips {
            let parsed = ip
                .parse::<IpAddr>()
                .map_err(|_| invalid_dns("dns.hosts contains an invalid IP literal"))?;
            builder = match &suffix {
                Some(suffix) => builder.wildcard_hosts_entry(suffix.as_str(), parsed),
                None => builder.hosts_entry(host, parsed),
            };
        }
    }
    let mapped = builder
        .build()
        .map_err(|_| invalid_dns("full-v2 DNS configuration could not be built"))?;
    let resolver = match transport {
        Some(transport) => DnsResolver::with_transport(mapped, transport),
        None => {
            #[cfg(feature = "controlled-egress")]
            {
                let network = yone_dns::NetworkTransport::with_policy(&mapped, policy.clone())
                    .map_err(|_| invalid_dns("full-v2 DNS resolver could not be initialized"))?;
                DnsResolver::with_transport(mapped, Arc::new(network))
            }
            #[cfg(not(feature = "controlled-egress"))]
            {
                let _ = &policy;
                DnsResolver::new(mapped)
            }
        }
    }
    .map_err(|_| invalid_dns("full-v2 DNS resolver could not be initialized"))?;
    Ok(Some(Arc::new(resolver)))
}

#[cfg(test)]
mod tests {
    use super::{build_dns_runtime, map_policy_pattern};
    use std::collections::BTreeMap;
    use std::net::{IpAddr, SocketAddr};
    use std::time::Duration;
    use yone_core::parse_config;
    use yone_dns::PolicyPattern;

    #[test]
    fn resolver_receives_default_and_explicit_cache_policy_while_disabled_stays_off() {
        let resolver_for = |cache_yaml: &str| {
            let source = format!(
                "yone-profile: full-v2\nmode: rule\nmixed-port: 0\nbind-address: 127.0.0.1\ndns:\n  enable: true\n  nameserver:\n    - udp://127.0.0.1:53\n{cache_yaml}rules:\n  - MATCH,DIRECT\n"
            );
            let config =
                parse_config(&source).unwrap_or_else(|e| panic!("{}: {}", e.code, e.message));
            let resolver = build_dns_runtime(&config, None).unwrap().unwrap();
            (
                config.dns().cache,
                resolver.config().cache,
                resolver.cache_config(),
            )
        };
        let (enabled, mapped, inner) = resolver_for("");
        assert!(enabled);
        assert_eq!(mapped, yone_dns::CacheConfig::default());
        assert_eq!(inner, mapped);
        assert_eq!(mapped.max_entries, 1024);
        assert_eq!(mapped.min_ttl, 0);
        assert_eq!(mapped.max_ttl, 86_400);
        assert_eq!(mapped.negative_ttl, 60);
        let (enabled, mapped, inner) = resolver_for(
            "  cache:\n    enabled: true\n    max-entries: 4096\n    min-ttl: 1\n    max-ttl: 2\n    negative-ttl: 86400\n",
        );
        let expected = yone_dns::CacheConfig {
            max_entries: 4096,
            min_ttl: 1,
            max_ttl: 2,
            negative_ttl: 86_400,
        };
        assert!(enabled);
        assert_eq!(mapped, expected);
        assert_eq!(inner, expected);
        let (enabled, mapped, inner) = resolver_for("  cache: false\n");
        assert!(!enabled);
        assert_eq!(mapped, yone_dns::CacheConfig::default());
        assert_eq!(inner, mapped);
        let (enabled, mapped, inner) =
            resolver_for("  cache: {enabled: false, max-entries: 8, max-ttl: 30}\n");
        assert!(!enabled);
        assert_eq!(
            mapped,
            yone_dns::CacheConfig {
                max_entries: 8,
                min_ttl: 0,
                max_ttl: 30,
                negative_ttl: 60,
            }
        );
        assert_eq!(inner, mapped);
    }

    #[test]
    fn resolver_receives_default_and_explicit_request_limits() {
        let resolver_for = |limits_yaml: &str| {
            let source = format!(
                "yone-profile: full-v2\nmode: rule\nmixed-port: 0\nbind-address: 127.0.0.1\ndns:\n  enable: true\n  nameserver:\n    - udp://127.0.0.1:53\n{limits_yaml}rules:\n  - MATCH,DIRECT\n",
            );
            let config =
                parse_config(&source).unwrap_or_else(|e| panic!("{}: {}", e.code, e.message));
            let resolver = build_dns_runtime(&config, None).unwrap().unwrap();
            (
                config.dns().request_timeout_ms,
                config.dns().max_cname_depth,
                resolver.config().request_timeout,
                resolver.config().max_cname_depth,
            )
        };
        assert_eq!(resolver_for(""), (5_000, 8, Duration::from_secs(5), 8));
        assert_eq!(
            resolver_for("  request-timeout-ms: 100\n  max-cname-depth: 1\n"),
            (100, 1, Duration::from_millis(100), 1)
        );
        assert_eq!(
            resolver_for("  request-timeout-ms: 30000\n  max-cname-depth: 32\n"),
            (30_000, 32, Duration::from_secs(30), 32)
        );
        assert_eq!(
            resolver_for("  request-timeout-ms: null\n  max-cname-depth: null\n"),
            (5_000, 8, Duration::from_secs(5), 8)
        );
    }

    #[test]
    fn explicit_dot_server_names_map_to_verified_tls_identity_without_changing_the_numeric_peer() {
        let source = "yone-profile: full-v2\nmode: rule\nmixed-port: 0\nbind-address: 127.0.0.1\ndns:\n  enable: true\n  nameserver:\n    - tls://127.0.0.1?server_name=Resolver.Example.TEST\n    - tls://127.0.0.1:8853\n    - tls://[2001:db8::53]:8853?server_name=dns.example.test\n  fallback:\n    - tls://127.0.0.1:8854?server_name=Fallback.Example.TEST\n  nameserver-policy:\n    exact.identity.test:\n      - tls://127.0.0.1:8855?server_name=Policy.Example.TEST\nrules:\n  - MATCH,DIRECT\n";
        let config = parse_config(source).unwrap_or_else(|e| panic!("{}: {}", e.code, e.message));
        let resolver = build_dns_runtime(&config, None).unwrap().unwrap();
        let tls = |addr: &str, server_name: &str| yone_dns::NameServer::Tls {
            addr: addr.parse().expect("numeric endpoint"),
            server_name: server_name.to_owned(),
        };
        assert_eq!(
            resolver.config().nameservers,
            [
                tls("127.0.0.1:853", "resolver.example.test"),
                tls("127.0.0.1:8853", "127.0.0.1"),
                tls("[2001:db8::53]:8853", "dns.example.test"),
            ]
        );
        assert_eq!(
            resolver.config().fallback,
            [tls("127.0.0.1:8854", "fallback.example.test")]
        );
        let exact = yone_dns::Name::parse_host("exact.identity.test").unwrap();
        assert_eq!(
            resolver.config().nameservers_for(&exact),
            [tls("127.0.0.1:8855", "policy.example.test")]
        );

        for raw in [
            "tls://127.0.0.1:853?server_name=127.0.0.1",
            "tls://127.0.0.1:853?server_name=127.0.0.2",
            "tls://127.0.0.1:853?server_name=127.1",
            "tls://127.0.0.1:853?server_name=bad_name.test",
            "tls://127.0.0.1:853?server_name=-bad.test",
            "tls://127.0.0.1:853?server_name=localhost.",
        ] {
            let error = super::map_nameserver(raw, &BTreeMap::new())
                .expect_err("invalid explicit DoT identity");
            assert_eq!(error.code, "UNSUPPORTED_DNS_FEATURE", "{raw}");
            assert!(!error.message.contains("bad_name"));
        }
    }

    #[test]
    fn explicit_doh_bootstrap_hosts_map_transport_peers_and_effective_ports() {
        let source = "yone-profile: full-v2\nmode: rule\nmixed-port: 0\nbind-address: 127.0.0.1\ndns:\n  enable: true\n  bootstrap-hosts:\n    Primary.DNS.Test: 192.0.2.53\n    fallback.dns.test:\n      - 198.51.100.53\n      - '2001:db8::53'\n    policy.dns.test: 203.0.113.53\n    unused.dns.test: 192.0.2.54\n  nameserver:\n    - https://Primary.DNS.Test/dns-query\n    - https://primary.dns.test/backup-query\n  fallback:\n    - https://fallback.dns.test/custom?wire=1\n  nameserver-policy:\n    exact.doh.test:\n      - https://policy.dns.test:9443/path\nrules:\n  - MATCH,DIRECT\n";
        let config = parse_config(source).unwrap_or_else(|e| panic!("{}: {}", e.code, e.message));
        let resolver = build_dns_runtime(&config, None).unwrap().unwrap();
        let address = |raw: &str| raw.parse::<SocketAddr>().unwrap();
        let primary = [address("192.0.2.53:443")];
        let fallback = [address("198.51.100.53:443"), address("[2001:db8::53]:443")];
        let policy = [address("203.0.113.53:9443")];
        assert_eq!(
            resolver.config().bootstrap_for("primary.dns.test"),
            Some(primary.as_slice())
        );
        assert_eq!(
            resolver.config().bootstrap_for("fallback.dns.test"),
            Some(fallback.as_slice())
        );
        assert_eq!(
            resolver.config().bootstrap_for("policy.dns.test"),
            Some(policy.as_slice())
        );
        assert!(resolver.config().bootstrap_for("unused.dns.test").is_none());
        let hosts: Vec<_> = resolver
            .config()
            .nameservers
            .iter()
            .map(|server| match server {
                yone_dns::NameServer::Https { url } => (
                    url.host_str().unwrap().to_owned(),
                    url.port_or_known_default().unwrap(),
                    url.path().to_owned(),
                ),
                other => panic!("unexpected mapped server: {other:?}"),
            })
            .collect();
        assert_eq!(
            hosts,
            [
                ("primary.dns.test".to_owned(), 443, "/dns-query".to_owned()),
                (
                    "primary.dns.test".to_owned(),
                    443,
                    "/backup-query".to_owned()
                ),
            ]
        );
        assert!(
            matches!(&resolver.config().fallback[0], yone_dns::NameServer::Https { url } if url.as_str() == "https://fallback.dns.test/custom?wire=1")
        );
        let exact = yone_dns::Name::parse_host("exact.doh.test").unwrap();
        assert!(
            matches!(&resolver.config().nameservers_for(&exact)[0], yone_dns::NameServer::Https { url } if url.as_str() == "https://policy.dns.test:9443/path")
        );

        let error_for = |label: &str, source: &str| {
            let config = parse_config(source)
                .unwrap_or_else(|e| panic!("{label}: {}: {}", e.code, e.message));
            build_dns_runtime(&config, None)
                .err()
                .unwrap_or_else(|| panic!("{label}: expected runtime rejection"))
        };
        let missing = "yone-profile: full-v2\nmode: rule\nmixed-port: 0\nbind-address: 127.0.0.1\ndns:\n  enable: true\n  nameserver:\n    - https://missing.dns.test/dns-query\nrules:\n  - MATCH,DIRECT\n";
        let error = error_for("missing", missing);
        assert_eq!(error.code, "INVALID_DNS_CONFIG");
        assert_eq!(error.message, "DoH nameserver hostnames require an explicit dns.bootstrap-hosts mapping; system resolution and implicit bootstrap are unsupported");
        let missing_fallback = source.replace(
            "    fallback.dns.test:\n      - 198.51.100.53\n      - '2001:db8::53'\n",
            "",
        );
        assert!(missing_fallback.contains("https://fallback.dns.test/custom?wire=1"));
        let error = error_for("missing fallback", &missing_fallback);
        assert_eq!(error.code, "INVALID_DNS_CONFIG");
        assert_eq!(error.message, "DoH nameserver hostnames require an explicit dns.bootstrap-hosts mapping; system resolution and implicit bootstrap are unsupported");
        let missing_policy = source.replace(
            "    - https://policy.dns.test:9443/path\n",
            "    - https://unmapped.dns.test:9443/path\n",
        );
        let error = error_for("missing policy", &missing_policy);
        assert_eq!(error.code, "INVALID_DNS_CONFIG");
        assert_eq!(error.message, "DoH nameserver hostnames require an explicit dns.bootstrap-hosts mapping; system resolution and implicit bootstrap are unsupported");
        let conflicting_ports = "yone-profile: full-v2\nmode: rule\nmixed-port: 0\nbind-address: 127.0.0.1\ndns:\n  enable: true\n  bootstrap-hosts:\n    same.dns.test: 192.0.2.53\n  nameserver:\n    - https://same.dns.test/dns-query\n  fallback:\n    - https://same.dns.test:8443/dns-query\nrules:\n  - MATCH,DIRECT\n";
        let error = error_for("conflicting ports", conflicting_ports);
        assert_eq!(error.code, "INVALID_DNS_CONFIG");
        assert_eq!(error.message, "a DoH bootstrap hostname must use one effective port across nameserver, fallback and nameserver-policy");
        let mappings = BTreeMap::from([(
            "dns.example.test".to_owned(),
            vec!["192.0.2.53".parse::<IpAddr>().unwrap()],
        )]);
        for raw in [
            "https://bad_host.example.test/dns-query",
            "https://dns.example.test./dns-query",
        ] {
            let error = super::map_nameserver(raw, &mappings).unwrap_err();
            assert_eq!(error.code, "UNSUPPORTED_DNS_FEATURE", "{raw}");
            assert_eq!(error.message, "DoH nameserver hostname must be a bounded ASCII DNS hostname without a trailing dot");
        }
    }

    #[test]
    fn explicit_named_dot_bootstrap_hosts_rewrite_only_the_numeric_peer_and_preserve_tls_identity()
    {
        let source = "yone-profile: full-v2\nmode: rule\nmixed-port: 0\nbind-address: 127.0.0.1\ndns:\n  enable: true\n  bootstrap-hosts:\n    Primary.Dot.Test: 192.0.2.53\n    v6.dot.test: '2001:db8::53'\n    fallback.dot.test: 203.0.113.53\n    policy.dot.test: 198.51.100.54\n    numeric-identity.test: 203.0.113.99\n    doh.dot.test:\n      - 198.51.100.53\n      - 203.0.113.54\n    unused.dot.test: 192.0.2.54\n  nameserver:\n    - tls://primary.dot.test\n    - tls://PRIMARY.DOT.TEST:8853?server_name=Dot.Identity.TEST\n    - tls://v6.dot.test:8854\n    - tls://127.0.0.1:8855?server_name=numeric-identity.test\n    - https://doh.dot.test/dns-query\n  fallback:\n    - tls://fallback.dot.test:8856?server_name=Fallback.Identity.TEST\n  nameserver-policy:\n    exact.dot.test:\n      - tls://policy.dot.test:8857?server_name=Policy.Identity.TEST\nrules:\n  - MATCH,DIRECT\n";
        let config = parse_config(source).unwrap_or_else(|e| panic!("{}: {}", e.code, e.message));
        let resolver = build_dns_runtime(&config, None).unwrap().unwrap();
        let tls = |addr: &str, server_name: &str| yone_dns::NameServer::Tls {
            addr: addr.parse().expect("numeric endpoint"),
            server_name: server_name.to_owned(),
        };
        assert_eq!(
            &resolver.config().nameservers[..4],
            &[
                tls("192.0.2.53:853", "primary.dot.test"),
                tls("192.0.2.53:8853", "dot.identity.test"),
                tls("[2001:db8::53]:8854", "v6.dot.test"),
                // A numeric DoT peer is already accepted by yone-dns and never
                // consults a mapping keyed by its explicit TLS identity.
                tls("127.0.0.1:8855", "numeric-identity.test"),
            ]
        );
        assert!(
            matches!(&resolver.config().nameservers[4], yone_dns::NameServer::Https { url } if url.as_str() == "https://doh.dot.test/dns-query")
        );
        assert_eq!(
            resolver.config().fallback,
            [tls("203.0.113.53:8856", "fallback.identity.test")]
        );
        let exact = yone_dns::Name::parse_host("exact.dot.test").unwrap();
        assert_eq!(
            resolver.config().nameservers_for(&exact),
            [tls("198.51.100.54:8857", "policy.identity.test")]
        );
        // Only DoH mappings become resolver transport bootstrap peers. Named
        // DoT has already been rewritten to its static numeric peer.
        assert!(resolver
            .config()
            .bootstrap_for("primary.dot.test")
            .is_none());
        assert!(resolver.config().bootstrap_for("v6.dot.test").is_none());
        assert!(resolver
            .config()
            .bootstrap_for("numeric-identity.test")
            .is_none());
        assert!(resolver.config().bootstrap_for("unused.dot.test").is_none());
        let doh = [
            "198.51.100.53:443".parse::<SocketAddr>().unwrap(),
            "203.0.113.54:443".parse::<SocketAddr>().unwrap(),
        ];
        assert_eq!(
            resolver.config().bootstrap_for("doh.dot.test"),
            Some(doh.as_slice())
        );
    }

    #[test]
    fn named_dot_bootstrap_requires_exactly_one_mapped_ip_and_keeps_malformed_forms_unsupported() {
        let missing_message = "DoT nameserver hostnames require an explicit single-address dns.bootstrap-hosts mapping; system resolution and implicit bootstrap are unsupported";
        let multiple_message =
            "DoT nameserver hostnames require exactly one mapped IP address in dns.bootstrap-hosts";
        let empty = BTreeMap::new();
        for raw in [
            "tls://missing.dot.test",
            "tls://missing.dot.test:853",
            "tls://MISSING.DOT.TEST:8853?server_name=other.identity.test",
        ] {
            let error = super::map_nameserver(raw, &empty).unwrap_err();
            assert_eq!(error.code, "INVALID_DNS_CONFIG", "{raw}");
            assert_eq!(error.message, missing_message, "{raw}");
        }
        // The mapping is looked up by the URI host, never by the TLS identity.
        let other_identity = BTreeMap::from([(
            "other.identity.test".to_owned(),
            vec!["192.0.2.53".parse::<IpAddr>().unwrap()],
        )]);
        let error = super::map_nameserver(
            "tls://missing.dot.test:8853?server_name=other.identity.test",
            &other_identity,
        )
        .unwrap_err();
        assert_eq!(error.code, "INVALID_DNS_CONFIG");
        assert_eq!(error.message, missing_message);

        let multiple = BTreeMap::from([(
            "multi.dot.test".to_owned(),
            vec![
                "192.0.2.53".parse::<IpAddr>().unwrap(),
                "2001:db8::53".parse::<IpAddr>().unwrap(),
            ],
        )]);
        for raw in [
            "tls://multi.dot.test:853",
            "tls://multi.dot.test:8853?server_name=other.identity.test",
        ] {
            let error = super::map_nameserver(raw, &multiple).unwrap_err();
            assert_eq!(error.code, "INVALID_DNS_CONFIG", "{raw}");
            assert_eq!(error.message, multiple_message, "{raw}");
        }
        let one = BTreeMap::from([
            (
                "single.dot.test".to_owned(),
                vec!["2001:db8::53".parse::<IpAddr>().unwrap()],
            ),
            (
                "other.identity.test".to_owned(),
                vec!["203.0.113.99".parse::<IpAddr>().unwrap()],
            ),
        ]);
        assert_eq!(
            super::map_nameserver(
                "tls://single.dot.test:8853?server_name=Other.Identity.TEST",
                &one
            )
            .unwrap(),
            (
                "tls://[2001:db8::53]:8853?server_name=other.identity.test".to_owned(),
                None
            )
        );
        assert_eq!(
            super::map_nameserver(
                "tls://127.0.0.1:8853?server_name=other.identity.test",
                &empty
            )
            .unwrap(),
            (
                "tls://127.0.0.1:8853?server_name=other.identity.test".to_owned(),
                None
            )
        );
        for raw in [
            "tls://bad_name.dot.test:853",
            "tls://single.dot.test.:853",
            "tls://single.dot.test:0",
            "tls://single.dot.test:notaport",
            "tls://single.dot.test:853?server_name=127.0.0.1",
            "tls://single.dot.test:853?server_name=bad_name.test",
            "tls://single.dot.test:853?server_name=",
            "tls://single.dot.test:853?server_name=ok.test&extra=1",
            "tls://single.dot.test:853?foo=bar",
            "tls://user@single.dot.test:853",
            "tls://single.dot.test:853#fragment",
        ] {
            let error = super::map_nameserver(raw, &one).unwrap_err();
            assert_eq!(error.code, "UNSUPPORTED_DNS_FEATURE", "{raw}");
            assert_eq!(
                error.message, "DNS nameserver URI or transport is unsupported",
                "{raw}"
            );
        }
    }

    #[test]
    fn exact_and_plus_suffix_policy_patterns_map_without_broadening() {
        assert_eq!(
            map_policy_pattern("policy.dns.test").unwrap(),
            "policy.dns.test"
        );
        assert_eq!(
            map_policy_pattern("Policy.DNS.Test.").unwrap(),
            "Policy.DNS.Test."
        );
        assert_eq!(
            map_policy_pattern("+.policy.dns.test").unwrap(),
            "*.policy.dns.test"
        );
        assert_eq!(
            map_policy_pattern("+.Policy.DNS.Test.").unwrap(),
            "*.Policy.DNS.Test."
        );
    }

    #[test]
    fn other_policy_patterns_and_malformed_suffix_and_prefix_forms_are_rejected() {
        for pattern in [
            "",
            "+",
            "+.",
            "+.policy..dns.test",
            "+.policy.dns.test*",
            "+.bad host.dns.test",
            "*.policy.dns.test",
            ".policy.dns.test",
            "*",
            "**",
            "policy.dns.test**",
            "policy..dns.test*",
            ".policy.dns.test*",
            "-leading.dns.test*",
            "trailing-.dns.test*",
            "policy.dns.test.*.",
            "rule-set:geosite-test",
            "-leading.dns.test",
            "trailing-.dns.test",
            "bad..dns.test",
            ".",
            "..",
            "wild*card.dns.test",
        ] {
            let error = map_policy_pattern(pattern)
                .expect_err("unsupported policy pattern must fail closed");
            assert_eq!(error.code, "UNSUPPORTED_DNS_FEATURE", "pattern {pattern:?}");
        }
    }

    #[test]
    fn trailing_star_prefixes_preserve_literal_and_dot_boundary_forms() {
        for (pattern, expected_prefix) in [
            ("api.dns.test*", "api.dns.test"),
            ("API.DNS.Test*", "api.dns.test"),
            ("www.*", "www."),
            ("API.DNS.Test.*", "api.dns.test."),
        ] {
            assert_eq!(map_policy_pattern(pattern).unwrap(), pattern);
            assert_eq!(
                PolicyPattern::parse(pattern).unwrap(),
                PolicyPattern::Prefix(expected_prefix.to_owned()),
                "pattern {pattern:?}"
            );
        }
    }

    #[test]
    fn explicit_fallback_triggers_map_to_resolver_while_legacy_filter_is_rejected() {
        let resolver_for = |fallback_yaml: &str| {
            let source = format!(
                "yone-profile: full-v2\nmode: rule\nmixed-port: 0\nbind-address: 127.0.0.1\ndns:\n  enable: true\n  nameserver:\n    - udp://127.0.0.1:53\n{fallback_yaml}rules:\n  - MATCH,DIRECT\n"
            );
            let config =
                parse_config(&source).unwrap_or_else(|e| panic!("{}: {}", e.code, e.message));
            build_dns_runtime(&config, None)
        };
        let default = resolver_for("  fallback:\n    - tcp://127.0.0.1:5353\n")
            .unwrap()
            .unwrap();
        assert_eq!(
            default.config().fallback_filter,
            yone_dns::FallbackFilter::default()
        );
        let explicit = resolver_for(
            "  fallback:\n    - tcp://127.0.0.1:5353\n  fallback-on:\n    - nxdomain\n    - empty\n",
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            explicit.config().fallback_filter,
            yone_dns::FallbackFilter {
                on_transport_error: false,
                on_server_failure: false,
                on_nxdomain: true,
                on_empty: true,
            }
        );
        let server_only = resolver_for(
            "  fallback:\n    - tcp://127.0.0.1:5353\n  fallback-on: [server-failure]\n",
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            server_only.config().fallback_filter,
            yone_dns::FallbackFilter {
                on_transport_error: false,
                on_server_failure: true,
                on_nxdomain: false,
                on_empty: false,
            }
        );
        for legacy in [
            "  fallback-filter: {}\n",
            "  fallback-filter: {geoip: true, geoip-code: CN}\n",
        ] {
            let error =
                resolver_for(legacy).expect_err("legacy fallback-filter must stay unsupported");
            assert_eq!(error.code, "UNSUPPORTED_DNS_FEATURE");
        }
    }

    #[test]
    fn wildcard_hosts_map_to_the_resolver_without_becoming_exact_entries() {
        let source = "yone-profile: full-v2\nmode: rule\nmixed-port: 0\nbind-address: 127.0.0.1\ndns:\n  enable: true\n  ipv6: true\n  nameserver:\n    - udp://127.0.0.1:53\n  hosts:\n    exact.hosts.dns.test:\n      - 127.0.0.1\n    \"*.Wild.Hosts.DNS.Test.\":\n      - 127.0.0.2\n      - 2001:db8::2\n    \"*.deep.wild.hosts.dns.test\":\n      - 192.0.2.3\nrules:\n  - MATCH,DIRECT\n";
        let config = parse_config(source).unwrap_or_else(|e| panic!("{}: {}", e.code, e.message));
        let resolver = build_dns_runtime(&config, None).unwrap().unwrap();
        let mapped = resolver.config();
        let exact = yone_dns::Name::parse_host("exact.hosts.dns.test").unwrap();
        assert_eq!(
            mapped.hosts_for(&exact),
            Some(
                ["127.0.0.1"]
                    .map(|ip| ip.parse::<std::net::IpAddr>().unwrap())
                    .as_slice()
            )
        );
        assert_eq!(mapped.wildcard_hosts.len(), 2);
        let broad = yone_dns::Name::parse_host("wild.hosts.dns.test").unwrap();
        let deep = yone_dns::Name::parse_host("deep.wild.hosts.dns.test").unwrap();
        assert_eq!(mapped.hosts_for(&broad), None);
        assert_eq!(
            mapped.hosts_for(&deep),
            Some(
                ["127.0.0.2", "2001:db8::2"]
                    .map(|ip| ip.parse::<std::net::IpAddr>().unwrap())
                    .as_slice()
            )
        );
        let child = yone_dns::Name::parse_host("child.wild.hosts.dns.test").unwrap();
        assert_eq!(
            mapped.hosts_for(&child),
            Some(
                ["127.0.0.2", "2001:db8::2"]
                    .map(|ip| ip.parse::<std::net::IpAddr>().unwrap())
                    .as_slice()
            )
        );
        let deep_child = yone_dns::Name::parse_host("leaf.deep.wild.hosts.dns.test").unwrap();
        assert_eq!(
            mapped.hosts_for(&deep_child),
            Some(
                ["192.0.2.3"]
                    .map(|ip| ip.parse::<std::net::IpAddr>().unwrap())
                    .as_slice()
            )
        );
        assert!(mapped
            .wildcard_hosts
            .keys()
            .all(|suffix| !suffix.as_str().contains('*')));
    }
}
