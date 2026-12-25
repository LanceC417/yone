use std::net::IpAddr;
use yone_core::*;

fn parse_extra(extra: &str) -> Result<Config, ConfigError> {
    let yaml = format!("yone-profile: full-v2\nmode: rule\n{extra}\nrules:\n  - MATCH,DIRECT\n");
    parse_config(&yaml)
}

fn expect_code(extra: &str, code: &str) -> ConfigError {
    let err = parse_extra(extra).expect_err("malformed full-v2 configuration was accepted");
    assert_eq!(
        err.code, code,
        "unexpected error: {}: {}",
        err.code, err.message
    );
    err
}

fn expect_extra_code(extra: &str, code: &str) -> ConfigError {
    let err = parse_extra(extra).expect_err("malformed full-v2 configuration was accepted");
    assert_eq!(
        err.code, code,
        "unexpected error: {}: {}",
        err.code, err.message
    );
    err
}

fn expect_dns(body: &str, code: &str) -> ConfigError {
    let indented: String = body.lines().map(|line| format!("  {line}\n")).collect();
    let extra = format!("dns:\n{indented}");
    expect_code(&extra, code)
}

#[test]
fn dns_model_roundtrips_public_fields() {
    let extra = r#"dns:
  enable: true
  listen: "127.0.0.1:1053"
  ipv6: true
  enhanced-mode: fake-ip
  default-nameserver:
    - 223.5.5.5
    - 8.8.8.8:53
    - "2400:3200::1"
  nameserver:
    - "https://dns.example/dns-query"
    - "https://dns.example:8443/q?x=1"
    - "tls://1.1.1.1:853"
    - "quic://dns.example:853"
    - "udp://[2001:db8::1]:53"
    - "tcp://dns.example"
    - "https://[2001:db8::1]/q"
    - "192.0.2.53"
    - "192.0.2.54:5353"
  nameserver-policy:
    "+.example.com": ["https://policy.example/dns-query"]
    "*.corp.test": ["10.0.0.2"]
  fallback:
    - "tls://dns.example:853"
  fallback-on:
    - nxdomain
    - empty
  fallback-filter:
    geoip: false
    geoip-code: US
    ipcidr:
      - "198.51.100.0/24"
      - "2001:db8::/32"
    domain:
      - "+.fallback.example"
  hosts:
    "Example.COM": "192.0.2.1"
    "*.wild.test": ["2001:0db8::1", "192.0.2.2"]
  cache: false
  respect-rules: true
"#;
    let c = parse_extra(extra).unwrap_or_else(|e| panic!("{}: {}", e.code, e.message));
    let d = c.dns();
    assert_eq!(d, c.profile().unwrap().dns());
    assert!(d.enable);
    assert_eq!(d.listen, "127.0.0.1:1053");
    assert!(d.ipv6);
    assert_eq!(d.enhanced_mode, EnhancedMode::FakeIp);
    assert_eq!(d.enhanced_mode.as_str(), "fake-ip");
    assert_eq!(
        d.default_nameserver,
        ["223.5.5.5", "8.8.8.8:53", "2400:3200::1"]
    );
    assert_eq!(
        d.nameserver,
        [
            "https://dns.example:443/dns-query",
            "https://dns.example:8443/q?x=1",
            "tls://1.1.1.1:853",
            "quic://dns.example:853",
            "udp://[2001:db8::1]:53",
            "tcp://dns.example:53",
            "https://[2001:db8::1]:443/q",
            "192.0.2.53",
            "192.0.2.54:5353",
        ]
    );
    assert_eq!(d.nameserver_policy.len(), 2);
    assert_eq!(
        d.nameserver_policy.get("+.example.com").unwrap(),
        &vec!["https://policy.example:443/dns-query".to_owned()]
    );
    assert_eq!(
        d.nameserver_policy.get("*.corp.test").unwrap(),
        &vec!["10.0.0.2".to_owned()]
    );
    assert_eq!(d.fallback, ["tls://dns.example:853"]);
    assert!(d.fallback_on_explicit);
    assert!(!d.fallback_on.on_transport_error);
    assert!(!d.fallback_on.on_server_failure);
    assert!(d.fallback_on.on_nxdomain);
    assert!(d.fallback_on.on_empty);
    assert!(!d.fallback_filter.geoip);
    assert_eq!(d.fallback_filter.geoip_code, "US");
    let cidrs = &d.fallback_filter.ipcidr;
    assert_eq!(cidrs.len(), 2);
    assert_eq!(cidrs[0].prefix(), 24);
    assert_eq!(
        cidrs[0].network(),
        "198.51.100.0".parse::<std::net::IpAddr>().unwrap()
    );
    assert_eq!(cidrs[1].prefix(), 32);
    assert_eq!(d.fallback_filter.domain, ["+.fallback.example"]);
    assert!(d.fallback_filter_explicit);
    assert_eq!(d.hosts.len(), 2);
    assert_eq!(
        d.hosts.get("example.com").unwrap(),
        &vec!["192.0.2.1".to_owned()]
    );
    assert_eq!(
        d.hosts.get("*.wild.test").unwrap(),
        &vec!["2001:db8::1".to_owned(), "192.0.2.2".to_owned()]
    );
    assert!(!d.cache);
    assert!(d.respect_rules);
}

#[test]
fn dns_absent_section_is_disabled_and_defaults_are_explicit() {
    let absent = parse_extra("").unwrap();
    assert_eq!(absent.dns(), &DnsConfig::default());
    assert!(!absent.dns().enable);
    assert_eq!(absent.dns().listen, "127.0.0.1:1053");
    assert_eq!(absent.dns().enhanced_mode, EnhancedMode::Normal);
    assert!(absent.dns().cache);
    assert!(!absent.dns().respect_rules);
    assert_eq!(absent.dns().fallback_filter, FallbackFilter::default());
    assert!(!absent.dns().fallback_on_explicit);
    assert_eq!(absent.dns().fallback_on, DnsFallbackPolicy::default());
    assert!(absent.dns().fallback_on.on_transport_error);
    assert!(absent.dns().fallback_on.on_server_failure);
    assert!(!absent.dns().fallback_on.on_nxdomain);
    assert!(!absent.dns().fallback_on.on_empty);
    assert!(!absent.dns().fallback_filter_explicit);
    assert!(absent.dns().fallback_filter.geoip);
    assert_eq!(absent.dns().fallback_filter.geoip_code, "CN");
    let null = parse_extra("dns: null\n").unwrap();
    assert_eq!(null.dns(), &DnsConfig::default());
    let null_filter = parse_extra("dns: {fallback-filter: null}\n").unwrap();
    assert!(!null_filter.dns().fallback_filter_explicit);

    let empty = parse_extra("dns: {}\n").unwrap();
    assert!(
        empty.dns().enable,
        "an explicitly present dns mapping enables DNS by default"
    );
    let r = parse_extra("dns: {enhanced-mode: redir-host, cache: false}\n").unwrap();
    assert_eq!(r.dns().enhanced_mode, EnhancedMode::RedirHost);
    assert_eq!(r.dns().enhanced_mode.as_str(), "redir-host");
    assert!(!r.dns().cache);
    let a = parse_extra("dns: {enable: false, ipv6: true}\n").unwrap();
    assert!(!a.dns().enable && a.dns().ipv6);
}

#[test]
fn dot_server_name_uri_canonicalizes_optional_dns_identity_across_server_lists() {
    let extra = r#"dns:
  nameserver:
    - "tls://127.0.0.1"
    - "tls://127.0.0.1:8853?server_name=Resolver.Example.TEST"
    - "tls://[2001:db8::53]:8853?server_name=dns.example.test"
    - "tls://LOCALHOST:853?server_name=LOCALHOST"
    - "tls://1.1.1.1:853"
  fallback:
    - "tls://127.0.0.1:8854?server_name=fallback.example.test"
  nameserver-policy:
    "exact.example.test":
      - "tls://127.0.0.1:8855?server_name=Policy.Example.Test"
"#;
    let config = parse_extra(extra).unwrap_or_else(|e| panic!("{}: {}", e.code, e.message));
    let dns = config.dns();
    assert_eq!(
        dns.nameserver,
        [
            "tls://127.0.0.1:853",
            "tls://127.0.0.1:8853?server_name=resolver.example.test",
            "tls://[2001:db8::53]:8853?server_name=dns.example.test",
            "tls://localhost:853?server_name=localhost",
            "tls://1.1.1.1:853",
        ]
    );
    assert_eq!(
        dns.fallback,
        ["tls://127.0.0.1:8854?server_name=fallback.example.test"]
    );
    assert_eq!(
        dns.nameserver_policy
            .get("exact.example.test")
            .expect("policy list"),
        &vec!["tls://127.0.0.1:8855?server_name=policy.example.test".to_owned()]
    );

    // Exact RFC label and total-name limits are inclusive for the identity.
    let label63 = "a".repeat(63);
    let last61 = format!("{}z", "b".repeat(60));
    let longest = format!("{label63}.{label63}.{label63}.{last61}");
    assert_eq!(longest.len(), 253);
    let accepted = format!("dns: {{nameserver: ['tls://127.0.0.1:853?server_name={longest}']}}\n");
    assert_eq!(
        parse_extra(&accepted).unwrap().dns().nameserver,
        [format!("tls://127.0.0.1:853?server_name={longest}")]
    );
    let too_long_label = format!("{}z", "a".repeat(63));
    let too_long_name = format!("{too_long_label}.example.test");
    let rejected =
        format!("dns: {{nameserver: ['tls://127.0.0.1:853?server_name={too_long_name}']}}\n");
    let err = expect_code(&rejected, "INVALID_DNS_SERVER");
    assert!(!err.message.contains(&too_long_name));
    let over_name = format!("{longest}a");
    let rejected =
        format!("dns: {{nameserver: ['tls://127.0.0.1:853?server_name={over_name}']}}\n");
    let err = expect_code(&rejected, "INVALID_DNS_SERVER");
    assert!(!err.message.contains(&over_name));
}

#[test]
fn malformed_dot_server_names_and_queries_are_rejected_without_approximation() {
    let cases = [
        "tls://127.0.0.1:853?",
        "tls://127.0.0.1:853?server_name=",
        "tls://127.0.0.1:853?server_name",
        "tls://127.0.0.1:853?name=localhost",
        "tls://127.0.0.1:853?SERVER_NAME=localhost",
        "tls://127.0.0.1:853?server_name=localhost&x=1",
        "tls://127.0.0.1:853?x=1&server_name=localhost",
        "tls://127.0.0.1:853?server_name=localhost&server_name=localhost",
        "tls://127.0.0.1:853?server_name=localhost?server_name=localhost",
        "tls://127.0.0.1:853?server_name=localhost.",
        "tls://127.0.0.1:853?server_name=localhost..",
        "tls://127.0.0.1:853?server_name=.localhost",
        "tls://127.0.0.1:853?server_name=-bad.test",
        "tls://127.0.0.1:853?server_name=bad-.test",
        "tls://127.0.0.1:853?server_name=bad..test",
        "tls://127.0.0.1:853?server_name=*.test",
        "tls://127.0.0.1:853?server_name=bad_name.test",
        "tls://127.0.0.1:853?server_name=bad%2ename.test",
        "tls://127.0.0.1:853?server_name=bad+name.test",
        "tls://127.0.0.1:853?server_name=127.0.0.1",
        "tls://127.0.0.1:853?server_name=127.1",
        "tls://127.0.0.1:853?server_name=::1",
        "tls://127.0.0.1:853?server_name=localhost:853",
        "tls://127.0.0.1:853?server_name= localhost",
        "tls://127.0.0.1:853?server_name=localhost/path",
        "tls://127.0.0.1:853?server_name=localhost#frag",
        "tls://127.0.0.1:853/path?server_name=localhost",
        "tls://127.0.0.1:0?server_name=localhost",
        "tls://user@127.0.0.1:853?server_name=localhost",
        "tls://[2001:db8::1:853?server_name=localhost",
        "tls://bad_name.test:853",
        "tls://-bad.test:853",
        "tls://localhost:0",
        "tls://localhost:853?server_name=bad_name.test",
        "udp://127.0.0.1:53?server_name=localhost",
        "tcp://127.0.0.1:53?server_name=localhost",
    ];
    for uri in cases {
        let message = format!("dns: {{nameserver: ['{uri}']}}\n");
        let err = expect_code(&message, "INVALID_DNS_SERVER");
        assert!(
            !err.message.contains("localhost") && !err.message.contains("127.0.0.1"),
            "{uri}: diagnostic reflected input"
        );
        for field in ["fallback", "nameserver-policy"] {
            let body = if field == "fallback" {
                format!("dns: {{fallback: ['{uri}']}}\n")
            } else {
                format!("dns: {{nameserver-policy: {{'exact.test': ['{uri}']}}}}\n")
            };
            expect_code(&body, "INVALID_DNS_SERVER");
        }
    }
}

#[test]
fn named_dot_endpoints_canonicalize_host_identity_and_port_for_bootstrap_mapping() {
    let extra = r#"dns:
  bootstrap-hosts:
    "Dot.Primary.TEST": 192.0.2.53
    "fallback.example.test":
      - "2001:db8::53"
  nameserver:
    - "tls://Dot.Primary.TEST"
    - "tls://Dot.Primary.TEST:8853"
    - "tls://Dot.Primary.TEST:8853?server_name=Dot.Identity.TEST"
    - "tls://127.0.0.1:8855?server_name=numeric.identity.test"
  fallback:
    - "tls://Fallback.Example.TEST?server_name=Fallback.Identity.TEST"
  nameserver-policy:
    "exact.dot.test":
      - "tls://Policy.Example.TEST:8857?server_name=Policy.Identity.TEST"
"#;
    let config = parse_extra(extra).unwrap_or_else(|e| panic!("{}: {}", e.code, e.message));
    let dns = config.dns();
    assert_eq!(
        dns.nameserver,
        [
            "tls://dot.primary.test:853",
            "tls://dot.primary.test:8853",
            "tls://dot.primary.test:8853?server_name=dot.identity.test",
            "tls://127.0.0.1:8855?server_name=numeric.identity.test",
        ]
    );
    assert_eq!(
        dns.fallback,
        ["tls://fallback.example.test:853?server_name=fallback.identity.test"]
    );
    assert_eq!(
        dns.nameserver_policy
            .get("exact.dot.test")
            .expect("policy list"),
        &vec!["tls://policy.example.test:8857?server_name=policy.identity.test".to_owned()]
    );
    assert_eq!(
        dns.bootstrap_hosts.get("dot.primary.test"),
        Some(&vec!["192.0.2.53".parse::<IpAddr>().unwrap()])
    );
    assert_eq!(
        dns.bootstrap_hosts.get("fallback.example.test"),
        Some(&vec!["2001:db8::53".parse::<IpAddr>().unwrap()])
    );
    assert!(!dns.bootstrap_hosts.contains_key("dot.identity.test"));
    assert!(!dns.bootstrap_hosts.contains_key("numeric.identity.test"));
}

#[test]
fn malformed_dns_configs_use_stable_error_codes() {
    let cases: &[(&str, &str)] = &[
        ("enable: 'true'\n", "INVALID_DNS_CONFIG"),
        ("enable: 1\n", "INVALID_DNS_CONFIG"),
        ("ipv6: 1\n", "INVALID_DNS_CONFIG"),
        ("cache: 'yes'\n", "INVALID_DNS_CONFIG"),
        ("respect-rules: []\n", "INVALID_DNS_CONFIG"),
        ("listen: '127.0.0.1'\n", "INVALID_DNS_CONFIG"),
        ("listen: '0.0.0.0:0'\n", "INVALID_DNS_CONFIG"),
        ("listen: 1053\n", "INVALID_DNS_CONFIG"),
        ("listen: 'localhost:53'\n", "INVALID_DNS_CONFIG"),
        ("enhanced-mode: redir\n", "INVALID_DNS_CONFIG"),
        ("enhanced-mode: 1\n", "INVALID_DNS_CONFIG"),
        ("unknown-key: true\n", "UNSUPPORTED_DNS_FIELD"),
        ("nameserver: '1.1.1.1'\n", "INVALID_DNS_CONFIG"),
        ("nameserver: [1]\n", "INVALID_DNS_CONFIG"),
        ("nameserver: ['ftp://1.1.1.1']\n", "INVALID_DNS_SERVER"),
        ("nameserver: ['dns.example']\n", "INVALID_DNS_SERVER"),
        ("nameserver: ['1.1.1.1:0']\n", "INVALID_DNS_SERVER"),
        ("nameserver: ['1.1.1.1:99999']\n", "INVALID_DNS_SERVER"),
        ("nameserver: ['1.1.1.1:53?x']\n", "INVALID_DNS_SERVER"),
        (
            "nameserver: ['https://dns.example:99999/q']\n",
            "INVALID_DNS_SERVER",
        ),
        (
            "nameserver: ['https://dns.example/a b']\n",
            "INVALID_DNS_SERVER",
        ),
        (
            "nameserver: ['https://dns.example:0/q']\n",
            "INVALID_DNS_SERVER",
        ),
        (
            "nameserver: ['https://dns.example/q#frag']\n",
            "INVALID_DNS_SERVER",
        ),
        (
            "nameserver: ['https://dns.example\\q']\n",
            "INVALID_DNS_SERVER",
        ),
        (
            "nameserver: ['udp://dns.example/path']\n",
            "INVALID_DNS_SERVER",
        ),
        (
            "nameserver: ['https://[2001:db8::1/q']\n",
            "INVALID_DNS_SERVER",
        ),
        (
            "default-nameserver: ['https://1.1.1.1/q']\n",
            "INVALID_DNS_SERVER",
        ),
        (
            "default-nameserver: ['dns.example']\n",
            "INVALID_DNS_SERVER",
        ),
        ("fallback: ['tcp://1.1.1.1:abc']\n", "INVALID_DNS_SERVER"),
        ("fallback-on: []\n", "INVALID_DNS_CONFIG"),
        ("fallback-on: nxdomain\n", "INVALID_DNS_CONFIG"),
        (
            "fallback-on: [nxdomain]\n",
            "INVALID_DNS_CONFIG",
        ),
        (
            "fallback-on: {nxdomain: true}\n",
            "INVALID_DNS_CONFIG",
        ),
        (
            "fallback: ['1.1.1.1']\nfallback-on: [nxdomain, nxdomain]\n",
            "INVALID_DNS_CONFIG",
        ),
        (
            "fallback: ['1.1.1.1']\nfallback-on: [nxdomain, empty, server-failure, transport-error, nxdomain]\n",
            "INVALID_DNS_CONFIG",
        ),
        (
            "fallback: ['1.1.1.1']\nfallback-on: [NXDOMAIN]\n",
            "INVALID_DNS_CONFIG",
        ),
        (
            "fallback: ['1.1.1.1']\nfallback-on: [1]\n",
            "INVALID_DNS_CONFIG",
        ),
        ("fallback-filter: []\n", "INVALID_DNS_CONFIG"),
        ("fallback-filter: {geoip: 1}\n", "INVALID_DNS_CONFIG"),
        ("fallback-filter: {geoip-code: us}\n", "INVALID_DNS_CONFIG"),
        ("fallback-filter: {geoip-code: USA}\n", "INVALID_DNS_CONFIG"),
        (
            "fallback-filter: {ipcidr: ['not-a-cidr']}\n",
            "INVALID_DNS_CONFIG",
        ),
        (
            "fallback-filter: {ipcidr: '10.0.0.0/8'}\n",
            "INVALID_DNS_CONFIG",
        ),
        ("fallback-filter: {domain: ['']}\n", "INVALID_DNS_CONFIG"),
        ("fallback-filter: {domain: ['a,b']}\n", "INVALID_DNS_CONFIG"),
        (
            "fallback-filter: {unknown: true}\n",
            "UNSUPPORTED_DNS_FIELD",
        ),
        ("hosts: []\n", "INVALID_DNS_CONFIG"),
        ("hosts: {'bad host': '192.0.2.1'}\n", "INVALID_DNS_CONFIG"),
        (
            "hosts: {'example.com': 'not-an-ip'}\n",
            "INVALID_DNS_CONFIG",
        ),
        ("hosts: {'example.com': []}\n", "INVALID_DNS_CONFIG"),
        ("nameserver-policy: []\n", "INVALID_DNS_CONFIG"),
        (
            "nameserver-policy: {'example.com': []}\n",
            "INVALID_DNS_CONFIG",
        ),
        (
            "nameserver-policy: {'a,b.example': ['1.1.1.1']}\n",
            "INVALID_DNS_CONFIG",
        ),
        (
            "nameserver-policy: {'example.com': ['not-an-ip']}\n",
            "INVALID_DNS_SERVER",
        ),
    ];
    for (body, code) in cases {
        let err = expect_dns(body, code);
        assert!(!err.message.contains("bad host"));
    }
    expect_code("dns: []\n", "INVALID_DNS_CONFIG");
    expect_code("dns: 'yes'\n", "INVALID_DNS_CONFIG");

    // Errors must never echo credentials embedded in DNS URLs.
    let err = expect_dns(
        "nameserver: ['https://user:LEAK-DNS-SECRET@dns.example/q']\n",
        "INVALID_DNS_SERVER",
    );
    let dump = format!("{} {} {:?}", err.code, err.message, err);
    assert!(!dump.contains("LEAK-DNS-SECRET") && !dump.contains("user:"));

    let too_many: String = (0..=MAX_DNS_ENTRIES)
        .map(|i| format!("    - '192.0.2.{}'\n", i % 250 + 1))
        .collect();
    let mut extra = String::from("dns:\n  nameserver:\n");
    extra.push_str(&too_many);
    expect_code(&extra, "INVALID_DNS_CONFIG");
    let too_many_hosts: String = (0..17).map(|_| "'192.0.2.1', ").collect();
    let extra = format!("dns:\n  hosts:\n    example.com: [{too_many_hosts}]\n");
    expect_code(&extra, "INVALID_DNS_CONFIG");
}

#[test]
fn fallback_on_explicit_lists_replace_defaults_and_are_order_independent() {
    let enabled = |body: &str| {
        let d = parse_extra(body)
            .unwrap_or_else(|e| panic!("{}: {}", e.code, e.message))
            .dns()
            .clone();
        (d.fallback_on_explicit, d.fallback_on)
    };
    let absent = parse_extra("dns: {nameserver: ['1.1.1.1']}\n").unwrap();
    assert!(!absent.dns().fallback_on_explicit);
    assert_eq!(absent.dns().fallback_on, DnsFallbackPolicy::default());
    let null = parse_extra("dns: {nameserver: ['1.1.1.1'], fallback-on: null}\n").unwrap();
    assert!(!null.dns().fallback_on_explicit);
    assert_eq!(null.dns().fallback_on, DnsFallbackPolicy::default());

    let selected = DnsFallbackPolicy {
        on_transport_error: true,
        on_server_failure: false,
        on_nxdomain: false,
        on_empty: true,
    };
    assert_eq!(
        enabled("dns: {fallback: ['1.1.1.1'], fallback-on: [empty, transport-error]}\n"),
        (true, selected)
    );
    assert_eq!(
        enabled("dns: {fallback: ['1.1.1.1'], fallback-on: [transport-error, empty]}\n"),
        (true, selected)
    );
    let all = DnsFallbackPolicy {
        on_transport_error: true,
        on_server_failure: true,
        on_nxdomain: true,
        on_empty: true,
    };
    assert_eq!(
        enabled(
            "dns: {fallback: ['1.1.1.1'], fallback-on: [transport-error, server-failure, nxdomain, empty]}\n"
        ),
        (true, all)
    );
    // The old Clash-style filter stays a separate, still-unexecuted model.
    let mixed = parse_extra(
        "dns:\n  fallback: ['1.1.1.1']\n  fallback-on: [nxdomain]\n  fallback-filter: {geoip: false}\n",
    )
    .unwrap();
    assert!(mixed.dns().fallback_filter_explicit);
    assert!(mixed.dns().fallback_on.on_nxdomain);
}

#[test]
fn providers_parse_into_pure_static_descriptions() {
    let extra = r#"proxies:
  - {name: Edge, type: http, server: proxy.example, port: 8080}
proxy-groups:
  - name: Auto
    type: url-test
    proxies: [Edge]
    url: "https://www.gstatic.com/generate_204"
    interval: 300
    timeout: 5
    tolerance: 50
    lazy: false
rule-providers:
  remote-rules:
    type: http
    behavior: classical
    format: yaml
    url: "https://rules.example/set.yaml"
    interval: 600
    proxy: Auto
  local-rules:
    type: file
    behavior: domain
    format: text
    path: "rules/local.txt"
  inline-domain:
    type: inline
    behavior: domain
    payload: |-
      +.example.com

      example.org
  inline-seq:
    type: inline
    behavior: ipcidr
    format: text
    payload: ["1.0.0.0/8", "2001:db8::/32"]
proxy-providers:
  remote-proxies:
    type: http
    url: "https://subs.example/list.yaml"
    interval: 120
    proxy: Edge
    filter: "^(a|b)+$"
    exclude-filter: "^bad"
  local-proxies:
    type: file
    path: "providers/local.yaml"
  inline-proxies:
    type: inline
    payload:
      - {name: Inline1, type: socks5, server: "192.0.2.9", port: 1080}
tun: {enable: false}
listeners: []
"#;
    let c = parse_extra(extra).unwrap_or_else(|e| panic!("{}: {}", e.code, e.message));
    let rules = c.rule_providers();
    assert_eq!(rules.len(), 4);
    let remote = rules.iter().find(|p| p.name == "remote-rules").unwrap();
    assert_eq!(remote.kind, ProviderKind::Http);
    assert_eq!(remote.kind.as_str(), "http");
    assert_eq!(remote.behavior, ProviderBehavior::Classical);
    assert_eq!(remote.behavior.as_str(), "classical");
    assert_eq!(remote.format, ProviderFormat::Yaml);
    assert_eq!(remote.format.as_str(), "yaml");
    assert_eq!(
        remote.url.as_deref(),
        Some("https://rules.example/set.yaml")
    );
    assert_eq!(remote.path, None);
    assert_eq!(remote.interval, Some(600));
    assert_eq!(remote.proxy.as_deref(), Some("Auto"));
    assert!(remote.payload.is_empty());
    let local = rules.iter().find(|p| p.name == "local-rules").unwrap();
    assert_eq!(local.kind, ProviderKind::File);
    assert_eq!(local.format, ProviderFormat::Text);
    assert_eq!(local.behavior, ProviderBehavior::Domain);
    assert_eq!(local.path.as_deref(), Some("rules/local.txt"));
    assert_eq!(local.url, None);
    assert_eq!(local.interval, None);
    let inline = rules.iter().find(|p| p.name == "inline-domain").unwrap();
    assert_eq!(inline.kind, ProviderKind::Inline);
    assert_eq!(inline.format, ProviderFormat::Yaml);
    assert_eq!(inline.payload, ["+.example.com", "example.org"]);
    assert!(inline.url.is_none() && inline.path.is_none() && inline.interval.is_none());
    let inline_seq = rules.iter().find(|p| p.name == "inline-seq").unwrap();
    assert_eq!(inline_seq.behavior, ProviderBehavior::Ipcidr);
    assert_eq!(inline_seq.format, ProviderFormat::Text);
    assert_eq!(inline_seq.payload, ["1.0.0.0/8", "2001:db8::/32"]);

    let proxies = c.proxy_providers();
    assert_eq!(proxies.len(), 3);
    let remote = proxies.iter().find(|p| p.name == "remote-proxies").unwrap();
    assert_eq!(remote.kind, ProviderKind::Http);
    assert_eq!(
        remote.url.as_deref(),
        Some("https://subs.example/list.yaml")
    );
    assert_eq!(remote.interval, Some(120));
    assert_eq!(remote.proxy.as_deref(), Some("Edge"));
    let filter = remote.filter.as_ref().unwrap();
    assert!(filter.is_match("abab"));
    assert!(!filter.is_match("abc"));
    let excluded = remote.exclude_filter.as_ref().unwrap();
    assert!(excluded.is_match("bad-actor"));
    assert!(!excluded.is_match("good-actor"));
    assert!(remote.nodes.is_empty());
    let local = proxies.iter().find(|p| p.name == "local-proxies").unwrap();
    assert_eq!(local.kind, ProviderKind::File);
    assert_eq!(local.path.as_deref(), Some("providers/local.yaml"));
    assert!(local.filter.is_none() && local.exclude_filter.is_none() && local.nodes.is_empty());
    let inline = proxies.iter().find(|p| p.name == "inline-proxies").unwrap();
    assert_eq!(inline.kind, ProviderKind::Inline);
    assert_eq!(inline.nodes.len(), 1);
    let node = &inline.nodes[0];
    assert_eq!(
        (node.name(), node.kind(), node.server(), node.port()),
        ("Inline1", "socks5", "192.0.2.9", 1080)
    );
    assert!(node.is_executable());
    // Inline provider nodes live inside their provider and are not top-level outbounds.
    assert_eq!(c.proxy_nodes().len(), 1);
    assert_eq!(c.proxy_nodes()[0].name(), "Edge");
    assert!(c.proxy_node("Inline1").is_none());
    assert_eq!(c.tun(), &TunConfig { enable: false });
    assert!(c.listeners().is_empty());
    assert_eq!(c.proxy_groups().len(), 1);
    assert_eq!(c.proxy_groups()[0].name(), "Auto");
}

#[test]
fn provider_defaults_and_null_sections_are_configuration_only() {
    let extra = r#"rule-providers:
  defaults:
    type: http
    behavior: domain
    url: "https://rules.example/list"
proxy-providers:
  defaults:
    type: http
    url: "https://subs.example/list"
tun: {}
dns: null
listeners: null
"#;
    let c = parse_extra(extra).unwrap_or_else(|e| panic!("{}: {}", e.code, e.message));
    let r = &c.rule_providers()[0];
    assert_eq!(r.format, ProviderFormat::Yaml);
    assert_eq!(r.interval, Some(3600));
    assert_eq!(r.kind, ProviderKind::Http);
    let p = &c.proxy_providers()[0];
    assert_eq!(p.interval, Some(3600));
    assert!(p.filter.is_none() && p.exclude_filter.is_none());
    assert!(!c.tun().enable);
    assert!(c.listeners().is_empty());
    assert_eq!(c.dns(), &DnsConfig::default());
    // Empty optional sections are accepted, non-empty listeners are refused.
    assert!(parse_extra("listeners:\n").unwrap().listeners().is_empty());

    let err = expect_code("tun: {enable: true}\n", "UNSUPPORTED_TUN");
    assert!(err.message.contains("not executable"));
    expect_code(
        "tun: {enable: false, stack: system}\n",
        "UNSUPPORTED_TUN_FIELD",
    );
    expect_code("tun: {enable: 'false'}\n", "INVALID_TUN_CONFIG");
    expect_code("tun: []\n", "INVALID_TUN_CONFIG");
    expect_code("listeners: 3\n", "INVALID_LISTENER_CONFIG");
    expect_code("listeners: {}\n", "INVALID_LISTENER_CONFIG");
    expect_code("listeners: ['not-a-listener']\n", "UNSUPPORTED_LISTENERS");
    expect_code(
        "listeners:\n  - {name: mixed, listen: '0.0.0.0:1080', protocol: http}\n",
        "UNSUPPORTED_LISTENERS",
    );
}

#[test]
fn malformed_rule_providers_use_stable_error_codes() {
    let cases: &[(&str, &str)] = &[
        ("rule-providers: []\n", "INVALID_PROVIDER_CONFIG"),
        ("rule-providers: nope\n", "INVALID_PROVIDER_CONFIG"),
        (
            "rule-providers:\n  'bad name': {type: inline, behavior: domain, payload: [a.test]}\n",
            "INVALID_PROVIDER_CONFIG",
        ),
        (
            "rule-providers:\n  p: {behavior: domain, payload: [a.test]}\n",
            "INVALID_PROVIDER_CONFIG",
        ),
        (
            "rule-providers:\n  p: {type: inline, payload: [a.test]}\n",
            "INVALID_PROVIDER_CONFIG",
        ),
        (
            "rule-providers:\n  p: {type: inline, behavior: geosite, payload: [a.test]}\n",
            "INVALID_PROVIDER_CONFIG",
        ),
        (
            "rule-providers:\n  p: {type: inline, behavior: domain, format: xml, payload: [a.test]}\n",
            "INVALID_PROVIDER_FORMAT",
        ),
        (
            "rule-providers:\n  p: {type: inline, behavior: domain, payload: [a.test], source: x}\n",
            "UNSUPPORTED_PROVIDER_FIELD",
        ),
        (
            "rule-providers:\n  p: {type: http, behavior: domain}\n",
            "INVALID_PROVIDER_URL",
        ),
        (
            "rule-providers:\n  p: {type: http, behavior: domain, url: 'http://rules.example/a'}\n",
            "INVALID_PROVIDER_URL",
        ),
        (
            "rule-providers:\n  p: {type: http, behavior: domain, url: 'https://user:LEAKPROV@rules.example/a'}\n",
            "INVALID_PROVIDER_URL",
        ),
        (
            "rule-providers:\n  p: {type: http, behavior: domain, url: 'https://rules.example/a#frag'}\n",
            "INVALID_PROVIDER_URL",
        ),
        (
            "rule-providers:\n  p: {type: http, behavior: domain, url: 'https://rules.example/a b'}\n",
            "INVALID_PROVIDER_URL",
        ),
        (
            "rule-providers:\n  p: {type: http, behavior: domain, url: 'https://rules.example/a', interval: 59}\n",
            "INVALID_PROVIDER_CONFIG",
        ),
        (
            "rule-providers:\n  p: {type: http, behavior: domain, url: 'https://rules.example/a', interval: 86401}\n",
            "INVALID_PROVIDER_CONFIG",
        ),
        (
            "rule-providers:\n  p: {type: http, behavior: domain, url: 'https://rules.example/a', interval: '300'}\n",
            "INVALID_PROVIDER_CONFIG",
        ),
        (
            "rule-providers:\n  p: {type: http, behavior: domain, url: 'https://rules.example/a', proxy: Missing}\n",
            "INVALID_PROVIDER_CONFIG",
        ),
        (
            "rule-providers:\n  p: {type: http, behavior: domain, url: 'https://rules.example/a', payload: [a.test]}\n",
            "INVALID_PROVIDER_CONFIG",
        ),
        (
            "rule-providers:\n  p: {type: file, behavior: domain}\n",
            "INVALID_PROVIDER_CONFIG",
        ),
        (
            "rule-providers:\n  p: {type: file, behavior: domain, path: '../escape.txt'}\n",
            "INVALID_PROVIDER_PATH",
        ),
        (
            "rule-providers:\n  p: {type: file, behavior: domain, path: '/etc/passwd'}\n",
            "INVALID_PROVIDER_PATH",
        ),
        (
            "rule-providers:\n  p: {type: file, behavior: domain, path: 'a\\\\b'}\n",
            "INVALID_PROVIDER_PATH",
        ),
        (
            "rule-providers:\n  p: {type: file, behavior: domain, path: 'dir//f.txt'}\n",
            "INVALID_PROVIDER_PATH",
        ),
        (
            "rule-providers:\n  p: {type: file, behavior: domain, path: 'dir/'}\n",
            "INVALID_PROVIDER_PATH",
        ),
        (
            "rule-providers:\n  p: {type: file, behavior: domain, path: 'a/./b.txt'}\n",
            "INVALID_PROVIDER_PATH",
        ),
        (
            "rule-providers:\n  p: {type: file, behavior: domain, path: 3}\n",
            "INVALID_PROVIDER_PATH",
        ),
        (
            "rule-providers:\n  p: {type: file, behavior: domain, path: 'a.txt', url: 'https://rules.example/a'}\n",
            "INVALID_PROVIDER_CONFIG",
        ),
        (
            "rule-providers:\n  p: {type: file, behavior: domain, path: 'a.txt', interval: 300}\n",
            "INVALID_PROVIDER_CONFIG",
        ),
        (
            "rule-providers:\n  p: {type: inline, behavior: domain}\n",
            "INVALID_PROVIDER_CONFIG",
        ),
        (
            "rule-providers:\n  p: {type: inline, behavior: domain, url: 'https://rules.example/a', payload: [a.test]}\n",
            "INVALID_PROVIDER_CONFIG",
        ),
        (
            "rule-providers:\n  p: {type: inline, behavior: domain, payload: [1]}\n",
            "INVALID_PROVIDER_CONFIG",
        ),
        (
            "rule-providers:\n  p: {type: inline, behavior: domain, payload: []}\n",
            "INVALID_PROVIDER_CONFIG",
        ),
        (
            "rule-providers:\n  p: {type: inline, behavior: domain, payload: ['']}\n",
            "INVALID_PROVIDER_CONFIG",
        ),
        (
            "rule-providers:\n  p: {type: inline, behavior: domain, payload: '   '}\n",
            "INVALID_PROVIDER_CONFIG",
        ),
    ];
    for (extra, code) in cases {
        let err = expect_extra_code(extra, code);
        let dump = format!("{} {} {:?}", err.code, err.message, err);
        assert!(
            !dump.contains("LEAKPROV"),
            "provider error leaked URL credentials"
        );
    }

    // A multiline string payload is trimmed into individual non-empty rules, with no I/O.
    let multiline = parse_extra(
        "rule-providers:\n  p: {type: inline, behavior: domain, payload: \" a.test \\n\\n b.test \"}\n",
    )
    .unwrap_or_else(|e| panic!("{}: {}", e.code, e.message));
    assert_eq!(multiline.rule_providers()[0].payload, ["a.test", "b.test"]);
    // A mapping payload is rejected for inline providers (a sequence or text block is required).
    let mapping_payload = "rule-providers:\n  p:\n    type: inline\n    behavior: domain\n    payload:\n      a.test: b\n";
    expect_extra_code(mapping_payload, "INVALID_PROVIDER_CONFIG");

    // Exact entry-count boundaries.
    let payload = |count: usize| {
        let body: String = (0..count)
            .map(|i| format!("    - rule-{i}.test\n"))
            .collect();
        format!(
            "rule-providers:\n  p:\n    type: inline\n    behavior: domain\n    payload:\n{body}"
        )
    };
    assert_eq!(
        parse_extra(&payload(MAX_PROVIDER_PAYLOAD_ENTRIES))
            .unwrap()
            .rule_providers()[0]
            .payload
            .len(),
        MAX_PROVIDER_PAYLOAD_ENTRIES
    );
    expect_extra_code(
        &payload(MAX_PROVIDER_PAYLOAD_ENTRIES + 1),
        "INVALID_PROVIDER_CONFIG",
    );

    let providers = |count: usize| {
        let mut s = String::from("rule-providers:\n");
        for i in 0..count {
            s.push_str(&format!(
                "  p{i}: {{type: inline, behavior: domain, payload: [a{i}.test]}}\n"
            ));
        }
        s
    };
    assert_eq!(
        parse_extra(&providers(MAX_PROVIDERS))
            .unwrap()
            .rule_providers()
            .len(),
        MAX_PROVIDERS
    );
    expect_extra_code(&providers(MAX_PROVIDERS + 1), "INVALID_PROVIDER_CONFIG");
}

#[test]
fn malformed_proxy_providers_use_stable_error_codes() {
    let cases: &[(&str, &str)] = &[
        ("proxy-providers: []\n", "INVALID_PROVIDER_CONFIG"),
        ("proxy-providers:\n  p: {url: 'https://subs.example/a'}\n", "INVALID_PROVIDER_CONFIG"),
        ("proxy-providers:\n  p: {type: git, url: 'https://subs.example/a'}\n", "INVALID_PROVIDER_CONFIG"),
        ("proxy-providers:\n  p: {type: http}\n", "INVALID_PROVIDER_URL"),
        ("proxy-providers:\n  p: {type: http, url: 'http://subs.example/a'}\n", "INVALID_PROVIDER_URL"),
        ("proxy-providers:\n  p: {type: http, url: 'https://user:LEAKSUB@subs.example/a'}\n", "INVALID_PROVIDER_URL"),
        ("proxy-providers:\n  p: {type: http, url: 3}\n", "INVALID_PROVIDER_URL"),
        ("proxy-providers:\n  p: {type: inline, payload: [{name: A, type: http, server: a.example, port: 80}], format: yaml}\n", "INVALID_PROVIDER_CONFIG"),
        ("proxy-providers:\n  p: {type: inline, payload: [{name: A, type: http, server: a.example, port: 80}], behavior: classical}\n", "INVALID_PROVIDER_CONFIG"),
        ("proxy-providers:\n  p: {type: inline, payload: [{name: A, type: http, server: a.example, port: 80}], token: x}\n", "UNSUPPORTED_PROVIDER_FIELD"),
        ("proxy-providers:\n  p: {type: http, url: 'https://subs.example/a', filter: '('}\n", "INVALID_PROVIDER_FILTER"),
        ("proxy-providers:\n  p: {type: http, url: 'https://subs.example/a', filter: 7}\n", "INVALID_PROVIDER_FILTER"),
        ("proxy-providers:\n  p: {type: http, url: 'https://subs.example/a', exclude-filter: '[a-'}\n", "INVALID_PROVIDER_FILTER"),
        ("proxy-providers:\n  p: {type: http, url: 'https://subs.example/a', payload: []}\n", "INVALID_PROVIDER_CONFIG"),
        ("proxy-providers:\n  p: {type: file}\n", "INVALID_PROVIDER_CONFIG"),
        ("proxy-providers:\n  p: {type: file, path: '../escape.yaml'}\n", "INVALID_PROVIDER_PATH"),
        ("proxy-providers:\n  p: {type: file, path: 'providers/a.yaml', interval: 300}\n", "INVALID_PROVIDER_CONFIG"),
        ("proxy-providers:\n  p: {type: file, path: 'providers/a.yaml', url: 'https://subs.example/a'}\n", "INVALID_PROVIDER_CONFIG"),
        ("proxy-providers:\n  p: {type: inline}\n", "INVALID_PROVIDER_CONFIG"),
        ("proxy-providers:\n  p: {type: inline, payload: {}}\n", "INVALID_PROVIDER_CONFIG"),
        ("proxy-providers:\n  p: {type: inline, payload: []}\n", "INVALID_PROVIDER_CONFIG"),
        ("proxy-providers:\n  p: {type: inline, payload: [1]}\n", "INVALID_PROXY"),
        (
            "proxy-providers:\n  p:\n    type: inline\n    payload:\n      - {name: A, type: http, server: 'bad host', port: 80}\n",
            "INVALID_OUTBOUND_SERVER",
        ),
        (
            "proxy-providers:\n  p:\n    type: inline\n    payload:\n      - {name: A, type: http, server: a.example, port: 80}\n      - {name: A, type: http, server: b.example, port: 80}\n",
            "DUPLICATE_OUTBOUND",
        ),
        (
            "proxies: [{name: Edge, type: http, server: a.example, port: 80}]\nproxy-providers:\n  p:\n    type: inline\n    payload:\n      - {name: Edge, type: http, server: b.example, port: 80}\n",
            "DUPLICATE_OUTBOUND",
        ),
        (
            "proxy-providers:\n  one:\n    type: inline\n    payload:\n      - {name: Shared, type: http, server: a.example, port: 80}\n  two:\n    type: inline\n    payload:\n      - {name: Shared, type: http, server: b.example, port: 80}\n",
            "DUPLICATE_OUTBOUND",
        ),
        (
            "proxy-providers:\n  p: {type: http, url: 'https://subs.example/a', interval: 59}\n",
            "INVALID_PROVIDER_CONFIG",
        ),
        (
            "proxy-providers:\n  p: {type: http, url: 'https://subs.example/a', proxy: Missing}\n",
            "INVALID_PROVIDER_CONFIG",
        ),
    ];
    for (extra, code) in cases {
        let err = expect_extra_code(extra, code);
        let dump = format!("{} {} {:?}", err.code, err.message, err);
        assert!(
            !dump.contains("LEAKSUB"),
            "proxy-provider error leaked URL credentials"
        );
    }
    // Regex error text is not echoed.
    let long_pattern = format!(
        "proxy-providers:\n  p: {{type: http, url: 'https://subs.example/a', filter: '({}'}}\n",
        "LEAK-PATTERN-".repeat(30)
    );
    let err = expect_extra_code(&long_pattern, "INVALID_PROVIDER_FILTER");
    assert!(!format!("{} {:?}", err.message, err).contains("LEAK-PATTERN"));

    let inline = |count: usize| {
        let mut s = String::from("proxy-providers:\n  p:\n    type: inline\n    payload:\n");
        for i in 0..count {
            s.push_str(&format!(
                "      - {{name: n{i}, type: http, server: a.example, port: 8080}}\n"
            ));
        }
        s
    };
    let ok =
        parse_extra(&inline(MAX_PROXIES)).unwrap_or_else(|e| panic!("{}: {}", e.code, e.message));
    assert_eq!(ok.proxy_providers()[0].nodes.len(), MAX_PROXIES);
    assert!(
        ok.proxy_nodes().is_empty(),
        "inline nodes must not become declared top-level proxies"
    );
    expect_extra_code(&inline(MAX_PROXIES + 1), "INVALID_PROVIDER_CONFIG");

    let providers = |count: usize| {
        let mut s = String::from("proxy-providers:\n");
        for i in 0..count {
            s.push_str(&format!("  p{i}: {{type: inline, payload: [{{name: n{i}, type: http, server: a.example, port: 80}}]}}\n"));
        }
        s
    };
    assert_eq!(
        parse_extra(&providers(MAX_PROVIDERS))
            .unwrap()
            .proxy_providers()
            .len(),
        MAX_PROVIDERS
    );
    expect_extra_code(&providers(MAX_PROVIDERS + 1), "INVALID_PROVIDER_CONFIG");
}

#[test]
fn dns_cache_policy_defaults_shorthands_and_explicit_bounds_are_exact() {
    let defaults = DnsCachePolicy::default();
    assert_eq!(
        defaults,
        DnsCachePolicy {
            max_entries: 1024,
            min_ttl: 0,
            max_ttl: MAX_DNS_CACHE_TTL_SECONDS,
            negative_ttl: 60,
        }
    );
    assert_eq!(MAX_DNS_CACHE_ENTRIES, 4096);
    assert_eq!(MAX_DNS_CACHE_TTL_SECONDS, 86_400);
    for extra in [
        "",
        "dns: {}\n",
        "dns: {cache: null}\n",
        "dns: {cache: true}\n",
        "dns: {cache: {}}\n",
        "dns: {cache: {enabled: true, max-entries: null, min-ttl: null, max-ttl: null, negative-ttl: null}}\n",
    ] {
        let parsed = parse_extra(extra).unwrap_or_else(|e| panic!("{}: {}", e.code, e.message));
        assert!(parsed.dns().cache, "{extra:?}");
        assert_eq!(parsed.dns().cache_policy, defaults, "{extra:?}");
        assert_eq!(parsed.profile().unwrap().dns(), parsed.dns(), "{extra:?}");
    }
    let disabled = parse_extra("dns: {cache: false}\n").unwrap();
    assert!(!disabled.dns().cache);
    assert_eq!(
        disabled.dns().cache_policy,
        defaults,
        "boolean shorthand uses default bounds"
    );
    let bounds = DnsCachePolicy {
        max_entries: MAX_DNS_CACHE_ENTRIES,
        min_ttl: 1,
        max_ttl: 2,
        negative_ttl: MAX_DNS_CACHE_TTL_SECONDS,
    };
    let extra = r#"dns:
  cache:
    max-entries: 4096
    min-ttl: 1
    max-ttl: 2
    negative-ttl: 86400
"#;
    let parsed = parse_extra(extra).unwrap();
    assert!(
        parsed.dns().cache,
        "enabled is optional and defaults to true in a mapping"
    );
    assert_eq!(parsed.dns().cache_policy, bounds);
    let extra = r#"dns: {cache: {enabled: false, max-entries: 1, min-ttl: 0, max-ttl: 1, negative-ttl: 1}}
"#;
    let parsed = parse_extra(extra).unwrap();
    assert!(!parsed.dns().cache);
    assert_eq!(
        parsed.dns().cache_policy,
        DnsCachePolicy {
            max_entries: 1,
            min_ttl: 0,
            max_ttl: 1,
            negative_ttl: 1
        }
    );
    let parsed =
        parse_extra("dns: {cache: {enabled: null, max-entries: 17, max-ttl: 30}}\n").unwrap();
    assert!(parsed.dns().cache);
    assert_eq!(
        parsed.dns().cache_policy,
        DnsCachePolicy {
            max_entries: 17,
            min_ttl: 0,
            max_ttl: 30,
            negative_ttl: 60
        }
    );
}

#[test]
fn malformed_or_unbounded_dns_cache_policies_are_rejected_without_echo() {
    let invalid = [
        "cache: []",
        "cache: 'true'",
        "cache: 1",
        "cache: {enabled: 1}",
        "cache: {enabled: 'false'}",
        "cache: {enabled: []}",
        "cache: {max-entries: 0}",
        "cache: {max-entries: 4097}",
        "cache: {max-entries: -1}",
        "cache: {max-entries: '1024'}",
        "cache: {max-entries: 1.5}",
        "cache: {max-entries: true}",
        "cache: {max-entries: [1024]}",
        "cache: {min-ttl: -1}",
        "cache: {min-ttl: 86401}",
        "cache: {min-ttl: '1'}",
        "cache: {min-ttl: 1.5}",
        "cache: {min-ttl: true}",
        "cache: {max-ttl: 0}",
        "cache: {max-ttl: 86401}",
        "cache: {max-ttl: -1}",
        "cache: {max-ttl: '60'}",
        "cache: {max-ttl: 60.0}",
        "cache: {max-ttl: []}",
        "cache: {negative-ttl: 0}",
        "cache: {negative-ttl: 86401}",
        "cache: {negative-ttl: -1}",
        "cache: {negative-ttl: '60'}",
        "cache: {negative-ttl: false}",
        "cache: {min-ttl: 31, max-ttl: 30}",
        "cache: {min-ttl: 1, max-ttl: 0}",
        "cache: {max-ttl: 1, min-ttl: 2, negative-ttl: 1}",
    ];
    for setting in invalid {
        let body = format!("{setting}\n");
        let error = expect_dns(&body, "INVALID_DNS_CONFIG");
        let dump = format!("{} {} {:?}", error.code, error.message, error);
        assert!(
            dump.contains("dns.cache"),
            "diagnostic names the bounded section: {dump}"
        );
    }
    for key in [
        "unknown",
        "max_entries",
        "min_ttl",
        "max_ttl",
        "negative_ttl",
        "capacity",
        "ttl",
    ] {
        let body = format!("cache: {{{key}: 1}}\n");
        expect_dns(&body, "UNSUPPORTED_DNS_FIELD");
    }
}

#[test]
fn dns_resolver_limits_defaults_and_inclusive_boundaries_are_exact() {
    assert_eq!(DEFAULT_DNS_REQUEST_TIMEOUT_MS, 5_000);
    assert_eq!(MIN_DNS_REQUEST_TIMEOUT_MS, 100);
    assert_eq!(MAX_DNS_REQUEST_TIMEOUT_MS, 30_000);
    assert_eq!(DEFAULT_DNS_CNAME_DEPTH, 8);
    assert_eq!(MIN_DNS_CNAME_DEPTH, 1);
    assert_eq!(MAX_DNS_CNAME_DEPTH, 32);
    for extra in [
        "",
        "dns: {}\n",
        "dns: {request-timeout-ms: null, max-cname-depth: null}\n",
    ] {
        let parsed = parse_extra(extra).unwrap_or_else(|e| panic!("{}: {}", e.code, e.message));
        assert_eq!(parsed.dns().request_timeout_ms, 5_000, "{extra:?}");
        assert_eq!(parsed.dns().max_cname_depth, 8, "{extra:?}");
        assert_eq!(parsed.profile().unwrap().dns(), parsed.dns(), "{extra:?}");
    }
    for (extra, milliseconds, depth) in [
        (
            "dns: {request-timeout-ms: 100, max-cname-depth: 1}\n",
            100,
            1,
        ),
        (
            "dns: {request-timeout-ms: 30000, max-cname-depth: 32}\n",
            30_000,
            32,
        ),
        (
            "dns: {enable: false, request-timeout-ms: 250, max-cname-depth: 3}\n",
            250,
            3,
        ),
    ] {
        let parsed = parse_extra(extra).unwrap_or_else(|e| panic!("{}: {}", e.code, e.message));
        assert_eq!(parsed.dns().request_timeout_ms, milliseconds, "{extra:?}");
        assert_eq!(parsed.dns().max_cname_depth, depth, "{extra:?}");
        assert_eq!(parsed.profile().unwrap().dns(), parsed.dns(), "{extra:?}");
    }
}

#[test]
fn malformed_or_unbounded_dns_resolver_limits_are_rejected_without_echo() {
    for value in [
        "0", "99", "30001", "-1", "1.5", "'5000'", "true", "[]", "{}",
    ] {
        let body = format!("request-timeout-ms: {value}\n");
        let error = expect_dns(&body, "INVALID_DNS_CONFIG");
        let dump = format!("{} {} {:?}", error.code, error.message, error);
        assert!(dump.contains("dns.request-timeout-ms"), "{dump}");
        assert_eq!(
            error.message,
            "dns.request-timeout-ms must be an integer between 100 and 30000"
        );
    }
    for value in ["0", "33", "-1", "1.5", "'8'", "true", "[]", "{}"] {
        let body = format!("max-cname-depth: {value}\n");
        let error = expect_dns(&body, "INVALID_DNS_CONFIG");
        let dump = format!("{} {} {:?}", error.code, error.message, error);
        assert!(dump.contains("dns.max-cname-depth"), "{dump}");
        assert_eq!(
            error.message,
            "dns.max-cname-depth must be an integer between 1 and 32"
        );
    }
    for (field, sentinel) in [
        ("request-timeout-ms", "sentinel-timeout-value"),
        ("max-cname-depth", "sentinel-depth-value"),
    ] {
        let error = expect_dns(&format!("{field}: '{sentinel}'\n"), "INVALID_DNS_CONFIG");
        let dump = format!("{} {} {:?}", error.code, error.message, error);
        assert!(!dump.contains(sentinel), "input echoed: {dump}");
    }
    for (body, code) in [
        (
            "enable: false\nrequest-timeout-ms: 99\n",
            "INVALID_DNS_CONFIG",
        ),
        ("enable: false\nmax-cname-depth: 33\n", "INVALID_DNS_CONFIG"),
        ("request_timeout_ms: 5000\n", "UNSUPPORTED_DNS_FIELD"),
        ("request-timeout: 5000\n", "UNSUPPORTED_DNS_FIELD"),
        ("max_cname_depth: 8\n", "UNSUPPORTED_DNS_FIELD"),
    ] {
        expect_dns(body, code);
    }
}

#[test]
fn bootstrap_hosts_default_and_explicit_forms_are_bounded_and_canonical() {
    assert_eq!(MAX_DNS_BOOTSTRAP_HOSTS, 32);
    assert_eq!(MAX_DNS_BOOTSTRAP_ADDRESSES_PER_HOST, 8);
    let absent = parse_extra("mixed-port: 0").expect("DNS omitted");
    assert!(absent.dns().bootstrap_hosts.is_empty());
    let null = parse_extra("dns:\n  bootstrap-hosts: null\n").expect("null bootstrap hosts");
    assert!(null.dns().bootstrap_hosts.is_empty());
    let explicit = parse_extra(
        "dns:\n  enable: false\n  bootstrap-hosts:\n    Resolver.Example.TEST: 192.0.2.53\n    secondary.example.test:\n      - '2001:db8::53'\n      - 198.51.100.53\n      - 192.0.2.54\n",
    )
    .expect("static DoH bootstrap mappings");
    let dns = explicit.dns();
    assert!(
        !dns.enable,
        "mapping is retained for validation while DNS is off"
    );
    assert_eq!(dns.bootstrap_hosts.len(), 2);
    assert_eq!(
        dns.bootstrap_hosts.get("resolver.example.test").unwrap(),
        &vec!["192.0.2.53".parse::<IpAddr>().unwrap()]
    );
    assert_eq!(
        dns.bootstrap_hosts.get("secondary.example.test").unwrap(),
        &vec![
            "2001:db8::53".parse::<IpAddr>().unwrap(),
            "198.51.100.53".parse::<IpAddr>().unwrap(),
            "192.0.2.54".parse::<IpAddr>().unwrap(),
        ]
    );
    let mut many = String::from("dns:\n  bootstrap-hosts:\n");
    for index in 1..=MAX_DNS_BOOTSTRAP_HOSTS {
        many.push_str(&format!("    host{index}.example.test: 192.0.2.{index}\n"));
    }
    assert_eq!(parse_extra(&many).unwrap().dns().bootstrap_hosts.len(), 32);
    let eight = "dns:\n  bootstrap-hosts:\n    octet.example.test:\n      - 192.0.2.1\n      - 192.0.2.2\n      - 192.0.2.3\n      - 192.0.2.4\n      - 192.0.2.5\n      - 192.0.2.6\n      - 192.0.2.7\n      - 192.0.2.8\n";
    assert_eq!(
        parse_extra(eight)
            .unwrap()
            .dns()
            .bootstrap_hosts
            .get("octet.example.test")
            .unwrap()
            .len(),
        MAX_DNS_BOOTSTRAP_ADDRESSES_PER_HOST
    );
}

#[test]
fn malformed_or_unbounded_bootstrap_hosts_are_rejected_without_echo() {
    for body in [
        "bootstrap-hosts: []\n",
        "bootstrap-hosts: 'resolver.example.test'\n",
        "bootstrap-hosts: true\n",
        "bootstrap-hosts: 42\n",
    ] {
        let error = expect_dns(body, "INVALID_DNS_CONFIG");
        assert!(error.message.contains("dns.bootstrap-hosts"));
    }
    for bad_host in [
        "",
        ".",
        "example.test.",
        "*",
        "*.example.test",
        "192.0.2.1",
        "127.1",
        "host.123",
        "-bad.test",
        "bad-.test",
        "bad..test",
        "bad_host_secret_sentinel.test",
        "bad host.test",
        "bad:443.test",
        "example.test:443",
        "example.test/path",
        "münchen.test",
    ] {
        let error = expect_dns(
            &format!("bootstrap-hosts:\n  '{bad_host}': 192.0.2.1\n"),
            "INVALID_DNS_CONFIG",
        );
        let dump = format!("{} {} {:?}", error.code, error.message, error);
        if bad_host.contains("secret_sentinel") {
            assert!(!dump.contains("secret_sentinel"), "input echoed: {dump}");
        }
        assert_eq!(
            error.message,
            "dns.bootstrap-hosts keys must be bounded ASCII DNS hostnames without wildcards, IP literals, ports or a trailing dot"
        );
    }
    let long_label = format!("{}.test", "a".repeat(64));
    let long_name = format!("{}.{}", "a".repeat(251), "b");
    for bad_host in [long_label.as_str(), long_name.as_str()] {
        expect_dns(
            &format!("bootstrap-hosts:\n  '{bad_host}': 192.0.2.1\n"),
            "INVALID_DNS_CONFIG",
        );
    }
    let duplicate_hosts =
        "bootstrap-hosts:\n  Example.TEST: 192.0.2.1\n  example.test: 192.0.2.2\n";
    assert_eq!(
        expect_dns(duplicate_hosts, "INVALID_DNS_CONFIG").message,
        "dns.bootstrap-hosts host names must be unique ignoring ASCII case"
    );
    for (body, message) in [
        (
            "bootstrap-hosts:\n  resolver.example.test: []\n",
            "dns.bootstrap-hosts values must be an IP literal or a sequence of 1 to 8 IP literals",
        ),
        (
            "bootstrap-hosts:\n  resolver.example.test: 127.0.0.1\n  other: []\n",
            "dns.bootstrap-hosts values must be an IP literal or a sequence of 1 to 8 IP literals",
        ),
        (
            "bootstrap-hosts:\n  resolver.example.test: true\n",
            "dns.bootstrap-hosts values must be an IP literal or a sequence of 1 to 8 IP literals",
        ),
        (
            "bootstrap-hosts:\n  resolver.example.test: {ip: 192.0.2.1}\n",
            "dns.bootstrap-hosts values must be an IP literal or a sequence of 1 to 8 IP literals",
        ),
        (
            "bootstrap-hosts:\n  resolver.example.test: 192.0.2.1:443\n",
            "dns.bootstrap-hosts values must contain only IP literals",
        ),
        (
            "bootstrap-hosts:\n  resolver.example.test: bad-ip-sentinel.example\n",
            "dns.bootstrap-hosts values must contain only IP literals",
        ),
        (
            "bootstrap-hosts:\n  resolver.example.test: ['192.0.2.1', '192.0.2.2', '192.0.2.3', '192.0.2.4', '192.0.2.5', '192.0.2.6', '192.0.2.7', '192.0.2.8', '192.0.2.9']\n",
            "dns.bootstrap-hosts values must be an IP literal or a sequence of 1 to 8 IP literals",
        ),
        (
            "bootstrap-hosts:\n  resolver.example.test: [127.0.0.1]\n  other.test: ['::1', '0:0:0:0:0:0:0:1']\n",
            "dns.bootstrap-hosts addresses must be unique within each host",
        ),
    ] {
        assert_eq!(expect_dns(body, "INVALID_DNS_CONFIG").message, message, "{body}");
    }
    for body in [
        "bootstrap-hosts:\n  1: 192.0.2.1\n",
        "bootstrap-hosts:\n  resolver.example.test: [192.0.2.1, 1]\n",
        "bootstrap-hosts:\n  resolver.example.test: bad_ip_sentinel_value\n",
    ] {
        let error = expect_dns(body, "INVALID_DNS_CONFIG");
        let dump = format!("{} {} {:?}", error.code, error.message, error);
        assert!(!dump.contains("bad_ip_sentinel_value"), "{dump}");
    }
    let mut too_many = String::from("enable: false\nbootstrap-hosts:\n");
    for index in 0..=MAX_DNS_BOOTSTRAP_HOSTS {
        too_many.push_str(&format!("  host{index}.test: 192.0.2.1\n"));
    }
    assert_eq!(
        expect_dns(&too_many, "INVALID_DNS_CONFIG").message,
        "dns.bootstrap-hosts accepts at most 32 entries"
    );
    assert_eq!(
        expect_dns(
            "enable: false\nnameserver:\n  - udp://127.0.0.1:53\nbootstrap_hosts: {}\n",
            "UNSUPPORTED_DNS_FIELD"
        )
        .code,
        "UNSUPPORTED_DNS_FIELD"
    );
}
