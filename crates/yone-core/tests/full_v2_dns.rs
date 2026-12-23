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
    assert!(absent.dns().fallback_filter.geoip);
    assert_eq!(absent.dns().fallback_filter.geoip_code, "CN");
    let null = parse_extra("dns: null\n").unwrap();
    assert_eq!(null.dns(), &DnsConfig::default());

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
