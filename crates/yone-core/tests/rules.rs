use yone_core::*;

const SAMPLE: &str = r#"
mixed-port: 0
mode: rule
allow-lan: false
log-level: info
proxies:
  - { name: "Tokyo 01", type: ss, server: secret.example, port: 443, cipher: aes-128-gcm, password: super-secret }
proxy-groups:
  - { name: Auto, type: url-test, proxies: ["Tokyo 01"], url: "http://www.gstatic.com/generate_204" }
rules:
  - DOMAIN,Exact.Example.COM,DIRECT
  - DOMAIN-SUFFIX,example.org,DIRECT
  - DOMAIN-KEYWORD,telemetry,REJECT
  - IP-CIDR,10.0.0.0/8,DIRECT,no-resolve
  - IP-CIDR6,fc00::/7,DIRECT,no-resolve
  - DOMAIN,proxy.example,Tokyo 01
  - DOMAIN,group.example,Auto
  - MATCH,REJECT
dns: { enable: true }
tun: { enable: false }
unknown-tuning: 42
"#;

#[test]
fn parses_subset_and_summarizes_without_leaking_credentials() {
    let cfg = parse_config(SAMPLE).unwrap();
    assert_eq!(cfg.mode(), Mode::Rule);
    assert_eq!(cfg.mixed_port(), 0);
    let summary = cfg.summary();
    assert_eq!(summary.rule_count, 8);
    assert_eq!(summary.declared_outbounds.len(), 2);
    assert_eq!(
        summary.ignored_sections,
        vec!["dns", "tun", "unknown-tuning"]
    );
    assert!(summary
        .warnings
        .iter()
        .any(|w| w.contains("1 proxy definition")));
    assert!(summary.warnings.iter().any(|w| w.contains("1 proxy group")));
    let encoded = serde_json::to_string(&summary).unwrap();
    for secret in ["super-secret", "secret.example", "aes-128-gcm", "gstatic"] {
        assert!(!encoded.contains(secret), "summary leaked {secret}");
    }
}

#[test]
fn domain_rules_are_exact_suffix_keyword_and_boundary_aware() {
    let cfg = parse_config(SAMPLE).unwrap();
    let hit = cfg.decide("exact.example.com", 443).unwrap();
    assert_eq!(
        (hit.action.clone(), hit.rule_index),
        (Action::Direct, Some(1))
    );
    assert_eq!(hit.host, "exact.example.com");
    assert_eq!(cfg.decide("a.example.org", 80).unwrap().rule_index, Some(2));
    assert_eq!(cfg.decide("example.org.", 80).unwrap().rule_index, Some(2));
    // The suffix boundary prevents evil-example.org from matching example.org.
    assert_eq!(cfg.decide("evil-example.org", 80).unwrap().target, "REJECT");
    assert_eq!(
        cfg.decide("metrics.telemetry.example", 443).unwrap().action,
        Action::Reject
    );
    // DOMAIN is exact, not a suffix match. Host case is normalized, then the terminal rule applies.
    assert_eq!(
        cfg.decide("EXACT.EXAMPLE.COM", 443).unwrap().rule_index,
        Some(1)
    );
    assert_eq!(
        cfg.decide("sub.EXACT.EXAMPLE.COM", 443).unwrap().rule_index,
        Some(8)
    );
}

#[test]
fn ip_cidrs_match_only_literals_and_never_resolve_domains() {
    let cfg = parse_config(SAMPLE).unwrap();
    assert_eq!(cfg.decide("10.42.7.9", 80).unwrap().rule_index, Some(4));
    assert_eq!(cfg.decide("11.42.7.9", 80).unwrap().action, Action::Reject);
    assert_eq!(cfg.decide("[fd12::1]", 80).unwrap().rule_index, Some(5));
    // A domain that might resolve to 10.x is not resolved and reaches MATCH.
    assert_eq!(
        cfg.decide("internal.example", 80).unwrap().rule_index,
        Some(8)
    );
}

#[test]
fn named_targets_are_classified_but_never_turned_into_direct() {
    let cfg = parse_config(SAMPLE).unwrap();
    let proxy = cfg.decide("proxy.example", 443).unwrap();
    assert_eq!(proxy.action, Action::UnsupportedTarget);
    assert_eq!(proxy.target, "Tokyo 01");
    assert_eq!(proxy.rule_index, Some(6));
    let group = cfg.decide("group.example", 443).unwrap();
    assert_eq!(group.action, Action::UnsupportedTarget);
    assert_eq!(group.target, "Auto");
}

#[test]
fn direct_mode_is_explicit_and_bypasses_rules() {
    let cfg = parse_config("mode: direct\nmixed-port: 0\n").unwrap();
    let d = cfg.decide("anything.example", 80).unwrap();
    assert_eq!(d.action, Action::Direct);
    assert_eq!(d.rule, "mode:direct");
    assert_eq!(d.rule_index, None);
}

#[test]
fn validates_ports_and_loopback_only_defaults() {
    let cfg = parse_config("mode: direct\n").unwrap();
    assert_eq!(cfg.mixed_port(), 7890);
    assert_eq!(
        cfg.bind_address(),
        "127.0.0.1".parse::<std::net::IpAddr>().unwrap()
    );
    assert!(parse_config("mode: direct\nmixed-port: 65536\n").is_err());
    assert!(parse_config("mode: direct\nmixed-port: -1\n").is_err());
    assert!(parse_config("mode: direct\nmixed-port: \"7890\"\n").is_err());
    assert_eq!(
        parse_config("mode: direct\nallow-lan: true\n")
            .unwrap_err()
            .code,
        "UNSUPPORTED_FIELD"
    );
    assert_eq!(
        parse_config("mode: direct\nbind-address: 0.0.0.0\n")
            .unwrap_err()
            .code,
        "NON_LOOPBACK_BIND"
    );
    assert_eq!(
        parse_config("mode: direct\nbind-address: 192.168.1.3\n")
            .unwrap_err()
            .code,
        "NON_LOOPBACK_BIND"
    );
}

#[test]
fn unsupported_semantics_are_refused_not_silently_ignored() {
    for (yaml, code) in [
        (
            "mode: global\nrules:\n  - MATCH,DIRECT\n",
            "UNSUPPORTED_MODE",
        ),
        (
            "mode: rule\nrules:\n  - GEOIP,CN,DIRECT\n  - MATCH,DIRECT\n",
            "UNSUPPORTED_RULE",
        ),
        (
            "mode: rule\nrules:\n  - RULE-SET,ads,REJECT\n  - MATCH,DIRECT\n",
            "UNSUPPORTED_RULE",
        ),
        (
            "mode: rule\nrules:\n  - IP-CIDR,10.0.0.0/8,DIRECT\n  - MATCH,REJECT\n",
            "UNSUPPORTED_RULE_OPTION",
        ),
        (
            "mode: rule\nrules:\n  - DOMAIN,a.example,UNKNOWN\n  - MATCH,DIRECT\n",
            "UNKNOWN_TARGET",
        ),
        (
            "mode: rule\nrules:\n  - MATCH,DIRECT\n  - DOMAIN,a.example,DIRECT\n",
            "INVALID_RULE",
        ),
    ] {
        assert_eq!(parse_config(yaml).unwrap_err().code, code, "{yaml}");
    }
}

#[test]
fn rule_mode_requires_a_terminal_match() {
    assert_eq!(
        parse_config("mode: rule\n").unwrap_err().code,
        "MISSING_MATCH"
    );
    let err = parse_config("rules:\n  - DOMAIN,a.example,DIRECT\n").unwrap_err();
    assert_eq!(err.code, "MISSING_MATCH");
    let err = parse_config(
        "rules:\n  - IP-CIDR,10.0.0.0/8,DIRECT,no-resolve\n  - BOGUS,x,DIRECT\n  - MATCH,DIRECT\n",
    )
    .unwrap_err();
    assert_eq!(
        (err.code.as_str(), err.rule_index),
        ("UNSUPPORTED_RULE", Some(2))
    );
}

#[test]
fn rejects_malformed_configs_and_duplicate_names() {
    for source in [
        "",
        "[]",
        "[]",
        "rules: not-a-list",
        "proxies: [42]",
        "mode: rule\nrules: [42]",
    ] {
        assert!(parse_config(source).is_err(), "{source}");
    }
    let dup =
        "proxies:\n  - {name: A, type: ss}\n  - {name: A, type: vmess}\nrules:\n  - MATCH,DIRECT\n";
    assert_eq!(parse_config(dup).unwrap_err().code, "DUPLICATE_OUTBOUND");
    let reserved = "proxies:\n  - {name: direct, type: ss}\nrules:\n  - MATCH,DIRECT\n";
    assert_eq!(
        parse_config(reserved).unwrap_err().code,
        "RESERVED_OUTBOUND_NAME"
    );
    let too_big = format!("mode: direct\n#{}", "x".repeat(MAX_CONFIG_BYTES));
    assert_eq!(parse_config(&too_big).unwrap_err().code, "CONFIG_TOO_LARGE");
}

#[test]
fn host_and_cidr_edge_cases() {
    let cfg = parse_config(SAMPLE).unwrap();
    for host in ["", "bad host", "a..b", "https://example.com", "[not-v6]"] {
        assert_eq!(
            cfg.decide(host, 80).unwrap_err().code,
            "INVALID_HOST",
            "{host}"
        );
    }
    assert_eq!(
        cfg.decide("example.com", 0).unwrap_err().code,
        "INVALID_PORT"
    );
    let cidr = parse_config("rules:\n  - IP-CIDR,10.1.2.3/8,DIRECT,no-resolve\n  - IP-CIDR,0.0.0.0/0,REJECT,no-resolve\n  - MATCH,REJECT\n").unwrap();
    assert_eq!(
        cidr.decide("10.255.255.255", 80).unwrap().rule_index,
        Some(1)
    );
    assert_eq!(cidr.decide("192.0.2.1", 80).unwrap().rule_index, Some(2));
    assert_eq!(cidr.rules()[0].value().as_deref(), Some("10.0.0.0/8"));
    assert!(
        parse_config("rules:\n  - IP-CIDR6,10.0.0.0/8,DIRECT,no-resolve\n  - MATCH,DIRECT\n")
            .is_err()
    );
}
