use std::net::{IpAddr, Ipv4Addr};
use yone_core::{
    migrate_named_tcp_v1, GroupKind, Mode, ProfileAction, ProtocolProfile, RuleCondition,
    SecretString, TlsOptions,
};

const FLAT: &str = r#"mode: rule
mixed-port: 0
bind-address: 127.0.0.1
log-level: info
s5-outbound: named-tcp-v1
s5-select: manual-select-v1
proxies:
  - name: alpha-http
    type: http
    server: 127.0.0.1
    port: 43123
    username: alpha-user
    password: alpha-secret-value
  - name: beta-socks
    type: socks5
    server: proxy.example.invalid
    port: 43124
    username: beta-user
    password: beta-secret-value
  - name: gamma-open
    type: socks5
    server: 127.0.0.2
    port: 43125
proxy-groups:
  - name: primary-select
    type: select
    proxies:
      - gamma-open
      - alpha-http
    select: alpha-http
  - name: secondary-select
    type: select
    proxies:
      - beta-socks
      - gamma-open
    select: beta-socks
  - name: default-select
    type: select
    proxies:
      - gamma-open
      - alpha-http
    select: gamma-open
rules:
  - DOMAIN,alpha.invalid,alpha-http
  - DOMAIN-SUFFIX,example.invalid,primary-select
  - DOMAIN-KEYWORD,video-key_1,beta-socks
  - IP-CIDR,10.0.0.5/8,gamma-open,no-resolve
  - IP-CIDR6,2001:db8::1/32,DIRECT,no-resolve
  - MATCH,REJECT
"#;

#[test]
fn migrates_flat_groups_and_preserves_typed_semantics() {
    let migration = migrate_named_tcp_v1(FLAT).expect("valid legacy config");
    assert_eq!(migration.selections().len(), 3);
    assert_eq!(
        migration
            .selections()
            .get("primary-select")
            .map(String::as_str),
        Some("alpha-http")
    );
    assert_eq!(
        migration
            .selections()
            .get("secondary-select")
            .map(String::as_str),
        Some("beta-socks")
    );
    assert_eq!(
        migration
            .selections()
            .get("default-select")
            .map(String::as_str),
        Some("gamma-open")
    );

    let debug = format!("{migration:#?}");
    assert!(debug.contains("<redacted>"));
    assert!(debug.contains("selection_count: 3"));
    for marker in [
        "alpha-user",
        "alpha-secret-value",
        "beta-user",
        "beta-secret-value",
        "43123",
        "43124",
        "alpha-http",
        "proxy.example.invalid",
        "mixed-port",
    ] {
        assert!(!debug.contains(marker), "migration Debug leaked {marker}");
    }

    let config = migration.config();
    assert_eq!(config.mode(), Mode::Rule);
    assert_eq!(config.mixed_port(), 0);
    assert_eq!(config.bind_address(), IpAddr::V4(Ipv4Addr::LOCALHOST));
    assert_eq!(config.log_level(), "info");
    assert!(config.is_full_v2());
    let profile = config.profile().expect("full-v2 profile");
    assert!(!profile.ipv6());
    assert!(!profile.allow_lan());
    assert!(!profile.dns().enable);
    assert_eq!(profile.mixed_port(), 0);
    assert_eq!(profile.bind_address(), IpAddr::V4(Ipv4Addr::LOCALHOST));
    assert_eq!(profile.log_level(), "info");
    assert_eq!(profile.proxy_nodes().len(), 3);
    assert_eq!(profile.proxy_groups().len(), 3);
    assert_eq!(profile.profile_rules().len(), 6);
    assert_eq!(config.proxy_nodes(), profile.proxy_nodes());

    let expected_nodes = [
        ("alpha-http", "http", "127.0.0.1", 43123),
        ("beta-socks", "socks5", "proxy.example.invalid", 43124),
        ("gamma-open", "socks5", "127.0.0.2", 43125),
    ];
    for (node, (name, kind, server, port)) in profile.proxy_nodes().iter().zip(expected_nodes) {
        assert_eq!(
            (node.name(), node.kind(), node.server(), node.port()),
            (name, kind, server, port)
        );
        assert!(node.is_executable());
        let tls: Option<&TlsOptions> = match node.protocol() {
            ProtocolProfile::Http(options) => {
                assert!(
                    !options.tls.enabled
                        && options.tls.sni.is_none()
                        && options.tls.alpn.is_empty()
                );
                if name == "alpha-http" {
                    assert_eq!(
                        options.username.as_ref().map(SecretString::expose_secret),
                        Some("alpha-user")
                    );
                    assert_eq!(
                        options.password.as_ref().map(SecretString::expose_secret),
                        Some("alpha-secret-value")
                    );
                } else {
                    assert!(options.username.is_none() && options.password.is_none());
                }
                Some(&options.tls)
            }
            ProtocolProfile::Socks5(options) => {
                assert!(
                    !options.tls.enabled
                        && options.tls.sni.is_none()
                        && options.tls.alpn.is_empty()
                );
                if name == "beta-socks" {
                    assert_eq!(
                        options.username.as_ref().map(SecretString::expose_secret),
                        Some("beta-user")
                    );
                    assert_eq!(
                        options.password.as_ref().map(SecretString::expose_secret),
                        Some("beta-secret-value")
                    );
                } else {
                    assert!(options.username.is_none() && options.password.is_none());
                }
                Some(&options.tls)
            }
            _ => None,
        };
        assert!(tls.is_some(), "migrated legacy nodes stay plaintext");
    }

    let group = config.proxy_group("primary-select").expect("primary group");
    assert_eq!(group.kind(), GroupKind::Select);
    assert_eq!(group.proxies(), ["gamma-open", "alpha-http"]);
    assert!(group.health().is_none() && group.include().is_empty() && group.exclude().is_empty());
    assert!(!group.has_filter() && !group.has_exclude_filter());

    let rules = profile.profile_rules();
    assert_eq!(
        (rules[0].index(), rules[0].action(), rules[0].target()),
        (1, ProfileAction::NamedProxy, "alpha-http")
    );
    assert_eq!(
        rules[0].condition(),
        &RuleCondition::Domain("alpha.invalid".into())
    );
    assert_eq!(
        (rules[1].index(), rules[1].action(), rules[1].target()),
        (2, ProfileAction::NamedProxy, "primary-select")
    );
    assert_eq!(
        rules[1].condition(),
        &RuleCondition::DomainSuffix("example.invalid".into())
    );
    assert_eq!(
        (rules[2].action(), rules[2].target()),
        (ProfileAction::NamedProxy, "beta-socks")
    );
    assert_eq!(
        rules[2].condition(),
        &RuleCondition::DomainKeyword("video-key_1".into())
    );
    assert_eq!(
        (rules[3].action(), rules[3].target()),
        (ProfileAction::NamedProxy, "gamma-open")
    );
    match rules[3].condition() {
        RuleCondition::IpCidr {
            network,
            no_resolve,
        } => {
            assert_eq!(network.network().to_string(), "10.0.0.0");
            assert_eq!(network.prefix(), 8);
            assert!(*no_resolve);
        }
        other => panic!("unexpected condition {other:?}"),
    }
    assert_eq!(
        (rules[4].action(), rules[4].target()),
        (ProfileAction::Direct, "DIRECT")
    );
    match rules[4].condition() {
        RuleCondition::IpCidr6 {
            network,
            no_resolve,
        } => {
            assert_eq!(network.network().to_string(), "2001:db8::");
            assert_eq!(network.prefix(), 32);
            assert!(*no_resolve);
        }
        other => panic!("unexpected condition {other:?}"),
    }
    assert_eq!(
        (rules[5].action(), rules[5].target()),
        (ProfileAction::Reject, "REJECT")
    );
    assert_eq!(rules[5].condition(), &RuleCondition::Match);

    let (config, selections) = migration.into_parts();
    assert!(!format!("{config:?}").contains("alpha-secret-value"));
    assert_eq!(selections.len(), 3);
}

fn rejected(source: &str, code: &str, markers: &[&str]) {
    let error = match migrate_named_tcp_v1(source) {
        Ok(_) => panic!("expected rejection {code}"),
        Err(error) => error,
    };
    assert_eq!(error.code, code);
    let rendered = format!("{error:?} {error}");
    for marker in markers {
        assert!(
            !rendered.contains(marker),
            "error leaked {marker}: {rendered}"
        );
    }
}

#[test]
fn rejects_profiles_and_unrepresentable_subsets_stably() {
    rejected(
        "mode: rule\nproxies: []\nrules:\n  - MATCH,DIRECT\n",
        "LEGACY_PROFILE_REQUIRED",
        &["MATCH"],
    );
    rejected(
        "yone-profile: full-v2\nmode: rule\nrules:\n  - MATCH,DIRECT\n",
        "LEGACY_PROFILE_REQUIRED",
        &["yone-profile: full-v2", "MATCH,DIRECT"],
    );
    rejected(
        "mode: direct\nmixed-port: 0\nbind-address: 127.0.0.1\ns5-outbound: named-tcp-v1\n",
        "LEGACY_DIRECT_MODE_UNSUPPORTED",
        &[],
    );
    let ipv6 = format!("{FLAT}ipv6: true\n");
    rejected(
        &ipv6,
        "LEGACY_IPV6_UNSUPPORTED",
        &["alpha-secret-value", "alpha-user", "43123"],
    );
    let nested = r#"mode: rule
mixed-port: 0
s5-outbound: named-tcp-v1
s5-select: manual-select-v1
proxies:
  - name: leaf
    type: http
    server: 127.0.0.1
    port: 43123
proxy-groups:
  - name: primary
    type: select
    proxies: [leaf, nested]
    select: leaf
  - name: nested
    type: select
    proxies: [leaf]
    select: leaf
rules:
  - MATCH,primary
"#;
    rejected(
        nested,
        "LEGACY_NESTED_GROUP_UNSUPPORTED",
        &["43123", "leaf"],
    );
    let keyword = FLAT.replace(
        "DOMAIN-KEYWORD,video-key_1,beta-socks",
        "DOMAIN-KEYWORD,video+key_1,DIRECT",
    );
    rejected(
        &keyword,
        "LEGACY_RULE_NOT_REPRESENTABLE",
        &["video+key_1", "alpha-secret-value", "beta-user"],
    );
}

#[test]
fn rejects_invalid_legacy_without_echoing_secret_or_source() {
    let invalid_port = FLAT.replace("port: 43124", "port: 99999");
    rejected(
        &invalid_port,
        "INVALID_PORT",
        &[
            "alpha-secret-value",
            "beta-secret-value",
            "alpha-user",
            "43123",
            "43124",
            "99999",
            "proxy.example.invalid",
        ],
    );
    let malformed = "mode: rule\ns5-outbound: named-tcp-v1\nproxies:\n  - name: alpha\n    password: [top-secret-unterminated\n";
    rejected(
        malformed,
        "CONFIG_YAML_INVALID",
        &["top-secret", "password", "alpha"],
    );
    let empty_credentials = FLAT.replace("password: alpha-secret-value", "password: \"\"");
    rejected(
        &empty_credentials,
        "INVALID_NAMED_CREDENTIALS",
        &["alpha-user", "beta-secret-value", "43123"],
    );
}
