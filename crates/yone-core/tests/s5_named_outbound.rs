//! Focused core tests for the explicit `s5-outbound: named-tcp-v1` candidate.
//!
//! All credentials, hosts and ports here are synthetic test data. No test
//! performs I/O, DNS resolution or network access; this crate is pure.

use serde_json::{json, Value};
use yone_core::{
    parse_config, Action, Config, ConfigError, OutboundCredentials, OutboundEndpoint,
    OutboundProtocol, RoutePlan, MAX_NAMED_OUTBOUNDS, NAMED_TCP_V1_PROFILE,
};

fn yaml(value: Value) -> String {
    serde_yaml::to_string(&value).expect("serialize YAML test case")
}

fn enabled_root(proxies: Value, rules: Value) -> Value {
    json!({
        "mode": "rule",
        "mixed-port": 0,
        "s5-outbound": NAMED_TCP_V1_PROFILE,
        "proxies": proxies,
        "rules": rules,
    })
}

fn with_field(mut root: Value, key: &str, value: Value) -> Value {
    root.as_object_mut()
        .expect("test root is a mapping")
        .insert(key.to_owned(), value);
    root
}

fn node(name: &str, kind: &str, server: &str, port: u16) -> Value {
    json!({"name": name, "type": kind, "server": server, "port": port})
}

fn auth_node(
    name: &str,
    kind: &str,
    server: &str,
    port: u16,
    username: &str,
    password: &str,
) -> Value {
    json!({
        "name": name,
        "type": kind,
        "server": server,
        "port": port,
        "username": username,
        "password": password,
    })
}

fn parse_ok(source: &str) -> Config {
    parse_config(source).unwrap_or_else(|err| panic!("unexpected ConfigError: {err:?}"))
}

fn expect_err(source: &str, code: &str, context: &str) -> ConfigError {
    match parse_config(source) {
        Ok(config) => panic!(
            "{context}: expected {code}, but parsing succeeded with summary {:?}",
            config.summary()
        ),
        Err(err) => {
            assert_eq!(err.code, code, "{context}: {err:?}");
            err
        }
    }
}

fn rendered_error(err: &ConfigError) -> String {
    format!(
        "{err:?}|{err}|{}",
        serde_json::to_string(err).expect("ConfigError serializes")
    )
}

fn assert_no_sentinels(context: &str, rendered: &str, secrets: &[&str]) {
    for secret in secrets {
        assert!(!secret.is_empty(), "{context}: empty sentinel");
        assert!(
            !rendered.contains(secret),
            "{context}: leaked synthetic secret {secret:?} in {rendered}"
        );
    }
}

fn named_endpoint(plan: RoutePlan) -> OutboundEndpoint {
    match plan {
        RoutePlan::NamedProxy(endpoint) => endpoint,
        other => panic!("expected NamedProxy plan, got {other:?}"),
    }
}

fn creds(endpoint: &OutboundEndpoint) -> (&str, &str) {
    let credentials = endpoint
        .credentials()
        .expect("expected configured credentials");
    (credentials.username(), credentials.password())
}

// ---------------------------------------------------------------------------
// Legacy compatibility
// ---------------------------------------------------------------------------

const LEGACY_BODY: &str = concat!(
    "mode: rule\n",
    "mixed-port: 0\n",
    "proxies:\n",
    "  - name: legacy-http\n",
    "    type: http\n",
    "    server: 127.0.0.1\n",
    "    port: 18080\n",
    "    username: legacy-user\n",
    "    password: legacy-password\n",
    "  - name: loosely-shaped\n",
    "    type: UnsupportedTransport\n",
    "    password: legacy-loose-secret\n",
    "proxy-groups:\n",
    "  - name: legacy-group\n",
    "    type: select\n",
    "custom-tuning:\n",
    "  note: legacy-section\n",
    "rules:\n",
    "  - DOMAIN,blocked.invalid,REJECT\n",
    "  - DOMAIN,proxy.invalid,legacy-http\n",
    "  - DOMAIN,group.invalid,legacy-group\n",
    "  - DOMAIN,direct.invalid,DIRECT\n",
    "  - MATCH,loosely-shaped\n",
);

#[test]
fn legacy_configs_keep_declaration_semantics_and_absent_equals_null() {
    let absent = parse_ok(LEGACY_BODY);
    let explicit_null = parse_ok(&format!("s5-outbound: null\n{LEGACY_BODY}"));
    let tilde_null = parse_ok(&format!("s5-outbound: ~\n{LEGACY_BODY}"));
    let empty_null = parse_ok(&format!("s5-outbound:\n{LEGACY_BODY}"));
    assert_eq!(absent, explicit_null);
    assert_eq!(absent, tilde_null);
    assert_eq!(absent, empty_null);
    assert_eq!(format!("{absent:?}"), format!("{explicit_null:?}"));
    assert_eq!(absent.summary(), explicit_null.summary());

    let summary = absent.summary();
    assert_eq!(summary.declared_outbounds.len(), 3);
    assert_eq!(
        (
            summary.declared_outbounds[0].name.as_str(),
            summary.declared_outbounds[0].kind.as_str(),
            summary.declared_outbounds[0].group
        ),
        ("legacy-http", "http", false)
    );
    assert_eq!(
        (
            summary.declared_outbounds[1].name.as_str(),
            summary.declared_outbounds[1].kind.as_str(),
            summary.declared_outbounds[1].group
        ),
        ("loosely-shaped", "unsupportedtransport", false)
    );
    assert_eq!(
        (
            summary.declared_outbounds[2].name.as_str(),
            summary.declared_outbounds[2].kind.as_str(),
            summary.declared_outbounds[2].group
        ),
        ("legacy-group", "select", true)
    );
    assert_eq!(summary.ignored_sections, vec!["custom-tuning".to_owned()]);
    assert_eq!(
        summary.warnings,
        vec![
            "section 'custom-tuning' is not consumed by Yone v0.1".to_owned(),
            "2 proxy definitions parsed as declarations only; selecting one returns UNSUPPORTED_TARGET".to_owned(),
            "1 proxy group parsed as declarations only; selecting one returns UNSUPPORTED_TARGET".to_owned(),
        ]
    );
    for action in summary.rules.iter().map(|rule| &rule.action) {
        assert_ne!(*action, Action::NamedProxy);
    }

    let cases = [
        (
            "blocked.invalid",
            443,
            Action::Reject,
            "REJECT",
            "DOMAIN,blocked.invalid,REJECT",
            Some(1),
        ),
        (
            "proxy.invalid",
            443,
            Action::UnsupportedTarget,
            "legacy-http",
            "DOMAIN,proxy.invalid,legacy-http",
            Some(2),
        ),
        (
            "group.invalid",
            443,
            Action::UnsupportedTarget,
            "legacy-group",
            "DOMAIN,group.invalid,legacy-group",
            Some(3),
        ),
        (
            "direct.invalid",
            443,
            Action::Direct,
            "DIRECT",
            "DOMAIN,direct.invalid,DIRECT",
            Some(4),
        ),
        (
            "other.invalid",
            8443,
            Action::UnsupportedTarget,
            "loosely-shaped",
            "MATCH,loosely-shaped",
            Some(5),
        ),
    ];
    for (host, port, action, target, rule, index) in &cases {
        let decision = absent.decide(host, *port).expect("legacy decision");
        assert_eq!(decision.action, *action, "{host}");
        assert_eq!(decision.target, *target, "{host}");
        assert_eq!(decision.rule, *rule, "{host}");
        assert_eq!(decision.rule_index, *index, "{host}");
        assert_eq!(decision.host, *host);
        assert_eq!(decision.port, *port);
        let rendered = format!(
            "{decision:?} {}",
            serde_json::to_string(&decision).expect("decision serializes")
        );
        assert_no_sentinels(
            host,
            &rendered,
            &["legacy-user", "legacy-password", "legacy-loose-secret"],
        );
        assert_no_sentinels(
            host,
            &format!(
                "{absent:?} {:?} {}",
                summary,
                serde_json::to_string(&summary).expect("summary serializes")
            ),
            &["legacy-user", "legacy-password", "legacy-loose-secret"],
        );
        let expected_plan = match action {
            Action::Direct => Ok(RoutePlan::Direct),
            Action::Reject => Ok(RoutePlan::Reject),
            Action::UnsupportedTarget => Err("UNSUPPORTED_TARGET"),
            Action::NamedProxy => unreachable!("legacy never produces NamedProxy"),
        };
        match expected_plan {
            Ok(plan) => {
                assert_eq!(absent.resolve_plan(&decision), Ok(plan.clone()));
                assert_eq!(absent.route_plan(host, *port), Ok(plan));
            }
            Err(code) => {
                let plan_err = absent
                    .resolve_plan(&decision)
                    .expect_err("legacy named has no plan");
                assert_eq!(plan_err.code, code);
                let route_err = absent
                    .route_plan(host, *port)
                    .expect_err("legacy route unavailable");
                assert_eq!(route_err.code, code);
            }
        }
    }

    let err = expect_err(
        "mode: rule\nrules:\n  - DOMAIN,missing.invalid,missing-node\n  - MATCH,DIRECT\n",
        "UNKNOWN_TARGET",
        "legacy unknown target",
    );
    assert_eq!(err.rule_index, Some(1));
    assert_eq!(
        err.message,
        "target is neither DIRECT, REJECT, nor a declared proxy/group"
    );
}

// ---------------------------------------------------------------------------
// Enabled selection and execution plan
// ---------------------------------------------------------------------------

fn sample_enabled() -> Config {
    parse_ok(&yaml(enabled_root(
        json!([
            auth_node(
                "first-http",
                "http",
                "Proxy.Example.TEST",
                18080,
                "SyntheticUser",
                " Synthetic Pass "
            ),
            node("second-socks", "socks5", "127.0.0.1", 11080),
            node("third-v6", "socks5", "2001:0DB8:0:0::1", 11081),
        ]),
        json!([
            "DOMAIN-SUFFIX,alpha.invalid,second-socks",
            "IP-CIDR,127.0.0.0/8,first-http,no-resolve",
            "DOMAIN,beta.invalid,first-http",
            "DOMAIN,refused.invalid,REJECT",
            "DOMAIN,direct.invalid,DIRECT",
            "MATCH,third-v6",
        ]),
    )))
}

#[test]
fn enabled_profile_selects_named_outbounds_and_keeps_decision_free_of_upstream_data() {
    let config = sample_enabled();
    let summary = config.summary();
    assert_eq!(summary.mode, "rule");
    assert_eq!(summary.mixed_port, 0);
    assert_eq!(summary.bind_address, "127.0.0.1");
    assert_eq!(summary.rule_count, 6);
    assert!(summary.ignored_sections.is_empty());
    assert!(summary.warnings.is_empty());
    assert_eq!(summary.declared_outbounds.len(), 3);
    let declared: Vec<_> = summary
        .declared_outbounds
        .iter()
        .map(|d| (d.name.as_str(), d.kind.as_str(), d.group))
        .collect();
    assert_eq!(
        declared,
        vec![
            ("first-http", "http", false),
            ("second-socks", "socks5", false),
            ("third-v6", "socks5", false),
        ]
    );
    assert_eq!(summary.rules[0].action, Action::NamedProxy);
    let summary_json = serde_json::to_value(&summary).expect("summary serializes");
    let mut keys: Vec<&str> = summary_json
        .as_object()
        .expect("summary object")
        .keys()
        .map(String::as_str)
        .collect();
    keys.sort_unstable();
    assert_eq!(
        keys,
        vec![
            "bind_address",
            "declared_outbounds",
            "ignored_sections",
            "log_level",
            "mixed_port",
            "mode",
            "rule_count",
            "rules",
            "warnings",
        ]
    );
    let summary_text = format!(
        "{summary:?} {}",
        serde_json::to_string(&summary).expect("summary serializes")
    );
    assert_no_sentinels(
        "summary",
        &summary_text,
        &["SyntheticUser", " Synthetic Pass "],
    );
    let config_debug = format!("{config:?}");
    assert_no_sentinels(
        "Config Debug",
        &config_debug,
        &["SyntheticUser", " Synthetic Pass "],
    );
    assert!(config_debug.contains("<redacted>"));
    assert!(config_debug.contains("named_outbounds"));

    let decision = config.decide("alpha.invalid", 443).expect("alpha decision");
    assert_eq!(decision.action, Action::NamedProxy);
    assert_eq!(decision.target, "second-socks");
    assert_eq!(decision.rule, "DOMAIN-SUFFIX,alpha.invalid,second-socks");
    assert_eq!(decision.rule_index, Some(1));
    assert_eq!(decision.host, "alpha.invalid");
    assert_eq!(decision.port, 443);
    let decision_json = serde_json::to_value(&decision).expect("decision serializes");
    assert_eq!(decision_json["action"], "NAMED_PROXY");
    assert_eq!(decision_json["target"], "second-socks");
    let mut decision_keys: Vec<&str> = decision_json
        .as_object()
        .expect("decision object")
        .keys()
        .map(String::as_str)
        .collect();
    decision_keys.sort_unstable();
    assert_eq!(
        decision_keys,
        vec!["action", "host", "port", "rule", "rule_index", "target"]
    );
    let decision_text = format!(
        "{decision:?} {}",
        serde_json::to_string(&decision).expect("decision serializes")
    );
    for forbidden in [
        "127.0.0.1",
        "11080",
        "SyntheticUser",
        " Synthetic Pass ",
        "OutboundEndpoint",
        "credentials",
        "upstream",
    ] {
        assert!(
            !decision_text.contains(forbidden),
            "decision exposed upstream data {forbidden:?}: {decision_text}"
        );
    }

    let plan = config.resolve_plan(&decision).expect("named plan");
    let endpoint = named_endpoint(plan.clone());
    assert_eq!(endpoint.name(), "second-socks");
    assert_eq!(endpoint.protocol(), OutboundProtocol::Socks5);
    assert_eq!(endpoint.host(), "127.0.0.1");
    assert_eq!(endpoint.port(), 11080);
    assert!(endpoint.credentials().is_none());
    assert_eq!(config.route_plan("alpha.invalid", 443), Ok(plan.clone()));
    let plan_text = format!("{plan:?}");
    assert!(plan_text.contains("NamedProxy"));
    assert!(plan_text.contains("Socks5"));
    assert!(!plan_text.contains("18080"));
    assert!(!plan_text.contains("11081"));

    // Normalized destination still resolves the same named route.
    let normalized = config
        .decide("  ALPHA.INVALID. ", 80)
        .expect("normalized alpha decision");
    assert_eq!(normalized.action, Action::NamedProxy);
    assert_eq!(normalized.target, "second-socks");
    assert_eq!(normalized.host, "alpha.invalid");
    assert_eq!(normalized.port, 80);
}

#[test]
fn enabled_http_and_socks5_plans_carry_canonical_endpoints_and_exact_credentials() {
    let config = sample_enabled();
    let beta = config.decide("beta.invalid", 8443).expect("beta decision");
    assert_eq!(beta.action, Action::NamedProxy);
    assert_eq!(beta.target, "first-http");
    assert_eq!(beta.rule, "DOMAIN,beta.invalid,first-http");
    assert_eq!(beta.rule_index, Some(3));
    assert_eq!(beta.port, 8443);
    let plan = config.resolve_plan(&beta).expect("http plan");
    let plan_debug = format!("{plan:?}");
    assert_no_sentinels(
        "RoutePlan Debug",
        &plan_debug,
        &["SyntheticUser", " Synthetic Pass "],
    );
    assert!(plan_debug.contains("<redacted>"));
    let http = named_endpoint(plan.clone());
    assert_eq!(http.name(), "first-http");
    assert_eq!(http.protocol(), OutboundProtocol::HttpConnect);
    assert_eq!(
        http.host(),
        "proxy.example.test",
        "DNS hostname is canonical lowercase"
    );
    assert_eq!(http.port(), 18080);
    assert_eq!(creds(&http), ("SyntheticUser", " Synthetic Pass "));
    let credentials: &OutboundCredentials = http.credentials().expect("credentials present");
    assert_eq!(credentials.username(), "SyntheticUser");
    assert_eq!(credentials.password(), " Synthetic Pass ");
    let credentials_debug = format!("{credentials:?} {credentials:?}");
    assert_eq!(
        format!("{credentials:?}"),
        "OutboundCredentials(<redacted>)"
    );
    assert_no_sentinels(
        "OutboundCredentials Debug",
        &credentials_debug,
        &["SyntheticUser", " Synthetic Pass "],
    );
    let endpoint_debug = format!("{http:?}");
    assert_no_sentinels(
        "OutboundEndpoint Debug",
        &endpoint_debug,
        &["SyntheticUser", " Synthetic Pass "],
    );
    assert!(endpoint_debug.contains("<redacted>"));
    assert_eq!(config.route_plan("beta.invalid", 8443), Ok(plan));

    let ip_decision = config.decide("127.0.0.9", 80).expect("CIDR decision");
    assert_eq!(ip_decision.action, Action::NamedProxy);
    assert_eq!(ip_decision.target, "first-http");
    // Rule text keeps the legacy formatter, which does not append no-resolve.
    assert_eq!(ip_decision.rule, "IP-CIDR,127.0.0.0/8,first-http");
    assert_eq!(ip_decision.rule_index, Some(2));
    assert_eq!(ip_decision.host, "127.0.0.9");

    let fallback = config.decide("other.invalid", 443).expect("MATCH decision");
    assert_eq!(fallback.action, Action::NamedProxy);
    assert_eq!(fallback.target, "third-v6");
    assert_eq!(fallback.rule, "MATCH,third-v6");
    assert_eq!(fallback.rule_index, Some(6));
    let third = named_endpoint(config.resolve_plan(&fallback).expect("v6 plan"));
    assert_eq!(third.name(), "third-v6");
    assert_eq!(third.protocol(), OutboundProtocol::Socks5);
    assert_eq!(third.host(), "2001:db8::1", "IPv6 literal is canonicalized");
    assert_eq!(third.port(), 11081);
    assert!(third.credentials().is_none());

    let refused = config
        .decide("refused.invalid", 443)
        .expect("reject decision");
    assert_eq!(refused.action, Action::Reject);
    assert_eq!(config.resolve_plan(&refused), Ok(RoutePlan::Reject));
    let direct = config
        .decide("direct.invalid", 443)
        .expect("direct decision");
    assert_eq!(direct.action, Action::Direct);
    assert_eq!(config.resolve_plan(&direct), Ok(RoutePlan::Direct));
    assert_eq!(
        config.route_plan("direct.invalid", 443),
        Ok(RoutePlan::Direct)
    );
    assert_eq!(
        config.route_plan("refused.invalid", 443),
        Ok(RoutePlan::Reject)
    );
}

#[test]
fn plan_resolution_rejects_forged_or_stale_decisions_and_preserves_rule_input_errors() {
    let config = sample_enabled();
    let genuine = config
        .decide("alpha.invalid", 443)
        .expect("genuine decision");
    assert_eq!(
        named_endpoint(config.resolve_plan(&genuine).unwrap()).name(),
        "second-socks"
    );

    let mut forged_target = genuine.clone();
    forged_target.target = "first-http".to_owned();
    assert_eq!(
        config.resolve_plan(&forged_target).unwrap_err().code,
        "INVALID_DECISION"
    );

    let mut forged_action = genuine.clone();
    forged_action.action = Action::Direct;
    forged_action.target = "DIRECT".to_owned();
    assert_eq!(
        config.resolve_plan(&forged_action).unwrap_err().code,
        "INVALID_DECISION"
    );

    let mut forged_rule = genuine.clone();
    forged_rule.rule = "DOMAIN,alpha.invalid,second-socks".to_owned();
    assert_eq!(
        config.resolve_plan(&forged_rule).unwrap_err().code,
        "INVALID_DECISION"
    );

    let mut zero_port = genuine.clone();
    zero_port.port = 0;
    assert_eq!(
        config.resolve_plan(&zero_port).unwrap_err().code,
        "INVALID_PORT"
    );
    assert_eq!(
        config.decide("alpha.invalid", 0).unwrap_err().code,
        "INVALID_PORT"
    );

    let mut invalid_host = genuine.clone();
    invalid_host.host = "bad host".to_owned();
    let err = config.resolve_plan(&invalid_host).unwrap_err();
    assert_eq!(err.code, "INVALID_HOST");
    assert!(!format!("{err:?} {err}").contains("bad host"));

    assert_eq!(config.decide("", 443).unwrap_err().code, "INVALID_HOST");
    let err = config.route_plan("no-such.invalid", 0).unwrap_err();
    assert_eq!(err.code, "INVALID_PORT");
}

#[test]
fn mode_direct_still_short_circuits_enabled_named_rules_and_profile_does_not_enable_routing() {
    let yaml_source = yaml(json!({
        "mode": "direct",
        "mixed-port": 0,
        "s5-outbound": NAMED_TCP_V1_PROFILE,
        "proxies": [auth_node("loopback-http", "http", "127.0.0.1", 18080, "DirectUserSecret", "DirectPassSecret")],
        "rules": ["DOMAIN,named.invalid,loopback-http", "MATCH,loopback-http"],
    }));
    let config = parse_ok(&yaml_source);
    let decision = config
        .decide("named.invalid", 443)
        .expect("direct decision");
    assert_eq!(decision.action, Action::Direct);
    assert_eq!(decision.target, "DIRECT");
    assert_eq!(decision.rule, "mode:direct");
    assert_eq!(decision.rule_index, None);
    assert_eq!(decision.host, "named.invalid");
    assert_eq!(decision.port, 443);
    assert_eq!(config.summary().rules[0].action, Action::NamedProxy);
    assert_eq!(config.resolve_plan(&decision), Ok(RoutePlan::Direct));
    assert_eq!(
        config.route_plan("named.invalid", 443),
        Ok(RoutePlan::Direct)
    );
    assert_eq!(
        config.route_plan("anything.invalid", 80),
        Ok(RoutePlan::Direct)
    );
    let mut forged = decision.clone();
    forged.action = Action::NamedProxy;
    forged.target = "loopback-http".to_owned();
    forged.rule = "DOMAIN,named.invalid,loopback-http".to_owned();
    forged.rule_index = Some(1);
    assert_eq!(
        config.resolve_plan(&forged).unwrap_err().code,
        "INVALID_DECISION"
    );

    // Direct mode still validates configured outbounds and groups.
    let bad_node = yaml(with_field(
        json!({
            "mode": "direct",
            "s5-outbound": NAMED_TCP_V1_PROFILE,
            "proxies": [{"name": "bad", "type": "http", "server": "127.0.0.1", "port": 0}],
        }),
        "rules",
        json!([]),
    ));
    expect_err(&bad_node, "INVALID_PORT", "direct mode invalid node");
    let grouped = yaml(json!({
        "mode": "direct",
        "s5-outbound": NAMED_TCP_V1_PROFILE,
        "proxies": [node("loopback-http", "http", "127.0.0.1", 18080)],
        "proxy-groups": [{"name": "g", "type": "select", "proxies": ["loopback-http"]}],
    }));
    expect_err(
        &grouped,
        "UNSUPPORTED_PROXY_GROUPS",
        "direct mode non-empty groups",
    );

    // Enabling the profile never changes the default rule mode or supplies MATCH.
    let default_rule = yaml(json!({
        "s5-outbound": NAMED_TCP_V1_PROFILE,
        "proxies": [node("loopback-http", "http", "127.0.0.1", 18080)],
    }));
    expect_err(
        &default_rule,
        "MISSING_MATCH",
        "profile alone does not auto-route",
    );
    let direct_without_rules = yaml(json!({
        "mode": "direct",
        "s5-outbound": NAMED_TCP_V1_PROFILE,
        "proxies": [node("loopback-http", "http", "127.0.0.1", 18080)],
    }));
    assert_eq!(
        parse_ok(&direct_without_rules).mode(),
        yone_core::Mode::Direct
    );
}

// ---------------------------------------------------------------------------
// Profile and top-level strictness
// ---------------------------------------------------------------------------

#[test]
fn profile_accepts_only_exact_named_tcp_v1_or_null() {
    assert_eq!(NAMED_TCP_V1_PROFILE, "named-tcp-v1");
    let invalid_values = [
        "named-tcp-v2",
        "NAMED-TCP-V1",
        "Named-Tcp-V1",
        "\" named-tcp-v1\"",
        "\"named-tcp-v1 \"",
        "\"named-tcp-v1\\n\"",
        "\"\"",
        "named_tcp_v1",
        "true",
        "false",
        "1",
        "1.5",
        "[]",
        "[named-tcp-v1]",
        "{}",
        "{profile: named-tcp-v1}",
        "YoneProfileSecret90421",
    ];
    for value in invalid_values {
        let source =
            format!("mode: rule\nmixed-port: 0\ns5-outbound: {value}\nrules:\n  - MATCH,DIRECT\n");
        let err = expect_err(&source, "UNSUPPORTED_S5_OUTBOUND_PROFILE", value);
        assert_eq!(err.rule_index, None);
        let rendered = rendered_error(&err);
        if value == "YoneProfileSecret90421" {
            assert_no_sentinels("unsupported profile", &rendered, &[value]);
        }
    }
    // Even with otherwise invalid fields, an unsupported profile is explicit.
    expect_err(
        "s5-outbound: named-tcp-v2\nmode: global\n",
        "UNSUPPORTED_S5_OUTBOUND_PROFILE",
        "profile checked before mode",
    );
}

#[test]
fn enabled_mode_allows_existing_nine_keys_plus_profile_and_rejects_unknown_top_level() {
    let full = json!({
        "mode": "rule",
        "mixed-port": 0,
        "bind-address": "127.0.0.1",
        "allow-lan": false,
        "log-level": "warning",
        "ipv6": false,
        "s5-outbound": NAMED_TCP_V1_PROFILE,
        "proxies": [node("loopback-http", "http", "127.0.0.1", 18080)],
        "proxy-groups": [],
        "rules": ["MATCH,loopback-http"],
    });
    let config = parse_ok(&yaml(full));
    let summary = config.summary();
    assert_eq!(summary.mode, "rule");
    assert_eq!(summary.log_level, "warning");
    assert!(summary.warnings.is_empty());
    assert!(summary.ignored_sections.is_empty());
    assert_eq!(summary.declared_outbounds.len(), 1);
    assert_eq!(summary.rules[0].action, Action::NamedProxy);
    assert_eq!(summary.rules[0].target, "loopback-http");

    for optional_null in [
        "proxy-groups: null\n",
        "proxy-groups: []\n",
        "proxies: null\n",
        "proxies: []\n",
    ] {
        let source = if optional_null.starts_with("proxies") {
            format!(
                "mode: rule\nmixed-port: 0\ns5-outbound: named-tcp-v1\n{optional_null}rules:\n  - MATCH,DIRECT\n"
            )
        } else {
            format!(
                "mode: rule\nmixed-port: 0\ns5-outbound: named-tcp-v1\nproxies:\n  - name: loopback-http\n    type: http\n    server: 127.0.0.1\n    port: 18080\n{optional_null}rules:\n  - MATCH,DIRECT\n"
            )
        };
        let cfg = parse_ok(&source);
        assert!(cfg.summary().warnings.is_empty(), "{optional_null}");
        assert_eq!(
            cfg.decide("example.invalid", 443).unwrap().action,
            Action::Direct
        );
    }

    let unknown = [
        ("dns", json!({"enable": true})),
        ("tun", json!({"enable": true})),
        ("proxy-providers", json!({})),
        ("rule-providers", json!({})),
        ("listeners", json!([])),
        (
            "YoneTopLevelSecret90421",
            json!({"password": "YoneTopValueSecret90421"}),
        ),
    ];
    for (key, value) in unknown {
        let source = yaml(with_field(
            enabled_root(
                json!([node("loopback-http", "http", "127.0.0.1", 18080)]),
                json!(["MATCH,DIRECT"]),
            ),
            key,
            value,
        ));
        let err = expect_err(&source, "UNKNOWN_TOP_LEVEL_SECTION", key);
        let rendered = rendered_error(&err);
        assert!(
            !rendered.contains(key),
            "unknown top-level key reflected: {rendered}"
        );
        assert_no_sentinels(key, &rendered, &["YoneTopValueSecret90421"]);
    }

    let non_string_key = "mode: rule\nmixed-port: 0\ns5-outbound: named-tcp-v1\n123: hidden\nrules:\n  - MATCH,DIRECT\n";
    expect_err(
        non_string_key,
        "INVALID_CONFIG",
        "non-string top-level key in candidate",
    );

    // Legacy parsing still reports unknown sections as ignored rather than errors.
    let legacy = parse_ok("mode: rule\ndns:\n  enable: true\nrules:\n  - MATCH,DIRECT\n");
    assert_eq!(legacy.summary().ignored_sections, vec!["dns".to_owned()]);
    assert_eq!(
        legacy.summary().warnings,
        vec!["section 'dns' is not consumed by Yone v0.1".to_owned()]
    );
}

// ---------------------------------------------------------------------------
// Names, duplicates, reserved names and rule references
// ---------------------------------------------------------------------------

#[test]
fn candidate_names_are_exact_ascii_graphics_without_trimming_or_comma() {
    let valid_names = [
        "a",
        "A",
        "node-1",
        "node_2.test",
        "node:1",
        "node/1",
        "node@1",
        "node+1",
        "node=1",
        "node?1",
        "node!1",
        "node#1",
        "node%1",
        "node~1",
        "node[1]",
        "node{1}",
        "node|1",
        "node^1",
        "node&1",
        "node*1",
        "node(1)",
        "node;1",
        "node'1",
        "node\"1",
        "node<1",
        "node>1",
        "node\\1",
        r"node`1",
        &"n".repeat(64),
        &"A".repeat(64),
    ];
    for name in valid_names {
        let root = enabled_root(
            json!([node(name, "http", "127.0.0.1", 8080)]),
            json!([format!("MATCH,{name}")]),
        );
        let config = parse_ok(&yaml(root));
        let decision = config
            .decide("example.invalid", 443)
            .expect("named decision");
        assert_eq!(decision.action, Action::NamedProxy, "name {name:?}");
        assert_eq!(
            decision.target, name,
            "name must not be normalized: {name:?}"
        );
        let plan = config.resolve_plan(&decision).expect("named plan");
        assert_eq!(
            named_endpoint(plan).name(),
            name,
            "endpoint name must be exact: {name:?}"
        );
    }
    // Uppercase and lowercase names are distinct and each resolves exactly.
    let pair = parse_ok(&yaml(enabled_root(
        json!([
            node("Node", "http", "127.0.0.1", 8080),
            node("node", "socks5", "127.0.0.1", 8081)
        ]),
        json!([
            "DOMAIN,upper.invalid,Node",
            "DOMAIN,lower.invalid,node",
            "MATCH,DIRECT"
        ]),
    )));
    let upper = pair.decide("upper.invalid", 443).unwrap();
    let lower = pair.decide("lower.invalid", 443).unwrap();
    assert_eq!(upper.target, "Node");
    assert_eq!(
        named_endpoint(pair.resolve_plan(&upper).unwrap()).protocol(),
        OutboundProtocol::HttpConnect
    );
    assert_eq!(lower.target, "node");
    assert_eq!(
        named_endpoint(pair.resolve_plan(&lower).unwrap()).protocol(),
        OutboundProtocol::Socks5
    );

    let too_long = "n".repeat(65);
    let invalid_names: Vec<(&str, String)> = vec![
        ("empty", String::new()),
        ("65 bytes", too_long.clone()),
        ("leading space", " node".to_owned()),
        ("trailing space", "node ".to_owned()),
        ("inner space", "no de".to_owned()),
        ("tab", "no\tde".to_owned()),
        ("newline", "no\nde".to_owned()),
        ("carriage return", "no\rde".to_owned()),
        ("NUL", "no\0de".to_owned()),
        ("US control", "no\u{1f}de".to_owned()),
        ("DEL", "no\u{7f}de".to_owned()),
        ("comma", "no,de".to_owned()),
        ("non-ASCII", "nødé".to_owned()),
        ("non-ASCII space", "no\u{00a0}de".to_owned()),
        ("vertical tab", "no\u{0b}de".to_owned()),
    ];
    for (label, name) in &invalid_names {
        let root = enabled_root(
            json!([node(name, "http", "127.0.0.1", 8080)]),
            json!(["MATCH,DIRECT"]),
        );
        let err = expect_err(&yaml(root), "INVALID_OUTBOUND_NAME", label);
        assert_eq!(err.rule_index, None, "{label}");
        if name.len() >= 4 {
            let rendered = rendered_error(&err);
            assert!(
                !rendered.contains(name.as_str()),
                "{label}: name reflected in {rendered}"
            );
        }
    }
    for raw_name in ["null", "true", "8080", "[]", "{}"] {
        let source = format!(
            "mode: rule\nmixed-port: 0\ns5-outbound: named-tcp-v1\nproxies:\n  - name: {raw_name}\n    type: http\n    server: 127.0.0.1\n    port: 8080\nrules:\n  - MATCH,DIRECT\n"
        );
        expect_err(&source, "INVALID_OUTBOUND_NAME", raw_name);
    }
    let missing_name = yaml(enabled_root(
        json!([{"type": "http", "server": "127.0.0.1", "port": 8080}]),
        json!(["MATCH,DIRECT"]),
    ));
    expect_err(&missing_name, "INVALID_OUTBOUND_NAME", "missing name");
}

#[test]
fn reserved_names_duplicates_and_rule_references_are_checked() {
    for reserved in [
        "DIRECT",
        "direct",
        "Reject",
        "reject-drop",
        "PASS",
        "compatible",
        "GLOBAL",
    ] {
        let err = expect_err(
            &yaml(enabled_root(
                json!([node(reserved, "http", "127.0.0.1", 8080)]),
                json!(["MATCH,DIRECT"]),
            )),
            "RESERVED_OUTBOUND_NAME",
            reserved,
        );
        let rendered = rendered_error(&err);
        assert!(
            !rendered.contains(reserved),
            "reserved name reflected: {rendered}"
        );
    }
    for allowed in [
        "DIRECTORY",
        "MY-DIRECT",
        "GLOBAL-1",
        "pass2",
        "Reject-Proxy",
        "compatible-node",
    ] {
        let config = parse_ok(&yaml(enabled_root(
            json!([node(allowed, "http", "127.0.0.1", 8080)]),
            json!([format!("MATCH,{allowed}")]),
        )));
        assert_eq!(
            config.decide("example.invalid", 443).unwrap().action,
            Action::NamedProxy
        );
    }

    let duplicate = expect_err(
        &yaml(enabled_root(
            json!([
                node("same", "http", "127.0.0.1", 8080),
                node("same", "socks5", "127.0.0.1", 1080),
            ]),
            json!(["MATCH,DIRECT"]),
        )),
        "DUPLICATE_OUTBOUND",
        "exact duplicate",
    );
    assert_eq!(duplicate.rule_index, None);
    assert!(!rendered_error(&duplicate).contains("same"));

    let unknown_case = expect_err(
        &yaml(enabled_root(
            json!([node("MyNode", "http", "127.0.0.1", 8080)]),
            json!(["DOMAIN,a.invalid,mynode", "MATCH,DIRECT"]),
        )),
        "UNKNOWN_TARGET",
        "case-sensitive reference",
    );
    assert_eq!(unknown_case.rule_index, Some(1));
    assert_eq!(
        unknown_case.message,
        "target is neither DIRECT, REJECT, nor a declared proxy/group"
    );
    assert!(!rendered_error(&unknown_case).contains("mynode"));

    for reference in ["missing", "MyNodex", "REJECT-DROP", "PASS"] {
        let err = expect_err(
            &yaml(enabled_root(
                json!([node("MyNode", "http", "127.0.0.1", 8080)]),
                json!([format!("DOMAIN,a.invalid,{reference}"), "MATCH,DIRECT"]),
            )),
            "UNKNOWN_TARGET",
            reference,
        );
        assert_eq!(err.rule_index, Some(1), "{reference}");
    }
    // A prior valid named rule does not hide a later unknown reference.
    let later = expect_err(
        &yaml(enabled_root(
            json!([node("known", "http", "127.0.0.1", 8080)]),
            json!([
                "DOMAIN,a.invalid,known",
                "DOMAIN,b.invalid,unknown",
                "MATCH,DIRECT"
            ]),
        )),
        "UNKNOWN_TARGET",
        "later unknown reference",
    );
    assert_eq!(later.rule_index, Some(2));

    // Legacy rule spellings still resolve case-insensitively to builtins.
    let builtin_spellings = parse_ok(&yaml(enabled_root(
        json!([node("known", "http", "127.0.0.1", 8080)]),
        json!([
            "DOMAIN,a.invalid,direct",
            "DOMAIN,b.invalid, reject ",
            "DOMAIN,c.invalid,known",
            "MATCH,DIRECT",
        ]),
    )));
    assert_eq!(
        builtin_spellings.decide("a.invalid", 443).unwrap().action,
        Action::Direct
    );
    let rejected = builtin_spellings.decide("b.invalid", 443).unwrap();
    assert_eq!(
        (rejected.action, rejected.target.as_str()),
        (Action::Reject, "REJECT")
    );
    assert_eq!(
        builtin_spellings.decide("c.invalid", 443).unwrap().action,
        Action::NamedProxy
    );

    // Rule fields still receive the legacy surrounding-whitespace trim; this
    // is rule syntax, not node-name normalization (node names with spaces are
    // rejected above and the stored name/target remains exact).
    let trimmed_reference = parse_ok(&yaml(enabled_root(
        json!([node("MyNode", "http", "127.0.0.1", 8080)]),
        json!(["DOMAIN,a.invalid,  MyNode  ", "MATCH,DIRECT"]),
    )));
    let trimmed = trimmed_reference.decide("a.invalid", 443).unwrap();
    assert_eq!(
        (trimmed.action, trimmed.target.as_str()),
        (Action::NamedProxy, "MyNode")
    );
}

// ---------------------------------------------------------------------------
// Type, port, server and credential validation
// ---------------------------------------------------------------------------

#[test]
fn only_exact_http_and_socks5_types_with_yaml_integer_ports_are_accepted() {
    for (kind, protocol) in [
        ("http", OutboundProtocol::HttpConnect),
        ("socks5", OutboundProtocol::Socks5),
    ] {
        let config = parse_ok(&yaml(enabled_root(
            json!([node("edge", kind, "127.0.0.1", 8080)]),
            json!(["MATCH,edge"]),
        )));
        let plan = config.route_plan("example.invalid", 443).expect("plan");
        assert_eq!(named_endpoint(plan).protocol(), protocol);
    }
    let bad_types: [(&str, Value); 14] = [
        ("HTTP", json!("HTTP")),
        ("Socks5", json!("Socks5")),
        ("SOCKS5", json!("SOCKS5")),
        ("socks", json!("socks")),
        ("ss", json!("ss")),
        ("trailing space", json!("http ")),
        ("leading space", json!(" http")),
        ("newline", json!("http\n")),
        ("empty", json!("")),
        ("integer", json!(8080)),
        ("boolean", json!(true)),
        ("null", Value::Null),
        ("list", json!(["http"])),
        ("YoneTypeSecret90421", json!("YoneTypeSecret90421")),
    ];
    for (label, kind) in bad_types {
        let root = enabled_root(
            json!([{"name": "edge", "type": kind, "server": "127.0.0.1", "port": 8080}]),
            json!(["MATCH,edge"]),
        );
        let err = expect_err(&yaml(root), "UNSUPPORTED_OUTBOUND_TYPE", label);
        if label.starts_with("Yone") {
            assert_no_sentinels(label, &rendered_error(&err), &["YoneTypeSecret90421"]);
        } else {
            assert!(!rendered_error(&err).contains("8080"), "{label}");
        }
    }
    let missing_type = yaml(enabled_root(
        json!([{"name": "edge", "server": "127.0.0.1", "port": 8080}]),
        json!(["MATCH,edge"]),
    ));
    expect_err(&missing_type, "UNSUPPORTED_OUTBOUND_TYPE", "missing type");

    for port in [1u16, 8080, 65535] {
        let config = parse_ok(&yaml(enabled_root(
            json!([node("edge", "http", "127.0.0.1", port)]),
            json!(["MATCH,edge"]),
        )));
        assert_eq!(
            named_endpoint(config.route_plan("example.invalid", 443).unwrap()).port(),
            port
        );
    }
    let invalid_ports: [(&str, Value); 14] = [
        ("zero", json!(0)),
        ("65536", json!(65536)),
        ("negative", json!(-1)),
        ("large", json!(4294967296u64)),
        ("string digits", json!("8080")),
        ("empty string", json!("")),
        ("true", json!(true)),
        ("false", json!(false)),
        ("float integral", json!(8080.0)),
        ("float fraction", json!(8080.5)),
        ("null", Value::Null),
        ("list", json!([8080])),
        ("map", json!({"port": 8080})),
        ("YonePortSecret90421", json!("YonePortSecret90421")),
    ];
    for (label, port) in invalid_ports {
        let root = enabled_root(
            json!([{"name": "edge", "type": "http", "server": "127.0.0.1", "port": port}]),
            json!(["MATCH,edge"]),
        );
        let err = expect_err(&yaml(root), "INVALID_PORT", label);
        if label.starts_with("Yone") {
            assert_no_sentinels(label, &rendered_error(&err), &["YonePortSecret90421"]);
        }
    }
    let missing_port = yaml(enabled_root(
        json!([{"name": "edge", "type": "http", "server": "127.0.0.1"}]),
        json!(["MATCH,edge"]),
    ));
    expect_err(&missing_port, "INVALID_PORT", "missing port");
}

#[test]
fn server_accepts_only_ip_literals_or_valid_ascii_dns_hostnames() {
    let max_total = format!(
        "{}.{}.{}.{}",
        "a".repeat(63),
        "b".repeat(63),
        "c".repeat(63),
        "d".repeat(61)
    );
    assert_eq!(max_total.len(), 253);
    let too_long = format!(
        "{}.{}.{}.{}",
        "a".repeat(63),
        "b".repeat(63),
        "c".repeat(63),
        "d".repeat(62)
    );
    assert_eq!(too_long.len(), 254);
    let long_label = format!("{}.test", "a".repeat(64));
    let valid = [
        ("127.0.0.1", "127.0.0.1"),
        ("0.0.0.0", "0.0.0.0"),
        ("198.51.100.10", "198.51.100.10"),
        ("::1", "::1"),
        ("2001:0DB8:0000:0000:0000:0000:0000:0001", "2001:db8::1"),
        ("Proxy.Example.TEST", "proxy.example.test"),
        ("localhost", "localhost"),
        ("a-b.c0", "a-b.c0"),
        ("0.example", "0.example"),
        ("123.example", "123.example"),
        (max_total.as_str(), max_total.as_str()),
    ];
    for (server, canonical) in valid {
        let config = parse_ok(&yaml(enabled_root(
            json!([node("edge", "http", server, 8080)]),
            json!(["MATCH,edge"]),
        )));
        let endpoint = named_endpoint(config.route_plan("example.invalid", 443).unwrap());
        assert_eq!(endpoint.host(), canonical, "server {server:?}");
    }

    let invalid: Vec<(&str, String)> = vec![
        ("empty", String::new()),
        ("space", " ".to_owned()),
        ("leading space", " 127.0.0.1".to_owned()),
        ("trailing space", "127.0.0.1 ".to_owned()),
        ("surrounding spaces", " example.test ".to_owned()),
        ("inner space", "exa mple.test".to_owned()),
        ("host:port", "127.0.0.1:8080".to_owned()),
        ("dns host:port", "proxy.example.test:8080".to_owned()),
        ("http scheme", "http://127.0.0.1".to_owned()),
        ("https scheme", "https://proxy.example.test".to_owned()),
        ("socks scheme", "socks5://127.0.0.1".to_owned()),
        ("path", "proxy.example.test/path".to_owned()),
        ("IP with path", "127.0.0.1/path".to_owned()),
        ("userinfo", "user@proxy.example.test".to_owned()),
        ("trailing root dot", "example.test.".to_owned()),
        ("leading dot", ".example.test".to_owned()),
        ("empty label", "example..test".to_owned()),
        ("leading hyphen", "-example.test".to_owned()),
        ("trailing hyphen", "example.test-".to_owned()),
        ("inner leading hyphen", "example.-test".to_owned()),
        ("underscore", "under_score.test".to_owned()),
        ("64-byte label", long_label.clone()),
        ("254-byte hostname", too_long.clone()),
        ("IPv4 octet 256", "127.0.0.256".to_owned()),
        ("all numeric IPv4-like", "999.999.999.999".to_owned()),
        ("leading-zero IPv4-like", "127.000.000.001".to_owned()),
        ("numeric-only label", "12345".to_owned()),
        ("numeric final label", "host.123".to_owned()),
        ("Unicode", "café.test".to_owned()),
        ("bracketed IPv6", "[::1]".to_owned()),
        ("IPv6 zone", "fe80::1%lo0".to_owned()),
        ("IPv6 prefix", "2001:db8::1/64".to_owned()),
        ("bracketed IPv4", "[127.0.0.1]".to_owned()),
        ("NUL", "host\0.test".to_owned()),
        ("tab", "host\t.test".to_owned()),
        ("newline", "host\n.test".to_owned()),
        ("DEL", "host\u{7f}.test".to_owned()),
        ("non-ASCII space", "host\u{00a0}.test".to_owned()),
    ];
    for (label, server) in &invalid {
        let root = enabled_root(
            json!([node("edge", "http", server, 8080)]),
            json!(["MATCH,edge"]),
        );
        let err = expect_err(&yaml(root), "INVALID_OUTBOUND_SERVER", label);
        assert_eq!(err.rule_index, None, "{label}");
        if server.len() >= 6 {
            let rendered = rendered_error(&err);
            assert!(
                !rendered.contains(server.as_str()),
                "{label}: server reflected in {rendered}"
            );
        }
    }
    for (label, server) in [
        ("null", Value::Null),
        ("number", json!(8080)),
        ("bool", json!(true)),
        ("list", json!(["127.0.0.1"])),
        ("map", json!({"host": "127.0.0.1"})),
    ] {
        let root = enabled_root(
            json!([{"name": "edge", "type": "http", "server": server, "port": 8080}]),
            json!(["MATCH,edge"]),
        );
        expect_err(&yaml(root), "INVALID_OUTBOUND_SERVER", label);
    }
    let missing = yaml(enabled_root(
        json!([{"name": "edge", "type": "http", "port": 8080}]),
        json!(["MATCH,edge"]),
    ));
    expect_err(&missing, "INVALID_OUTBOUND_SERVER", "missing server");
}

#[test]
fn credential_pairs_are_validated_without_trimming_or_reflection() {
    const USER_SECRET: &str = "YoneUserSecret90421";
    const PASS_SECRET: &str = "YonePassSecret90421";

    // Valid pairs, including byte boundaries, Unicode, spaces and punctuation,
    // are retained exactly for both supported protocols.
    let exact_255_user = format!("{}{}", "u".repeat(249), "用户");
    assert_eq!(exact_255_user.len(), 255);
    let exact_255_pass = "p".repeat(255);
    let cases = [
        ("http", "  User Name  ", " p:a@ss#word! "),
        ("socks5", "用户", "密码 with spaces"),
        ("http", exact_255_user.as_str(), exact_255_pass.as_str()),
        ("socks5", exact_255_user.as_str(), "p:a ss\\word'\"~"),
    ];
    for (kind, username, password) in cases {
        let config = parse_ok(&yaml(enabled_root(
            json!([auth_node(
                "auth-node",
                kind,
                "127.0.0.1",
                8080,
                username,
                password
            )]),
            json!(["MATCH,auth-node"]),
        )));
        let endpoint = named_endpoint(config.route_plan("example.invalid", 443).expect("plan"));
        assert_eq!(
            endpoint.protocol(),
            if kind == "http" {
                OutboundProtocol::HttpConnect
            } else {
                OutboundProtocol::Socks5
            }
        );
        assert_eq!(creds(&endpoint), (username, password), "{kind}");
        let debug_text = format!(
            "{config:?} {endpoint:?} {:?}",
            endpoint.credentials().unwrap()
        );
        assert_no_sentinels(kind, &debug_text, &[username, password]);
    }
    for kind in ["http", "socks5"] {
        let config = parse_ok(&yaml(enabled_root(
            json!([node("noauth", kind, "127.0.0.1", 8080)]),
            json!(["MATCH,noauth"]),
        )));
        let endpoint = named_endpoint(config.route_plan("example.invalid", 443).unwrap());
        assert!(endpoint.credentials().is_none());
    }

    // None omits the key entirely; Some(Value::Null) keeps an explicit YAML null.
    let user_256 = format!("{USER_SECRET}{}", "u".repeat(256 - USER_SECRET.len()));
    let pass_256 = format!("{PASS_SECRET}{}", "p".repeat(256 - PASS_SECRET.len()));
    let invalid_pairs: Vec<(&str, Option<Value>, Option<Value>)> = vec![
        ("only username", Some(json!(USER_SECRET)), None),
        ("only password", None, Some(json!(PASS_SECRET))),
        ("empty username", Some(json!("")), Some(json!(PASS_SECRET))),
        ("empty password", Some(json!(USER_SECRET)), Some(json!(""))),
        ("both empty", Some(json!("")), Some(json!(""))),
        ("null username", Some(Value::Null), Some(json!(PASS_SECRET))),
        ("null password", Some(json!(USER_SECRET)), Some(Value::Null)),
        ("both null", Some(Value::Null), Some(Value::Null)),
        (
            "integer username",
            Some(json!(123456789)),
            Some(json!(PASS_SECRET)),
        ),
        (
            "boolean password",
            Some(json!(USER_SECRET)),
            Some(json!(true)),
        ),
        (
            "list username",
            Some(json!([USER_SECRET])),
            Some(json!(PASS_SECRET)),
        ),
        (
            "map password",
            Some(json!(USER_SECRET)),
            Some(json!({"secret": PASS_SECRET})),
        ),
        (
            "username 256",
            Some(json!(user_256)),
            Some(json!(PASS_SECRET)),
        ),
        (
            "password 256",
            Some(json!(USER_SECRET)),
            Some(json!(pass_256)),
        ),
        (
            "NUL username",
            Some(json!(format!("{USER_SECRET}\0"))),
            Some(json!(PASS_SECRET)),
        ),
        (
            "NUL password",
            Some(json!(USER_SECRET)),
            Some(json!(format!("{PASS_SECRET}\0"))),
        ),
        (
            "tab password",
            Some(json!(USER_SECRET)),
            Some(json!(format!("{PASS_SECRET}\t"))),
        ),
        (
            "newline username",
            Some(json!(format!("{USER_SECRET}\n"))),
            Some(json!(PASS_SECRET)),
        ),
        (
            "carriage return password",
            Some(json!(USER_SECRET)),
            Some(json!(format!("{PASS_SECRET}\r"))),
        ),
        (
            "unit separator username",
            Some(json!(format!("{USER_SECRET}\u{1f}"))),
            Some(json!(PASS_SECRET)),
        ),
        (
            "DEL username",
            Some(json!(format!("{USER_SECRET}\u{7f}"))),
            Some(json!(PASS_SECRET)),
        ),
        (
            "control-only password",
            Some(json!(USER_SECRET)),
            Some(json!("\u{7f}")),
        ),
    ];
    for (label, username, password) in invalid_pairs {
        let mut item =
            json!({"name": "auth-node", "type": "http", "server": "127.0.0.1", "port": 8080});
        let fields = item.as_object_mut().unwrap();
        if let Some(username) = username {
            fields.insert("username".to_owned(), username);
        }
        if let Some(password) = password {
            fields.insert("password".to_owned(), password);
        }
        let root = enabled_root(json!([item]), json!(["MATCH,auth-node"]));
        let err = expect_err(&yaml(root), "INVALID_NAMED_CREDENTIALS", label);
        assert_eq!(err.rule_index, None, "{label}");
        let rendered = rendered_error(&err);
        assert_no_sentinels(label, &rendered, &[USER_SECRET, PASS_SECRET, "123456789"]);
        assert!(
            !rendered.contains("user\\u0000") && !rendered.contains("\\u0000"),
            "{label}"
        );
    }
}

// ---------------------------------------------------------------------------
// Unknown fields, item shape and node cap
// ---------------------------------------------------------------------------

#[test]
fn candidate_proxy_fields_are_whitelisted_and_unknown_values_never_escape() {
    let unknown_fields = [
        ("tls", json!(true)),
        ("udp", json!(true)),
        ("sni", json!("sni.invalid")),
        ("skip-cert-verify", json!(false)),
        ("client-fingerprint", json!("chrome")),
        ("flow", json!("xtls-rprx-vision")),
        ("ws-opts", json!({"path": "/"})),
        ("dialer-proxy", json!("other")),
        ("private-key", json!("YoneFieldValueSecret90421")),
        (
            "YoneFieldNameSecret90421",
            json!("YoneFieldValueSecret90421"),
        ),
    ];
    for (field, value) in unknown_fields {
        let mut item = auth_node(
            "edge",
            "http",
            "127.0.0.1",
            8080,
            "YoneAllowedUser90421",
            "YoneAllowedPass90421",
        );
        item.as_object_mut()
            .unwrap()
            .insert(field.to_owned(), value);
        let root = enabled_root(json!([item]), json!(["MATCH,edge"]));
        let err = expect_err(&yaml(root), "UNSUPPORTED_OUTBOUND_FIELD", field);
        assert_eq!(err.rule_index, None);
        let rendered = rendered_error(&err);
        assert!(
            !rendered.contains(field),
            "unknown field name reflected: {rendered}"
        );
        assert_no_sentinels(
            field,
            &rendered,
            &[
                "YoneFieldValueSecret90421",
                "YoneAllowedUser90421",
                "YoneAllowedPass90421",
            ],
        );
    }

    let non_string_field = "mode: rule\nmixed-port: 0\ns5-outbound: named-tcp-v1\nproxies:\n  - name: edge\n    type: http\n    server: 127.0.0.1\n    port: 8080\n    123: hidden\nrules:\n  - MATCH,edge\n";
    expect_err(
        non_string_field,
        "UNSUPPORTED_OUTBOUND_FIELD",
        "non-string proxy field",
    );

    for (label, proxies) in [
        ("mapping", json!({"name": "edge"})),
        ("string", json!("edge")),
        ("number", json!(1)),
        ("bool", json!(true)),
    ] {
        let root = enabled_root(proxies, json!(["MATCH,DIRECT"]));
        expect_err(&yaml(root), "INVALID_CONFIG", label);
    }
    for (label, item) in [
        ("null item", Value::Null),
        ("string item", json!("edge")),
        ("number item", json!(1)),
        ("list item", json!([])),
    ] {
        let root = enabled_root(json!([item]), json!(["MATCH,DIRECT"]));
        expect_err(&yaml(root), "INVALID_NAMED_OUTBOUND", label);
    }
    let missing_name = yaml(enabled_root(json!([{}]), json!(["MATCH,DIRECT"])));
    expect_err(&missing_name, "INVALID_OUTBOUND_NAME", "empty mapping item");
}

#[test]
fn candidate_enforces_public_named_outbound_cap_of_256() {
    assert_eq!(MAX_NAMED_OUTBOUNDS, 256);
    let build = |count: usize| -> Value {
        let proxies: Vec<Value> = (0..count)
            .map(|i| {
                node(
                    &format!("node-{i:03}"),
                    if i % 2 == 0 { "http" } else { "socks5" },
                    "127.0.0.1",
                    8000 + (i as u16),
                )
            })
            .collect();
        enabled_root(
            Value::Array(proxies),
            json!(["DOMAIN,last.invalid,node-255", "MATCH,node-000"]),
        )
    };
    let config = parse_ok(&yaml(build(MAX_NAMED_OUTBOUNDS)));
    let summary = config.summary();
    assert_eq!(summary.declared_outbounds.len(), 256);
    assert_eq!(summary.declared_outbounds[0].name, "node-000");
    assert_eq!(summary.declared_outbounds[255].name, "node-255");
    assert!(summary.warnings.is_empty());
    let last = config
        .decide("last.invalid", 443)
        .expect("last node decision");
    assert_eq!(last.target, "node-255");
    let last_endpoint = named_endpoint(config.resolve_plan(&last).unwrap());
    assert_eq!(
        (
            last_endpoint.name(),
            last_endpoint.protocol(),
            last_endpoint.port()
        ),
        ("node-255", OutboundProtocol::Socks5, 8255)
    );
    let fallback = config
        .decide("other.invalid", 443)
        .expect("first node decision");
    assert_eq!(fallback.target, "node-000");
    let first_endpoint = named_endpoint(config.resolve_plan(&fallback).unwrap());
    assert_eq!(
        (
            first_endpoint.name(),
            first_endpoint.protocol(),
            first_endpoint.port()
        ),
        ("node-000", OutboundProtocol::HttpConnect, 8000)
    );

    let over = expect_err(
        &yaml(build(MAX_NAMED_OUTBOUNDS + 1)),
        "TOO_MANY_NAMED_OUTBOUNDS",
        "257 nodes",
    );
    assert_eq!(over.rule_index, None);
    assert!(over.message.contains("256"));
    assert!(!over.message.contains("node-256"));
}

// ---------------------------------------------------------------------------
// Groups, structural rules and legacy parser boundaries
// ---------------------------------------------------------------------------

#[test]
fn candidate_rejects_nonempty_groups_and_keeps_structural_rule_errors() {
    let nonempty_groups = [
        json!([{"name": "g", "type": "select", "proxies": ["edge"]}]),
        json!([null]),
        json!([{"name": "YoneGroupSecret90421", "type": "url-test"}]),
    ];
    for groups in nonempty_groups {
        let root = with_field(
            enabled_root(
                json!([node("edge", "http", "127.0.0.1", 8080)]),
                json!(["MATCH,edge"]),
            ),
            "proxy-groups",
            groups,
        );
        let err = expect_err(&yaml(root), "UNSUPPORTED_PROXY_GROUPS", "nonempty groups");
        assert_eq!(err.rule_index, None);
        assert_no_sentinels("groups", &rendered_error(&err), &["YoneGroupSecret90421"]);
    }
    for (label, groups) in [
        ("mapping", json!({"g": "select"})),
        ("string", json!("select")),
        ("bool", json!(true)),
        ("number", json!(1)),
    ] {
        let root = with_field(
            enabled_root(
                json!([node("edge", "http", "127.0.0.1", 8080)]),
                json!(["MATCH,edge"]),
            ),
            "proxy-groups",
            groups,
        );
        expect_err(&yaml(root), "INVALID_CONFIG", label);
    }
    for empty_groups in [json!([]), Value::Null] {
        let root = with_field(
            enabled_root(
                json!([node("edge", "http", "127.0.0.1", 8080)]),
                json!(["MATCH,edge"]),
            ),
            "proxy-groups",
            empty_groups,
        );
        let config = parse_ok(&yaml(root));
        assert!(config.summary().declared_outbounds.iter().all(|d| !d.group));
        assert_eq!(
            config.decide("example.invalid", 443).unwrap().target,
            "edge"
        );
    }

    let proxies = json!([node("edge", "socks5", "127.0.0.1", 1080)]);
    let cases: Vec<(&str, Value, &str, Option<usize>, &str)> = vec![
        (
            "empty rules",
            json!([]),
            "MISSING_MATCH",
            None,
            "terminal MATCH",
        ),
        (
            "missing MATCH",
            json!(["DOMAIN,a.invalid,edge"]),
            "MISSING_MATCH",
            None,
            "terminal MATCH",
        ),
        (
            "early MATCH",
            json!(["MATCH,edge", "DOMAIN,a.invalid,edge"]),
            "INVALID_RULE",
            Some(1),
            "MATCH must be the final rule",
        ),
        (
            "non-string rule",
            json!([123, "MATCH,DIRECT"]),
            "INVALID_RULE",
            Some(1),
            "must be a string",
        ),
        (
            "empty rule field",
            json!(["DOMAIN,,edge", "MATCH,DIRECT"]),
            "INVALID_RULE",
            Some(1),
            "empty field",
        ),
        (
            "unsupported rule type",
            json!(["GEOIP,CN,edge", "MATCH,DIRECT"]),
            "UNSUPPORTED_RULE",
            Some(1),
            "not implemented",
        ),
        (
            "missing no-resolve",
            json!(["IP-CIDR,127.0.0.0/8,edge", "MATCH,DIRECT"]),
            "UNSUPPORTED_RULE_OPTION",
            Some(1),
            "requires no-resolve",
        ),
        (
            "invalid no-resolve",
            json!(["IP-CIDR,127.0.0.0/8,edge,resolve", "MATCH,DIRECT"]),
            "UNSUPPORTED_RULE_OPTION",
            Some(1),
            "no-resolve",
        ),
        (
            "invalid domain",
            json!(["DOMAIN,bad host,edge", "MATCH,DIRECT"]),
            "INVALID_RULE",
            Some(1),
            "not a valid domain",
        ),
        (
            "unknown target",
            json!(["DOMAIN,a.invalid,unknown", "MATCH,DIRECT"]),
            "UNKNOWN_TARGET",
            Some(1),
            "neither DIRECT",
        ),
    ];
    for (label, rules, code, rule_index, fragment) in cases {
        let root = enabled_root(proxies.clone(), rules);
        let err = expect_err(&yaml(root), code, label);
        assert_eq!(err.rule_index, rule_index, "{label}: {err:?}");
        assert!(err.message.contains(fragment), "{label}: {err:?}");
    }
    let rules_not_sequence = with_field(
        enabled_root(proxies, json!(["MATCH,edge"])),
        "rules",
        json!({"MATCH": "edge"}),
    );
    expect_err(&yaml(rules_not_sequence), "INVALID_CONFIG", "rules mapping");
    let rules_null = with_field(
        enabled_root(
            json!([node("edge", "http", "127.0.0.1", 8080)]),
            json!(["MATCH,edge"]),
        ),
        "rules",
        Value::Null,
    );
    expect_err(
        &yaml(rules_null),
        "MISSING_MATCH",
        "null rules in rule mode",
    );
}

// ---------------------------------------------------------------------------
// B-only synthetic loopback examples
// ---------------------------------------------------------------------------

#[test]
fn b_only_synthetic_loopback_examples_parse_as_documented() {
    let legacy = parse_ok(include_str!("../../../configs/s5-legacy-declarations.yaml"));
    let legacy_decision = legacy
        .decide("legacy.s5.invalid", 443)
        .expect("legacy example decision");
    assert_eq!(legacy_decision.action, Action::UnsupportedTarget);
    assert_eq!(legacy_decision.target, "loopback-http");
    assert_eq!(
        legacy
            .route_plan("legacy.s5.invalid", 443)
            .unwrap_err()
            .code,
        "UNSUPPORTED_TARGET"
    );
    assert_eq!(
        legacy.decide("localhost", 443).unwrap().action,
        Action::Direct
    );
    let legacy_summary = legacy.summary();
    assert_eq!(legacy_summary.ignored_sections, Vec::<String>::new());
    assert!(legacy_summary
        .warnings
        .iter()
        .any(|w| w.contains("UNSUPPORTED_TARGET")));
    assert_no_sentinels(
        "legacy example",
        &format!("{legacy:?} {legacy_summary:?}"),
        &["synthetic-legacy-user", "synthetic-legacy-password"],
    );

    let http = parse_ok(include_str!("../../../configs/s5-http-loopback.yaml"));
    let http_decision = http
        .decide("http.s5.invalid", 443)
        .expect("http example decision");
    assert_eq!(http_decision.action, Action::NamedProxy);
    assert_eq!(http_decision.target, "loopback-http");
    let http_endpoint = named_endpoint(
        http.resolve_plan(&http_decision)
            .expect("http example plan"),
    );
    assert_eq!(
        (
            http_endpoint.name(),
            http_endpoint.protocol(),
            http_endpoint.host(),
            http_endpoint.port()
        ),
        (
            "loopback-http",
            OutboundProtocol::HttpConnect,
            "127.0.0.1",
            18080
        )
    );
    assert_eq!(
        creds(&http_endpoint),
        ("synthetic-http-user", "synthetic-http-password")
    );
    assert_eq!(
        http.decide("localhost", 443).unwrap().action,
        Action::Direct
    );
    assert_eq!(
        http.decide("blocked.s5.invalid", 443).unwrap().action,
        Action::Reject
    );
    assert!(http.summary().warnings.is_empty());
    assert_no_sentinels(
        "http example",
        &format!("{http:?} {:?}", http.summary()),
        &["synthetic-http-user", "synthetic-http-password"],
    );

    let socks = parse_ok(include_str!("../../../configs/s5-socks5-loopback.yaml"));
    let auth_decision = socks
        .decide("auth.s5.invalid", 443)
        .expect("socks auth decision");
    assert_eq!(auth_decision.action, Action::NamedProxy);
    let auth_plan = socks.resolve_plan(&auth_decision).expect("socks auth plan");
    let auth_debug = format!("{auth_plan:?}");
    assert_no_sentinels(
        "socks auth plan",
        &auth_debug,
        &["synthetic-socks-user", "synthetic-socks-password"],
    );
    let auth_endpoint = named_endpoint(auth_plan);
    assert_eq!(
        (
            auth_endpoint.name(),
            auth_endpoint.protocol(),
            auth_endpoint.host(),
            auth_endpoint.port()
        ),
        (
            "loopback-socks5-auth",
            OutboundProtocol::Socks5,
            "127.0.0.1",
            11081
        )
    );
    assert_eq!(
        creds(&auth_endpoint),
        ("synthetic-socks-user", "synthetic-socks-password")
    );

    let noauth_decision = socks
        .decide("noauth.s5.invalid", 443)
        .expect("socks noauth decision");
    assert_eq!(noauth_decision.action, Action::NamedProxy);
    let noauth_endpoint = named_endpoint(
        socks
            .resolve_plan(&noauth_decision)
            .expect("socks noauth plan"),
    );
    assert_eq!(
        (
            noauth_endpoint.name(),
            noauth_endpoint.protocol(),
            noauth_endpoint.host(),
            noauth_endpoint.port()
        ),
        (
            "loopback-socks5-noauth",
            OutboundProtocol::Socks5,
            "127.0.0.1",
            11080
        )
    );
    assert!(noauth_endpoint.credentials().is_none());
    assert_eq!(
        socks.decide("other.s5.invalid", 443).unwrap().action,
        Action::Direct
    );
    assert!(socks.summary().warnings.is_empty());
    assert_no_sentinels(
        "socks example",
        &format!("{socks:?} {:?}", socks.summary()),
        &["synthetic-socks-user", "synthetic-socks-password"],
    );
}
