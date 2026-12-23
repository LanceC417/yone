//! Independent acceptance oracles for ADR-0028 (DNS responsibility) and
//! ADR-0029 (explicit manual selection). All names, hosts, ports and
//! credentials are synthetic. These tests perform no I/O or resolution.

use serde_json::{json, Value};
use yone_core::{
    parse_config, Action, Config, ConfigError, OutboundCredentials, OutboundEndpoint,
    OutboundProtocol, RouteError, RoutePlan,
};

const NAMED_PROFILE: &str = "named-tcp-v1";
const MANUAL_PROFILE: &str = "manual-select-v1";
const USER: &str = " synthetic-user-alpha ";
const PASS: &str = " synthetic-pass-omega ";

fn yaml(value: Value) -> String {
    serde_yaml::to_string(&value).expect("serialize synthetic YAML")
}

fn parse_value(value: Value) -> Result<Config, ConfigError> {
    parse_config(&yaml(value))
}

fn ok(value: Value) -> Config {
    parse_value(value).unwrap_or_else(|err| panic!("unexpected ConfigError: {err:?}"))
}

fn node(name: &str, kind: &str, server: &str, port: u16) -> Value {
    json!({"name": name, "type": kind, "server": server, "port": port})
}

fn auth_node(name: &str, username: &str, password: &str) -> Value {
    json!({
        "name": name,
        "type": "http",
        "server": "Proxy.Example.TEST",
        "port": 18080,
        "username": username,
        "password": password,
    })
}

fn group(name: &str, members: Value, selected: &str) -> Value {
    json!({
        "name": name,
        "type": "select",
        "proxies": members,
        "select": selected,
    })
}

fn enabled_root(proxies: Value, rules: Value) -> Value {
    json!({
        "mode": "rule",
        "mixed-port": 0,
        "s5-outbound": NAMED_PROFILE,
        "proxies": proxies,
        "rules": rules,
    })
}

fn manual_root(proxies: Value, groups: Value, rules: Value) -> Value {
    json!({
        "mode": "rule",
        "mixed-port": 0,
        "s5-outbound": NAMED_PROFILE,
        "s5-select": MANUAL_PROFILE,
        "proxies": proxies,
        "proxy-groups": groups,
        "rules": rules,
    })
}

fn minimal_manual(groups: Value) -> Value {
    manual_root(
        json!([
            node("node-a", "http", "127.0.0.1", 18080),
            node("node-b", "socks5", "127.0.0.1", 11080),
        ]),
        groups,
        json!(["MATCH,node-a"]),
    )
}

fn rendered_error(err: &ConfigError) -> String {
    format!(
        "{err:?}|{err}|{}",
        serde_json::to_string(err).expect("ConfigError serializes")
    )
}

fn assert_absent(context: &str, rendered: &str, secrets: &[&str]) {
    for secret in secrets {
        assert!(!secret.is_empty(), "{context}: empty sentinel");
        assert!(
            !rendered.contains(secret),
            "{context}: leaked synthetic value {secret:?} in {rendered}"
        );
    }
}

fn expect_config_error(value: Value, code: &str, secrets: &[&str], context: &str) -> ConfigError {
    let err = match parse_value(value) {
        Ok(config) => panic!(
            "{context}: expected {code}, got summary {:?}",
            config.summary()
        ),
        Err(err) => err,
    };
    assert_eq!(err.code, code, "{context}: {err:?}");
    assert_absent(context, &rendered_error(&err), secrets);
    err
}

fn expect_groups_error(groups: Value, code: &str, secrets: &[&str], context: &str) {
    let _ = expect_config_error(minimal_manual(groups), code, secrets, context);
}

fn route_error_text(err: &RouteError) -> String {
    format!(
        "{err:?}|{err}|{}",
        serde_json::to_string(err).expect("RouteError serializes")
    )
}

fn named_endpoint(plan: RoutePlan) -> OutboundEndpoint {
    match plan {
        RoutePlan::NamedProxy(endpoint) => endpoint,
        other => panic!("expected NamedProxy route plan, got {other:?}"),
    }
}

fn assert_auth_endpoint(endpoint: &OutboundEndpoint) {
    assert_eq!(endpoint.name(), "http-auth");
    assert_eq!(endpoint.protocol(), OutboundProtocol::HttpConnect);
    assert_eq!(endpoint.host(), "proxy.example.test");
    assert_eq!(endpoint.port(), 18080);
    let credentials: &OutboundCredentials = endpoint.credentials().expect("configured credentials");
    assert_eq!(credentials.username(), USER);
    assert_eq!(credentials.password(), PASS);
}

fn manual_sample(primary_select: &str, reverse_primary_members: bool) -> Config {
    let primary_members = if reverse_primary_members {
        json!(["http-auth", "socks-noauth"])
    } else {
        json!(["socks-noauth", "http-auth"])
    };
    ok(manual_root(
        json!([
            auth_node("http-auth", USER, PASS),
            node("socks-noauth", "socks5", "127.0.0.1", 11080),
            node("socks-ipv6", "socks5", "2001:0DB8::1", 11081),
        ]),
        json!([
            group("primary", primary_members, primary_select),
            group("nested", json!(["primary", "socks-ipv6"]), "primary"),
            group("auth-last", json!(["socks-ipv6", "http-auth"]), "http-auth"),
        ]),
        json!([
            "DOMAIN,primary.invalid,primary",
            "DOMAIN,nested.invalid,nested",
            "DOMAIN,auth.invalid,http-auth",
            "DOMAIN,last.invalid,auth-last",
            "DOMAIN,refused.invalid,REJECT",
            "DOMAIN,direct.invalid,DIRECT",
            "MATCH,primary",
        ]),
    ))
}

// ---------------------------------------------------------------------------
// C1 / ADR-0028: where target and proxy-node names are resolved.
// ---------------------------------------------------------------------------

#[test]
fn c1_plan_exposes_only_the_proxy_node_domain_and_never_resolves_the_target() {
    let config = ok(enabled_root(
        json!([
            auth_node("proxy-domain", "synthetic-dns-user", "synthetic-dns-pass"),
            node("proxy-v4", "socks5", "127.0.0.1", 11080),
            node("proxy-v6", "socks5", "2001:0DB8::1", 11081),
        ]),
        json!([
            "DOMAIN,target.example.test,proxy-domain",
            "IP-CIDR,203.0.113.0/24,proxy-v4,no-resolve",
            "IP-CIDR6,2001:db8::/32,proxy-v6,no-resolve",
            "DOMAIN,blocked.example.test,REJECT",
            "DOMAIN,direct.example.test,DIRECT",
            "MATCH,proxy-domain",
        ]),
    ));

    let decision = config
        .decide("Target.Example.TEST.", 8443)
        .expect("normalized DNS target");
    assert_eq!(decision.action, Action::NamedProxy);
    assert_eq!(decision.target, "proxy-domain");
    assert_eq!(decision.rule, "DOMAIN,target.example.test,proxy-domain");
    assert_eq!(decision.rule_index, Some(1));
    assert_eq!(decision.host, "target.example.test");
    assert_eq!(decision.port, 8443);
    assert_eq!(
        serde_json::to_value(&decision).unwrap(),
        json!({
            "action": "NAMED_PROXY",
            "target": "proxy-domain",
            "rule": "DOMAIN,target.example.test,proxy-domain",
            "rule_index": 1,
            "host": "target.example.test",
            "port": 8443,
        })
    );
    let rendered_decision = format!("{decision:?}|{}", serde_json::to_string(&decision).unwrap());
    assert_absent(
        "DNS target decision",
        &rendered_decision,
        &[
            "synthetic-dns-user",
            "synthetic-dns-pass",
            "proxy.example.test",
            "18080",
            "11080",
            "11081",
        ],
    );

    let endpoint = named_endpoint(config.resolve_plan(&decision).expect("resolved plan"));
    assert_eq!(endpoint.name(), "proxy-domain");
    assert_eq!(endpoint.protocol(), OutboundProtocol::HttpConnect);
    // The only domain a runtime may resolve is the configured proxy server.
    assert_eq!(endpoint.host(), "proxy.example.test");
    assert_eq!(endpoint.port(), 18080);
    assert_eq!(
        endpoint.credentials().map(|c| (c.username(), c.password())),
        Some(("synthetic-dns-user", "synthetic-dns-pass"))
    );
    assert_eq!(
        config.route_plan("Target.Example.TEST.", 8443),
        Ok(RoutePlan::NamedProxy(endpoint.clone()))
    );
    let rendered_plan = format!("{endpoint:?}|{:?}", RoutePlan::NamedProxy(endpoint.clone()));
    assert_absent(
        "proxy-domain plan",
        &rendered_plan,
        &[
            "target.example.test",
            "8443",
            "synthetic-dns-user",
            "synthetic-dns-pass",
        ],
    );

    // An IPv4 target is matched and carried as an address; no proxy-node field
    // is derived from it. The receiver asks DNS only for 127.0.0.1.
    let ipv4 = config.decide("203.0.113.42", 443).expect("IPv4 target");
    assert_eq!(
        (ipv4.action.clone(), ipv4.target.as_str()),
        (Action::NamedProxy, "proxy-v4")
    );
    assert_eq!(ipv4.host, "203.0.113.42");
    assert_eq!(ipv4.port, 443);
    let endpoint_v4 = named_endpoint(config.resolve_plan(&ipv4).expect("IPv4 target plan"));
    assert_eq!(endpoint_v4.name(), "proxy-v4");
    assert_eq!(endpoint_v4.protocol(), OutboundProtocol::Socks5);
    assert_eq!(
        (endpoint_v4.host(), endpoint_v4.port()),
        ("127.0.0.1", 11080)
    );
    assert!(endpoint_v4.credentials().is_none());
    let rendered_v4 = format!(
        "{endpoint_v4:?}|{:?}",
        RoutePlan::NamedProxy(endpoint_v4.clone())
    );
    assert_absent("IPv4 target plan", &rendered_v4, &["203.0.113.42", "443"]);

    // Bracketed IPv6 is normalized for policy only; the selected proxy node is
    // a separate IPv6 literal and the target never appears in the plan.
    let ipv6 = config
        .decide("[2001:0DB8:0:0::5]", 9443)
        .expect("IPv6 target");
    assert_eq!(
        (ipv6.action.clone(), ipv6.target.as_str()),
        (Action::NamedProxy, "proxy-v6")
    );
    assert_eq!(ipv6.host, "2001:db8::5");
    assert_eq!(ipv6.port, 9443);
    let endpoint_v6 = named_endpoint(config.resolve_plan(&ipv6).expect("IPv6 target plan"));
    assert_eq!(endpoint_v6.name(), "proxy-v6");
    assert_eq!(endpoint_v6.protocol(), OutboundProtocol::Socks5);
    assert_eq!(
        (endpoint_v6.host(), endpoint_v6.port()),
        ("2001:db8::1", 11081)
    );
    let rendered_v6 = format!(
        "{endpoint_v6:?}|{:?}",
        RoutePlan::NamedProxy(endpoint_v6.clone())
    );
    assert_absent("IPv6 target plan", &rendered_v6, &["2001:db8::5", "9443"]);

    for (host, expected) in [
        ("blocked.example.test", Action::Reject),
        ("direct.example.test", Action::Direct),
    ] {
        let decision = config.decide(host, 443).expect("builtin/direct decision");
        assert_eq!(decision.action, expected, "{host}");
        let expected_plan = if expected == Action::Reject {
            RoutePlan::Reject
        } else {
            RoutePlan::Direct
        };
        assert_eq!(config.resolve_plan(&decision), Ok(expected_plan));
    }
}

#[test]
fn c1_invalid_targets_fail_generically_and_do_not_disturb_legacy_decisions() {
    let config = ok(enabled_root(
        json!([node("proxy", "http", "proxy.example.test", 18080)]),
        json!(["MATCH,proxy"]),
    ));
    let long = format!("{}.invalid", "a".repeat(250));
    let invalid_hosts = [
        ("empty", String::new()),
        ("blank", "   ".to_owned()),
        ("space secret", "bad host.synthetic-secret".to_owned()),
        (
            "control secret",
            "sentinel.invalid\u{0007}synthetic-secret".to_owned(),
        ),
        ("too long", format!("{long}.synthetic-secret")),
        ("unclosed bracket", "[2001:db8::1".to_owned()),
        ("userinfo", "synthetic-secret@target.invalid".to_owned()),
        (
            "scheme/path",
            "https://target.invalid/synthetic-secret".to_owned(),
        ),
        ("leading dot", ".synthetic-secret.invalid".to_owned()),
    ];
    for (context, host) in invalid_hosts {
        let err = match config.decide(&host, 443) {
            Ok(decision) => panic!("{context}: unexpected decision {decision:?}"),
            Err(err) => err,
        };
        assert_eq!(err.code, "INVALID_HOST", "{context}");
        let rendered = route_error_text(&err);
        assert_absent(
            context,
            &rendered,
            &["synthetic-secret", "proxy.example.test"],
        );
        let err = config
            .route_plan(&host, 443)
            .expect_err("invalid host has no plan");
        assert_eq!(err.code, "INVALID_HOST", "{context}");
        assert_absent(
            context,
            &route_error_text(&err),
            &["synthetic-secret", "proxy.example.test"],
        );
    }

    let port_err = config
        .decide("zero-port.synthetic-secret", 0)
        .expect_err("route validity is independent of matching order");
    assert_eq!(port_err.code, "INVALID_PORT");
    assert_absent(
        "zero port",
        &route_error_text(&port_err),
        &[
            "zero-port.synthetic-secret",
            "synthetic-secret",
            "proxy.example.test",
        ],
    );
    let port_err = config
        .route_plan("target.example.test", 0)
        .expect_err("port zero refused");
    assert_eq!(port_err.code, "INVALID_PORT");
    assert_absent(
        "port error",
        &route_error_text(&port_err),
        &["target.example.test", "synthetic-secret"],
    );

    let unknown_rule = enabled_root(
        json!([auth_node("http-auth", USER, PASS)]),
        json!([
            "DOMAIN,unknown-target.invalid,synthetic-ghost-target",
            "MATCH,DIRECT"
        ]),
    );
    let err = expect_config_error(
        unknown_rule,
        "UNKNOWN_TARGET",
        &[
            "synthetic-ghost-target",
            "unknown-target.invalid",
            USER.trim(),
            PASS.trim(),
        ],
        "enabled unknown named target",
    );
    assert_eq!(err.rule_index, Some(1));

    // Legacy (no opt-in) still decides direct/reject/normalized host identically.
    let legacy = ok(json!({
        "mode": "rule",
        "mixed-port": 0,
        "proxies": [node("legacy-node", "http", "127.0.0.1", 18080)],
        "rules": [
            "DOMAIN,direct.invalid,DIRECT",
            "DOMAIN,refused.invalid,REJECT",
            "DOMAIN,named.invalid,legacy-node",
            "MATCH,DIRECT",
        ],
    }));
    let direct = legacy
        .decide("Direct.Invalid.", 8443)
        .expect("legacy direct");
    assert_eq!(
        (direct.action.clone(), direct.host.as_str()),
        (Action::Direct, "direct.invalid")
    );
    assert_eq!(legacy.resolve_plan(&direct), Ok(RoutePlan::Direct));
    let refused = legacy
        .decide("refused.invalid", 443)
        .expect("legacy reject");
    assert_eq!(refused.action, Action::Reject);
    assert_eq!(legacy.resolve_plan(&refused), Ok(RoutePlan::Reject));
    let declared = legacy
        .decide("named.invalid", 443)
        .expect("legacy declared");
    assert_eq!(declared.action, Action::UnsupportedTarget);
    assert_eq!(
        legacy.resolve_plan(&declared).unwrap_err().code,
        "UNSUPPORTED_TARGET"
    );
}

// ---------------------------------------------------------------------------
// C2 / ADR-0029: explicit companion opt-in and manual selection.
// ---------------------------------------------------------------------------

#[test]
fn c2_manual_profile_requires_both_exact_opt_ins_and_legacy_ignores_selection() {
    // No s5-outbound: s5-select is an ignored unknown section, even if it
    // names the exact candidate profile and groups look executable.
    let legacy_value = json!({
        "mode": "rule",
        "mixed-port": 0,
        "s5-select": MANUAL_PROFILE,
        "proxies": [{"name": "legacy-node", "type": "http", "server": "127.0.0.1", "port": 18080}],
        "proxy-groups": [group("legacy-group", json!(["legacy-node"]), "legacy-node")],
        "rules": [
            "DOMAIN,node.invalid,legacy-node",
            "DOMAIN,group.invalid,legacy-group",
            "DOMAIN,direct.invalid,DIRECT",
            "MATCH,DIRECT",
        ],
    });
    let legacy = ok(legacy_value.clone());
    let summary = legacy.summary();
    assert_eq!(summary.ignored_sections, vec!["s5-select".to_owned()]);
    assert!(summary
        .warnings
        .iter()
        .any(|w| w.contains("section 's5-select'")));
    assert_eq!(summary.declared_outbounds.len(), 2);
    assert!(summary
        .declared_outbounds
        .iter()
        .all(|d| d.group == (d.name == "legacy-group")));
    assert_eq!(
        legacy.decide("node.invalid", 443).unwrap().action,
        Action::UnsupportedTarget
    );
    let group_decision = legacy.decide("group.invalid", 443).unwrap();
    assert_eq!(group_decision.action, Action::UnsupportedTarget);
    assert_eq!(group_decision.target, "legacy-group");
    assert_eq!(
        legacy.resolve_plan(&group_decision).unwrap_err().code,
        "UNSUPPORTED_TARGET"
    );
    assert_eq!(
        legacy.decide("direct.invalid", 443).unwrap().action,
        Action::Direct
    );

    // Explicit null s5-outbound is still legacy mode; s5-select cannot stand alone.
    let mut root = legacy_value;
    root["s5-outbound"] = Value::Null;
    let null_legacy = ok(root);
    assert_eq!(
        null_legacy.summary().ignored_sections,
        vec!["s5-select".to_owned()]
    );
    assert_eq!(
        null_legacy.decide("group.invalid", 443).unwrap().action,
        Action::UnsupportedTarget
    );

    let valid_root = manual_root(
        json!([auth_node("http-auth", USER, PASS)]),
        json!([group("primary", json!(["http-auth"]), "http-auth")]),
        json!(["MATCH,primary"]),
    );
    // Absent, null and empty proxy-groups all mean no groups, preserving the
    // named-only shape. Rules may then target only executable nodes, never a
    // group that was not declared.
    let no_groups_root = manual_root(
        json!([auth_node("http-auth", USER, PASS)]),
        json!([]),
        json!(["MATCH,http-auth"]),
    );
    let mut absent = no_groups_root.clone();
    absent.as_object_mut().unwrap().remove("proxy-groups");
    let absent_config = ok(absent);
    let mut null_groups = no_groups_root.clone();
    null_groups["proxy-groups"] = Value::Null;
    assert_eq!(absent_config, ok(null_groups));
    let no_groups_decision = absent_config.decide("any.invalid", 443).unwrap();
    assert_eq!(no_groups_decision.action, Action::NamedProxy);
    assert_eq!(no_groups_decision.target, "http-auth");
    assert_eq!(absent_config, ok(no_groups_root));
    // Dropping a group while keeping a rule that refers to it is not silently
    // accepted as a node; rule references remain strict.
    let mut orphan_rule = valid_root;
    orphan_rule.as_object_mut().unwrap().remove("proxy-groups");
    expect_config_error(
        orphan_rule,
        "UNKNOWN_TARGET",
        &["http-auth", USER.trim(), PASS.trim()],
        "rule targets an undeclared group",
    );

    let bad_profiles = [
        json!("manual-select-v1-synthetic-secret"),
        json!("MANUAL-SELECT-V1"),
        json!(" manual-select-v1"),
        json!("manual-select-v1 "),
        json!(""),
        Value::Null,
        json!(true),
        json!(false),
        json!(1),
        json!([]),
        json!({}),
        json!(["manual-select-v1"]),
    ];
    for (i, bad) in bad_profiles.into_iter().enumerate() {
        let mut root = manual_root(
            json!([auth_node("http-auth", USER, PASS)]),
            json!([group("primary", json!(["http-auth"]), "http-auth")]),
            json!(["MATCH,primary"]),
        );
        root["s5-select"] = bad;
        expect_config_error(
            root,
            "UNSUPPORTED_S5_SELECT_PROFILE",
            &[
                "synthetic-secret",
                "manual-select-v1-synthetic-secret",
                USER.trim(),
                PASS.trim(),
            ],
            &format!("invalid s5-select case {i}"),
        );
    }
}

#[test]
fn c2_nested_explicit_selection_table_resolves_only_final_named_endpoints() {
    let config = manual_sample("http-auth", false);
    let cases = [
        (
            "primary.invalid",
            Action::NamedProxy,
            "primary",
            "DOMAIN,primary.invalid,primary",
            Some(1),
            Some("http-auth"),
        ),
        (
            "nested.invalid",
            Action::NamedProxy,
            "nested",
            "DOMAIN,nested.invalid,nested",
            Some(2),
            Some("http-auth"),
        ),
        (
            "auth.invalid",
            Action::NamedProxy,
            "http-auth",
            "DOMAIN,auth.invalid,http-auth",
            Some(3),
            Some("http-auth"),
        ),
        (
            "last.invalid",
            Action::NamedProxy,
            "auth-last",
            "DOMAIN,last.invalid,auth-last",
            Some(4),
            Some("http-auth"),
        ),
        (
            "refused.invalid",
            Action::Reject,
            "REJECT",
            "DOMAIN,refused.invalid,REJECT",
            Some(5),
            None,
        ),
        (
            "direct.invalid",
            Action::Direct,
            "DIRECT",
            "DOMAIN,direct.invalid,DIRECT",
            Some(6),
            None,
        ),
        (
            "unmatched.invalid",
            Action::NamedProxy,
            "primary",
            "MATCH,primary",
            Some(7),
            Some("http-auth"),
        ),
    ];
    for (input_host, action, target, rule, index, endpoint_name) in cases {
        let input = format!("{input_host}.");
        let decision = config.decide(&input, 443).expect("manual policy decision");
        assert_eq!(decision.action, action, "{input_host}");
        assert_eq!(decision.target, target, "{input_host}");
        assert_eq!(decision.rule, rule, "{input_host}");
        assert_eq!(decision.rule_index, index, "{input_host}");
        assert_eq!(decision.host, input_host);
        assert_eq!(decision.port, 443);
        let serialized = serde_json::to_value(&decision).unwrap();
        assert_eq!(
            serialized["action"],
            json!(match action {
                Action::NamedProxy => "NAMED_PROXY",
                Action::Reject => "REJECT",
                Action::Direct => "DIRECT",
                _ => unreachable!(),
            })
        );
        assert_eq!(serialized["target"], json!(target));
        let rendered_decision = format!("{decision:?}|{serialized}");
        assert_absent(
            "decision redaction",
            &rendered_decision,
            &[
                USER.trim(),
                PASS.trim(),
                "proxy.example.test",
                "18080",
                "11080",
                "11081",
                "2001:db8::1",
            ],
        );

        let plan = config
            .resolve_plan(&decision)
            .expect("plan for genuine decision");
        assert_eq!(
            plan,
            config
                .route_plan(&input, 443)
                .expect("route plan convenience")
        );
        match endpoint_name {
            Some("http-auth") => {
                let endpoint = named_endpoint(plan.clone());
                assert_auth_endpoint(&endpoint);
                let rendered = format!("{plan:?}");
                assert_absent(
                    "authenticated endpoint redaction",
                    &rendered,
                    &[
                        USER.trim(),
                        PASS.trim(),
                        "synthetic-user-alpha",
                        "synthetic-pass-omega",
                    ],
                );
            }
            None => {
                let expected = if action == Action::Reject {
                    RoutePlan::Reject
                } else {
                    RoutePlan::Direct
                };
                assert_eq!(plan, expected);
            }
            _ => unreachable!(),
        }
    }

    // Changing only the explicit select value changes resolution, proving that
    // neither first-candidate order nor any other candidate is chosen automatically.
    let alternate = manual_sample("socks-noauth", false);
    let primary = config.decide("primary.invalid", 443).unwrap();
    let alternate_primary = alternate.decide("primary.invalid", 443).unwrap();
    assert_ne!(config, alternate);
    assert_eq!(
        primary, alternate_primary,
        "decisions carry only policy fields"
    );
    assert_eq!(
        config.summary().declared_outbounds,
        alternate.summary().declared_outbounds
    );
    let alternate_endpoint = named_endpoint(alternate.resolve_plan(&alternate_primary).unwrap());
    assert_eq!(alternate_endpoint.name(), "socks-noauth");
    assert_eq!(alternate_endpoint.protocol(), OutboundProtocol::Socks5);
    assert_eq!(
        (alternate_endpoint.host(), alternate_endpoint.port()),
        ("127.0.0.1", 11080)
    );
    assert!(alternate_endpoint.credentials().is_none());
    for (host, expected_name) in [
        ("primary.invalid", "socks-noauth"),
        ("nested.invalid", "socks-noauth"),
        ("auth.invalid", "http-auth"),
        ("last.invalid", "http-auth"),
        ("unmatched.invalid", "socks-noauth"),
    ] {
        let endpoint = named_endpoint(alternate.route_plan(host, 443).unwrap());
        assert_eq!(endpoint.name(), expected_name, "{host}");
    }
    assert_eq!(
        alternate.route_plan("nested.invalid", 443),
        Ok(RoutePlan::NamedProxy(alternate_endpoint.clone()))
    );

    // Candidate ordering is not a policy input: reversed membership with the
    // same explicit select yields the same decision and endpoint.
    let reversed = manual_sample("http-auth", true);
    assert_ne!(config, reversed);
    assert_eq!(
        decision_and_plan_oracle(&config, "nested.invalid"),
        decision_and_plan_oracle(&reversed, "nested.invalid")
    );
    assert_eq!(config.summary(), reversed.summary());

    let summary = config.summary();
    assert!(summary.ignored_sections.is_empty());
    assert!(
        summary.warnings.is_empty(),
        "enabled config must not warn as declarations: {:?}",
        summary.warnings
    );
    let declared: Vec<(&str, &str, bool)> = summary
        .declared_outbounds
        .iter()
        .map(|d| (d.name.as_str(), d.kind.as_str(), d.group))
        .collect();
    assert_eq!(
        declared,
        vec![
            ("http-auth", "http", false),
            ("socks-noauth", "socks5", false),
            ("socks-ipv6", "socks5", false),
            ("primary", "select", true),
            ("nested", "select", true),
            ("auth-last", "select", true),
        ]
    );
    let summary_json = serde_json::to_value(&summary).unwrap();
    let keys: Vec<&str> = summary_json
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(
        keys.len(),
        9,
        "ConfigSummary serialized shape remains the old nine keys"
    );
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
    let rendered = format!(
        "{config:?}|{}|{:?}|{}",
        serde_json::to_string(&summary).unwrap(),
        summary,
        serde_json::to_string(&summary_json).unwrap(),
    );
    assert_absent(
        "config and summary redaction",
        &rendered,
        &[
            USER.trim(),
            PASS.trim(),
            "synthetic-user-alpha",
            "synthetic-pass-omega",
        ],
    );
}

// Transparent helper comparing the same two public observations for ordering.
fn decision_and_plan_oracle(config: &Config, host: &str) -> (Value, OutboundEndpoint) {
    let decision = config.decide(host, 443).unwrap();
    let endpoint = named_endpoint(config.resolve_plan(&decision).unwrap());
    (serde_json::to_value(&decision).unwrap(), endpoint)
}

fn select_group_error_cases() -> Vec<(&'static str, Value, &'static str)> {
    let mut cases: Vec<(&'static str, Value, &'static str)> = Vec::new();
    // Group container and fields.
    cases.push((
        "scalar container",
        json!("synthetic-container-secret"),
        "INVALID_CONFIG",
    ));
    cases.push((
        "nonmapping item",
        json!(["synthetic-item-secret"]),
        "INVALID_PROXY_GROUP",
    ));
    let mut unknown = group("valid", json!(["node-a"]), "node-a");
    unknown["url"] = json!("https://synthetic-field-secret.invalid");
    cases.push((
        "unknown url field",
        json!([unknown]),
        "UNSUPPORTED_PROXY_GROUP_FIELD",
    ));
    let mut unknown = group("valid", json!(["node-a"]), "node-a");
    unknown["health-check"] = json!({"synthetic-field-secret": true});
    cases.push((
        "unknown health field",
        json!([unknown]),
        "UNSUPPORTED_PROXY_GROUP_FIELD",
    ));
    let mut unknown = group("valid", json!(["node-a"]), "node-a");
    unknown["synthetic-field-secret"] = json!(true);
    cases.push((
        "unknown arbitrary field",
        json!([unknown]),
        "UNSUPPORTED_PROXY_GROUP_FIELD",
    ));
    cases
}

#[test]
fn c2_group_container_fields_and_types_are_strictly_redacted() {
    for (context, groups, code) in select_group_error_cases() {
        expect_groups_error(
            groups,
            code,
            &[
                "synthetic-container-secret",
                "synthetic-item-secret",
                "synthetic-field-secret",
            ],
            context,
        );
    }

    // Names: whitespace, commas, controls, non-ASCII and overlength are all invalid.
    let long = "n".repeat(65);
    for (i, bad_name) in [
        json!(""),
        json!(" leading"),
        json!("trailing "),
        json!("bad,comma"),
        json!("synthetic-group-secret\u{0007}"),
        json!("synthetic-group-secret group"),
        json!("组-synthetic-group-secret"),
        json!(long),
        json!(null),
        json!(42),
        json!(true),
        json!(["x"]),
    ]
    .into_iter()
    .enumerate()
    {
        let g = group("temporary", json!(["node-a"]), "node-a");
        let mut g = g;
        g["name"] = bad_name;
        expect_groups_error(
            json!([g]),
            "INVALID_GROUP_NAME",
            &["synthetic-group-secret", &long],
            &format!("invalid group name {i}"),
        );
    }
    let mut missing_name = group("temporary", json!(["node-a"]), "node-a");
    missing_name.as_object_mut().unwrap().remove("name");
    expect_groups_error(
        json!([missing_name]),
        "INVALID_GROUP_NAME",
        &[],
        "missing group name",
    );

    for reserved in [
        "DIRECT",
        "direct",
        "Reject",
        "REJECT-DROP",
        "Pass",
        "compatible",
        "GLOBAL",
    ] {
        expect_groups_error(
            json!([group(reserved, json!(["node-a"]), "node-a")]),
            "RESERVED_GROUP_NAME",
            &[reserved],
            "reserved group name",
        );
    }

    // Type must be exactly select; URL-test/fallback/load-balance are not accepted.
    for (i, bad_type) in [
        None,
        Some(Value::Null),
        Some(json!(true)),
        Some(json!(7)),
        Some(json!("Select")),
        Some(json!("url-test")),
        Some(json!("fallback")),
        Some(json!("load-balance")),
        Some(json!("synthetic-type-secret")),
    ]
    .into_iter()
    .enumerate()
    {
        let mut g = group("g", json!(["node-a"]), "node-a");
        match bad_type.unwrap_or(Value::Null) {
            Value::Null => {
                g.as_object_mut().unwrap().remove("type");
                expect_groups_error(
                    json!([g.clone()]),
                    "UNSUPPORTED_PROXY_GROUP_TYPE",
                    &["synthetic-type-secret"],
                    &format!("missing group type {i}"),
                );
            }
            v => {
                g["type"] = v;
                expect_groups_error(
                    json!([g]),
                    "UNSUPPORTED_PROXY_GROUP_TYPE",
                    &["synthetic-type-secret"],
                    &format!("invalid group type {i}"),
                );
            }
        }
    }
}

#[test]
fn c2_group_members_selection_duplicates_and_cycles_fail_generically() {
    for (context, g) in [
        (
            "missing proxies",
            json!({"name":"g","type":"select","select":"node-a"}),
        ),
        (
            "null proxies",
            json!({"name":"g","type":"select","proxies":null,"select":"node-a"}),
        ),
        (
            "empty proxies",
            json!({"name":"g","type":"select","proxies":[],"select":"node-a"}),
        ),
    ] {
        expect_groups_error(json!([g]), "EMPTY_PROXY_GROUP", &[], context);
    }
    let long = "m".repeat(65);
    for (i, bad_members) in [
        json!("synthetic-members-secret"),
        json!(7),
        json!(true),
        json!({"synthetic-members-secret": ["node-a"]}),
    ]
    .into_iter()
    .enumerate()
    {
        let mut g = group("g", json!(["node-a"]), "node-a");
        g["proxies"] = bad_members;
        expect_groups_error(
            json!([g]),
            "INVALID_GROUP_CANDIDATES",
            &["synthetic-members-secret"],
            &format!("invalid members container {i}"),
        );
    }
    for (i, bad_member) in [
        json!(null),
        json!(3),
        json!(false),
        json!(["node-a"]),
        json!({"synthetic-member-secret": true}),
        json!(""),
        json!(" "),
        json!("bad member"),
        json!("bad,member"),
        json!("synthetic-member-secret\u{0007}"),
        json!(long),
        json!("组"),
    ]
    .into_iter()
    .enumerate()
    {
        let mut g = group("g", json!(["node-a"]), "node-a");
        g["proxies"] = json!([bad_member]);
        expect_groups_error(
            json!([g]),
            "INVALID_GROUP_MEMBER",
            &["synthetic-member-secret", &long],
            &format!("invalid member {i}"),
        );
    }
    for reserved in [
        "DIRECT",
        "Reject",
        "reject-drop",
        "Pass",
        "COMPATIBLE",
        "global",
    ] {
        expect_groups_error(
            json!([group("g", json!(["node-a", reserved]), "node-a")]),
            "RESERVED_GROUP_MEMBER",
            &[reserved],
            "reserved member reference",
        );
    }
    expect_groups_error(
        json!([group("g", json!(["node-a", "node-a"]), "node-a")]),
        "DUPLICATE_GROUP_MEMBER",
        &[],
        "duplicate candidate reference",
    );
    for ghost in ["synthetic-ghost-member", "NODE-A", "unknown-group"] {
        expect_groups_error(
            json!([group("g", json!(["node-a", ghost]), "node-a")]),
            "UNKNOWN_GROUP_MEMBER",
            &[ghost],
            "unknown candidate reference",
        );
    }
    // Duplicate group name and collision with a node name are both rejected.
    for groups in [
        json!([
            group("dup", json!(["node-a"]), "node-a"),
            group("dup", json!(["node-a"]), "node-a")
        ]),
        json!([group("node-a", json!(["node-a"]), "node-a")]),
        json!([group("node-b", json!(["node-b"]), "node-b")]),
    ] {
        expect_groups_error(
            groups,
            "DUPLICATE_GROUP_NAME",
            &[],
            "duplicate group/node namespace",
        );
    }

    // Selection is required, exact, and must be an actual member.
    for (i, bad_select) in [
        None,
        Some(Value::Null),
        Some(json!(true)),
        Some(json!(1)),
        Some(json!(["node-a"])),
        Some(json!("")),
        Some(json!(" ")),
        Some(json!(" node-a")),
        Some(json!("node-a ")),
        Some(json!("synthetic-select-secret\u{0007}")),
        Some(json!(long)),
    ]
    .into_iter()
    .enumerate()
    {
        let mut g = group("g", json!(["node-a"]), "node-a");
        match bad_select {
            None => {
                g.as_object_mut().unwrap().remove("select");
            }
            Some(v) => g["select"] = v,
        }
        expect_groups_error(
            json!([g]),
            "INVALID_GROUP_SELECTION",
            &["synthetic-select-secret", &long],
            &format!("invalid select {i}"),
        );
    }
    for selected in ["node-b", "DIRECT", "synthetic-ghost-selection"] {
        expect_groups_error(
            json!([group("g", json!(["node-a"]), selected)]),
            "SELECTION_NOT_CANDIDATE",
            &["synthetic-ghost-selection"],
            "selection outside explicit candidate list",
        );
    }

    // Cycles are rejected for the complete declared group graph even when an
    // edge is not on any selected path or no rule reaches the cycle.
    expect_groups_error(
        json!([group("self", json!(["node-a", "self"]), "node-a")]),
        "CYCLIC_PROXY_GROUP",
        &["self"],
        "selected node but cyclic unselected self edge",
    );
    expect_groups_error(
        json!([
            group("g1", json!(["node-a", "g2"]), "node-a"),
            group("g2", json!(["g1"]), "g1"),
        ]),
        "CYCLIC_PROXY_GROUP",
        &["g1", "g2"],
        "two-group cycle",
    );
}

#[test]
fn c2_manual_group_bounds_forward_references_and_case_sensitive_names() {
    assert_eq!(yone_core::MANUAL_SELECT_V1_PROFILE, MANUAL_PROFILE);
    assert_eq!(yone_core::MAX_SELECT_GROUPS, 256);
    assert_eq!(yone_core::MAX_SELECT_GROUP_MEMBERS, 256);
    let max_name = "n".repeat(64);
    let max_group = "g".repeat(64);
    let root = manual_root(
        json!([
            node(&max_name, "http", "127.0.0.1", 18080),
            node("case-target", "socks5", "127.0.0.1", 11080),
            node("node-b", "socks5", "127.0.0.1", 11081),
        ]),
        json!([
            group(&max_group, json!([max_name.as_str()]), &max_name),
            group("forward", json!(["later", "case-target"]), "later"),
            group("later", json!(["node-b"]), "node-b"),
            group("Upper", json!(["case-target"]), "case-target"),
            group("upper", json!(["node-b"]), "node-b"),
        ]),
        json!(["MATCH,forward"]),
    );
    let parsed = ok(root);
    let decision = parsed.decide("forward.invalid", 443).unwrap();
    assert_eq!(decision.target, "forward");
    let endpoint = named_endpoint(parsed.resolve_plan(&decision).unwrap());
    assert_eq!(endpoint.name(), "node-b");
    let max_config = ok(manual_root(
        json!([node(&max_name, "http", "127.0.0.1", 18080)]),
        json!([group(&max_group, json!([max_name.as_str()]), &max_name)]),
        json!([format!("MATCH,{max_group}")]),
    ));
    let max_decision = max_config.decide("any.invalid", 443).unwrap();
    assert_eq!(max_decision.target, max_group);
    assert_eq!(
        named_endpoint(max_config.resolve_plan(&max_decision).unwrap()).name(),
        max_name
    );

    // Exactly 256 groups parse; declarations include the node and all 256 groups.
    let groups_256: Vec<Value> = (0..256)
        .map(|i| group(&format!("g-{i}"), json!(["node-a"]), "node-a"))
        .collect();
    let cfg_256 = ok(manual_root(
        json!([node("node-a", "http", "127.0.0.1", 18080)]),
        Value::Array(groups_256.clone()),
        json!(["MATCH,g-255"]),
    ));
    assert_eq!(cfg_256.summary().declared_outbounds.len(), 257);
    assert_eq!(
        cfg_256
            .summary()
            .declared_outbounds
            .iter()
            .filter(|d| d.group)
            .count(),
        256
    );
    assert_eq!(
        named_endpoint(cfg_256.route_plan("any.invalid", 443).unwrap()).name(),
        "node-a"
    );
    let mut groups_257 = groups_256;
    groups_257.push(group("g-256", json!(["node-a"]), "node-a"));
    expect_config_error(
        manual_root(
            json!([node("node-a", "http", "127.0.0.1", 18080)]),
            Value::Array(groups_257),
            json!(["MATCH,g-255"]),
        ),
        "TOO_MANY_PROXY_GROUPS",
        &["g-256"],
        "257 manual groups",
    );

    // Exactly 256 distinct references are allowed in one group.
    let nodes_256: Vec<Value> = (0..256)
        .map(|i| node(&format!("n-{i:03}"), "socks5", "127.0.0.1", 11080))
        .collect();
    let names_256: Vec<Value> = (0..256).map(|i| json!(format!("n-{i:03}"))).collect();
    let wide_ok = ok(manual_root(
        Value::Array(nodes_256.clone()),
        json!([group("wide", Value::Array(names_256.clone()), "n-255")]),
        json!(["MATCH,wide"]),
    ));
    assert_eq!(
        named_endpoint(wide_ok.route_plan("any.invalid", 443).unwrap()).name(),
        "n-255"
    );
    assert_eq!(wide_ok.summary().declared_outbounds.len(), 257);
    let mut names_257 = names_256;
    names_257.push(json!("anchor"));
    expect_config_error(
        manual_root(
            Value::Array(nodes_256),
            json!([
                group("anchor", json!(["n-000"]), "n-000"),
                group("wide", Value::Array(names_257), "n-255"),
            ]),
            json!(["MATCH,wide"]),
        ),
        "TOO_MANY_GROUP_MEMBERS",
        &["anchor"],
        "257 candidate references",
    );
}

#[test]
fn c2_forged_decisions_are_rejected_and_direct_mode_still_short_circuits() {
    let config = manual_sample("http-auth", false);
    let genuine = config
        .decide("primary.invalid", 443)
        .expect("genuine decision");
    let plan = config.resolve_plan(&genuine).expect("genuine plan");
    assert_eq!(named_endpoint(plan).name(), "http-auth");

    let mut forgeries: Vec<(&str, yone_core::Decision)> = Vec::new();
    let mut d = genuine.clone();
    d.target = "http-auth".to_owned();
    forgeries.push(("bypass selected group with final node target", d));
    let mut d = genuine.clone();
    d.target = "nested".to_owned();
    forgeries.push(("replace target group", d));
    let mut d = genuine.clone();
    d.action = Action::Direct;
    forgeries.push(("replace action with Direct", d));
    let mut d = genuine.clone();
    d.action = Action::Reject;
    forgeries.push(("replace action with Reject", d));
    let mut d = genuine.clone();
    d.action = Action::UnsupportedTarget;
    forgeries.push(("replace action with legacy unsupported", d));
    let mut d = genuine.clone();
    d.rule = "DOMAIN,primary.invalid,DIRECT".to_owned();
    forgeries.push(("replace matched rule text", d));
    let mut d = genuine.clone();
    d.rule_index = Some(2);
    forgeries.push(("replace rule index", d));
    let mut d = genuine.clone();
    d.rule_index = None;
    forgeries.push(("omit rule index", d));
    let mut d = genuine.clone();
    d.host = "nested.invalid".to_owned();
    forgeries.push(("replace normalized host", d));

    for (context, forged) in &forgeries {
        let err = match config.resolve_plan(forged) {
            Ok(plan) => panic!("{context}: forged decision resolved to {plan:?}"),
            Err(err) => err,
        };
        assert_eq!(err.code, "INVALID_DECISION", "{context}");
        let rendered = route_error_text(&err);
        assert_absent(
            context,
            &rendered,
            &[
                USER.trim(),
                PASS.trim(),
                "primary.invalid",
                "nested.invalid",
                "http-auth",
                "synthetic-secret",
            ],
        );
    }
    let mut d = genuine.clone();
    d.target = "synthetic-credential-target".to_owned();
    let err = config.resolve_plan(&d).unwrap_err();
    assert_eq!(err.code, "INVALID_DECISION");
    assert_absent(
        "forged target redaction",
        &route_error_text(&err),
        &["synthetic-credential-target", USER.trim(), PASS.trim()],
    );
    let mut d = genuine.clone();
    d.action = Action::NamedProxy;
    d.target = "DIRECT".to_owned();
    assert_eq!(
        config.resolve_plan(&d).unwrap_err().code,
        "INVALID_DECISION"
    );

    // Honest limit: Decision is plain serializable policy data with no
    // issuance token. Under this catch-all MATCH policy every valid port is
    // matched, so a copy with only port replaced is exactly what a fresh
    // decide(host, 8443) returns and is accepted by design. It still resolves
    // through the receiver's explicit select chain, never a target shortcut.
    let mut another_port = genuine.clone();
    another_port.port = 8443;
    assert_eq!(
        config.decide("primary.invalid", 8443).unwrap(),
        another_port
    );
    let endpoint = named_endpoint(config.resolve_plan(&another_port).unwrap());
    assert_auth_endpoint(&endpoint);

    // Decision equality is receiver-policy based, not a config identity token.
    // The same policy fields always resolve through the receiving Config's
    // explicit selection; a same-named group cannot be redirected by a forged
    // target outside that config's selected path.
    let alternate = manual_sample("socks-noauth", false);
    let same_policy_decision = alternate.decide("primary.invalid", 443).unwrap();
    assert_eq!(genuine, same_policy_decision);
    let alternate_plan = named_endpoint(alternate.resolve_plan(&same_policy_decision).unwrap());
    assert_eq!(alternate_plan.name(), "socks-noauth");
    assert!(alternate_plan.credentials().is_none());

    let direct = ok(json!({
        "mode": "direct",
        "mixed-port": 0,
        "s5-outbound": NAMED_PROFILE,
        "s5-select": MANUAL_PROFILE,
        "proxies": [auth_node("http-auth", USER, PASS)],
        "proxy-groups": [group("primary", json!(["http-auth"]), "http-auth")],
        // No terminating MATCH is needed in direct mode; the candidate is not enabled.
        "rules": ["DOMAIN,primary.invalid,primary"],
    }));
    for (host, port) in [("primary.invalid", 443), ("anything.invalid", 8443)] {
        let decision = direct.decide(host, port).expect("direct mode decision");
        assert_eq!(decision.action, Action::Direct);
        assert_eq!(decision.target, "DIRECT");
        assert_eq!(direct.resolve_plan(&decision), Ok(RoutePlan::Direct));
        assert_eq!(direct.route_plan(host, port), Ok(RoutePlan::Direct));
    }
    let rendered = format!("{direct:?}|{:?}", direct.summary());
    assert_absent(
        "direct mode redaction",
        &rendered,
        &[
            USER.trim(),
            PASS.trim(),
            "synthetic-user-alpha",
            "synthetic-pass-omega",
        ],
    );

    // Opt-in parsing still strictly validates groups in direct mode.
    let malformed_direct = json!({
        "mode": "direct",
        "mixed-port": 0,
        "s5-outbound": NAMED_PROFILE,
        "s5-select": MANUAL_PROFILE,
        "proxies": [auth_node("http-auth", USER, PASS)],
        "proxy-groups": [group("bad group", json!(["http-auth"]), "http-auth")],
    });
    expect_config_error(
        malformed_direct,
        "INVALID_GROUP_NAME",
        &["bad group", USER.trim(), PASS.trim()],
        "malformed group in direct mode",
    );
}

#[test]
fn c2_b_only_manual_select_loopback_example_uses_only_fixed_choices() {
    let config = parse_config(include_str!(
        "../../../configs/s5-manual-select-loopback.yaml"
    ))
    .expect("checked-in synthetic manual-select example");
    let summary = config.summary();
    assert!(summary.ignored_sections.is_empty());
    assert!(summary.warnings.is_empty());
    assert_eq!(
        summary
            .declared_outbounds
            .iter()
            .map(|d| (d.name.as_str(), d.kind.as_str(), d.group))
            .collect::<Vec<_>>(),
        vec![
            ("loopback-http-auth", "http", false),
            ("loopback-socks-noauth", "socks5", false),
            ("loopback-socks-auth", "socks5", false),
            ("primary-select", "select", true),
            ("nested-select", "select", true),
        ]
    );

    for host in [
        "nested.s5.invalid",
        "manual.s5.invalid",
        "unmatched.s5.invalid",
    ] {
        let decision = config
            .decide(host, 443)
            .expect("selected HTTP node decision");
        let endpoint = match config.resolve_plan(&decision).expect("selected HTTP plan") {
            RoutePlan::NamedProxy(endpoint) => endpoint,
            other => panic!("unexpected plan for {host}: {other:?}"),
        };
        assert_eq!(endpoint.name(), "loopback-http-auth");
        assert_eq!(endpoint.protocol(), OutboundProtocol::HttpConnect);
        assert_eq!((endpoint.host(), endpoint.port()), ("127.0.0.1", 18082));
        assert_eq!(
            endpoint.credentials().map(|c| (c.username(), c.password())),
            Some((
                "synthetic-manual-http-user",
                "synthetic-manual-http-password"
            ))
        );
        let rendered = format!(
            "{decision:?}|{endpoint:?}|{:?}",
            RoutePlan::NamedProxy(endpoint.clone())
        );
        assert_absent(
            "manual example redaction",
            &rendered,
            &[
                "synthetic-manual-http-user",
                "synthetic-manual-http-password",
                "synthetic-manual-socks-user",
                "synthetic-manual-socks-password",
            ],
        );
    }
    let endpoint = named_endpoint(config.route_plan("noauth.s5.invalid", 443).unwrap());
    assert_eq!(endpoint.name(), "loopback-socks-noauth");
    assert_eq!(endpoint.protocol(), OutboundProtocol::Socks5);
    assert_eq!((endpoint.host(), endpoint.port()), ("127.0.0.1", 11082));
    assert!(endpoint.credentials().is_none());
}
