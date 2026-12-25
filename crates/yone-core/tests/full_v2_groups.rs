use yone_core::*;

const PROXIES: &str = "proxies:\n  - {name: A, type: http, server: a.example, port: 8080}\n  - {name: B, type: http, server: b.example, port: 8080}\n  - {name: C, type: http, server: c.example, port: 8080}\n  - {name: D, type: http, server: d.example, port: 8080}\n";

fn full(extra: &str) -> String {
    format!("yone-profile: full-v2\nmode: rule\n{extra}")
}
fn with_rules(body: &str) -> String {
    format!("yone-profile: full-v2\nmode: rule\n{body}\nrules:\n  - MATCH,DIRECT\n")
}
fn ok(yaml: &str) -> Config {
    parse_config(yaml)
        .unwrap_or_else(|e| panic!("expected valid config, got {}: {}", e.code, e.message))
}
fn err(yaml: &str) -> ConfigError {
    match parse_config(yaml) {
        Ok(_) => panic!("expected invalid config"),
        Err(e) => e,
    }
}
fn names(nodes: &[ProxyNode]) -> Vec<&str> {
    nodes.iter().map(ProxyNode::name).collect()
}
fn plan_names(c: &Config, group: &str, input: &GroupInput) -> Vec<String> {
    c.plan_group(group, input)
        .unwrap_or_else(|e| panic!("plan {group} failed: {}: {}", e.code, e.message))
        .nodes
        .iter()
        .map(|n| n.name().to_owned())
        .collect()
}
fn hs(items: &[(&str, bool, u32)]) -> GroupInput {
    let mut input = GroupInput::new();
    for (name, alive, latency) in items {
        input = input.with_health(name, *alive, *latency);
    }
    input
}

#[test]
fn groups_parse_fields_filters_and_candidates() {
    let yaml = with_rules(&format!(
        "{PROXIES}proxy-groups:\n  - name: Manual\n    type: select\n    proxies: [A, B]\n  - name: Filtered\n    type: select\n    proxies: [D]\n    include: [A]\n    filter: '^[AB]'\n    exclude: [B]\n    exclude-filter: '^C'\n  - name: Auto\n    type: url-test\n    url: https://health.example/204\n    interval: 60\n    timeout: 4\n    tolerance: 30\n    max-failed-times: 3\n    lazy: false\n    proxies: [A, B]\n  - name: Fallback\n    type: fallback\n    url: http://health.example/\n    proxies: [A, B, Auto]\n  - name: Balance\n    type: load-balance\n    url: https://health.example/\n    proxies: [A, B, C]\n  - name: Chain\n    type: relay\n    proxies: [A, B]\n"
    ));
    let c = ok(&yaml);
    assert_eq!(c.proxy_groups().len(), 6);
    let manual = c.proxy_group("Manual").unwrap();
    assert_eq!(manual.kind(), GroupKind::Select);
    assert_eq!(manual.proxies(), ["A", "B"]);
    assert!(manual.health().is_none());
    let filtered = c.proxy_group("Filtered").unwrap();
    assert_eq!(filtered.proxies(), ["D", "A"]);
    assert!(filtered.has_filter() && filtered.has_exclude_filter());
    assert_eq!(filtered.include(), ["A"]);
    assert_eq!(filtered.exclude(), ["B"]);
    let auto = c.proxy_group("Auto").unwrap();
    assert_eq!(auto.kind(), GroupKind::UrlTest);
    assert!(auto.kind().is_automatic());
    let h = auto.health().unwrap();
    assert_eq!(
        (
            h.url.as_str(),
            h.interval_seconds,
            h.timeout_seconds,
            h.tolerance,
            h.max_failed_times,
            h.lazy
        ),
        ("https://health.example/204", 60, 4, 30, 3, false)
    );
    let defaults = c.proxy_group("Fallback").unwrap().health().unwrap();
    assert_eq!(
        (
            defaults.interval_seconds,
            defaults.timeout_seconds,
            defaults.tolerance,
            defaults.max_failed_times,
            defaults.lazy
        ),
        (300, 5, 0, 1, true)
    );
    assert_eq!(c.proxy_group("Chain").unwrap().kind(), GroupKind::Relay);
    assert_eq!(
        c.proxy_group("Balance").unwrap().kind(),
        GroupKind::LoadBalance
    );
    let candidates = c.group_candidates("Fallback").unwrap();
    assert_eq!(candidates.group, "Fallback");
    assert_eq!(names(&candidates.nodes), ["A", "B"]);
    let chain_candidates = c.group_candidates("Chain").unwrap();
    assert_eq!(names(&chain_candidates.nodes), ["A", "B"]);
    assert_eq!(
        c.group_candidates("Nope").unwrap_err().code,
        "UNKNOWN_PROXY_GROUP"
    );
}

#[test]
fn select_manual_and_runtime_health_plans() {
    let yaml = with_rules(&format!(
        "{PROXIES}proxy-groups:\n  - {{name: Manual, type: select, proxies: [A, B]}}\n  - {{name: Fast, type: url-test, url: https://h.example/, proxies: [A, B, C]}}\n  - {{name: Backup, type: fallback, url: https://h.example/, proxies: [A, B, C]}}\n  - {{name: Spread, type: load-balance, url: https://h.example/, proxies: [A, B, C]}}\n"
    ));
    let c = ok(&yaml);
    let none = GroupInput::new();
    assert_eq!(plan_names(&c, "Manual", &none), ["A"]);
    let chosen = GroupInput::new().with_selection("Manual", "B");
    assert_eq!(plan_names(&c, "Manual", &chosen), ["B"]);
    let pick = c.plan_group("Manual", &chosen).unwrap();
    assert_eq!(
        (
            pick.group.as_str(),
            pick.kind,
            pick.selected().unwrap().name()
        ),
        ("Manual", GroupKind::Select, "B")
    );
    let bad = GroupInput::new().with_selection("Manual", "C");
    assert_eq!(
        c.plan_group("Manual", &bad).unwrap_err().code,
        "INVALID_GROUP_SELECTION"
    );
    let bad = GroupInput::new().with_selection("Fast", "A");
    assert_eq!(
        c.plan_group("Fast", &bad).unwrap_err().code,
        "INVALID_GROUP_SELECTION"
    );
    let bad = GroupInput::new().with_selection("Manual", "NestedUnknown");
    assert_eq!(
        c.plan_group("Manual", &bad).unwrap_err().code,
        "INVALID_GROUP_SELECTION"
    );
    let bad = GroupInput::new().with_health("Ghost", true, 1);
    assert_eq!(
        c.plan_group("Manual", &bad).unwrap_err().code,
        "INVALID_GROUP_INPUT"
    );
    assert_eq!(
        c.plan_group("Ghost", &none).unwrap_err().code,
        "UNKNOWN_PROXY_GROUP"
    );
    for group in ["Fast", "Backup", "Spread"] {
        assert_eq!(
            c.plan_group(group, &none).unwrap_err().code,
            "NO_AVAILABLE_PROXY"
        );
    }
    // Latency selects lowest alive; dead nodes are ignored regardless of latency.
    let input = hs(&[("A", true, 90), ("B", true, 25), ("C", false, 1)]);
    assert_eq!(plan_names(&c, "Fast", &input), ["B"]);
    assert_eq!(plan_names(&c, "Backup", &input), ["A"]);
    assert_eq!(plan_names(&c, "Spread", &input), ["A", "B"]);
    // Equal latency preserves deterministic declared member order.
    let tied = hs(&[("A", true, 20), ("B", true, 20), ("C", true, 10)]);
    assert_eq!(plan_names(&c, "Fast", &tied), ["C"]);
    let tied2 = hs(&[("A", true, 20), ("B", true, 20), ("C", false, 1)]);
    assert_eq!(plan_names(&c, "Fast", &tied2), ["A"]);
    assert_eq!(plan_names(&c, "Backup", &tied), ["A"]);
    assert_eq!(plan_names(&c, "Spread", &tied), ["A", "B", "C"]);
    // GroupCandidates ignores health and remains declaration ordered.
    assert_eq!(
        names(&c.group_candidates("Spread").unwrap().nodes),
        ["A", "B", "C"]
    );
}

#[test]
fn url_test_preferences_require_a_tolerant_group_and_declared_direct_member() {
    let yaml = with_rules(&format!(
        "{PROXIES}proxy-groups:\n  - {{name: Fast, type: url-test, url: https://h.example/, tolerance: 30, proxies: [A, B, C]}}\n  - {{name: Strict, type: url-test, url: https://h.example/, tolerance: 0, proxies: [A, B]}}\n  - {{name: Backup, type: fallback, url: https://h.example/, tolerance: 45, proxies: [A, B]}}\n  - {{name: Nested, type: select, proxies: [Fast, A]}}\n"
    ));
    let c = ok(&yaml);
    let values = hs(&[("A", true, 80), ("B", true, 60), ("C", true, 10)]);
    assert_eq!(plan_names(&c, "Fast", &values), ["C"]);
    // A live runtime preference is honored even when another alive member is faster.
    let preferred_a = values.clone().with_url_test_preference("Fast", "A");
    assert_eq!(plan_names(&c, "Fast", &preferred_a), ["A"]);
    let nested = values
        .clone()
        .with_selection("Nested", "Fast")
        .with_url_test_preference("Fast", "B");
    assert_eq!(plan_names(&c, "Nested", &nested), ["B"]);
    // Dead or missing preferences are ignored and never fabricate liveness.
    let dead = hs(&[("A", false, 1), ("B", true, 20), ("C", true, 10)])
        .with_url_test_preference("Fast", "A");
    assert_eq!(plan_names(&c, "Fast", &dead), ["C"]);
    let missing = hs(&[("B", true, 20), ("C", true, 10)]).with_url_test_preference("Fast", "A");
    assert_eq!(plan_names(&c, "Fast", &missing), ["C"]);
    for bad in [
        GroupInput::new().with_url_test_preference("Ghost", "A"),
        GroupInput::new().with_url_test_preference("Strict", "A"),
        GroupInput::new().with_url_test_preference("Backup", "A"),
        GroupInput::new().with_url_test_preference("Fast", "D"),
        GroupInput::new().with_url_test_preference("Fast", "Ghost"),
    ] {
        assert_eq!(
            c.plan_group("Fast", &bad).unwrap_err().code,
            "INVALID_GROUP_INPUT"
        );
    }
}

#[test]
fn nested_groups_and_relay_chains_are_resolved_without_io() {
    let yaml = with_rules(&format!(
        "{PROXIES}proxy-groups:\n  - {{name: Manual, type: select, proxies: [Fast, A]}}\n  - {{name: Fast, type: url-test, url: https://h.example/, proxies: [A, B]}}\n  - {{name: Chain, type: relay, proxies: [A, Manual, B]}}\n"
    ));
    let c = ok(&yaml);
    let input = hs(&[("A", true, 80), ("B", true, 10)]);
    assert_eq!(plan_names(&c, "Fast", &input), ["B"]);
    // Selecting an automatic child delegates to its health-based choice.
    assert_eq!(plan_names(&c, "Manual", &input), ["B"]);
    assert_eq!(plan_names(&c, "Chain", &input), ["A", "B", "B"]);
    let selected = GroupInput::new()
        .with_selection("Manual", "A")
        .with_health("A", true, 100);
    assert_eq!(plan_names(&c, "Manual", &selected), ["A"]);
    assert_eq!(plan_names(&c, "Chain", &selected), ["A", "A", "B"]);
    // Healthy runtime choice does not make a config-only protocol executable.
    let config_only = full("proxies:\n  - {name: W, type: wireguard, server: w.example, port: 51820, private-key: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA='}\nproxy-groups:\n  - {name: OnlyW, type: select, proxies: [W]}\nrules:\n  - MATCH,OnlyW\n");
    let c = ok(&config_only);
    assert_eq!(
        c.group_candidates("OnlyW").unwrap().nodes[0].kind(),
        "wireguard"
    );
    assert_eq!(
        c.plan_group("OnlyW", &GroupInput::new()).unwrap_err().code,
        "UNSUPPORTED_OUTBOUND_TYPE"
    );
    assert_eq!(
        c.route_context_plan(&RouteContext::new("any.example", 443), &GroupInput::new())
            .unwrap_err()
            .code,
        "UNSUPPORTED_OUTBOUND_TYPE"
    );
}

#[test]
fn group_rules_route_to_group_plans_truthfully() {
    let yaml = format!(
        "yone-profile: full-v2\nmode: rule\n{PROXIES}proxy-groups:\n  - {{name: Fast, type: url-test, url: https://h.example/, proxies: [A, B]}}\nrules:\n  - DOMAIN,fast.test,Fast\n  - DOMAIN,a.test,A\n  - MATCH,REJECT\n"
    );
    let c = ok(&yaml);
    let input = hs(&[("A", true, 100), ("B", true, 5)]);
    let plan = c
        .route_context_plan(&RouteContext::new("fast.test", 443), &input)
        .unwrap();
    match plan {
        ProfileRoutePlan::Group(plan) => {
            assert_eq!(plan.group, "Fast");
            assert_eq!(names(&plan.nodes), ["B"]);
        }
        other => panic!("expected group plan, got {other:?}"),
    }
    let plan = c
        .route_context_plan(&RouteContext::new("a.test", 443), &input)
        .unwrap();
    assert!(matches!(plan, ProfileRoutePlan::NamedProxy(ref n) if n.name() == "A"));
    assert!(matches!(
        c.route_context_plan(&RouteContext::new("else.test", 443), &input)
            .unwrap(),
        ProfileRoutePlan::Reject
    ));
    // An automatic group with nothing alive is a clean runtime error, not a fallback action.
    assert_eq!(
        c.route_context_plan(&RouteContext::new("fast.test", 443), &GroupInput::new())
            .unwrap_err()
            .code,
        "NO_AVAILABLE_PROXY"
    );
    assert!(matches!(
        c.route_context_plan(&RouteContext::new("else.test", 443), &GroupInput::new())
            .unwrap(),
        ProfileRoutePlan::Reject
    ));
}

#[test]
fn group_cycles_and_unknown_members_are_rejected() {
    let self_cycle = with_rules("proxy-groups:\n  - {name: One, type: select, proxies: [One]}");
    assert_eq!(err(&self_cycle).code, "PROXY_GROUP_CYCLE");
    let two = with_rules("proxy-groups:\n  - {name: One, type: select, proxies: [Two]}\n  - {name: Two, type: select, proxies: [Three]}\n  - {name: Three, type: select, proxies: [One]}");
    assert_eq!(err(&two).code, "PROXY_GROUP_CYCLE");
    let unknown = with_rules("proxy-groups:\n  - {name: One, type: select, proxies: [Missing]}");
    assert_eq!(err(&unknown).code, "UNKNOWN_GROUP_MEMBER");
    let unknown_include = with_rules(
        "proxy-groups:\n  - {name: One, type: select, proxies: [A], include: [Missing]}",
    );
    assert_eq!(err(&unknown_include).code, "UNKNOWN_GROUP_MEMBER");
    let dup = with_rules(&format!(
        "{PROXIES}proxy-groups:\n  - {{name: One, type: select, proxies: [A, A]}}"
    ));
    assert_eq!(err(&dup).code, "DUPLICATE_GROUP_MEMBER");
    // A DAG with shared children is acceptable.
    let dag = full(&format!("{PROXIES}proxy-groups:\n  - {{name: Left, type: select, proxies: [A]}}\n  - {{name: Right, type: select, proxies: [A, B]}}\n  - {{name: Root, type: relay, proxies: [Left, Right]}}\nrules:\n  - MATCH,Root\n"));
    let c = ok(&dag);
    assert_eq!(
        names(&c.group_candidates("Root").unwrap().nodes),
        ["A", "B"]
    );
    assert_eq!(plan_names(&c, "Root", &GroupInput::new()), ["A", "A"]);
    let chosen = GroupInput::new().with_selection("Right", "B");
    assert_eq!(plan_names(&c, "Root", &chosen), ["A", "B"]);
}

#[test]
fn group_fields_health_and_names_are_strict() {
    let cases: Vec<(String, &str)> = vec![
        (full("proxy-groups:\n  - {name: G, type: select, proxies: [A], url: https://h.example/}\nrules: [{MATCH,DIRECT}]\n"), "INVALID_GROUP_OPTION"),
        (full("proxy-groups:\n  - {name: G, type: bogus, proxies: [A]}\nrules: [{MATCH,DIRECT}]\n"), "UNSUPPORTED_GROUP_TYPE"),
        (full("proxy-groups:\n  - {name: G, type: select, proxies: [A], mystery: 1}\nrules: [{MATCH,DIRECT}]\n"), "UNSUPPORTED_GROUP_FIELD"),
        (full("proxy-groups:\n  - {name: G, type: select}\nrules: [{MATCH,DIRECT}]\n"), "INVALID_GROUP_OPTION"),
        (full("proxy-groups:\n  - {name: G, type: select, proxies: A}\nrules: [{MATCH,DIRECT}]\n"), "INVALID_GROUP_OPTION"),
        (full("proxy-groups:\n  - {name: G, type: select, proxies: [1]}\nrules: [{MATCH,DIRECT}]\n"), "INVALID_GROUP_OPTION"),
        (full("proxy-groups:\n  - {name: 'bad name', type: select, proxies: [A]}\nrules: [{MATCH,DIRECT}]\n"), "INVALID_OUTBOUND_NAME"),
        (full("proxy-groups:\n  - {name: DIRECT, type: select, proxies: [A]}\nrules: [{MATCH,DIRECT}]\n"), "RESERVED_OUTBOUND_NAME"),
        (full("proxy-groups:\n  - {name: G, type: select, proxies: []}\nrules: [{MATCH,DIRECT}]\n"), "EMPTY_PROXY_GROUP"),
        (full("proxy-groups:\n  - {name: G, type: select, proxies: [A], filter: '['}\nrules: [{MATCH,DIRECT}]\n"), "INVALID_GROUP_FILTER"),
        (full("proxy-groups:\n  - {name: G, type: select, proxies: [A], filter: 7}\nrules: [{MATCH,DIRECT}]\n"), "INVALID_GROUP_FILTER"),
        (full("proxy-groups:\n  - {name: G, type: select, proxies: [A], exclude-filter: '('}\nrules: [{MATCH,DIRECT}]\n"), "INVALID_GROUP_FILTER"),
        (full("proxy-groups:\n  - {name: G, type: url-test, proxies: [A]}\nrules: [{MATCH,DIRECT}]\n"), "INVALID_HEALTH_CHECK"),
        (full("proxy-groups:\n  - {name: G, type: url-test, url: ftp://h.example/, proxies: [A]}\nrules: [{MATCH,DIRECT}]\n"), "INVALID_HEALTH_CHECK"),
        (full("proxy-groups:\n  - {name: G, type: url-test, url: https://h.example/, interval: 0, proxies: [A]}\nrules: [{MATCH,DIRECT}]\n"), "INVALID_HEALTH_CHECK"),
        (full("proxy-groups:\n  - {name: G, type: url-test, url: https://h.example/, interval: 86401, proxies: [A]}\nrules: [{MATCH,DIRECT}]\n"), "INVALID_HEALTH_CHECK"),
        (full("proxy-groups:\n  - {name: G, type: url-test, url: https://h.example/, interval: 4, timeout: 5, proxies: [A]}\nrules: [{MATCH,DIRECT}]\n"), "INVALID_HEALTH_CHECK"),
        (full("proxy-groups:\n  - {name: G, type: url-test, url: https://h.example/, tolerance: 256, proxies: [A]}\nrules: [{MATCH,DIRECT}]\n"), "INVALID_HEALTH_CHECK"),
        (full("proxy-groups:\n  - {name: G, type: url-test, url: https://h.example/, lazy: 'yes', proxies: [A]}\nrules: [{MATCH,DIRECT}]\n"), "INVALID_HEALTH_CHECK"),
        (full("proxy-groups:\n  - {name: G, type: url-test, url: 'https://h.example/\n', proxies: [A]}\nrules: [{MATCH,DIRECT}]\n"), "INVALID_HEALTH_CHECK"),
        (full("proxy-groups:\n  - {name: G, type: relay, url: https://h.example/, proxies: [A]}\nrules: [{MATCH,DIRECT}]\n"), "INVALID_GROUP_OPTION"),
        (full("proxy-groups:\n  - {name: G, type: select, proxies: [A], include: A}\nrules: [{MATCH,DIRECT}]\n"), "INVALID_GROUP_OPTION"),
        (full(&format!("{PROXIES}proxy-groups:\n  - {{name: G, type: select, proxies: [A], exclude: [A]}}\nrules: [{{MATCH,DIRECT}}]\n")), "EMPTY_PROXY_GROUP"),
    ];
    for (index, (yaml, code)) in cases.iter().enumerate() {
        let e = err(yaml);
        assert_eq!(e.code, *code, "case {index}: {} ({yaml})", e.message);
    }
}

fn group_with_expected_status(raw: &str) -> Config {
    ok(&with_rules(&format!(
        "{PROXIES}proxy-groups:\n  - {{name: Auto, type: fallback, url: http://h.example/, expected-status: {raw}, proxies: [A]}}\n"
    )))
}

fn expected_status(raw: &str) -> ExpectedStatus {
    group_with_expected_status(raw)
        .proxy_group("Auto")
        .unwrap()
        .health()
        .unwrap()
        .expected_status
}

#[test]
fn expected_status_default_preserved_and_bounded_expressions_are_exact() {
    let default = ExpectedStatus::default();
    assert_eq!(expected_status("null"), default);
    assert_eq!(expected_status("200"), expected_status("\"200\""));
    assert_eq!(expected_status("\"200-299\""), default);
    assert_eq!(expected_status("204"), expected_status("\"204\""));
    for status in [200, 201, 204, 299] {
        assert!(default.matches(status), "default status {status}");
    }
    for status in [
        0,
        100,
        101,
        199,
        300,
        399,
        404,
        500,
        599,
        600,
        999,
        u16::MAX,
    ] {
        assert!(!default.matches(status), "default status {status}");
    }

    let exact = expected_status("404");
    assert!(!exact.matches(200) && exact.matches(404) && !exact.matches(405));

    let selected = expected_status("\"429-431/404/200-201/299-302/301-303\"");
    for status in [200, 201, 299, 300, 301, 302, 303, 404, 429, 430, 431] {
        assert!(selected.matches(status), "selected status {status}");
    }
    for status in [199, 202, 298, 304, 403, 405, 428, 432, 500, 599] {
        assert!(!selected.matches(status), "unselected status {status}");
    }

    let wildcard = expected_status("'*'");
    for status in [200, 204, 299, 300, 399, 404, 418, 451, 500, 503, 599] {
        assert!(
            wildcard.matches(status),
            "explicit wildcard status {status}"
        );
    }
    for status in [0, 100, 101, 150, 199, 600, 700, 999, u16::MAX] {
        assert!(!wildcard.matches(status), "wildcard status {status}");
    }
    assert!(!default.matches(404) && !default.matches(503));
}

#[test]
fn malformed_or_out_of_policy_expected_status_is_rejected() {
    let too_long = format!("\"{}\"", "200/".repeat(32) + "200");
    for raw in [
        "0",
        "199",
        "600",
        "999",
        "-200",
        "2.5",
        "true",
        "[200]",
        "{code: 200}",
        "''",
        "' '",
        "'**'",
        "'*/200'",
        "'200/*'",
        "'200/'",
        "'/200'",
        "'200//201'",
        "'200,201'",
        "'200, 201'",
        "'200 / 201'",
        "'200-'",
        "'-299'",
        "'299-200'",
        "'200-299-300'",
        "'200-600'",
        "'100-299'",
        "'200/100'",
        "'099'",
        "'20'",
        "'2000'",
        "'abc'",
        "'２００'",
        "'200;201'",
        "'200-299\\n'",
        "'200--299'",
        "'200-2O2'",
        too_long.as_str(),
    ] {
        let yaml = with_rules(&format!(
            "{PROXIES}proxy-groups:\n  - {{name: Auto, type: url-test, url: http://h.example/, expected-status: {raw}, proxies: [A]}}\n"
        ));
        let error = err(&yaml);
        assert_eq!(
            error.code, "INVALID_HEALTH_CHECK",
            "raw {raw}: {}",
            error.message
        );
    }
    let manual = full("proxy-groups:\n  - {name: Manual, type: select, expected-status: 200, proxies: [DIRECT]}\nrules: [{MATCH,DIRECT}]\n");
    assert_eq!(err(&manual).code, "INVALID_GROUP_OPTION");
}

#[test]
fn health_probe_method_defaults_and_explicit_values_are_exact() {
    for (raw, expected) in [
        (None, HealthProbeMethod::Get),
        (Some("null"), HealthProbeMethod::Get),
        (Some("GET"), HealthProbeMethod::Get),
        (Some("HEAD"), HealthProbeMethod::Head),
        (Some("OPTIONS"), HealthProbeMethod::Options),
        (Some("POST"), HealthProbeMethod::Post),
    ] {
        let field = raw.map_or_else(String::new, |value| format!(", method: {value}"));
        for kind in ["url-test", "fallback", "load-balance"] {
            let yaml = with_rules(&format!(
                "{PROXIES}proxy-groups:\n  - {{name: Auto, type: {kind}, url: http://h.example/{kind}, proxies: [A]{field}}}\n"
            ));
            let config = ok(&yaml);
            let health = config.proxy_group("Auto").unwrap().health().unwrap();
            assert_eq!(health.method, expected, "{kind} {raw:?}");
            assert_eq!(health.method.as_str(), expected.as_str());
        }
    }
    assert_eq!(HealthProbeMethod::Get.as_str(), "GET");
    assert_eq!(HealthProbeMethod::Head.as_str(), "HEAD");
    assert_eq!(HealthProbeMethod::Options.as_str(), "OPTIONS");
    assert_eq!(HealthProbeMethod::Post.as_str(), "POST");
}

#[test]
fn malformed_probe_method_is_rejected_without_echo_or_manual_fallback() {
    for raw in [
        "'get'",
        "'head'",
        "'Get'",
        "'Head'",
        "'options'",
        "'Options'",
        "'post'",
        "'Post'",
        "' POST'",
        "'GET '",
        "' OPTIONS'",
        "'OPTIONS '",
        "'POST '",
        "'POST OPTIONS'",
        "'CONNECT'",
        "'GET HEAD'",
        "'OPTIONS GET'",
        "'TRACE'",
        "''",
        "123",
        "true",
        "[GET]",
        "{verb: GET}",
    ] {
        let yaml = with_rules(&format!(
            "{PROXIES}proxy-groups:\n  - {{name: Auto, type: url-test, url: http://h.example/, method: {raw}, proxies: [A]}}\n"
        ));
        let error = err(&yaml);
        assert_eq!(
            error.code, "INVALID_HEALTH_CHECK",
            "raw {raw}: {}",
            error.message
        );
        assert!(
            !error.message.contains(raw),
            "diagnostic must not echo input: {raw}"
        );
    }
    for kind in ["select", "relay"] {
        for method in ["GET", "HEAD", "OPTIONS", "POST", "null"] {
            let yaml = with_rules(&format!(
                "{PROXIES}proxy-groups:\n  - {{name: Manual, type: {kind}, method: {method}, proxies: [A]}}\n"
            ));
            assert_eq!(err(&yaml).code, "INVALID_GROUP_OPTION", "{kind} {method}");
        }
    }
}

#[test]
fn max_failed_times_default_preserved_and_inclusive_bounds_are_exact() {
    assert_eq!(MAX_HEALTH_CONSECUTIVE_FAILURES, 255);
    for (raw, expected) in [
        (None, 1),
        (Some("null"), 1),
        (Some("1"), 1),
        (Some("2"), 2),
        (Some("255"), 255),
    ] {
        let field = raw.map_or_else(String::new, |value| format!(", max-failed-times: {value}"));
        for kind in ["url-test", "fallback", "load-balance"] {
            let yaml = with_rules(&format!(
                "{PROXIES}proxy-groups:\n  - {{name: Auto, type: {kind}, url: http://h.example/{kind}, proxies: [A]{field}}}\n"
            ));
            let config = ok(&yaml);
            let health = config.proxy_group("Auto").unwrap().health().unwrap();
            assert_eq!(health.max_failed_times, expected, "{kind} {raw:?}");
        }
    }
}

#[test]
fn malformed_or_out_of_range_max_failed_times_is_rejected() {
    for raw in [
        "0",
        "256",
        "65536",
        "18446744073709551615",
        "-1",
        "1.0",
        "1e3",
        "'1'",
        "'256'",
        "true",
        "[1]",
        "{count: 3}",
        "''",
        "' three '",
    ] {
        let yaml = with_rules(&format!(
            "{PROXIES}proxy-groups:\n  - {{name: Auto, type: url-test, url: http://h.example/, max-failed-times: {raw}, proxies: [A]}}\n"
        ));
        let error = err(&yaml);
        assert_eq!(
            error.code, "INVALID_HEALTH_CHECK",
            "raw {raw}: {}",
            error.message
        );
        if raw.len() >= 3 {
            assert!(
                !error.message.contains(raw),
                "diagnostic must not echo input: {raw}"
            );
        }
    }
    for kind in ["select", "relay"] {
        let yaml = with_rules(&format!(
            "{PROXIES}proxy-groups:\n  - {{name: Manual, type: {kind}, max-failed-times: 3, proxies: [A]}}\n"
        ));
        assert_eq!(err(&yaml).code, "INVALID_GROUP_OPTION", "{kind}");
    }
    // Manual groups reject even the default-valued key; automatic groups
    // validate the retained field even when probing is lazy.
    let manual_default = with_rules(&format!(
        "{PROXIES}proxy-groups:\n  - {{name: Manual, type: select, max-failed-times: 1, proxies: [A]}}\n"
    ));
    assert_eq!(err(&manual_default).code, "INVALID_GROUP_OPTION");
    let lazy_automatic = with_rules(&format!(
        "{PROXIES}proxy-groups:\n  - {{name: Auto, type: fallback, lazy: true, max-failed-times: 0, url: http://h.example/, proxies: [A]}}\n"
    ));
    assert_eq!(err(&lazy_automatic).code, "INVALID_HEALTH_CHECK");
}

#[test]
fn health_headers_default_and_explicit_entries_are_bounded_and_redacted() {
    for (raw, expected_len) in [(None, 0), (Some("null"), 0), (Some("{}"), 0)] {
        let field = raw.map_or_else(String::new, |value| format!(", headers: {value}"));
        for kind in ["url-test", "fallback", "load-balance"] {
            let yaml = with_rules(&format!(
                "{PROXIES}proxy-groups:\n  - {{name: Auto, type: {kind}, url: http://h.example/, proxies: [A]{field}}}\n"
            ));
            let config = ok(&yaml);
            assert_eq!(
                config
                    .proxy_group("Auto")
                    .unwrap()
                    .health()
                    .unwrap()
                    .headers
                    .len(),
                expected_len
            );
        }
    }
    let yaml = with_rules(&format!(
        "{PROXIES}proxy-groups:\n  - name: Auto\n    type: url-test\n    url: http://h.example/health\n    proxies: [A]\n    headers:\n      X-Zeta: last\n      Authorization: \"Bearer  probe-token-secret\\twith-tab\"\n      a-request-id: 'req-42, reliable: yes'\n"
    ));
    let config = ok(&yaml);
    let health = config.proxy_group("Auto").unwrap().health().unwrap();
    assert_eq!(health.method, HealthProbeMethod::Get);
    let summary: Vec<(&str, &str)> = health
        .headers
        .iter()
        .map(|h| (h.name(), h.value()))
        .collect();
    assert_eq!(
        summary,
        vec![
            ("a-request-id", "req-42, reliable: yes"),
            ("Authorization", "Bearer  probe-token-secret\twith-tab"),
            ("X-Zeta", "last"),
        ]
    );
    let debug_header = format!("{:?}", health.headers[1]);
    assert!(debug_header.contains("Authorization") && debug_header.contains("<redacted>"));
    assert!(!debug_header.contains("probe-token-secret"));
    let debug_health = format!("{health:?}");
    assert!(debug_health.contains("<redacted>"));
    assert!(!debug_health.contains("probe-token-secret"));
}

#[test]
fn health_headers_enforce_token_names_reserved_set_strict_values_and_byte_bounds() {
    assert_eq!(MAX_HEALTH_HEADERS, 16);
    assert_eq!(MAX_HEALTH_HEADER_NAME_BYTES, 64);
    assert_eq!(MAX_HEALTH_HEADER_VALUE_BYTES, 1024);
    assert_eq!(MAX_HEALTH_HEADER_BYTES, 8192);
    let long_name = format!("X-{}", "a".repeat(62));
    assert_eq!(long_name.len(), 64);
    let max_value = "v".repeat(1024);
    let yaml = with_rules(&format!(
        "{PROXIES}proxy-groups:\n  - name: Auto\n    type: fallback\n    url: http://h.example/\n    proxies: [A]\n    headers:\n      {long_name}: {max_value}\n"
    ));
    let config = ok(&yaml);
    let health = config.proxy_group("Auto").unwrap().health().unwrap();
    assert_eq!(health.headers.len(), 1);
    assert_eq!(health.headers[0].name(), long_name);
    assert_eq!(health.headers[0].value(), max_value);

    let mut valid_block = String::new();
    for index in 0..16 {
        valid_block.push_str(&format!("      X-{index:02}: {}\n", "v".repeat(508)));
    }
    let exact_total = with_rules(&format!(
        "{PROXIES}proxy-groups:\n  - name: Auto\n    type: load-balance\n    url: http://h.example/\n    proxies: [A]\n    headers:\n{valid_block}"
    ));
    let config = ok(&exact_total);
    let headers = &config
        .proxy_group("Auto")
        .unwrap()
        .health()
        .unwrap()
        .headers;
    assert_eq!(headers.len(), 16);
    assert_eq!(
        headers
            .iter()
            .map(|h| h.name().len() + h.value().len())
            .sum::<usize>(),
        8192
    );
    assert_eq!(headers[0].name(), "X-00");
    assert_eq!(headers[15].name(), "X-15");

    let cases = [
        ("names", "X:Bad: value"),
        ("names", "'X Bad': value"),
        ("names", "'' : value"),
        ("names", "123: value"),
        ("names", "'X-é': value"),
        ("names", "\"X-\\tBad\": value"),
        ("names", "X-Bad(): value"),
        ("values", "X-Numeric: 123"),
        ("values", "X-Bool: true"),
        ("values", "X-Null: null"),
        ("values", "X-List: [one, two]"),
        ("values", "X-Map: {nested: value}"),
        ("values", "X-Empty: ''"),
        ("values", "X-Leading: ' secret-value-leading'"),
        ("values", "X-Trailing: 'secret-value-trailing '"),
        ("values", "X-Tab: \"\\tsecret-value-tab\""),
        ("values", "X-CR: \"secret-value\\r\\nX-Injected: yes\""),
        ("values", "X-DEL: \"secret-value\\u007f\""),
        ("values", "X-NonASCII: 'secret-value-é'"),
    ];
    for (_, entry) in cases {
        let (name, value) = entry.split_once(": ").unwrap();
        let yaml = with_rules(&format!(
            "{PROXIES}proxy-groups:\n  - name: Auto\n    type: url-test\n    url: http://h.example/\n    proxies: [A]\n    headers:\n      {entry}\n"
        ));
        let error = err(&yaml);
        assert_eq!(
            error.code, "INVALID_HEALTH_CHECK",
            "{entry}: {}",
            error.message
        );
        assert!(
            !error.message.contains("secret-value"),
            "diagnostic leaked value: {}",
            error.message
        );
        let bare_name =
            name.trim_matches(|c: char| c == '\'' || c == '"' || c.is_ascii_whitespace());
        let bare_value =
            value.trim_matches(|c: char| c == '\'' || c == '"' || c.is_ascii_whitespace());
        if !bare_name.is_empty() {
            assert!(
                !error.message.contains(bare_name),
                "diagnostic leaked name for {entry}"
            );
        }
        if !bare_value.is_empty() {
            assert!(
                !error.message.contains(bare_value),
                "diagnostic leaked value for {entry}"
            );
        }
    }
    for reserved in [
        "Host",
        "hOsT",
        "user-agent",
        "Accept",
        "CONNECTION",
        "Content-Length",
        "Transfer-Encoding",
        "Proxy-Authorization",
        "Proxy-Connection",
        "Keep-Alive",
        "TE",
        "Trailer",
        "Upgrade",
    ] {
        let yaml = with_rules(&format!(
            "{PROXIES}proxy-groups:\n  - name: Auto\n    type: url-test\n    url: http://h.example/\n    proxies: [A]\n    headers:\n      '{reserved}': value\n"
        ));
        let error = err(&yaml);
        assert_eq!(
            error.code, "INVALID_HEALTH_CHECK",
            "{reserved}: {}",
            error.message
        );
        assert!(error
            .message
            .contains("must not override runtime-managed or hop-by-hop headers"));
        assert!(!error.message.contains(reserved));
    }
    let duplicate_case = with_rules(&format!(
        "{PROXIES}proxy-groups:\n  - name: Auto\n    type: url-test\n    url: http://h.example/\n    proxies: [A]\n    headers:\n      X-Duplicate: one\n      x-duplicate: two\n"
    ));
    let error = err(&duplicate_case);
    assert_eq!(error.code, "INVALID_HEALTH_CHECK");
    assert!(error.message.contains("unique ignoring ASCII case"));
    assert!(
        error.message.len() < 200 && !error.message.to_ascii_lowercase().contains("x-duplicate")
    );

    let mut extra_block = String::new();
    for index in 0..17 {
        extra_block.push_str(&format!("      X-{index:02}: v\n"));
    }
    let too_many = with_rules(&format!(
        "{PROXIES}proxy-groups:\n  - name: Auto\n    type: url-test\n    url: http://h.example/\n    proxies: [A]\n    headers:\n{extra_block}"
    ));
    assert_eq!(err(&too_many).code, "INVALID_HEALTH_CHECK");
    let long_name_yaml = with_rules(&format!(
        "{PROXIES}proxy-groups:\n  - name: Auto\n    type: url-test\n    url: http://h.example/\n    proxies: [A]\n    headers:\n      {long_name}v: value\n"
    ));
    assert_eq!(err(&long_name_yaml).code, "INVALID_HEALTH_CHECK");
    let long_value_yaml = with_rules(&format!(
        "{PROXIES}proxy-groups:\n  - name: Auto\n    type: url-test\n    url: http://h.example/\n    proxies: [A]\n    headers:\n      X-Long: {max_value}v\n"
    ));
    assert_eq!(err(&long_value_yaml).code, "INVALID_HEALTH_CHECK");
    let mut over_block = String::new();
    for index in 0..16 {
        let value_len = if index == 0 { 509 } else { 508 };
        over_block.push_str(&format!("      X-{index:02}: {}\n", "v".repeat(value_len)));
    }
    let over_combined = with_rules(&format!(
        "{PROXIES}proxy-groups:\n  - name: Auto\n    type: url-test\n    url: http://h.example/\n    proxies: [A]\n    headers:\n{over_block}"
    ));
    let error = err(&over_combined);
    assert_eq!(error.code, "INVALID_HEALTH_CHECK");
    assert!(error
        .message
        .contains("combined health header name and value bytes"));
    for container in ["'not-a-map'", "true", "42", "[X-One]", "{only}"] {
        let yaml = with_rules(&format!(
            "{PROXIES}proxy-groups:\n  - name: Auto\n    type: url-test\n    url: http://h.example/\n    proxies: [A]\n    headers: {container}\n"
        ));
        assert_eq!(err(&yaml).code, "INVALID_HEALTH_CHECK", "{container}");
    }
    for kind in ["select", "relay"] {
        for headers in ["null", "{}"] {
            let yaml = with_rules(&format!(
                "{PROXIES}proxy-groups:\n  - {{name: Manual, type: {kind}, headers: {headers}, proxies: [A]}}\n"
            ));
            assert_eq!(err(&yaml).code, "INVALID_GROUP_OPTION", "{kind} {headers}");
        }
    }
}

#[test]
fn expected_health_headers_default_and_explicit_entries_are_bounded_and_redacted() {
    for (raw, expected_len) in [(None, 0), (Some("null"), 0), (Some("{}"), 0)] {
        let field = raw.map_or_else(String::new, |value| format!(", expected-headers: {value}"));
        for kind in ["url-test", "fallback", "load-balance"] {
            let yaml = with_rules(&format!(
                "{PROXIES}proxy-groups:\n  - {{name: Auto, type: {kind}, url: http://h.example/, proxies: [A]{field}}}\n"
            ));
            let config = ok(&yaml);
            assert_eq!(
                config
                    .proxy_group("Auto")
                    .unwrap()
                    .health()
                    .unwrap()
                    .expected_headers
                    .len(),
                expected_len
            );
        }
    }
    let yaml = with_rules(&format!(
        "{PROXIES}proxy-groups:\n  - name: Auto\n    type: load-balance\n    url: http://h.example/health\n    proxies: [A]\n    expected-headers:\n      X-Zeta: expected-secret-zeta\n      Content-Length: '0'\n      content-type: 'application/json; charset=utf-8'\n      Connection: close\n      X-Trace: \"alpha\t beta\"\n      x-empty: ''\n"
    ));
    let config = ok(&yaml);
    let health = config.proxy_group("Auto").unwrap().health().unwrap();
    let summary: Vec<(&str, &str)> = health
        .expected_headers
        .iter()
        .map(|header| (header.name(), header.value()))
        .collect();
    assert_eq!(
        summary,
        vec![
            ("Connection", "close"),
            ("Content-Length", "0"),
            ("content-type", "application/json; charset=utf-8"),
            ("x-empty", ""),
            ("X-Trace", "alpha\t beta"),
            ("X-Zeta", "expected-secret-zeta"),
        ]
    );
    let debug_expected = format!("{:?}", health.expected_headers[5]);
    assert!(debug_expected.contains("HealthExpectedHeader"));
    assert!(debug_expected.contains("X-Zeta") && debug_expected.contains("<redacted>"));
    assert!(!debug_expected.contains("expected-secret-zeta"));
    let debug_health = format!("{health:?}");
    assert!(debug_health.contains("<redacted>"));
    assert!(!debug_health.contains("expected-secret-zeta"));
    assert!(config
        .proxy_group("Auto")
        .unwrap()
        .health()
        .unwrap()
        .headers
        .is_empty());
}

#[test]
fn expected_health_headers_enforce_strict_types_and_byte_bounds() {
    let long_name = format!("X-{}", "a".repeat(62));
    assert_eq!(long_name.len(), MAX_HEALTH_HEADER_NAME_BYTES);
    let max_value = "v".repeat(MAX_HEALTH_HEADER_VALUE_BYTES);
    let exact_value = with_rules(&format!(
        "{PROXIES}proxy-groups:\n  - name: Auto\n    type: url-test\n    url: http://h.example/\n    proxies: [A]\n    expected-headers:\n      {long_name}: {max_value}\n"
    ));
    let config = ok(&exact_value);
    let expected = &config
        .proxy_group("Auto")
        .unwrap()
        .health()
        .unwrap()
        .expected_headers;
    assert_eq!(expected.len(), 1);
    assert_eq!(expected[0].name(), long_name);
    assert_eq!(expected[0].value(), max_value);

    let mut valid_block = String::new();
    for index in 0..MAX_HEALTH_HEADERS {
        valid_block.push_str(&format!("      X-{index:02}: {}\n", "v".repeat(508)));
    }
    let exact_total = with_rules(&format!(
        "{PROXIES}proxy-groups:\n  - name: Auto\n    type: fallback\n    url: http://h.example/\n    proxies: [A]\n    expected-headers:\n{valid_block}"
    ));
    let config = ok(&exact_total);
    let expected = &config
        .proxy_group("Auto")
        .unwrap()
        .health()
        .unwrap()
        .expected_headers;
    assert_eq!(expected.len(), MAX_HEALTH_HEADERS);
    assert_eq!(
        expected
            .iter()
            .map(|header| header.name().len() + header.value().len())
            .sum::<usize>(),
        MAX_HEALTH_HEADER_BYTES
    );
    assert_eq!(expected[0].name(), "X-00");
    assert_eq!(expected[15].name(), "X-15");

    let invalid_entries = [
        "X:Bad: value",
        "'X Bad': secret-value",
        "'' : secret-value",
        "123: secret-value",
        "'X-é': secret-value",
        "\"X-\\tBad\": secret-value",
        "X-Bad(): secret-value",
        "X-Numeric: 123",
        "X-Bool: true",
        "X-Null: null",
        "X-List: [one, two]",
        "X-Map: {nested: value}",
        "X-Leading: ' secret-value-leading'",
        "X-Trailing: 'secret-value-trailing '",
        "X-WhitespaceOnly: ' \t '",
        "X-Tab: \"\\tsecret-value-tab\"",
        "X-CR: \"secret-value\\r\\nX-Injected: yes\"",
        "X-DEL: \"secret-value\\u007f\"",
        "X-NonASCII: 'secret-value-é'",
    ];
    for entry in invalid_entries {
        let yaml = with_rules(&format!(
            "{PROXIES}proxy-groups:\n  - name: Auto\n    type: url-test\n    url: http://h.example/\n    proxies: [A]\n    expected-headers:\n      {entry}\n"
        ));
        let error = err(&yaml);
        assert_eq!(
            error.code, "INVALID_HEALTH_CHECK",
            "{entry}: {}",
            error.message
        );
        assert!(!error.message.contains("secret-value"), "{entry}");
        assert!(!error.message.contains("X-"), "{entry}: {}", error.message);
    }
    let duplicate = with_rules(&format!(
        "{PROXIES}proxy-groups:\n  - name: Auto\n    type: url-test\n    url: http://h.example/\n    proxies: [A]\n    expected-headers:\n      X-Duplicate: secret-one\n      x-duplicate: secret-two\n"
    ));
    let error = err(&duplicate);
    assert_eq!(error.code, "INVALID_HEALTH_CHECK");
    assert!(error.message.contains("unique ignoring ASCII case"));
    assert!(!error.message.contains("secret") && !error.message.contains("uplicate"));

    let long_name_yaml = with_rules(&format!(
        "{PROXIES}proxy-groups:\n  - name: Auto\n    type: url-test\n    url: http://h.example/\n    proxies: [A]\n    expected-headers:\n      {long_name}v: secret-value\n"
    ));
    assert_eq!(err(&long_name_yaml).code, "INVALID_HEALTH_CHECK");
    let long_value_yaml = with_rules(&format!(
        "{PROXIES}proxy-groups:\n  - name: Auto\n    type: url-test\n    url: http://h.example/\n    proxies: [A]\n    expected-headers:\n      X-Long: {max_value}v\n"
    ));
    assert_eq!(err(&long_value_yaml).code, "INVALID_HEALTH_CHECK");
    let mut extra_count = String::new();
    for index in 0..=MAX_HEALTH_HEADERS {
        extra_count.push_str(&format!("      X-{index:02}: secret-{index}\n"));
    }
    let too_many = with_rules(&format!(
        "{PROXIES}proxy-groups:\n  - name: Auto\n    type: url-test\n    url: http://h.example/\n    proxies: [A]\n    expected-headers:\n{extra_count}"
    ));
    let error = err(&too_many);
    assert_eq!(error.code, "INVALID_HEALTH_CHECK");
    assert!(!error.message.contains("secret"));
    let mut over_block = String::new();
    for index in 0..MAX_HEALTH_HEADERS {
        let value_len = if index == 0 { 509 } else { 508 };
        over_block.push_str(&format!("      X-{index:02}: {}\n", "v".repeat(value_len)));
    }
    let over_combined = with_rules(&format!(
        "{PROXIES}proxy-groups:\n  - name: Auto\n    type: url-test\n    url: http://h.example/\n    proxies: [A]\n    expected-headers:\n{over_block}"
    ));
    let error = err(&over_combined);
    assert_eq!(error.code, "INVALID_HEALTH_CHECK");
    assert!(error
        .message
        .contains("combined expected response header name and value bytes"));
    for container in ["'not-a-map'", "true", "42", "[X-One]", "{only}"] {
        let yaml = with_rules(&format!(
            "{PROXIES}proxy-groups:\n  - name: Auto\n    type: url-test\n    url: http://h.example/\n    proxies: [A]\n    expected-headers: {container}\n"
        ));
        assert_eq!(err(&yaml).code, "INVALID_HEALTH_CHECK", "{container}");
    }
    for kind in ["select", "relay"] {
        for expected in ["null", "{}"] {
            let yaml = with_rules(&format!(
                "{PROXIES}proxy-groups:\n  - {{name: Manual, type: {kind}, expected-headers: {expected}, proxies: [A]}}\n"
            ));
            assert_eq!(err(&yaml).code, "INVALID_GROUP_OPTION", "{kind} {expected}");
        }
    }
    let lazy_invalid = with_rules(&format!(
        "{PROXIES}proxy-groups:\n  - {{name: Auto, type: url-test, lazy: true, url: http://h.example/, expected-headers: 7, proxies: [A]}}\n"
    ));
    assert_eq!(err(&lazy_invalid).code, "INVALID_HEALTH_CHECK");
}

#[test]
fn expected_health_body_defaults_and_explicit_values_are_bounded_and_redacted() {
    assert_eq!(MAX_HEALTH_EXPECTED_BODY_BYTES, 1024);
    for raw in [None, Some("null")] {
        let field = raw.map_or_else(String::new, |value| format!(", expected-body: {value}"));
        for kind in ["url-test", "fallback", "load-balance"] {
            let yaml = with_rules(&format!(
                "{PROXIES}proxy-groups:\n  - {{name: Auto, type: {kind}, url: http://h.example/, proxies: [A]{field}}}\n"
            ));
            let config = ok(&yaml);
            let health = config.proxy_group("Auto").unwrap().health().unwrap();
            assert!(health.expected_body.is_none(), "{kind} {raw:?}");
            assert!(health.expected_headers.is_empty());
            assert!(health.headers.is_empty());
        }
    }
    let empty = with_rules(&format!(
        "{PROXIES}proxy-groups:\n  - name: Auto\n    type: fallback\n    url: http://h.example/\n    proxies: [A]\n    expected-body: ''\n"
    ));
    let config = ok(&empty);
    let health = config.proxy_group("Auto").unwrap().health().unwrap();
    assert_eq!(health.expected_body.as_ref().unwrap().value(), "");
    let debug_empty = format!("{:?}", health.expected_body);
    assert!(debug_empty.contains("HealthExpectedBody") && debug_empty.contains("<redacted>"));

    let yaml = with_rules(&format!(
        "{PROXIES}proxy-groups:\n  - name: Auto\n    type: load-balance\n    url: http://h.example/health\n    proxies: [A]\n    expected-status: 200-299\n    expected-body: \"ready\\nuid=42\\té  secret-ready\"\n"
    ));
    let config = ok(&yaml);
    let health = config.proxy_group("Auto").unwrap().health().unwrap();
    let expected = health.expected_body.as_ref().expect("configured body");
    assert_eq!(expected.value(), "ready\nuid=42\té  secret-ready");
    assert_eq!(expected.clone(), *expected);
    assert!(health.expected_headers.is_empty() && health.headers.is_empty() && health.lazy);
    assert!(health.expected_status.matches(200));
    assert!(!health.expected_status.matches(199));
    let debug_body = format!("{expected:?}");
    assert_eq!(debug_body, "HealthExpectedBody { value: \"<redacted>\" }");
    let debug_health = format!("{health:?}");
    assert!(debug_health.contains("HealthExpectedBody") && debug_health.contains("<redacted>"));
    for private in ["ready", "uid=42", "secret-ready", "é"] {
        assert!(!debug_body.contains(private));
        assert!(!debug_health.contains(private), "{private}");
    }

    let max_body = "b".repeat(MAX_HEALTH_EXPECTED_BODY_BYTES);
    let exact = with_rules(&format!(
        "{PROXIES}proxy-groups:\n  - {{name: Auto, type: url-test, url: http://h.example/, expected-body: {max_body}, proxies: [A]}}\n"
    ));
    let config = ok(&exact);
    let health = config.proxy_group("Auto").unwrap().health().unwrap();
    let expected = health.expected_body.as_ref().unwrap();
    assert_eq!(expected.value().len(), MAX_HEALTH_EXPECTED_BODY_BYTES);
    assert_eq!(expected.value(), max_body);
    let utf8_exact = "é".repeat(MAX_HEALTH_EXPECTED_BODY_BYTES / 2);
    assert_eq!(utf8_exact.len(), MAX_HEALTH_EXPECTED_BODY_BYTES);
    for kind in ["url-test", "fallback", "load-balance"] {
        let yaml = with_rules(&format!(
            "{PROXIES}proxy-groups:\n  - {{name: Auto, type: {kind}, url: http://h.example/, expected-body: '{utf8_exact}', proxies: [A]}}\n"
        ));
        let config = ok(&yaml);
        let health = config.proxy_group("Auto").unwrap().health().unwrap();
        assert_eq!(health.expected_body.as_ref().unwrap().value(), utf8_exact);
    }
}

#[test]
fn expected_health_body_rejects_nonstrings_and_excess_utf8_bytes_without_echo() {
    let too_long = "z".repeat(MAX_HEALTH_EXPECTED_BODY_BYTES + 1);
    let yaml = with_rules(&format!(
        "{PROXIES}proxy-groups:\n  - {{name: Auto, type: url-test, url: http://h.example/, expected-body: {too_long}, proxies: [A]}}\n"
    ));
    let error = err(&yaml);
    assert_eq!(error.code, "INVALID_HEALTH_CHECK");
    assert!(error
        .message
        .contains("expected-body must be a string of 0 to 1024 UTF-8 bytes"));
    assert!(!error.message.contains(&too_long));
    let too_many_bytes = "é".repeat(MAX_HEALTH_EXPECTED_BODY_BYTES / 2 + 1);
    let yaml = with_rules(&format!(
        "{PROXIES}proxy-groups:\n  - {{name: Auto, type: fallback, url: http://h.example/, expected-body: '{too_many_bytes}', proxies: [A]}}\n"
    ));
    let error = err(&yaml);
    assert_eq!(error.code, "INVALID_HEALTH_CHECK");
    assert!(!error.message.contains("é"));
    for invalid in ["42", "true", "3.5", "[secret-body]", "{text: secret-body}"] {
        let yaml = with_rules(&format!(
            "{PROXIES}proxy-groups:\n  - {{name: Auto, type: load-balance, url: http://h.example/, expected-body: {invalid}, proxies: [A]}}\n"
        ));
        let error = err(&yaml);
        assert_eq!(error.code, "INVALID_HEALTH_CHECK", "{invalid}");
        assert!(!error.message.contains("secret-body"));
        assert!(error.message.len() < 180);
    }
    let lazy_invalid = with_rules(&format!(
        "{PROXIES}proxy-groups:\n  - {{name: Auto, type: url-test, lazy: true, url: http://h.example/, expected-body: 7, proxies: [A]}}\n"
    ));
    assert_eq!(err(&lazy_invalid).code, "INVALID_HEALTH_CHECK");
    for kind in ["select", "relay"] {
        for expected in ["null", "'ready'"] {
            let yaml = with_rules(&format!(
                "{PROXIES}proxy-groups:\n  - {{name: Manual, type: {kind}, expected-body: {expected}, proxies: [A]}}\n"
            ));
            let error = err(&yaml);
            assert_eq!(error.code, "INVALID_GROUP_OPTION", "{kind} {expected}");
            assert!(!error.message.contains("ready"));
        }
    }
}

#[test]
fn expected_health_body_prefix_defaults_explicit_bytes_and_redaction_are_bounded() {
    assert_eq!(MIN_HEALTH_EXPECTED_BODY_PREFIX_BYTES, 1);
    assert_eq!(MAX_HEALTH_EXPECTED_BODY_BYTES, 1024);
    for raw in [None, Some("null")] {
        let field = raw.map_or_else(String::new, |value| {
            format!(", expected-body-prefix: {value}")
        });
        for kind in ["url-test", "fallback", "load-balance"] {
            let yaml = with_rules(&format!(
                "{PROXIES}proxy-groups:\n  - {{name: Auto, type: {kind}, url: http://h.example/, proxies: [A]{field}}}\n"
            ));
            let config = ok(&yaml);
            let health = config.proxy_group("Auto").unwrap().health().unwrap();
            assert!(health.expected_body_prefix.is_none(), "{kind} {raw:?}");
            assert!(health.expected_body.is_none() && health.expected_headers.is_empty());
        }
    }
    let explicit = with_rules(&format!(
        "{PROXIES}proxy-groups:\n  - name: Auto\n    type: fallback\n    url: http://h.example/health\n    proxies: [A]\n    expected-body: null\n    expected-body-prefix: 'ready-prefix  é '\n"
    ));
    let config = ok(&explicit);
    let health = config.proxy_group("Auto").unwrap().health().unwrap();
    assert!(health.expected_body.is_none() && health.expected_headers.is_empty());
    let prefix = health
        .expected_body_prefix
        .as_ref()
        .expect("configured prefix");
    assert_eq!(prefix.value(), "ready-prefix  é ");
    assert_eq!(prefix.clone(), *prefix);
    let debug_prefix = format!("{prefix:?}");
    assert_eq!(
        debug_prefix,
        "HealthExpectedBodyPrefix { value: \"<redacted>\" }"
    );
    let debug_health = format!("{health:?}");
    for private in ["ready-prefix", "é"] {
        assert!(!debug_prefix.contains(private), "{private}");
        assert!(!debug_health.contains(private), "{private}");
    }
    assert!(
        debug_health.contains("HealthExpectedBodyPrefix") && debug_health.contains("<redacted>")
    );
    let max_ascii = "p".repeat(MAX_HEALTH_EXPECTED_BODY_BYTES);
    let max_utf8 = "é".repeat(MAX_HEALTH_EXPECTED_BODY_BYTES / 2);
    for kind in ["url-test", "fallback", "load-balance"] {
        for prefix in [&max_ascii, &max_utf8] {
            let yaml = with_rules(&format!(
                "{PROXIES}proxy-groups:\n  - {{name: Auto, type: {kind}, url: http://h.example/, expected-body-prefix: '{prefix}', proxies: [A]}}\n"
            ));
            let config = ok(&yaml);
            let health = config.proxy_group("Auto").unwrap().health().unwrap();
            assert!(health.expected_body.is_none());
            assert_eq!(
                health.expected_body_prefix.as_ref().unwrap().value(),
                prefix
            );
        }
    }
    // An absent prefix does not affect the existing exact expectation.
    let exact = with_rules(&format!(
        "{PROXIES}proxy-groups:\n  - {{name: Auto, type: url-test, url: http://h.example/, expected-body-prefix: null, expected-body: 'exact-ok', proxies: [A]}}\n"
    ));
    let config = ok(&exact);
    let health = config.proxy_group("Auto").unwrap().health().unwrap();
    assert_eq!(health.expected_body.as_ref().unwrap().value(), "exact-ok");
    assert!(health.expected_body_prefix.is_none());
}

#[test]
fn expected_health_body_prefix_rejects_empty_nonstrings_oversize_and_conflicts_without_echo() {
    let empty = with_rules(&format!(
        "{PROXIES}proxy-groups:\n  - {{name: Auto, type: fallback, url: http://h.example/, expected-body-prefix: '', proxies: [A]}}\n"
    ));
    let error = err(&empty);
    assert_eq!(error.code, "INVALID_HEALTH_CHECK");
    assert!(error
        .message
        .contains("expected-body-prefix must be a string of 1 to 1024 UTF-8 bytes"));
    let too_long = format!(
        "secret-prefix{}",
        "z".repeat(MAX_HEALTH_EXPECTED_BODY_BYTES)
    );
    let too_many_bytes = "é".repeat(MAX_HEALTH_EXPECTED_BODY_BYTES / 2 + 1);
    for invalid in [
        too_long.as_str(),
        too_many_bytes.as_str(),
        "42",
        "true",
        "3.5",
        "[secret-prefix-list]",
        "{text: secret-prefix-map}",
    ] {
        let value = if invalid
            .starts_with(|c: char| c.is_ascii_digit() || c == 't' || c == '[' || c == '{')
        {
            invalid.to_owned()
        } else {
            format!("'{invalid}'")
        };
        let yaml = with_rules(&format!("{PROXIES}proxy-groups:\n  - {{name: Auto, type: url-test, url: http://h.example/, expected-body-prefix: {value}, proxies: [A]}}\n"));
        let error = err(&yaml);
        assert_eq!(error.code, "INVALID_HEALTH_CHECK", "{invalid}");
        assert!(!error.message.contains("secret-prefix"), "{invalid}");
        assert!(error.message.len() < 220);
    }
    for (exact, prefix) in [
        ("'secret-body-value'", "'secret-prefix-value'"),
        ("''", "'x'"),
    ] {
        for kind in ["url-test", "fallback", "load-balance"] {
            let conflict = with_rules(&format!("{PROXIES}proxy-groups:\n  - {{name: Auto, type: {kind}, url: http://h.example/, expected-body: {exact}, expected-body-prefix: {prefix}, proxies: [A]}}\n"));
            let error = err(&conflict);
            assert_eq!(error.code, "INVALID_HEALTH_CHECK");
            assert!(error
                .message
                .contains("expected-body and expected-body-prefix cannot both be configured"));
            assert!(
                !error.message.contains("secret-body-value")
                    && !error.message.contains("secret-prefix-value")
            );
        }
    }
    let lazy_invalid = with_rules(&format!("{PROXIES}proxy-groups:\n  - {{name: Auto, type: url-test, lazy: true, url: http://h.example/, expected-body-prefix: '', proxies: [A]}}\n"));
    assert_eq!(err(&lazy_invalid).code, "INVALID_HEALTH_CHECK");
    for kind in ["select", "relay"] {
        for expected in ["null", "'secret-prefix-value'"] {
            let yaml = with_rules(&format!("{PROXIES}proxy-groups:\n  - {{name: Manual, type: {kind}, expected-body-prefix: {expected}, proxies: [A]}}\n"));
            let error = err(&yaml);
            assert_eq!(error.code, "INVALID_GROUP_OPTION", "{kind} {expected}");
            assert!(!error.message.contains("secret-prefix-value"));
        }
    }
}

#[test]
fn response_header_limit_defaults_to_16k_and_explicit_values_are_bounded() {
    assert_eq!(DEFAULT_HEALTH_MAX_RESPONSE_HEAD_BYTES, 16 * 1024);
    assert_eq!(MIN_HEALTH_MAX_RESPONSE_HEAD_BYTES, 256);
    assert_eq!(MAX_HEALTH_MAX_RESPONSE_HEAD_BYTES, 65_536);
    for raw in [None, Some("null")] {
        let field = raw.map_or_else(String::new, |value| {
            format!(", max-response-header-bytes: {value}")
        });
        for kind in ["url-test", "fallback", "load-balance"] {
            let yaml = with_rules(&format!(
                "{PROXIES}proxy-groups:\n  - {{name: Auto, type: {kind}, url: http://h.example/, proxies: [A]{field}}}\n"
            ));
            let config = ok(&yaml);
            let health = config.proxy_group("Auto").unwrap().health().unwrap();
            let raw_limit: Option<u32> = health.max_response_header_bytes;
            assert!(raw_limit.is_none(), "{kind} {raw:?}");
            assert_eq!(health.response_header_limit_bytes(), 16 * 1024);
            assert!(health.lazy && health.expected_body.is_none());
        }
    }
    for kind in ["url-test", "fallback", "load-balance"] {
        for value in [256u32, 16 * 1024, 32 * 1024, 65_536] {
            let yaml = with_rules(&format!(
                "{PROXIES}proxy-groups:\n  - {{name: Auto, type: {kind}, url: http://h.example/, interval: 37, timeout: 9, max-response-header-bytes: {value}, proxies: [A]}}\n"
            ));
            let config = ok(&yaml);
            let health = config.proxy_group("Auto").unwrap().health().unwrap();
            assert_eq!(health.max_response_header_bytes, Some(value));
            assert_eq!(health.response_header_limit_bytes(), value as usize);
            assert_eq!(health.interval_milliseconds(), 37_000);
            assert_eq!(health.timeout_milliseconds(), 9_000);
            let debug = format!("{health:?}");
            assert!(debug.contains(&format!("max_response_header_bytes: Some({value})")));
        }
    }
}

#[test]
fn response_header_limit_rejects_out_of_range_and_wrong_types_without_echo() {
    for raw in [
        "0",
        "255",
        "65537",
        "4294967295",
        "4294967296",
        "-1",
        "256.0",
        "true",
        "'secret-max-response-header-bytes'",
        "[256]",
        "{bytes: 32768}",
    ] {
        let yaml = with_rules(&format!(
            "{PROXIES}proxy-groups:\n  - {{name: Auto, type: url-test, url: http://h.example/, max-response-header-bytes: {raw}, proxies: [A]}}\n"
        ));
        let error = err(&yaml);
        assert_eq!(error.code, "INVALID_HEALTH_CHECK", "{raw}");
        assert_eq!(
            error.message,
            "proxy-groups[0] max-response-header-bytes must be an integer from 256 to 65536",
            "{raw}"
        );
        assert!(!error.message.contains("secret-max-response-header-bytes"));
    }
    let lazy_invalid = with_rules(&format!(
        "{PROXIES}proxy-groups:\n  - {{name: Auto, type: fallback, lazy: true, url: http://h.example/, max-response-header-bytes: 128, proxies: [A]}}\n"
    ));
    assert_eq!(err(&lazy_invalid).code, "INVALID_HEALTH_CHECK");
    for kind in ["select", "relay"] {
        for raw in ["null", "256", "32768"] {
            let yaml = with_rules(&format!(
                "{PROXIES}proxy-groups:\n  - {{name: Manual, type: {kind}, max-response-header-bytes: {raw}, proxies: [A]}}\n"
            ));
            let error = err(&yaml);
            assert_eq!(error.code, "INVALID_GROUP_OPTION", "{kind} {raw}");
            assert!(error.message.len() < 140);
        }
    }
}

#[test]
fn response_header_field_limit_is_optional_and_explicit_values_are_bounded() {
    assert_eq!(MIN_HEALTH_MAX_RESPONSE_HEADER_FIELDS, 1);
    assert_eq!(MAX_HEALTH_MAX_RESPONSE_HEADER_FIELDS, 256);
    for raw in [None, Some("null")] {
        let field = raw.map_or_else(String::new, |value| {
            format!(", max-response-header-fields: {value}")
        });
        for kind in ["url-test", "fallback", "load-balance"] {
            let yaml = with_rules(&format!(
                "{PROXIES}proxy-groups:\n  - {{name: Auto, type: {kind}, url: http://h.example/, proxies: [A]{field}}}\n"
            ));
            let config = ok(&yaml);
            let health = config.proxy_group("Auto").unwrap().health().unwrap();
            let raw_limit: Option<u16> = health.max_response_header_fields;
            assert!(raw_limit.is_none(), "{kind} {raw:?}");
            assert_eq!(health.response_header_limit_fields(), None);
            assert_eq!(health.response_header_limit_bytes(), 16 * 1024);
            assert!(health.lazy && health.expected_body.is_none());
            assert!(health.expected_body_prefix.is_none());
            let debug = format!("{health:?}");
            assert!(debug.contains("max_response_header_fields: None"));
            assert!(debug.contains("max_response_header_bytes: None"));
        }
    }
    for kind in ["url-test", "fallback", "load-balance"] {
        for value in [1u16, 16, 64, 256] {
            let yaml = with_rules(&format!(
                "{PROXIES}proxy-groups:\n  - {{name: Auto, type: {kind}, url: http://h.example/, interval: 37, timeout: 9, max-response-header-fields: {value}, proxies: [A]}}\n"
            ));
            let config = ok(&yaml);
            let health = config.proxy_group("Auto").unwrap().health().unwrap();
            assert_eq!(health.max_response_header_fields, Some(value));
            assert_eq!(health.response_header_limit_fields(), Some(value as usize));
            assert_eq!(health.response_header_limit_bytes(), 16 * 1024);
            assert_eq!(health.interval_milliseconds(), 37_000);
            assert_eq!(health.timeout_milliseconds(), 9_000);
            let debug = format!("{health:?}");
            assert!(debug.contains(&format!("max_response_header_fields: Some({value})")));
        }
    }
    let both = ok(&with_rules(&format!(
        "{PROXIES}proxy-groups:\n  - {{name: Auto, type: load-balance, lazy: true, url: http://h.example/, max-response-header-bytes: 32768, max-response-header-fields: 32, proxies: [A]}}\n"
    )));
    let health = both.proxy_group("Auto").unwrap().health().unwrap();
    assert_eq!(health.response_header_limit_bytes(), 32_768);
    assert_eq!(health.response_header_limit_fields(), Some(32));
    assert!(health.lazy);
}

#[test]
fn response_header_field_limit_rejects_bad_values_without_echo_or_manual_fallback() {
    for raw in [
        "0",
        "257",
        "65536",
        "-1",
        "1.0",
        "true",
        "'secret-max-response-header-fields'",
        "[1]",
        "{fields: 32}",
    ] {
        let yaml = with_rules(&format!(
            "{PROXIES}proxy-groups:\n  - {{name: Auto, type: url-test, url: http://h.example/, max-response-header-fields: {raw}, proxies: [A]}}\n"
        ));
        let error = err(&yaml);
        assert_eq!(error.code, "INVALID_HEALTH_CHECK", "{raw}");
        assert_eq!(
            error.message,
            "proxy-groups[0] max-response-header-fields must be an integer from 1 to 256",
            "{raw}"
        );
        assert!(!error.message.contains("secret-max-response-header-fields"));
    }
    let lazy_invalid = with_rules(&format!(
        "{PROXIES}proxy-groups:\n  - {{name: Auto, type: fallback, lazy: true, url: http://h.example/, max-response-header-fields: 257, proxies: [A]}}\n"
    ));
    assert_eq!(err(&lazy_invalid).code, "INVALID_HEALTH_CHECK");
    for kind in ["select", "relay"] {
        for raw in ["null", "1", "64"] {
            let yaml = with_rules(&format!(
                "{PROXIES}proxy-groups:\n  - {{name: Manual, type: {kind}, max-response-header-fields: {raw}, proxies: [A]}}\n"
            ));
            let error = err(&yaml);
            assert_eq!(error.code, "INVALID_GROUP_OPTION", "{kind} {raw}");
            assert!(error.message.len() < 140);
        }
    }
}

#[test]
fn group_bounds_and_same_name_as_proxy_are_enforced() {
    // Duplicate names across proxies and groups.
    let dup = with_rules(&format!(
        "{PROXIES}proxy-groups:\n  - {{name: A, type: select, proxies: [B]}}"
    ));
    assert_eq!(err(&dup).code, "DUPLICATE_OUTBOUND");
    let mut groups = String::from("proxy-groups:\n");
    for i in 0..257 {
        groups.push_str(&format!(
            "  - {{name: G{i}, type: select, proxies: [DIRECT]}}\n"
        ));
    }
    let e = err(&with_rules(&groups));
    assert_eq!(e.code, "TOO_MANY_PROXY_GROUPS");
    let mut members = String::new();
    for _ in 0..257 {
        members.push_str("    - D\n");
    }
    let e = err(&with_rules(&format!(
        "proxy-groups:\n  - name: Big\n    type: select\n    proxies:\n{members}"
    )));
    assert_eq!(e.code, "INVALID_GROUP_OPTION");
}

fn millisecond_health(kind: &str, timing: &str) -> Config {
    ok(&with_rules(&format!(
        "{PROXIES}proxy-groups:\n  - {{name: Auto, type: {kind}, url: http://h.example/, {timing}, proxies: [A]}}\n"
    )))
}

#[test]
fn millisecond_timing_overrides_resolve_exactly_across_automatic_kinds() {
    assert_eq!(MAX_HEALTH_INTERVAL_MS, 86_400_000);
    assert_eq!(MAX_HEALTH_TIMEOUT_MS, 600_000);
    for kind in ["url-test", "fallback", "load-balance"] {
        let fast = millisecond_health(kind, "interval-ms: 40, timeout-ms: 25");
        let h = fast.proxy_group("Auto").unwrap().health().unwrap();
        assert_eq!(
            (
                h.interval_seconds,
                h.timeout_seconds,
                h.interval_ms,
                h.timeout_ms,
                h.interval_milliseconds(),
                h.timeout_milliseconds()
            ),
            (300, 5, Some(40), Some(25), 40, 25),
            "{kind}"
        );

        let minimum = millisecond_health(kind, "interval-ms: 1, timeout-ms: 1");
        let h = minimum.proxy_group("Auto").unwrap().health().unwrap();
        assert_eq!(
            (h.interval_milliseconds(), h.timeout_milliseconds()),
            (1, 1)
        );
        let maximum = millisecond_health(kind, "interval-ms: 86400000, timeout-ms: 600000");
        let h = maximum.proxy_group("Auto").unwrap().health().unwrap();
        assert_eq!(
            (
                h.interval_ms,
                h.timeout_ms,
                h.interval_milliseconds(),
                h.timeout_milliseconds()
            ),
            (Some(86_400_000), Some(600_000), 86_400_000, 600_000)
        );

        let mixed = millisecond_health(kind, "interval: 1, timeout-ms: 1000");
        let h = mixed.proxy_group("Auto").unwrap().health().unwrap();
        assert_eq!(
            (
                h.interval_seconds,
                h.timeout_seconds,
                h.interval_ms,
                h.timeout_ms,
                h.interval_milliseconds(),
                h.timeout_milliseconds()
            ),
            (1, 5, None, Some(1000), 1000, 1000)
        );
        let mixed = millisecond_health(kind, "interval-ms: 2000, timeout: 2");
        let h = mixed.proxy_group("Auto").unwrap().health().unwrap();
        assert_eq!(
            (
                h.interval_seconds,
                h.timeout_seconds,
                h.interval_ms,
                h.timeout_ms,
                h.interval_milliseconds(),
                h.timeout_milliseconds()
            ),
            (300, 2, Some(2000), None, 2000, 2000)
        );
        let mixed_max = millisecond_health(kind, "interval: 86400, timeout-ms: 600000");
        let h = mixed_max.proxy_group("Auto").unwrap().health().unwrap();
        assert_eq!(
            (h.interval_milliseconds(), h.timeout_milliseconds()),
            (86_400_000, 600_000)
        );

        let inherited = millisecond_health(kind, "interval-ms: 5000");
        let h = inherited.proxy_group("Auto").unwrap().health().unwrap();
        assert_eq!(
            (
                h.interval_ms,
                h.timeout_ms,
                h.interval_milliseconds(),
                h.timeout_milliseconds()
            ),
            (Some(5000), None, 5000, 5000)
        );
        let inherited = millisecond_health(kind, "timeout-ms: 5000");
        let h = inherited.proxy_group("Auto").unwrap().health().unwrap();
        assert_eq!(
            (
                h.interval_seconds,
                h.timeout_seconds,
                h.interval_milliseconds(),
                h.timeout_milliseconds()
            ),
            (300, 5, 300_000, 5000)
        );

        let nulls = millisecond_health(
            kind,
            "interval: null, timeout: null, interval-ms: 50, timeout-ms: 30",
        );
        let h = nulls.proxy_group("Auto").unwrap().health().unwrap();
        assert_eq!(
            (
                h.interval_seconds,
                h.timeout_seconds,
                h.interval_ms,
                h.timeout_ms,
                h.interval_milliseconds(),
                h.timeout_milliseconds()
            ),
            (300, 5, Some(50), Some(30), 50, 30)
        );
        let cleared = millisecond_health(
            kind,
            "interval: null, timeout: null, interval-ms: null, timeout-ms: null",
        );
        let h = cleared.proxy_group("Auto").unwrap().health().unwrap();
        assert_eq!(
            (
                h.interval_seconds,
                h.timeout_seconds,
                h.interval_ms,
                h.timeout_ms,
                h.interval_milliseconds(),
                h.timeout_milliseconds()
            ),
            (300, 5, None, None, 300_000, 5000)
        );
    }
}

#[test]
fn malformed_millisecond_timing_and_alias_conflicts_are_rejected_without_echo() {
    let interval_suffix = "interval-ms must be an integer from 1 to 86400000 milliseconds";
    let timeout_suffix = "timeout-ms must be an integer from 1 to 600000 milliseconds";
    for value in [
        "0",
        "-1",
        "86400001",
        "40.5",
        "'synthetic-interval-ms-marker'",
        "true",
        "[40]",
        "{v: 40}",
    ] {
        let yaml = with_rules(&format!(
            "{PROXIES}proxy-groups:\n  - {{name: Auto, type: url-test, url: http://h.example/, interval-ms: {value}, proxies: [A]}}\n"
        ));
        let error = parse_config(&yaml)
            .err()
            .unwrap_or_else(|| panic!("interval-ms {value} was unexpectedly accepted"));
        assert_eq!(error.code, "INVALID_HEALTH_CHECK", "{value}");
        assert_eq!(
            error.message,
            format!("proxy-groups[0] {interval_suffix}"),
            "{value}"
        );
        assert!(!error.message.contains("synthetic-interval-ms-marker"));
    }
    for value in [
        "0",
        "-1",
        "600001",
        "25.5",
        "'synthetic-timeout-ms-marker'",
        "false",
        "[25]",
        "{v: 25}",
    ] {
        let yaml = with_rules(&format!(
            "{PROXIES}proxy-groups:\n  - {{name: Auto, type: url-test, url: http://h.example/, timeout-ms: {value}, proxies: [A]}}\n"
        ));
        let error = parse_config(&yaml)
            .err()
            .unwrap_or_else(|| panic!("timeout-ms {value} was unexpectedly accepted"));
        assert_eq!(error.code, "INVALID_HEALTH_CHECK", "{value}");
        assert_eq!(
            error.message,
            format!("proxy-groups[0] {timeout_suffix}"),
            "{value}"
        );
        assert!(!error.message.contains("synthetic-timeout-ms-marker"));
    }
    for (timing, suffix) in [
        (
            "interval: 60, interval-ms: 60000",
            "interval and interval-ms must not both specify a value",
        ),
        (
            "interval: 'synthetic-interval-conflict', interval-ms: 40000",
            "interval and interval-ms must not both specify a value",
        ),
        (
            "timeout: 1, timeout-ms: 1000",
            "timeout and timeout-ms must not both specify a value",
        ),
        (
            "timeout: false, timeout-ms: 25",
            "timeout and timeout-ms must not both specify a value",
        ),
    ] {
        let yaml = with_rules(&format!(
            "{PROXIES}proxy-groups:\n  - {{name: Auto, type: fallback, url: http://h.example/, {timing}, proxies: [A]}}\n"
        ));
        let error = parse_config(&yaml)
            .err()
            .unwrap_or_else(|| panic!("conflict {timing} was unexpectedly accepted"));
        assert_eq!(error.code, "INVALID_HEALTH_CHECK", "{timing}");
        assert_eq!(error.message, format!("proxy-groups[0] {suffix}"));
        assert!(!error.message.contains("synthetic-"));
    }
    for timing in [
        "interval-ms: 40, timeout-ms: 41",
        "interval-ms: 999, timeout-ms: 1000",
        "interval: 1, timeout-ms: 1001",
        "interval-ms: 1000, timeout: 2",
        "interval: 1, timeout: 2",
        "interval-ms: 4999",
    ] {
        let yaml = with_rules(&format!(
            "{PROXIES}proxy-groups:\n  - {{name: Auto, type: load-balance, url: http://h.example/, {timing}, proxies: [A]}}\n"
        ));
        let error = parse_config(&yaml)
            .err()
            .unwrap_or_else(|| panic!("ordering {timing} was unexpectedly accepted"));
        assert_eq!(error.code, "INVALID_HEALTH_CHECK", "{timing}");
        assert_eq!(
            error.message, "proxy-groups[0] timeout must not exceed interval",
            "{timing}"
        );
    }
    for kind in ["select", "relay"] {
        for timing in [
            "interval-ms: 40",
            "timeout-ms: 25",
            "interval-ms: null",
            "timeout-ms: null",
        ] {
            let yaml = with_rules(&format!(
                "{PROXIES}proxy-groups:\n  - {{name: Manual, type: {kind}, {timing}, proxies: [A]}}\n"
            ));
            let error = parse_config(&yaml)
                .err()
                .unwrap_or_else(|| panic!("{kind} {timing} was unexpectedly accepted"));
            assert_eq!(error.code, "INVALID_GROUP_OPTION", "{kind} {timing}");
            assert!(error.message.contains("health-check fields are only valid"));
        }
    }
}

#[test]
fn accept_health_chunked_body_defaults_false_and_explicit_true_requires_body_expectation() {
    assert_eq!(MAX_HEALTH_CHUNKED_BODY_WIRE_BYTES, 8192);
    for kind in ["url-test", "fallback", "load-balance"] {
        for raw in [None, Some("null"), Some("false")] {
            let field = raw.map_or_else(String::new, |value| {
                format!(", accept-chunked-body: {value}")
            });
            for body in [
                "",
                ", expected-body: 'secret-exact-value'",
                ", expected-body-prefix: 'secret-prefix-value'",
            ] {
                let yaml = with_rules(&format!(
                    "{PROXIES}proxy-groups:\n  - {{name: Auto, type: {kind}, url: http://h.example/, proxies: [A]{field}{body}}}\n"
                ));
                let config = ok(&yaml);
                let health = config.proxy_group("Auto").unwrap().health().unwrap();
                assert!(!health.accept_chunked_body, "{kind} {raw:?} {body}");
                let debug = format!("{health:?}");
                assert!(debug.contains("accept_chunked_body: false"));
                assert!(
                    !debug.contains("secret-exact-value") && !debug.contains("secret-prefix-value")
                );
            }
        }
        for body in [
            "expected-body: ''",
            "expected-body: 'secret-exact-value'",
            "expected-body-prefix: 'secret-prefix-value'",
        ] {
            for lazy in [None, Some("false"), Some("true")] {
                let lazy_field = lazy.map_or_else(String::new, |value| format!(", lazy: {value}"));
                let yaml = with_rules(&format!(
                    "{PROXIES}proxy-groups:\n  - {{name: Auto, type: {kind}, url: http://h.example/, {body}, accept-chunked-body: true{lazy_field}, proxies: [A]}}\n"
                ));
                let config = ok(&yaml);
                let health = config.proxy_group("Auto").unwrap().health().unwrap();
                assert!(health.accept_chunked_body, "{kind} {body} {lazy:?}");
                assert_eq!(health.lazy, lazy != Some("false"), "{kind} {body} {lazy:?}");
                let debug = format!("{health:?}");
                assert!(debug.contains("accept_chunked_body: true"));
                assert!(
                    !debug.contains("secret-exact-value") && !debug.contains("secret-prefix-value")
                );
            }
        }
    }
}

#[test]
fn accept_health_chunked_body_rejects_wrong_types_unpaired_opt_in_and_non_auto_groups() {
    for raw in [
        "0",
        "1",
        "true-value-not-bool",
        "1.0",
        "'secret-chunked-option'",
        "[true]",
        "{enabled: true}",
    ] {
        let yaml = with_rules(&format!(
            "{PROXIES}proxy-groups:\n  - {{name: Auto, type: url-test, url: http://h.example/, expected-body: ok, accept-chunked-body: {raw}, proxies: [A]}}\n"
        ));
        let error = err(&yaml);
        assert_eq!(error.code, "INVALID_HEALTH_CHECK", "{raw}");
        assert_eq!(
            error.message,
            "proxy-groups[0] accept-chunked-body must be a boolean"
        );
        assert!(!error.message.contains("secret-") && !error.message.contains("true-value"));
    }
    for raw in [None, Some("null"), Some("false")] {
        let field = raw.map_or_else(String::new, |value| {
            format!(", accept-chunked-body: {value}")
        });
        for kind in ["url-test", "fallback", "load-balance"] {
            for body in [None, Some("null")] {
                let body =
                    body.map_or_else(String::new, |value| format!(", expected-body: {value}"));
                let yaml = with_rules(&format!(
                    "{PROXIES}proxy-groups:\n  - {{name: Auto, type: {kind}, url: http://h.example/, proxies: [A]{body}{field}}}\n"
                ));
                let config = ok(&yaml);
                assert!(
                    !config
                        .proxy_group("Auto")
                        .unwrap()
                        .health()
                        .unwrap()
                        .accept_chunked_body,
                    "{kind} {raw:?} {body}"
                );
            }
            for body in ["", ", expected-body: null"] {
                let yaml = with_rules(&format!(
                    "{PROXIES}proxy-groups:\n  - {{name: Auto, type: {kind}, url: http://h.example/, accept-chunked-body: true{body}, proxies: [A]}}\n"
                ));
                let error = err(&yaml);
                assert_eq!(error.code, "INVALID_HEALTH_CHECK");
                assert_eq!(error.message, "proxy-groups[0] accept-chunked-body requires expected-body or expected-body-prefix");
            }
        }
    }
    let conflict = with_rules(&format!(
        "{PROXIES}proxy-groups:\n  - {{name: Auto, type: url-test, url: http://h.example/, expected-body: 'secret-exact-value', expected-body-prefix: 'secret-prefix-value', accept-chunked-body: true, proxies: [A]}}\n"
    ));
    let error = err(&conflict);
    assert_eq!(error.code, "INVALID_HEALTH_CHECK");
    assert!(error
        .message
        .contains("expected-body and expected-body-prefix cannot both be configured"));
    assert!(!error.message.contains("secret-"));
    let malformed_after_conflict = with_rules(&format!(
        "{PROXIES}proxy-groups:\n  - {{name: Auto, type: url-test, url: http://h.example/, expected-body: 'secret-exact-value', expected-body-prefix: 'secret-prefix-value', accept-chunked-body: 'secret-bad-type', proxies: [A]}}\n"
    ));
    let error = err(&malformed_after_conflict);
    assert_eq!(error.code, "INVALID_HEALTH_CHECK");
    assert_eq!(
        error.message,
        "proxy-groups[0] accept-chunked-body must be a boolean"
    );
    assert!(!error.message.contains("secret-"));
    for kind in ["select", "relay"] {
        for raw in ["null", "false", "true"] {
            for body in ["", ", expected-body: ok", ", expected-body-prefix: ok"] {
                let yaml = with_rules(&format!(
                    "{PROXIES}proxy-groups:\n  - {{name: Manual, type: {kind}, accept-chunked-body: {raw}{body}, proxies: [A]}}\n"
                ));
                let error = err(&yaml);
                assert_eq!(error.code, "INVALID_GROUP_OPTION", "{kind} {raw} {body}");
                assert!(error.message.contains("health-check fields are only valid"));
            }
        }
    }
}

#[test]
fn request_health_body_defaults_and_explicit_post_bytes_are_bounded_and_redacted() {
    assert_eq!(MIN_HEALTH_REQUEST_BODY_BYTES, 1);
    assert_eq!(MAX_HEALTH_REQUEST_BODY_BYTES, 1024);
    for kind in ["url-test", "fallback", "load-balance"] {
        for method in [None, Some("POST")] {
            let method_field = method.map_or_else(String::new, |v| format!(", method: {v}"));
            for raw in [None, Some("null")] {
                let field = raw.map_or_else(String::new, |v| format!(", request-body: {v}"));
                let yaml = with_rules(&format!("{PROXIES}proxy-groups:\n  - {{name: Auto, type: {kind}, url: http://h.example/{method_field}{field}, proxies: [A]}}\n"));
                let config = ok(&yaml);
                let health = config.proxy_group("Auto").unwrap().health().unwrap();
                assert!(health.request_body.is_none(), "{kind} {method:?} {raw:?}");
                assert!(
                    health.method == HealthProbeMethod::Get
                        || health.method == HealthProbeMethod::Post
                );
            }
        }
        let one = format!("{PROXIES}proxy-groups:\n  - {{name: Auto, type: {kind}, url: http://h.example/, method: POST, request-body: 'x', proxies: [A]}}\n");
        let health_check = ok(&with_rules(&one));
        assert_eq!(
            health_check
                .proxy_group("Auto")
                .unwrap()
                .health()
                .unwrap()
                .request_body
                .as_ref()
                .unwrap()
                .value(),
            "x"
        );
        assert!(
            health_check
                .proxy_group("Auto")
                .unwrap()
                .health()
                .unwrap()
                .request_body
                .as_ref()
                .unwrap()
                .value()
                .len()
                <= MAX_HEALTH_REQUEST_BODY_BYTES
        );
    }
    for (yaml_body, expected, hidden) in [
        (
            "'{\"probe\":\"secret-payload-value\"}'",
            "{\"probe\":\"secret-payload-value\"}",
            vec!["secret-payload-value", "probe"],
        ),
        (
            "'  leading and trailing  '",
            "  leading and trailing  ",
            vec!["leading", "trailing"],
        ),
        (
            "\"  line one\\nline two\\t\\r\\n  \"",
            "  line one\nline two\t\r\n  ",
            vec!["line one", "line two"],
        ),
        ("'身体-é-🙂'", "身体-é-🙂", vec!["身体", "🙂"]),
    ] {
        let yaml = with_rules(&format!("{PROXIES}proxy-groups:\n  - {{name: Auto, type: url-test, url: http://h.example/, method: POST, request-body: {yaml_body}, headers: {{X-Trace: synthetic-trace}}, expected-headers: {{X-Health: ready}}, expected-body: 'secret-response-value', expected-body-prefix: null, accept-chunked-body: true, max-response-header-bytes: 512, max-response-header-fields: 16, interval-ms: 100, timeout-ms: 50, lazy: true, max-failed-times: 3, proxies: [A]}}\n"));
        let config = ok(&yaml);
        let health = config.proxy_group("Auto").unwrap().health().unwrap();
        assert_eq!(health.method, HealthProbeMethod::Post);
        let body = health
            .request_body
            .as_ref()
            .expect("explicit request entity");
        assert_eq!(body.value(), expected);
        assert_eq!(body.value().len(), expected.len());
        assert_eq!(health.headers.len(), 1);
        assert_eq!(health.expected_headers.len(), 1);
        assert_eq!(
            health.expected_body.as_ref().unwrap().value(),
            "secret-response-value"
        );
        assert!(health.expected_body_prefix.is_none() && health.accept_chunked_body);
        assert_eq!(health.max_response_header_bytes, Some(512));
        assert_eq!(health.max_response_header_fields, Some(16));
        assert_eq!(health.interval_milliseconds(), 100);
        assert_eq!(health.timeout_milliseconds(), 50);
        assert!(health.lazy);
        assert_eq!(health.max_failed_times, 3);
        let body_debug = format!("{body:?}");
        assert_eq!(body_debug, "HealthRequestBody { value: \"<redacted>\" }");
        let health_debug = format!("{health:?}");
        assert!(health_debug
            .contains("request_body: Some(HealthRequestBody { value: \"<redacted>\" })"));
        for secret in hidden {
            assert!(
                !body_debug.contains(secret) && !health_debug.contains(secret),
                "redaction for {secret}"
            );
        }
    }
    for value in ["a".repeat(1024), "é".repeat(512)] {
        let yaml = with_rules(&format!("{PROXIES}proxy-groups:\n  - {{name: Auto, type: load-balance, url: https://h.example/, method: POST, request-body: \"{value}\", expected-body-prefix: 'secret-prefix', accept-chunked-body: true, proxies: [A]}}\n"));
        let config = ok(&yaml);
        let health = config.proxy_group("Auto").unwrap().health().unwrap();
        assert_eq!(health.request_body.as_ref().unwrap().value().len(), 1024);
        assert_eq!(
            health.expected_body_prefix.as_ref().unwrap().value(),
            "secret-prefix"
        );
        assert!(health.accept_chunked_body && health.expected_body.is_none());
        assert!(!format!("{health:?}").contains(&value));
    }
}

#[test]
fn request_health_body_rejects_wrong_method_type_bounds_and_non_auto_groups_without_echo() {
    for method in [
        None,
        Some("GET"),
        Some("HEAD"),
        Some("OPTIONS"),
        Some("null"),
    ] {
        let method_field = method.map_or_else(String::new, |v| format!(", method: {v}"));
        let absent = with_rules(&format!("{PROXIES}proxy-groups:\n  - {{name: Auto, type: url-test, url: http://h.example/{method_field}, request-body: null, proxies: [A]}}\n"));
        assert!(ok(&absent)
            .proxy_group("Auto")
            .unwrap()
            .health()
            .unwrap()
            .request_body
            .is_none());
        let yaml = with_rules(&format!("{PROXIES}proxy-groups:\n  - {{name: Auto, type: url-test, url: http://h.example/{method_field}, request-body: 'secret-post-only', proxies: [A]}}\n"));
        let error = err(&yaml);
        assert_eq!(error.code, "INVALID_HEALTH_CHECK");
        assert_eq!(
            error.message,
            "proxy-groups[0] request-body requires method POST"
        );
        assert!(!error.message.contains("secret-post-only"));
    }
    let malformed = format!(
        "secret-request{}",
        "z".repeat(MAX_HEALTH_REQUEST_BODY_BYTES)
    );
    let too_many_bytes = "é".repeat(MAX_HEALTH_REQUEST_BODY_BYTES / 2 + 1);
    for invalid in [
        "''",
        "42",
        "true",
        "3.5",
        "[secret-request-list]",
        "{text: secret-request-map}",
    ] {
        let yaml = with_rules(&format!("{PROXIES}proxy-groups:\n  - {{name: Auto, type: url-test, url: http://h.example/, method: POST, request-body: {invalid}, proxies: [A]}}\n"));
        let error = err(&yaml);
        assert_eq!(error.code, "INVALID_HEALTH_CHECK", "{invalid}");
        assert_eq!(
            error.message,
            "proxy-groups[0] request-body must be a string of 1 to 1024 UTF-8 bytes"
        );
        assert!(!error.message.contains("secret-request"));
    }
    for invalid in [
        "''".to_owned(),
        format!("\"{malformed}\""),
        format!("\"{too_many_bytes}\""),
    ] {
        for kind in ["url-test", "fallback", "load-balance"] {
            let yaml = with_rules(&format!("{PROXIES}proxy-groups:\n  - {{name: Auto, type: {kind}, url: http://h.example/, method: POST, request-body: {invalid}, proxies: [A]}}\n"));
            let error = err(&yaml);
            assert_eq!(error.code, "INVALID_HEALTH_CHECK");
            assert_eq!(
                error.message,
                "proxy-groups[0] request-body must be a string of 1 to 1024 UTF-8 bytes"
            );
            assert!(!error.message.contains("secret-request") && !error.message.contains('é'));
        }
    }
    for method in ["GET", "HEAD", "OPTIONS", "POST"] {
        let body_error_first = with_rules(&format!("{PROXIES}proxy-groups:\n  - {{name: Auto, type: url-test, url: http://h.example/, method: {method}, request-body: 42, proxies: [A]}}\n"));
        assert_eq!(
            err(&body_error_first).message,
            "proxy-groups[0] request-body must be a string of 1 to 1024 UTF-8 bytes"
        );
    }
    for method in ["get", "POST ", " TRACE", "CONNECT", "42"] {
        let raw = format!("'{method}'");
        let yaml = with_rules(&format!("{PROXIES}proxy-groups:\n  - {{name: Auto, type: url-test, url: http://h.example/, method: {raw}, request-body: 42, proxies: [A]}}\n"));
        let error = err(&yaml);
        assert_eq!(
            error.message,
            "proxy-groups[0] method must be exactly the string GET, HEAD, OPTIONS or POST"
        );
    }
    let conflict = with_rules(&format!("{PROXIES}proxy-groups:\n  - {{name: Auto, type: url-test, url: http://h.example/, method: POST, request-body: 'secret-request-body', expected-body: 'secret-exact', expected-body-prefix: 'secret-prefix', proxies: [A]}}\n"));
    let error = err(&conflict);
    assert_eq!(
        error.message,
        "proxy-groups[0] expected-body and expected-body-prefix cannot both be configured"
    );
    assert!(!error.message.contains("secret-"));
    let lazy_invalid = with_rules(&format!("{PROXIES}proxy-groups:\n  - {{name: Auto, type: url-test, lazy: true, url: http://h.example/, method: POST, request-body: '', proxies: [A]}}\n"));
    assert_eq!(err(&lazy_invalid).code, "INVALID_HEALTH_CHECK");
    for kind in ["select", "relay"] {
        for value in ["null", "'secret-request-body'", "''", "42"] {
            let yaml = with_rules(&format!("{PROXIES}proxy-groups:\n  - {{name: Manual, type: {kind}, request-body: {value}, proxies: [A]}}\n"));
            let error = err(&yaml);
            assert_eq!(error.code, "INVALID_GROUP_OPTION", "{kind} {value}");
            assert!(error.message.contains("health-check fields are only valid"));
            assert!(!error.message.contains("secret-request"));
        }
    }
}
#[test]
fn forbidden_health_headers_default_and_explicit_values_are_bounded_sorted_and_original() {
    for kind in ["url-test", "fallback", "load-balance"] {
        for value in [
            "",
            "    forbidden-headers: null\n",
            "    forbidden-headers: []\n",
        ] {
            let yaml = with_rules(&format!(
                "{PROXIES}proxy-groups:\n  - name: Auto\n    type: {kind}\n    url: http://h.example/health\n    proxies: [A]\n{value}"
            ));
            let config = ok(&yaml);
            let health = config.proxy_group("Auto").unwrap().health().unwrap();
            assert!(health.forbidden_headers.is_empty(), "{kind} {value}");
        }
        let yaml = with_rules(&format!(
            "{PROXIES}proxy-groups:\n  - name: Auto\n    type: {kind}\n    url: http://h.example/health\n    proxies: [A]\n    forbidden-headers: [x-Health, Server, Connection, 'X-Weird_!~', Set-Cookie, Content-Length]\n"
        ));
        let config = ok(&yaml);
        let health = config.proxy_group("Auto").unwrap().health().unwrap();
        assert_eq!(
            health.forbidden_headers,
            [
                "Connection",
                "Content-Length",
                "Server",
                "Set-Cookie",
                "x-Health",
                "X-Weird_!~"
            ],
            "{kind}"
        );
    }
    let names: Vec<String> = (0..16).rev().map(|i| format!("X-H{i:02}")).collect();
    let expected_names: Vec<String> = (0..16).map(|i| format!("X-H{i:02}")).collect();
    let yaml = with_rules(&format!(
        "{PROXIES}proxy-groups:\n  - name: Auto\n    type: url-test\n    url: http://h.example/health\n    method: POST\n    request-body: 'secret-request-body'\n    expected-status: 200\n    interval-ms: 350\n    timeout-ms: 200\n    max-failed-times: 3\n    headers: {{X-Trace: trace}}\n    expected-headers: {{Content-Type: application/json}}\n    forbidden-headers: [{}]\n    expected-body: 'secret-exact-body'\n    accept-chunked-body: true\n    max-response-header-bytes: 4096\n    max-response-header-fields: 32\n    proxies: [A]\n",
        names.join(", ")
    ));
    let config = ok(&yaml);
    let health = config.proxy_group("Auto").unwrap().health().unwrap();
    assert_eq!(health.forbidden_headers, expected_names);
    assert_eq!(health.expected_headers[0].name(), "Content-Type");
    assert_eq!(health.headers[0].value(), "trace");
    assert_eq!(
        health.request_body.as_ref().unwrap().value(),
        "secret-request-body"
    );
    assert_eq!(
        health.expected_body.as_ref().unwrap().value(),
        "secret-exact-body"
    );
    assert!(health.accept_chunked_body);
    assert_eq!(health.response_header_limit_bytes(), 4096);
    assert_eq!(health.response_header_limit_fields(), Some(32));
    assert_eq!(health.interval_milliseconds(), 350);
    assert_eq!(health.timeout_milliseconds(), 200);
    assert_eq!(health.max_failed_times, 3);
    let non_forbidden = with_rules(&format!(
        "{PROXIES}proxy-groups:\n  - name: Auto\n    type: url-test\n    url: http://h.example/health\n    expected-headers: {{Content-Type: application/json}}\n    forbidden-headers: [X-Health, X-Request-Id]\n    proxies: [A]\n"
    ));
    let allowed = ok(&non_forbidden);
    let health = allowed.proxy_group("Auto").unwrap().health().unwrap();
    assert_eq!(health.forbidden_headers, ["X-Health", "X-Request-Id"]);
    assert_eq!(health.expected_headers.len(), 1);
    assert_eq!(health.expected_headers[0].name(), "Content-Type");
}

#[test]
fn forbidden_health_headers_reject_wrong_shapes_types_tokens_duplicates_overlap_and_non_auto_groups_without_echo(
) {
    let shape = "proxy-groups[0] forbidden-headers must be a sequence of 0 to 16 ASCII HTTP header name strings";
    let entry = "proxy-groups[0] forbidden-headers entries must be 1 to 64 ASCII HTTP token strings and unique ignoring ASCII case";
    let overlap = "proxy-groups[0] forbidden-headers and expected-headers must not overlap ignoring ASCII case";
    let check = |yaml: &str, code: &str, message: &str| {
        let error = err(yaml);
        assert_eq!(error.code, code);
        assert_eq!(error.message, message);
        assert!(!error.message.contains("secret-forbidden"));
        assert!(!error.message.contains("secret-value"));
        assert!(!error.message.contains('é'));
    };
    for value in [
        "'secret-forbidden'",
        "secret-forbidden",
        "42",
        "1.5",
        "true",
        "{Server: x}",
    ] {
        let yaml = with_rules(&format!(
            "{PROXIES}proxy-groups:\n  - name: Auto\n    type: url-test\n    url: http://h.example/health\n    forbidden-headers: {value}\n    proxies: [A]\n"
        ));
        check(&yaml, "INVALID_HEALTH_CHECK", shape);
    }
    let too_many: Vec<String> = (0..17).map(|i| format!("X-H{i:02}")).collect();
    let yaml = with_rules(&format!(
        "{PROXIES}proxy-groups:\n  - name: Auto\n    type: url-test\n    url: http://h.example/health\n    forbidden-headers: [{}]\n    proxies: [A]\n",
        too_many.join(", ")
    ));
    check(&yaml, "INVALID_HEALTH_CHECK", shape);
    let long_name = "a".repeat(65);
    let entries = [
        "[Server, 42]".to_owned(),
        "[Server, true]".to_owned(),
        "[Server, null]".to_owned(),
        "[Server, {}]".to_owned(),
        "[Server, [Via]]".to_owned(),
        "[Server, '']".to_owned(),
        format!("[Server, '{long_name}']"),
        "[Server, 'bad name']".to_owned(),
        "[Server, 'bad:name']".to_owned(),
        "[Server, 'bad/name']".to_owned(),
        "[Server, ' Server']".to_owned(),
        "[Server, 'Server ']".to_owned(),
        "[Server, 'bad\\tname']".to_owned(),
        "[Server, 'é']".to_owned(),
        "[Server, server]".to_owned(),
        "[X-Health, X-Health]".to_owned(),
    ];
    for value in entries {
        let yaml = with_rules(&format!(
            "{PROXIES}proxy-groups:\n  - name: Auto\n    type: url-test\n    url: http://h.example/health\n    forbidden-headers: {value}\n    proxies: [A]\n"
        ));
        check(&yaml, "INVALID_HEALTH_CHECK", entry);
    }
    for kind in ["url-test", "fallback", "load-balance"] {
        let bad_shape = with_rules(&format!(
            "{PROXIES}proxy-groups:\n  - name: Auto\n    type: {kind}\n    url: http://h.example/health\n    forbidden-headers: 'secret-forbidden'\n    proxies: [A]\n"
        ));
        check(&bad_shape, "INVALID_HEALTH_CHECK", shape);
        for (expected_name, forbidden_name) in [("X-Health", "x-health"), ("x-health", "X-Health")]
        {
            let yaml = with_rules(&format!(
                "{PROXIES}proxy-groups:\n  - name: Auto\n    type: {kind}\n    url: http://h.example/health\n    expected-headers: {{'{expected_name}': 'secret-value'}}\n    forbidden-headers: [Server, '{forbidden_name}']\n    proxies: [A]\n"
            ));
            check(&yaml, "INVALID_HEALTH_CHECK", overlap);
        }
    }
    let lazy_invalid = with_rules(&format!(
        "{PROXIES}proxy-groups:\n  - name: Auto\n    type: fallback\n    lazy: true\n    url: http://h.example/health\n    forbidden-headers: 'secret-forbidden'\n    proxies: [A]\n"
    ));
    check(&lazy_invalid, "INVALID_HEALTH_CHECK", shape);
    for kind in ["select", "relay"] {
        for value in [
            "null",
            "'secret-forbidden'",
            "[]",
            "[Server, X-Health]",
            "42",
        ] {
            let yaml = with_rules(&format!(
                "{PROXIES}proxy-groups:\n  - name: Manual\n    type: {kind}\n    forbidden-headers: {value}\n    proxies: [A]\n"
            ));
            let error = err(&yaml);
            assert_eq!(error.code, "INVALID_GROUP_OPTION", "{kind} {value}");
            assert_eq!(
                error.message,
                "proxy-groups[0] health-check fields are only valid on url-test, fallback and load-balance"
            );
            assert!(!error.message.contains("secret-forbidden"));
        }
    }
}

#[test]
fn expected_body_ascii_case_insensitive_defaults_and_explicit_values_are_bounded_and_redacted() {
    for kind in ["url-test", "fallback", "load-balance"] {
        for raw in [None, Some("null"), Some("false")] {
            let field = raw.map_or_else(String::new, |value| {
                format!(", expected-body-ascii-case-insensitive: {value}")
            });
            for body in [
                "",
                ", expected-body: 'secret-exact-value'",
                ", expected-body-prefix: 'secret-prefix-value'",
            ] {
                let yaml = with_rules(&format!(
                    "{PROXIES}proxy-groups:\n  - {{name: Auto, type: {kind}, url: http://h.example/, proxies: [A]{body}{field}}}\n"
                ));
                let config = ok(&yaml);
                let health = config.proxy_group("Auto").unwrap().health().unwrap();
                assert!(
                    !health.expected_body_ascii_case_insensitive,
                    "{kind} {raw:?} {body}"
                );
                let debug = format!("{health:?}");
                assert!(debug.contains("expected_body_ascii_case_insensitive: false"));
                assert!(
                    !debug.contains("secret-exact-value") && !debug.contains("secret-prefix-value")
                );
            }
        }
        for body in [
            "expected-body: ''",
            "expected-body: 'secret-exact-value'",
            "expected-body-prefix: 'secret-prefix-value'",
        ] {
            for lazy in [None, Some("false"), Some("true")] {
                let lazy_field = lazy.map_or_else(String::new, |value| format!(", lazy: {value}"));
                for chunked in [None, Some("false"), Some("true")] {
                    let chunked_field = chunked.map_or_else(String::new, |value| {
                        format!(", accept-chunked-body: {value}")
                    });
                    let yaml = with_rules(&format!(
                        "{PROXIES}proxy-groups:\n  - {{name: Auto, type: {kind}, url: http://h.example/, {body}, expected-body-ascii-case-insensitive: true{lazy_field}{chunked_field}, proxies: [A]}}\n"
                    ));
                    let config = ok(&yaml);
                    let health = config.proxy_group("Auto").unwrap().health().unwrap();
                    assert!(
                        health.expected_body_ascii_case_insensitive,
                        "{kind} {body} {lazy:?} {chunked:?}"
                    );
                    assert_eq!(health.lazy, lazy != Some("false"));
                    assert_eq!(health.accept_chunked_body, chunked == Some("true"));
                    let debug = format!("{health:?}");
                    assert!(debug.contains("expected_body_ascii_case_insensitive: true"));
                    assert!(
                        !debug.contains("secret-exact-value")
                            && !debug.contains("secret-prefix-value")
                    );
                }
            }
        }
    }
    let yaml = with_rules(&format!(
        "{PROXIES}proxy-groups:\n  - name: Auto\n    type: fallback\n    url: http://h.example/health\n    method: POST\n    request-body: 'secret-request-body'\n    headers:\n      X-Trace: 'secret-request-header'\n    expected-status: 204\n    expected-headers:\n      Content-Type: application/json\n    forbidden-headers: [Server]\n    expected-body: 'secret-exact-body'\n    accept-chunked-body: true\n    expected-body-ascii-case-insensitive: true\n    max-response-header-bytes: 4096\n    max-response-header-fields: 32\n    interval-ms: 300\n    timeout-ms: 200\n    max-failed-times: 3\n    lazy: true\n    proxies: [A]\n"
    ));
    let config = ok(&yaml);
    let health = config.proxy_group("Auto").unwrap().health().unwrap();
    assert!(health.expected_body_ascii_case_insensitive);
    assert!(health.accept_chunked_body);
    assert!(health.lazy);
    assert_eq!(health.max_failed_times, 3);
    assert_eq!(health.interval_milliseconds(), 300);
    assert_eq!(health.timeout_milliseconds(), 200);
    assert_eq!(health.response_header_limit_bytes(), 4096);
    assert_eq!(health.response_header_limit_fields(), Some(32));
    assert_eq!(
        health.request_body.as_ref().unwrap().value(),
        "secret-request-body"
    );
    assert_eq!(
        health.expected_body.as_ref().unwrap().value(),
        "secret-exact-body"
    );
    assert_eq!(health.headers[0].value(), "secret-request-header");
    assert_eq!(health.expected_headers[0].name(), "Content-Type");
    assert_eq!(health.forbidden_headers, ["Server"]);
    let debug = format!("{health:?}");
    assert!(debug.contains("expected_body_ascii_case_insensitive: true"));
    for secret in [
        "secret-request-body",
        "secret-request-header",
        "secret-exact-body",
        "application/json",
    ] {
        assert!(!debug.contains(secret));
    }
}

#[test]
fn expected_body_ascii_case_insensitive_rejects_wrong_types_unpaired_opt_in_and_non_auto_groups_without_echo(
) {
    let type_error = "proxy-groups[0] expected-body-ascii-case-insensitive must be a boolean";
    let requires =
        "proxy-groups[0] expected-body-ascii-case-insensitive requires expected-body or expected-body-prefix";
    let check = |yaml: &str, message: &str| {
        let error = err(yaml);
        assert_eq!(error.code, "INVALID_HEALTH_CHECK");
        assert_eq!(error.message, message);
        assert!(!error.message.contains("secret-"));
        assert!(!error.message.contains("true-value"));
        assert!(!error.message.contains('é'));
    };
    for raw in [
        "0",
        "1",
        "true-value-not-bool",
        "1.0",
        "'secret-case-option'",
        "[true]",
        "{enabled: true}",
    ] {
        let with_body = with_rules(&format!(
            "{PROXIES}proxy-groups:\n  - {{name: Auto, type: url-test, url: http://h.example/, expected-body: ok, expected-body-ascii-case-insensitive: {raw}, proxies: [A]}}\n"
        ));
        check(&with_body, type_error);
        let without_body = with_rules(&format!(
            "{PROXIES}proxy-groups:\n  - {{name: Auto, type: url-test, url: http://h.example/, expected-body-ascii-case-insensitive: {raw}, proxies: [A]}}\n"
        ));
        check(&without_body, type_error);
        let both_bodies = with_rules(&format!(
            "{PROXIES}proxy-groups:\n  - {{name: Auto, type: url-test, url: http://h.example/, expected-body: 'secret-exact', expected-body-prefix: 'secret-prefix', expected-body-ascii-case-insensitive: {raw}, proxies: [A]}}\n"
        ));
        check(&both_bodies, type_error);
    }
    for kind in ["url-test", "fallback", "load-balance"] {
        for body in ["", ", expected-body: null", ", expected-body-prefix: null"] {
            let yaml = with_rules(&format!(
                "{PROXIES}proxy-groups:\n  - {{name: Auto, type: {kind}, url: http://h.example/, expected-body-ascii-case-insensitive: true{body}, proxies: [A]}}\n"
            ));
            check(&yaml, requires);
        }
    }
    let conflict = with_rules(&format!(
        "{PROXIES}proxy-groups:\n  - {{name: Auto, type: url-test, url: http://h.example/, expected-body: 'secret-exact-value', expected-body-prefix: 'secret-prefix-value', accept-chunked-body: true, expected-body-ascii-case-insensitive: true, proxies: [A]}}\n"
    ));
    check(
        &conflict,
        "proxy-groups[0] expected-body and expected-body-prefix cannot both be configured",
    );
    let both_unpaired = with_rules(&format!(
        "{PROXIES}proxy-groups:\n  - {{name: Auto, type: url-test, url: http://h.example/, accept-chunked-body: true, expected-body-ascii-case-insensitive: true, proxies: [A]}}\n"
    ));
    check(
        &both_unpaired,
        "proxy-groups[0] accept-chunked-body requires expected-body or expected-body-prefix",
    );
    let lazy_wrong_type = with_rules(&format!(
        "{PROXIES}proxy-groups:\n  - {{name: Auto, type: fallback, lazy: true, url: http://h.example/, expected-body: ok, expected-body-ascii-case-insensitive: 'secret-case-option', proxies: [A]}}\n"
    ));
    check(&lazy_wrong_type, type_error);
    let lazy_unpaired = with_rules(&format!(
        "{PROXIES}proxy-groups:\n  - {{name: Auto, type: fallback, lazy: true, url: http://h.example/, expected-body: null, expected-body-ascii-case-insensitive: true, proxies: [A]}}\n"
    ));
    check(&lazy_unpaired, requires);
    for kind in ["select", "relay"] {
        for value in ["null", "false", "true", "'secret-case-option'", "[]", "42"] {
            let yaml = with_rules(&format!(
                "{PROXIES}proxy-groups:\n  - {{name: Manual, type: {kind}, expected-body-ascii-case-insensitive: {value}, proxies: [A]}}\n"
            ));
            let error = err(&yaml);
            assert_eq!(error.code, "INVALID_GROUP_OPTION", "{kind} {value}");
            assert_eq!(
                error.message,
                "proxy-groups[0] health-check fields are only valid on url-test, fallback and load-balance"
            );
            assert!(!error.message.contains("secret-case-option"));
        }
    }
}

#[test]
fn expected_headers_ascii_case_insensitive_defaults_and_explicit_values_are_bounded_and_redacted() {
    for kind in ["url-test", "fallback", "load-balance"] {
        for option in [
            "",
            ", expected-headers-ascii-case-insensitive: null",
            ", expected-headers-ascii-case-insensitive: false",
        ] {
            let with_headers = with_rules(&format!(
                "{PROXIES}proxy-groups:\n  - {{name: Auto, type: {kind}, url: http://h.example/, expected-headers: {{X-Health: 'secret-header-value'}}{option}, proxies: [A]}}\n"
            ));
            let config = ok(&with_headers);
            let health = config.proxy_group("Auto").unwrap().health().unwrap();
            assert!(!health.expected_headers_ascii_case_insensitive);
            assert_eq!(health.expected_headers.len(), 1);
            assert_eq!(health.expected_headers[0].name(), "X-Health");
            assert!(!format!("{health:?}").contains("secret-header-value"));

            let without_headers = with_rules(&format!(
                "{PROXIES}proxy-groups:\n  - {{name: Auto, type: {kind}, url: http://h.example/{option}, proxies: [A]}}\n"
            ));
            let config = ok(&without_headers);
            let health = config.proxy_group("Auto").unwrap().health().unwrap();
            assert!(!health.expected_headers_ascii_case_insensitive);
            assert!(health.expected_headers.is_empty());
        }

        let explicit = with_rules(&format!(
            "{PROXIES}proxy-groups:\n  - name: Auto\n    type: {kind}\n    url: http://h.example/\n    method: POST\n    request-body: 'secret-request-body'\n    expected-headers:\n      X-Health: 'secret-header-value'\n      X-Empty: ''\n      X-Trace: 'A  B\tC'\n    expected-headers-ascii-case-insensitive: true\n    forbidden-headers: [Server, X-Forbidden]\n    expected-body: 'Ready-secret-body'\n    expected-body-ascii-case-insensitive: true\n    accept-chunked-body: true\n    expected-status: '200'\n    max-failed-times: 3\n    proxies: [A]\n"
        ));
        let config = ok(&explicit);
        let health = config.proxy_group("Auto").unwrap().health().unwrap();
        assert!(health.expected_headers_ascii_case_insensitive);
        assert!(health.expected_body_ascii_case_insensitive);
        assert!(health.accept_chunked_body);
        assert_eq!(health.expected_headers.len(), 3);
        let values: Vec<(&str, &str)> = health
            .expected_headers
            .iter()
            .map(|header| (header.name(), header.value()))
            .collect();
        assert_eq!(
            values,
            vec![
                ("X-Empty", ""),
                ("X-Health", "secret-header-value"),
                ("X-Trace", "A  B\tC"),
            ]
        );
        assert_eq!(health.forbidden_headers, ["Server", "X-Forbidden"]);
        assert_eq!(health.max_failed_times, 3);
        let debug = format!("{health:?}");
        assert!(debug.contains("expected_headers_ascii_case_insensitive: true"));
        assert!(debug.contains("expected_body_ascii_case_insensitive: true"));
        for secret in [
            "secret-header-value",
            "Ready-secret-body",
            "secret-request-body",
            "A  B",
        ] {
            assert!(!debug.contains(secret), "leaked {secret}");
        }
    }
}

#[test]
fn expected_headers_ascii_case_insensitive_rejects_wrong_types_unpaired_opt_in_and_non_auto_groups_without_echo(
) {
    let type_error = "proxy-groups[0] expected-headers-ascii-case-insensitive must be a boolean";
    let requires =
        "proxy-groups[0] expected-headers-ascii-case-insensitive requires expected-headers";
    let check = |yaml: &str, message: &str| {
        let error = err(yaml);
        assert_eq!(error.code, "INVALID_HEALTH_CHECK");
        assert_eq!(error.message, message);
        assert!(!error.message.contains("secret-"));
        assert!(!error.message.contains("true-value"));
    };
    for raw in [
        "0",
        "1",
        "'secret-header-option'",
        "1.0",
        "[true]",
        "{enabled: true}",
    ] {
        let with_headers = with_rules(&format!(
            "{PROXIES}proxy-groups:\n  - {{name: Auto, type: url-test, url: http://h.example/, expected-headers: {{X-Health: 'secret-header-value'}}, expected-headers-ascii-case-insensitive: {raw}, proxies: [A]}}\n"
        ));
        check(&with_headers, type_error);
        let without_headers = with_rules(&format!(
            "{PROXIES}proxy-groups:\n  - {{name: Auto, type: url-test, url: http://h.example/, expected-headers-ascii-case-insensitive: {raw}, proxies: [A]}}\n"
        ));
        check(&without_headers, type_error);
        let with_body_conflict = with_rules(&format!(
            "{PROXIES}proxy-groups:\n  - {{name: Auto, type: url-test, url: http://h.example/, expected-headers: {{X-Health: ok}}, expected-body: 'secret-exact', expected-body-prefix: 'secret-prefix', expected-headers-ascii-case-insensitive: {raw}, proxies: [A]}}\n"
        ));
        check(&with_body_conflict, type_error);
    }
    for kind in ["url-test", "fallback", "load-balance"] {
        for headers in ["", ", expected-headers: null", ", expected-headers: {}"] {
            let yaml = with_rules(&format!(
                "{PROXIES}proxy-groups:\n  - {{name: Auto, type: {kind}, url: http://h.example/, expected-headers-ascii-case-insensitive: true{headers}, proxies: [A]}}\n"
            ));
            check(&yaml, requires);
        }
    }
    let conflict = with_rules(&format!(
        "{PROXIES}proxy-groups:\n  - {{name: Auto, type: url-test, url: http://h.example/, expected-headers: {{X-Health: ok}}, expected-headers-ascii-case-insensitive: true, expected-body: 'secret-exact-value', expected-body-prefix: 'secret-prefix-value', accept-chunked-body: true, expected-body-ascii-case-insensitive: true, proxies: [A]}}\n"
    ));
    check(
        &conflict,
        "proxy-groups[0] expected-body and expected-body-prefix cannot both be configured",
    );
    let unpaired_chunked = with_rules(&format!(
        "{PROXIES}proxy-groups:\n  - {{name: Auto, type: url-test, url: http://h.example/, expected-headers: {{X-Health: secret-header-value}}, expected-headers-ascii-case-insensitive: true, accept-chunked-body: true, expected-body-ascii-case-insensitive: true, proxies: [A]}}\n"
    ));
    check(
        &unpaired_chunked,
        "proxy-groups[0] accept-chunked-body requires expected-body or expected-body-prefix",
    );
    let forbidden_overlap = with_rules(&format!(
        "{PROXIES}proxy-groups:\n  - {{name: Auto, type: url-test, url: http://h.example/, expected-headers: {{X-Health: secret-header-value}}, expected-headers-ascii-case-insensitive: true, forbidden-headers: [x-health], proxies: [A]}}\n"
    ));
    check(
        &forbidden_overlap,
        "proxy-groups[0] forbidden-headers and expected-headers must not overlap ignoring ASCII case",
    );
    let lazy_wrong_type = with_rules(&format!(
        "{PROXIES}proxy-groups:\n  - {{name: Auto, type: fallback, lazy: true, url: http://h.example/, expected-headers: {{X-Health: ok}}, expected-headers-ascii-case-insensitive: 'secret-header-option', proxies: [A]}}\n"
    ));
    check(&lazy_wrong_type, type_error);
    let lazy_unpaired = with_rules(&format!(
        "{PROXIES}proxy-groups:\n  - {{name: Auto, type: fallback, lazy: true, url: http://h.example/, expected-headers: null, expected-headers-ascii-case-insensitive: true, proxies: [A]}}\n"
    ));
    check(&lazy_unpaired, requires);
    for kind in ["select", "relay"] {
        for value in [
            "null",
            "false",
            "true",
            "'secret-header-option'",
            "[]",
            "{}",
            "42",
        ] {
            let yaml = with_rules(&format!(
                "{PROXIES}proxy-groups:\n  - {{name: Manual, type: {kind}, expected-headers-ascii-case-insensitive: {value}, proxies: [A]}}\n"
            ));
            let error = err(&yaml);
            assert_eq!(error.code, "INVALID_GROUP_OPTION", "{kind} {value}");
            assert_eq!(
                error.message,
                "proxy-groups[0] health-check fields are only valid on url-test, fallback and load-balance"
            );
            assert!(!error.message.contains("secret-header-option"));
        }
    }
}

#[test]
fn host_header_defaults_and_explicit_values_are_bounded_preserved_and_redacted() {
    for kind in ["url-test", "fallback", "load-balance"] {
        for field in ["", ", host-header: null"] {
            let yaml = with_rules(&format!(
                "{PROXIES}proxy-groups:\n  - {{name: Auto, type: {kind}, url: http://h.example/health{field}, proxies: [A]}}\n"
            ));
            let config = ok(&yaml);
            assert!(config
                .proxy_group("Auto")
                .unwrap()
                .health()
                .unwrap()
                .host_header
                .is_none());
        }
        for (method, value) in [
            ("GET", "Vhost-Secret.Example:8443"),
            ("HEAD", "[2001:db8::1]:8443"),
            ("OPTIONS", "host_visible!~#[]"),
        ] {
            let yaml = with_rules(&format!(
                "{PROXIES}proxy-groups:\n  - {{name: Auto, type: {kind}, url: http://h.example/health, method: {method}, host-header: '{value}', proxies: [A]}}\n"
            ));
            let config = ok(&yaml);
            let health = config.proxy_group("Auto").unwrap().health().unwrap();
            let host = health.host_header.as_ref().expect("explicit Host override");
            assert_eq!(host.value(), value);
            assert_eq!(
                format!("{host:?}"),
                "HealthHostHeader { value: \"<redacted>\" }"
            );
            let debug = format!("{health:?}");
            assert!(debug.contains("host_header: Some(HealthHostHeader { value: \"<redacted>\" })"));
            assert!(!debug.contains(value));
            assert!(!debug.contains("Vhost-Secret"));
        }
    }
    let maximum = "A".repeat(MAX_HEALTH_HOST_HEADER_BYTES);
    assert_eq!(MAX_HEALTH_HOST_HEADER_BYTES, 255);
    let yaml = with_rules(&format!(
        "{PROXIES}proxy-groups:\n  - {{name: Auto, type: load-balance, url: https://h.example/health, method: POST, host-header: '{maximum}', request-body: 'secret-request-body', headers: {{X-Trace: alpha  beta}}, expected-headers: {{X-Health: 'Ready Token'}}, expected-headers-ascii-case-insensitive: true, forbidden-headers: [Server], expected-body: 'Ready-Body-é', accept-chunked-body: true, expected-body-ascii-case-insensitive: true, interval-ms: 100, timeout-ms: 100, tolerance: 0, lazy: true, expected-status: 200, max-failed-times: 3, max-response-header-bytes: 1024, max-response-header-fields: 16, proxies: [A]}}\n"
    ));
    let config = ok(&yaml);
    let health = config.proxy_group("Auto").unwrap().health().unwrap();
    assert_eq!(health.host_header.as_ref().unwrap().value(), maximum);
    assert_eq!(
        health.request_body.as_ref().unwrap().value(),
        "secret-request-body"
    );
    assert_eq!(health.headers.len(), 1);
    assert_eq!(health.expected_headers.len(), 1);
    assert_eq!(health.forbidden_headers, ["Server"]);
    assert!(health.expected_body.is_some() && health.expected_body_prefix.is_none());
    assert!(health.expected_headers_ascii_case_insensitive);
    assert!(health.accept_chunked_body && health.expected_body_ascii_case_insensitive);
    assert_eq!(health.max_failed_times, 3);
    let debug = format!("{health:?}");
    assert!(!debug.contains(&maximum));
    assert!(!debug.contains("secret-request-body"));
    assert!(!debug.contains("Ready-Body-é"));
}

#[test]
fn host_header_rejects_wrong_types_bounds_and_non_auto_groups_without_echo() {
    let message = "proxy-groups[0] host-header must be a string of 1 to 255 visible ASCII bytes";
    let check = |yaml: &str| {
        let error = err(yaml);
        assert_eq!(error.code, "INVALID_HEALTH_CHECK");
        assert_eq!(error.message, message);
        for leaked in ["secret", "Vhost", "hôst", "sëcret", "Injected", "AAAA"] {
            assert!(!error.message.contains(leaked));
        }
    };
    let oversized = "A".repeat(MAX_HEALTH_HOST_HEADER_BYTES + 1);
    let invalid = vec![
        "''".to_owned(),
        "' '".to_owned(),
        "' Vhost'".to_owned(),
        "'Vhost '".to_owned(),
        "'Vhost Name'".to_owned(),
        r#""Vhost\tName""#.to_owned(),
        r#""Vhost\nX-Injected: yes""#.to_owned(),
        "'hôst.example'".to_owned(),
        "'sëcret-host'".to_owned(),
        r#""Vhost\u007f""#.to_owned(),
        r#""Vhost\r""#.to_owned(),
        r#""Vhost\u0085""#.to_owned(),
        "8443".to_owned(),
        "1.5".to_owned(),
        "true".to_owned(),
        "false".to_owned(),
        "[Vhost]".to_owned(),
        "{name: Vhost}".to_owned(),
        format!("'{oversized}'"),
    ];
    for kind in ["url-test", "fallback", "load-balance"] {
        for raw in &invalid {
            let yaml = with_rules(&format!(
                "{PROXIES}proxy-groups:\n  - {{name: Auto, type: {kind}, url: http://h.example/health, host-header: {raw}, proxies: [A]}}\n"
            ));
            check(&yaml);
        }
    }
    let lazy = with_rules(&format!(
        "{PROXIES}proxy-groups:\n  - {{name: Auto, type: fallback, lazy: true, url: http://h.example/health, host-header: 42, proxies: [A]}}\n"
    ));
    check(&lazy);
    let method_first = with_rules(&format!(
        "{PROXIES}proxy-groups:\n  - {{name: Auto, type: url-test, url: http://h.example/health, method: TRACE, host-header: 42, proxies: [A]}}\n"
    ));
    let error = err(&method_first);
    assert_eq!(error.code, "INVALID_HEALTH_CHECK");
    assert_eq!(
        error.message,
        "proxy-groups[0] method must be exactly the string GET, HEAD, OPTIONS or POST"
    );
    let body_first = with_rules(&format!(
        "{PROXIES}proxy-groups:\n  - {{name: Auto, type: url-test, url: http://h.example/health, method: POST, request-body: 42, host-header: 42, proxies: [A]}}\n"
    ));
    let error = err(&body_first);
    assert_eq!(error.code, "INVALID_HEALTH_CHECK");
    assert!(error
        .message
        .contains("request-body must be a string of 1 to 1024 UTF-8 bytes"));
    let valid_post_invalid_host = with_rules(&format!(
        "{PROXIES}proxy-groups:\n  - {{name: Auto, type: url-test, url: http://h.example/health, method: POST, request-body: 'secret-body', host-header: false, proxies: [A]}}\n"
    ));
    let error = err(&valid_post_invalid_host);
    assert_eq!(error.message, message);
    assert!(!error.message.contains("secret-body"));
    for kind in ["select", "relay"] {
        for value in [
            "null",
            "false",
            "true",
            "'Vhost-Secret.Example'",
            "'secret-host'",
            "[]",
            "{}",
            "42",
        ] {
            let yaml = with_rules(&format!(
                "{PROXIES}proxy-groups:\n  - {{name: Manual, type: {kind}, host-header: {value}, proxies: [A]}}\n"
            ));
            let error = err(&yaml);
            assert_eq!(error.code, "INVALID_GROUP_OPTION", "{kind} {value}");
            assert_eq!(error.message, "proxy-groups[0] health-check fields are only valid on url-test, fallback and load-balance");
            assert!(!error.message.contains("Vhost-Secret"));
        }
    }
}
#[test]
fn tls_server_name_defaults_and_explicit_values_are_bounded_preserved_and_redacted() {
    for kind in ["url-test", "fallback", "load-balance"] {
        for field in ["", ", tls-server-name: null"] {
            let yaml = with_rules(&format!(
                "{PROXIES}proxy-groups:\n  - {{name: Auto, type: {kind}, url: https://h.example/health{field}, proxies: [A]}}\n"
            ));
            let config = ok(&yaml);
            assert!(config
                .proxy_group("Auto")
                .unwrap()
                .health()
                .unwrap()
                .tls_server_name
                .is_none());
        }
        for value in [
            "Vhost-Secret.Example",
            "localhost",
            "127.0.0.1",
            "[2001:db8::1]",
        ] {
            let yaml = with_rules(&format!(
                "{PROXIES}proxy-groups:\n  - {{name: Auto, type: {kind}, url: https://target.example/health, method: GET, tls-server-name: '{value}', proxies: [A]}}\n"
            ));
            let config = ok(&yaml);
            let health = config.proxy_group("Auto").unwrap().health().unwrap();
            let name = health
                .tls_server_name
                .as_ref()
                .expect("explicit TLS server name");
            assert_eq!(name.value(), value);
            assert_eq!(
                format!("{name:?}"),
                "HealthTlsServerName { value: \"<redacted>\" }"
            );
            let debug = format!("{health:?}");
            assert!(debug
                .contains("tls_server_name: Some(HealthTlsServerName { value: \"<redacted>\" })"));
            assert!(!debug.contains(value));
            assert!(!debug.contains("Vhost-Secret"));
        }
    }
    let maximum = "a".repeat(MAX_HEALTH_TLS_SERVER_NAME_BYTES);
    assert_eq!(MAX_HEALTH_TLS_SERVER_NAME_BYTES, 253);
    let yaml = with_rules(&format!(
        "{PROXIES}proxy-groups:\n  - {{name: Auto, type: load-balance, url: https://127.0.0.1/health, method: POST, tls-server-name: '{maximum}', host-header: 'Vhost-Secret.Example:8443', request-body: 'secret-request-body', headers: {{X-Trace: alpha  beta}}, expected-headers: {{X-Health: 'Ready Token'}}, expected-headers-ascii-case-insensitive: true, forbidden-headers: [Server], expected-body: 'Ready-Body-é', accept-chunked-body: true, expected-body-ascii-case-insensitive: true, interval-ms: 100, timeout-ms: 100, tolerance: 0, lazy: true, expected-status: 200, max-failed-times: 3, max-response-header-bytes: 1024, max-response-header-fields: 16, proxies: [A]}}\n"
    ));
    let config = ok(&yaml);
    let health = config.proxy_group("Auto").unwrap().health().unwrap();
    assert_eq!(health.tls_server_name.as_ref().unwrap().value(), maximum);
    assert_eq!(
        health.host_header.as_ref().unwrap().value(),
        "Vhost-Secret.Example:8443"
    );
    assert_eq!(
        health.request_body.as_ref().unwrap().value(),
        "secret-request-body"
    );
    assert_eq!(health.headers.len(), 1);
    assert_eq!(health.expected_headers.len(), 1);
    assert_eq!(health.forbidden_headers, ["Server"]);
    assert!(health.expected_body.is_some() && health.expected_body_prefix.is_none());
    assert!(health.expected_headers_ascii_case_insensitive);
    assert!(health.accept_chunked_body && health.expected_body_ascii_case_insensitive);
    assert_eq!(health.max_failed_times, 3);
    let debug = format!("{health:?}");
    assert!(!debug.contains(&maximum));
    assert!(!debug.contains("Vhost-Secret"));
    assert!(!debug.contains("secret-request-body"));
    assert!(!debug.contains("Ready-Body-é"));
}

#[test]
fn tls_server_name_rejects_wrong_types_bounds_http_urls_and_non_auto_groups_without_echo() {
    let message =
        "proxy-groups[0] tls-server-name must be a string of 1 to 253 visible ASCII bytes";
    let check = |yaml: &str| {
        let error = err(yaml);
        assert_eq!(error.code, "INVALID_HEALTH_CHECK");
        assert_eq!(error.message, message);
        for leaked in ["secret", "Vhost", "hôst", "sëcret", "Injected", "AAAA"] {
            assert!(!error.message.contains(leaked));
        }
    };
    let oversized = "a".repeat(MAX_HEALTH_TLS_SERVER_NAME_BYTES + 1);
    let invalid = vec![
        "''".to_owned(),
        "' '".to_owned(),
        "' localhost'".to_owned(),
        "'localhost '".to_owned(),
        "'local host'".to_owned(),
        r#""local\thost""#.to_owned(),
        r#""localhost\nX-Injected: yes""#.to_owned(),
        "'hôst.example'".to_owned(),
        "'sëcret-tls.example'".to_owned(),
        r#""localhost\u007f""#.to_owned(),
        r#""localhost\r""#.to_owned(),
        r#""localhost\u0085""#.to_owned(),
        "8443".to_owned(),
        "1.5".to_owned(),
        "true".to_owned(),
        "false".to_owned(),
        "[localhost]".to_owned(),
        "{name: localhost}".to_owned(),
        format!("'{oversized}'"),
    ];
    for kind in ["url-test", "fallback", "load-balance"] {
        for raw in &invalid {
            let yaml = with_rules(&format!(
                "{PROXIES}proxy-groups:\n  - {{name: Auto, type: {kind}, url: https://h.example/health, tls-server-name: {raw}, proxies: [A]}}\n"
            ));
            check(&yaml);
        }
        for value in ["'localhost'", "'secret-tls.example'", "'127.0.0.1'"] {
            let yaml = with_rules(&format!(
                "{PROXIES}proxy-groups:\n  - {{name: Auto, type: {kind}, url: http://h.example/health, tls-server-name: {value}, proxies: [A]}}\n"
            ));
            let error = err(&yaml);
            assert_eq!(error.code, "INVALID_HEALTH_CHECK");
            assert_eq!(
                error.message,
                "proxy-groups[0] tls-server-name requires an https URL"
            );
            assert!(!error.message.contains("secret-tls"));
        }
    }
    let lazy = with_rules(&format!(
        "{PROXIES}proxy-groups:\n  - {{name: Auto, type: fallback, lazy: true, url: https://h.example/health, tls-server-name: 42, proxies: [A]}}\n"
    ));
    check(&lazy);
    let method_first = with_rules(&format!(
        "{PROXIES}proxy-groups:\n  - {{name: Auto, type: url-test, url: http://h.example/health, method: TRACE, tls-server-name: 42, proxies: [A]}}\n"
    ));
    let error = err(&method_first);
    assert_eq!(error.code, "INVALID_HEALTH_CHECK");
    assert_eq!(
        error.message,
        "proxy-groups[0] method must be exactly the string GET, HEAD, OPTIONS or POST"
    );
    let host_first = with_rules(&format!(
        "{PROXIES}proxy-groups:\n  - {{name: Auto, type: url-test, url: https://h.example/health, host-header: 'secret host', tls-server-name: 42, proxies: [A]}}\n"
    ));
    let error = err(&host_first);
    assert_eq!(error.code, "INVALID_HEALTH_CHECK");
    assert_eq!(
        error.message,
        "proxy-groups[0] host-header must be a string of 1 to 255 visible ASCII bytes"
    );
    assert!(!error.message.contains("secret host"));
    let invalid_type_before_http = with_rules(&format!(
        "{PROXIES}proxy-groups:\n  - {{name: Auto, type: url-test, url: http://h.example/health, tls-server-name: 42, proxies: [A]}}\n"
    ));
    check(&invalid_type_before_http);
    for kind in ["select", "relay"] {
        for value in [
            "null",
            "false",
            "true",
            "'Tls-Secret.Example'",
            "'secret-tls'",
            "[]",
            "{}",
            "42",
        ] {
            let yaml = with_rules(&format!(
                "{PROXIES}proxy-groups:\n  - {{name: Manual, type: {kind}, tls-server-name: {value}, proxies: [A]}}\n"
            ));
            let error = err(&yaml);
            assert_eq!(error.code, "INVALID_GROUP_OPTION", "{kind} {value}");
            assert_eq!(error.message, "proxy-groups[0] health-check fields are only valid on url-test, fallback and load-balance");
            assert!(!error.message.contains("Tls-Secret"));
            assert!(!error.message.contains("secret-tls"));
        }
    }
}

#[test]
fn user_agent_defaults_and_explicit_values_are_bounded_preserved_and_redacted() {
    for kind in ["url-test", "fallback", "load-balance"] {
        for field in ["", ", user-agent: null"] {
            let yaml = with_rules(&format!(
                "{PROXIES}proxy-groups:\n  - {{name: Auto, type: {kind}, url: http://h.example/health{field}, proxies: [A]}}\n"
            ));
            let config = ok(&yaml);
            assert!(config
                .proxy_group("Auto")
                .unwrap()
                .health()
                .unwrap()
                .user_agent
                .is_none());
        }
        for (method, raw, expected) in [
            (
                "GET",
                r#""Monitor-Agent/2.0 (health check)""#,
                "Monitor-Agent/2.0 (health check)",
            ),
            ("HEAD", r#""Tab-Agent\twith tab""#, "Tab-Agent\twith tab"),
            ("OPTIONS", "'secret-ua!~#[]'", "secret-ua!~#[]"),
            ("POST", r#""Post-Agent/1.0""#, "Post-Agent/1.0"),
        ] {
            let yaml = with_rules(&format!(
                "{PROXIES}proxy-groups:\n  - {{name: Auto, type: {kind}, url: http://h.example/health, method: {method}, user-agent: {raw}, proxies: [A]}}\n"
            ));
            let config = ok(&yaml);
            let health = config.proxy_group("Auto").unwrap().health().unwrap();
            let agent = health
                .user_agent
                .as_ref()
                .expect("explicit User-Agent override");
            assert_eq!(agent.value(), expected);
            assert_eq!(
                format!("{agent:?}"),
                "HealthUserAgent { value: \"<redacted>\" }"
            );
            let debug = format!("{health:?}");
            assert!(debug.contains("user_agent: Some(HealthUserAgent { value: \"<redacted>\" })"));
            assert!(!debug.contains(expected));
        }
    }
    let maximum = "A".repeat(MAX_HEALTH_USER_AGENT_BYTES);
    assert_eq!(MAX_HEALTH_USER_AGENT_BYTES, 1024);
    let yaml = with_rules(&format!(
        "{PROXIES}proxy-groups:\n  - {{name: Auto, type: load-balance, url: https://h.example/health, method: POST, host-header: 'Host-Override.Example', user-agent: '{maximum}', tls-server-name: proxy.example.test, request-body: 'secret-request-body', headers: {{X-Trace: 'alpha  beta'}}, expected-headers: {{X-Health: 'Ready Token'}}, expected-headers-ascii-case-insensitive: true, forbidden-headers: [Server], expected-body: 'Ready-Body-é', accept-chunked-body: true, expected-body-ascii-case-insensitive: true, interval-ms: 100, timeout-ms: 100, tolerance: 0, lazy: true, expected-status: 200, max-failed-times: 3, max-response-header-bytes: 1024, max-response-header-fields: 16, proxies: [A]}}\n"
    ));
    let config = ok(&yaml);
    let health = config.proxy_group("Auto").unwrap().health().unwrap();
    assert_eq!(health.user_agent.as_ref().unwrap().value(), maximum);
    assert_eq!(
        health.host_header.as_ref().unwrap().value(),
        "Host-Override.Example"
    );
    assert_eq!(
        health.tls_server_name.as_ref().unwrap().value(),
        "proxy.example.test"
    );
    assert_eq!(
        health.request_body.as_ref().unwrap().value(),
        "secret-request-body"
    );
    assert_eq!(health.headers.len(), 1);
    assert_eq!(health.expected_headers.len(), 1);
    assert_eq!(health.forbidden_headers, ["Server"]);
    assert!(health.expected_body.is_some() && health.expected_body_prefix.is_none());
    assert!(health.expected_headers_ascii_case_insensitive);
    assert!(health.accept_chunked_body && health.expected_body_ascii_case_insensitive);
    assert_eq!(health.max_failed_times, 3);
    let debug = format!("{health:?}");
    assert!(!debug.contains(&maximum));
    assert!(!debug.contains("Host-Override.Example"));
    assert!(!debug.contains("proxy.example.test"));
    assert!(!debug.contains("secret-request-body"));
    assert!(!debug.contains("Ready-Body-é"));
}

#[test]
fn user_agent_rejects_wrong_types_bounds_and_non_auto_groups_without_echo() {
    let message = "proxy-groups[0] user-agent must be a string of 1 to 1024 ASCII bytes without non-tab controls or leading or trailing whitespace";
    let check = |yaml: &str| {
        let error = err(yaml);
        assert_eq!(error.code, "INVALID_HEALTH_CHECK");
        assert_eq!(error.message, message);
        for leaked in ["secret", "Agent", "sëcret", "Injected", "AAAA"] {
            assert!(!error.message.contains(leaked));
        }
    };
    let oversized = "A".repeat(MAX_HEALTH_USER_AGENT_BYTES + 1);
    let invalid = vec![
        "''".to_owned(),
        "' '".to_owned(),
        "' Leading'".to_owned(),
        "'Trailing '".to_owned(),
        r#""\tLeading""#.to_owned(),
        r#""Trailing\t""#.to_owned(),
        r#""\t""#.to_owned(),
        r#""secret-agent\r\nX-Injected: yes""#.to_owned(),
        r#""secret-agent\u007f""#.to_owned(),
        r#""secret-agent\u0085""#.to_owned(),
        "'sëcret-agent'".to_owned(),
        "42".to_owned(),
        "1.5".to_owned(),
        "true".to_owned(),
        "false".to_owned(),
        "[Agent]".to_owned(),
        "{name: Agent}".to_owned(),
        format!("'{oversized}'"),
    ];
    for kind in ["url-test", "fallback", "load-balance"] {
        for raw in &invalid {
            let yaml = with_rules(&format!(
                "{PROXIES}proxy-groups:\n  - {{name: Auto, type: {kind}, url: http://h.example/health, user-agent: {raw}, proxies: [A]}}\n"
            ));
            check(&yaml);
        }
    }
    let lazy = with_rules(&format!(
        "{PROXIES}proxy-groups:\n  - {{name: Auto, type: fallback, lazy: true, url: http://h.example/health, user-agent: 42, proxies: [A]}}\n"
    ));
    check(&lazy);
    let method_first = with_rules(&format!(
        "{PROXIES}proxy-groups:\n  - {{name: Auto, type: url-test, url: http://h.example/health, method: TRACE, user-agent: 42, proxies: [A]}}\n"
    ));
    let error = err(&method_first);
    assert_eq!(error.code, "INVALID_HEALTH_CHECK");
    assert_eq!(
        error.message,
        "proxy-groups[0] method must be exactly the string GET, HEAD, OPTIONS or POST"
    );
    let body_first = with_rules(&format!(
        "{PROXIES}proxy-groups:\n  - {{name: Auto, type: url-test, url: http://h.example/health, method: POST, request-body: 42, user-agent: 42, proxies: [A]}}\n"
    ));
    let error = err(&body_first);
    assert_eq!(error.code, "INVALID_HEALTH_CHECK");
    assert!(error
        .message
        .contains("request-body must be a string of 1 to 1024 UTF-8 bytes"));
    let valid_post_invalid_agent = with_rules(&format!(
        "{PROXIES}proxy-groups:\n  - {{name: Auto, type: url-test, url: http://h.example/health, method: POST, request-body: 'secret-body', user-agent: false, proxies: [A]}}\n"
    ));
    let error = err(&valid_post_invalid_agent);
    assert_eq!(error.message, message);
    assert!(!error.message.contains("secret-body"));
    for kind in ["select", "relay"] {
        for value in [
            "null",
            "false",
            "true",
            "'UserAgent-Secret/1.0'",
            "'secret-agent'",
            "[]",
            "{}",
            "42",
        ] {
            let yaml = with_rules(&format!(
                "{PROXIES}proxy-groups:\n  - {{name: Manual, type: {kind}, user-agent: {value}, proxies: [A]}}\n"
            ));
            let error = err(&yaml);
            assert_eq!(error.code, "INVALID_GROUP_OPTION", "{kind} {value}");
            assert_eq!(error.message, "proxy-groups[0] health-check fields are only valid on url-test, fallback and load-balance");
            assert!(!error.message.contains("UserAgent-Secret"));
            assert!(!error.message.contains("secret-agent"));
        }
    }
}

#[test]
fn request_body_base64_defaults_and_explicit_decoded_bytes_are_bounded_redacted() {
    assert_eq!(MIN_HEALTH_REQUEST_BODY_BASE64_ENCODED_BYTES, 4);
    assert_eq!(MAX_HEALTH_REQUEST_BODY_BASE64_ENCODED_BYTES, 1368);
    assert_eq!(MIN_HEALTH_REQUEST_BODY_BYTES, 1);
    assert_eq!(MAX_HEALTH_REQUEST_BODY_BYTES, 1024);
    let canonical: [(&str, &[u8]); 7] = [
        ("AA==", &[0]),
        ("AAA=", &[0, 0]),
        ("AAAA", &[0, 0, 0]),
        ("Zg==", b"f"),
        ("Zm8=", b"fo"),
        ("Zm9v", b"foo"),
        (
            "AAECf4D+/w0KQUJDAP8=",
            &[0, 1, 2, 127, 128, 254, 255, 13, 10, 65, 66, 67, 0, 255],
        ),
    ];
    for kind in ["url-test", "fallback", "load-balance"] {
        for method in [None, Some("POST")] {
            let method_field = method.map_or_else(String::new, |v| format!(", method: {v}"));
            for raw in [None, Some("null")] {
                let field = raw.map_or_else(String::new, |v| format!(", request-body-base64: {v}"));
                let yaml = with_rules(&format!(
                    "{PROXIES}proxy-groups:\n  - {{name: Auto, type: {kind}, url: http://h.example/{method_field}{field}, proxies: [A]}}\n"
                ));
                let config = ok(&yaml);
                let health = config.proxy_group("Auto").unwrap().health().unwrap();
                assert!(
                    health.request_body_base64.is_none(),
                    "{kind} {method:?} {raw:?}"
                );
                assert!(health.request_body.is_none());
                assert!(
                    health.method == HealthProbeMethod::Get
                        || health.method == HealthProbeMethod::Post
                );
            }
        }
        for (encoded, expected) in canonical {
            let yaml = with_rules(&format!(
                "{PROXIES}proxy-groups:\n  - {{name: Auto, type: {kind}, url: http://h.example/, method: POST, request-body-base64: '{encoded}', proxies: [A]}}\n"
            ));
            let config = ok(&yaml);
            let health = config.proxy_group("Auto").unwrap().health().unwrap();
            assert_eq!(health.method, HealthProbeMethod::Post);
            assert!(health.request_body.is_none());
            let body = health
                .request_body_base64
                .as_ref()
                .expect("explicit decoded request entity");
            assert_eq!(body.bytes(), expected, "{kind} {encoded}");
            assert_eq!(
                format!("{body:?}"),
                "HealthRequestBodyBase64 { bytes: \"<redacted>\" }"
            );
            let health_debug = format!("{health:?}");
            assert!(health_debug.contains(
                "request_body_base64: Some(HealthRequestBodyBase64 { bytes: \"<redacted>\" })"
            ));
            assert!(!health_debug.contains(encoded));
        }
    }
    let binary_encoded = "/wCADQpzZWNyZXQtYmluYXJ5w6kA";
    let binary_raw: &[u8] = &[
        0xff, 0x00, 0x80, 0x0d, 0x0a, 0x73, 0x65, 0x63, 0x72, 0x65, 0x74, 0x2d, 0x62, 0x69, 0x6e,
        0x61, 0x72, 0x79, 0xc3, 0xa9, 0x00,
    ];
    let yaml = with_rules(&format!(
        "{PROXIES}proxy-groups:\n  - {{name: Auto, type: url-test, url: https://h.example/health, method: POST, request-body-base64: '{binary_encoded}', host-header: 'Vhost.Example:8443', user-agent: 'Post-Agent/1.0 (secret-agent)', headers: {{X-Trace: synthetic-trace}}, expected-headers: {{X-Health: ready}}, expected-headers-ascii-case-insensitive: true, forbidden-headers: [Server, X-Forbidden], expected-body: 'secret-response-value', expected-body-prefix: null, accept-chunked-body: true, expected-body-ascii-case-insensitive: true, max-response-header-bytes: 512, max-response-header-fields: 16, interval-ms: 100, timeout-ms: 50, lazy: true, max-failed-times: 3, expected-status: 204, proxies: [A]}}\n"
    ));
    let config = ok(&yaml);
    let health = config.proxy_group("Auto").unwrap().health().unwrap();
    let body = health.request_body_base64.as_ref().unwrap();
    assert_eq!(body.bytes(), binary_raw);
    assert!(health.request_body.is_none());
    assert_eq!(
        health.host_header.as_ref().unwrap().value(),
        "Vhost.Example:8443"
    );
    assert_eq!(
        health.user_agent.as_ref().unwrap().value(),
        "Post-Agent/1.0 (secret-agent)"
    );
    assert_eq!(health.headers.len(), 1);
    assert_eq!(health.expected_headers.len(), 1);
    assert!(
        health.expected_headers_ascii_case_insensitive
            && health.expected_body_ascii_case_insensitive
    );
    assert_eq!(health.forbidden_headers, ["Server", "X-Forbidden"]);
    assert_eq!(
        health.expected_body.as_ref().unwrap().value(),
        "secret-response-value"
    );
    assert!(health.expected_body_prefix.is_none() && health.accept_chunked_body);
    assert_eq!(health.max_response_header_bytes, Some(512));
    assert_eq!(health.max_response_header_fields, Some(16));
    assert_eq!(health.interval_milliseconds(), 100);
    assert_eq!(health.timeout_milliseconds(), 50);
    assert!(health.lazy);
    assert_eq!(health.max_failed_times, 3);
    let body_debug = format!("{body:?}");
    assert_eq!(
        body_debug,
        "HealthRequestBodyBase64 { bytes: \"<redacted>\" }"
    );
    let health_debug = format!("{health:?}");
    assert!(health_debug
        .contains("request_body_base64: Some(HealthRequestBodyBase64 { bytes: \"<redacted>\" })"));
    for private in [
        "secret-binary",
        "c2VjcmV0LWJpbmFyeQ",
        binary_encoded,
        "Vhost.Example",
        "secret-agent",
        "synthetic-trace",
        "secret-response-value",
        "expected-body",
        "host-header",
        "user-agent",
        "request-body-base64",
    ] {
        assert!(
            !body_debug.contains(private),
            "decoded entity leaked {private}"
        );
        assert!(
            !health_debug.contains(private),
            "health Debug leaked {private}"
        );
    }
    let max_encoded = format!("{}AA==", "AAAA".repeat(341));
    assert_eq!(
        max_encoded.len(),
        MAX_HEALTH_REQUEST_BODY_BASE64_ENCODED_BYTES
    );
    let yaml = with_rules(&format!(
        "{PROXIES}proxy-groups:\n  - {{name: Auto, type: load-balance, url: https://h.example/, method: POST, request-body-base64: '{max_encoded}', proxies: [A]}}\n"
    ));
    let config = ok(&yaml);
    let health = config.proxy_group("Auto").unwrap().health().unwrap();
    let body = health.request_body_base64.as_ref().unwrap();
    assert_eq!(body.bytes(), vec![0u8; MAX_HEALTH_REQUEST_BODY_BYTES]);
    assert!(!format!("{body:?}").contains("AAAA") && !format!("{health:?}").contains("AAAA"));
}

#[test]
fn request_body_base64_rejects_noncanonical_wrong_types_bounds_and_non_auto_groups_without_echo() {
    let message = "proxy-groups[0] request-body-base64 must be a string of canonical padded standard Base64 encoding 1 to 1024 bytes";
    let requires_post = "proxy-groups[0] request-body-base64 requires method POST";
    for kind in ["url-test", "fallback", "load-balance"] {
        for method in [
            None,
            Some("GET"),
            Some("HEAD"),
            Some("OPTIONS"),
            Some("null"),
        ] {
            let method_field = method.map_or_else(String::new, |v| format!(", method: {v}"));
            let absent = with_rules(&format!(
                "{PROXIES}proxy-groups:\n  - {{name: Auto, type: {kind}, url: http://h.example/{method_field}, request-body-base64: null, proxies: [A]}}\n"
            ));
            assert!(ok(&absent)
                .proxy_group("Auto")
                .unwrap()
                .health()
                .unwrap()
                .request_body_base64
                .is_none());
            let yaml = with_rules(&format!(
                "{PROXIES}proxy-groups:\n  - {{name: Auto, type: {kind}, url: http://h.example/{method_field}, request-body-base64: 'AA==', proxies: [A]}}\n"
            ));
            let error = err(&yaml);
            assert_eq!(error.code, "INVALID_HEALTH_CHECK", "{kind} {method:?}");
            assert_eq!(error.message, requires_post);
        }
    }
    let mut malformed: Vec<String> = [
        "",
        "A",
        "AA",
        "AAA",
        "AAAAA",
        "A===",
        "=AAA",
        "====",
        "AA=A",
        "AB==",
        "AC==",
        "AAB=",
        "AAD=",
        "Zm9v-",
        "Zm9v_",
        "Zm 9v",
        "Zm9v\t",
        "Zm9v====",
        "AAAA====",
        "AA==AA==",
        "AAECf4D+/w0KQUJDAP8",
        "////+",
        "secret-not-base64!",
        "éééé",
        "AAAé",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();
    malformed.push("AAAA".repeat(342));
    malformed.push(format!("{}AAA=", "AAAA".repeat(341)));
    malformed.push("AAAA".repeat(343));
    malformed.push(format!("{}A", "AAAA".repeat(342)));
    for invalid in malformed {
        for kind in ["url-test", "fallback", "load-balance"] {
            let yaml = with_rules(&format!(
                "{PROXIES}proxy-groups:\n  - {{name: Auto, type: {kind}, url: http://h.example/, method: POST, request-body-base64: '{invalid}', proxies: [A]}}\n"
            ));
            let error = err(&yaml);
            assert_eq!(error.code, "INVALID_HEALTH_CHECK", "{kind} {invalid:?}");
            assert_eq!(error.message, message, "{kind} {invalid:?}");
            assert!(!error.message.contains("secret-not-base64"));
            assert!(!error.message.contains('é'));
        }
    }
    for invalid in [
        "42",
        "true",
        "3.5",
        "[secret-request-list]",
        "{text: secret-request-map}",
    ] {
        for kind in ["url-test", "fallback", "load-balance"] {
            let yaml = with_rules(&format!(
                "{PROXIES}proxy-groups:\n  - {{name: Auto, type: {kind}, url: http://h.example/, method: POST, request-body-base64: {invalid}, proxies: [A]}}\n"
            ));
            let error = err(&yaml);
            assert_eq!(error.code, "INVALID_HEALTH_CHECK", "{kind} {invalid}");
            assert_eq!(error.message, message);
            assert!(!error.message.contains("secret-request"));
        }
    }
    for method in ["get", "POST ", " TRACE", "CONNECT", "42"] {
        let raw = format!("'{method}'");
        let yaml = with_rules(&format!(
            "{PROXIES}proxy-groups:\n  - {{name: Auto, type: url-test, url: http://h.example/, method: {raw}, request-body-base64: 42, proxies: [A]}}\n"
        ));
        assert_eq!(
            err(&yaml).message,
            "proxy-groups[0] method must be exactly the string GET, HEAD, OPTIONS or POST"
        );
    }
    let plain_format_first = with_rules(&format!(
        "{PROXIES}proxy-groups:\n  - {{name: Auto, type: url-test, url: http://h.example/, method: POST, request-body: 42, request-body-base64: 'AA==', proxies: [A]}}\n"
    ));
    assert_eq!(
        err(&plain_format_first).message,
        "proxy-groups[0] request-body must be a string of 1 to 1024 UTF-8 bytes"
    );
    let plain_requires_first = with_rules(&format!(
        "{PROXIES}proxy-groups:\n  - {{name: Auto, type: url-test, url: http://h.example/, method: GET, request-body: 'plain-body', request-body-base64: 42, proxies: [A]}}\n"
    ));
    assert_eq!(
        err(&plain_requires_first).message,
        "proxy-groups[0] request-body requires method POST"
    );
    let encoded_format_first = with_rules(&format!(
        "{PROXIES}proxy-groups:\n  - {{name: Auto, type: url-test, url: http://h.example/, method: POST, request-body: 'secret-plain-body', request-body-base64: 'AB==', proxies: [A]}}\n"
    ));
    let error = err(&encoded_format_first);
    assert_eq!(error.message, message);
    assert!(!error.message.contains("secret-plain-body"));
    let conflict = with_rules(&format!(
        "{PROXIES}proxy-groups:\n  - {{name: Auto, type: url-test, url: http://h.example/, method: POST, request-body: 'secret-plain-body', request-body-base64: 'AA==', proxies: [A]}}\n"
    ));
    let error = err(&conflict);
    assert_eq!(error.code, "INVALID_HEALTH_CHECK");
    assert_eq!(
        error.message,
        "proxy-groups[0] request-body and request-body-base64 cannot both be configured"
    );
    assert!(!error.message.contains("secret-plain-body"));
    let non_post_conflict = with_rules(&format!(
        "{PROXIES}proxy-groups:\n  - {{name: Auto, type: fallback, url: http://h.example/, method: HEAD, request-body: 'plain-body', request-body-base64: 'AA==', proxies: [A]}}\n"
    ));
    assert_eq!(
        err(&non_post_conflict).message,
        "proxy-groups[0] request-body requires method POST"
    );
    let lazy_invalid = with_rules(&format!(
        "{PROXIES}proxy-groups:\n  - {{name: Auto, type: url-test, lazy: true, url: http://h.example/, method: POST, request-body-base64: 'AB==', proxies: [A]}}\n"
    ));
    let error = err(&lazy_invalid);
    assert_eq!(error.code, "INVALID_HEALTH_CHECK");
    assert_eq!(error.message, message);
    for kind in ["select", "relay"] {
        for value in [
            "null",
            "false",
            "true",
            "'secret-request-body'",
            "'AA=='",
            "[]",
            "{}",
            "42",
        ] {
            let yaml = with_rules(&format!(
                "{PROXIES}proxy-groups:\n  - {{name: Manual, type: {kind}, request-body-base64: {value}, proxies: [A]}}\n"
            ));
            let error = err(&yaml);
            assert_eq!(error.code, "INVALID_GROUP_OPTION", "{kind} {value}");
            assert!(error.message.contains("health-check fields are only valid"));
            assert!(!error.message.contains("secret-request"));
        }
    }
}

#[test]
fn expected_body_base64_defaults_and_explicit_decoded_bytes_are_bounded_redacted() {
    assert_eq!(MIN_HEALTH_EXPECTED_BODY_BASE64_ENCODED_BYTES, 4);
    assert_eq!(MAX_HEALTH_EXPECTED_BODY_BASE64_ENCODED_BYTES, 1368);
    assert_eq!(MAX_HEALTH_EXPECTED_BODY_BYTES, 1024);
    let canonical: [(&str, &[u8]); 7] = [
        ("AA==", &[0]),
        ("AAA=", &[0, 0]),
        ("AAAA", &[0, 0, 0]),
        ("Zg==", b"f"),
        ("Zm8=", b"fo"),
        ("Zm9v", b"foo"),
        (
            "AAECf4D+/w0KQUJDAP8=",
            &[0, 1, 2, 127, 128, 254, 255, 13, 10, 65, 66, 67, 0, 255],
        ),
    ];
    for kind in ["url-test", "fallback", "load-balance"] {
        for raw in [None, Some("null")] {
            let field = raw.map_or_else(String::new, |v| format!(", expected-body-base64: {v}"));
            let yaml = with_rules(&format!(
                "{PROXIES}proxy-groups:\n  - {{name: Auto, type: {kind}, url: http://h.example/{field}, proxies: [A]}}\n"
            ));
            let config = ok(&yaml);
            let health = config.proxy_group("Auto").unwrap().health().unwrap();
            assert!(health.expected_body_base64.is_none(), "{kind} {raw:?}");
            assert!(health.expected_body.is_none());
            assert!(health.expected_body_prefix.is_none());
            assert!(!health.accept_chunked_body);
            assert!(!health.expected_body_ascii_case_insensitive);
        }
        for (encoded, expected) in canonical {
            let yaml = with_rules(&format!(
                "{PROXIES}proxy-groups:\n  - {{name: Auto, type: {kind}, url: http://h.example/, expected-body-base64: '{encoded}', proxies: [A]}}\n"
            ));
            let config = ok(&yaml);
            let health = config.proxy_group("Auto").unwrap().health().unwrap();
            assert!(health.expected_body.is_none());
            assert!(health.expected_body_prefix.is_none());
            assert!(!health.accept_chunked_body);
            assert!(!health.expected_body_ascii_case_insensitive);
            let body = health
                .expected_body_base64
                .as_ref()
                .expect("explicit decoded response entity");
            assert_eq!(body.bytes(), expected, "{kind} {encoded}");
            assert_eq!(
                format!("{body:?}"),
                "HealthExpectedBodyBase64 { bytes: \"<redacted>\" }"
            );
            let debug = format!("{health:?}");
            assert!(debug.contains(
                "expected_body_base64: Some(HealthExpectedBodyBase64 { bytes: \"<redacted>\" })"
            ));
            if encoded.starts_with("AAEC") {
                assert!(!debug.contains(encoded));
                assert!(!debug.contains("ABC"));
            }
        }
    }
    let encoded = "AAECf4D+/w0KQUJDAP8=";
    let yaml = with_rules(&format!(
        "{PROXIES}proxy-groups:\n  - name: Auto\n    type: url-test\n    url: https://h.example/health\n    method: POST\n    request-body: 'secret-request-body'\n    host-header: Vhost.Example:8443\n    user-agent: 'Post-Agent/1.0 (secret-agent)'\n    tls-server-name: probe.example\n    headers:\n      X-Trace: 'synthetic trace'\n    expected-headers:\n      X-Health: ready\n    forbidden-headers: [Server, Via]\n    expected-body-base64: '{encoded}'\n    expected-status: 204\n    interval-ms: 250\n    timeout-ms: 200\n    lazy: true\n    tolerance: 10\n    max-failed-times: 3\n    max-response-header-bytes: 2048\n    max-response-header-fields: 32\n    proxies: [A]\n"
    ));
    let config = ok(&yaml);
    let health = config.proxy_group("Auto").unwrap().health().unwrap();
    assert_eq!(health.method, HealthProbeMethod::Post);
    assert_eq!(
        health.request_body.as_ref().unwrap().value(),
        "secret-request-body"
    );
    assert_eq!(
        health.expected_body_base64.as_ref().unwrap().bytes(),
        &[0, 1, 2, 127, 128, 254, 255, 13, 10, 65, 66, 67, 0, 255]
    );
    assert!(health.expected_body.is_none());
    assert!(health.expected_body_prefix.is_none());
    assert!(!health.accept_chunked_body);
    assert!(!health.expected_body_ascii_case_insensitive);
    assert!(health.expected_status.matches(204));
    assert!(!health.expected_status.matches(203));
    assert_eq!(health.interval_milliseconds(), 250);
    assert_eq!(health.timeout_milliseconds(), 200);
    assert!(health.lazy);
    assert_eq!(health.tolerance, 10);
    assert_eq!(health.max_failed_times, 3);
    let debug = format!("{health:?}");
    assert!(debug.contains(
        "expected_body_base64: Some(HealthExpectedBodyBase64 { bytes: \"<redacted>\" })"
    ));
    assert!(!debug.contains(encoded));
    assert!(!debug.contains("secret-request-body"));
    assert!(!debug.contains("secret-agent"));
    let max_encoded = format!("{}AA==", "AAAA".repeat(341));
    assert_eq!(
        max_encoded.len(),
        MAX_HEALTH_EXPECTED_BODY_BASE64_ENCODED_BYTES
    );
    for kind in ["url-test", "fallback", "load-balance"] {
        let yaml = with_rules(&format!(
            "{PROXIES}proxy-groups:\n  - {{name: Auto, type: {kind}, url: http://h.example/, expected-body-base64: '{max_encoded}', proxies: [A]}}\n"
        ));
        let config = ok(&yaml);
        let health = config.proxy_group("Auto").unwrap().health().unwrap();
        let body = health.expected_body_base64.as_ref().unwrap();
        assert_eq!(body.bytes(), vec![0u8; 1024].as_slice(), "{kind}");
        assert_eq!(
            format!("{body:?}"),
            "HealthExpectedBodyBase64 { bytes: \"<redacted>\" }"
        );
        assert!(!format!("{health:?}").contains(&"AAAA".repeat(8)));
    }
}

#[test]
fn expected_body_base64_rejects_noncanonical_wrong_types_bounds_conflicts_and_non_auto_groups_without_echo(
) {
    let message = "proxy-groups[0] expected-body-base64 must be a string of canonical padded standard Base64 encoding 1 to 1024 bytes";
    let conflict = "proxy-groups[0] expected-body-base64 cannot be combined with expected-body or expected-body-prefix";
    let mut malformed: Vec<String> = [
        "",
        "A",
        "AA",
        "AAA",
        "AAAAA",
        "A===",
        "=AAA",
        "====",
        "AA=A",
        "AB==",
        "AC==",
        "AAB=",
        "AAD=",
        "Zm9v-",
        "Zm9v_",
        "Zm 9v",
        "Zm9v\t",
        "Zm9v====",
        "AAAA====",
        "AA==AA==",
        "AAECf4D+/w0KQUJDAP8",
        "////+",
        "secret-not-base64!",
        "éééé",
        "AAAé",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();
    malformed.push("AAAA".repeat(342));
    malformed.push(format!("{}AAA=", "AAAA".repeat(341)));
    malformed.push("AAAA".repeat(343));
    malformed.push(format!("{}A", "AAAA".repeat(342)));
    for invalid in malformed {
        for kind in ["url-test", "fallback", "load-balance"] {
            let yaml = with_rules(&format!(
                "{PROXIES}proxy-groups:\n  - {{name: Auto, type: {kind}, url: http://h.example/, expected-body-base64: '{invalid}', proxies: [A]}}\n"
            ));
            let error = err(&yaml);
            assert_eq!(error.code, "INVALID_HEALTH_CHECK", "{kind} {invalid:?}");
            assert_eq!(error.message, message, "{kind} {invalid:?}");
            assert!(!error.message.contains("secret-not-base64"));
            assert!(!error.message.contains('é'));
        }
    }
    for invalid in [
        "42",
        "true",
        "3.5",
        "[secret-response-list]",
        "{text: secret-response-map}",
    ] {
        for kind in ["url-test", "fallback", "load-balance"] {
            let yaml = with_rules(&format!(
                "{PROXIES}proxy-groups:\n  - {{name: Auto, type: {kind}, url: http://h.example/, expected-body-base64: {invalid}, proxies: [A]}}\n"
            ));
            let error = err(&yaml);
            assert_eq!(error.code, "INVALID_HEALTH_CHECK", "{kind} {invalid}");
            assert_eq!(error.message, message);
            assert!(!error.message.contains("secret-response"));
        }
    }
    for kind in ["url-test", "fallback", "load-balance"] {
        for extra in [
            "expected-body: ''",
            "expected-body: 'secret-expected'",
            "expected-body-prefix: 'secret-prefix'",
        ] {
            let yaml = with_rules(&format!(
                "{PROXIES}proxy-groups:\n  - {{name: Auto, type: {kind}, url: http://h.example/, expected-body-base64: 'AA==', {extra}, proxies: [A]}}\n"
            ));
            let error = err(&yaml);
            assert_eq!(error.code, "INVALID_HEALTH_CHECK", "{kind} {extra}");
            assert_eq!(error.message, conflict, "{kind} {extra}");
            assert!(!error.message.contains("secret-expected"));
            assert!(!error.message.contains("secret-prefix"));
        }
        let chunked = with_rules(&format!(
            "{PROXIES}proxy-groups:\n  - {{name: Auto, type: {kind}, url: http://h.example/, expected-body-base64: 'AA==', accept-chunked-body: true, proxies: [A]}}\n"
        ));
        assert_eq!(
            err(&chunked).message,
            "proxy-groups[0] accept-chunked-body requires expected-body or expected-body-prefix"
        );
        let folded = with_rules(&format!(
            "{PROXIES}proxy-groups:\n  - {{name: Auto, type: {kind}, url: http://h.example/, expected-body-base64: 'AA==', expected-body-ascii-case-insensitive: true, proxies: [A]}}\n"
        ));
        assert_eq!(err(&folded).message, "proxy-groups[0] expected-body-ascii-case-insensitive requires expected-body or expected-body-prefix");
    }
    let legacy_conflict = with_rules(&format!(
        "{PROXIES}proxy-groups:\n  - {{name: Auto, type: url-test, url: http://h.example/, expected-body: 'ok', expected-body-prefix: 'ok', expected-body-base64: 'AA==', proxies: [A]}}\n"
    ));
    assert_eq!(
        err(&legacy_conflict).message,
        "proxy-groups[0] expected-body and expected-body-prefix cannot both be configured"
    );
    let malformed_before_conflict = with_rules(&format!(
        "{PROXIES}proxy-groups:\n  - {{name: Auto, type: url-test, url: http://h.example/, expected-body: 'ok', expected-body-prefix: 'ok', expected-body-base64: 'AB==', proxies: [A]}}\n"
    ));
    assert_eq!(err(&malformed_before_conflict).message, message);
    let bad_bool = with_rules(&format!(
        "{PROXIES}proxy-groups:\n  - {{name: Auto, type: url-test, url: http://h.example/, expected-body-base64: 'AA==', accept-chunked-body: 'yes', proxies: [A]}}\n"
    ));
    assert_eq!(
        err(&bad_bool).message,
        "proxy-groups[0] accept-chunked-body must be a boolean"
    );
    let bad_fold = with_rules(&format!(
        "{PROXIES}proxy-groups:\n  - {{name: Auto, type: url-test, url: http://h.example/, expected-body-base64: 'AA==', expected-body-ascii-case-insensitive: 1, proxies: [A]}}\n"
    ));
    assert_eq!(
        err(&bad_fold).message,
        "proxy-groups[0] expected-body-ascii-case-insensitive must be a boolean"
    );
    let lazy_invalid = with_rules(&format!(
        "{PROXIES}proxy-groups:\n  - {{name: Auto, type: url-test, lazy: true, url: http://h.example/, expected-body-base64: 'AB==', proxies: [A]}}\n"
    ));
    let error = err(&lazy_invalid);
    assert_eq!(error.code, "INVALID_HEALTH_CHECK");
    assert_eq!(error.message, message);
    for kind in ["select", "relay"] {
        for value in [
            "null",
            "false",
            "true",
            "'secret-expected-body'",
            "'AA=='",
            "[]",
            "{}",
            "42",
        ] {
            let yaml = with_rules(&format!(
                "{PROXIES}proxy-groups:\n  - {{name: Manual, type: {kind}, expected-body-base64: {value}, proxies: [A]}}\n"
            ));
            let error = err(&yaml);
            assert_eq!(error.code, "INVALID_GROUP_OPTION", "{kind} {value}");
            assert!(error.message.contains("health-check fields are only valid"));
            assert!(!error.message.contains("secret-expected"));
        }
    }
}

#[test]
fn expected_body_base64_prefix_defaults_and_explicit_decoded_prefixes_are_bounded_redacted() {
    assert_eq!(MIN_HEALTH_EXPECTED_BODY_BASE64_ENCODED_BYTES, 4);
    assert_eq!(MAX_HEALTH_EXPECTED_BODY_BASE64_ENCODED_BYTES, 1368);
    assert_eq!(MIN_HEALTH_EXPECTED_BODY_PREFIX_BYTES, 1);
    assert_eq!(MAX_HEALTH_EXPECTED_BODY_BYTES, 1024);
    let canonical: [(&str, &[u8]); 7] = [
        ("AA==", &[0]),
        ("AAA=", &[0, 0]),
        ("AAAA", &[0, 0, 0]),
        ("Zg==", b"f"),
        ("Zm8=", b"fo"),
        ("Zm9v", b"foo"),
        (
            "AAECf4D+/w0KQUJDAP8=",
            &[0, 1, 2, 127, 128, 254, 255, 13, 10, 65, 66, 67, 0, 255],
        ),
    ];
    for kind in ["url-test", "fallback", "load-balance"] {
        for raw in [None, Some("null")] {
            let field = raw.map_or_else(String::new, |v| {
                format!(", expected-body-base64-prefix: {v}")
            });
            let yaml = with_rules(&format!(
                "{PROXIES}proxy-groups:\n  - {{name: Auto, type: {kind}, url: http://h.example/{field}, proxies: [A]}}\n"
            ));
            let config = ok(&yaml);
            let health = config.proxy_group("Auto").unwrap().health().unwrap();
            assert!(
                health.expected_body_base64_prefix.is_none(),
                "{kind} {raw:?}"
            );
            assert!(health.expected_body.is_none());
            assert!(health.expected_body_prefix.is_none());
            assert!(health.expected_body_base64.is_none());
            assert!(!health.accept_chunked_body);
            assert!(!health.expected_body_ascii_case_insensitive);
        }
        for (encoded, expected) in canonical {
            let yaml = with_rules(&format!(
                "{PROXIES}proxy-groups:\n  - {{name: Auto, type: {kind}, url: http://h.example/, expected-body-base64-prefix: '{encoded}', proxies: [A]}}\n"
            ));
            let config = ok(&yaml);
            let health = config.proxy_group("Auto").unwrap().health().unwrap();
            assert!(health.expected_body.is_none());
            assert!(health.expected_body_prefix.is_none());
            assert!(health.expected_body_base64.is_none());
            assert!(!health.accept_chunked_body);
            assert!(!health.expected_body_ascii_case_insensitive);
            let prefix = health
                .expected_body_base64_prefix
                .as_ref()
                .expect("explicit decoded response prefix");
            assert_eq!(prefix.bytes(), expected, "{kind} {encoded}");
            assert_eq!(
                format!("{prefix:?}"),
                "HealthExpectedBodyBase64Prefix { bytes: \"<redacted>\" }"
            );
            let debug = format!("{health:?}");
            assert!(debug.contains(
                "expected_body_base64_prefix: Some(HealthExpectedBodyBase64Prefix { bytes: \"<redacted>\" })"
            ));
            if encoded.starts_with("AAEC") {
                assert!(!debug.contains(encoded));
                assert!(!debug.contains("ABC"));
            }
        }
    }
    let encoded = "AAECf4D+/w0KQUJDAP8=";
    let yaml = with_rules(&format!(
        "{PROXIES}proxy-groups:\n  - name: Auto\n    type: url-test\n    url: https://h.example/health\n    method: POST\n    request-body: 'secret-post-body'\n    host-header: Vhost.Example:8443\n    user-agent: 'Post-Agent/1.0 (secret-agent)'\n    tls-server-name: probe.example\n    headers:\n      X-Trace: 'synthetic trace'\n    expected-headers:\n      X-Health: ready\n    expected-headers-ascii-case-insensitive: true\n    forbidden-headers: [Server, Via]\n    expected-body-base64-prefix: '{encoded}'\n    accept-chunked-body: false\n    expected-body-ascii-case-insensitive: false\n    expected-status: 204\n    interval-ms: 250\n    timeout-ms: 200\n    lazy: true\n    tolerance: 10\n    max-failed-times: 3\n    max-response-header-bytes: 2048\n    max-response-header-fields: 32\n    proxies: [A]\n"
    ));
    let config = ok(&yaml);
    let health = config.proxy_group("Auto").unwrap().health().unwrap();
    assert_eq!(health.method, HealthProbeMethod::Post);
    assert_eq!(
        health.request_body.as_ref().unwrap().value(),
        "secret-post-body"
    );
    assert!(health.request_body_base64.is_none());
    assert_eq!(
        health.host_header.as_ref().unwrap().value(),
        "Vhost.Example:8443"
    );
    assert_eq!(
        health.user_agent.as_ref().unwrap().value(),
        "Post-Agent/1.0 (secret-agent)"
    );
    assert_eq!(
        health.tls_server_name.as_ref().unwrap().value(),
        "probe.example"
    );
    assert!(health.expected_body.is_none());
    assert!(health.expected_body_prefix.is_none());
    assert!(health.expected_body_base64.is_none());
    assert_eq!(
        health.expected_body_base64_prefix.as_ref().unwrap().bytes(),
        &[0, 1, 2, 127, 128, 254, 255, 13, 10, 65, 66, 67, 0, 255]
    );
    assert!(!health.accept_chunked_body);
    assert!(!health.expected_body_ascii_case_insensitive);
    assert!(health.expected_headers_ascii_case_insensitive);
    assert!(health.expected_status.matches(204));
    assert!(!health.expected_status.matches(203));
    assert_eq!(health.interval_milliseconds(), 250);
    assert_eq!(health.timeout_milliseconds(), 200);
    assert!(health.lazy);
    assert_eq!(health.tolerance, 10);
    assert_eq!(health.max_failed_times, 3);
    assert_eq!(health.response_header_limit_bytes(), 2048);
    assert_eq!(health.response_header_limit_fields(), Some(32));
    let debug = format!("{health:?}");
    assert!(debug.contains(
        "expected_body_base64_prefix: Some(HealthExpectedBodyBase64Prefix { bytes: \"<redacted>\" })"
    ));
    assert!(!debug.contains(encoded));
    assert!(!debug.contains("secret-post-body"));
    assert!(!debug.contains("secret-agent"));
    assert!(!debug.contains("Vhost.Example"));
    assert!(!debug.contains("probe.example"));
    let max_encoded = format!("{}AA==", "AAAA".repeat(341));
    assert_eq!(
        max_encoded.len(),
        MAX_HEALTH_EXPECTED_BODY_BASE64_ENCODED_BYTES
    );
    for kind in ["url-test", "fallback", "load-balance"] {
        let yaml = with_rules(&format!(
            "{PROXIES}proxy-groups:\n  - {{name: Auto, type: {kind}, url: http://h.example/, expected-body-base64-prefix: '{max_encoded}', proxies: [A]}}\n"
        ));
        let config = ok(&yaml);
        let health = config.proxy_group("Auto").unwrap().health().unwrap();
        let prefix = health.expected_body_base64_prefix.as_ref().unwrap();
        assert_eq!(prefix.bytes(), vec![0u8; 1024].as_slice(), "{kind}");
        assert_eq!(
            format!("{prefix:?}"),
            "HealthExpectedBodyBase64Prefix { bytes: \"<redacted>\" }"
        );
        assert!(!format!("{health:?}").contains(&"AAAA".repeat(8)));
    }
}

#[test]
fn expected_body_base64_prefix_rejects_noncanonical_wrong_types_conflicts_and_non_auto_groups_without_echo(
) {
    let message = "proxy-groups[0] expected-body-base64-prefix must be a string of canonical padded standard Base64 encoding 1 to 1024 bytes";
    let conflict = "proxy-groups[0] expected-body-base64-prefix cannot be combined with expected-body, expected-body-prefix or expected-body-base64";
    let mut malformed: Vec<String> = [
        "",
        "A",
        "AA",
        "AAA",
        "AAAAA",
        "A===",
        "=AAA",
        "====",
        "AA=A",
        "AB==",
        "AC==",
        "AAB=",
        "AAD=",
        "Zm9v-",
        "Zm9v_",
        "Zm 9v",
        "Zm9v\t",
        "Zm9v====",
        "AAAA====",
        "AA==AA==",
        "AAECf4D+/w0KQUJDAP8",
        "////+",
        "secret-not-base64!",
        "éééé",
        "AAAé",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();
    malformed.push("AAAA".repeat(342));
    malformed.push(format!("{}AAA=", "AAAA".repeat(341)));
    malformed.push("AAAA".repeat(343));
    malformed.push(format!("{}A", "AAAA".repeat(342)));
    for invalid in malformed {
        for kind in ["url-test", "fallback", "load-balance"] {
            let yaml = with_rules(&format!(
                "{PROXIES}proxy-groups:\n  - {{name: Auto, type: {kind}, url: http://h.example/, expected-body-base64-prefix: '{invalid}', proxies: [A]}}\n"
            ));
            let error = err(&yaml);
            assert_eq!(error.code, "INVALID_HEALTH_CHECK", "{kind} {invalid:?}");
            assert_eq!(error.message, message, "{kind} {invalid:?}");
            assert!(!error.message.contains("secret-not-base64"));
            assert!(!error.message.contains('é'));
        }
    }
    for invalid in [
        "42",
        "true",
        "3.5",
        "[secret-response-list]",
        "{text: secret-response-map}",
    ] {
        for kind in ["url-test", "fallback", "load-balance"] {
            let yaml = with_rules(&format!(
                "{PROXIES}proxy-groups:\n  - {{name: Auto, type: {kind}, url: http://h.example/, expected-body-base64-prefix: {invalid}, proxies: [A]}}\n"
            ));
            let error = err(&yaml);
            assert_eq!(error.code, "INVALID_HEALTH_CHECK", "{kind} {invalid}");
            assert_eq!(error.message, message);
            assert!(!error.message.contains("secret-response"));
        }
    }
    for kind in ["url-test", "fallback", "load-balance"] {
        for extra in [
            "expected-body: ''",
            "expected-body: 'secret-expected'",
            "expected-body-prefix: 'secret-prefix'",
            "expected-body-base64: 'AA=='",
        ] {
            let yaml = with_rules(&format!(
                "{PROXIES}proxy-groups:\n  - {{name: Auto, type: {kind}, url: http://h.example/, expected-body-base64-prefix: 'AA==', {extra}, proxies: [A]}}\n"
            ));
            let error = err(&yaml);
            assert_eq!(error.code, "INVALID_HEALTH_CHECK", "{kind} {extra}");
            assert_eq!(error.message, conflict, "{kind} {extra}");
            assert!(!error.message.contains("secret-expected"));
            assert!(!error.message.contains("secret-prefix"));
        }
        let chunked = with_rules(&format!(
            "{PROXIES}proxy-groups:\n  - {{name: Auto, type: {kind}, url: http://h.example/, expected-body-base64-prefix: 'AA==', accept-chunked-body: true, proxies: [A]}}\n"
        ));
        assert_eq!(
            err(&chunked).message,
            "proxy-groups[0] accept-chunked-body requires expected-body or expected-body-prefix"
        );
        let folded = with_rules(&format!(
            "{PROXIES}proxy-groups:\n  - {{name: Auto, type: {kind}, url: http://h.example/, expected-body-base64-prefix: 'AA==', expected-body-ascii-case-insensitive: true, proxies: [A]}}\n"
        ));
        assert_eq!(err(&folded).message, "proxy-groups[0] expected-body-ascii-case-insensitive requires expected-body or expected-body-prefix");
    }
    let legacy_conflict = with_rules(&format!(
        "{PROXIES}proxy-groups:\n  - {{name: Auto, type: url-test, url: http://h.example/, expected-body: 'ok', expected-body-prefix: 'ok', expected-body-base64-prefix: 'AA==', proxies: [A]}}\n"
    ));
    assert_eq!(
        err(&legacy_conflict).message,
        "proxy-groups[0] expected-body and expected-body-prefix cannot both be configured"
    );
    let old_base64_conflict = with_rules(&format!(
        "{PROXIES}proxy-groups:\n  - {{name: Auto, type: url-test, url: http://h.example/, expected-body: 'ok', expected-body-base64: 'AA==', expected-body-base64-prefix: 'AA==', proxies: [A]}}\n"
    ));
    assert_eq!(
        err(&old_base64_conflict).message,
        "proxy-groups[0] expected-body-base64 cannot be combined with expected-body or expected-body-prefix"
    );
    let malformed_before_conflict = with_rules(&format!(
        "{PROXIES}proxy-groups:\n  - {{name: Auto, type: url-test, url: http://h.example/, expected-body: 'ok', expected-body-base64: 'AA==', expected-body-base64-prefix: 'AB==', proxies: [A]}}\n"
    ));
    assert_eq!(err(&malformed_before_conflict).message, message);
    let malformed_before_chunked_opt_in = with_rules(&format!(
        "{PROXIES}proxy-groups:\n  - {{name: Auto, type: url-test, url: http://h.example/, expected-body: 'ok', expected-body-base64-prefix: 'AB==', accept-chunked-body: true, proxies: [A]}}\n"
    ));
    assert_eq!(err(&malformed_before_chunked_opt_in).message, message);
    let bad_bool = with_rules(&format!(
        "{PROXIES}proxy-groups:\n  - {{name: Auto, type: url-test, url: http://h.example/, expected-body-base64-prefix: 'AA==', accept-chunked-body: 'yes', proxies: [A]}}\n"
    ));
    assert_eq!(
        err(&bad_bool).message,
        "proxy-groups[0] accept-chunked-body must be a boolean"
    );
    let bad_fold = with_rules(&format!(
        "{PROXIES}proxy-groups:\n  - {{name: Auto, type: url-test, url: http://h.example/, expected-body-base64-prefix: 'AA==', expected-body-ascii-case-insensitive: 1, proxies: [A]}}\n"
    ));
    assert_eq!(
        err(&bad_fold).message,
        "proxy-groups[0] expected-body-ascii-case-insensitive must be a boolean"
    );
    let lazy_invalid = with_rules(&format!(
        "{PROXIES}proxy-groups:\n  - {{name: Auto, type: url-test, lazy: true, url: http://h.example/, expected-body-base64-prefix: 'AB==', proxies: [A]}}\n"
    ));
    let error = err(&lazy_invalid);
    assert_eq!(error.code, "INVALID_HEALTH_CHECK");
    assert_eq!(error.message, message);
    for kind in ["select", "relay"] {
        for value in [
            "null",
            "false",
            "true",
            "'secret-expected-prefix'",
            "'AA=='",
            "[]",
            "{}",
            "42",
        ] {
            let yaml = with_rules(&format!(
                "{PROXIES}proxy-groups:\n  - {{name: Manual, type: {kind}, expected-body-base64-prefix: {value}, proxies: [A]}}\n"
            ));
            let error = err(&yaml);
            assert_eq!(error.code, "INVALID_GROUP_OPTION", "{kind} {value}");
            assert!(error.message.contains("health-check fields are only valid"));
            assert!(!error.message.contains("secret-expected"));
        }
    }
}
