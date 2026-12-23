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
        "{PROXIES}proxy-groups:\n  - name: Manual\n    type: select\n    proxies: [A, B]\n  - name: Filtered\n    type: select\n    proxies: [D]\n    include: [A]\n    filter: '^[AB]'\n    exclude: [B]\n    exclude-filter: '^C'\n  - name: Auto\n    type: url-test\n    url: https://health.example/204\n    interval: 60\n    timeout: 4\n    tolerance: 30\n    lazy: false\n    proxies: [A, B]\n  - name: Fallback\n    type: fallback\n    url: http://health.example/\n    proxies: [A, B, Auto]\n  - name: Balance\n    type: load-balance\n    url: https://health.example/\n    proxies: [A, B, C]\n  - name: Chain\n    type: relay\n    proxies: [A, B]\n"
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
            h.lazy
        ),
        ("https://health.example/204", 60, 4, 30, false)
    );
    let defaults = c.proxy_group("Fallback").unwrap().health().unwrap();
    assert_eq!(
        (
            defaults.interval_seconds,
            defaults.timeout_seconds,
            defaults.tolerance,
            defaults.lazy
        ),
        (300, 5, 0, true)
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
        (full("proxy-groups:\n  - {name: G, type: select, proxies: [A], url: https://h.example/}\nrules: [{MATCH,DIRECT}]\n".into()), "INVALID_GROUP_OPTION"),
        (full("proxy-groups:\n  - {name: G, type: bogus, proxies: [A]}\nrules: [{MATCH,DIRECT}]\n".into()), "UNSUPPORTED_GROUP_TYPE"),
        (full("proxy-groups:\n  - {name: G, type: select, proxies: [A], mystery: 1}\nrules: [{MATCH,DIRECT}]\n".into()), "UNSUPPORTED_GROUP_FIELD"),
        (full("proxy-groups:\n  - {name: G, type: select}\nrules: [{MATCH,DIRECT}]\n".into()), "INVALID_GROUP_OPTION"),
        (full("proxy-groups:\n  - {name: G, type: select, proxies: A}\nrules: [{MATCH,DIRECT}]\n".into()), "INVALID_GROUP_OPTION"),
        (full("proxy-groups:\n  - {name: G, type: select, proxies: [1]}\nrules: [{MATCH,DIRECT}]\n".into()), "INVALID_GROUP_OPTION"),
        (full("proxy-groups:\n  - {name: 'bad name', type: select, proxies: [A]}\nrules: [{MATCH,DIRECT}]\n".into()), "INVALID_OUTBOUND_NAME"),
        (full("proxy-groups:\n  - {name: DIRECT, type: select, proxies: [A]}\nrules: [{MATCH,DIRECT}]\n".into()), "RESERVED_OUTBOUND_NAME"),
        (full("proxy-groups:\n  - {name: G, type: select, proxies: []}\nrules: [{MATCH,DIRECT}]\n".into()), "EMPTY_PROXY_GROUP"),
        (full("proxy-groups:\n  - {name: G, type: select, proxies: [A], filter: '['}\nrules: [{MATCH,DIRECT}]\n".into()), "INVALID_GROUP_FILTER"),
        (full("proxy-groups:\n  - {name: G, type: select, proxies: [A], filter: 7}\nrules: [{MATCH,DIRECT}]\n".into()), "INVALID_GROUP_FILTER"),
        (full("proxy-groups:\n  - {name: G, type: select, proxies: [A], exclude-filter: '('}\nrules: [{MATCH,DIRECT}]\n".into()), "INVALID_GROUP_FILTER"),
        (full("proxy-groups:\n  - {name: G, type: url-test, proxies: [A]}\nrules: [{MATCH,DIRECT}]\n".into()), "INVALID_HEALTH_CHECK"),
        (full("proxy-groups:\n  - {name: G, type: url-test, url: ftp://h.example/, proxies: [A]}\nrules: [{MATCH,DIRECT}]\n".into()), "INVALID_HEALTH_CHECK"),
        (full("proxy-groups:\n  - {name: G, type: url-test, url: https://h.example/, interval: 0, proxies: [A]}\nrules: [{MATCH,DIRECT}]\n".into()), "INVALID_HEALTH_CHECK"),
        (full("proxy-groups:\n  - {name: G, type: url-test, url: https://h.example/, interval: 86401, proxies: [A]}\nrules: [{MATCH,DIRECT}]\n".into()), "INVALID_HEALTH_CHECK"),
        (full("proxy-groups:\n  - {name: G, type: url-test, url: https://h.example/, interval: 4, timeout: 5, proxies: [A]}\nrules: [{MATCH,DIRECT}]\n".into()), "INVALID_HEALTH_CHECK"),
        (full("proxy-groups:\n  - {name: G, type: url-test, url: https://h.example/, tolerance: 256, proxies: [A]}\nrules: [{MATCH,DIRECT}]\n".into()), "INVALID_HEALTH_CHECK"),
        (full("proxy-groups:\n  - {name: G, type: url-test, url: https://h.example/, lazy: 'yes', proxies: [A]}\nrules: [{MATCH,DIRECT}]\n".into()), "INVALID_HEALTH_CHECK"),
        (full("proxy-groups:\n  - {name: G, type: url-test, url: 'https://h.example/\n', proxies: [A]}\nrules: [{MATCH,DIRECT}]\n".into()), "INVALID_HEALTH_CHECK"),
        (full("proxy-groups:\n  - {name: G, type: relay, url: https://h.example/, proxies: [A]}\nrules: [{MATCH,DIRECT}]\n".into()), "INVALID_GROUP_OPTION"),
        (full("proxy-groups:\n  - {name: G, type: select, proxies: [A], include: A}\nrules: [{MATCH,DIRECT}]\n".into()), "INVALID_GROUP_OPTION"),
        (full(&format!("{PROXIES}proxy-groups:\n  - {{name: G, type: select, proxies: [A], exclude: [A]}}\nrules: [{{MATCH,DIRECT}}]\n")), "EMPTY_PROXY_GROUP"),
    ];
    for (index, (yaml, code)) in cases.iter().enumerate() {
        let e = err(yaml);
        assert_eq!(e.code, *code, "case {index}: {} ({yaml})", e.message);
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
