use std::net::{IpAddr, Ipv6Addr};
use yone_core::*;

const NODE: &str = "proxies:\n  - {name: Node, type: http, server: proxy.example, port: 8080}\n";

fn parse_rules(rules: &[&str], extra: &str) -> Result<Config, ConfigError> {
    let mut yaml = String::from("yone-profile: full-v2\nmode: rule\n");
    yaml.push_str(extra);
    if !yaml.ends_with('\n') {
        yaml.push('\n');
    }
    yaml.push_str("rules:\n");
    for rule in rules {
        yaml.push_str("  - ");
        yaml.push_str(&serde_json::to_string(rule).unwrap());
        yaml.push('\n');
    }
    parse_config(&yaml)
}
fn cfg(rules: &[&str], extra: &str) -> Config {
    parse_rules(rules, extra)
        .unwrap_or_else(|e| panic!("valid config rejected: {}: {}", e.code, e.message))
}
fn ctx(host: &str, port: u16) -> RouteContext {
    RouteContext::new(host, port)
}
fn hit(c: &Config, context: &RouteContext, index: usize, target: &str) -> ProfileDecision {
    let d = c
        .decide_context(context)
        .unwrap_or_else(|e| panic!("decide failed: {}: {}", e.code, e.message));
    assert_eq!(
        (d.rule_index, d.target.as_str()),
        (index, target),
        "decision was {:?}",
        d
    );
    d
}

#[test]
fn opt_in_profile_preserves_legacy_path() {
    let legacy =
        parse_config("mode: rule\nrules:\n  - DOMAIN,example.com,DIRECT\n  - MATCH,REJECT\n")
            .unwrap();
    assert!(!legacy.is_full_v2());
    assert_eq!(legacy.profile_name(), "legacy");
    assert!(legacy.profile().is_none());
    assert!(legacy.proxy_nodes().is_empty());
    assert!(legacy.profile_rules().is_empty());
    assert_eq!(
        legacy
            .decide_context(&ctx("example.com", 443))
            .unwrap_err()
            .code,
        "FULL_PROFILE_REQUIRED"
    );
    assert_eq!(
        legacy
            .route_context_plan(&ctx("example.com", 443), &GroupInput::new())
            .unwrap_err()
            .code,
        "FULL_PROFILE_REQUIRED"
    );
    assert_eq!(
        legacy.decide("example.com", 443).unwrap().action,
        Action::Direct
    );
    assert_eq!(
        legacy.decide("other.test", 443).unwrap().action,
        Action::Reject
    );

    let full = cfg(&["DOMAIN,example.com,DIRECT", "MATCH,REJECT"], "");
    assert!(full.is_full_v2());
    assert_eq!(full.profile_name(), "full-v2");
    assert_eq!(full.profile().unwrap().profile_name(), "full-v2");
    assert_eq!(full.profile_rules().len(), 2);
    assert_eq!(full.profile_rules()[0].index(), 1);
    assert_eq!(full.profile_rules()[0].kind(), "DOMAIN");
    assert_eq!(full.profile_rules()[1].kind(), "MATCH");
    assert_eq!(
        full.decide("example.com", 443).unwrap().action,
        Action::Direct
    );
    let d = full.decide("example.com", 443).unwrap();
    assert_eq!(
        full.resolve_plan(&d).unwrap_err().code,
        "FULL_PROFILE_API_REQUIRED"
    );
    assert_eq!(
        full.route_plan("example.com", 443).unwrap_err().code,
        "FULL_PROFILE_API_REQUIRED"
    );
    assert!(full
        .summary()
        .warnings
        .iter()
        .any(|w| w.contains("profile")));

    // A profile marker without the exact supported value is rejected, never
    // silently treated as the legacy path.
    let e = parse_config("yone-profile: other\nrules:\n  - MATCH,DIRECT\n").unwrap_err();
    assert_eq!(e.code, "UNSUPPORTED_YONE_PROFILE");
    // Non-profile configs keep ignoring unknown sections as before.
    let old =
        parse_config("mode: rule\ndns:\n  enable: false\nrules:\n  - MATCH,DIRECT\n").unwrap();
    assert!(!old.is_full_v2());
}

#[test]
fn domain_rules_and_wildcard_regex() {
    let c = cfg(
        &[
            "DOMAIN,Exact.Example,DIRECT",
            "DOMAIN-SUFFIX,example.org,DIRECT",
            "DOMAIN-KEYWORD,SecRet,DIRECT",
            "DOMAIN-WILDCARD,api-*.service.example,DIRECT",
            "DOMAIN-REGEX,^(cdn|img)[0-9]{1,3}\\.assets\\.test$,DIRECT",
            "MATCH,REJECT",
        ],
        "",
    );
    hit(&c, &ctx("  EXACT.EXAMPLE. ", 80), 1, "DIRECT");
    let d = hit(&c, &ctx("sub.exact.example", 80), 6, "REJECT");
    assert_eq!(d.host, "sub.exact.example");
    hit(&c, &ctx("a.b.example.org", 443), 2, "DIRECT");
    hit(&c, &ctx("example.org", 443), 2, "DIRECT");
    hit(&c, &ctx("example.org.evil.test", 80), 6, "REJECT");
    hit(&c, &ctx("evil-example.org", 80), 6, "REJECT");
    hit(&c, &ctx("mySeCrEt-host.test", 80), 3, "DIRECT");
    hit(&c, &ctx("api-12.service.example", 80), 4, "DIRECT");
    hit(&c, &ctx("api-.service.example", 80), 4, "DIRECT");
    hit(&c, &ctx("API-a.b.service.example", 80), 4, "DIRECT");
    hit(&c, &ctx("api.service.example", 80), 6, "REJECT");
    hit(&c, &ctx("api-x.service.example.evil", 80), 6, "REJECT");
    hit(&c, &ctx("cdn42.assets.test", 80), 5, "DIRECT");
    hit(&c, &ctx("img007.assets.test", 80), 5, "DIRECT");
    hit(&c, &ctx("img1234.assets.test", 80), 6, "REJECT");
    hit(&c, &ctx("cdn42.assets.test.evil", 80), 6, "REJECT");
    assert_eq!(
        c.decide_context(&ctx("api-12.service.example", 80))
            .unwrap()
            .action,
        ProfileAction::Direct
    );
}

#[test]
fn destination_and_source_ip_rules_with_resolution_contract() {
    let c = cfg(
        &[
            "IP-CIDR,10.0.0.0/8,DIRECT",
            "IP-CIDR,192.168.0.0/16,DIRECT,no-resolve",
            "IP-CIDR6,2001:db8::/32,DIRECT",
            "IP-CIDR6,fd00::/8,DIRECT,no-resolve",
            "SRC-IP-CIDR,172.16.0.0/12,DIRECT",
            "SRC-IP-CIDR6,2001:db8:1::/48,DIRECT",
            "MATCH,REJECT",
        ],
        "",
    );
    hit(&c, &ctx("10.2.3.4", 80), 1, "DIRECT");
    hit(&c, &ctx("example.test", 80), 7, "REJECT");
    let resolved = ctx("example.test", 80).with_resolved_ips(vec!["10.5.6.7".parse().unwrap()]);
    hit(&c, &resolved, 1, "DIRECT");
    hit(&c, &ctx("192.168.1.9", 80), 2, "DIRECT");
    let resolved_lan =
        ctx("example.test", 80).with_resolved_ips(vec!["192.168.1.9".parse().unwrap()]);
    hit(&c, &resolved_lan, 7, "REJECT");
    hit(&c, &ctx("[2001:db8::1]", 80), 3, "DIRECT");
    let resolved6 =
        ctx("example.test", 80).with_resolved_ips(vec!["2001:db8::abcd".parse().unwrap()]);
    hit(&c, &resolved6, 3, "DIRECT");
    hit(&c, &ctx("2001:db9::1", 80), 7, "REJECT");
    hit(&c, &ctx("fd00::1", 80), 4, "DIRECT");
    let resolved_ula = ctx("example.test", 80).with_resolved_ips(vec!["fd00::1".parse().unwrap()]);
    hit(&c, &resolved_ula, 7, "REJECT");
    let from_v4 = ctx("example.test", 80).with_source_ip("172.20.1.5".parse().unwrap());
    hit(&c, &from_v4, 5, "DIRECT");
    let wrong_v4 = ctx("example.test", 80).with_source_ip("172.32.0.1".parse().unwrap());
    hit(&c, &wrong_v4, 7, "REJECT");
    let from_v6 = ctx("example.test", 80).with_source_ip("2001:db8:1::5".parse().unwrap());
    hit(&c, &from_v6, 6, "DIRECT");
    let wrong_v6 = ctx("example.test", 80).with_source_ip("2001:db8:2::5".parse().unwrap());
    hit(&c, &wrong_v6, 7, "REJECT");
    // Mixed resolution answers: one IPv4 match is enough; family mismatches never match.
    let mixed = ctx("example.test", 80).with_resolved_ips(vec![
        "2001:db8::1".parse().unwrap(),
        "10.9.9.9".parse().unwrap(),
    ]);
    hit(&c, &mixed, 1, "DIRECT");
}

#[test]
fn ip_suffix_matches_least_significant_bits_only() {
    let c = cfg(
        &[
            "IP-SUFFIX,8.8.8.8/24,DIRECT",
            "IP-SUFFIX,2001:db8::1:2:3:4/64,DIRECT",
            "SRC-IP-SUFFIX,10.20.30.40/16,DIRECT",
            "MATCH,REJECT",
        ],
        "",
    );
    hit(&c, &ctx("1.8.8.8", 80), 1, "DIRECT");
    hit(&c, &ctx("192.8.8.8", 80), 1, "DIRECT");
    hit(&c, &ctx("192.168.8.8", 80), 4, "REJECT");
    hit(&c, &ctx("1.8.8.9", 80), 4, "REJECT");
    hit(&c, &ctx("8.8.9.8", 80), 4, "REJECT");
    hit(&c, &ctx("fd00:1234:5678:9abc:1:2:3:4", 80), 2, "DIRECT");
    hit(&c, &ctx("fd00:1234:5678:9abc:1:2:3:5", 80), 4, "REJECT");
    let resolved = ctx("example.test", 80).with_resolved_ips(vec!["9.8.8.8".parse().unwrap()]);
    hit(&c, &resolved, 1, "DIRECT");
    let src = ctx("example.test", 80).with_source_ip("99.88.30.40".parse().unwrap());
    hit(&c, &src, 3, "DIRECT");
    let src_bad = ctx("example.test", 80).with_source_ip("99.88.30.41".parse().unwrap());
    hit(&c, &src_bad, 4, "REJECT");
    let zero = cfg(&["IP-SUFFIX,8.8.8.8/0,DIRECT", "MATCH,REJECT"], "");
    hit(&zero, &ctx("203.0.113.9", 80), 1, "DIRECT");
    hit(&zero, &ctx("2001:db8::1", 80), 2, "REJECT");
    let no_resolve = cfg(
        &["IP-SUFFIX,8.8.8.8/24,DIRECT,no-resolve", "MATCH,REJECT"],
        "",
    );
    let r = ctx("example.test", 80).with_resolved_ips(vec!["1.8.8.8".parse().unwrap()]);
    hit(&no_resolve, &r, 2, "REJECT");
    hit(&no_resolve, &ctx("1.8.8.8", 80), 1, "DIRECT");
}

#[test]
fn port_ranges_and_network_rules() {
    let c = cfg(
        &[
            "DST-PORT,443,DIRECT",
            "DST-PORT,8000-8080/9000,DIRECT",
            "SRC-PORT,5353/6000-6010,DIRECT",
            "NETWORK,udp,DIRECT",
            "MATCH,REJECT",
        ],
        "",
    );
    hit(&c, &ctx("example.test", 443), 1, "DIRECT");
    hit(&c, &ctx("example.test", 444), 5, "REJECT");
    for port in [8000, 8080, 9000] {
        hit(&c, &ctx("example.test", port), 2, "DIRECT");
    }
    for port in [7999, 8081, 8999, 9001] {
        hit(&c, &ctx("example.test", port), 5, "REJECT");
    }
    for port in [5353, 6000, 6010] {
        let x = ctx("example.test", 7000).with_source_port(port);
        hit(&c, &x, 3, "DIRECT");
    }
    for port in [5352, 5999, 6011] {
        let x = ctx("example.test", 7000).with_source_port(port);
        hit(&c, &x, 5, "REJECT");
    }
    hit(&c, &ctx("example.test", 7000), 5, "REJECT");
    let udp = ctx("example.test", 7000).with_network(Network::Udp);
    hit(&c, &udp, 4, "DIRECT");
    let tcp = ctx("example.test", 7000).with_network(Network::Tcp);
    hit(&c, &tcp, 5, "REJECT");
    assert_eq!(Network::Udp.as_str(), "udp");
}

#[test]
fn connection_identity_rules() {
    let c = cfg(
        &[
            "IN-TYPE,HTTP/SOCKS5,DIRECT",
            "IN-USER,alice,DIRECT",
            "UID,1000,DIRECT",
            "PROCESS-NAME,curl,DIRECT",
            "PROCESS-PATH,/usr/bin/wget,DIRECT",
            "MATCH,REJECT",
        ],
        "",
    );
    hit(
        &c,
        &ctx("example.test", 80).with_inbound("http"),
        1,
        "DIRECT",
    );
    hit(
        &c,
        &ctx("example.test", 80).with_inbound("socks5"),
        1,
        "DIRECT",
    );
    hit(
        &c,
        &ctx("example.test", 80).with_inbound("socks5/HTTP"),
        1,
        "DIRECT",
    );
    hit(
        &c,
        &ctx("example.test", 80).with_inbound("https"),
        6,
        "REJECT",
    );
    hit(
        &c,
        &ctx("example.test", 80).with_username("alice"),
        2,
        "DIRECT",
    );
    hit(
        &c,
        &ctx("example.test", 80).with_username("Alice"),
        6,
        "REJECT",
    );
    hit(&c, &ctx("example.test", 80).with_uid(1000), 3, "DIRECT");
    hit(&c, &ctx("example.test", 80).with_uid(1001), 6, "REJECT");
    hit(
        &c,
        &ctx("example.test", 80).with_process_name("curl"),
        4,
        "DIRECT",
    );
    hit(
        &c,
        &ctx("example.test", 80).with_process_name("Curl"),
        6,
        "REJECT",
    );
    hit(
        &c,
        &ctx("example.test", 80).with_process_path("/usr/bin/wget"),
        5,
        "DIRECT",
    );
    hit(
        &c,
        &ctx("example.test", 80).with_process_path("/bin/wget"),
        6,
        "REJECT",
    );
    hit(&c, &ctx("example.test", 80), 6, "REJECT");
    let zero = cfg(&["UID,0,DIRECT", "MATCH,REJECT"], "");
    hit(&zero, &ctx("example.test", 80).with_uid(0), 1, "DIRECT");
    let root = cfg(&["UID,4294967295,DIRECT", "MATCH,REJECT"], "");
    hit(
        &root,
        &ctx("example.test", 80).with_uid(u32::MAX),
        1,
        "DIRECT",
    );
}

#[test]
fn pass_continues_and_records_skipped_rules() {
    let c = cfg(
        &[
            "DOMAIN,pass.example,PASS",
            "DST-PORT,443,PASS",
            "DOMAIN,target.example,Node",
            "IP-CIDR,10.0.0.0/8,PASS",
            "DOMAIN,pass.example,REJECT",
            "MATCH,DIRECT",
        ],
        NODE,
    );
    let d = hit(&c, &ctx("pass.example", 80), 5, "REJECT");
    assert_eq!(d.passed_rules, vec![1]);
    assert_eq!(d.action, ProfileAction::Reject);
    let d = hit(&c, &ctx("pass.example", 443), 5, "REJECT");
    assert_eq!(d.passed_rules, vec![1, 2]);
    let d = hit(&c, &ctx("target.example", 443), 3, "Node");
    assert_eq!(d.passed_rules, vec![2]);
    assert_eq!(d.action, ProfileAction::NamedProxy);
    let d = hit(&c, &ctx("target.example", 80), 3, "Node");
    assert!(d.passed_rules.is_empty());
    let resolved = ctx("other.test", 80).with_resolved_ips(vec!["10.1.1.1".parse().unwrap()]);
    let d = hit(&c, &resolved, 6, "DIRECT");
    assert_eq!(d.passed_rules, vec![4]);
    let unresolved = ctx("other.test", 80);
    let d = hit(&c, &unresolved, 6, "DIRECT");
    assert!(d.passed_rules.is_empty());
    assert_eq!(
        c.decide_context(&unresolved).unwrap().action,
        ProfileAction::Direct
    );
    let plan = c
        .route_context_plan(&ctx("pass.example", 443), &GroupInput::new())
        .unwrap();
    assert_eq!(plan, ProfileRoutePlan::Reject);
    let plan = c
        .route_context_plan(&ctx("target.example", 80), &GroupInput::new())
        .unwrap();
    assert!(matches!(plan, ProfileRoutePlan::NamedProxy(ref n) if n.name() == "Node"));
}

#[test]
fn logical_and_or_not_three_valued() {
    let c = cfg(
        &[
            "AND,((DOMAIN-SUFFIX,example.test),(DST-PORT,443)),DIRECT",
            "AND,((OR,((DOMAIN,a.test),(NETWORK,udp))),(NOT,((DST-PORT,53/853)))),Node",
            "OR,((DOMAIN,true.test),(NETWORK,udp)),REJECT",
            "MATCH,DIRECT",
        ],
        NODE,
    );
    hit(&c, &ctx("api.example.test", 443), 1, "DIRECT");
    hit(&c, &ctx("api.example.test", 80), 4, "DIRECT");
    hit(&c, &ctx("other.test", 443), 4, "DIRECT");
    hit(&c, &ctx("a.test", 443), 2, "Node");
    let udp = ctx("b.test", 5353).with_network(Network::Udp);
    hit(&c, &udp, 2, "Node");
    hit(&c, &ctx("a.test", 53), 4, "DIRECT");
    hit(&c, &ctx("b.test", 443), 4, "DIRECT");
    let tcp853 = ctx("b.test", 853).with_network(Network::Tcp);
    hit(&c, &tcp853, 4, "DIRECT");
    let udp853 = ctx("b.test", 853).with_network(Network::Udp);
    hit(&c, &udp853, 3, "REJECT");
    // OR with an Unknown second child is Unknown when the known child is false.
    hit(&c, &ctx("true.test", 80), 3, "REJECT");
    let true_udp = ctx("true.test", 80).with_network(Network::Udp);
    // With UDP supplied, OR is true and the NOT child is true: rule 2 matches.
    hit(&c, &true_udp, 2, "Node");
    // Unknown child in an AND with a true child stays Unknown.
    let and_unknown = cfg(
        &["AND,((DOMAIN,a.test),(NETWORK,tcp)),DIRECT", "MATCH,REJECT"],
        "",
    );
    hit(&and_unknown, &ctx("a.test", 80), 2, "REJECT");
    hit(
        &and_unknown,
        &ctx("a.test", 80).with_network(Network::Tcp),
        1,
        "DIRECT",
    );
    hit(
        &and_unknown,
        &ctx("b.test", 80).with_network(Network::Tcp),
        2,
        "REJECT",
    );
    // NOT Unknown stays Unknown (never guessed true); AND false dominates Unknown.
    let not_unknown = cfg(&["NOT,((NETWORK,tcp)),DIRECT", "MATCH,REJECT"], "");
    hit(&not_unknown, &ctx("x.test", 80), 2, "REJECT");
    hit(
        &not_unknown,
        &ctx("x.test", 80).with_network(Network::Udp),
        1,
        "DIRECT",
    );
    hit(
        &not_unknown,
        &ctx("x.test", 80).with_network(Network::Tcp),
        2,
        "REJECT",
    );
    let and_false = cfg(
        &[
            "NOT,((AND,((DOMAIN,a.test),(NETWORK,tcp)))),DIRECT",
            "MATCH,REJECT",
        ],
        "",
    );
    // False dominates Unknown inside AND, so NOT yields True (rule 1).
    hit(&and_false, &ctx("b.test", 80), 1, "DIRECT");
    hit(
        &and_false,
        &ctx("b.test", 80).with_network(Network::Tcp),
        1,
        "DIRECT",
    );
    hit(
        &and_false,
        &ctx("a.test", 80).with_network(Network::Tcp),
        2,
        "REJECT",
    );
    let or_unknown = cfg(
        &["OR,((DOMAIN,a.test),(NETWORK,tcp)),DIRECT", "MATCH,REJECT"],
        "",
    );
    hit(&or_unknown, &ctx("a.test", 80), 1, "DIRECT");
    hit(&or_unknown, &ctx("b.test", 80), 2, "REJECT");
    hit(
        &or_unknown,
        &ctx("b.test", 80).with_network(Network::Tcp),
        1,
        "DIRECT",
    );
}

#[test]
fn reject_drop_and_legacy_decision_mapping() {
    let c = cfg(
        &[
            "DOMAIN,drop.test,reject-drop",
            "DOMAIN,pass.test,PASS",
            "DOMAIN,node.test,Node",
            "MATCH,DIRECT",
        ],
        NODE,
    );
    let d = hit(&c, &ctx("drop.test", 443), 1, "REJECT-DROP");
    assert_eq!(d.action, ProfileAction::RejectDrop);
    assert_eq!(
        c.route_context_plan(&ctx("drop.test", 443), &GroupInput::new())
            .unwrap(),
        ProfileRoutePlan::RejectDrop
    );
    let legacy = c.decide("drop.test", 443).unwrap();
    assert_eq!(legacy.action, Action::Reject);
    let legacy_node = c.decide("node.test", 443).unwrap();
    assert_eq!(legacy_node.action, Action::NamedProxy);
    assert_eq!(legacy_node.target, "Node");
    let legacy_direct = c.decide("pass.test", 80).unwrap();
    assert_eq!(legacy_direct.action, Action::Direct);
    let d2 = cfg(&["MATCH,REJECT-DROP"], "")
        .decide_context(&ctx("anything.test", 1))
        .unwrap();
    assert_eq!(d2.action, ProfileAction::RejectDrop);
}

#[test]
fn plans_are_checked_against_fresh_evaluation() {
    let c = cfg(&["DOMAIN,node.test,Node", "MATCH,DIRECT"], NODE);
    let context = ctx("node.test", 443);
    let decision = c.decide_context(&context).unwrap();
    assert_eq!(decision.rule_index, 1);
    assert_eq!(decision.rule, c.profile_rules()[0].text());
    let plan = c
        .resolve_context_plan(&context, &decision, &GroupInput::new())
        .unwrap();
    assert!(
        matches!(plan, ProfileRoutePlan::NamedProxy(ref n) if n.name() == "Node" && n.is_executable())
    );
    let mut bad = decision.clone();
    bad.target = "DIRECT".into();
    assert_eq!(
        c.resolve_context_plan(&context, &bad, &GroupInput::new())
            .unwrap_err()
            .code,
        "INVALID_DECISION"
    );
    let other = ctx("other.test", 443);
    assert_eq!(
        c.resolve_context_plan(&other, &decision, &GroupInput::new())
            .unwrap_err()
            .code,
        "INVALID_DECISION"
    );
    let other_decision = c.decide_context(&other).unwrap();
    assert_eq!(
        c.route_context_plan(&other, &GroupInput::new()).unwrap(),
        ProfileRoutePlan::Direct
    );
    let mut bad_port = decision.clone();
    bad_port.port = 444;
    assert_eq!(
        c.resolve_context_plan(&context, &bad_port, &GroupInput::new())
            .unwrap_err()
            .code,
        "INVALID_DECISION"
    );
    let _ = c
        .resolve_context_plan(&other, &other_decision, &GroupInput::new())
        .unwrap();
}

#[test]
fn context_validation_bounds_and_normalization() {
    let c = cfg(&["MATCH,DIRECT"], "");
    let d = c.decide_context(&ctx("  Example.COM. ", 443)).unwrap();
    assert_eq!(
        (d.host.as_str(), d.port, d.action),
        ("example.com", 443, ProfileAction::Direct)
    );
    let d = c.decide_context(&ctx("[2001:db8::1]", 443)).unwrap();
    assert_eq!(d.host, "2001:db8::1");
    let long_host = "a".repeat(254);
    for host in [
        "",
        "   ",
        "bad host",
        "a..b",
        "[::1",
        "::1]",
        "bad!",
        long_host.as_str(),
    ] {
        assert_eq!(
            c.decide_context(&ctx(host, 443)).unwrap_err().code,
            "INVALID_HOST",
            "host {:?}",
            host
        );
    }
    assert_eq!(
        c.decide_context(&ctx("ok.test", 0)).unwrap_err().code,
        "INVALID_PORT"
    );
    let bad = [
        ctx("ok.test", 80).with_source_port(0),
        ctx("ok.test", 80).with_inbound(""),
        ctx("ok.test", 80).with_inbound("bad token"),
        ctx("ok.test", 80).with_inbound("http/"),
        ctx("ok.test", 80).with_inbound("http\n"),
        ctx("ok.test", 80).with_username(""),
        ctx("ok.test", 80).with_username("user\u{7}"),
        ctx("ok.test", 80).with_username("u".repeat(257)),
        ctx("ok.test", 80).with_process_name(""),
        ctx("ok.test", 80).with_process_path(""),
        ctx("ok.test", 80).with_process_path("p".repeat(1025)),
        ctx("ok.test", 80).with_resolved_ips(vec![IpAddr::V6(Ipv6Addr::LOCALHOST); 65]),
    ];
    for context in bad {
        assert_eq!(
            c.decide_context(&context).unwrap_err().code,
            "INVALID_CONTEXT",
            "context {:?}",
            context
        );
    }
    let ok = ctx("ok.test", 80)
        .with_inbound("http/socks5")
        .with_username("alice")
        .with_process_path("C:\\x")
        .with_source_port(65535);
    c.decide_context(&ok).unwrap();
}

#[test]
fn regex_is_bounded_and_rejects_unsafe_syntax_without_echoing_pattern() {
    let linear = cfg(&["DOMAIN-REGEX,^(a+)+$,DIRECT", "MATCH,REJECT"], "");
    let negative = format!("{}.test", "a".repeat(240));
    let d = linear.decide_context(&ctx(&negative, 80)).unwrap();
    assert_eq!((d.rule_index, d.target.as_str()), (2, "REJECT"));
    let positive = "a".repeat(250);
    let d = linear.decide_context(&ctx(&positive, 80)).unwrap();
    assert_eq!((d.rule_index, d.action), (1, ProfileAction::Direct));
    let feature = cfg(
        &[
            "DOMAIN-REGEX,^(api|cdn)-[a-z0-9]{1,3}\\.(example|test)$,DIRECT",
            "DOMAIN-REGEX,(?i)^mix[0-9]?\\.mixed$,DIRECT",
            "MATCH,REJECT",
        ],
        "",
    );
    hit(&feature, &ctx("cn-123.test", 80), 3, "REJECT");
    hit(&feature, &ctx("api-ab.example", 80), 1, "DIRECT");
    hit(&feature, &ctx("api-abcd.example", 80), 3, "REJECT");
    hit(&feature, &ctx("mix1.mixed", 80), 2, "DIRECT");
    hit(&feature, &ctx("mix.mixed", 80), 2, "DIRECT");
    hit(&feature, &ctx("mix12.mixed", 80), 3, "REJECT");
    let patterns = [
        "(secret)\\1".to_string(),
        "(?=secret)a".to_string(),
        "(?<=secret)a".to_string(),
        "a++".to_string(),
        "a{1000}".to_string(),
        "a{9999999999}".to_string(),
        "(secret".to_string(),
        "[secret".to_string(),
        "[z-a]".to_string(),
        "\\xZZ".to_string(),
        "\\p{L}".to_string(),
        "".to_string(),
        format!("secret{}", "a".repeat(260)),
        "secret\n".to_string(),
    ];
    for pattern in patterns {
        let e = parse_rules(
            &[&format!("DOMAIN-REGEX,{},DIRECT", pattern), "MATCH,REJECT"],
            "",
        )
        .unwrap_err();
        // An unclosed group or class makes the surrounding field split
        // ambiguous (INVALID_RULE); balanced but unsafe syntax is INVALID_REGEX.
        assert!(
            matches!(e.code.as_str(), "INVALID_REGEX" | "INVALID_RULE"),
            "pattern {:?} -> {:?}",
            pattern,
            e
        );
        assert!(!e.message.contains("secret"));
        assert!(pattern.is_empty() || !e.message.contains(&pattern));
    }
    let long_wildcard = "*".repeat(254);
    let wildcard_errors = ["", "bad wildcard", "a[/]b", long_wildcard.as_str()];
    // Multi-star and multi-question patterns are safe and valid; only invalid chars/length fail.
    for pattern in wildcard_errors {
        let e = parse_rules(
            &[
                &format!("DOMAIN-WILDCARD,{},DIRECT", pattern),
                "MATCH,REJECT",
            ],
            "",
        )
        .unwrap_err();
        assert_eq!(e.code, "INVALID_RULE", "pattern {:?}", pattern);
    }
}

fn nested_and_rule(levels: usize) -> String {
    let mut inner = "(DOMAIN,a.test)".to_string();
    for _ in 1..levels {
        inner = format!("(AND,({},(DST-PORT,443)))", inner);
    }
    format!("AND,({},(DST-PORT,443)),DIRECT", inner)
}

#[test]
fn logical_depth_node_and_children_limits() {
    let max_depth = nested_and_rule(MAX_LOGICAL_DEPTH);
    let rules = [max_depth.as_str(), "MATCH,REJECT"];
    let c = cfg(&rules, "");
    let ok = ctx("a.test", 443);
    hit(&c, &ok, 1, "DIRECT");
    assert_eq!(c.decide_context(&ctx("a.test", 80)).unwrap().rule_index, 2);
    let raw = nested_and_rule(MAX_LOGICAL_DEPTH + 1);
    let e = parse_rules(&[&raw, "MATCH,REJECT"], "").unwrap_err();
    assert_eq!(e.code, "INVALID_RULE");
    let too_many_children = format!(
        "AND,({}),DIRECT",
        vec!["(DOMAIN,a.test)"; MAX_LOGICAL_CHILDREN + 1].join(",")
    );
    assert_eq!(
        parse_rules(&[&too_many_children, "MATCH,REJECT"], "")
            .unwrap_err()
            .code,
        "INVALID_RULE"
    );
    let one_child = "AND,((DOMAIN,a.test)),DIRECT";
    assert_eq!(
        parse_rules(&[one_child, "MATCH,REJECT"], "")
            .unwrap_err()
            .code,
        "INVALID_RULE"
    );
    let zero_not = "NOT,((DOMAIN,a.test),(DOMAIN,b.test)),DIRECT";
    assert_eq!(
        parse_rules(&[zero_not, "MATCH,REJECT"], "")
            .unwrap_err()
            .code,
        "INVALID_RULE"
    );
    // 16 nested AND groups of 16 leaves each: 1 + 16 + 256 nodes, over the 128 node bound.
    let mut groups = Vec::new();
    for _ in 0..16 {
        let leaves = vec!["(DOMAIN,a.test)"; 16].join(",");
        groups.push(format!("(AND,({}))", leaves));
    }
    let too_many_nodes = format!("AND,({}),DIRECT", groups.join(","));
    assert_eq!(
        parse_rules(&[&too_many_nodes, "MATCH,REJECT"], "")
            .unwrap_err()
            .code,
        "INVALID_RULE"
    );
    // Within bounds: 1 + 16 + 96 = 113 nodes with 16-root children and 6 children each.
    let mut groups = Vec::new();
    for _ in 0..16 {
        let leaves = vec!["(DST-PORT,443)"; 6].join(",");
        groups.push(format!("(AND,({}))", leaves));
    }
    let ok_nodes = format!("AND,({}),DIRECT", groups.join(","));
    let c = cfg(&[&ok_nodes, "MATCH,REJECT"], "");
    hit(&c, &ctx("a.test", 443), 1, "DIRECT");
    hit(&c, &ctx("a.test", 444), 2, "REJECT");
}

#[test]
fn rule_count_length_and_malformed_syntax_errors() {
    let mut many = vec!["DOMAIN,a.test,DIRECT".to_string(); MAX_PROFILE_RULES - 1];
    many.push("MATCH,DIRECT".to_string());
    let refs: Vec<&str> = many.iter().map(String::as_str).collect();
    let c = cfg(&refs, "");
    assert_eq!(c.profile_rules().len(), MAX_PROFILE_RULES);
    hit(&c, &ctx("a.test", 80), 1, "DIRECT");
    let mut too_many = many.clone();
    too_many.insert(0, "DOMAIN,b.test,DIRECT".to_string());
    let refs: Vec<&str> = too_many.iter().map(String::as_str).collect();
    assert_eq!(parse_rules(&refs, "").unwrap_err().code, "TOO_MANY_RULES");
    let long = format!("DOMAIN,{},DIRECT", "a".repeat(MAX_RULE_LEN));
    assert_eq!(
        parse_rules(&[long.as_str(), "MATCH,DIRECT"], "")
            .unwrap_err()
            .code,
        "INVALID_RULE"
    );
    assert_eq!(
        parse_rules(
            &["DOMAIN,a.test,DIRECT\nDOMAIN,b.test,DIRECT", "MATCH,DIRECT"],
            ""
        )
        .unwrap_err()
        .code,
        "INVALID_RULE"
    );
    assert_eq!(parse_rules(&[], "").unwrap_err().code, "MISSING_MATCH");
    assert_eq!(
        parse_rules(&["DOMAIN,a.test,DIRECT"], "").unwrap_err().code,
        "MISSING_MATCH"
    );
    assert_eq!(
        parse_rules(&["MATCH,DIRECT", "DOMAIN,a.test,DIRECT"], "")
            .unwrap_err()
            .code,
        "INVALID_RULE"
    );
    assert_eq!(
        parse_rules(&["DOMAIN,a.test,DIRECT", "MATCH,PASS"], "")
            .unwrap_err()
            .code,
        "INVALID_RULE"
    );
    assert_eq!(
        parse_rules(&["DOMAIN,a.test,DIRECT", "MATCH,Missing"], "")
            .unwrap_err()
            .code,
        "UNKNOWN_TARGET"
    );
    assert_eq!(
        parse_rules(&["BOGUS,a.test,DIRECT", "MATCH,DIRECT"], "")
            .unwrap_err()
            .code,
        "UNSUPPORTED_RULE"
    );
    assert_eq!(
        parse_rules(&["DOMAIN,a.test,DIRECT,extra", "MATCH,DIRECT"], "")
            .unwrap_err()
            .code,
        "INVALID_RULE"
    );
    assert_eq!(
        parse_rules(&["IP-CIDR,10.0.0.0/8,DIRECT,resolve", "MATCH,DIRECT"], "")
            .unwrap_err()
            .code,
        "UNSUPPORTED_RULE_OPTION"
    );
    assert_eq!(
        parse_rules(
            &["SRC-IP-CIDR,10.0.0.0/8,DIRECT,no-resolve", "MATCH,DIRECT"],
            ""
        )
        .unwrap_err()
        .code,
        "UNSUPPORTED_RULE_OPTION"
    );
    assert_eq!(
        parse_rules(&["IP-CIDR,2001:db8::/32,DIRECT", "MATCH,DIRECT"], "")
            .unwrap_err()
            .code,
        "INVALID_RULE"
    );
    assert_eq!(
        parse_rules(&["IP-CIDR6,10.0.0.0/8,DIRECT", "MATCH,DIRECT"], "")
            .unwrap_err()
            .code,
        "INVALID_RULE"
    );
    assert_eq!(
        parse_rules(&["IP-CIDR,10.0.0.0/33,DIRECT", "MATCH,DIRECT"], "")
            .unwrap_err()
            .code,
        "INVALID_RULE"
    );
    let malformed = [
        "DOMAIN",
        "DOMAIN,,DIRECT",
        "DOMAIN,bad domain,DIRECT",
        "DST-PORT,0,DIRECT",
        "DST-PORT,65536,DIRECT",
        "DST-PORT,8080-8000,DIRECT",
        "DST-PORT,1-2-3,DIRECT",
        "DST-PORT,,DIRECT",
        "DST-PORT,1/2/3/4/5/6/7/8/9/10/11/12/13/14/15/16/17/18/19/20/21/22/23/24/25/26/27/28/29/30/31/32/33,DIRECT",
        "SRC-PORT,abc,DIRECT",
        "NETWORK,icmp,DIRECT",
        "NETWORK,tcp/udp,DIRECT",
        "IN-TYPE,bad type,DIRECT",
        "IN-TYPE,,DIRECT",
        "UID,-1,DIRECT",
        "UID,4294967296,DIRECT",
        "UID,+1,DIRECT",
        "IN-USER,,DIRECT",
        "IN-USER,a\nb,DIRECT",
        "PROCESS-NAME,,DIRECT",
        "PROCESS-PATH,,DIRECT",
        "AND,((DOMAIN,a.test),(MATCH)),DIRECT",
        "AND,((DOMAIN,a.test),(DOMAIN,b.test),DIRECT",
        "AND,(DOMAIN,a.test),DIRECT",
        "AND,((DOMAIN,a.test)),DIRECT",
        "AND,((DOMAIN,a.test),(DOMAIN,b.test))",
        "NOT,((DOMAIN,a.test),(DOMAIN,b.test)),DIRECT",
        "OR,(),DIRECT",
    ];
    for rule in malformed {
        let e = parse_rules(&[rule, "MATCH,REJECT"], "").unwrap_err();
        assert_eq!(e.code, "INVALID_RULE", "rule {:?} -> {:?}", rule, e);
        assert_eq!(e.rule_index, Some(1), "rule {:?}", rule);
        assert!(!e.message.is_empty());
    }
    // Comma inside a regex class or quantifier is not a rule field separator.
    let c = cfg(&["DOMAIN-REGEX,^foo{1,3}[a,b]$,DIRECT", "MATCH,REJECT"], "");
    hit(&c, &ctx("foob", 80), 1, "DIRECT");
    hit(&c, &ctx("foc.test", 80), 2, "REJECT");
    assert_eq!(c.profile_rules()[0].kind(), "DOMAIN-REGEX");
}

#[test]
fn full_top_level_profile_errors_are_strict() {
    for (yaml, code) in [
        ("yone-profile: full-v2\nmode: direct\nrules:\n  - MATCH,DIRECT\n", "UNSUPPORTED_MODE"),
        ("yone-profile: full-v2\nmode: rule\n", "MISSING_MATCH"),
        ("yone-profile: full-v2\nmode: rule\nunknown-section: 1\nrules:\n  - MATCH,DIRECT\n", "UNKNOWN_TOP_LEVEL_SECTION"),
        ("yone-profile: full-v2\nmode: rule\nallow-lan: true\nrules:\n  - MATCH,DIRECT\n", "UNSUPPORTED_FIELD"),
        ("yone-profile: full-v2\nmode: rule\ns5-outbound: named-tcp-v1\nrules:\n  - MATCH,DIRECT\n", "UNSUPPORTED_PROFILE_FIELD"),
        ("yone-profile: full-v2\nmode: rule\nbogus: true\nrules:\n  - MATCH,DIRECT\n", "UNKNOWN_TOP_LEVEL_SECTION"),
    ] {
        let e = parse_config(yaml).unwrap_err();
        assert_eq!(e.code, code, "yaml {}", yaml);
    }
    let c = parse_config("yone-profile: full-v2\nmode: rule\nrules:\n  - MATCH,DIRECT\n").unwrap();
    assert_eq!(c.profile().unwrap().log_level(), "info");
    assert_eq!(c.profile().unwrap().mixed_port(), 7890);
    assert!(!c.profile().unwrap().ipv6());
}
