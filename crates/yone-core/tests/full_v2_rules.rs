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
fn http_method_condition_uses_only_known_exact_methods_and_fails_closed_when_absent() {
    let all = [
        (HttpMethod::Connect, "CONNECT"),
        (HttpMethod::Get, "GET"),
        (HttpMethod::Head, "HEAD"),
        (HttpMethod::Post, "POST"),
        (HttpMethod::Put, "PUT"),
        (HttpMethod::Patch, "PATCH"),
        (HttpMethod::Delete, "DELETE"),
        (HttpMethod::Options, "OPTIONS"),
    ];
    for (method, wire) in all {
        assert_eq!(method.as_str(), wire);
        assert_eq!(HttpMethod::parse(wire), Some(method));
    }
    for invalid in [
        "",
        "get",
        "Post",
        "Put",
        "GET ",
        "patch",
        "PATCH ",
        "delete",
        "Delete",
        "DELETE ",
        "options",
        "Options",
        "OPTIONS ",
        "CONNECT/GET",
    ] {
        assert_eq!(HttpMethod::parse(invalid), None, "{invalid:?}");
    }
    let c = cfg(
        &[
            "HTTP-METHOD,CONNECT,DIRECT",
            "HTTP-METHOD,GET,REJECT",
            "HTTP-METHOD,HEAD,Node",
            "AND,((HTTP-METHOD,POST),(IN-USER,alice)),DIRECT",
            "HTTP-METHOD,POST,REJECT",
            "MATCH,Node",
        ],
        NODE,
    );
    let base = ctx("method.test", 80);
    // Every evaluated decision carries the terminal rule's matched fields.
    let connect = c
        .decide_context(&base.clone().with_http_method(HttpMethod::Connect))
        .unwrap();
    assert_eq!((connect.rule_index, connect.target.as_str()), (1, "DIRECT"));
    let get = c
        .decide_context(&base.clone().with_http_method(HttpMethod::Get))
        .unwrap();
    assert_eq!(get.rule, "HTTP-METHOD,GET,REJECT");
    hit(
        &c,
        &base.clone().with_http_method(HttpMethod::Get),
        2,
        "REJECT",
    );
    hit(
        &c,
        &base.clone().with_http_method(HttpMethod::Head),
        3,
        "Node",
    );
    hit(
        &c,
        &base
            .clone()
            .with_username("alice")
            .with_http_method(HttpMethod::Post),
        4,
        "DIRECT",
    );
    hit(
        &c,
        &base
            .clone()
            .with_username("bob")
            .with_http_method(HttpMethod::Post),
        5,
        "REJECT",
    );
    hit(
        &c,
        &base.clone().with_http_method(HttpMethod::Post),
        5,
        "REJECT",
    );
    // Anonymous/embedded and SOCKS5 contexts lack the fact entirely; they
    // reach only the terminal rule and never guess GET or any other method.
    hit(&c, &base, 6, "Node");
    hit(&c, &base.clone().with_inbound("socks5"), 6, "Node");
    let rules = ["HTTP-METHOD,POST,DIRECT", "MATCH,REJECT"];
    let c = cfg(&rules, "");
    let get = base.clone().with_http_method(HttpMethod::Get);
    let post = base.clone().with_http_method(HttpMethod::Post);
    hit(&c, &post, 1, "DIRECT");
    hit(&c, &get, 2, "REJECT");
    hit(&c, &base.clone().with_username("alice"), 2, "REJECT");
    let unknown = cfg(&["NOT,((HTTP-METHOD,POST)),DIRECT", "MATCH,REJECT"], "");
    hit(&unknown, &base, 2, "REJECT");
    hit(&unknown, &post, 2, "REJECT");
    hit(&unknown, &get, 1, "DIRECT");
    let and_unknown = cfg(
        &[
            "AND,((HTTP-METHOD,GET),(DOMAIN,method.test)),DIRECT",
            "MATCH,REJECT",
        ],
        "",
    );
    hit(&and_unknown, &base, 2, "REJECT");
    hit(&and_unknown, &get, 1, "DIRECT");
    // False dominates Unknown in AND; a known true OR branch still matches.
    let dominated = cfg(
        &[
            "NOT,((AND,((HTTP-METHOD,POST),(DOMAIN,method.test)))),DIRECT",
            "OR,((HTTP-METHOD,GET),(DOMAIN,method.test)),Node",
            "MATCH,REJECT",
        ],
        NODE,
    );
    // Unknown keeps NOT unknown and OR matches the true DOMAIN branch; GET makes
    // the AND false so NOT matches rule 1, while POST reaches the OR at rule 2.
    hit(&dominated, &base, 2, "Node");
    hit(&dominated, &get, 1, "DIRECT");
    hit(&dominated, &post, 2, "Node");
    let unmatched = cfg(
        &[
            "OR,((HTTP-METHOD,GET),(DOMAIN,other.test)),DIRECT",
            "MATCH,REJECT",
        ],
        "",
    );
    hit(&unmatched, &base, 2, "REJECT");
    hit(&unmatched, &get, 1, "DIRECT");
}

#[test]
fn put_and_patch_are_distinct_exact_http_method_facts() {
    let c = cfg(
        &[
            "AND,((HTTP-METHOD,PUT),(IN-USER,alice)),DIRECT",
            "HTTP-METHOD,PATCH,Node",
            "HTTP-METHOD,PUT,REJECT",
            "MATCH,REJECT",
        ],
        NODE,
    );
    let base = ctx("write.test", 80);
    let alice = base.clone().with_username("alice");
    hit(
        &c,
        &alice.clone().with_http_method(HttpMethod::Put),
        1,
        "DIRECT",
    );
    hit(
        &c,
        &base.clone().with_http_method(HttpMethod::Put),
        3,
        "REJECT",
    );
    hit(
        &c,
        &alice.clone().with_http_method(HttpMethod::Put),
        1,
        "DIRECT",
    );
    for user in [&base, &alice] {
        let patched = c
            .decide_context(&user.clone().with_http_method(HttpMethod::Patch))
            .unwrap();
        assert_eq!(patched.rule, "HTTP-METHOD,PATCH,Node");
    }
    // POST remains a known method but matches none of these write rules.
    hit(
        &c,
        &alice.clone().with_http_method(HttpMethod::Post),
        4,
        "REJECT",
    );
    // An absent HTTP fact is Unknown, never coerced into PUT or PATCH.
    hit(&c, &base, 4, "REJECT");
    hit(&c, &alice, 4, "REJECT");
}

#[test]
fn delete_is_a_distinct_exact_http_method_fact_and_fails_closed_without_it() {
    let c = cfg(
        &[
            "HTTP-METHOD,DELETE,Node",
            "HTTP-METHOD,PUT,REJECT",
            "HTTP-METHOD,PATCH,REJECT",
            "HTTP-METHOD,POST,REJECT",
            "HTTP-METHOD,GET,REJECT",
            "HTTP-METHOD,HEAD,REJECT",
            "HTTP-METHOD,CONNECT,REJECT",
            "MATCH,REJECT",
        ],
        NODE,
    );
    let base = ctx("delete.test", 80);
    let delete = base.clone().with_http_method(HttpMethod::Delete);
    let decision = c.decide_context(&delete).unwrap();
    assert_eq!((decision.rule_index, decision.target.as_str()), (1, "Node"));
    hit(&c, &delete.clone().with_username("alice"), 1, "Node");
    for (method, rule) in [
        (HttpMethod::Put, 2),
        (HttpMethod::Patch, 3),
        (HttpMethod::Post, 4),
        (HttpMethod::Get, 5),
        (HttpMethod::Head, 6),
        (HttpMethod::Connect, 7),
        (HttpMethod::Options, 8),
    ] {
        hit(&c, &base.clone().with_http_method(method), rule, "REJECT");
    }
    // No HTTP fact, including a SOCKS5 context, is Unknown and reaches MATCH.
    hit(&c, &base, 8, "REJECT");
    hit(&c, &base.clone().with_inbound("socks5"), 8, "REJECT");

    // Negating an absent DELETE fact stays Unknown rather than becoming true.
    let denied = cfg(&["NOT,((HTTP-METHOD,DELETE)),DIRECT", "MATCH,REJECT"], "");
    hit(&denied, &delete, 2, "REJECT");
    hit(&denied, &base, 2, "REJECT");
    hit(&denied, &base.clone().with_inbound("socks5"), 2, "REJECT");
    for method in [
        HttpMethod::Get,
        HttpMethod::Put,
        HttpMethod::Patch,
        HttpMethod::Options,
    ] {
        hit(&denied, &base.clone().with_http_method(method), 1, "DIRECT");
    }
}

#[test]
fn options_is_a_distinct_exact_http_method_fact_only_when_present() {
    let c = cfg(
        &[
            "HTTP-METHOD,OPTIONS,DIRECT",
            "HTTP-METHOD,DELETE,Node",
            "HTTP-METHOD,GET,REJECT",
            "MATCH,REJECT",
        ],
        NODE,
    );
    let base = ctx("options.test", 8080);
    let options = base.clone().with_http_method(HttpMethod::Options);
    let decision = c.decide_context(&options).unwrap();
    assert_eq!(
        (decision.rule_index, decision.target.as_str()),
        (1, "DIRECT")
    );
    for method in [
        HttpMethod::Connect,
        HttpMethod::Get,
        HttpMethod::Head,
        HttpMethod::Post,
        HttpMethod::Put,
        HttpMethod::Patch,
        HttpMethod::Delete,
    ] {
        let expected = if method == HttpMethod::Delete {
            2
        } else if method == HttpMethod::Get {
            3
        } else {
            4
        };
        hit(
            &c,
            &base.clone().with_http_method(method),
            expected,
            if method == HttpMethod::Delete {
                "Node"
            } else {
                "REJECT"
            },
        );
    }
    for absent in [
        base.clone(),
        base.clone().with_inbound("socks5"),
        base.clone().with_inbound("http"),
    ] {
        hit(&c, &absent, 4, "REJECT");
    }
    // Naming OPTIONS in a negated rule does not invent the fact for an
    // embedded, SOCKS5 or otherwise method-unknown decision.
    let denied = cfg(&["NOT,((HTTP-METHOD,OPTIONS)),Node", "MATCH,DIRECT"], NODE);
    hit(&denied, &options, 2, "DIRECT");
    hit(
        &denied,
        &base.clone().with_http_method(HttpMethod::Get),
        1,
        "Node",
    );
    hit(&denied, &base, 2, "DIRECT");
}

#[test]
fn malformed_http_method_rules_are_rejected_without_echo() {
    let sentinel = "pAtCh-sentinel-never-echo";
    for value in [
        "get",
        "Get",
        "PA TCH",
        "Delete",
        "options",
        "Options",
        "TRACE",
        "GE T",
        "GET POST",
        "CONNECT/GET",
        sentinel,
    ] {
        let rule = format!("HTTP-METHOD,{value},DIRECT");
        let error = parse_rules(&[rule.as_str()], "").unwrap_err();
        assert_eq!(error.code, "INVALID_RULE", "{value:?}");
        assert_eq!(
            error.message,
            "HTTP-METHOD value must be exactly CONNECT, GET, HEAD, POST, PUT, PATCH, DELETE or OPTIONS"
        );
    }
    let error = parse_rules(&["HTTP-METHOD,POST,GET,DIRECT"], "").unwrap_err();
    assert_eq!(error.code, "INVALID_RULE");
    let error = parse_rules(&["HTTP-METHOD,DIRECT"], "").unwrap_err();
    assert_eq!(error.code, "INVALID_RULE");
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
        ctx("ok.test", 80).with_in_port(0),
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
        .with_source_port(65535)
        .with_in_port(65535)
        .with_in_ip("0.0.0.0".parse().unwrap());
    c.decide_context(&ok).unwrap();
    let zero = c
        .decide_context(&ctx("ok.test", 80).with_in_port(0))
        .unwrap_err();
    assert_eq!(zero.code, "INVALID_CONTEXT");
    assert_eq!(zero.message, "in_port must be between 1 and 65535");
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
        let leaves = ["(DST-PORT,443)"; 6].join(",");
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
        "IN-PORT,abc,DIRECT",
        "IN-PORT,0,DIRECT",
        "IN-PORT,65536,DIRECT",
        "IN-PORT,8080-8000,DIRECT",
        "IN-PORT,1-2-3,DIRECT",
        "IN-PORT,,DIRECT",
        "IN-PORT,1/2/3/4/5/6/7/8/9/10/11/12/13/14/15/16/17/18/19/20/21/22/23/24/25/26/27/28/29/30/31/32/33,DIRECT",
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
fn in_port_matches_only_the_local_listener_fact_and_keeps_axes_separate() {
    let c = cfg(
        &[
            "IN-PORT,8443,DIRECT",
            "IN-PORT,8000-8010/9000,Node",
            "IN-PORT,443,REJECT",
            "IN-PORT,65535,Node",
            "IN-PORT,1,DIRECT",
            "MATCH,REJECT",
        ],
        NODE,
    );
    assert_eq!(c.profile_rules()[0].kind(), "IN-PORT");
    // Without an explicit local-port fact, destination and source ports that
    // happen to equal rule values are never substituted for IN-PORT.
    let unknown = ctx("example.test", 8443).with_source_port(8443);
    assert_eq!(unknown.in_port, None);
    hit(&c, &unknown, 6, "REJECT");
    let direct = ctx("example.test", 80)
        .with_source_port(443)
        .with_in_port(8443);
    assert_eq!(direct.in_port, Some(8443));
    hit(&c, &direct, 1, "DIRECT");
    // Destination and source ports still equal rule values, but the supplied
    // local port is outside the set: neither axis leaks into IN-PORT.
    let other_local = ctx("example.test", 8443)
        .with_source_port(8443)
        .with_in_port(80);
    hit(&c, &other_local, 6, "REJECT");
    let local_443 = ctx("example.test", 8443)
        .with_source_port(8443)
        .with_in_port(443);
    hit(&c, &local_443, 3, "REJECT");
    let dest_443 = ctx("example.test", 443)
        .with_source_port(443)
        .with_in_port(8443);
    hit(&c, &dest_443, 1, "DIRECT");
    for port in [8000, 8010, 9000] {
        hit(&c, &ctx("example.test", 80).with_in_port(port), 2, "Node");
    }
    for port in [2, 442, 444, 7999, 8011, 8080, 8999, 9001, 65534] {
        hit(&c, &ctx("example.test", 80).with_in_port(port), 6, "REJECT");
    }
    hit(&c, &ctx("example.test", 80).with_in_port(1), 5, "DIRECT");
    hit(&c, &ctx("example.test", 80).with_in_port(65535), 4, "Node");
    for rule in [
        "IN-PORT,abc,DIRECT",
        "IN-PORT,0,DIRECT",
        "IN-PORT,65536,DIRECT",
        "IN-PORT,8080-8000,DIRECT",
        "IN-PORT,1-2-3,DIRECT",
        "IN-PORT,1/2/3/4/5/6/7/8/9/10/11/12/13/14/15/16/17/18/19/20/21/22/23/24/25/26/27/28/29/30/31/32/33,DIRECT",
    ] {
        let e = parse_rules(&[rule, "MATCH,REJECT"], "").unwrap_err();
        assert_eq!(e.code, "INVALID_RULE", "rule {rule:?}");
        assert_eq!(e.rule_index, Some(1), "rule {rule:?}");
        assert_eq!(
            e.message,
            "IN-PORT value must be port numbers or ascending ranges separated by /",
            "rule {rule:?}"
        );
    }
}

#[test]
fn in_port_participates_in_three_valued_logical_rules() {
    let either = cfg(
        &[
            "OR,((IN-PORT,8443),(DOMAIN,short.test)),DIRECT",
            "MATCH,REJECT",
        ],
        NODE,
    );
    let missing_short = ctx("short.test", 80);
    hit(&either, &missing_short, 1, "DIRECT");
    let missing_other = ctx("other.test", 80);
    hit(&either, &missing_other, 2, "REJECT");
    let known_short = ctx("short.test", 80).with_in_port(9000);
    hit(&either, &known_short, 1, "DIRECT");
    let known_other = ctx("other.test", 80).with_in_port(8443);
    hit(&either, &known_other, 1, "DIRECT");
    let nonmatching_other = ctx("other.test", 80).with_in_port(9000);
    hit(&either, &nonmatching_other, 2, "REJECT");

    let both = cfg(
        &[
            "AND,((IN-PORT,8443),(DOMAIN,gate.test)),Node",
            "MATCH,REJECT",
        ],
        NODE,
    );
    let missing_gate = ctx("gate.test", 80);
    hit(&both, &missing_gate, 2, "REJECT");
    let missing_other = ctx("other.test", 80);
    hit(&both, &missing_other, 2, "REJECT");
    let matched_gate = ctx("gate.test", 80).with_in_port(8443);
    hit(&both, &matched_gate, 1, "Node");
    let known_gate = ctx("gate.test", 80).with_in_port(9000);
    hit(&both, &known_gate, 2, "REJECT");
    let matched_other = ctx("other.test", 80).with_in_port(8443);
    hit(&both, &matched_other, 2, "REJECT");

    let negated = cfg(&["NOT,((IN-PORT,8443)),DIRECT", "MATCH,REJECT"], NODE);
    hit(&negated, &ctx("other.test", 80), 2, "REJECT");
    let negated_match = ctx("other.test", 80).with_in_port(8443);
    hit(&negated, &negated_match, 2, "REJECT");
    let negated_mismatch = ctx("other.test", 80).with_in_port(9000);
    hit(&negated, &negated_mismatch, 1, "DIRECT");
}

#[test]
fn in_ip_cidr_matches_only_the_local_listener_fact_and_keeps_axes_separate() {
    let c = cfg(
        &[
            "IN-IP-CIDR,127.0.0.0/8,DIRECT",
            "IN-IP-CIDR,10.20.0.0/16,Node",
            "IN-IP-CIDR6,2001:db8:1::/48,REJECT",
            "IN-IP-CIDR6,::1/128,Node",
            "IN-IP-CIDR,0.0.0.0/0,DIRECT",
            "MATCH,REJECT",
        ],
        NODE,
    );
    assert_eq!(c.profile_rules()[0].kind(), "IN-IP-CIDR");
    assert_eq!(c.profile_rules()[2].kind(), "IN-IP-CIDR6");
    assert!(!c.profile_rules()[0].no_resolve());
    let ip = |text: &str| text.parse::<IpAddr>().unwrap();
    // Without a local-address fact, source address, destination host and
    // local port values that happen to match the rules are never substituted.
    let unknown = ctx("127.0.0.1", 80)
        .with_source_ip(ip("127.0.0.1"))
        .with_in_port(8443)
        .with_inbound("http");
    assert_eq!(unknown.in_ip, None);
    hit(&c, &unknown, 6, "REJECT");
    let loopback = ctx("example.test", 80).with_in_ip(ip("127.0.0.1"));
    assert_eq!(loopback.in_ip, Some(ip("127.0.0.1")));
    hit(&c, &loopback, 1, "DIRECT");
    // Source address, destination port and local port do not change which
    // local-address rule applies.
    let sourced = ctx("example.test", 443)
        .with_source_ip(ip("127.0.0.1"))
        .with_source_port(443)
        .with_in_port(8443)
        .with_in_ip(ip("10.20.0.1"));
    hit(&c, &sourced, 2, "Node");
    for address in ["10.20.0.0", "10.20.255.255"] {
        hit(
            &c,
            &ctx("example.test", 80).with_in_ip(ip(address)),
            2,
            "Node",
        );
    }
    for address in [
        "10.19.255.255",
        "10.21.0.0",
        "192.0.2.1",
        "0.0.0.0",
        "255.255.255.255",
    ] {
        hit(
            &c,
            &ctx("example.test", 80).with_in_ip(ip(address)),
            5,
            "DIRECT",
        );
    }
    hit(
        &c,
        &ctx("example.test", 80).with_in_ip(ip("::1")),
        4,
        "Node",
    );
    for address in ["2001:db8:1::", "2001:db8:1:ffff:ffff:ffff:ffff:ffff"] {
        hit(
            &c,
            &ctx("example.test", 80).with_in_ip(ip(address)),
            3,
            "REJECT",
        );
    }
    // Other IPv6 values, including a mapped IPv4 loopback literal, match
    // neither the IPv6 rules nor the IPv4 catch-all.
    for address in ["2001:db8:2::1", "::ffff:127.0.0.1", "::"] {
        hit(
            &c,
            &ctx("example.test", 80).with_in_ip(ip(address)),
            6,
            "REJECT",
        );
    }
}

#[test]
fn in_ip_cidr_participates_in_three_valued_logical_rules() {
    let ip = |text: &str| text.parse::<IpAddr>().unwrap();
    let either = cfg(
        &[
            "OR,((IN-IP-CIDR,10.0.0.0/8),(DOMAIN,short.test)),DIRECT",
            "MATCH,REJECT",
        ],
        NODE,
    );
    hit(&either, &ctx("short.test", 80), 1, "DIRECT");
    hit(&either, &ctx("other.test", 80), 2, "REJECT");
    hit(
        &either,
        &ctx("short.test", 80).with_in_ip(ip("192.0.2.1")),
        1,
        "DIRECT",
    );
    hit(
        &either,
        &ctx("other.test", 80).with_in_ip(ip("10.1.2.3")),
        1,
        "DIRECT",
    );
    hit(
        &either,
        &ctx("other.test", 80).with_in_ip(ip("192.0.2.1")),
        2,
        "REJECT",
    );

    let both = cfg(
        &[
            "AND,((IN-IP-CIDR6,fd00::/8),(DOMAIN,gate.test)),Node",
            "MATCH,REJECT",
        ],
        NODE,
    );
    hit(&both, &ctx("gate.test", 80), 2, "REJECT");
    hit(&both, &ctx("other.test", 80), 2, "REJECT");
    hit(
        &both,
        &ctx("gate.test", 80).with_in_ip(ip("fd00::1")),
        1,
        "Node",
    );
    hit(
        &both,
        &ctx("gate.test", 80).with_in_ip(ip("2001:db8::1")),
        2,
        "REJECT",
    );
    hit(
        &both,
        &ctx("other.test", 80).with_in_ip(ip("fd00::1")),
        2,
        "REJECT",
    );

    let negated = cfg(
        &["NOT,((IN-IP-CIDR,192.168.0.0/16)),DIRECT", "MATCH,REJECT"],
        NODE,
    );
    hit(&negated, &ctx("other.test", 80), 2, "REJECT");
    hit(
        &negated,
        &ctx("other.test", 80).with_in_ip(ip("192.168.1.1")),
        2,
        "REJECT",
    );
    hit(
        &negated,
        &ctx("other.test", 80).with_in_ip(ip("192.169.1.1")),
        1,
        "DIRECT",
    );
}

#[test]
fn in_ip_cidr_rejects_malformed_values_families_and_no_resolve_options() {
    for (rule, message) in [
        (
            "IN-IP-CIDR,abc,DIRECT",
            "IN-IP-CIDR value must be an IPv4 CIDR",
        ),
        (
            "IN-IP-CIDR,10.0.0.0/33,DIRECT",
            "IN-IP-CIDR value must be an IPv4 CIDR",
        ),
        (
            "IN-IP-CIDR,10.0.0.0,DIRECT",
            "IN-IP-CIDR value must be an IPv4 CIDR",
        ),
        (
            "IN-IP-CIDR,2001:db8::/32,DIRECT",
            "IN-IP-CIDR value must be an IPv4 CIDR",
        ),
        (
            "IN-IP-CIDR6,abc,DIRECT",
            "IN-IP-CIDR6 value must be an IPv6 CIDR",
        ),
        (
            "IN-IP-CIDR6,fd00::/129,DIRECT",
            "IN-IP-CIDR6 value must be an IPv6 CIDR",
        ),
        (
            "IN-IP-CIDR6,fd00::,DIRECT",
            "IN-IP-CIDR6 value must be an IPv6 CIDR",
        ),
        (
            "IN-IP-CIDR6,10.0.0.0/8,DIRECT",
            "IN-IP-CIDR6 value must be an IPv6 CIDR",
        ),
    ] {
        let e = parse_rules(&[rule, "MATCH,REJECT"], "").unwrap_err();
        assert_eq!(e.code, "INVALID_RULE", "rule {rule:?}");
        assert_eq!(e.rule_index, Some(1), "rule {rule:?}");
        assert_eq!(e.message, message, "rule {rule:?}");
    }
    for rule in [
        "IN-IP-CIDR,10.0.0.0/8,DIRECT,no-resolve",
        "IN-IP-CIDR6,fd00::/8,DIRECT,no-resolve",
    ] {
        let e = parse_rules(&[rule, "MATCH,REJECT"], "").unwrap_err();
        assert_eq!(e.code, "UNSUPPORTED_RULE_OPTION", "rule {rule:?}");
        assert_eq!(e.rule_index, Some(1), "rule {rule:?}");
        assert_eq!(
            e.message, "no-resolve is only valid on destination IP rules",
            "rule {rule:?}"
        );
    }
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
