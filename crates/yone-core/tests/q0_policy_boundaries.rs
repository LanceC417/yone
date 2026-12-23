//! Q0 characterization tests for the v0.1 pure routing policy boundaries.
//!
//! These tests pin the current, observable contract. They do not propose IDNA
//! conversion, DNS resolution, or new keyword syntax; changing that contract
//! requires an accepted ADR and corresponding migration tests.

use yone_core::{parse_config, Action, Config, ConfigError};

fn config_with(rules: &[&str]) -> Result<Config, ConfigError> {
    let rendered: String = rules
        .iter()
        .map(|rule| format!("  - {}\n", serde_json::to_string(rule).unwrap()))
        .collect();
    parse_config(&format!("mode: rule\nrules:\n{rendered}"))
}

fn required(rules: &[&str]) -> Config {
    config_with(rules).unwrap_or_else(|err| panic!("boundary fixture did not parse: {err:?}"))
}

#[test]
fn keyword_strips_all_leading_dots_but_keeps_a_significant_trailing_dot() {
    let cfg = required(&[
        "DOMAIN-KEYWORD,...TrAcK.ExAmPle.,REJECT",
        "DOMAIN-SUFFIX,track.example,DIRECT",
        "MATCH,DIRECT",
    ]);
    let summary = cfg.summary();
    assert_eq!(summary.rules[0].kind, "DOMAIN-KEYWORD");
    assert_eq!(summary.rules[0].value.as_deref(), Some("track.example."));
    assert!(!summary.rules[0].no_resolve);

    // The trailing dot belongs to the keyword, while one root dot is removed
    // from the host before matching. A trailing-dot keyword therefore does not
    // match the apex itself or an unseparated prefix of a larger label.
    for (host, index) in [
        ("a.track.example.evil", 1),
        ("a.track.example", 2),
        ("a.TRACK.EXAMPLE.", 2),
        ("a-tracking.example", 3),
    ] {
        let decision = cfg.decide(host, 443).unwrap();
        assert_eq!(decision.rule_index, Some(index), "{host:?}");
    }
    let hit = cfg.decide("a.TRACK.EXAMPLE.EVIL.", 443).unwrap();
    assert_eq!(
        (hit.action, hit.rule_index, hit.host.as_str()),
        (Action::Reject, Some(1), "a.track.example.evil")
    );

    // Leading dots on the rule are optional syntax today, not a label anchor.
    // Consequently this keyword also matches an interior substring.
    let anchorless = required(&["DOMAIN-KEYWORD,.track,DIRECT", "MATCH,REJECT"]);
    assert_eq!(
        anchorless.summary().rules[0].value.as_deref(),
        Some("track")
    );
    assert_eq!(
        anchorless
            .decide("backtrack.example", 443)
            .unwrap()
            .rule_index,
        Some(1)
    );
}

#[test]
fn keyword_accepts_unmatchable_punctuation_and_non_ascii_spelling_as_written() {
    for keyword in [
        "*",
        "?",
        "/",
        "[]",
        "：",
        "广告",
        "bücher",
        "CAFÉ",
        "bad\u{00a0}value",
        "bad\u{2003}value",
    ] {
        let rule = format!("DOMAIN-KEYWORD,{keyword},REJECT");
        let cfg = config_with(&[&rule, "MATCH,DIRECT"])
            .unwrap_or_else(|err| panic!("current contract accepts keyword {keyword:?}: {err:?}"));
        let stored = cfg.summary().rules[0].value.clone();
        assert_eq!(
            stored.as_deref(),
            Some(keyword.to_ascii_lowercase().as_str()),
            "{keyword:?}"
        );
        for host in ["ordinary.example", "192.0.2.1", "[2001:db8::1]"] {
            let decision = cfg.decide(host, 443).unwrap();
            assert_eq!(
                (decision.action, decision.rule_index),
                (Action::Direct, Some(2)),
                "keyword {keyword:?} on {host:?}"
            );
        }
    }

    // A fullwidth colon is not width-folded to the ASCII colon in canonical
    // IPv6 spelling; the ASCII punctuation itself remains eligible to match.
    let ascii_colon = required(&["DOMAIN-KEYWORD,:,REJECT", "MATCH,DIRECT"]);
    let ipv6 = ascii_colon.decide("[2001:0DB8::1]", 443).unwrap();
    assert_eq!(
        (ipv6.action, ipv6.rule_index, ipv6.host.as_str()),
        (Action::Reject, Some(1), "2001:db8::1")
    );
    assert_eq!(
        ascii_colon.decide("192.0.2.1", 443).unwrap().rule_index,
        Some(2)
    );
}

#[test]
fn raw_unicode_hosts_are_rejected_and_a_labels_remain_opaque_ascii() {
    let cfg = required(&[
        "DOMAIN-KEYWORD,bücher,REJECT",
        "DOMAIN-KEYWORD,xn--bcher-kva,REJECT",
        "MATCH,DIRECT",
    ]);
    let summary = cfg.summary();
    assert_eq!(summary.rules[0].value.as_deref(), Some("bücher"));
    assert_eq!(summary.rules[1].value.as_deref(), Some("xn--bcher-kva"));

    // No NFC/NFKC case folding, width folding, UTF-8 label encoding, or IDNA
    // conversion is performed on the destination. These are invalid hosts even
    // though a Unicode keyword was syntactically accepted.
    for host in [
        "bücher.example",
        "café.example",
        "例え.example",
        "ｅxample.com",
        "example。com",
        "example\u{2003}com",
    ] {
        let err = cfg.decide(host, 443).expect_err(host);
        assert_eq!(err.code, "INVALID_HOST", "{host:?}: {err:?}");
    }

    // An ASCII A-label is treated as ordinary lower-cased ASCII spelling.
    // The punycode prefix is visible to keyword matching; it is not decoded.
    let label = cfg.decide("XN--BCHER-KVA.Example.", 443).unwrap();
    assert_eq!(
        (label.action, label.rule_index, label.host.as_str()),
        (Action::Reject, Some(2), "xn--bcher-kva.example")
    );
    assert_eq!(
        cfg.decide("xn--other.example", 443).unwrap().rule_index,
        Some(3)
    );
    // No A-label syntax (including a bare prefix) is validated as punycode.
    let opaque = cfg.decide("xn--.example", 443).unwrap();
    assert_eq!(
        (opaque.rule_index, opaque.host.as_str()),
        (Some(3), "xn--.example")
    );
    assert_eq!(
        cfg.decide("_dmarc.example", 443).unwrap().rule_index,
        Some(3)
    );

    // Direct mode short-circuits the rule set, not host normalization.
    let direct = parse_config("mode: direct\n").unwrap();
    assert_eq!(
        direct.decide("例え.example", 443).unwrap_err().code,
        "INVALID_HOST"
    );
    let ascii = direct.decide("XN--R8JZ45G.Example", 443).unwrap();
    assert_eq!(
        (ascii.action, ascii.host.as_str(), ascii.rule_index),
        (Action::Direct, "xn--r8jz45g.example", None)
    );
}

#[test]
fn ipv6_setting_is_validated_as_an_optional_flag_but_changes_no_routing_behavior() {
    let baseline = parse_config("mode: rule\nrules:\n  - MATCH,DIRECT\n").unwrap();
    let baseline_summary = baseline.summary();
    let summary_json = serde_json::to_value(&baseline_summary).unwrap();
    assert!(summary_json.get("ipv6").is_none());

    for spelling in ["true", "false", "TRUE", "FALSE", "null"] {
        let yaml = format!("mode: rule\nipv6: {spelling}\nrules:\n  - MATCH,DIRECT\n");
        let cfg = parse_config(&yaml).unwrap_or_else(|err| panic!("ipv6: {spelling}: {err:?}"));
        assert_eq!(cfg.summary(), baseline_summary, "ipv6: {spelling}");
        assert!(
            serde_json::to_value(cfg.summary())
                .unwrap()
                .get("ipv6")
                .is_none(),
            "ipv6: {spelling}"
        );
        // No ipv6: true/false token is retained as a Config getter or a new summary field.
        // Direct decisions remain identical for both address families.
        assert_eq!(
            cfg.decide("[2001:db8::1]", 443).unwrap().host,
            "2001:db8::1"
        );
        assert_eq!(cfg.decide("127.0.0.1", 443).unwrap().host, "127.0.0.1");
    }

    // The flag neither opts into IPv6-only/dual-stack behavior nor disables
    // already accepted IPv6 loopback binds or IP-CIDR6 literal matching.
    for flag in ["true", "false"] {
        let yaml = format!("mode: rule\nipv6: {flag}\nbind-address: '::1'\nrules:\n  - IP-CIDR6,2001:db8::/32,REJECT,no-resolve\n  - MATCH,DIRECT\n");
        let cfg = parse_config(&yaml).unwrap();
        assert_eq!(cfg.bind_address().to_string(), "::1");
        let d6 = cfg.decide("[2001:0DB8::1]", 443).unwrap();
        assert_eq!((d6.action, d6.rule_index), (Action::Reject, Some(1)));
        let d4 = cfg.decide("192.0.2.1", 443).unwrap();
        assert_eq!((d4.action, d4.rule_index), (Action::Direct, Some(2)));
    }
    let wildcard = parse_config("mode: direct\nipv6: true\nbind-address: '::'\n").unwrap_err();
    assert_eq!(wildcard.code, "NON_LOOPBACK_BIND");
    for invalid in ["'true'", "'false'", "0", "1", "[]", "{}"] {
        let yaml = format!("mode: direct\nipv6: {invalid}\n");
        let err = parse_config(&yaml).unwrap_err();
        assert_eq!(err.code, "INVALID_CONFIG", "ipv6: {invalid}: {err:?}");
        assert_eq!(err.message, "ipv6 must be a boolean");
    }
}

#[test]
fn no_resolve_ip_rules_match_only_ip_literal_hosts_in_their_own_family() {
    let cfg = required(&[
        "IP-CIDR,0.0.0.0/0,REJECT,no-resolve",
        "IP-CIDR6,2001:db8::/32,DIRECT,no-resolve",
        "MATCH,DIRECT",
    ]);
    let summary = cfg.summary();
    assert!(summary.rules[0].no_resolve && summary.rules[1].no_resolve);
    assert!(!summary.rules[2].no_resolve);
    assert_eq!(summary.rules[0].value.as_deref(), Some("0.0.0.0/0"));
    assert_eq!(summary.rules[1].value.as_deref(), Some("2001:db8::/32"));

    for (host, action, index, normalized) in [
        ("192.0.2.1", Action::Reject, 1, "192.0.2.1"),
        ("10.0.0.1", Action::Reject, 1, "10.0.0.1"),
        ("[2001:0DB8:0000::1]", Action::Direct, 2, "2001:db8::1"),
        ("2001:db8:ffff::1", Action::Direct, 2, "2001:db8:ffff::1"),
        ("2001:db9::1", Action::Direct, 3, "2001:db9::1"),
        ("::ffff:192.0.2.1", Action::Direct, 3, "::ffff:192.0.2.1"),
        ("localhost", Action::Direct, 3, "localhost"),
        ("example.test", Action::Direct, 3, "example.test"),
        ("192.0.2.1.example", Action::Direct, 3, "192.0.2.1.example"),
        ("010.20.30.40", Action::Direct, 3, "010.20.30.40"),
    ] {
        let d = cfg
            .decide(host, 443)
            .unwrap_or_else(|e| panic!("{host:?}: {e:?}"));
        assert_eq!(
            (d.action, d.rule_index, d.host.as_str()),
            (action, Some(index), normalized),
            "{host:?}"
        );
    }
}

#[test]
fn keywords_observe_canonical_ip_spelling_and_first_match_rule_order() {
    let keyword_first = required(&[
        "DOMAIN-KEYWORD,db8::,REJECT",
        "IP-CIDR6,2001:db8::/32,DIRECT,no-resolve",
        "MATCH,DIRECT",
    ]);
    let compressed = keyword_first
        .decide("[2001:0DB8:0000:0000:0000:0000:0000:0001]", 443)
        .unwrap();
    assert_eq!(
        (
            compressed.action,
            compressed.rule_index,
            compressed.host.as_str()
        ),
        (Action::Reject, Some(1), "2001:db8::1")
    );
    // A longer canonical spelling lacks the double colon, so the CIDR is next.
    let expanded = keyword_first.decide("2001:db8:1:2:3:4:5:6", 443).unwrap();
    assert_eq!(
        (expanded.action, expanded.rule_index, expanded.host.as_str()),
        (Action::Direct, Some(2), "2001:db8:1:2:3:4:5:6")
    );
    assert_eq!(
        keyword_first.decide("192.0.2.1", 443).unwrap().rule_index,
        Some(3)
    );

    let cidr_first = required(&[
        "IP-CIDR6,2001:db8::/32,DIRECT,no-resolve",
        "DOMAIN-KEYWORD,db8::,REJECT",
        "MATCH,DIRECT",
    ]);
    let reordered = cidr_first.decide("[2001:0DB8::1]", 443).unwrap();
    assert_eq!(
        (
            reordered.action,
            reordered.rule_index,
            reordered.host.as_str()
        ),
        (Action::Direct, Some(1), "2001:db8::1")
    );

    // DOMAIN-KEYWORD is a substring rule over the normalized host, not a
    // domain-only whitelist. A literal IPv6 canonical spelling may be hit by it.
    let colon = required(&[
        "DOMAIN-KEYWORD,:,REJECT",
        "IP-CIDR,0.0.0.0/0,DIRECT,no-resolve",
        "MATCH,REJECT",
    ]);
    for host in ["2001:db8::1", "[2001:0DB8::1]", "::1", "::ffff:192.0.2.1"] {
        let d = colon.decide(host, 443).unwrap();
        assert_eq!(
            (d.action, d.rule_index),
            (Action::Reject, Some(1)),
            "{host:?}"
        );
    }
    let v4 = colon.decide("192.0.2.1", 443).unwrap();
    assert_eq!((v4.action, v4.rule_index), (Action::Direct, Some(2)));
    let domain = colon.decide("example.test", 443).unwrap();
    assert_eq!(
        (domain.action, domain.rule_index),
        (Action::Reject, Some(3))
    );
}
