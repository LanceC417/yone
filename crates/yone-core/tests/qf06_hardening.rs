use std::net::Ipv6Addr;
use std::str::FromStr;
use yone_core::{parse_config, Action, ConfigError, RouteError, MAX_CONFIG_BYTES};

fn assert_omitted(err: &ConfigError, sentinel: &str, context: &str) {
    let rendered = format!("{err:?} {err} {}", serde_json::to_string(err).unwrap());
    assert!(
        !rendered.contains(sentinel),
        "{context}: diagnosed input: {rendered}"
    );
    assert!(!err.message.contains(sentinel), "{context}");
}

#[test]
fn rejected_config_values_are_not_reflected_in_diagnostics() {
    let cases = [
        ("mode", "mode: YoneModeSecret90421\n", "UNSUPPORTED_MODE"),
        (
            "unknown rule kind",
            "rules:\n  - YoneKindSecret90421,x,DIRECT\n  - MATCH,DIRECT\n",
            "UNSUPPORTED_RULE",
        ),
        (
            "unknown target",
            "rules:\n  - DOMAIN,example.test,YoneTargetSecret90421\n  - MATCH,DIRECT\n",
            "UNKNOWN_TARGET",
        ),
        (
            "invalid YAML syntax",
            "mode: [YoneSyntaxSecret90421\nrules:\n  - MATCH,DIRECT\n",
            "CONFIG_YAML_INVALID",
        ),
    ];
    for (context, yaml, code) in cases {
        let sentinel = yaml
            .split(|c: char| !c.is_ascii_alphanumeric())
            .find(|word| word.starts_with("Yone") && word.ends_with("90421"))
            .unwrap();
        let err = parse_config(yaml).expect_err(context);
        assert_eq!(err.code, code, "{context}: {err:?}");
        assert_omitted(&err, sentinel, context);
    }
    let syntax = parse_config("mode: [\n  x\n").unwrap_err();
    assert_eq!(syntax.code, "CONFIG_YAML_INVALID");
    assert!(syntax
        .message
        .starts_with("invalid YAML syntax or limits exceeded"));
    assert!(syntax.message.contains("line "), "{syntax:?}");
    assert!(syntax.message.contains("column "), "{syntax:?}");
}

#[test]
fn ordinary_names_remain_diagnosable_while_sensitive_values_do_not_escape() {
    let password = "YonePasswordSecret90421";
    let yaml = format!("mode: rule\nmixed-port: 0\nproxies:\n  - name: diagnostic-node\n    type: unsupported-transport\n    password: {password}\n    private-key: YonePrivateKeySecret90421\ncustom-tuning:\n  note: diagnostic-section\nrules:\n  - DOMAIN,example.test,diagnostic-node\n  - MATCH,DIRECT\n");
    let cfg = parse_config(&yaml).unwrap();
    let summary = cfg.summary();
    let exposed = format!("{summary:?} {}", serde_json::to_string(&summary).unwrap());
    for secret in [password, "YonePrivateKeySecret90421"] {
        assert!(!exposed.contains(secret));
    }
    assert!(exposed.contains("diagnostic-node"));
    assert!(exposed.contains("unsupported-transport"));
    assert!(exposed.contains("custom-tuning"));
    assert_eq!(
        cfg.decide("example.test", 443).unwrap().action,
        Action::UnsupportedTarget
    );
    // Input echo is removed only from unknown/unsupported values. Valid names
    // still appear in summaries, because operators need that diagnostic.
    let err = parse_config("rules:\n  - DOMAIN,example.test,missing-node\n  - MATCH,DIRECT\n")
        .unwrap_err();
    assert_eq!(err.code, "UNKNOWN_TARGET");
    assert!(err.message.contains("target") && err.message.contains("declared proxy/group"));
    assert!(!err.message.contains("missing-node"));
}

#[test]
fn host_normalization_accepts_only_canonical_ip_literals_and_one_root_dot() {
    let cfg = parse_config("mode: direct\nrules:\n  - MATCH,REJECT\n").unwrap();
    for (input, expected) in [
        ("Api.Example.COM.", "api.example.com"),
        ("  api.example.com  ", "api.example.com"),
        ("192.0.2.1", "192.0.2.1"),
        ("2001:DB8::1", "2001:db8::1"),
        ("[2001:0db8:0:0::1]", "2001:db8::1"),
    ] {
        let d = cfg
            .decide(input, 443)
            .unwrap_or_else(|e| panic!("{input:?}: {e:?}"));
        assert_eq!(d.host, expected, "{input:?}");
        assert_eq!(d.action, Action::Direct);
    }
    let mapped = cfg.decide("[::ffff:192.0.2.1]", 443).unwrap();
    let mapped_ip = Ipv6Addr::from_str("::ffff:192.0.2.1").unwrap();
    assert_eq!(mapped.host, mapped_ip.to_string());
    for input in [
        "",
        "   ",
        ".example.com",
        "example.com..",
        "example.com...",
        "example..com",
        "exa mple.com",
        "example.com/path",
        "caf\u{e9}.example",
        "[127.0.0.1]",
        "[localhost]",
        "[::1",
        "::1]",
        "[2001:db8::1]extra",
    ] {
        let err = cfg.decide(input, 443).expect_err(input);
        assert_eq!(err.code, "INVALID_HOST", "{input:?}: {err:?}");
        let rendered = format!("{err:?} {err} {}", serde_json::to_string(&err).unwrap());
        if !input.trim().is_empty() {
            assert!(
                !rendered.contains(input.trim()),
                "diagnostic echoed {input:?}: {rendered}"
            );
        }
    }
    let long = format!("{}.com", "a".repeat(252));
    assert!(long.len() > 255);
    assert_eq!(cfg.decide(&long, 443).unwrap_err().code, "INVALID_HOST");
    let port_error = cfg.decide("example.com", 0).unwrap_err();
    assert_eq!(port_error.code, "INVALID_PORT");
    let _: RouteError = port_error;
}

#[test]
fn cidr_tokens_have_one_unsigned_prefix_spelling_but_field_edges_remain_trimmed() {
    let make = |rule: &str| format!("mode: rule\nrules:\n  - {rule}\n  - MATCH,DIRECT\n");
    for rule in [
        "IP-CIDR,192.168.1.77 /24,DIRECT,no-resolve",
        "IP-CIDR,192.168.1.77/ 24,DIRECT,no-resolve",
        "IP-CIDR,192.168.1.77 / 24,DIRECT,no-resolve",
        "IP-CIDR,192.168.1.77/+24,DIRECT,no-resolve",
        "IP-CIDR,192.168.1.77/-1,DIRECT,no-resolve",
        "IP-CIDR,192.168.1.77/024,DIRECT,no-resolve",
        "IP-CIDR,192.168.1.77/24x,DIRECT,no-resolve",
        "IP-CIDR,192.168.1.77,DIRECT,no-resolve",
        "IP-CIDR,192.168.1.77/24/1,DIRECT,no-resolve",
        "IP-CIDR,192.168.1.77/+24,DIRECT,no-resolve",
        "IP-CIDR6,2001:db8::1 /64,DIRECT,no-resolve",
        "IP-CIDR6,2001:db8::1/ +64,DIRECT,no-resolve",
        "IP-CIDR6,2001:db8::1/+64,DIRECT,no-resolve",
        "IP-CIDR6,2001:db8::1/064,DIRECT,no-resolve",
        "IP-CIDR6,[2001:db8::1]/64,DIRECT,no-resolve",
        "IP-CIDR6,2001:db8::1/64x,DIRECT,no-resolve",
    ] {
        let err = parse_config(&make(rule)).expect_err(rule);
        assert_eq!(
            (err.code.as_str(), err.rule_index),
            ("INVALID_RULE", Some(1)),
            "{rule}: {err:?}"
        );
    }
    let cfg = parse_config(&make(
        "  IP-CIDR,  192.168.1.77/24  ,  direct , no-resolve  ",
    ))
    .unwrap();
    assert_eq!(
        cfg.summary().rules[0].value.as_deref(),
        Some("192.168.1.0/24")
    );
    let d = cfg.decide("192.168.1.42", 443).unwrap();
    assert_eq!((d.action, d.rule_index), (Action::Direct, Some(1)));
    let cfg6 = parse_config(&make(" ip-cidr6 , 2001:0db8::1/64 , direct , no-resolve ")).unwrap();
    assert_eq!(
        cfg6.summary().rules[0].value.as_deref(),
        Some("2001:db8::/64")
    );
    let d6 = cfg6.decide("2001:db8::abcd", 443).unwrap();
    assert_eq!((d6.action, d6.rule_index), (Action::Direct, Some(1)));
    assert_eq!(
        cfg6.decide("192.168.1.42", 443).unwrap().action,
        Action::Direct
    );
    assert_eq!(MAX_CONFIG_BYTES, 1_048_576);
}
