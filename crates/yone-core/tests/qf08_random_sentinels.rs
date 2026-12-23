//! QF-08 randomized secret-sentinel regressions for yone-core.
//!
//! Every run draws fresh sentinels from /dev/urandom; none is logged or quoted
//! in failure messages. Failures identify only the round, case, and output
//! surface (plus a byte offset for a detected leak). There is no deterministic
//! fallback: if OS entropy cannot be read, the test fails rather than using a
//! predictable value.
//!
//! Each sentinel carries SECRET_RANDOM_CHARS = 48 uniformly sampled base-62
//! characters (48 * log2(62) ~= 285.8 bits of entropy, above the 192-bit
//! floor). Ordinary business names, domains, and tuning-section names are
//! generated separately and must remain visible in summaries, rules, and
//! explain decisions.

use std::collections::BTreeSet;
use std::fs::File;
use std::io::Read;

use serde_json::Value;
use yone_core::{parse_config, Action, ConfigError, Decision, RuleView};

const ROUNDS: usize = 24;
const SECRET_PREFIX: &str = "YoneQS";
const SECRET_RANDOM_CHARS: usize = 48;
const BUSINESS_RANDOM_CHARS: usize = 16;

// 248 is 4 * 62, so rejecting bytes >= 248 and reducing modulo 62 is unbiased.
const BASE62: &[u8; 62] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

struct OsEntropy {
    source: File,
    used: BTreeSet<String>,
}

impl OsEntropy {
    fn open() -> Self {
        let source = match File::open("/dev/urandom") {
            Ok(source) => source,
            Err(_) => panic!("QF-08 requires /dev/urandom; predictable fallback is forbidden"),
        };
        Self {
            source,
            used: BTreeSet::new(),
        }
    }

    fn fill(&mut self, buf: &mut [u8]) {
        match self.source.read_exact(buf) {
            Ok(()) => {}
            Err(_) => {
                panic!("QF-08 could not read /dev/urandom; predictable fallback is forbidden")
            }
        }
    }

    fn fresh(&mut self, prefix: &str, random_chars: usize) -> String {
        loop {
            let mut token = String::with_capacity(prefix.len() + random_chars);
            token.push_str(prefix);
            let mut remaining = random_chars;
            let mut buf = [0u8; 64];
            while remaining > 0 {
                self.fill(&mut buf);
                for &byte in &buf {
                    if byte >= 248 {
                        continue;
                    }
                    token.push(char::from(BASE62[usize::from(byte % 62)]));
                    remaining -= 1;
                    if remaining == 0 {
                        break;
                    }
                }
            }
            // Reject any generated token that equals or is a substring of an
            // earlier token (case-insensitively), so fixtures cannot collide
            // with each other, with secrets, or with reserved keywords.
            let candidate = token.to_ascii_lowercase();
            let collides = self.used.iter().any(|existing| {
                let existing = existing.to_ascii_lowercase();
                existing.contains(&candidate) || candidate.contains(&existing)
            });
            if !collides {
                self.used.insert(token.clone());
                return token;
            }
        }
    }

    fn secret(&mut self) -> String {
        self.fresh(SECRET_PREFIX, SECRET_RANDOM_CHARS)
    }

    fn business(&mut self, prefix: &str) -> String {
        self.fresh(prefix, BUSINESS_RANDOM_CHARS)
    }

    fn business_lower(&mut self, prefix: &str) -> String {
        self.business(prefix).to_ascii_lowercase()
    }
}

/// Checks every surface case-insensitively without ever printing its content.
/// If a sentinel leaked, only its index and byte offset are reported.
fn assert_surfaces_omit(label: &str, surfaces: &[(&str, String)], secrets: &[String]) {
    for (surface, text) in surfaces {
        let haystack = text.to_ascii_lowercase();
        for (index, secret) in secrets.iter().enumerate() {
            let needle = secret.to_ascii_lowercase();
            if let Some(offset) = haystack.find(&needle) {
                panic!(
                    "QF-08 {label}: random secret sentinel #{index} leaked through {surface} at byte offset {offset}"
                );
            }
        }
    }
}

fn check_config_error(
    label: &str,
    yaml: &str,
    secrets: &[String],
    expected_code: &str,
    expected_rule_index: Option<usize>,
    expected_fragment: &str,
    visible_business: Option<&str>,
) {
    for (index, secret) in secrets.iter().enumerate() {
        assert!(
            yaml.contains(secret),
            "QF-08 {label}: fixture did not carry generated secret sentinel #{index}"
        );
    }
    if let Some(name) = visible_business {
        assert!(
            yaml.contains(name),
            "QF-08 {label}: fixture did not carry the ordinary business name"
        );
    }
    let err: ConfigError = match parse_config(yaml) {
        Ok(_) => panic!("QF-08 {label}: parse_config unexpectedly succeeded"),
        Err(err) => err,
    };
    if err.code != expected_code {
        panic!(
            "QF-08 {label}: expected ConfigError code {expected_code}, received a different code"
        );
    }
    assert_eq!(
        err.rule_index, expected_rule_index,
        "QF-08 {label}: unexpected ConfigError rule_index"
    );
    if !err.message.contains(expected_fragment) {
        panic!(
            "QF-08 {label}: expected diagnostic fragment {expected_fragment:?} is missing (actual message withheld)"
        );
    }
    let serialized = match serde_json::to_string(&err) {
        Ok(text) => text,
        Err(_) => panic!("QF-08 {label}: ConfigError failed serde_json serialization"),
    };
    let surfaces = vec![
        ("ConfigError::code", err.code.clone()),
        ("ConfigError::message", err.message.clone()),
        ("ConfigError::Debug", format!("{err:?}")),
        ("ConfigError::Display", err.to_string()),
        ("ConfigError::serde_json", serialized.clone()),
    ];
    assert_surfaces_omit(label, &surfaces, secrets);

    let parsed: Value = match serde_json::from_str(&serialized) {
        Ok(value) => value,
        Err(_) => panic!("QF-08 {label}: serialized ConfigError was not valid JSON"),
    };
    assert_eq!(
        parsed["code"].as_str(),
        Some(expected_code),
        "QF-08 {label}: serialized ConfigError code mismatch"
    );
    match expected_rule_index {
        Some(index) => assert_eq!(
            parsed["rule_index"].as_u64(),
            Some(index as u64),
            "QF-08 {label}: serialized ConfigError rule_index mismatch"
        ),
        None => assert!(
            parsed.get("rule_index").is_none(),
            "QF-08 {label}: serialized ConfigError unexpectedly carried rule_index"
        ),
    }
    if let Some(name) = visible_business {
        for (surface, text) in &surfaces {
            // The machine-readable error code is fixed taxonomy and is
            // intentionally not a place where business names are diagnosed.
            if *surface == "ConfigError::code" {
                continue;
            }
            assert!(
                text.contains(name),
                "QF-08 {label}: ordinary business name disappeared from {surface} (over-redacted diagnostic)"
            );
        }
    }
}

#[test]
fn qf08_random_error_channels_never_echo_secret_sentinels() {
    let mut rng = OsEntropy::open();
    for round in 1..=ROUNDS {
        // Unknown mode value.
        let secret = rng.secret();
        let yaml = format!("mode: \"{secret}\"\nrules:\n  - MATCH,DIRECT\n");
        check_config_error(
            &format!("round {round} unknown_mode"),
            &yaml,
            &[secret],
            "UNSUPPORTED_MODE",
            None,
            "supported: rule, direct",
            None,
        );

        // Unknown rule kind in the first rule.
        let secret = rng.secret();
        let host = format!("{}.example", rng.business_lower("kindHost"));
        let yaml = format!("mode: rule\nrules:\n  - {secret},{host},DIRECT\n  - MATCH,DIRECT\n");
        check_config_error(
            &format!("round {round} unknown_rule_kind"),
            &yaml,
            &[secret],
            "UNSUPPORTED_RULE",
            Some(1),
            "unknown or unsupported rule type",
            None,
        );

        // Known but unsupported rule kind with a secret payload. The fixed
        // keyword may be diagnosed, but the payload sentinel must stay hidden.
        let secret = rng.secret();
        let yaml = format!("mode: rule\nrules:\n  - RULE-SET,{secret},REJECT\n  - MATCH,DIRECT\n");
        check_config_error(
            &format!("round {round} unsupported_rule_with_secret_payload"),
            &yaml,
            &[secret],
            "UNSUPPORTED_RULE",
            Some(1),
            "rule type RULE-SET is not implemented",
            None,
        );

        // Unknown target carrying the sentinel itself.
        let secret = rng.secret();
        let host = format!("{}.example", rng.business_lower("targetHost"));
        let yaml = format!("mode: rule\nrules:\n  - DOMAIN,{host},{secret}\n  - MATCH,DIRECT\n");
        check_config_error(
            &format!("round {round} unknown_target"),
            &yaml,
            &[secret],
            "UNKNOWN_TARGET",
            Some(1),
            "neither DIRECT, REJECT, nor a declared proxy/group",
            None,
        );

        // Ordinary undeclared target while the accepted declaration already
        // holds a credential secret.
        let secret = rng.secret();
        let declared = rng.business("edgeNode");
        let undeclared = rng.business("sinkNode");
        let host = format!("{}.example", rng.business_lower("sinkHost"));
        let yaml = format!(
            "mode: rule\nproxies:\n  - name: {declared}\n    type: trojan\n    password: {secret}\nrules:\n  - DOMAIN,{host},{undeclared}\n  - MATCH,DIRECT\n"
        );
        check_config_error(
            &format!("round {round} undeclared_target"),
            &yaml,
            &[secret],
            "UNKNOWN_TARGET",
            Some(1),
            "neither DIRECT, REJECT, nor a declared proxy/group",
            None,
        );

        // Malformed YAML: unterminated credential quote.
        let secret = rng.secret();
        let node = rng.business("edgeNode");
        let yaml = format!(
            "mode: rule\nproxies:\n  - name: {node}\n    type: trojan\n    password: \"{secret}\n"
        );
        check_config_error(
            &format!("round {round} yaml_unterminated_credential"),
            &yaml,
            &[secret],
            "CONFIG_YAML_INVALID",
            None,
            "invalid YAML syntax or limits exceeded",
            None,
        );

        // Malformed YAML: unclosed flow sequence carrying the sentinel.
        let secret = rng.secret();
        let yaml = format!("mode: [{secret}\nrules:\n  - MATCH,DIRECT\n");
        check_config_error(
            &format!("round {round} yaml_unclosed_flow_value"),
            &yaml,
            &[secret],
            "CONFIG_YAML_INVALID",
            None,
            "invalid YAML syntax or limits exceeded",
            None,
        );

        // Malformed YAML: duplicate top-level key with a secret value.
        let secret = rng.secret();
        let yaml = format!("mode: direct\nmode: \"{secret}\"\n");
        check_config_error(
            &format!("round {round} yaml_duplicate_key"),
            &yaml,
            &[secret],
            "CONFIG_YAML_INVALID",
            None,
            "invalid YAML syntax or limits exceeded",
            None,
        );

        // Well-formed YAML with a wrong scalar type carrying the sentinel.
        let secret = rng.secret();
        let yaml = format!("mode: direct\nmixed-port: \"{secret}\"\n");
        check_config_error(
            &format!("round {round} malformed_mixed_port"),
            &yaml,
            &[secret],
            "INVALID_PORT",
            None,
            "mixed-port must be an integer from 0 to 65535",
            None,
        );

        let secret = rng.secret();
        let yaml = format!("mode: direct\nallow-lan: [{secret}]\n");
        check_config_error(
            &format!("round {round} malformed_allow_lan"),
            &yaml,
            &[secret],
            "INVALID_CONFIG",
            None,
            "allow-lan must be a boolean",
            None,
        );

        let secret = rng.secret();
        let yaml = format!("mode: rule\nrules: {secret}\n");
        check_config_error(
            &format!("round {round} malformed_rules_scalar"),
            &yaml,
            &[secret],
            "INVALID_CONFIG",
            None,
            "rules must be a sequence of strings",
            None,
        );

        let secret = rng.secret();
        let yaml = format!("mode: rule\nrules:\n  - MATCH,DIRECT\n  - password: {secret}\n");
        check_config_error(
            &format!("round {round} malformed_rule_entry_mapping"),
            &yaml,
            &[secret],
            "INVALID_RULE",
            Some(2),
            "every rules[] entry must be a string",
            None,
        );

        // An allowed diagnostic that names an ordinary duplicate outbound must
        // still include that random business name while withholding both
        // random credentials.
        let first_secret = rng.secret();
        let second_secret = rng.secret();
        let node = rng.business("edgeNode");
        let yaml = format!(
            "mode: rule\nproxies:\n  - name: {node}\n    type: trojan\n    password: {first_secret}\n  - name: {node}\n    type: trojan\n    password: {second_secret}\nrules:\n  - MATCH,DIRECT\n"
        );
        check_config_error(
            &format!("round {round} duplicate_outbound_visible_name"),
            &yaml,
            &[first_secret, second_secret],
            "DUPLICATE_OUTBOUND",
            None,
            "is declared more than once",
            Some(&node),
        );
    }
}

#[test]
fn qf08_random_success_config_redacts_secrets_but_keeps_business_diagnosable() {
    let mut rng = OsEntropy::open();
    for round in 1..=ROUNDS {
        let node_name = rng.business("edgeNode");
        let group_name = rng.business("groupNode");
        let exact_label = rng.business_lower("exactHost");
        let suffix_label = rng.business_lower("suffixZone");
        let keyword_label = rng.business_lower("keywordTag");
        let unmatched_label = rng.business_lower("elsewhereHost");
        let tuning_section = rng.business_lower("tuning");

        let exact_domain = format!("{exact_label}.example");
        let suffix_zone = format!("{suffix_label}.example");
        let suffix_probe = format!("probe.{suffix_zone}");
        let keyword_probe = format!("{keyword_label}.example");
        let unmatched_host = format!("{unmatched_label}.example");

        // 0: proxy server, 1: proxy password, 2: uuid, 3: auth-header,
        // 4: ws path, 5: Authorization header, 6: session header, 7: proxy extra,
        // 8: group url, 9: group password, 10: group extra,
        // 11: tuning token, 12: nested tuning credential, 13: tuning list.
        let secrets: Vec<String> = (0..14).map(|_| rng.secret()).collect();
        let yaml = format!(
            concat!(
                "mode: rule\n",
                "mixed-port: 0\n",
                "bind-address: 127.0.0.1\n",
                "log-level: info\n",
                "proxies:\n",
                "  - name: {node}\n",
                "    type: trojan\n",
                "    server: {server}\n",
                "    port: 443\n",
                "    password: {password}\n",
                "    uuid: {uuid}\n",
                "    auth-header: \"Bearer {proxy_auth_header}\"\n",
                "    ws-opts:\n",
                "      path: \"/{ws_path}\"\n",
                "      headers:\n",
                "        Authorization: \"Bearer {ws_auth}\"\n",
                "        X-Session-Token: {session_token}\n",
                "    extra:\n",
                "      - {proxy_extra}\n",
                "proxy-groups:\n",
                "  - name: {group}\n",
                "    type: select\n",
                "    proxies: [{node}]\n",
                "    url: \"https://example.invalid/{group_url}\"\n",
                "    password: {group_password}\n",
                "    extra: [{group_extra}]\n",
                "{tuning_section}:\n",
                "  token: {tuning_token}\n",
                "  nested:\n",
                "    credential: {tuning_nested}\n",
                "    labels: [{tuning_list}]\n",
                "rules:\n",
                "  - DOMAIN,{exact},{node}\n",
                "  - DOMAIN-SUFFIX,{suffix_zone},REJECT\n",
                "  - DOMAIN-KEYWORD,{keyword},DIRECT\n",
                "  - MATCH,{group}\n",
            ),
            node = &node_name,
            group = &group_name,
            server = &secrets[0],
            password = &secrets[1],
            uuid = &secrets[2],
            proxy_auth_header = &secrets[3],
            ws_path = &secrets[4],
            ws_auth = &secrets[5],
            session_token = &secrets[6],
            proxy_extra = &secrets[7],
            group_url = &secrets[8],
            group_password = &secrets[9],
            group_extra = &secrets[10],
            tuning_section = &tuning_section,
            tuning_token = &secrets[11],
            tuning_nested = &secrets[12],
            tuning_list = &secrets[13],
            exact = &exact_domain,
            suffix_zone = &suffix_zone,
            keyword = &keyword_label,
        );

        for (index, secret) in secrets.iter().enumerate() {
            assert!(
                yaml.contains(secret),
                "QF-08 round {round}: success fixture did not carry generated secret #{index}"
            );
        }
        let cfg = match parse_config(&yaml) {
            Ok(cfg) => cfg,
            Err(_) => panic!("QF-08 round {round}: valid generated success fixture was rejected"),
        };

        let summary = cfg.summary();
        let rule_views: Vec<RuleView> = cfg.rules().iter().map(|rule| rule.view()).collect();
        let config_debug = format!("{cfg:?}");
        let summary_debug = format!("{summary:?}");
        let summary_json = match serde_json::to_string(&summary) {
            Ok(text) => text,
            Err(_) => panic!("QF-08 round {round}: ConfigSummary failed serde_json serialization"),
        };
        let warnings_debug = format!("{:?}", summary.warnings);
        let rules_debug = format!("{:?}", cfg.rules());
        let rule_views_debug = format!("{rule_views:?}");
        let rule_views_json = match serde_json::to_string(&rule_views) {
            Ok(text) => text,
            Err(_) => panic!("QF-08 round {round}: RuleView list failed serde_json serialization"),
        };

        let summary_surfaces = vec![
            ("Config::Debug", config_debug.clone()),
            ("ConfigSummary::Debug", summary_debug.clone()),
            ("ConfigSummary::serde_json", summary_json.clone()),
            ("ConfigSummary::warnings Debug", warnings_debug),
            ("Config::rules Debug", rules_debug.clone()),
            ("RuleView list Debug", rule_views_debug.clone()),
            ("RuleView list serde_json", rule_views_json.clone()),
        ];
        assert_surfaces_omit(
            &format!("round {round} summary and rules"),
            &summary_surfaces,
            &secrets,
        );

        // Random ordinary business names, domains, and the ignored tuning
        // section name must stay diagnosable in the same scenario.
        for business in [
            &node_name,
            &group_name,
            &exact_domain,
            &suffix_zone,
            &keyword_label,
            &tuning_section,
        ] {
            assert!(
                summary_debug.contains(business.as_str()),
                "QF-08 round {round}: ConfigSummary Debug hid an ordinary business value"
            );
        }
        for business in [&node_name, &group_name, &tuning_section] {
            assert!(
                config_debug.contains(business.as_str()),
                "QF-08 round {round}: Config Debug hid an ordinary business value"
            );
        }
        for business in [
            &node_name,
            &group_name,
            &exact_domain,
            &suffix_zone,
            &keyword_label,
        ] {
            assert!(
                rules_debug.contains(business.as_str()),
                "QF-08 round {round}: Config::rules Debug hid an ordinary rule value or target"
            );
            assert!(
                rule_views_debug.contains(business.as_str()),
                "QF-08 round {round}: RuleView Debug hid an ordinary rule value or target"
            );
        }

        assert_eq!(summary.mode, "rule", "QF-08 round {round}: mode");
        assert_eq!(summary.mixed_port, 0, "QF-08 round {round}: mixed_port");
        assert_eq!(
            summary.bind_address, "127.0.0.1",
            "QF-08 round {round}: bind_address"
        );
        assert_eq!(summary.log_level, "info", "QF-08 round {round}: log_level");
        assert_eq!(summary.rule_count, 4, "QF-08 round {round}: rule_count");
        assert_eq!(
            summary.ignored_sections,
            vec![tuning_section.clone()],
            "QF-08 round {round}: ignored_sections must retain the random tuning key"
        );
        assert_eq!(
            summary.declared_outbounds.len(),
            2,
            "QF-08 round {round}: declared_outbounds length"
        );
        assert_eq!(
            summary.declared_outbounds[0].name, node_name,
            "QF-08 round {round}: node name must remain visible"
        );
        assert_eq!(
            summary.declared_outbounds[0].kind, "trojan",
            "QF-08 round {round}: node kind"
        );
        assert!(
            !summary.declared_outbounds[0].group,
            "QF-08 round {round}: node group flag"
        );
        assert_eq!(
            summary.declared_outbounds[1].name, group_name,
            "QF-08 round {round}: group name must remain visible"
        );
        assert_eq!(
            summary.declared_outbounds[1].kind, "select",
            "QF-08 round {round}: group kind"
        );
        assert!(
            summary.declared_outbounds[1].group,
            "QF-08 round {round}: group group flag"
        );
        assert_eq!(
            summary.rules,
            vec![
                RuleView {
                    index: 1,
                    kind: "DOMAIN".into(),
                    value: Some(exact_domain.clone()),
                    target: node_name.clone(),
                    action: Action::UnsupportedTarget,
                    no_resolve: false,
                },
                RuleView {
                    index: 2,
                    kind: "DOMAIN-SUFFIX".into(),
                    value: Some(suffix_zone.clone()),
                    target: "REJECT".into(),
                    action: Action::Reject,
                    no_resolve: false,
                },
                RuleView {
                    index: 3,
                    kind: "DOMAIN-KEYWORD".into(),
                    value: Some(keyword_label.clone()),
                    target: "DIRECT".into(),
                    action: Action::Direct,
                    no_resolve: false,
                },
                RuleView {
                    index: 4,
                    kind: "MATCH".into(),
                    value: None,
                    target: group_name.clone(),
                    action: Action::UnsupportedTarget,
                    no_resolve: false,
                },
            ],
            "QF-08 round {round}: summary rules must expose generated business values"
        );
        assert_eq!(
            summary.rules, rule_views,
            "QF-08 round {round}: rules view list must match summary rules"
        );
        assert_eq!(
            summary.warnings,
            vec![
                format!("section '{tuning_section}' is not consumed by Yone v0.1"),
                "1 proxy definition parsed as declarations only; selecting one returns UNSUPPORTED_TARGET".to_owned(),
                "1 proxy group parsed as declarations only; selecting one returns UNSUPPORTED_TARGET".to_owned(),
            ],
            "QF-08 round {round}: warnings must keep diagnostic text without secrets"
        );
        assert!(
            summary.warnings[0].contains(&tuning_section),
            "QF-08 round {round}: warning must name the random tuning section"
        );

        let summary_value: Value = match serde_json::from_str(&summary_json) {
            Ok(value) => value,
            Err(_) => panic!("QF-08 round {round}: ConfigSummary JSON was not valid JSON"),
        };
        assert_eq!(summary_value["mode"].as_str(), Some("rule"));
        assert_eq!(summary_value["mixed_port"].as_u64(), Some(0));
        assert_eq!(summary_value["bind_address"].as_str(), Some("127.0.0.1"));
        assert_eq!(summary_value["log_level"].as_str(), Some("info"));
        assert_eq!(summary_value["rule_count"].as_u64(), Some(4));
        let rules_json = match summary_value["rules"].as_array() {
            Some(rules) => rules,
            None => panic!("QF-08 round {round}: JSON rules was not an array"),
        };
        assert_eq!(
            rules_json.len(),
            4,
            "QF-08 round {round}: JSON rules length"
        );
        assert_eq!(rules_json[0]["kind"].as_str(), Some("DOMAIN"));
        assert_eq!(rules_json[0]["value"].as_str(), Some(exact_domain.as_str()));
        assert_eq!(rules_json[0]["target"].as_str(), Some(node_name.as_str()));
        assert_eq!(rules_json[0]["action"].as_str(), Some("UNSUPPORTED_TARGET"));
        assert_eq!(rules_json[0]["no_resolve"].as_bool(), Some(false));
        assert_eq!(rules_json[1]["kind"].as_str(), Some("DOMAIN-SUFFIX"));
        assert_eq!(rules_json[1]["value"].as_str(), Some(suffix_zone.as_str()));
        assert_eq!(rules_json[1]["target"].as_str(), Some("REJECT"));
        assert_eq!(rules_json[1]["action"].as_str(), Some("REJECT"));
        assert_eq!(rules_json[2]["kind"].as_str(), Some("DOMAIN-KEYWORD"));
        assert_eq!(
            rules_json[2]["value"].as_str(),
            Some(keyword_label.as_str())
        );
        assert_eq!(rules_json[2]["target"].as_str(), Some("DIRECT"));
        assert_eq!(rules_json[2]["action"].as_str(), Some("DIRECT"));
        assert_eq!(rules_json[3]["kind"].as_str(), Some("MATCH"));
        assert!(
            rules_json[3]["value"].is_null(),
            "QF-08 round {round}: MATCH rule value must be null"
        );
        assert_eq!(rules_json[3]["target"].as_str(), Some(group_name.as_str()));
        assert_eq!(rules_json[3]["action"].as_str(), Some("UNSUPPORTED_TARGET"));

        let declared_json = match summary_value["declared_outbounds"].as_array() {
            Some(declared) => declared,
            None => panic!("QF-08 round {round}: JSON declared_outbounds was not an array"),
        };
        assert_eq!(declared_json.len(), 2);
        assert_eq!(declared_json[0]["name"].as_str(), Some(node_name.as_str()));
        assert_eq!(declared_json[0]["kind"].as_str(), Some("trojan"));
        assert_eq!(declared_json[0]["group"].as_bool(), Some(false));
        assert_eq!(declared_json[1]["name"].as_str(), Some(group_name.as_str()));
        assert_eq!(declared_json[1]["kind"].as_str(), Some("select"));
        assert_eq!(declared_json[1]["group"].as_bool(), Some(true));
        assert_eq!(
            summary_value["ignored_sections"][0].as_str(),
            Some(tuning_section.as_str()),
            "QF-08 round {round}: JSON ignored_sections must expose the random tuning key"
        );
        let expected_warning = format!("section '{tuning_section}' is not consumed by Yone v0.1");
        assert_eq!(
            summary_value["warnings"][0].as_str(),
            Some(expected_warning.as_str()),
            "QF-08 round {round}: JSON warnings must expose the random tuning key"
        );

        let rule_views_value: Value = match serde_json::from_str(&rule_views_json) {
            Ok(value) => value,
            Err(_) => panic!("QF-08 round {round}: RuleView list JSON was not valid JSON"),
        };
        assert_eq!(
            rule_views_value, summary_value["rules"],
            "QF-08 round {round}: rules JSON must equal summary JSON rules"
        );

        // Core rules()/explain() outputs: RuleView list and Decision values.
        let decisions = [
            (
                "exact domain to named node",
                cfg.decide(&exact_domain, 443),
                Decision {
                    action: Action::UnsupportedTarget,
                    target: node_name.clone(),
                    rule: format!("DOMAIN,{exact_domain},{node_name}"),
                    rule_index: Some(1),
                    host: exact_domain.clone(),
                    port: 443,
                },
            ),
            (
                "suffix domain to REJECT",
                cfg.decide(&suffix_probe, 443),
                Decision {
                    action: Action::Reject,
                    target: "REJECT".into(),
                    rule: format!("DOMAIN-SUFFIX,{suffix_zone},REJECT"),
                    rule_index: Some(2),
                    host: suffix_probe.clone(),
                    port: 443,
                },
            ),
            (
                "keyword to DIRECT",
                cfg.decide(&keyword_probe, 80),
                Decision {
                    action: Action::Direct,
                    target: "DIRECT".into(),
                    rule: format!("DOMAIN-KEYWORD,{keyword_label},DIRECT"),
                    rule_index: Some(3),
                    host: keyword_probe.clone(),
                    port: 80,
                },
            ),
            (
                "terminal MATCH to named group",
                cfg.decide(&unmatched_host, 8080),
                Decision {
                    action: Action::UnsupportedTarget,
                    target: group_name.clone(),
                    rule: format!("MATCH,{group_name}"),
                    rule_index: Some(4),
                    host: unmatched_host.clone(),
                    port: 8080,
                },
            ),
        ];
        for (case, result, expected) in decisions {
            let decision = match result {
                Ok(decision) => decision,
                Err(_) => {
                    panic!("QF-08 round {round}: explain case {case} unexpectedly failed")
                }
            };
            let debug = format!("{decision:?}");
            let json = match serde_json::to_string(&decision) {
                Ok(text) => text,
                Err(_) => panic!(
                    "QF-08 round {round}: explain case {case} failed serde_json serialization"
                ),
            };
            assert_surfaces_omit(
                &format!("round {round} explain {case}"),
                &[
                    ("Decision::Debug", debug.clone()),
                    ("Decision::serde_json", json.clone()),
                ],
                &secrets,
            );
            assert!(
                debug.contains(&expected.host),
                "QF-08 round {round}: explain {case} Debug hid the random business host"
            );
            assert!(
                debug.contains(&expected.rule),
                "QF-08 round {round}: explain {case} Debug hid the random business rule"
            );
            assert_eq!(
                decision, expected,
                "QF-08 round {round}: explain {case} decision mismatch"
            );
            let expected_action = match &expected.action {
                Action::Direct => "DIRECT",
                Action::Reject => "REJECT",
                Action::UnsupportedTarget => "UNSUPPORTED_TARGET",
                Action::NamedProxy => "NAMED_PROXY",
            };
            let value: Value = match serde_json::from_str(&json) {
                Ok(value) => value,
                Err(_) => {
                    panic!("QF-08 round {round}: explain case {case} JSON was not valid JSON")
                }
            };
            assert_eq!(value["action"].as_str(), Some(expected_action));
            assert_eq!(value["target"].as_str(), Some(expected.target.as_str()));
            assert_eq!(value["rule"].as_str(), Some(expected.rule.as_str()));
            assert_eq!(value["host"].as_str(), Some(expected.host.as_str()));
            assert_eq!(value["port"].as_u64(), Some(u64::from(expected.port)));
            assert_eq!(
                value["rule_index"].as_u64(),
                expected.rule_index.map(|index| index as u64)
            );
        }

        // An invalid explain host carrying a fresh sentinel must not be
        // reflected by RouteError Debug, Display, message, or JSON.
        let invalid_host_secret = rng.secret();
        let invalid_host = format!("bad {invalid_host_secret} host");
        assert!(
            invalid_host.contains(&invalid_host_secret),
            "QF-08 round {round}: invalid-host fixture missed its generated sentinel"
        );
        let route_err = match cfg.decide(&invalid_host, 443) {
            Ok(_) => panic!("QF-08 round {round}: invalid explain host unexpectedly succeeded"),
            Err(err) => err,
        };
        let route_json = match serde_json::to_string(&route_err) {
            Ok(text) => text,
            Err(_) => panic!("QF-08 round {round}: RouteError failed serde_json serialization"),
        };
        let route_surfaces = vec![
            ("RouteError::code", route_err.code.clone()),
            ("RouteError::message", route_err.message.clone()),
            ("RouteError::Debug", format!("{route_err:?}")),
            ("RouteError::Display", route_err.to_string()),
            ("RouteError::serde_json", route_json),
        ];
        assert_surfaces_omit(
            &format!("round {round} invalid-host explain"),
            &route_surfaces,
            std::slice::from_ref(&invalid_host_secret),
        );
        assert_eq!(
            route_err.code, "INVALID_HOST",
            "QF-08 round {round}: invalid explain host must retain INVALID_HOST diagnosis"
        );
        assert!(
            route_err
                .message
                .contains("destination domain contains unsupported characters"),
            "QF-08 round {round}: invalid explain host lost its diagnostic message"
        );
    }
}
