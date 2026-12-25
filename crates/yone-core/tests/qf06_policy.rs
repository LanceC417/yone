//! QF-06: pure-policy contract and independent-oracle regression tests.
//!
//! The oracle in this file is built only from the test-side model below. It
//! never calls yone-core's parse_config, decide, normalizer or CIDR helpers.
//! Production is invoked only at the comparison boundary in the harness.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, TcpListener};
use yone_core::{parse_config, Action, Config, ConfigError, ConfigSummary, Mode, MAX_CONFIG_BYTES};

// ---------------------------------------------------------------------------
// Input model and YAML renderer (test-side only)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OMode {
    Rule,
    Direct,
}
impl OMode {
    fn as_str(self) -> &'static str {
        match self {
            Self::Rule => "rule",
            Self::Direct => "direct",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum OTarget {
    Direct,
    Reject,
    Declared(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum ORuleSpec {
    Match,
    Domain(String),
    Suffix(String),
    Keyword(String),
    Cidr4(Ipv4Addr, u8),
    Cidr6(Ipv6Addr, u8),
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ModelRule {
    spec: ORuleSpec,
    target: OTarget,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct OBound {
    name: String,
    kind: String,
    group: bool,
}

#[derive(Clone, Debug)]
struct ModelConfig {
    mode: OMode,
    mixed_port: u16,
    bind: IpAddr,
    log_level: &'static str,
    proxies: Vec<OBound>,
    groups: Vec<OBound>,
    rules: Vec<ModelRule>,
    ignored: BTreeSet<String>,
}

/// Render a YAML double-quoted scalar. The generated policy models only use
/// printable ASCII; explicit error cases may contain tabs/newlines/controls.
fn yaml_dq(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 || c == '\u{7f}' => {
                write!(out, "\\x{:02x}", c as u32).unwrap();
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn styled_word(word: &str, salt: usize) -> String {
    match salt % 4 {
        0 => word.to_ascii_uppercase(),
        1 => word.to_ascii_lowercase(),
        2 => word
            .chars()
            .enumerate()
            .map(|(i, c)| {
                if i % 2 == 0 {
                    c.to_ascii_uppercase()
                } else {
                    c.to_ascii_lowercase()
                }
            })
            .collect(),
        _ => word.to_ascii_uppercase(),
    }
}

fn v4_host_mask(prefix: u8) -> u32 {
    if prefix >= 32 {
        0
    } else if prefix == 0 {
        u32::MAX
    } else {
        (1u32 << (32 - prefix)) - 1
    }
}

fn v6_host_mask(prefix: u8) -> u128 {
    if prefix >= 128 {
        0
    } else if prefix == 0 {
        u128::MAX
    } else {
        (1u128 << (128 - prefix)) - 1
    }
}

fn render_rule(rule: &ModelRule, salt: usize) -> String {
    let target = match &rule.target {
        OTarget::Direct => styled_word("DIRECT", salt),
        OTarget::Reject => styled_word("REJECT", salt),
        OTarget::Declared(name) => name.clone(),
    };
    let (kind, value, option): (&str, String, Option<&str>) = match &rule.spec {
        ORuleSpec::Match => {
            return format!("MATCH{}{target}", if salt % 3 == 1 { ", " } else { "," })
        }
        ORuleSpec::Domain(v) | ORuleSpec::Suffix(v) => {
            let kind = match rule.spec {
                ORuleSpec::Domain(_) => "DOMAIN",
                _ => "DOMAIN-SUFFIX",
            };
            let value = match salt % 4 {
                0 => v.clone(),
                1 => v.to_ascii_uppercase(),
                2 => format!(".{}.", v.to_ascii_uppercase()),
                _ => format!("{v}.."),
            };
            (kind, value, None)
        }
        ORuleSpec::Keyword(v) => {
            let value = match salt % 4 {
                0 => v.clone(),
                1 => v.to_ascii_uppercase(),
                2 => format!(".{}", v.to_ascii_uppercase()),
                _ => v.to_ascii_uppercase(),
            };
            ("DOMAIN-KEYWORD", value, None)
        }
        ORuleSpec::Cidr4(net, prefix) => {
            let addr = match salt % 3 {
                1 => Ipv4Addr::from(u32::from(*net) | v4_host_mask(*prefix)),
                2 => Ipv4Addr::from(u32::from(*net) | v4_host_mask(*prefix)),
                _ => *net,
            };
            let text = if salt % 3 == 2 {
                addr.to_string().to_ascii_uppercase()
            } else {
                addr.to_string()
            };
            let opt = if salt.is_multiple_of(2) {
                "no-resolve"
            } else {
                "NO-RESOLVE"
            };
            ("IP-CIDR", format!("{text}/{prefix}"), Some(opt))
        }
        ORuleSpec::Cidr6(net, prefix) => {
            let addr = match salt % 3 {
                1 => Ipv6Addr::from(u128::from(*net) | v6_host_mask(*prefix)),
                2 => Ipv6Addr::from(u128::from(*net) | v6_host_mask(*prefix)),
                _ => *net,
            };
            let text = if salt % 3 == 2 {
                addr.to_string().to_ascii_uppercase()
            } else {
                addr.to_string()
            };
            let opt = if salt.is_multiple_of(2) {
                "no-resolve"
            } else {
                "NO-RESOLVE"
            };
            ("IP-CIDR6", format!("{text}/{prefix}"), Some(opt))
        }
    };
    let k = styled_word(kind, salt);
    match option {
        Some(opt) => {
            if salt % 3 == 1 {
                format!(" {k} , {value} , {target} , {opt} ")
            } else {
                format!("{k},{value},{target},{opt}")
            }
        }
        None => {
            if salt % 3 == 1 {
                format!(" {k} , {value} , {target} ")
            } else {
                format!("{k},{value},{target}")
            }
        }
    }
}

impl ModelConfig {
    fn render(&self) -> String {
        let mut out = String::new();
        writeln!(out, "mode: {}", self.mode.as_str()).unwrap();
        writeln!(out, "mixed-port: {}", self.mixed_port).unwrap();
        writeln!(out, "bind-address: {}", yaml_dq(&self.bind.to_string())).unwrap();
        writeln!(out, "allow-lan: false").unwrap();
        writeln!(out, "ipv6: true").unwrap();
        writeln!(out, "log-level: {}", self.log_level).unwrap();
        for (i, key) in self.ignored.iter().enumerate() {
            writeln!(out, "{key}: 'unused-{i}'").unwrap();
        }
        if !self.proxies.is_empty() {
            writeln!(out, "proxies:").unwrap();
            for p in &self.proxies {
                writeln!(out, "  - name: {}", yaml_dq(&p.name)).unwrap();
                writeln!(out, "    type: {}", yaml_dq(&p.kind)).unwrap();
            }
        }
        if !self.groups.is_empty() {
            writeln!(out, "proxy-groups:").unwrap();
            for g in &self.groups {
                writeln!(out, "  - name: {}", yaml_dq(&g.name)).unwrap();
                writeln!(out, "    type: {}", yaml_dq(&g.kind)).unwrap();
            }
        }
        if !self.rules.is_empty() {
            writeln!(out, "rules:").unwrap();
            for (i, rule) in self.rules.iter().enumerate() {
                let raw = render_rule(rule, i);
                writeln!(out, "  - {}", yaml_dq(&raw)).unwrap();
            }
        }
        out
    }
}

// ---------------------------------------------------------------------------
// Independent oracle: prefix arithmetic, normalization, summaries and routing
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OAction {
    Direct,
    Reject,
    UnsupportedTarget,
}

#[derive(Clone, Copy, Debug)]
enum OracleCidr {
    V4(Ipv4Addr, u8),
    V6(Ipv6Addr, u8),
}

#[derive(Clone, Debug)]
struct OracleRule {
    one_based: usize,
    kind: &'static str,
    value: Option<String>,
    target: String,
    action: OAction,
    no_resolve: bool,
    cidr: Option<OracleCidr>,
}

#[derive(Clone, Debug)]
struct OracleConfig {
    mode: &'static str,
    mixed_port: u16,
    bind_address: String,
    log_level: String,
    rules: Vec<OracleRule>,
    declared: Vec<(String, String, bool)>,
    ignored: Vec<String>,
    warnings: Vec<String>,
}

fn mask_v4(addr: u32, prefix: u8) -> u32 {
    let mask = if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix)
    };
    addr & mask
}

fn mask_v6(addr: u128, prefix: u8) -> u128 {
    let mask = if prefix == 0 {
        0
    } else {
        u128::MAX << (128 - prefix)
    };
    addr & mask
}

fn oracle_compile(model: &ModelConfig) -> OracleConfig {
    let mut rules = Vec::with_capacity(model.rules.len());
    for (i, mr) in model.rules.iter().enumerate() {
        let (target, action) = match &mr.target {
            OTarget::Direct => ("DIRECT".to_string(), OAction::Direct),
            OTarget::Reject => ("REJECT".to_string(), OAction::Reject),
            OTarget::Declared(name) => {
                let exists = model
                    .proxies
                    .iter()
                    .chain(model.groups.iter())
                    .any(|d| d.name == *name);
                assert!(exists, "invalid model: target {name} is not declared");
                (name.clone(), OAction::UnsupportedTarget)
            }
        };
        let (kind, value, cidr, no_resolve): (
            &'static str,
            Option<String>,
            Option<OracleCidr>,
            bool,
        ) = match &mr.spec {
            ORuleSpec::Match => ("MATCH", None, None, false),
            ORuleSpec::Domain(v) => ("DOMAIN", Some(v.to_ascii_lowercase()), None, false),
            ORuleSpec::Suffix(v) => ("DOMAIN-SUFFIX", Some(v.to_ascii_lowercase()), None, false),
            ORuleSpec::Keyword(v) => ("DOMAIN-KEYWORD", Some(v.to_ascii_lowercase()), None, false),
            ORuleSpec::Cidr4(net, prefix) => {
                assert!(*prefix <= 32);
                let canonical = Ipv4Addr::from(mask_v4(u32::from(*net), *prefix));
                let c = OracleCidr::V4(canonical, *prefix);
                (
                    "IP-CIDR",
                    Some(format!("{canonical}/{prefix}")),
                    Some(c),
                    true,
                )
            }
            ORuleSpec::Cidr6(net, prefix) => {
                assert!(*prefix <= 128);
                let canonical = Ipv6Addr::from(mask_v6(u128::from(*net), *prefix));
                let c = OracleCidr::V6(canonical, *prefix);
                (
                    "IP-CIDR6",
                    Some(format!("{canonical}/{prefix}")),
                    Some(c),
                    true,
                )
            }
        };
        rules.push(OracleRule {
            one_based: i + 1,
            kind,
            value,
            target,
            action,
            no_resolve,
            cidr,
        });
    }
    let mut declared = Vec::new();
    for p in &model.proxies {
        declared.push((p.name.clone(), p.kind.to_ascii_lowercase(), false));
    }
    for g in &model.groups {
        declared.push((g.name.clone(), g.kind.to_ascii_lowercase(), true));
    }
    let ignored: Vec<String> = model.ignored.iter().cloned().collect();
    let mut warnings = Vec::new();
    for section in &ignored {
        warnings.push(format!("section '{section}' is not consumed by Yone v0.1"));
    }
    let proxy_count = model.proxies.len();
    let group_count = model.groups.len();
    if proxy_count > 0 {
        let noun = if proxy_count == 1 {
            "definition"
        } else {
            "definitions"
        };
        warnings.push(format!(
            "{proxy_count} proxy {noun} parsed as declarations only; selecting one returns UNSUPPORTED_TARGET"
        ));
    }
    if group_count > 0 {
        let noun = if group_count == 1 { "group" } else { "groups" };
        warnings.push(format!(
            "{group_count} proxy {noun} parsed as declarations only; selecting one returns UNSUPPORTED_TARGET"
        ));
    }
    OracleConfig {
        mode: model.mode.as_str(),
        mixed_port: model.mixed_port,
        bind_address: model.bind.to_string(),
        log_level: model.log_level.to_string(),
        rules,
        declared,
        ignored,
        warnings,
    }
}

fn v4_in_prefix(network: Ipv4Addr, prefix: u8, address: Ipv4Addr) -> bool {
    let p = u32::from(prefix);
    p == 0 || ((u32::from(network) ^ u32::from(address)) >> (32 - p)) == 0
}

fn v6_in_prefix(network: Ipv6Addr, prefix: u8, address: Ipv6Addr) -> bool {
    let p = u32::from(prefix);
    p == 0 || ((u128::from(network) ^ u128::from(address)) >> (128 - p)) == 0
}

#[derive(Debug, PartialEq, Eq)]
struct ODecision {
    action: OAction,
    target: String,
    rule: String,
    rule_index: Option<usize>,
    host: String,
    port: u16,
}

const INVALID_HOST: &str = "INVALID_HOST";

/// Independent host normalization. This is the strict spelling of the public
/// contract: brackets are IPv6 syntax, at most one root dot is accepted, and a
/// domain is lower-case ASCII labels without empty labels.
fn oracle_normalize_host(input: &str) -> Result<String, (&'static str, &'static str)> {
    let trimmed = input.trim();
    if trimmed.is_empty() || trimmed.len() > 255 {
        return Err((INVALID_HOST, "destination host is empty or too long"));
    }
    if trimmed.starts_with('[') || trimmed.ends_with(']') {
        let inner = trimmed
            .strip_prefix('[')
            .and_then(|v| v.strip_suffix(']'))
            .ok_or((INVALID_HOST, "malformed bracketed IPv6 host"))?;
        return inner
            .parse::<Ipv6Addr>()
            .map(|ip| ip.to_string())
            .map_err(|_| (INVALID_HOST, "bracketed host must be an IPv6 literal"));
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Ok(ip.to_string());
    }
    let lowered = trimmed.to_ascii_lowercase();
    if lowered.ends_with("..") {
        return Err((
            INVALID_HOST,
            "destination domain contains unsupported characters or empty labels",
        ));
    }
    let domain = lowered.strip_suffix('.').unwrap_or(&lowered).to_string();
    if domain.is_empty() || domain.len() > 253 {
        return Err((INVALID_HOST, "destination domain is empty or too long"));
    }
    let valid = domain
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'));
    if !valid || domain.contains("..") || domain.starts_with('.') {
        return Err((
            INVALID_HOST,
            "destination domain contains unsupported characters or empty labels",
        ));
    }
    Ok(domain)
}

fn oracle_decide(
    oracle: &OracleConfig,
    input: &str,
    port: u16,
) -> Result<ODecision, (&'static str, &'static str)> {
    let host = oracle_normalize_host(input)?;
    if port == 0 {
        return Err((
            "INVALID_PORT",
            "destination port must be between 1 and 65535",
        ));
    }
    if oracle.mode == "direct" {
        return Ok(ODecision {
            action: OAction::Direct,
            target: "DIRECT".to_string(),
            rule: "mode:direct".to_string(),
            rule_index: None,
            host,
            port,
        });
    }
    let literal = host.parse::<IpAddr>().ok();
    for rule in &oracle.rules {
        let hit = match (&rule.cidr, &rule.value, rule.kind) {
            (Some(OracleCidr::V4(net, prefix)), _, _) => {
                matches!(literal, Some(IpAddr::V4(a)) if v4_in_prefix(*net, *prefix, a))
            }
            (Some(OracleCidr::V6(net, prefix)), _, _) => {
                matches!(literal, Some(IpAddr::V6(a)) if v6_in_prefix(*net, *prefix, a))
            }
            (None, Some(value), "DOMAIN") => host == *value,
            (None, Some(value), "DOMAIN-SUFFIX") => {
                host == *value
                    || host
                        .strip_suffix(value.as_str())
                        .is_some_and(|prefix| prefix.ends_with('.'))
            }
            (None, Some(value), "DOMAIN-KEYWORD") => host.contains(value.as_str()),
            (None, None, "MATCH") => true,
            _ => unreachable!("oracle rule shape mismatch"),
        };
        if hit {
            let rule_text = match &rule.value {
                Some(v) => format!("{},{},{}", rule.kind, v, rule.target),
                None => format!("{},{}", rule.kind, rule.target),
            };
            return Ok(ODecision {
                action: rule.action,
                target: rule.target.clone(),
                rule: rule_text,
                rule_index: Some(rule.one_based),
                host,
                port,
            });
        }
    }
    Err((
        "NO_MATCHING_RULE",
        "no rule matched and no terminal MATCH rule was present",
    ))
}

// ---------------------------------------------------------------------------
// Comparison harness
// ---------------------------------------------------------------------------

fn action_name(action: &Action) -> &'static str {
    match action {
        Action::Direct => "DIRECT",
        Action::Reject => "REJECT",
        Action::UnsupportedTarget => "UNSUPPORTED_TARGET",
        Action::NamedProxy => "NAMED_PROXY",
    }
}

fn oaction_name(action: OAction) -> &'static str {
    match action {
        OAction::Direct => "DIRECT",
        OAction::Reject => "REJECT",
        OAction::UnsupportedTarget => "UNSUPPORTED_TARGET",
    }
}

fn check_summary(actual: &ConfigSummary, expected: &OracleConfig) -> Result<(), String> {
    if actual.mode != expected.mode {
        return Err(format!(
            "summary.mode: expected {:?}, got {:?}",
            expected.mode, actual.mode
        ));
    }
    if actual.mixed_port != expected.mixed_port {
        return Err(format!(
            "summary.mixed_port: expected {}, got {}",
            expected.mixed_port, actual.mixed_port
        ));
    }
    if actual.bind_address != expected.bind_address {
        return Err(format!(
            "summary.bind_address: expected {:?}, got {:?}",
            expected.bind_address, actual.bind_address
        ));
    }
    if actual.log_level != expected.log_level {
        return Err(format!(
            "summary.log_level: expected {:?}, got {:?}",
            expected.log_level, actual.log_level
        ));
    }
    if actual.rule_count != expected.rules.len() {
        return Err(format!(
            "summary.rule_count: expected {}, got {}",
            expected.rules.len(),
            actual.rule_count
        ));
    }
    if actual.rules.len() != expected.rules.len() {
        return Err(format!(
            "summary.rules.len(): expected {}, got {}",
            expected.rules.len(),
            actual.rules.len()
        ));
    }
    for (pos, (got, want)) in actual.rules.iter().zip(expected.rules.iter()).enumerate() {
        let fields = (
            ("index", got.index.to_string(), want.one_based.to_string()),
            ("kind", got.kind.clone(), want.kind.to_string()),
            (
                "value",
                format!("{:?}", got.value),
                format!("{:?}", want.value),
            ),
            ("target", got.target.clone(), want.target.clone()),
            (
                "action",
                action_name(&got.action).to_string(),
                oaction_name(want.action).to_string(),
            ),
            (
                "no_resolve",
                got.no_resolve.to_string(),
                want.no_resolve.to_string(),
            ),
        );
        for (name, lhs, rhs) in [fields.0, fields.1, fields.2, fields.3, fields.4, fields.5] {
            if lhs != rhs {
                return Err(format!(
                    "summary.rules[{pos}].{name}: expected {rhs}, got {lhs}"
                ));
            }
        }
    }
    let declared: Vec<(String, String, bool)> = actual
        .declared_outbounds
        .iter()
        .map(|d| (d.name.clone(), d.kind.clone(), d.group))
        .collect();
    if declared != expected.declared {
        return Err(format!(
            "summary.declared_outbounds: expected {:?}, got {:?}",
            expected.declared, declared
        ));
    }
    if actual.ignored_sections != expected.ignored {
        return Err(format!(
            "summary.ignored_sections: expected {:?}, got {:?}",
            expected.ignored, actual.ignored_sections
        ));
    }
    if actual.warnings != expected.warnings {
        return Err(format!(
            "summary.warnings: expected {:?}, got {:?}",
            expected.warnings, actual.warnings
        ));
    }
    Ok(())
}

fn parse_for_model(yaml: &str) -> Result<Config, String> {
    match parse_config(yaml) {
        Ok(cfg) => Ok(cfg),
        Err(e) => Err(format!("parse_config unexpectedly failed: {e:?}")),
    }
}

fn check_model(label: &str, model: &ModelConfig) -> Result<Config, String> {
    let yaml = model.render();
    let cfg = parse_for_model(&yaml).map_err(|e| format!("{label}: {e}\n--- YAML ---\n{yaml}"))?;
    let expected = oracle_compile(model);
    check_summary(&cfg.summary(), &expected)
        .map_err(|e| format!("{label}: {e}\n--- YAML ---\n{yaml}"))?;
    Ok(cfg)
}

fn check_decision(
    cfg: &Config,
    oracle: &OracleConfig,
    host: &str,
    port: u16,
) -> Result<(), String> {
    let actual = cfg.decide(host, port);
    let expected = oracle_decide(oracle, host, port);
    match (actual, expected) {
        (Ok(got), Ok(want)) => {
            let got_action = action_name(&got.action).to_string();
            let want_action = oaction_name(want.action).to_string();
            let comparisons = [
                ("action", got_action, want_action),
                ("target", got.target.clone(), want.target.clone()),
                ("rule", got.rule.clone(), want.rule.clone()),
                (
                    "rule_index",
                    format!("{:?}", got.rule_index),
                    format!("{:?}", want.rule_index),
                ),
                ("host", got.host.clone(), want.host.clone()),
                ("port", got.port.to_string(), want.port.to_string()),
            ];
            for (name, lhs, rhs) in comparisons {
                if lhs != rhs {
                    return Err(format!(
                        "host={host:?} port={port}: decision.{name}: expected {rhs}, got {lhs}"
                    ));
                }
            }
            Ok(())
        }
        (Err(got), Err((code, message))) => {
            if got.code != code || got.message != message {
                return Err(format!(
                    "host={host:?} port={port}: route error expected ({code}, {message:?}), got {:?}",
                    got
                ));
            }
            Ok(())
        }
        (Ok(got), Err((code, message))) => Err(format!(
            "host={host:?} port={port}: expected route error {code} ({message}), got {got:?}"
        )),
        (Err(got), Ok(want)) => Err(format!(
            "host={host:?} port={port}: expected decision {want:?}, got route error {got:?}"
        )),
    }
}

fn model(mode: OMode, rules: Vec<ModelRule>) -> ModelConfig {
    ModelConfig {
        mode,
        mixed_port: 7890,
        bind: IpAddr::V4(Ipv4Addr::LOCALHOST),
        log_level: "info",
        proxies: Vec::new(),
        groups: Vec::new(),
        rules,
        ignored: BTreeSet::new(),
    }
}

fn rule(spec: ORuleSpec, target: OTarget) -> ModelRule {
    ModelRule { spec, target }
}

fn direct_rule(spec: ORuleSpec) -> ModelRule {
    rule(spec, OTarget::Direct)
}

fn reject_rule(spec: ORuleSpec) -> ModelRule {
    rule(spec, OTarget::Reject)
}

fn fields(
    cfg: &Config,
    host: &str,
    port: u16,
) -> (Action, String, String, Option<usize>, String, u16) {
    let d = cfg
        .decide(host, port)
        .unwrap_or_else(|e| panic!("decide({host:?}, {port}) failed: {e:?}"));
    (d.action, d.target, d.rule, d.rule_index, d.host, d.port)
}

#[test]
fn independent_oracle_explicit_policy_table() {
    let mut m = model(
        OMode::Rule,
        vec![
            direct_rule(ORuleSpec::Domain("api.example.com".into())),
            reject_rule(ORuleSpec::Suffix("example.com".into())),
            rule(
                ORuleSpec::Suffix("example.org".into()),
                OTarget::Declared("edge-a".into()),
            ),
            reject_rule(ORuleSpec::Keyword("tracker".into())),
            direct_rule(ORuleSpec::Cidr4(Ipv4Addr::new(10, 20, 0, 0), 16)),
            rule(
                ORuleSpec::Cidr4(Ipv4Addr::new(192, 0, 2, 0), 24),
                OTarget::Declared("edge-b".into()),
            ),
            reject_rule(ORuleSpec::Cidr6("2001:db8:abcd::".parse().unwrap(), 48)),
            rule(
                ORuleSpec::Keyword("telemetry".into()),
                OTarget::Declared("egress".into()),
            ),
            direct_rule(ORuleSpec::Match),
        ],
    );
    m.mixed_port = 1080;
    m.bind = IpAddr::V6(Ipv6Addr::LOCALHOST);
    m.log_level = "warning";
    m.proxies = vec![
        OBound {
            name: "edge-a".into(),
            kind: "trojan".into(),
            group: false,
        },
        OBound {
            name: "edge-b".into(),
            kind: "socks5".into(),
            group: false,
        },
    ];
    m.groups = vec![OBound {
        name: "egress".into(),
        kind: "select".into(),
        group: true,
    }];
    m.ignored.insert("tun".into());
    m.ignored.insert("dns".into());

    let oracle = oracle_compile(&m);
    let cfg = check_model("explicit rich policy", &m).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(cfg.summary().ignored_sections, ["dns", "tun"]);

    use OAction::{Direct, Reject, UnsupportedTarget};
    let cases: [(&str, u16, OAction, &str, &str, usize, &str); 25] = [
        (
            "API.EXAMPLE.COM.",
            443,
            Direct,
            "DIRECT",
            "DOMAIN,api.example.com,DIRECT",
            1,
            "api.example.com",
        ),
        (
            "deep.api.example.com",
            443,
            Reject,
            "REJECT",
            "DOMAIN-SUFFIX,example.com,REJECT",
            2,
            "deep.api.example.com",
        ),
        (
            "example.com",
            443,
            Reject,
            "REJECT",
            "DOMAIN-SUFFIX,example.com,REJECT",
            2,
            "example.com",
        ),
        (
            "a.b.example.com",
            8443,
            Reject,
            "REJECT",
            "DOMAIN-SUFFIX,example.com,REJECT",
            2,
            "a.b.example.com",
        ),
        (
            "notexample.com",
            443,
            Direct,
            "DIRECT",
            "MATCH,DIRECT",
            9,
            "notexample.com",
        ),
        (
            "badexample.com",
            443,
            Direct,
            "DIRECT",
            "MATCH,DIRECT",
            9,
            "badexample.com",
        ),
        (
            "example.org",
            443,
            UnsupportedTarget,
            "edge-a",
            "DOMAIN-SUFFIX,example.org,edge-a",
            3,
            "example.org",
        ),
        (
            "telemetry.example.org",
            443,
            UnsupportedTarget,
            "edge-a",
            "DOMAIN-SUFFIX,example.org,edge-a",
            3,
            "telemetry.example.org",
        ),
        (
            "sub.example.org.",
            80,
            UnsupportedTarget,
            "edge-a",
            "DOMAIN-SUFFIX,example.org,edge-a",
            3,
            "sub.example.org",
        ),
        (
            "example.org.evil",
            443,
            Direct,
            "DIRECT",
            "MATCH,DIRECT",
            9,
            "example.org.evil",
        ),
        (
            "tracker.example.net",
            443,
            Reject,
            "REJECT",
            "DOMAIN-KEYWORD,tracker,REJECT",
            4,
            "tracker.example.net",
        ),
        (
            "my-tracker-cdn.example.net",
            443,
            Reject,
            "REJECT",
            "DOMAIN-KEYWORD,tracker,REJECT",
            4,
            "my-tracker-cdn.example.net",
        ),
        (
            "tracker.example.com",
            443,
            Reject,
            "REJECT",
            "DOMAIN-SUFFIX,example.com,REJECT",
            2,
            "tracker.example.com",
        ),
        (
            "telemetry.acme.test",
            443,
            UnsupportedTarget,
            "egress",
            "DOMAIN-KEYWORD,telemetry,egress",
            8,
            "telemetry.acme.test",
        ),
        (
            "mytelemetry.example",
            443,
            UnsupportedTarget,
            "egress",
            "DOMAIN-KEYWORD,telemetry,egress",
            8,
            "mytelemetry.example",
        ),
        (
            "telemetry.example.com",
            443,
            Reject,
            "REJECT",
            "DOMAIN-SUFFIX,example.com,REJECT",
            2,
            "telemetry.example.com",
        ),
        (
            "10.20.0.0",
            80,
            Direct,
            "DIRECT",
            "IP-CIDR,10.20.0.0/16,DIRECT",
            5,
            "10.20.0.0",
        ),
        (
            "10.20.255.255",
            80,
            Direct,
            "DIRECT",
            "IP-CIDR,10.20.0.0/16,DIRECT",
            5,
            "10.20.255.255",
        ),
        (
            "10.20.30.40",
            80,
            Direct,
            "DIRECT",
            "IP-CIDR,10.20.0.0/16,DIRECT",
            5,
            "10.20.30.40",
        ),
        (
            "10.21.0.1",
            80,
            Direct,
            "DIRECT",
            "MATCH,DIRECT",
            9,
            "10.21.0.1",
        ),
        (
            "192.0.2.0",
            443,
            UnsupportedTarget,
            "edge-b",
            "IP-CIDR,192.0.2.0/24,edge-b",
            6,
            "192.0.2.0",
        ),
        (
            "192.0.2.200",
            443,
            UnsupportedTarget,
            "edge-b",
            "IP-CIDR,192.0.2.0/24,edge-b",
            6,
            "192.0.2.200",
        ),
        (
            "2001:db8:abcd:1234::1",
            443,
            Reject,
            "REJECT",
            "IP-CIDR6,2001:db8:abcd::/48,REJECT",
            7,
            "2001:db8:abcd:1234::1",
        ),
        (
            "[2001:0DB8:ABCD::1]",
            443,
            Reject,
            "REJECT",
            "IP-CIDR6,2001:db8:abcd::/48,REJECT",
            7,
            "2001:db8:abcd::1",
        ),
        (
            "010.20.30.40",
            80,
            Direct,
            "DIRECT",
            "MATCH,DIRECT",
            9,
            "010.20.30.40",
        ),
    ];
    for (host, port, action, target, rule_text, index, normalized) in cases {
        let wanted = ODecision {
            action,
            target: target.to_string(),
            rule: rule_text.to_string(),
            rule_index: Some(index),
            host: normalized.to_string(),
            port,
        };
        assert_eq!(
            oracle_decide(&oracle, host, port),
            Ok(wanted),
            "oracle self-check for {host:?}"
        );
        check_decision(&cfg, &oracle, host, port).unwrap_or_else(|e| panic!("explicit table: {e}"));
        let (got_action, got_target, got_rule, got_index, got_host, got_port) =
            fields(&cfg, host, port);
        assert_eq!(action_name(&got_action), oaction_name(action), "{host:?}");
        assert_eq!(got_target, target, "{host:?}");
        assert_eq!(got_rule, rule_text, "{host:?}");
        assert_eq!(got_index, Some(index), "{host:?}");
        assert_eq!(got_host, normalized, "{host:?}");
        assert_eq!(got_port, port, "{host:?}");
    }
    check_decision(&cfg, &oracle, "2001:db8:abce::1", 443).unwrap();
    let other = cfg.decide("2001:db8:abce::1", 443).unwrap();
    assert_eq!(
        (other.action, other.rule_index, other.host.as_str()),
        (Action::Direct, Some(9), "2001:db8:abce::1")
    );
    for bad in [
        "",
        "   ",
        "exa mple.com",
        "tracker..example.net",
        ".leading.example",
    ] {
        check_decision(&cfg, &oracle, bad, 443)
            .unwrap_or_else(|e| panic!("invalid host table: {e}"));
    }
    let dns = cfg.decide("tracker.example.net", 0).unwrap_err();
    assert_eq!(dns.code, "INVALID_PORT");
    let both_bad = cfg.decide("exa mple.com", 0).unwrap_err();
    assert_eq!(
        both_bad.code, "INVALID_HOST",
        "host validation precedes port validation"
    );
}

#[test]
fn rule_order_is_first_match_and_shadows_only_matching_rules() {
    let mut first = model(
        OMode::Rule,
        vec![
            direct_rule(ORuleSpec::Keyword("overlap".into())),
            reject_rule(ORuleSpec::Suffix("overlap.test".into())),
            rule(
                ORuleSpec::Domain("overlap.test".into()),
                OTarget::Declared("declared-a".into()),
            ),
            reject_rule(ORuleSpec::Cidr4(Ipv4Addr::new(198, 51, 100, 0), 24)),
            direct_rule(ORuleSpec::Cidr4(Ipv4Addr::new(198, 51, 100, 42), 32)),
            reject_rule(ORuleSpec::Match),
        ],
    );
    first.proxies.push(OBound {
        name: "declared-a".into(),
        kind: "http".into(),
        group: false,
    });
    let cfg_first = check_model("order A", &first).unwrap();
    let o_first = oracle_compile(&first);
    for host in ["overlap.test", "x.overlap.test", "overlap.test.evil"] {
        check_decision(&cfg_first, &o_first, host, 80).unwrap();
        let (action, _, rule, index, _, _) = fields(&cfg_first, host, 80);
        assert_eq!(
            (action, rule.as_str(), index),
            (Action::Direct, "DOMAIN-KEYWORD,overlap,DIRECT", Some(1)),
            "{host}"
        );
    }
    for host in ["198.51.100.42", "198.51.100.43", "198.51.100.255"] {
        check_decision(&cfg_first, &o_first, host, 80).unwrap();
        let (action, target, rule, index, _, _) = fields(&cfg_first, host, 80);
        assert_eq!(
            (action, target.as_str(), rule.as_str(), index),
            (
                Action::Reject,
                "REJECT",
                "IP-CIDR,198.51.100.0/24,REJECT",
                Some(4)
            ),
            "{host}"
        );
    }

    let mut second = first.clone();
    second.rules = vec![
        reject_rule(ORuleSpec::Suffix("overlap.test".into())),
        rule(
            ORuleSpec::Domain("overlap.test".into()),
            OTarget::Declared("declared-a".into()),
        ),
        direct_rule(ORuleSpec::Keyword("overlap".into())),
        direct_rule(ORuleSpec::Cidr4(Ipv4Addr::new(198, 51, 100, 42), 32)),
        reject_rule(ORuleSpec::Cidr4(Ipv4Addr::new(198, 51, 100, 0), 24)),
        reject_rule(ORuleSpec::Match),
    ];
    let cfg_second = check_model("order B", &second).unwrap();
    let o_second = oracle_compile(&second);
    for host in ["overlap.test", "OVERLAP.TEST."] {
        check_decision(&cfg_second, &o_second, host, 80).unwrap();
        let d = cfg_second.decide(host, 80).unwrap();
        assert_eq!(
            (d.action, d.rule.as_str(), d.rule_index),
            (Action::Reject, "DOMAIN-SUFFIX,overlap.test,REJECT", Some(1)),
            "{host}"
        );
        assert_eq!(d.target, "REJECT");
    }
    check_decision(&cfg_second, &o_second, "overlap.test.evil", 80).unwrap();
    let d = cfg_second.decide("overlap.test.evil", 80).unwrap();
    assert_eq!(
        (d.action, d.target.as_str(), d.rule.as_str(), d.rule_index),
        (
            Action::Direct,
            "DIRECT",
            "DOMAIN-KEYWORD,overlap,DIRECT",
            Some(3)
        )
    );
    check_decision(&cfg_second, &o_second, "198.51.100.42", 80).unwrap();
    let d = cfg_second.decide("198.51.100.42", 80).unwrap();
    assert_eq!(
        (d.action, d.rule.as_str(), d.rule_index),
        (Action::Direct, "IP-CIDR,198.51.100.42/32,DIRECT", Some(4))
    );
    check_decision(&cfg_second, &o_second, "198.51.100.43", 80).unwrap();
    let d = cfg_second.decide("198.51.100.43", 80).unwrap();
    assert_eq!(
        (d.action, d.rule.as_str(), d.rule_index),
        (Action::Reject, "IP-CIDR,198.51.100.0/24,REJECT", Some(5))
    );
    // A shadowed declared target never surfaces; moving it first exposes UNSUPPORTED_TARGET.
    let (action, target, _, index, _, _) = fields(&cfg_second, "overlap.test.evil", 80);
    assert_eq!(
        (action, target.as_str(), index),
        (Action::Direct, "DIRECT", Some(3))
    );
    let mut declared_first = second.clone();
    declared_first.rules.swap(0, 1);
    let cfg_decl = check_model("order C: declared target before suffix", &declared_first).unwrap();
    let o_decl = oracle_compile(&declared_first);
    check_decision(&cfg_decl, &o_decl, "overlap.test", 80).unwrap();
    let (action, target, rule, index, _, _) = fields(&cfg_decl, "overlap.test", 80);
    assert_eq!(
        (action, target.as_str(), rule.as_str(), index),
        (
            Action::UnsupportedTarget,
            "declared-a",
            "DOMAIN,overlap.test,declared-a",
            Some(1)
        )
    );
}

#[test]
fn domain_exact_matches_whole_normalized_host_only() {
    let m = model(
        OMode::Rule,
        vec![
            direct_rule(ORuleSpec::Domain("api.example.com".into())),
            reject_rule(ORuleSpec::Match),
        ],
    );
    let oracle = oracle_compile(&m);
    let cfg = check_model("DOMAIN exact", &m).unwrap();
    for host in [
        "api.example.com",
        "API.EXAMPLE.COM",
        "  Api.Example.Com.  ",
        "API.EXAMPLE.COM.",
    ] {
        check_decision(&cfg, &oracle, host, 443).unwrap();
        let (action, rule, index, normalized, _) = {
            let d = cfg.decide(host, 443).unwrap();
            (d.action, d.rule, d.rule_index, d.host, d.port)
        };
        assert_eq!(
            (action, rule.as_str(), index, normalized.as_str()),
            (
                Action::Direct,
                "DOMAIN,api.example.com,DIRECT",
                Some(1),
                "api.example.com"
            ),
            "{host:?}"
        );
    }
    for host in [
        "v2.api.example.com",
        "xapi.example.com",
        "api.example.com.evil",
        "api.example.commercial",
        "api.example.co",
        "api-example.com",
    ] {
        check_decision(&cfg, &oracle, host, 443).unwrap();
        let d = cfg.decide(host, 443).unwrap();
        assert_eq!(
            (d.action, d.rule.as_str(), d.rule_index),
            (Action::Reject, "MATCH,REJECT", Some(2)),
            "{host}"
        );
    }
}

#[test]
fn domain_suffix_matches_apex_and_label_boundaries_only() {
    let m = model(
        OMode::Rule,
        vec![
            reject_rule(ORuleSpec::Suffix("example.org".into())),
            direct_rule(ORuleSpec::Match),
        ],
    );
    let oracle = oracle_compile(&m);
    let cfg = check_model("DOMAIN-SUFFIX", &m).unwrap();
    for host in [
        "example.org",
        "EXAMPLE.ORG.",
        "a.example.org",
        "a.b.c.example.org",
        "  Deep.Sub.Example.Org. ",
    ] {
        check_decision(&cfg, &oracle, host, 443).unwrap();
        let d = cfg.decide(host, 443).unwrap();
        assert_eq!(
            (d.action, d.rule.as_str(), d.rule_index),
            (Action::Reject, "DOMAIN-SUFFIX,example.org,REJECT", Some(1)),
            "{host:?}"
        );
        assert!(
            d.host.ends_with(".example.org") || d.host == "example.org",
            "{host:?} normalized as {:?}",
            d.host
        );
    }
    for host in [
        "notexample.org",
        "badexample.org",
        "example.org.evil",
        "example.org.uk",
        "example.com",
        "example.or",
        "my-example.org",
        "example.org-extra",
        "xexample.org",
        "foo.example.org.evil",
    ] {
        check_decision(&cfg, &oracle, host, 443).unwrap();
        let d = cfg.decide(host, 443).unwrap();
        assert_eq!(
            (d.action, d.rule.as_str(), d.rule_index),
            (Action::Direct, "MATCH,DIRECT", Some(2)),
            "{host}"
        );
    }
}

#[test]
fn domain_keyword_is_case_insensitive_substring_with_significant_trailing_dot() {
    let m = model(
        OMode::Rule,
        vec![
            reject_rule(ORuleSpec::Keyword("telemetry.".into())),
            direct_rule(ORuleSpec::Keyword("telemetry".into())),
            reject_rule(ORuleSpec::Match),
        ],
    );
    let oracle = oracle_compile(&m);
    let cfg = check_model("DOMAIN-KEYWORD", &m).unwrap();
    for host in [
        "telemetry.evil",
        "TELEMETRY.EXAMPLE.COM",
        "x-telemetry.example",
        "a.telemetry.b.example",
    ] {
        check_decision(&cfg, &oracle, host, 443).unwrap();
        let d = cfg.decide(host, 443).unwrap();
        assert_eq!(
            (d.action, d.rule.as_str(), d.rule_index),
            (Action::Reject, "DOMAIN-KEYWORD,telemetry.,REJECT", Some(1)),
            "{host:?}"
        );
        assert_eq!(
            d.host,
            host.to_ascii_lowercase().trim_end_matches('.').to_string()
        );
    }
    for host in [
        "mytelemetryx.example",
        "telemetry",
        "telemetry.",
        "XTELEMETRYX.EXAMPLE.",
        "a-telemetry-cdn.test",
    ] {
        check_decision(&cfg, &oracle, host, 443).unwrap();
        let d = cfg.decide(host, 443).unwrap();
        assert_eq!(
            (d.action, d.rule.as_str(), d.rule_index),
            (Action::Direct, "DOMAIN-KEYWORD,telemetry,DIRECT", Some(2)),
            "{host:?}"
        );
    }
    for host in [
        "telemtry.example",
        "not-a-match.example",
        "not-tracking.example",
    ] {
        check_decision(&cfg, &oracle, host, 443).unwrap();
        let d = cfg.decide(host, 443).unwrap();
        assert_eq!(
            (d.action, d.rule_index),
            (Action::Reject, Some(3)),
            "{host:?}"
        );
    }
}

#[test]
fn ipv4_cidr_matches_only_ipv4_literals_at_prefix_boundaries() {
    let m = model(
        OMode::Rule,
        vec![
            reject_rule(ORuleSpec::Cidr4(Ipv4Addr::new(192, 0, 2, 128), 25)),
            direct_rule(ORuleSpec::Cidr4(Ipv4Addr::new(198, 51, 100, 77), 24)),
            reject_rule(ORuleSpec::Cidr4(Ipv4Addr::new(203, 0, 113, 9), 32)),
            direct_rule(ORuleSpec::Cidr4(Ipv4Addr::new(172, 16, 8, 9), 12)),
            direct_rule(ORuleSpec::Cidr4(Ipv4Addr::new(192, 168, 99, 5), 28)),
            direct_rule(ORuleSpec::Cidr4(Ipv4Addr::new(203, 0, 113, 5), 0)),
            reject_rule(ORuleSpec::Match),
        ],
    );
    let oracle = oracle_compile(&m);
    let cfg = check_model("IPv4 CIDR boundaries", &m).unwrap();
    // The rendered source spells host bits and an all-ones /0; summary and rules are canonical.
    let yaml = m.render();
    assert!(
        yaml.contains("172.16.8.9/12"),
        "host bits are deliberately non-canonical: {yaml}"
    );
    assert!(yaml.contains("192.168.99.15/28"), "{yaml}");
    assert!(yaml.contains("255.255.255.255/0"), "{yaml}");
    let rules = &cfg.summary().rules;
    assert_eq!(rules[1].value.as_deref(), Some("198.51.100.0/24"));
    assert_eq!(rules[3].value.as_deref(), Some("172.16.0.0/12"));
    assert_eq!(rules[4].value.as_deref(), Some("192.168.99.0/28"));
    assert_eq!(rules[5].value.as_deref(), Some("0.0.0.0/0"));
    for r in &rules[..rules.len() - 1] {
        assert!(
            r.no_resolve,
            "IP-CIDR must expose explicit no-resolve: {r:?}"
        );
    }
    assert_eq!(rules.last().unwrap().kind, "MATCH");

    let cases = [
        (
            "192.0.2.129",
            Action::Reject,
            "IP-CIDR,192.0.2.128/25,REJECT",
            1,
        ),
        (
            "192.0.2.255",
            Action::Reject,
            "IP-CIDR,192.0.2.128/25,REJECT",
            1,
        ),
        (
            "192.0.2.128",
            Action::Reject,
            "IP-CIDR,192.0.2.128/25,REJECT",
            1,
        ),
        ("192.0.2.127", Action::Direct, "IP-CIDR,0.0.0.0/0,DIRECT", 6),
        ("192.0.2.0", Action::Direct, "IP-CIDR,0.0.0.0/0,DIRECT", 6),
        ("192.0.3.128", Action::Direct, "IP-CIDR,0.0.0.0/0,DIRECT", 6),
        (
            "198.51.100.0",
            Action::Direct,
            "IP-CIDR,198.51.100.0/24,DIRECT",
            2,
        ),
        (
            "198.51.100.255",
            Action::Direct,
            "IP-CIDR,198.51.100.0/24,DIRECT",
            2,
        ),
        (
            "198.51.100.77",
            Action::Direct,
            "IP-CIDR,198.51.100.0/24,DIRECT",
            2,
        ),
        (
            "198.51.99.255",
            Action::Direct,
            "IP-CIDR,0.0.0.0/0,DIRECT",
            6,
        ),
        (
            "198.51.101.0",
            Action::Direct,
            "IP-CIDR,0.0.0.0/0,DIRECT",
            6,
        ),
        (
            "203.0.113.9",
            Action::Reject,
            "IP-CIDR,203.0.113.9/32,REJECT",
            3,
        ),
        ("203.0.113.8", Action::Direct, "IP-CIDR,0.0.0.0/0,DIRECT", 6),
        (
            "203.0.113.10",
            Action::Direct,
            "IP-CIDR,0.0.0.0/0,DIRECT",
            6,
        ),
        (
            "172.15.255.255",
            Action::Direct,
            "IP-CIDR,0.0.0.0/0,DIRECT",
            6,
        ),
        (
            "172.16.0.0",
            Action::Direct,
            "IP-CIDR,172.16.0.0/12,DIRECT",
            4,
        ),
        (
            "172.20.30.40",
            Action::Direct,
            "IP-CIDR,172.16.0.0/12,DIRECT",
            4,
        ),
        (
            "172.31.255.255",
            Action::Direct,
            "IP-CIDR,172.16.0.0/12,DIRECT",
            4,
        ),
        ("172.32.0.0", Action::Direct, "IP-CIDR,0.0.0.0/0,DIRECT", 6),
        (
            "192.168.99.0",
            Action::Direct,
            "IP-CIDR,192.168.99.0/28,DIRECT",
            5,
        ),
        (
            "192.168.99.15",
            Action::Direct,
            "IP-CIDR,192.168.99.0/28,DIRECT",
            5,
        ),
        (
            "192.168.99.16",
            Action::Direct,
            "IP-CIDR,0.0.0.0/0,DIRECT",
            6,
        ),
        (
            "192.168.98.15",
            Action::Direct,
            "IP-CIDR,0.0.0.0/0,DIRECT",
            6,
        ),
    ];
    for (host, action, rule, index) in cases {
        check_decision(&cfg, &oracle, host, 443).unwrap();
        let (got_action, _, got_rule, got_index, got_host, _) = fields(&cfg, host, 443);
        assert_eq!(
            (got_action, got_rule.as_str(), got_index),
            (action, rule, Some(index)),
            "{host}"
        );
        assert_eq!(got_host, host, "IPv4 Display spelling is already canonical");
    }
    // IP rules inspect only standard IPv4 literals: alternate numeric spellings
    // and domains are not resolved and therefore reach MATCH.
    for host in [
        "example.test",
        "999.0.2.128",
        "192.0.2.128.example",
        "2130706433",
        "0xc0000000",
    ] {
        check_decision(&cfg, &oracle, host, 443).unwrap();
        let d = cfg.decide(host, 443).unwrap();
        assert_eq!(
            (d.action, d.rule.as_str(), d.rule_index),
            (Action::Reject, "MATCH,REJECT", Some(7)),
            "{host}"
        );
    }
    for host in ["010.0.2.128", "192.0.2.0128", "192.168.099.5"] {
        check_decision(&cfg, &oracle, host, 443).unwrap();
        let d = cfg.decide(host, 443).unwrap();
        assert_eq!((d.action, d.rule_index, d.host.as_str()), (Action::Reject, Some(7), host), "leading-zero numeric spelling must stay a domain, not be reinterpreted as octal/decimal IPv4: {host}");
    }
    for host in ["2001:db8::1", "::ffff:192.0.2.128"] {
        check_decision(&cfg, &oracle, host, 443).unwrap();
        let d = cfg.decide(host, 443).unwrap();
        assert_eq!(
            (d.action, d.rule.as_str(), d.rule_index),
            (Action::Reject, "MATCH,REJECT", Some(7)),
            "{host}"
        );
    }
    assert_eq!(
        cfg.decide("192.0.2.128", 0).unwrap_err().code,
        "INVALID_PORT"
    );
    let err = cfg.decide("010.0.2.128", 0).unwrap_err();
    assert_eq!(
        err.code, "INVALID_PORT",
        "valid domain spelling still reaches port validation"
    );
}

#[test]
fn ipv6_cidr_prefix_boundaries_and_canonical_spelling() {
    let m = model(
        OMode::Rule,
        vec![
            reject_rule(ORuleSpec::Cidr6("2001:db8:abcd::".parse().unwrap(), 48)),
            direct_rule(ORuleSpec::Cidr6("2001:db8:2::1".parse().unwrap(), 128)),
            reject_rule(ORuleSpec::Cidr6("fe80::7".parse().unwrap(), 10)),
            direct_rule(ORuleSpec::Match),
        ],
    );
    let oracle = oracle_compile(&m);
    let cfg = check_model("IPv6 CIDR boundaries", &m).unwrap();
    let yaml = m.render();
    assert!(
        yaml.contains("FEBF:FFFF:FFFF:FFFF:FFFF:FFFF:FFFF:FFFF/10"),
        "{yaml}"
    );
    let rules = &cfg.summary().rules;
    assert_eq!(rules[0].value.as_deref(), Some("2001:db8:abcd::/48"));
    assert_eq!(rules[1].value.as_deref(), Some("2001:db8:2::1/128"));
    assert_eq!(rules[2].value.as_deref(), Some("fe80::/10"));
    assert!(rules[..rules.len() - 1].iter().all(|r| r.no_resolve));
    assert_eq!(rules.last().unwrap().kind, "MATCH");

    let cases = [
        (
            "2001:db8:abcd::",
            Action::Reject,
            "IP-CIDR6,2001:db8:abcd::/48,REJECT",
            1,
            "2001:db8:abcd::",
        ),
        (
            "2001:0DB8:ABCD:FFFF:FFFF:FFFF:FFFF:FFFF",
            Action::Reject,
            "IP-CIDR6,2001:db8:abcd::/48,REJECT",
            1,
            "2001:db8:abcd:ffff:ffff:ffff:ffff:ffff",
        ),
        (
            "[2001:0DB8:ABCD::1]",
            Action::Reject,
            "IP-CIDR6,2001:db8:abcd::/48,REJECT",
            1,
            "2001:db8:abcd::1",
        ),
        (
            "  [2001:db8:abcd:0:1:2:3:4]  ",
            Action::Reject,
            "IP-CIDR6,2001:db8:abcd::/48,REJECT",
            1,
            "2001:db8:abcd:0:1:2:3:4",
        ),
        (
            "2001:db8:abcc:ffff:ffff:ffff:ffff:ffff",
            Action::Direct,
            "MATCH,DIRECT",
            4,
            "2001:db8:abcc:ffff:ffff:ffff:ffff:ffff",
        ),
        (
            "2001:db8:abce::",
            Action::Direct,
            "MATCH,DIRECT",
            4,
            "2001:db8:abce::",
        ),
        (
            "2001:0db8:0002:0000:0000:0000:0000:0001",
            Action::Direct,
            "IP-CIDR6,2001:db8:2::1/128,DIRECT",
            2,
            "2001:db8:2::1",
        ),
        (
            "[2001:db8:2::1]",
            Action::Direct,
            "IP-CIDR6,2001:db8:2::1/128,DIRECT",
            2,
            "2001:db8:2::1",
        ),
        (
            "2001:db8:2::2",
            Action::Direct,
            "MATCH,DIRECT",
            4,
            "2001:db8:2::2",
        ),
        (
            "2001:db8:2::",
            Action::Direct,
            "MATCH,DIRECT",
            4,
            "2001:db8:2::",
        ),
        (
            "fe80::",
            Action::Reject,
            "IP-CIDR6,fe80::/10,REJECT",
            3,
            "fe80::",
        ),
        (
            "fe80::dead:beef",
            Action::Reject,
            "IP-CIDR6,fe80::/10,REJECT",
            3,
            "fe80::dead:beef",
        ),
        (
            "febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
            Action::Reject,
            "IP-CIDR6,fe80::/10,REJECT",
            3,
            "febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
        ),
        (
            "[FEBF::1]",
            Action::Reject,
            "IP-CIDR6,fe80::/10,REJECT",
            3,
            "febf::1",
        ),
        (
            "fe7f:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
            Action::Direct,
            "MATCH,DIRECT",
            4,
            "fe7f:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
        ),
        ("fec0::1", Action::Direct, "MATCH,DIRECT", 4, "fec0::1"),
        ("::1", Action::Direct, "MATCH,DIRECT", 4, "::1"),
        ("192.0.2.1", Action::Direct, "MATCH,DIRECT", 4, "192.0.2.1"),
    ];
    for (host, action, rule, index, normalized) in cases {
        check_decision(&cfg, &oracle, host, 443).unwrap();
        let (got_action, _, got_rule, got_index, got_host, _) = fields(&cfg, host, 443);
        assert_eq!(
            (got_action, got_rule.as_str(), got_index),
            (action, rule, Some(index)),
            "{host}"
        );
        assert_eq!(got_host, normalized, "{host}");
    }
}

#[test]
fn cidr_zero_prefix_catches_only_its_own_address_family() {
    let m = model(
        OMode::Rule,
        vec![
            reject_rule(ORuleSpec::Cidr6(Ipv6Addr::UNSPECIFIED, 0)),
            direct_rule(ORuleSpec::Match),
        ],
    );
    let oracle = oracle_compile(&m);
    let cfg = check_model("IPv6 /0 family isolation", &m).unwrap();
    assert_eq!(cfg.summary().rules[0].value.as_deref(), Some("::/0"));
    for host in [
        "::",
        "::1",
        "2001:db8::dead:beef",
        "::ffff:192.0.2.1",
        "[2001:db8::1]",
    ] {
        check_decision(&cfg, &oracle, host, 443).unwrap();
        let d = cfg.decide(host, 443).unwrap();
        assert_eq!(
            (d.action, d.rule.as_str(), d.rule_index),
            (Action::Reject, "IP-CIDR6,::/0,REJECT", Some(1)),
            "{host}"
        );
    }
    for host in ["192.0.2.1", "127.0.0.1", "example.com"] {
        check_decision(&cfg, &oracle, host, 443).unwrap();
        let d = cfg.decide(host, 443).unwrap();
        assert_eq!(
            (d.action, d.rule.as_str(), d.rule_index),
            (Action::Direct, "MATCH,DIRECT", Some(2)),
            "{host}"
        );
    }
}

#[test]
fn direct_mode_bypasses_rules_but_still_validates_inputs_and_parses_rules() {
    let mut m = model(
        OMode::Direct,
        vec![
            reject_rule(ORuleSpec::Domain("blocked.example".into())),
            rule(
                ORuleSpec::Domain("declared.example".into()),
                OTarget::Declared("declared-a".into()),
            ),
            reject_rule(ORuleSpec::Cidr4(Ipv4Addr::new(127, 0, 0, 0), 8)),
            direct_rule(ORuleSpec::Match),
            reject_rule(ORuleSpec::Domain("after-match.example".into())),
        ],
    );
    m.proxies.push(OBound {
        name: "declared-a".into(),
        kind: "socks5".into(),
        group: false,
    });
    let oracle = oracle_compile(&m);
    let cfg = check_model("direct with an early MATCH and a declared target", &m).unwrap();
    assert_eq!(cfg.summary().mode, "direct");
    assert_eq!(
        cfg.summary().rules.len(),
        5,
        "rule declarations are still parsed and summarized"
    );
    for (host, normalized) in [
        ("blocked.example", "blocked.example"),
        ("declared.example", "declared.example"),
        ("127.0.0.1", "127.0.0.1"),
        ("after-match.example", "after-match.example"),
        ("  UNLISTED.EXAMPLE.  ", "unlisted.example"),
        ("[2001:0DB8::1]", "2001:db8::1"),
    ] {
        check_decision(&cfg, &oracle, host, 9000).unwrap();
        let (action, target, rule, index, got_host, port) = fields(&cfg, host, 9000);
        assert_eq!(
            (
                action,
                target.as_str(),
                rule.as_str(),
                index,
                got_host.as_str(),
                port
            ),
            (
                Action::Direct,
                "DIRECT",
                "mode:direct",
                None,
                normalized,
                9000
            ),
            "{host}"
        );
    }
    for (host, port, code) in [
        ("blocked.example", 0, "INVALID_PORT"),
        ("", 443, "INVALID_HOST"),
        ("bad host.example", 443, "INVALID_HOST"),
        ("[2001:db8::1", 443, "INVALID_HOST"),
        ("2001:db8::1]", 443, "INVALID_HOST"),
    ] {
        check_decision(&cfg, &oracle, host, port).unwrap();
        let err = cfg.decide(host, port).unwrap_err();
        assert_eq!(err.code, code, "{host:?}:{port}");
    }

    let empty = check_model("direct with no rules", &model(OMode::Direct, vec![])).unwrap();
    let o_empty = oracle_compile(&model(OMode::Direct, vec![]));
    for (host, port) in [
        ("anything.invalid", 1),
        ("192.0.2.1", 65535),
        ("2001:db8::1", 443),
    ] {
        check_decision(&empty, &o_empty, host, port).unwrap();
        let (action, target, rule, index, _, _) = fields(&empty, host, port);
        assert_eq!(
            (action, target.as_str(), rule.as_str(), index),
            (Action::Direct, "DIRECT", "mode:direct", None)
        );
    }
    let odd = model(
        OMode::Direct,
        vec![
            reject_rule(ORuleSpec::Match),
            direct_rule(ORuleSpec::Domain("x.example".into())),
            direct_rule(ORuleSpec::Match),
        ],
    );
    let odd_cfg = check_model("direct tolerates multiple early MATCH rules", &odd).unwrap();
    assert_eq!(odd_cfg.summary().rules.len(), 3);
    let odd_oracle = oracle_compile(&odd);
    check_decision(&odd_cfg, &odd_oracle, "x.example", 443).unwrap();
    let d = odd_cfg.decide("x.example", 443).unwrap();
    assert_eq!(
        (d.action, d.rule.as_str(), d.rule_index),
        (Action::Direct, "mode:direct", None)
    );
}

#[test]
fn reject_and_unsupported_targets_have_no_side_effects() {
    use std::io::ErrorKind;
    use std::net::TcpStream;
    use std::time::Duration;

    let mut m = model(
        OMode::Rule,
        vec![
            reject_rule(ORuleSpec::Domain("blocked.example".into())),
            rule(
                ORuleSpec::Suffix("example".into()),
                OTarget::Declared("declared-group".into()),
            ),
            rule(
                ORuleSpec::Domain("declared.test".into()),
                OTarget::Declared("declared-a".into()),
            ),
            rule(
                ORuleSpec::Cidr4(Ipv4Addr::new(127, 0, 0, 0), 8),
                OTarget::Declared("declared-a".into()),
            ),
            direct_rule(ORuleSpec::Match),
        ],
    );
    m.proxies.push(OBound {
        name: "declared-a".into(),
        kind: "http".into(),
        group: false,
    });
    m.groups.push(OBound {
        name: "declared-group".into(),
        kind: "select".into(),
        group: true,
    });
    let cfg = check_model("side-effect observer policy", &m).unwrap();
    let oracle = oracle_compile(&m);
    let listener =
        TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind loopback observer socket");
    let addr = listener.local_addr().unwrap();
    listener.set_nonblocking(true).unwrap();
    let assert_no_observed_connection = |label: &str| match listener.accept() {
        Err(e) if e.kind() == ErrorKind::WouldBlock => {}
        Err(e) => panic!("{label}: observer accept failed unexpectedly: {e}"),
        Ok((_stream, peer)) => panic!(
            "{label}: unexpected outbound connection from {} accepted on {addr}",
            peer
        ),
    };
    assert_no_observed_connection("baseline");

    let cases = [
        (
            "blocked.example",
            Action::Reject,
            "REJECT",
            "DOMAIN,blocked.example,REJECT",
            1,
        ),
        (
            "blocked.example",
            Action::Reject,
            "REJECT",
            "DOMAIN,blocked.example,REJECT",
            1,
        ),
        (
            "other.example",
            Action::UnsupportedTarget,
            "declared-group",
            "DOMAIN-SUFFIX,example,declared-group",
            2,
        ),
        (
            "declared.test",
            Action::UnsupportedTarget,
            "declared-a",
            "DOMAIN,declared.test,declared-a",
            3,
        ),
        (
            "127.0.0.1",
            Action::UnsupportedTarget,
            "declared-a",
            "IP-CIDR,127.0.0.0/8,declared-a",
            4,
        ),
        ("other.test", Action::Direct, "DIRECT", "MATCH,DIRECT", 5),
    ];
    for (host, action, target, rule, index) in cases {
        let before = cfg.decide(host, addr.port()).unwrap();
        assert_no_observed_connection(&format!("before {host} -> {action:?}"));
        check_decision(&cfg, &oracle, host, addr.port()).unwrap();
        let (got_action, got_target, got_rule, got_index, got_host, got_port) =
            fields(&cfg, host, addr.port());
        assert_eq!(
            (
                got_action,
                got_target.as_str(),
                got_rule.as_str(),
                got_index,
                got_host.as_str(),
                got_port
            ),
            (action.clone(), target, rule, Some(index), host, addr.port()),
            "{host}"
        );
        assert_eq!(
            cfg.decide(host, addr.port()).unwrap(),
            before,
            "decide must be repeatable without mutable policy state"
        );
        assert_no_observed_connection(&format!("after {host} -> {action:?}"));
    }
    // Positive control: the observer does accept a real loopback TCP connection.
    let client = TcpStream::connect_timeout(&addr, Duration::from_secs(2))
        .expect("observer positive control connect");
    let client_addr = client.local_addr().unwrap();
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    let peer = loop {
        match listener.accept() {
            Ok((_accepted, peer)) => break peer,
            Err(e) if e.kind() == ErrorKind::WouldBlock && std::time::Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(e) => panic!("observer positive control failed: {e}"),
        }
    };
    assert_eq!(peer.port(), client_addr.port());
    drop(client);
    assert_no_observed_connection("positive control drained");
}

// ---------------------------------------------------------------------------
// Parser diagnostics and materialized boundaries
// ---------------------------------------------------------------------------

fn expect_config_error(
    yaml: &str,
    code: &str,
    rule_index: Option<usize>,
    message_fragment: &str,
) -> ConfigError {
    let err = match parse_config(yaml) {
        Ok(cfg) => panic!(
            "expected {code} for YAML:\n{yaml}\ngot successful parse: {:?}",
            cfg.summary()
        ),
        Err(err) => err,
    };
    assert_eq!(err.code, code, "error code for YAML:\n{yaml}");
    assert_eq!(
        err.rule_index, rule_index,
        "rule_index for YAML:\n{yaml}: {err:?}"
    );
    assert!(
        err.message.contains(message_fragment),
        "message fragment {message_fragment:?} missing from {:?} for YAML:\n{yaml}",
        err.message
    );
    err
}

fn assert_error_surface_omits(err: &ConfigError, sentinel: &str, context: &str) {
    let serialized = serde_json::to_string(err).expect("ConfigError must serialize");
    let debug = format!("{err:?}");
    for (surface, text) in [
        ("message", err.message.as_str()),
        ("debug", debug.as_str()),
        ("serialized", serialized.as_str()),
    ] {
        assert!(
            !text.contains(sentinel),
            "{context}: secret sentinel leaked through ConfigError {surface}: {text}"
        );
    }
}

#[test]
fn scalar_defaults_and_valid_boundaries_are_canonicalized() {
    const ROOT_ERROR: &str = "top-level YAML value must be a mapping";
    for empty_or_wrong_root in [
        "",
        "   \n  \n",
        "# only a comment\n",
        "---\n",
        "null\n",
        "~\n",
        "[]\n",
        "{}\n",
        "42\n",
        "just a scalar\n",
        "- mode: direct\n",
    ] {
        let err = expect_config_error(empty_or_wrong_root, "CONFIG_YAML_INVALID", None, ROOT_ERROR);
        assert_eq!(
            err.message, ROOT_ERROR,
            "root sample {empty_or_wrong_root:?}"
        );
    }

    // Direct mode is the smallest complete configuration and materializes
    // every documented default when optional values are absent or null.
    let direct = parse_config("mode: DIRECT\n").expect("minimal direct config");
    assert_eq!(direct.mode(), Mode::Direct);
    assert_eq!(direct.mixed_port(), 7890);
    assert_eq!(direct.bind_address(), IpAddr::V4(Ipv4Addr::LOCALHOST));
    assert_eq!(
        direct.summary(),
        ConfigSummary {
            mode: "direct".into(),
            mixed_port: 7890,
            bind_address: "127.0.0.1".into(),
            log_level: "info".into(),
            rule_count: 0,
            rules: vec![],
            declared_outbounds: vec![],
            ignored_sections: vec![],
            warnings: vec![],
        }
    );
    let only_rules =
        parse_config("rules:\n  - MATCH,direct\n").expect("implicit rule mode with terminal MATCH");
    assert_eq!(only_rules.mode(), Mode::Rule);
    assert_eq!(only_rules.rules().len(), 1);
    let m_null = parse_config(
        "mode: direct\nmixed-port: null\nbind-address: null\nallow-lan: null\nipv6: null\nlog-level: null\nproxies: null\nproxy-groups: null\nrules: null\n",
    )
    .expect("explicit nulls select documented defaults");
    assert_eq!(m_null.summary(), direct.summary());

    for (line, want) in [
        ("", 7890u16),
        ("mixed-port: null\n", 7890),
        ("mixed-port: 0\n", 0),
        ("mixed-port: 1\n", 1),
        ("mixed-port: 7890\n", 7890),
        ("mixed-port: 65534\n", 65534),
        ("mixed-port: 65535\n", 65535),
        ("mixed-port: 0x10\n", 16),
    ] {
        let yaml = format!("mode: direct\n{line}");
        let cfg = parse_config(&yaml).unwrap_or_else(|e| panic!("mixed-port case {line:?}: {e:?}"));
        assert_eq!(cfg.mixed_port(), want, "mixed-port case {line:?}");
    }
    for bad in [
        "mixed-port: -1\n",
        "mixed-port: 65536\n",
        "mixed-port: 65535.5\n",
        "mixed-port: '7890'\n",
        "mixed-port: true\n",
        "mixed-port: [7890]\n",
    ] {
        let err = expect_config_error(
            &format!("mode: direct\n{bad}"),
            "INVALID_PORT",
            None,
            "mixed-port must be an integer from 0 to 65535",
        );
        assert_eq!(err.rule_index, None);
    }

    for (line, want) in [
        ("", "127.0.0.1"),
        ("bind-address: null\n", "127.0.0.1"),
        ("bind-address: 127.0.0.1\n", "127.0.0.1"),
        ("bind-address: 127.1.2.3\n", "127.1.2.3"),
        ("bind-address: 127.255.255.254\n", "127.255.255.254"),
        ("bind-address: ' 127.0.0.2 '\n", "127.0.0.2"),
        ("bind-address: '::1'\n", "::1"),
        ("bind-address: ' 0:0:0:0:0:0:0:1 '\n", "::1"),
    ] {
        let yaml = format!("mode: direct\n{line}");
        let cfg = parse_config(&yaml).unwrap_or_else(|e| panic!("bind case {line:?}: {e:?}"));
        assert_eq!(cfg.bind_address().to_string(), want, "bind case {line:?}");
    }
    for bad in [
        "0.0.0.0",
        "128.0.0.1",
        "192.0.2.1",
        "255.255.255.255",
        "::",
        "::2",
        "::ffff:127.0.0.1",
        "fe80::1",
    ] {
        let yaml = format!("mode: direct\nbind-address: '{bad}'\n");
        let err = expect_config_error(&yaml, "NON_LOOPBACK_BIND", None, "only binds to loopback");
        assert_eq!(
            err.message,
            "Yone v0.1 only binds to loopback; non-loopback bind-address is refused"
        );
    }
    for bad in [
        "localhost",
        "127.0.0.1:7890",
        "127.1",
        "[::1]",
        "",
        "   ",
        "gg::1",
        "127.0.0.0/8",
    ] {
        let yaml = format!("mode: direct\nbind-address: '{bad}'\n");
        let err = expect_config_error(
            &yaml,
            "INVALID_BIND_ADDRESS",
            None,
            "bind-address must be a loopback IP literal",
        );
        assert_eq!(err.message, "bind-address must be a loopback IP literal");
    }
    expect_config_error(
        "mode: direct\nbind-address: 127\n",
        "INVALID_CONFIG",
        None,
        "bind-address must be a string",
    );

    for accepted in [
        "mode: direct\nallow-lan: false\nipv6: true\n",
        "mode: direct\nallow-lan: null\nipv6: false\n",
        "mode: direct\nipv6: null\n",
    ] {
        parse_config(accepted)
            .unwrap_or_else(|e| panic!("accepted flag config {accepted:?}: {e:?}"));
    }
    let err = expect_config_error(
        "mode: direct\nallow-lan: true\n",
        "UNSUPPORTED_FIELD",
        None,
        "allow-lan: true is refused",
    );
    assert_eq!(
        err.message,
        "allow-lan: true is refused in Yone v0.1; only loopback listeners are implemented"
    );
    for bad in ["'false'", "0", "[]"] {
        expect_config_error(
            &format!("mode: direct\nallow-lan: {bad}\n"),
            "INVALID_CONFIG",
            None,
            "allow-lan must be a boolean",
        );
    }
    for bad in ["'true'", "1", "[]"] {
        expect_config_error(
            &format!("mode: direct\nipv6: {bad}\n"),
            "INVALID_CONFIG",
            None,
            "ipv6 must be a boolean",
        );
    }

    for (raw, want) in [
        ("silent", "silent"),
        ("ERROR", "error"),
        ("Warning", "warning"),
        ("Info", "info"),
        ("DEBUG", "debug"),
    ] {
        let yaml = format!("mode: direct\nlog-level: '{raw}'\n");
        let cfg = parse_config(&yaml).unwrap_or_else(|e| panic!("log-level {raw:?}: {e:?}"));
        assert_eq!(cfg.summary().log_level, want, "log-level {raw:?}");
    }
    for bad in ["trace", "warn", "info ", " error", "off", "", "信息"] {
        let yaml = format!("mode: direct\nlog-level: '{bad}'\n");
        let err = expect_config_error(
            &yaml,
            "INVALID_CONFIG",
            None,
            "log-level must be silent, error, warning, info or debug",
        );
        assert_eq!(
            err.message,
            "log-level must be silent, error, warning, info or debug"
        );
    }
    expect_config_error(
        "mode: direct\nlog-level: 7\n",
        "INVALID_CONFIG",
        None,
        "log-level must be a string",
    );

    for raw in ["rule", "RULE", "Rule", "rUlE", "direct", "DIRECT", "DiReCt"] {
        let yaml = format!("mode: {raw}\nrules:\n  - MATCH,DIRECT\n");
        let cfg = parse_config(&yaml).unwrap_or_else(|e| panic!("mode {raw}: {e:?}"));
        let want = if raw.eq_ignore_ascii_case("direct") {
            Mode::Direct
        } else {
            Mode::Rule
        };
        assert_eq!(cfg.mode(), want, "mode {raw}");
    }
    // YAML null is an omitted mode, whose default is rule; the quoted word
    // "null" is an invalid mode string instead.
    let null_mode =
        parse_config("mode: null\nrules:\n  - MATCH,DIRECT\n").expect("null mode uses default");
    assert_eq!(null_mode.mode(), Mode::Rule);
    let quoted_null = parse_config("mode: 'null'\nrules:\n  - MATCH,DIRECT\n").unwrap_err();
    assert_eq!(
        (quoted_null.code.as_str(), quoted_null.rule_index),
        ("UNSUPPORTED_MODE", None)
    );
    for raw in [
        "Script",
        "global",
        " rule",
        "rule ",
        "block",
        "rule\u{0130}",
        "dırect",
    ] {
        let yaml = format!("mode: '{raw}'\nrules:\n  - MATCH,DIRECT\n");
        let err = expect_config_error(
            &yaml,
            "UNSUPPORTED_MODE",
            None,
            "is not executable in Yone v0.1; supported: rule, direct",
        );
        assert_eq!(err.rule_index, None);
    }
    expect_config_error(
        "mode: 1\nrules:\n  - MATCH,DIRECT\n",
        "INVALID_CONFIG",
        None,
        "mode must be a string",
    );
    expect_config_error(
        "mode: []\n",
        "INVALID_CONFIG",
        None,
        "mode must be a string",
    );
}

#[test]
fn configuration_structure_and_outbound_name_diagnostics() {
    for (yaml, field) in [
        ("mode: direct\nproxies: nope\n", "proxies"),
        ("mode: direct\nproxies: {name: p, type: http}\n", "proxies"),
        ("mode: direct\nproxy-groups: 42\n", "proxy-groups"),
        (
            "mode: direct\nproxy-groups: {name: g, type: select}\n",
            "proxy-groups",
        ),
    ] {
        let message = format!("{field} must be a sequence");
        let err = expect_config_error(yaml, "INVALID_CONFIG", None, &message);
        assert_eq!(err.message, message);
    }
    for (yaml, field, index) in [
        ("mode: direct\nproxies: ['not-a-map']\n", "proxies", 0),
        (
            "mode: direct\nproxies: [{name: p, type: http}, null]\n",
            "proxies",
            1,
        ),
        ("mode: direct\nproxy-groups: [17]\n", "proxy-groups", 0),
        (
            "mode: direct\nproxy-groups: [{name: g, type: select}, []]\n",
            "proxy-groups",
            1,
        ),
    ] {
        let message = format!("{field}[{index}] must be a mapping");
        let err = expect_config_error(yaml, "INVALID_CONFIG", None, &message);
        assert_eq!(err.message, message);
    }
    for (yaml, field, index, attribute) in [
        (
            "mode: direct\nproxies:\n  - type: http\n",
            "proxies",
            0,
            "name",
        ),
        (
            "mode: direct\nproxies:\n  - name: '   '\n    type: http\n",
            "proxies",
            0,
            "name",
        ),
        (
            "mode: direct\nproxies:\n  - name: 9\n    type: http\n",
            "proxies",
            0,
            "name",
        ),
        (
            "mode: direct\nproxies:\n  - name: edge\n",
            "proxies",
            0,
            "type",
        ),
        (
            "mode: direct\nproxies:\n  - {name: p, type: http}\n  - {name: q, type: ' '}\n",
            "proxies",
            1,
            "type",
        ),
        (
            "mode: direct\nproxies:\n  - {name: p, type: http}\n  - {name: q, type: false}\n",
            "proxies",
            1,
            "type",
        ),
        (
            "mode: direct\nproxy-groups:\n  - {type: select}\n",
            "proxy-groups",
            0,
            "name",
        ),
        (
            "mode: direct\nproxy-groups:\n  - {name: g, type: []}\n",
            "proxy-groups",
            0,
            "type",
        ),
    ] {
        let message = format!("{field}[{index}] requires a non-empty string {attribute}");
        let err = expect_config_error(yaml, "INVALID_CONFIG", None, &message);
        assert_eq!(err.message, message);
        assert_eq!(err.rule_index, None);
    }

    for reserved in [
        "DIRECT",
        "Reject",
        "reject-drop",
        "pass",
        "Compatible",
        "GLOBAL",
    ] {
        let raw = format!("  {reserved}  ");
        let yaml = format!("mode: direct\nproxies:\n  - name: \"{raw}\"\n    type: http\n");
        let message = format!("proxies[0] uses reserved outbound name '{}'", reserved);
        let err = expect_config_error(&yaml, "RESERVED_OUTBOUND_NAME", None, &message);
        assert_eq!(err.message, message);
    }
    expect_config_error(
        "mode: direct\nproxy-groups:\n  - {name: '  DIRECT  ', type: select}\n",
        "RESERVED_OUTBOUND_NAME",
        None,
        "proxy-groups[0] uses reserved outbound name 'DIRECT'",
    );

    for (yaml, duplicate) in [
        (
            "mode: direct\nproxies:\n  - {name: edge-a, type: http}\n  - {name: '  edge-a  ', type: socks5}\n",
            "edge-a",
        ),
        (
            "mode: direct\nproxies:\n  - {name: via-group, type: http}\nproxy-groups:\n  - {name: via-group, type: select}\n",
            "via-group",
        ),
        (
            "mode: direct\nproxy-groups:\n  - {name: g, type: select}\n  - {name: ' g ', type: fallback}\n",
            "g",
        ),
    ] {
        let message = format!("outbound name '{duplicate}' is declared more than once");
        let err = expect_config_error(yaml, "DUPLICATE_OUTBOUND", None, &message);
        assert_eq!(err.message, message);
    }

    for yaml in [
        "mode: rule\nrules: null\n",
        "mode: rule\n",
        "mode: rule\nrules: []\n",
    ] {
        let message = "rule mode requires rules ending in a terminal MATCH rule";
        let err = expect_config_error(yaml, "MISSING_MATCH", None, message);
        assert_eq!(err.message, message);
    }
    expect_config_error(
        "mode: direct\nrules: {MATCH: DIRECT}\n",
        "INVALID_CONFIG",
        None,
        "rules must be a sequence of strings",
    );
    expect_config_error(
        "mode: rule\nrules: {MATCH: DIRECT}\n",
        "INVALID_CONFIG",
        None,
        "rules must be a sequence of strings",
    );
    expect_config_error(
        "mode: rule\nrules: MATCH,DIRECT\n",
        "INVALID_CONFIG",
        None,
        "rules must be a sequence of strings",
    );
    let direct_with_null_rules = parse_config("mode: direct\nrules: null\n")
        .expect("null rules are treated as an omitted list");
    assert_eq!(direct_with_null_rules.rules().len(), 0);
    assert_eq!(direct_with_null_rules.summary().rule_count, 0);
    for (yaml, index) in [
        ("mode: direct\nrules: [42]\n", 1),
        (
            "mode: direct\nrules:\n  - MATCH,DIRECT\n  - {rule: DIRECT}\n",
            2,
        ),
        (
            "mode: rule\nrules:\n  - MATCH,DIRECT\n  - [DOMAIN, example.test, DIRECT]\n",
            2,
        ),
    ] {
        let err = expect_config_error(
            yaml,
            "INVALID_RULE",
            Some(index),
            "every rules[] entry must be a string",
        );
        assert_eq!(err.message, "every rules[] entry must be a string");
    }
    expect_config_error(
        "mode: direct\n42: value\n",
        "INVALID_CONFIG",
        None,
        "top-level keys must be strings",
    );
    let opaque_ignored = parse_config("mode: direct\nextra:\n  17: value\n")
        .expect("unknown sections are opaque, including nested non-string keys");
    assert_eq!(opaque_ignored.summary().ignored_sections, vec!["extra"]);

    // Declared names are case-sensitive and reserved prefixes are not reserved.
    let yaml = concat!(
        "mode: rule\n",
        "proxies:\n",
        "  - name: Edge\n",
        "    type: HtTp\n",
        "    username: alice\n",
        "  - name: edge\n",
        "    type: SoCkS5\n",
        "  - name: direct-ish\n",
        "    type: '  Trojan  '\n",
        "  - name: passive\n",
        "    type: http\n",
        "  - name: globally\n",
        "    type: http\n",
        "proxy-groups:\n",
        "  - name: Edge-Group\n",
        "    type: URL-TEST\n",
        "    proxies: [Edge, edge]\n",
        "rules:\n",
        "  - DOMAIN,edge-case.example,Edge\n",
        "  - MATCH,edge\n",
    );
    let cfg = parse_config(yaml).expect("case-distinct outbound names are valid");
    let summary = cfg.summary();
    let declared: Vec<(String, String, bool)> = summary
        .declared_outbounds
        .iter()
        .map(|d| (d.name.clone(), d.kind.clone(), d.group))
        .collect();
    assert_eq!(
        declared,
        vec![
            ("Edge".into(), "http".into(), false),
            ("edge".into(), "socks5".into(), false),
            ("direct-ish".into(), "trojan".into(), false),
            ("passive".into(), "http".into(), false),
            ("globally".into(), "http".into(), false),
            ("Edge-Group".into(), "url-test".into(), true),
        ]
    );
    let first = cfg
        .decide("edge-case.example", 443)
        .expect("matched by exact declared name");
    assert_eq!(first.rule_index, Some(1));
    assert_eq!(first.target, "Edge");
    assert_eq!(first.action, Action::UnsupportedTarget);
    let fallback = cfg
        .decide("UNMATCHED.EXAMPLE", 443)
        .expect("terminal declared lowercase name");
    assert_eq!(fallback.rule_index, Some(2));
    assert_eq!(fallback.host, "unmatched.example");
    assert_eq!(fallback.rule, "MATCH,edge");
    assert_eq!(fallback.target, "edge");
    assert_eq!(fallback.action, Action::UnsupportedTarget);
}

fn qf06_sentinel(tag: &str) -> String {
    // Fixed, unmistakable credential-shaped sentinels. They are synthetic and
    // have no meaning outside this test module.
    format!("SCN-QF06-SECRET-{tag}-K9x7Q2m8V4p6T1z3L5w0")
}

#[test]
fn malformed_and_structural_errors_do_not_reflect_credentials() {
    let secret = qf06_sentinel("credential");
    let cases = [
        (
            format!("mode: rule\nproxies:\n  - name: node-one\n    type: trojan\n    password: \"{secret}\n"),
            "CONFIG_YAML_INVALID",
            "unterminated YAML credential quote",
        ),
        (
            format!("mode: direct\nmode: \"{secret}\"\n"),
            "CONFIG_YAML_INVALID",
            "duplicate top-level key",
        ),
        (
            format!("---\nmode: direct\n---\npassword: \"{secret}\"\n"),
            "CONFIG_YAML_INVALID",
            "multi-document YAML",
        ),
        (
            format!("? [\"{secret}\"]\n: value\nmode: direct\n"),
            "INVALID_CONFIG",
            "sequence used as a top-level mapping key",
        ),
        (
            format!("42: value\nmode: direct\n{secret}: value\n"),
            "INVALID_CONFIG",
            "numeric top-level key before a string key",
        ),
        (
            format!(concat!(
                "mode: rule\n",
                "proxies:\n",
                "  - name: node-one\n",
                "    type: trojan\n",
                "    password: \"{0}\"\n",
                "mixed-port: nope\n",
                "rules:\n",
                "  - MATCH,DIRECT\n",
            ), secret),
            "INVALID_PORT",
            "well-formed YAML with an invalid sibling scalar",
        ),
        (
            format!("mode: direct\nallow-lan: true\nignored: \"{secret}\"\n"),
            "UNSUPPORTED_FIELD",
            "unsupported allow-lan with a valid secret-bearing ignored section",
        ),
        (
            format!(concat!(
                "mode: rule\n",
                "proxies:\n",
                "  - name: node-one\n",
                "    type: trojan\n",
                "    password: \"{0}\"\n",
                "rules:\n",
                "  - MATCH,DIRECT\n",
                "  - DOMAIN,late.example,DIRECT\n",
            ), secret),
            "INVALID_RULE",
            "rule error after valid declarations",
        ),
    ];
    for (yaml, code, context) in cases {
        assert!(
            yaml.contains(&secret),
            "fixture must carry the sentinel: {context}"
        );
        let err = parse_config(&yaml).unwrap_err();
        assert_eq!(err.code, code, "{context}: {err:?}");
        assert_error_surface_omits(&err, &secret, context);
        let json: serde_json::Value =
            serde_json::from_str(&serde_json::to_string(&err).unwrap()).unwrap();
        assert_eq!(json["code"], code, "{context}");
        if code == "INVALID_RULE" {
            // The first rule in this fixture is an early MATCH terminator.
            assert_eq!(err.rule_index, Some(1), "{context}: {err:?}");
            assert_eq!(json["rule_index"], 1, "{context}: {json:?}");
        } else {
            assert_eq!(err.rule_index, None, "{context}: {err:?}");
            assert!(
                json.get("rule_index").is_none(),
                "{context}: absent optional index, got {json:?}"
            );
        }
        assert!(
            !err.to_string().contains(&secret),
            "{context}: Display leaked credential"
        );
    }
    let rule_err = expect_config_error(
        &format!("mode: rule\nrules:\n  - MATCH,DIRECT\n  - password: {secret}\n"),
        "INVALID_RULE",
        Some(2),
        "every rules[] entry must be a string",
    );
    assert_error_surface_omits(&rule_err, &secret, "rule entry mapping");
}

#[test]
fn valid_credentials_and_unknown_sections_do_not_enter_summary_or_decisions() {
    let secrets: Vec<String> = [
        "password",
        "uuid",
        "ws-path",
        "auth-header",
        "extra-item",
        "group-url",
        "group-extra",
        "dns-url",
    ]
    .into_iter()
    .map(qf06_sentinel)
    .collect();
    let yaml = format!(
        concat!(
            "mode: rule\n",
            "mixed-port: 7890\n",
            "proxies:\n",
            "  - name: \"  Edge-A  \"\n",
            "    type: \"  TrOjAn  \"\n",
            "    password: \"{0}\"\n",
            "    uuid: \"{1}\"\n",
            "    ws-opts:\n",
            "      path: \"/{2}\"\n",
            "      headers:\n",
            "        Authorization: \"Bearer {3}\"\n",
            "    extra:\n",
            "      - \"{4}\"\n",
            "      - \"{5}\"\n",
            "proxy-groups:\n",
            "  - name: \"  Egress Group  \"\n",
            "    type: \"  Select  \"\n",
            "    proxies: [Edge-A]\n",
            "    url: \"https://example.invalid/{6}\"\n",
            "    password: \"{7}\"\n",
            "    extra: [1, 2, 3]\n",
            "dns:\n",
            "  nameserver: [\"https://example.invalid/{7}\"]\n",
            "custom-tls:\n",
            "  token: \"{1}\"\n",
            "rules:\n",
            "  - DOMAIN,credential-leak.example,Edge-A\n",
            "  - DOMAIN,reject-me.example,REJECT\n",
            "  - MATCH,DIRECT\n",
        ),
        &secrets[0],
        &secrets[1],
        &secrets[2],
        &secrets[3],
        &secrets[4],
        &secrets[5],
        &secrets[6],
        &secrets[7]
    );
    let cfg = parse_config(&yaml).expect("unknown fields and credentials are ignored by design");
    let summary = cfg.summary();
    assert_eq!(summary.mode, "rule");
    assert_eq!(summary.mixed_port, 7890);
    assert_eq!(summary.bind_address, "127.0.0.1");
    assert_eq!(summary.log_level, "info");
    assert_eq!(summary.rule_count, 3);
    assert_eq!(summary.rules.len(), 3);
    let declared: Vec<(String, String, bool)> = summary
        .declared_outbounds
        .iter()
        .map(|d| (d.name.clone(), d.kind.clone(), d.group))
        .collect();
    assert_eq!(
        declared,
        vec![
            ("Edge-A".into(), "trojan".into(), false),
            ("Egress Group".into(), "select".into(), true)
        ]
    );
    assert_eq!(summary.ignored_sections, vec!["custom-tls", "dns"]);
    assert_eq!(
        summary.warnings,
        vec![
            "section 'custom-tls' is not consumed by Yone v0.1",
            "section 'dns' is not consumed by Yone v0.1",
            "1 proxy definition parsed as declarations only; selecting one returns UNSUPPORTED_TARGET",
            "1 proxy group parsed as declarations only; selecting one returns UNSUPPORTED_TARGET",
        ]
    );
    let first = &summary.rules[0];
    assert_eq!(first.kind, "DOMAIN");
    assert_eq!(first.value.as_deref(), Some("credential-leak.example"));
    assert_eq!(first.target, "Edge-A");
    assert_eq!(first.action, Action::UnsupportedTarget);
    assert!(!first.no_resolve);

    let unsupported = cfg
        .decide("credential-leak.example", 443)
        .expect("valid host selecting a declared outbound is a decision, not a parse error");
    assert_eq!(unsupported.action, Action::UnsupportedTarget);
    assert_eq!(unsupported.target, "Edge-A");
    assert_eq!(unsupported.rule, "DOMAIN,credential-leak.example,Edge-A");
    assert_eq!(unsupported.rule_index, Some(1));
    assert_eq!(unsupported.host, "credential-leak.example");
    assert_eq!(unsupported.port, 443);
    let rejected = cfg
        .decide("reject-me.example", 8443)
        .expect("reject rule is a decision");
    assert_eq!(rejected.action, Action::Reject);
    assert_eq!(rejected.target, "REJECT");
    assert_eq!(rejected.rule, "DOMAIN,reject-me.example,REJECT");
    assert_eq!(rejected.rule_index, Some(2));
    let direct = cfg.decide("elsewhere.example", 80).expect("terminal MATCH");
    assert_eq!(direct.action, Action::Direct);
    assert_eq!(direct.target, "DIRECT");
    assert_eq!(direct.rule, "MATCH,DIRECT");
    assert_eq!(direct.rule_index, Some(3));

    let summary_text = serde_json::to_string(&summary).unwrap();
    let summary_json: serde_json::Value = serde_json::from_str(&summary_text).unwrap();
    assert_eq!(summary_json["mode"], "rule");
    assert_eq!(summary_json["rules"][0]["kind"], "DOMAIN");
    assert_eq!(summary_json["rules"][0]["action"], "UNSUPPORTED_TARGET");
    assert_eq!(summary_json["rules"][1]["action"], "REJECT");
    assert_eq!(summary_json["rules"][2]["action"], "DIRECT");
    assert_eq!(summary_json["rules"][2]["no_resolve"], false);
    let unsupported_json = serde_json::to_value(&unsupported).unwrap();
    assert_eq!(unsupported_json["action"], "UNSUPPORTED_TARGET");
    assert_eq!(unsupported_json["rule_index"], 1);
    assert_eq!(unsupported_json["host"], "credential-leak.example");
    assert_eq!(unsupported_json["port"], 443);
    let direct_json = serde_json::to_value(&direct).unwrap();
    assert_eq!(direct_json["action"], "DIRECT");
    assert_eq!(direct_json["rule_index"], 3);
    let direct_mode = parse_config("mode: direct\n").expect("minimal direct config");
    let direct_mode_json =
        serde_json::to_value(direct_mode.decide("anything.example", 80).unwrap()).unwrap();
    assert_eq!(direct_mode_json["rule_index"], serde_json::Value::Null);
    assert_eq!(direct_mode_json["rule"], "mode:direct");

    // Exercise every retained read-only view of the credential-bearing input.
    let retained_views = [
        format!("{cfg:?}"),
        format!("{summary:?}"),
        summary_text,
        format!("{unsupported:?}"),
        serde_json::to_string(&unsupported).unwrap(),
        format!("{rejected:?}"),
        serde_json::to_string(&rejected).unwrap(),
        format!("{direct:?}"),
        serde_json::to_string(&direct).unwrap(),
    ];
    for secret in &secrets {
        assert!(yaml.contains(secret));
        for view in &retained_views {
            assert!(
                !view.contains(secret),
                "retained view leaked a credential: {view}"
            );
        }
    }
}

fn expect_rule_error(
    rules: &[&str],
    code: &str,
    rule_index: Option<usize>,
    message: &str,
) -> ConfigError {
    let mut yaml = String::from("mode: rule\nrules:\n");
    for rule in rules {
        yaml.push_str("  - ");
        yaml.push_str(&yaml_dq(rule));
        yaml.push('\n');
    }
    let err = expect_config_error(&yaml, code, rule_index, message);
    assert_eq!(err.message, message, "exact diagnostic for rules {rules:?}");
    err
}

#[test]
fn rule_terminator_arity_and_field_diagnostics() {
    let early = "MATCH must be the final rule; rules after MATCH are unreachable";
    expect_rule_error(
        &[
            "MATCH,DIRECT",
            "DOMAIN,after.example,DIRECT",
            "MATCH,REJECT",
        ],
        "INVALID_RULE",
        Some(1),
        early,
    );
    // Mixed-case MAtsH is still a terminator, and the reported index counts
    // from one among all rules, not just terminator rules.
    expect_rule_error(
        &[
            "DOMAIN,before.example,DIRECT",
            "mAtCh,REJECT",
            "MATCH,DIRECT",
            "MATCH,REJECT",
        ],
        "INVALID_RULE",
        Some(2),
        early,
    );
    // All rules are parsed before the early-MATCH diagnosis is emitted.
    expect_rule_error(
        &["MATCH,DIRECT", "BOGUS,value,DIRECT"],
        "UNSUPPORTED_RULE",
        Some(2),
        "unknown or unsupported rule type",
    );
    expect_rule_error(
        &["DOMAIN,ok.example,UNKNOWN", "MATCH,DIRECT"],
        "UNKNOWN_TARGET",
        Some(1),
        "target is neither DIRECT, REJECT, nor a declared proxy/group",
    );
    let trailing =
        "rule mode requires a terminal MATCH rule; implicit direct fallback is forbidden";
    expect_rule_error(
        &["DOMAIN,only.example,DIRECT"],
        "MISSING_MATCH",
        None,
        trailing,
    );
    expect_rule_error(
        &["DOMAIN,only.example,REJECT"],
        "MISSING_MATCH",
        None,
        trailing,
    );
    expect_rule_error(
        &["IP-CIDR,10.0.0.0/8,DIRECT,no-resolve"],
        "MISSING_MATCH",
        None,
        trailing,
    );

    // An empty field is diagnosed before kind, arity, target or matcher syntax.
    for raw in [
        "",
        "   ",
        ",DIRECT",
        "DOMAIN,,DIRECT",
        "DOMAIN,demo.example,",
        "DOMAIN,demo.example,DIRECT, ",
        "MATCH,",
        ",MATCH,DIRECT",
        "IP-CIDR,10.0.0.0/8,DIRECT,,no-resolve",
        "GEOIP,,DIRECT",
    ] {
        expect_rule_error(
            &[raw],
            "INVALID_RULE",
            Some(1),
            "rule contains an empty field",
        );
    }
    expect_rule_error(
        &["DOMAIN,ok.example,DIRECT", "DOMAIN,,DIRECT"],
        "INVALID_RULE",
        Some(2),
        "rule contains an empty field",
    );

    for raw in [
        "MATCH",
        "MATCH,DIRECT,extra",
        "match, DIRECT, REJECT",
        "MATCH,,DIRECT",
    ] {
        let message = if raw.contains(",,") {
            "rule contains an empty field"
        } else {
            "MATCH expects exactly: MATCH,target"
        };
        expect_rule_error(&[raw], "INVALID_RULE", Some(1), message);
    }
    for (raw_kind, canonical) in [
        ("domain", "DOMAIN"),
        ("DOMAIN-SUFFIX", "DOMAIN-SUFFIX"),
        ("Domain-Keyword", "DOMAIN-KEYWORD"),
    ] {
        for fields in [
            format!("{raw_kind},example.test"),
            format!("{raw_kind},example.test,DIRECT,extra"),
            raw_kind.to_string(),
        ] {
            let message = format!("{canonical} expects exactly: {canonical},value,target");
            expect_rule_error(&[&fields], "INVALID_RULE", Some(1), &message);
        }
    }

    // Built-in targets canonicalize, while declared names are case- and
    // whitespace-sensitive at the target field boundary.
    let yaml = format!(
        concat!(
            "mode: rule\n",
            "proxies:\n  - name: MyNode\n    type: http\n",
            "proxy-groups:\n  - name: MyGroup\n    type: select\n",
            "rules:\n  - {}\n  - {}\n  - {}\n  - {}\n  - {}\n"
        ),
        yaml_dq("DOMAIN,builtin-one.example,direct"),
        yaml_dq("DOMAIN,builtin-two.example,ReJeCt"),
        yaml_dq("DOMAIN,declared.example,  MyNode  "),
        yaml_dq("DOMAIN,group-target.example,  MyGroup  "),
        yaml_dq("  mAtCh ,  rEjEcT  "),
    );
    let parsed = parse_config(&yaml)
        .expect("case-insensitive built-ins, exact declared names and mixed-case MATCH");
    let summary = parsed.summary();
    assert_eq!(
        (
            summary.rules[0].target.as_str(),
            summary.rules[0].action.clone()
        ),
        ("DIRECT", Action::Direct)
    );
    assert_eq!(
        (
            summary.rules[1].target.as_str(),
            summary.rules[1].action.clone()
        ),
        ("REJECT", Action::Reject)
    );
    assert_eq!(
        (
            summary.rules[2].target.as_str(),
            summary.rules[2].action.clone()
        ),
        ("MyNode", Action::UnsupportedTarget)
    );
    assert_eq!(summary.rules[2].value.as_deref(), Some("declared.example"));
    assert_eq!(
        (
            summary.rules[3].kind.as_str(),
            summary.rules[3].value.as_deref()
        ),
        ("DOMAIN", Some("group-target.example"))
    );
    assert_eq!(
        (
            summary.rules[3].target.as_str(),
            summary.rules[3].action.clone()
        ),
        ("MyGroup", Action::UnsupportedTarget)
    );
    assert_eq!(
        (
            summary.rules[4].target.as_str(),
            summary.rules[4].action.clone()
        ),
        ("REJECT", Action::Reject)
    );
    assert_eq!(
        (
            summary.rules[4].kind.as_str(),
            summary.rules[4].value.is_none()
        ),
        ("MATCH", true)
    );

    for (rule, _target) in [
        ("DOMAIN,declared.example,mynode", "mynode"),
        ("MATCH,mygroup", "mygroup"),
        ("DOMAIN,declared.example,DIRECTISH", "DIRECTISH"),
        ("DOMAIN,declared.example,missing-node", "missing-node"),
        ("MATCH,   missing-node   ", "missing-node"),
    ] {
        expect_rule_error(
            &[rule],
            "UNKNOWN_TARGET",
            Some(1),
            "target is neither DIRECT, REJECT, nor a declared proxy/group",
        );
    }
    // Target validation precedes matcher value syntax; for CIDRs, option
    // syntax in turn precedes both target and network validation.
    expect_rule_error(
        &["DOMAIN,not valid and has spaces,missing-node"],
        "UNKNOWN_TARGET",
        Some(1),
        "target is neither DIRECT, REJECT, nor a declared proxy/group",
    );
    expect_rule_error(
        &["IP-CIDR,not-a-network,missing-node,no-resolve"],
        "UNKNOWN_TARGET",
        Some(1),
        "target is neither DIRECT, REJECT, nor a declared proxy/group",
    );
    expect_rule_error(
        &["IP-CIDR6,not-a-network,missing-node,no-resolve"],
        "UNKNOWN_TARGET",
        Some(1),
        "target is neither DIRECT, REJECT, nor a declared proxy/group",
    );

    let explicit = [
        "RULE-SET",
        "GEOIP",
        "GEOSITE",
        "PROCESS-NAME",
        "PROCESS-PATH",
        "DST-PORT",
        "SRC-PORT",
        "IN-PORT",
        "IN-IP-CIDR",
        "IN-IP-CIDR6",
        "SRC-IP-CIDR",
        "IN-TYPE",
        "NETWORK",
        "DOMAIN-REGEX",
        "DOMAIN-WILDCARD",
        "AND",
        "OR",
        "NOT",
        "SUB-RULE",
    ];
    assert_eq!(explicit.len(), 19);
    for kind in explicit {
        let raw = format!("{},payload,DIRECT", kind.to_ascii_lowercase());
        let message = format!(
            "rule type {kind} is not implemented in Yone v0.1; it is refused rather than skipped"
        );
        expect_rule_error(
            &["DOMAIN,ok.example,DIRECT", &raw],
            "UNSUPPORTED_RULE",
            Some(2),
            &message,
        );
    }
    // Explicitly refused kinds are rejected before any arity/target/matcher
    // checks, whereas unknown kinds get the distinct generic diagnostic.
    expect_rule_error(
        &["GEOIP"],
        "UNSUPPORTED_RULE",
        Some(1),
        "rule type GEOIP is not implemented in Yone v0.1; it is refused rather than skipped",
    );
    for (raw, _upper) in [
        ("unknown-kind,x,DIRECT", "UNKNOWN-KIND"),
        ("  FuTuRe-RuLe ,x,DIRECT", "FUTURE-RULE"),
        ("domain-set,x,DIRECT", "DOMAIN-SET"),
    ] {
        expect_rule_error(
            &[raw],
            "UNSUPPORTED_RULE",
            Some(1),
            "unknown or unsupported rule type",
        );
    }
}

#[test]
fn rule_value_and_cidr_option_diagnostics() {
    for (raw_kind, kind) in [("domain", "DOMAIN"), ("Domain-Suffix", "DOMAIN-SUFFIX")] {
        let message = format!("{kind} value is not a valid domain");
        let mut invalid = vec![
            ".".to_string(),
            "...".to_string(),
            " . . ".to_string(),
            "bad..label".to_string(),
            "bad/label".to_string(),
            "bad:label".to_string(),
            "bad label".to_string(),
            "bad\tlabel".to_string(),
            "bad\nlabel".to_string(),
            "café.example".to_string(),
            "例え.example".to_string(),
            "bad!label".to_string(),
            "bad@label".to_string(),
            "bad[::1]".to_string(),
        ];
        invalid.push("a".repeat(254));
        invalid.push(format!("{}.example", "a".repeat(248)));
        for value in invalid {
            let line = format!("{raw_kind},{value},DIRECT");
            expect_rule_error(&[&line], "INVALID_RULE", Some(1), &message);
        }
    }
    // Domain normalization does not turn malformed interior syntax into a match value.
    expect_rule_error(
        &["DOMAIN,ok.example,DIRECT", "domain,..bad..value..,DIRECT"],
        "INVALID_RULE",
        Some(2),
        "DOMAIN value is not a valid domain",
    );

    let keyword_message = "DOMAIN-KEYWORD value is empty or contains whitespace";
    for value in [
        ".",
        "...",
        " . ",
        "bad value",
        "bad\tvalue",
        "bad\nvalue",
        "bad\rvalue",
        "bad\u{000b}value",
        "bad\u{000c}value",
        "bad\u{007f}value",
        "bad\u{0001}value",
        "bad\u{0000}value",
    ] {
        let line = format!("domain-keyword,{value},DIRECT");
        expect_rule_error(&[&line], "INVALID_RULE", Some(1), keyword_message);
    }
    expect_rule_error(
        &[
            "DOMAIN,ok.example,DIRECT",
            "DOMAIN-KEYWORD,bad value,DIRECT",
        ],
        "INVALID_RULE",
        Some(2),
        keyword_message,
    );

    for (raw_kind, kind) in [("ip-cidr", "IP-CIDR"), ("IP-CIDR6", "IP-CIDR6")] {
        let arity = format!("{kind} expects: {kind},cidr,target,no-resolve");
        for line in [raw_kind.to_string(), format!("{raw_kind},10.0.0.0/8")] {
            expect_rule_error(&[&line], "INVALID_RULE", Some(1), &arity);
        }
        let missing_option = format!(
            "{kind} requires no-resolve in Yone v0.1 because DNS resolution is not implemented"
        );
        // Option syntax is checked before target or network validity.
        for line in [
            format!("{raw_kind},192.0.2.0/24,DIRECT"),
            format!("{raw_kind},not-a-network,missing-node"),
            format!("{raw_kind},not-a-network,DIRECT"),
        ] {
            expect_rule_error(
                &[&line],
                "UNSUPPORTED_RULE_OPTION",
                Some(1),
                &missing_option,
            );
        }
        let only_option = format!("{kind} only accepts the no-resolve option");
        for line in [
            format!("{raw_kind},not-a-network,missing-node,resolve"),
            format!("{raw_kind},not-a-network,DIRECT,no-resolve-please"),
            format!("{raw_kind},not-a-network,DIRECT,allow"),
            format!("{raw_kind},not-a-network,DIRECT,no-resolve,extra"),
            format!("{raw_kind},192.0.2.0/24,DIRECT,no-resolve,"),
        ] {
            if line.ends_with(',') {
                // A trailing comma is an empty field and wins even earlier.
                expect_rule_error(
                    &[&line],
                    "INVALID_RULE",
                    Some(1),
                    "rule contains an empty field",
                );
            } else {
                expect_rule_error(&[&line], "UNSUPPORTED_RULE_OPTION", Some(1), &only_option);
            }
        }
    }

    let v4_error = "IP-CIDR has an invalid IPv4 network/prefix";
    for value in [
        "not-a-network",
        "192.0.2.1",
        "192.0.2.1/",
        "/24",
        "192.0.2.1/33",
        "192.0.2.1/-1",
        "192.0.2.1/abc",
        "192.0.2.1/24/1",
        "192.0.2.1/999",
        "192.0.2.256/24",
        "192.0.2/24",
        "010.0.0.1/8",
        "192.0.2.1/24 ",
    ] {
        // The last sample is trimmed as a whole field and is a valid spelling
        // on purpose; skip it here and assert its acceptance below.
        if value == "192.0.2.1/24 " {
            continue;
        }
        let line = format!("IP-CIDR,{value},DIRECT,no-resolve");
        expect_rule_error(&[&line], "INVALID_RULE", Some(1), v4_error);
    }
    let v6_error = "IP-CIDR6 has an invalid IPv6 network/prefix";
    for value in [
        "not-a-network/64",
        "2001:db8::",
        "2001:db8::/",
        "/64",
        "2001:db8::/129",
        "2001:db8::/-1",
        "2001:db8::/abc",
        "2001:db8::/128/1",
        "2001:db8::/999",
        "2001:db8:::1/128",
        "fe80::1%eth0/64",
    ] {
        let line = format!("IP-CIDR6,{value},DIRECT,no-resolve");
        expect_rule_error(&[&line], "INVALID_RULE", Some(1), v6_error);
    }

    for value in [
        "2001:db8::/32",
        "2001:db8:abcd::/48",
        "::1/128",
        "::/0",
        "::ffff:192.0.2.1/128",
    ] {
        let line = format!("IP-CIDR,{value},DIRECT,no-resolve");
        expect_rule_error(
            &["DOMAIN,ok.example,DIRECT", &line],
            "INVALID_RULE",
            Some(2),
            "IP-CIDR requires an IPv4 network; use IP-CIDR6 for IPv6",
        );
    }
    for value in [
        "192.0.2.1/24",
        "10.0.0.0/8",
        "0.0.0.0/0",
        "255.255.255.255/32",
    ] {
        let line = format!("IP-CIDR6,{value},DIRECT,no-resolve");
        expect_rule_error(
            &[&line],
            "INVALID_RULE",
            Some(1),
            "IP-CIDR6 requires an IPv6 network; use IP-CIDR for IPv4",
        );
    }

    let long_domain = "a".repeat(253);
    let rules = [
        "domain,  .ExAmPle.COM... ,DIRECT".to_string(),
        "DOMAIN-SUFFIX,.Ads.Example....,reject".to_string(),
        format!("DOMAIN,{long_domain},direct"),
        format!("domain-suffix,{long_domain}...,REJECT"),
        "DOMAIN-KEYWORD,...TrAcK.ExAmPle.,DIRECT".to_string(),
        "ip-cidr,192.0.2.77/24,direct,No-ReSoLvE".to_string(),
        "IP-CIDR6,2001:DB8:0:0::1/64, reject , no-resolve ".to_string(),
        "ip-cidr6,2001:db8:2::1/128,DIRECT,nO-rEsOlVe".to_string(),
    ];
    let mut yaml = String::from("mode: direct\nrules:\n");
    for rule in &rules {
        writeln!(yaml, "  - {}", yaml_dq(rule)).unwrap();
    }
    let cfg = parse_config(&yaml)
        .unwrap_or_else(|e| panic!("valid boundary rules rejected: {e:?}\n{yaml}"));
    let summary = cfg.summary();
    assert_eq!(summary.rule_count, rules.len());
    assert_eq!(summary.rules[0].value.as_deref(), Some("example.com"));
    assert_eq!(
        (
            summary.rules[0].target.as_str(),
            summary.rules[0].action.clone()
        ),
        ("DIRECT", Action::Direct)
    );
    assert_eq!(summary.rules[1].value.as_deref(), Some("ads.example"));
    assert_eq!(
        (
            summary.rules[1].target.as_str(),
            summary.rules[1].action.clone()
        ),
        ("REJECT", Action::Reject)
    );
    assert_eq!(
        summary.rules[2].value.as_deref(),
        Some(long_domain.as_str())
    );
    assert_eq!(
        summary.rules[3].value.as_deref(),
        Some(long_domain.as_str())
    );
    assert_eq!(summary.rules[4].value.as_deref(), Some("track.example."));
    assert_eq!(summary.rules[5].value.as_deref(), Some("192.0.2.0/24"));
    assert_eq!(
        (
            summary.rules[5].target.as_str(),
            summary.rules[5].action.clone(),
            summary.rules[5].no_resolve
        ),
        ("DIRECT", Action::Direct, true)
    );
    assert_eq!(summary.rules[6].value.as_deref(), Some("2001:db8::/64"));
    assert_eq!(
        (
            summary.rules[6].target.as_str(),
            summary.rules[6].action.clone(),
            summary.rules[6].no_resolve
        ),
        ("REJECT", Action::Reject, true)
    );
    assert_eq!(summary.rules[7].value.as_deref(), Some("2001:db8:2::1/128"));
    assert_eq!(
        (
            summary.rules[7].target.as_str(),
            summary.rules[7].action.clone(),
            summary.rules[7].no_resolve
        ),
        ("DIRECT", Action::Direct, true)
    );
}

#[test]
fn parser_enforces_byte_and_nesting_boundaries() {
    assert_eq!(MAX_CONFIG_BYTES, 1_048_576);
    let head = "mode: direct\n#";
    let tail = concat!(
        "\n",
        "mixed-port: 65535\n",
        "bind-address: '127.1.2.3'\n",
        "log-level: DEBUG\n",
        "rules:\n",
        "  - DOMAIN,under-capacity.example,DIRECT\n",
        "  - MATCH,REJECT\n",
    );
    let padding = MAX_CONFIG_BYTES - head.len() - tail.len();
    let at_limit = format!("{head}{}{tail}", "x".repeat(padding));
    assert_eq!(at_limit.len(), MAX_CONFIG_BYTES);
    assert!(at_limit.is_ascii());
    let cfg =
        parse_config(&at_limit).unwrap_or_else(|e| panic!("exact byte limit was rejected: {e:?}"));
    let summary = cfg.summary();
    assert_eq!(summary.mode, "direct");
    assert_eq!(summary.mixed_port, 65535);
    assert_eq!(summary.bind_address, "127.1.2.3");
    assert_eq!(summary.log_level, "debug");
    assert_eq!(summary.rule_count, 2);
    assert_eq!(summary.rules[0].kind, "DOMAIN");
    assert_eq!(
        summary.rules[0].value.as_deref(),
        Some("under-capacity.example")
    );
    assert_eq!(summary.rules[0].action, Action::Direct);
    assert_eq!(summary.rules[1].kind, "MATCH");
    assert_eq!(summary.rules[1].target, "REJECT");
    assert_eq!(summary.rules[1].action, Action::Reject);
    // Fields after the padding and the terminal rule were both parsed, and a
    // direct-mode decision still traverses the complete configuration.
    let decision = cfg
        .decide("  Reached.After.Padding.Example. ", 443)
        .unwrap();
    assert_eq!(decision.action, Action::Direct);
    assert_eq!(decision.target, "DIRECT");
    assert_eq!(decision.rule, "mode:direct");
    assert_eq!(decision.rule_index, None);
    assert_eq!(decision.host, "reached.after.padding.example");
    assert_eq!(decision.port, 443);

    let too_large = "configuration exceeds 1048576 bytes";
    for suffix in ["\n", " ", "#"] {
        let mut over = at_limit.clone();
        over.push_str(suffix);
        assert_eq!(over.len(), MAX_CONFIG_BYTES + 1);
        let err = expect_config_error(&over, "CONFIG_TOO_LARGE", None, too_large);
        assert_eq!(err.message, too_large);
    }
    // Capacity is checked before YAML parsing: broken syntax at the limit is a
    // YAML diagnostic, while the same broken prefix one byte over is capacity.
    let invalid_prefix = "mode: [\n#";
    let invalid_at_limit = format!(
        "{invalid_prefix}{}{tail}",
        "y".repeat(MAX_CONFIG_BYTES - invalid_prefix.len() - tail.len())
    );
    assert_eq!(invalid_at_limit.len(), MAX_CONFIG_BYTES);
    let yaml_err = expect_config_error(
        &invalid_at_limit,
        "CONFIG_YAML_INVALID",
        None,
        "invalid YAML syntax or limits exceeded",
    );
    assert!(yaml_err
        .message
        .starts_with("invalid YAML syntax or limits exceeded"));
    let mut invalid_over = invalid_at_limit;
    invalid_over.push(' ');
    expect_config_error(&invalid_over, "CONFIG_TOO_LARGE", None, too_large);

    // The limit is measured in UTF-8 bytes, not scalar characters.
    let multibyte = format!("# {}", "é".repeat((MAX_CONFIG_BYTES / 2) + 1));
    assert!(multibyte.len() > MAX_CONFIG_BYTES);
    assert!(multibyte.chars().count() < MAX_CONFIG_BYTES);
    expect_config_error(&multibyte, "CONFIG_TOO_LARGE", None, too_large);

    // Unknown sections remain opaque data even when deeply nested; exhaustion
    // of the YAML decoder's recursion budget is a clean configuration error.
    for depth in [1usize, 2, 8, 16, 32, 64, 100] {
        let yaml = format!(
            "mode: direct\nopaque-nesting: {}0{}\n",
            "[".repeat(depth),
            "]".repeat(depth)
        );
        let cfg = parse_config(&yaml)
            .unwrap_or_else(|e| panic!("depth {depth} unexpectedly rejected: {e:?}"));
        let summary = cfg.summary();
        assert_eq!(summary.mode, "direct");
        assert_eq!(summary.ignored_sections, vec!["opaque-nesting".to_string()]);
        assert_eq!(
            summary.warnings,
            vec!["section 'opaque-nesting' is not consumed by Yone v0.1".to_string()]
        );
        assert_eq!(
            fields(&cfg, "inside.unknown.section.example", 80).0,
            Action::Direct
        );
    }
    for depth in [128usize, 129, 256, 1024] {
        let yaml = format!(
            "mode: direct\nopaque-nesting: {}0{}\n",
            "[".repeat(depth),
            "]".repeat(depth)
        );
        let err = expect_config_error(
            &yaml,
            "CONFIG_YAML_INVALID",
            None,
            "invalid YAML syntax or limits exceeded",
        );
        assert!(
            err.message
                .starts_with("invalid YAML syntax or limits exceeded"),
            "depth {depth}: {err:?}"
        );
        let location = err
            .message
            .strip_prefix("invalid YAML syntax or limits exceeded at line 2 column ")
            .unwrap_or_else(|| panic!("depth {depth}: {err:?}"));
        assert!(location.parse::<usize>().is_ok(), "depth {depth}: {err:?}");
    }
}

#[test]
fn seeded_configuration_properties_match_independent_oracle() {
    for seed in POLICY_PROPERTY_SEEDS {
        let mut rng = SplitMix64::new(seed);
        for iteration in 0..CONFIG_PROPERTY_CASES_PER_SEED {
            let model = generate_model(&mut rng);
            let label = format!(
                "seeded configuration property failed: seed=0x{seed:016x} iteration={iteration}"
            );
            // check_model includes the regenerated YAML and label in every
            // parse or summary mismatch, so a failure is reproducible from
            // the seed and bounded iteration index alone.
            check_model(&label, &model).unwrap_or_else(|e| panic!("{e}"));
            debug_assert!(model.rules.len() <= 12);
        }
    }
}

#[test]
fn seeded_host_decisions_match_independent_oracle() {
    for seed in POLICY_PROPERTY_SEEDS {
        let mut rng = SplitMix64::new(seed);
        for iteration in 0..DECISION_PROPERTY_CASES_PER_SEED {
            let model = generate_model(&mut rng);
            let label = format!(
                "seeded decision property failed: seed=0x{seed:016x} iteration={iteration}"
            );
            let yaml = model.render();
            let cfg = check_model(&label, &model).unwrap_or_else(|e| panic!("{e}"));
            let oracle = oracle_compile(&model);
            let (valid_hosts, invalid_hosts) = generate_host_probes(&mut rng, &model);
            assert!(!valid_hosts.is_empty());
            assert!(!invalid_hosts.is_empty());
            for host in &valid_hosts {
                let port = generate_probe_port(&mut rng);
                check_property_decision(&cfg, &oracle, &label, &yaml, host, port);
            }
            // Explicit port boundaries on a small prefix and invalid hosts
            // with both zero and non-zero ports (host validation comes first).
            for host in valid_hosts.iter().take(3) {
                for port in [0u16, 1, 53, 443, 65535] {
                    check_property_decision(&cfg, &oracle, &label, &yaml, host, port);
                }
            }
            for host in &invalid_hosts {
                for port in [0u16, 80, 65535] {
                    check_property_decision(&cfg, &oracle, &label, &yaml, host, port);
                }
            }
        }
    }
}

const POLICY_PROPERTY_SEEDS: [u64; 6] = [
    0x0000_0000_0000_0000,
    0x0000_0000_0000_0001,
    0x0123_4567_89ab_cdef,
    0x5eed_5eed_5eed_5eed,
    0xc0ff_ee00_1234_5678,
    0xdead_beef_cafe_babe,
];
const CONFIG_PROPERTY_CASES_PER_SEED: usize = 128;
const DECISION_PROPERTY_CASES_PER_SEED: usize = 32;

/// Tiny deterministic SplitMix64 generator. It is defined here rather than
/// imported so the sample stream and failure seeds are self-contained.
struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn index(&mut self, bound: usize) -> usize {
        assert!(bound > 0);
        (self.next_u64() % bound as u64) as usize
    }

    fn coin(&mut self) -> bool {
        self.next_u64() & 1 == 0
    }

    fn pick<'a, T>(&mut self, choices: &'a [T]) -> &'a T {
        let i = self.index(choices.len());
        &choices[i]
    }
}

fn generate_domain_value(rng: &mut SplitMix64) -> String {
    const CURATED: [&str; 14] = [
        "example.test",
        "ads.example.test",
        "track.example.test",
        "telemetry.example.test",
        "cdn.example.test",
        "api.example.test",
        "example",
        "ads",
        "telemetry",
        "tracker.example.test",
        "t.co",
        "_service.internal",
        "hyphen-host.example",
        "sub.track.example.test",
    ];
    if rng.index(100) < 55 {
        return rng.pick(&CURATED).to_string();
    }
    let label_count = 1 + rng.index(3);
    let mut value = String::new();
    for label in 0..label_count {
        if label > 0 {
            value.push('.');
        }
        let first = match rng.index(3) {
            0 => 'd',
            1 => 's',
            _ => 'n',
        };
        write!(value, "{first}{:x}", rng.next_u64() & 0xffff_ffff).unwrap();
        match rng.index(4) {
            0 => value.push_str("_svc"),
            1 => value.push_str("-edge"),
            _ => {}
        }
    }
    value
}

fn generate_keyword_value(rng: &mut SplitMix64) -> String {
    const CURATED: [&str; 16] = [
        "ads",
        "track",
        "telemetry",
        "telemetry.",
        "cdn",
        "api",
        "srv",
        "_hidden",
        "-edge",
        "track-me",
        "img",
        "metric",
        "analytics",
        "static",
        "edge",
        "example.test",
    ];
    if rng.index(100) < 60 {
        rng.pick(&CURATED).to_string()
    } else {
        format!("k{:x}", rng.next_u64() & 0xffff_ffff_ffff)
    }
}

fn generate_ipv4_cidr(rng: &mut SplitMix64) -> (Ipv4Addr, u8) {
    let prefix = match rng.index(12) {
        0 => 0,
        1 => 1,
        2 => 7,
        3 => 8,
        4 => 12,
        5 => 16,
        6 => 23,
        7 => 24,
        8 => 30,
        9 => 31,
        10 => 32,
        _ => rng.index(33) as u8,
    };
    let high = (rng.next_u64() >> 32) as u32;
    let raw = (rng.next_u64() as u32) ^ high.rotate_left(13);
    (Ipv4Addr::from(mask_v4(raw, prefix)), prefix)
}

fn generate_ipv6_cidr(rng: &mut SplitMix64) -> (Ipv6Addr, u8) {
    let prefix = match rng.index(12) {
        0 => 0,
        1 => 1,
        2 => 8,
        3 => 16,
        4 => 32,
        5 => 48,
        6 => 56,
        7 => 64,
        8 => 96,
        9 => 120,
        10 => 128,
        _ => rng.index(129) as u8,
    };
    let raw = ((rng.next_u64() as u128) << 64) | rng.next_u64() as u128;
    (Ipv6Addr::from(mask_v6(raw, prefix)), prefix)
}

fn generate_rule_spec(rng: &mut SplitMix64, allow_match: bool) -> ORuleSpec {
    let roll = rng.index(if allow_match { 100 } else { 92 });
    match roll {
        0..=17 => ORuleSpec::Domain(generate_domain_value(rng)),
        18..=35 => ORuleSpec::Suffix(generate_domain_value(rng)),
        36..=51 => ORuleSpec::Keyword(generate_keyword_value(rng)),
        52..=69 => {
            let (network, prefix) = generate_ipv4_cidr(rng);
            ORuleSpec::Cidr4(network, prefix)
        }
        70..=91 => {
            let (network, prefix) = generate_ipv6_cidr(rng);
            ORuleSpec::Cidr6(network, prefix)
        }
        _ => {
            debug_assert!(allow_match);
            ORuleSpec::Match
        }
    }
}

fn generate_rule_target(rng: &mut SplitMix64, declared: &[String]) -> OTarget {
    let roll = rng.index(100);
    if !declared.is_empty() && roll < 35 {
        OTarget::Declared(rng.pick(declared).clone())
    } else if roll < 67 {
        OTarget::Direct
    } else {
        OTarget::Reject
    }
}

fn generate_model(rng: &mut SplitMix64) -> ModelConfig {
    let mode = if rng.coin() {
        OMode::Rule
    } else {
        OMode::Direct
    };
    let mixed_port = match rng.index(8) {
        0 => 0,
        1 => u16::MAX,
        2 => 7890,
        _ => rng.next_u64() as u16,
    };
    let bind = *rng.pick(&[
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V4(Ipv4Addr::new(127, 1, 2, 3)),
        IpAddr::V4(Ipv4Addr::new(127, 255, 255, 254)),
        IpAddr::V6(Ipv6Addr::LOCALHOST),
    ]);
    let log_level = *rng.pick(&["silent", "error", "warning", "info", "debug"]);
    let mut declared_names = Vec::new();
    let mut proxies = Vec::new();
    let proxy_count = rng.index(4);
    for i in 0..proxy_count {
        let name = format!("out{i}");
        let kind = rng
            .pick(&["http", "socks5", "mixed", "Trojan", "SS"])
            .to_string();
        declared_names.push(name.clone());
        proxies.push(OBound {
            name,
            kind,
            group: false,
        });
    }
    let mut groups = Vec::new();
    let group_count = rng.index(4);
    for i in 0..group_count {
        let name = format!("grp{i}");
        let kind = rng
            .pick(&["select", "url-test", "fallback", "Load-Balance"])
            .to_string();
        declared_names.push(name.clone());
        groups.push(OBound {
            name,
            kind,
            group: true,
        });
    }
    let mut ignored = BTreeSet::new();
    let ignored_count = rng.index(5);
    for _ in 0..ignored_count {
        ignored.insert(
            rng.pick(&[
                "tun",
                "dns",
                "experimental",
                "custom-cache",
                "sniffer",
                "rule-providers",
            ])
            .to_string(),
        );
    }
    let rules = match mode {
        OMode::Rule => {
            let count = 1 + rng.index(12);
            let mut rules = Vec::with_capacity(count);
            for _ in 0..count - 1 {
                let spec = generate_rule_spec(rng, false);
                let target = generate_rule_target(rng, &declared_names);
                rules.push(ModelRule { spec, target });
            }
            let target = generate_rule_target(rng, &declared_names);
            rules.push(ModelRule {
                spec: ORuleSpec::Match,
                target,
            });
            rules
        }
        OMode::Direct => {
            let count = rng.index(9);
            let mut rules = Vec::with_capacity(count);
            for _ in 0..count {
                let spec = generate_rule_spec(rng, true);
                let target = generate_rule_target(rng, &declared_names);
                rules.push(ModelRule { spec, target });
            }
            rules
        }
    };
    ModelConfig {
        mode,
        mixed_port,
        bind,
        log_level,
        proxies,
        groups,
        rules,
        ignored,
    }
}

fn generate_probe_port(rng: &mut SplitMix64) -> u16 {
    match rng.index(10) {
        0 => 0,
        1 => 1,
        2 => u16::MAX,
        3 => 53,
        4 => 443,
        5 => 8080,
        _ => rng.next_u64() as u16,
    }
}

fn check_property_decision(
    cfg: &Config,
    oracle: &OracleConfig,
    label: &str,
    yaml: &str,
    host: &str,
    port: u16,
) {
    if let Err(error) = check_decision(cfg, oracle, host, port) {
        panic!("{label}: {error}\n--- YAML ---\n{yaml}");
    }
}

/// Produce valid literal/domain spellings derived from each generated rule
/// (apex, descendant, label boundary, in/out-of-prefix neighbors), plus
/// unrelated random hosts and a fixed list of malformed inputs. Only strict
/// contract spellings are decorated with case/root-dot/whitespace; known lax
/// parser spellings such as bracketed IPv4 or repeated root dots stay out.
fn generate_host_probes(rng: &mut SplitMix64, model: &ModelConfig) -> (Vec<String>, Vec<String>) {
    let mut valid: Vec<String> = [
        "example.com",
        "EXAMPLE.TEST.",
        "www.example.test",
        "ads.example.test",
        "sub.ads.example.test",
        "xads.example.test",
        "ads.example.test.evil",
        "example.test.evil",
        "telemetry.example.test",
        "api.example.test",
        "cdn.example.test",
        "tracker.sub.example.test",
        "notrack.example.test",
        "track.example.test",
        "localhost",
        "LOCALHOST.",
        "_service.internal",
        "hyphen-host.example",
        "010.0.0.1",
        "010.0.0.1.",
        "127.1",
        "2130706433",
        "0xc0000000",
        "0",
        "4294967295",
        "192.0.2.1",
        "192.0.2.1.",
        "192.0.2.128",
        "255.255.255.255",
        "2001:db8::1",
        "2001:DB8:0:0:0:0:0:1",
        "[2001:db8::1]",
        "  [2001:DB8::1]  ",
        "::1",
        "::",
        "::ffff:192.0.2.1",
        "[::ffff:192.0.2.1]",
    ]
    .into_iter()
    .map(String::from)
    .collect();

    for rule in &model.rules {
        match &rule.spec {
            ORuleSpec::Match => {}
            ORuleSpec::Domain(value) => {
                valid.push(value.clone());
                valid.push(format!("{}.", value.to_ascii_uppercase()));
                valid.push(format!(" www.{value}.example "));
                valid.push(format!("x{value}"));
            }
            ORuleSpec::Suffix(value) => {
                valid.push(value.clone());
                valid.push(format!("child.{value}"));
                valid.push(format!("DEEP.SUB.{}.", value.to_ascii_uppercase()));
                valid.push(format!("x{value}"));
                if let Some((_, parent)) = value.split_once('.') {
                    valid.push(parent.to_string());
                }
            }
            ORuleSpec::Keyword(value) => {
                // Every generated keyword is non-empty, starts with a
                // non-dot character, and can be embedded in a valid domain
                // (a trailing keyword dot becomes an internal label dot).
                valid.push(format!("pre{value}suffix.example"));
                valid.push(format!("PRE{}SUFFIX.EXAMPLE.", value.to_ascii_uppercase()));
                valid.push(format!("  pre{value}suffix.example\t"));
                valid.push(format!("x{value}x.test"));
            }
            ORuleSpec::Cidr4(network, prefix) => {
                let network = Ipv4Addr::from(mask_v4(u32::from(*network), *prefix));
                let last = Ipv4Addr::from(u32::from(network) | v4_host_mask(*prefix));
                valid.push(network.to_string());
                valid.push(last.to_string());
                valid.push(format!("  {network}  "));
                valid.push(format!("{last}."));
                if *prefix > 0 {
                    let outside = Ipv4Addr::from(u32::from(network) ^ (1u32 << (32 - *prefix)));
                    valid.push(outside.to_string());
                }
            }
            ORuleSpec::Cidr6(network, prefix) => {
                let network = Ipv6Addr::from(mask_v6(u128::from(*network), *prefix));
                let last = Ipv6Addr::from(u128::from(network) | v6_host_mask(*prefix));
                valid.push(network.to_string());
                valid.push(last.to_string());
                valid.push(format!("[{}]", network.to_string().to_ascii_uppercase()));
                valid.push(format!("  [{}]  ", last.to_string().to_ascii_uppercase()));
                if *prefix > 0 {
                    let outside = Ipv6Addr::from(u128::from(network) ^ (1u128 << (128 - *prefix)));
                    valid.push(outside.to_string());
                }
            }
        }
    }

    for i in 0..6 {
        let label = rng.next_u64() & 0xffff_ffff;
        if i % 2 == 0 {
            valid.push(format!("h{label:x}.{}.example.test", rng.next_u64() & 0xff));
        } else {
            valid.push(format!("H{label:X}.Sub.Track.Example."));
        }
    }
    for _ in 0..3 {
        let high = rng.next_u64();
        let address = (high as u32) ^ ((high >> 32) as u32).rotate_left(17);
        valid.push(Ipv4Addr::from(address).to_string());
    }
    for _ in 0..3 {
        let raw = ((rng.next_u64() as u128) << 64) | rng.next_u64() as u128;
        valid.push(Ipv6Addr::from(raw).to_string());
    }

    let mut invalid: Vec<String> = [
        "",
        "   ",
        "\t\n",
        ".",
        ".leading.example",
        "double..label.example",
        "bad host.example",
        "bad/host.example",
        "bad@host.example",
        "例え.example",
        "café.example",
        "[2001:db8::1",
        "[not-an-ip]",
        "[]",
        "[::1]trailing",
        "fe80::1%eth0",
        "node:443",
        "a\\b",
    ]
    .into_iter()
    .map(String::from)
    .collect();
    invalid.push("a".repeat(254));
    invalid.push("a".repeat(256));
    (valid, invalid)
}
