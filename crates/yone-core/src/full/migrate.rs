//! Explicit, conservative migration from `s5-outbound: named-tcp-v1` to full-v2.
//!
//! Only plaintext named HTTP CONNECT and SOCKS5 nodes, flat manual `select`
//! groups whose candidates are all direct nodes, and rules expressible without
//! widening their matching semantics are accepted. Everything else is refused
//! as a whole with a stable `LEGACY_*` error code. No network, DNS or file I/O
//! happens here, and no YAML or credentials are exposed by the returned type.

use super::{ProtocolProfile, TlsOptions};
use crate::{Action, Config, ConfigError, Mode, OutboundProtocol, Rule, RuleMatcher};
use serde_yaml::{Mapping, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

const NOT_REPRESENTABLE: &str =
    "legacy configuration is outside the explicit named-tcp-v1 to full-v2 migration subset";

/// Validated full-v2 configuration plus the explicit manual selections that
/// preserve every legacy select group's configured choice.
///
/// This type deliberately implements neither `Display` nor `Serialize`: the
/// configuration's credentials are only obtainable through [`Self::config`]
/// or [`Self::into_parts`] for integration with the runtime or a separate
/// explicit exporter. `Debug` never renders configuration or credentials.
#[derive(Clone, PartialEq, Eq)]
pub struct LegacyV2Migration {
    config: Config,
    selections: BTreeMap<String, String>,
}

impl LegacyV2Migration {
    /// The validated full-v2 configuration. Callers own credential handling.
    pub fn config(&self) -> &Config {
        &self.config
    }

    /// Pinned initial selections, keyed by select-group name.
    pub fn selections(&self) -> &BTreeMap<String, String> {
        &self.selections
    }

    /// Move out the configuration and its initial manual selections.
    pub fn into_parts(self) -> (Config, BTreeMap<String, String>) {
        (self.config, self.selections)
    }
}

impl fmt::Debug for LegacyV2Migration {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LegacyV2Migration")
            .field("config", &"<redacted>")
            .field("selection_count", &self.selections.len())
            .finish_non_exhaustive()
    }
}

fn reject(code: &str, message: &str) -> ConfigError {
    ConfigError::new(code, message)
}

fn not_representable() -> ConfigError {
    reject("LEGACY_CONFIG_NOT_REPRESENTABLE", NOT_REPRESENTABLE)
}

/// Migrate one strict legacy configuration to full-v2 without executing it.
///
/// The source must already carry `s5-outbound: named-tcp-v1`. Accepted legacy
/// validation errors retain their original stable core codes. Unsupported
/// subsets return `LEGACY_PROFILE_REQUIRED`,
/// `LEGACY_DIRECT_MODE_UNSUPPORTED`, `LEGACY_IPV6_UNSUPPORTED`,
/// `LEGACY_NESTED_GROUP_UNSUPPORTED`, `LEGACY_UNKNOWN_SECTIONS_UNSUPPORTED`,
/// `LEGACY_RULE_NOT_REPRESENTABLE`, or `LEGACY_CONFIG_NOT_REPRESENTABLE`.
/// Error text never contains configuration values or credentials.
pub fn migrate_named_tcp_v1(source: &str) -> Result<LegacyV2Migration, ConfigError> {
    let legacy = crate::parse_config(source)?;

    // The raw document is inspected only to recover `ipv6: true`, which the
    // legacy parser validates and then discards. Parsing the already accepted
    // document again is bounded by the same parser limits as parse_config.
    let raw: Value = crate::yaml::parse_value(source).map_err(|_| not_representable())?;
    let root = raw.as_mapping().ok_or_else(not_representable)?;
    let marker = raw_get(root, "s5-outbound");
    let named_profile =
        matches!(marker, Some(Value::String(value)) if value == crate::NAMED_TCP_V1_PROFILE);
    if !named_profile || legacy.profile.is_some() {
        return Err(reject(
            "LEGACY_PROFILE_REQUIRED",
            "legacy migration requires a named-tcp-v1 configuration; declaration-only, full-v2 and other profiles are refused",
        ));
    }
    if !legacy.ignored_sections.is_empty() {
        return Err(reject(
            "LEGACY_UNKNOWN_SECTIONS_UNSUPPORTED",
            "legacy configuration contains ignored sections that full-v2 cannot preserve",
        ));
    }
    if legacy.mode != Mode::Rule {
        return Err(reject(
            "LEGACY_DIRECT_MODE_UNSUPPORTED",
            "legacy direct mode has no lossless full-v2 rule-mode equivalent",
        ));
    }
    match raw_get(root, "ipv6") {
        None | Some(Value::Null) | Some(Value::Bool(false)) => {}
        Some(Value::Bool(true)) => {
            return Err(reject(
                "LEGACY_IPV6_UNSUPPORTED",
                "legacy ipv6: true cannot be represented without changing address-family behavior",
            ));
        }
        Some(_) => return Err(not_representable()),
    }

    let group_names: BTreeSet<&str> = legacy
        .select_groups
        .iter()
        .map(|group| group.name.as_str())
        .collect();
    if legacy.select_groups.iter().any(|group| {
        group
            .candidates
            .iter()
            .any(|candidate| group_names.contains(candidate.as_str()))
    }) {
        return Err(reject(
            "LEGACY_NESTED_GROUP_UNSUPPORTED",
            "legacy select groups with nested group references are refused; only flat groups over direct nodes migrate",
        ));
    }

    let rendered = render_candidate(&legacy)?;
    let migrated = crate::parse_config(&rendered).map_err(|_| not_representable())?;
    let profile = migrated.profile.as_ref().ok_or_else(not_representable)?;
    if migrated.mode != Mode::Rule
        || profile.mixed_port() != legacy.mixed_port
        || profile.bind_address() != legacy.bind_address
        || profile.log_level() != legacy.log_level
        || profile.ipv6()
        || profile.allow_lan()
        || profile.dns().enable
    {
        return Err(not_representable());
    }
    verify_nodes(&legacy, profile)?;
    verify_groups(&legacy, profile)?;
    verify_rules(&legacy, profile)?;

    let selections: BTreeMap<String, String> = legacy
        .select_groups
        .iter()
        .map(|group| (group.name.clone(), group.selected.clone()))
        .collect();
    if selections.len() != legacy.select_groups.len() {
        return Err(not_representable());
    }
    for (group_name, selected) in &selections {
        let Some(group) = profile.proxy_group(group_name) else {
            return Err(not_representable());
        };
        if !group
            .proxies()
            .iter()
            .any(|candidate| candidate == selected)
        {
            return Err(not_representable());
        }
    }

    Ok(LegacyV2Migration {
        config: migrated,
        selections,
    })
}

fn raw_get<'a>(map: &'a Mapping, key: &str) -> Option<&'a Value> {
    map.get(Value::String(key.to_owned()))
}

fn insert(map: &mut Mapping, key: &str, value: Value) {
    map.insert(Value::String(key.to_owned()), value);
}

fn text(value: &str) -> Value {
    Value::String(value.to_owned())
}

/// Build a typed YAML value tree, serialize it, and let the normal strict
/// full-v2 parser validate it. No configuration text escapes this module.
fn render_candidate(legacy: &Config) -> Result<String, ConfigError> {
    let mut root = Mapping::new();
    insert(&mut root, "yone-profile", text("full-v2"));
    insert(&mut root, "mode", text("rule"));
    insert(&mut root, "mixed-port", Value::from(legacy.mixed_port));
    insert(
        &mut root,
        "bind-address",
        text(&legacy.bind_address.to_string()),
    );
    insert(&mut root, "log-level", text(&legacy.log_level));
    insert(&mut root, "allow-lan", Value::Bool(false));
    insert(&mut root, "ipv6", Value::Bool(false));

    let mut proxies = Vec::with_capacity(legacy.named_outbounds.len());
    for node in &legacy.named_outbounds {
        let mut proxy = Mapping::new();
        insert(&mut proxy, "name", text(&node.name));
        insert(
            &mut proxy,
            "type",
            text(match node.protocol {
                OutboundProtocol::HttpConnect => "http",
                OutboundProtocol::Socks5 => "socks5",
            }),
        );
        insert(&mut proxy, "server", text(&node.host));
        insert(&mut proxy, "port", Value::from(node.port));
        if let Some(credentials) = &node.credentials {
            insert(&mut proxy, "username", text(credentials.username()));
            insert(&mut proxy, "password", text(credentials.password()));
        }
        proxies.push(Value::Mapping(proxy));
    }
    insert(&mut root, "proxies", Value::Sequence(proxies));

    let mut groups = Vec::with_capacity(legacy.select_groups.len());
    for group in &legacy.select_groups {
        let mut rendered = Mapping::new();
        insert(&mut rendered, "name", text(&group.name));
        insert(&mut rendered, "type", text("select"));
        insert(
            &mut rendered,
            "proxies",
            Value::Sequence(group.candidates.iter().map(|name| text(name)).collect()),
        );
        groups.push(Value::Mapping(rendered));
    }
    insert(&mut root, "proxy-groups", Value::Sequence(groups));

    let mut rules = Vec::with_capacity(legacy.rules.len());
    for rule in &legacy.rules {
        rules.push(text(&render_rule(rule)?));
    }
    insert(&mut root, "rules", Value::Sequence(rules));

    serde_yaml::to_string(&Value::Mapping(root)).map_err(|_| not_representable())
}

fn render_rule(rule: &Rule) -> Result<String, ConfigError> {
    let bad_rule = || {
        reject(
            "LEGACY_RULE_NOT_REPRESENTABLE",
            "a legacy rule, target or DOMAIN-KEYWORD cannot be represented exactly in full-v2",
        )
    };
    let target = match rule.action {
        Action::Direct => "DIRECT".to_owned(),
        Action::Reject => "REJECT".to_owned(),
        Action::NamedProxy => {
            if rule.target.is_empty() {
                return Err(bad_rule());
            }
            rule.target.clone()
        }
        Action::UnsupportedTarget => return Err(bad_rule()),
    };
    let rule = match &rule.matcher {
        RuleMatcher::Match => format!("MATCH,{target}"),
        RuleMatcher::Domain(value) => format!("DOMAIN,{value},{target}"),
        RuleMatcher::DomainSuffix(value) => format!("DOMAIN-SUFFIX,{value},{target}"),
        RuleMatcher::DomainKeyword(value) => {
            if value.is_empty()
                || value.len() > 253
                || !value
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
            {
                return Err(bad_rule());
            }
            format!("DOMAIN-KEYWORD,{value},{target}")
        }
        RuleMatcher::IpCidr { network, family } => {
            let kind = match (*family, network.network()) {
                (4, std::net::IpAddr::V4(_)) => "IP-CIDR",
                (6, std::net::IpAddr::V6(_)) => "IP-CIDR6",
                _ => return Err(bad_rule()),
            };
            format!("{kind},{},{target},no-resolve", network.text())
        }
    };
    Ok(rule)
}

fn tls_absent(tls: &TlsOptions) -> bool {
    !tls.enabled && tls.sni.is_none() && tls.alpn.is_empty()
}

fn verify_nodes(legacy: &Config, profile: &super::FullProfile) -> Result<(), ConfigError> {
    let nodes = profile.proxy_nodes();
    if nodes.len() != legacy.named_outbounds.len() {
        return Err(not_representable());
    }
    for (old, new) in legacy.named_outbounds.iter().zip(nodes) {
        if new.name() != old.name || new.server() != old.host || new.port() != old.port {
            return Err(not_representable());
        }
        let exact = match (old.protocol, new.protocol()) {
            (OutboundProtocol::HttpConnect, ProtocolProfile::Http(options)) => {
                tls_absent(&options.tls)
                    && same_credentials(old, &options.username, &options.password)
            }
            (OutboundProtocol::Socks5, ProtocolProfile::Socks5(options)) => {
                tls_absent(&options.tls)
                    && same_credentials(old, &options.username, &options.password)
            }
            _ => false,
        };
        if !exact {
            return Err(not_representable());
        }
    }
    Ok(())
}

fn same_credentials(
    old: &crate::OutboundEndpoint,
    username: &Option<super::SecretString>,
    password: &Option<super::SecretString>,
) -> bool {
    match (&old.credentials, username, password) {
        (None, None, None) => true,
        (Some(expected), Some(user), Some(pass)) => {
            user.expose_secret() == expected.username()
                && pass.expose_secret() == expected.password()
        }
        _ => false,
    }
}

fn verify_groups(legacy: &Config, profile: &super::FullProfile) -> Result<(), ConfigError> {
    let groups = profile.proxy_groups();
    if groups.len() != legacy.select_groups.len() {
        return Err(not_representable());
    }
    for (old, new) in legacy.select_groups.iter().zip(groups) {
        if new.name() != old.name
            || new.proxies() != old.candidates.as_slice()
            || new.kind() != super::GroupKind::Select
            || new.health().is_some()
            || !new.include().is_empty()
            || !new.exclude().is_empty()
            || new.has_filter()
            || new.has_exclude_filter()
        {
            return Err(not_representable());
        }
    }
    Ok(())
}

fn verify_rules(legacy: &Config, profile: &super::FullProfile) -> Result<(), ConfigError> {
    use super::{ProfileAction, RuleCondition};
    use std::net::IpAddr;

    let rules = profile.profile_rules();
    if rules.len() != legacy.rules.len() {
        return Err(not_representable());
    }
    for (old, new) in legacy.rules.iter().zip(rules) {
        if new.index() != old.index + 1 {
            return Err(not_representable());
        }
        let target_matches = match old.action {
            Action::Direct => new.action() == ProfileAction::Direct && new.target() == "DIRECT",
            Action::Reject => new.action() == ProfileAction::Reject && new.target() == "REJECT",
            Action::NamedProxy => {
                new.action() == ProfileAction::NamedProxy && new.target() == old.target
            }
            Action::UnsupportedTarget => false,
        };
        let condition_matches = match (&old.matcher, new.condition()) {
            (RuleMatcher::Match, RuleCondition::Match) => true,
            (RuleMatcher::Domain(a), RuleCondition::Domain(b)) => a == b,
            (RuleMatcher::DomainSuffix(a), RuleCondition::DomainSuffix(b)) => a == b,
            (RuleMatcher::DomainKeyword(a), RuleCondition::DomainKeyword(b)) => a == b,
            (
                RuleMatcher::IpCidr { network, family },
                RuleCondition::IpCidr {
                    network: found,
                    no_resolve,
                },
            ) if *family == 4 => {
                matches!(network.network(), IpAddr::V4(_)) && found == network && *no_resolve
            }
            (
                RuleMatcher::IpCidr { network, family },
                RuleCondition::IpCidr6 {
                    network: found,
                    no_resolve,
                },
            ) if *family == 6 => {
                matches!(network.network(), IpAddr::V6(_)) && found == network && *no_resolve
            }
            _ => false,
        };
        if !target_matches || !condition_matches {
            return Err(not_representable());
        }
    }
    Ok(())
}
