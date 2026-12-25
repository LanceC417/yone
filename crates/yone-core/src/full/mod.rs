//! Opt-in full-v2 policy and configuration core.
//!
//! This module is pure policy/config code: it performs no DNS, file, socket
//! or HTTP I/O. Runtime health and manual selections enter only through
//! GroupInput, and DNS/proxy providers are validated declarations or inline
//! data that a separate importer may fetch or load.

mod dns;
mod group;
mod inbound;
mod migrate;
mod proxy;
mod regex;
mod rule;

pub use dns::{
    DnsCachePolicy, DnsConfig, DnsFallbackPolicy, EnhancedMode, FallbackFilter, ListenerConfig,
    ProviderBehavior, ProviderFormat, ProviderKind, ProxyProviderConfig, RuleProviderConfig,
    TunConfig, DEFAULT_DNS_CNAME_DEPTH, DEFAULT_DNS_REQUEST_TIMEOUT_MS,
    MAX_DNS_BOOTSTRAP_ADDRESSES_PER_HOST, MAX_DNS_BOOTSTRAP_HOSTS, MAX_DNS_CACHE_ENTRIES,
    MAX_DNS_CACHE_TTL_SECONDS, MAX_DNS_CNAME_DEPTH, MAX_DNS_ENTRIES, MAX_DNS_REQUEST_TIMEOUT_MS,
    MAX_DNS_URL_LEN, MAX_LISTENERS, MAX_PROVIDERS, MAX_PROVIDER_PAYLOAD_ENTRIES,
    MAX_PROVIDER_URL_LEN, MIN_DNS_CNAME_DEPTH, MIN_DNS_REQUEST_TIMEOUT_MS,
};
pub use group::{
    ExpectedStatus, GroupCandidates, GroupInput, GroupKind, GroupPlan, HealthCheck,
    HealthExpectedBody, HealthExpectedBodyBase64, HealthExpectedBodyBase64Prefix,
    HealthExpectedBodyPrefix, HealthExpectedHeader, HealthHeader, HealthHostHeader,
    HealthProbeMethod, HealthRequestBody, HealthRequestBodyBase64, HealthTlsServerName,
    HealthUserAgent, NodeHealth, ProxyGroup, DEFAULT_HEALTH_MAX_RESPONSE_HEAD_BYTES,
    MAX_EXPECTED_STATUS_LEN, MAX_GROUP_MEMBERS, MAX_HEALTH_CHUNKED_BODY_WIRE_BYTES,
    MAX_HEALTH_CONSECUTIVE_FAILURES, MAX_HEALTH_EXPECTED_BODY_BASE64_ENCODED_BYTES,
    MAX_HEALTH_EXPECTED_BODY_BYTES, MAX_HEALTH_HEADERS, MAX_HEALTH_HEADER_BYTES,
    MAX_HEALTH_HEADER_NAME_BYTES, MAX_HEALTH_HEADER_VALUE_BYTES, MAX_HEALTH_HOST_HEADER_BYTES,
    MAX_HEALTH_INTERVAL_MS, MAX_HEALTH_MAX_RESPONSE_HEADER_FIELDS,
    MAX_HEALTH_MAX_RESPONSE_HEAD_BYTES, MAX_HEALTH_REQUEST_BODY_BASE64_ENCODED_BYTES,
    MAX_HEALTH_REQUEST_BODY_BYTES, MAX_HEALTH_TIMEOUT_MS, MAX_HEALTH_TLS_SERVER_NAME_BYTES,
    MAX_HEALTH_USER_AGENT_BYTES, MAX_IDLE_HEALTH_INTERVAL, MAX_PROXY_GROUPS,
    MIN_HEALTH_EXPECTED_BODY_BASE64_ENCODED_BYTES, MIN_HEALTH_EXPECTED_BODY_PREFIX_BYTES,
    MIN_HEALTH_MAX_RESPONSE_HEADER_FIELDS, MIN_HEALTH_MAX_RESPONSE_HEAD_BYTES,
    MIN_HEALTH_REQUEST_BODY_BASE64_ENCODED_BYTES, MIN_HEALTH_REQUEST_BODY_BYTES,
};
pub use inbound::{InboundCredential, MAX_INBOUND_CREDENTIALS, MAX_INBOUND_CREDENTIAL_BYTES};
pub use migrate::{migrate_named_tcp_v1, LegacyV2Migration};
pub use proxy::{
    AnytlsOptions, GrpcOptions, H2Options, HttpOptions, Hysteria2Options, ProtocolProfile,
    ProxyNode, SecretString, Socks5Options, SsCipher, SsOptions, TlsOptions, Transport,
    TrojanOptions, TuicCongestion, TuicOptions, VlessFlow, VlessOptions, VmessOptions,
    VmessSecurity, WireguardOptions,
};
pub use regex::{MAX_REGEX_LEN, MAX_WILDCARD_LEN};
pub use rule::{
    HttpMethod, Network, PortSet, ProfileAction, ProfileDecision, ProfileRule, RouteContext,
    RuleCondition, MAX_LOGICAL_CHILDREN, MAX_LOGICAL_DEPTH, MAX_LOGICAL_NODES, MAX_PORT_RANGES,
    MAX_PROFILE_RULES, MAX_RESOLVED_IPS, MAX_RULE_LEN,
};

use crate::{
    Action, Config, ConfigError, ConfigSummary, Decision, DeclaredOutbound, IpAddr, Mapping, Mode,
    RouteError, Value,
};
use std::net::Ipv4Addr;
use std::str::FromStr;
use std::sync::OnceLock;

pub const FULL_V2_PROFILE: &str = "full-v2";
pub const MAX_PROXIES: usize = proxy::MAX_PROXIES;

/// Strict full-v2 configuration profile stored inside Config when the
/// top-level yone-profile key opts in. All fields are parsed, bounded values.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FullProfile {
    mixed_port: u16,
    bind_address: IpAddr,
    log_level: String,
    ipv6: bool,
    allow_lan: bool,
    proxies: Vec<ProxyNode>,
    groups: Vec<ProxyGroup>,
    rules: Vec<ProfileRule>,
    dns: DnsConfig,
    rule_providers: Vec<RuleProviderConfig>,
    proxy_providers: Vec<ProxyProviderConfig>,
    tun: TunConfig,
    listeners: Vec<ListenerConfig>,
    authentication: Vec<InboundCredential>,
}

impl FullProfile {
    pub fn profile_name(&self) -> &'static str {
        FULL_V2_PROFILE
    }
    pub fn is_full_v2(&self) -> bool {
        true
    }
    pub fn mixed_port(&self) -> u16 {
        self.mixed_port
    }
    pub fn bind_address(&self) -> IpAddr {
        self.bind_address
    }
    pub fn log_level(&self) -> &str {
        &self.log_level
    }
    pub fn ipv6(&self) -> bool {
        self.ipv6
    }
    pub fn allow_lan(&self) -> bool {
        self.allow_lan
    }
    pub fn proxy_nodes(&self) -> &[ProxyNode] {
        &self.proxies
    }
    pub fn proxy_node(&self, name: &str) -> Option<&ProxyNode> {
        self.proxies.iter().find(|node| node.name() == name)
    }
    pub fn proxy_groups(&self) -> &[ProxyGroup] {
        &self.groups
    }
    pub fn proxy_group(&self, name: &str) -> Option<&ProxyGroup> {
        self.groups.iter().find(|group| group.name() == name)
    }
    pub fn profile_rules(&self) -> &[ProfileRule] {
        &self.rules
    }
    pub fn dns(&self) -> &DnsConfig {
        &self.dns
    }
    pub fn rule_providers(&self) -> &[RuleProviderConfig] {
        &self.rule_providers
    }
    pub fn proxy_providers(&self) -> &[ProxyProviderConfig] {
        &self.proxy_providers
    }
    pub fn tun(&self) -> &TunConfig {
        &self.tun
    }
    pub fn listeners(&self) -> &[ListenerConfig] {
        &self.listeners
    }
    /// Explicit mixed-inbound username/password pairs. Empty preserves the
    /// existing unauthenticated loopback listener behavior.
    pub fn authentication(&self) -> &[InboundCredential] {
        &self.authentication
    }

    /// Compatibility projection for the legacy Config::summary API. The
    /// legacy summary cannot represent full-v2 actions or groups, so rules
    /// are intentionally left empty and a warning directs callers to the
    /// profile accessors rather than lying with a lossy action mapping.
    pub fn legacy_summary(&self, config: &Config) -> ConfigSummary {
        let mut declared: Vec<DeclaredOutbound> = self
            .proxies
            .iter()
            .map(|node| DeclaredOutbound {
                name: node.name().to_owned(),
                kind: node.kind().to_owned(),
                group: false,
            })
            .collect();
        declared.extend(self.groups.iter().map(|group| DeclaredOutbound {
            name: group.name().to_owned(),
            kind: group.kind().as_str().to_owned(),
            group: true,
        }));
        ConfigSummary {
            mode: Mode::Rule.as_str().into(),
            mixed_port: config.mixed_port(),
            bind_address: config.bind_address().to_string(),
            log_level: config.log_level().into(),
            rule_count: self.rules.len(),
            rules: Vec::new(),
            declared_outbounds: declared,
            ignored_sections: Vec::new(),
            warnings: vec![
                "full-v2 profile: use profile_rules, decide_context and the node/group accessors; the legacy ConfigSummary rule view cannot represent full-v2 actions"
                    .into(),
            ],
        }
    }

    /// Evaluate a RouteContext and resolve a NamedProxy target to either a
    /// concrete executable node or a GroupPlan. Fresh evaluation is compared
    /// exactly to the supplied decision; a stale, altered or fabricated
    /// decision fails with INVALID_DECISION. Group planning uses only the
    /// supplied GroupInput and performs no I/O. A select/url-test/fallback
    /// group plan carries exactly one node; load-balance carries every alive
    /// candidate in declaration order; relay carries the concatenated alive
    /// chain in order.
    pub fn resolve_context_plan(
        &self,
        ctx: &RouteContext,
        decision: &ProfileDecision,
        input: &GroupInput,
    ) -> Result<ProfileRoutePlan, RouteError> {
        let current = self.decide_context(ctx)?;
        if current != *decision {
            return Err(RouteError::new(
                "INVALID_DECISION",
                "decision does not match a fresh evaluation of this profile",
            ));
        }
        match decision.action {
            ProfileAction::Direct => Ok(ProfileRoutePlan::Direct),
            ProfileAction::Reject => Ok(ProfileRoutePlan::Reject),
            ProfileAction::RejectDrop => Ok(ProfileRoutePlan::RejectDrop),
            ProfileAction::Pass => Err(RouteError::new(
                "INVALID_DECISION",
                "PASS is not a terminal profile decision",
            )),
            ProfileAction::NamedProxy => {
                if let Some(node) = self.proxy_node(&decision.target) {
                    if !node.is_executable() {
                        return Err(RouteError::new(
                            "UNSUPPORTED_OUTBOUND_TYPE",
                            "the selected proxy type has a configuration model but no executable plan in this core",
                        ));
                    }
                    return Ok(ProfileRoutePlan::NamedProxy(node.clone()));
                }
                if self.proxy_group(&decision.target).is_some() {
                    let plan = self.plan_group(&decision.target, input)?;
                    return Ok(ProfileRoutePlan::Group(plan));
                }
                Err(RouteError::new(
                    "UNKNOWN_TARGET",
                    "decision target is neither a configured node nor a configured group",
                ))
            }
        }
    }

    pub fn route_context_plan(
        &self,
        ctx: &RouteContext,
        input: &GroupInput,
    ) -> Result<ProfileRoutePlan, RouteError> {
        let decision = self.decide_context(ctx)?;
        self.resolve_context_plan(ctx, &decision, input)
    }

    fn legacy_decide(&self, host: &str, port: u16) -> Result<Decision, RouteError> {
        let ctx = RouteContext::new(host, port).with_network(Network::Tcp);
        let profile_decision = self.decide_context(&ctx)?;
        let action = match profile_decision.action {
            ProfileAction::Direct => Action::Direct,
            ProfileAction::Reject | ProfileAction::RejectDrop => Action::Reject,
            ProfileAction::Pass => {
                return Err(RouteError::new(
                    "INVALID_DECISION",
                    "PASS is not a terminal profile decision",
                ))
            }
            ProfileAction::NamedProxy => Action::NamedProxy,
        };
        Ok(Decision {
            action,
            target: profile_decision.target,
            rule: profile_decision.rule,
            rule_index: Some(profile_decision.rule_index),
            host: profile_decision.host,
            port: profile_decision.port,
        })
    }
}

/// Resolved full-v2 route plan. Group targets return a full GroupPlan so relay
/// chains and load-balance candidate lists are never flattened or lied about.
/// Debug/accessors expose credentials only through redacted types.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)]
pub enum ProfileRoutePlan {
    Direct,
    Reject,
    RejectDrop,
    NamedProxy(ProxyNode),
    Group(GroupPlan),
}

const FULL_TOP_LEVEL_FIELDS: &[&str] = &[
    "yone-profile",
    "mixed-port",
    "bind-address",
    "allow-lan",
    "mode",
    "log-level",
    "ipv6",
    "proxies",
    "proxy-groups",
    "rules",
    "dns",
    "rule-providers",
    "proxy-providers",
    "tun",
    "listeners",
    "authentication",
    "s5-outbound",
    "s5-select",
];

pub(super) fn parse_config_full(map: &Mapping) -> Result<Config, ConfigError> {
    match crate::get(map, "yone-profile") {
        Some(Value::String(value)) if value == FULL_V2_PROFILE => {}
        _ => {
            return Err(ConfigError::new(
                "UNSUPPORTED_YONE_PROFILE",
                "yone-profile must be the exact string full-v2; omit the key for legacy behavior",
            ))
        }
    }
    for key in map.keys() {
        let Some(name) = key.as_str() else {
            return Err(ConfigError::new(
                "INVALID_CONFIG",
                "top-level keys must be strings",
            ));
        };
        if FULL_TOP_LEVEL_FIELDS.contains(&name) {
            if (name == "s5-outbound" || name == "s5-select")
                && !matches!(crate::get(map, name), None | Some(Value::Null))
            {
                return Err(ConfigError::new(
                    "UNSUPPORTED_PROFILE_FIELD",
                    "the full-v2 profile does not mix s5-outbound or s5-select with its own proxies and groups",
                ));
            }
            continue;
        }
        return Err(ConfigError::new(
            "UNKNOWN_TOP_LEVEL_SECTION",
            "unsupported top-level section in the full-v2 profile",
        ));
    }

    let mode = match crate::get(map, "mode") {
        None | Some(Value::Null) => "rule".to_owned(),
        Some(Value::String(v)) => v.to_ascii_lowercase(),
        Some(_) => return Err(ConfigError::new("INVALID_CONFIG", "mode must be a string")),
    };
    if mode != "rule" {
        return Err(ConfigError::new(
            "UNSUPPORTED_MODE",
            "full-v2 profile supports only mode: rule; implicit direct fallback is forbidden",
        ));
    }

    let mixed_port = match crate::get(map, "mixed-port") {
        None | Some(Value::Null) => 7890u16,
        Some(v) => v
            .as_u64()
            .and_then(|n| u16::try_from(n).ok())
            .ok_or_else(|| {
                ConfigError::new(
                    "INVALID_PORT",
                    "mixed-port must be an integer from 0 to 65535 (0 = OS-assigned, for embedding/tests)",
                )
            })?,
    };

    let bind_address = match crate::get(map, "bind-address") {
        None | Some(Value::Null) => IpAddr::from(Ipv4Addr::LOCALHOST),
        Some(v) => {
            let raw = v.as_str().ok_or_else(|| {
                ConfigError::new(
                    "INVALID_BIND_ADDRESS",
                    "bind-address must be a loopback IP literal",
                )
            })?;
            let ip = IpAddr::from_str(raw.trim()).map_err(|_| {
                ConfigError::new(
                    "INVALID_BIND_ADDRESS",
                    "bind-address must be a loopback IP literal",
                )
            })?;
            if !ip.is_loopback() {
                return Err(ConfigError::new(
                    "NON_LOOPBACK_BIND",
                    "only loopback bind-address values are allowed; non-loopback binding is refused",
                ));
            }
            ip
        }
    };

    let allow_lan = match crate::get(map, "allow-lan") {
        None | Some(Value::Null) => false,
        Some(Value::Bool(false)) => false,
        Some(Value::Bool(true)) => {
            return Err(ConfigError::new(
                "UNSUPPORTED_FIELD",
                "allow-lan: true is refused; only loopback listeners are implemented",
            ))
        }
        Some(_) => {
            return Err(ConfigError::new(
                "INVALID_CONFIG",
                "allow-lan must be a boolean",
            ))
        }
    };

    let ipv6 = match crate::get(map, "ipv6") {
        None | Some(Value::Null) => false,
        Some(Value::Bool(v)) => *v,
        Some(_) => return Err(ConfigError::new("INVALID_CONFIG", "ipv6 must be a boolean")),
    };

    let log_level = match crate::get(map, "log-level") {
        None | Some(Value::Null) => "info".to_owned(),
        Some(Value::String(v)) => v.to_ascii_lowercase(),
        Some(_) => {
            return Err(ConfigError::new(
                "INVALID_CONFIG",
                "log-level must be a string",
            ))
        }
    };
    if !["silent", "error", "warning", "info", "debug"].contains(&log_level.as_str()) {
        return Err(ConfigError::new(
            "INVALID_CONFIG",
            "log-level must be silent, error, warning, info or debug",
        ));
    }

    let authentication = inbound::parse_authentication(map)?;
    let proxies = proxy::parse_proxies(map)?;
    let groups = group::parse_groups(map, &proxies)?;
    let mut known_targets = std::collections::BTreeSet::new();
    for node in &proxies {
        known_targets.insert(node.name().to_owned());
    }
    for group in &groups {
        known_targets.insert(group.name().to_owned());
    }
    let rules = rule::parse_rules(map, &known_targets)?;
    let dns = dns::parse_dns(map)?;
    let rule_providers = dns::parse_rule_providers(map, &known_targets)?;
    let (proxy_providers, _inline_nodes) = dns::parse_proxy_providers(map, &known_targets)?;
    let tun = dns::parse_tun(map)?;
    let listeners = dns::parse_listeners(map)?;

    let profile = FullProfile {
        mixed_port,
        bind_address,
        log_level: log_level.clone(),
        ipv6,
        allow_lan,
        proxies,
        groups,
        rules,
        dns,
        rule_providers,
        proxy_providers,
        tun,
        listeners,
        authentication,
    };
    Ok(Config {
        mode: Mode::Rule,
        mixed_port,
        bind_address,
        log_level,
        rules: Vec::new(),
        declared: Vec::new(),
        named_outbounds: Vec::new(),
        select_groups: Vec::new(),
        ignored_sections: Vec::new(),
        profile: Some(profile),
    })
}

static EMPTY_DNS: OnceLock<DnsConfig> = OnceLock::new();
static EMPTY_TUN: OnceLock<TunConfig> = OnceLock::new();

impl Config {
    pub fn is_full_v2(&self) -> bool {
        self.profile.is_some()
    }
    /// "full-v2" for opted-in configs, otherwise "legacy".
    pub fn profile_name(&self) -> &str {
        if self.profile.is_some() {
            FULL_V2_PROFILE
        } else {
            "legacy"
        }
    }
    pub fn profile(&self) -> Option<&FullProfile> {
        self.profile.as_ref()
    }
    pub fn proxy_nodes(&self) -> &[ProxyNode] {
        self.profile
            .as_ref()
            .map(|p| p.proxies.as_slice())
            .unwrap_or(&[])
    }
    pub fn proxy_node(&self, name: &str) -> Option<&ProxyNode> {
        self.profile.as_ref().and_then(|p| p.proxy_node(name))
    }
    pub fn proxy_groups(&self) -> &[ProxyGroup] {
        self.profile
            .as_ref()
            .map(|p| p.groups.as_slice())
            .unwrap_or(&[])
    }
    pub fn proxy_group(&self, name: &str) -> Option<&ProxyGroup> {
        self.profile.as_ref().and_then(|p| p.proxy_group(name))
    }
    pub fn profile_rules(&self) -> &[ProfileRule] {
        self.profile
            .as_ref()
            .map(|p| p.rules.as_slice())
            .unwrap_or(&[])
    }
    pub fn dns(&self) -> &DnsConfig {
        match &self.profile {
            Some(p) => &p.dns,
            None => EMPTY_DNS.get_or_init(DnsConfig::default),
        }
    }
    pub fn rule_providers(&self) -> &[RuleProviderConfig] {
        self.profile
            .as_ref()
            .map(|p| p.rule_providers.as_slice())
            .unwrap_or(&[])
    }
    pub fn proxy_providers(&self) -> &[ProxyProviderConfig] {
        self.profile
            .as_ref()
            .map(|p| p.proxy_providers.as_slice())
            .unwrap_or(&[])
    }
    pub fn tun(&self) -> &TunConfig {
        match &self.profile {
            Some(p) => &p.tun,
            None => EMPTY_TUN.get_or_init(TunConfig::default),
        }
    }
    pub fn listeners(&self) -> &[ListenerConfig] {
        self.profile
            .as_ref()
            .map(|p| p.listeners.as_slice())
            .unwrap_or(&[])
    }
    pub fn decide_context(&self, ctx: &RouteContext) -> Result<ProfileDecision, RouteError> {
        match &self.profile {
            Some(p) => p.decide_context(ctx),
            None => Err(RouteError::new(
                "FULL_PROFILE_REQUIRED",
                "decide_context requires yone-profile: full-v2; legacy configs support decide(host, port)",
            )),
        }
    }
    pub fn resolve_context_plan(
        &self,
        ctx: &RouteContext,
        decision: &ProfileDecision,
        input: &GroupInput,
    ) -> Result<ProfileRoutePlan, RouteError> {
        match &self.profile {
            Some(p) => p.resolve_context_plan(ctx, decision, input),
            None => Err(RouteError::new(
                "FULL_PROFILE_REQUIRED",
                "resolve_context_plan requires yone-profile: full-v2",
            )),
        }
    }
    pub fn route_context_plan(
        &self,
        ctx: &RouteContext,
        input: &GroupInput,
    ) -> Result<ProfileRoutePlan, RouteError> {
        match &self.profile {
            Some(p) => p.route_context_plan(ctx, input),
            None => Err(RouteError::new(
                "FULL_PROFILE_REQUIRED",
                "route_context_plan requires yone-profile: full-v2",
            )),
        }
    }
    pub fn group_candidates(&self, group: &str) -> Result<GroupCandidates, RouteError> {
        match &self.profile {
            Some(p) => p.group_candidates(group),
            None => Err(RouteError::new(
                "FULL_PROFILE_REQUIRED",
                "group_candidates requires yone-profile: full-v2",
            )),
        }
    }
    pub fn plan_group(&self, group: &str, input: &GroupInput) -> Result<GroupPlan, RouteError> {
        match &self.profile {
            Some(p) => p.plan_group(group, input),
            None => Err(RouteError::new(
                "FULL_PROFILE_REQUIRED",
                "plan_group requires yone-profile: full-v2",
            )),
        }
    }
    pub(super) fn legacy_decide(&self, host: &str, port: u16) -> Result<Decision, RouteError> {
        match &self.profile {
            Some(p) => p.legacy_decide(host, port),
            None => Err(RouteError::new(
                "FULL_PROFILE_REQUIRED",
                "legacy decide called on a full-v2 configuration without a profile",
            )),
        }
    }
}
