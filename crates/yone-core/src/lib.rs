//! Pure, transport-independent Yone primitives.
//!
//! This crate owns configuration meaning and routing decisions. It performs no
//! I/O, so the same rules can be reused by the TCP runtime, future TUN/UDP
//! adapters, and conformance harnesses.

mod preview;
mod yaml;
pub use preview::*;
mod full;
pub use full::*;

use serde::Serialize;
use serde_yaml::{Mapping, Value};
use std::collections::BTreeSet;
use std::fmt;
use std::net::IpAddr;
use std::str::FromStr;

pub const NAME: &str = "yone";
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
/// Version string frozen in the ABI v1 `core.info` compatibility reply.
/// Package releases advance [`VERSION`] without rewriting that reply.
pub const CORE_INFO_VERSION: &str = "0.1.0";
pub const ABI_VERSION: u32 = 1;
pub const MAX_CONFIG_BYTES: usize = 1_048_576;
pub const BUILTIN_OUTBOUNDS: [&str; 2] = ["DIRECT", "REJECT"];
/// Maximum number of named outbound nodes accepted by the strict
/// `s5-outbound: named-tcp-v1` candidate profile.
pub const MAX_NAMED_OUTBOUNDS: usize = 256;
/// The one opt-in value accepted for the top-level `s5-outbound` key.
///
/// Omitting the key, or setting it to YAML `null`, keeps legacy declaration
/// semantics. Any other value is rejected explicitly.
pub const NAMED_TCP_V1_PROFILE: &str = "named-tcp-v1";
/// The one opt-in value accepted for the top-level `s5-select` key when
/// `s5-outbound: named-tcp-v1` is active. Manual selection is a separate,
/// explicit candidate: without both exact opt-ins `s5-select` has no effect.
pub const MANUAL_SELECT_V1_PROFILE: &str = "manual-select-v1";
/// Maximum number of explicitly manually selected groups (ADR-0029).
pub const MAX_SELECT_GROUPS: usize = 256;
/// Maximum number of candidate references in one manual select group.
pub const MAX_SELECT_GROUP_MEMBERS: usize = 256;

const S5_OUTBOUND_KEY: &str = "s5-outbound";
const S5_SELECT_KEY: &str = "s5-select";
const KNOWN_TOP_LEVEL_KEYS: [&str; 10] = [
    "mixed-port",
    "bind-address",
    "allow-lan",
    "mode",
    "log-level",
    "ipv6",
    "proxies",
    "proxy-groups",
    "rules",
    S5_OUTBOUND_KEY,
];
const RESERVED_OUTBOUND_NAMES: [&str; 6] = [
    "DIRECT",
    "REJECT",
    "REJECT-DROP",
    "PASS",
    "COMPATIBLE",
    "GLOBAL",
];
const NAMED_OUTBOUND_FIELDS: [&str; 6] = ["name", "type", "server", "port", "username", "password"];
const SELECT_GROUP_FIELDS: [&str; 4] = ["name", "type", "proxies", "select"];

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ConfigError {
    pub code: String,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule_index: Option<usize>,
}

impl ConfigError {
    fn new(code: &str, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
            rule_index: None,
        }
    }
    fn rule(index: usize, code: &str, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
            rule_index: Some(index),
        }
    }
}
impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}
impl std::error::Error for ConfigError {}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RouteError {
    pub code: String,
    pub message: String,
}
impl RouteError {
    fn new(code: &str, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
        }
    }
}
impl fmt::Display for RouteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}
impl std::error::Error for RouteError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Rule,
    Direct,
}
impl Mode {
    pub fn as_str(self) -> &'static str {
        match self {
            Mode::Rule => "rule",
            Mode::Direct => "direct",
        }
    }
}

/// What a matched rule asks the data plane to do.
///
/// `Direct` and `Reject` keep their v0.1 meaning. A named target in the legacy
/// declaration-only configuration is remembered as `UnsupportedTarget` so
/// callers can reject it explicitly rather than sending that traffic `Direct`.
/// `NamedProxy` is reachable only when a configuration explicitly opts into
/// [`NAMED_TCP_V1_PROFILE`] through `s5-outbound`; its target is a configured
/// node name and its upstream parameters are obtained separately through
/// [`Config::resolve_plan`]. Credentials and upstream ports never enter a
/// [`Decision`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Action {
    Direct,
    Reject,
    UnsupportedTarget,
    NamedProxy,
}

/// Upstream protocol of one strictly configured named outbound.
///
/// `HttpConnect` selects HTTP CONNECT over a plain TCP connection to the proxy
/// node. `Socks5` selects a SOCKS5 TCP CONNECT, using no authentication when
/// [`OutboundEndpoint::credentials`] is `None` or RFC 1929 username/password
/// authentication when it is `Some`. No UDP, TLS-to-proxy or other transport
/// is selected by this candidate profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OutboundProtocol {
    HttpConnect,
    Socks5,
}

impl OutboundProtocol {
    fn config_name(self) -> &'static str {
        match self {
            Self::HttpConnect => "http",
            Self::Socks5 => "socks5",
        }
    }
}

/// Synthetic or operator-supplied proxy credentials for one named outbound.
///
/// Values are preserved exactly as configured (no trimming or normalization)
/// and are available only through the accessor methods so the data plane can
/// encode them into the selected upstream handshake. The custom [`fmt::Debug`]
/// implementation never renders either value, and this type deliberately has
/// no `Serialize` or `Display` implementation. Callers must not copy the
/// returned strings into logs, decisions, summaries or errors.
#[derive(Clone, PartialEq, Eq)]
pub struct OutboundCredentials {
    username: String,
    password: String,
}

impl OutboundCredentials {
    /// Username bytes exactly as configured (1 to 255 bytes, no ASCII control).
    pub fn username(&self) -> &str {
        &self.username
    }

    /// Password bytes exactly as configured (1 to 255 bytes, no ASCII control).
    pub fn password(&self) -> &str {
        &self.password
    }
}

impl fmt::Debug for OutboundCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OutboundCredentials(<redacted>)")
    }
}

/// One validated named upstream node, also used as the execution detail of a
/// [`RoutePlan::NamedProxy`].
///
/// Fields are private and readable through accessors. `host` is already
/// canonical: IP literals use their standard textual form and ASCII DNS
/// hostnames are lowercase. `Debug` redacts credentials through
/// [`OutboundCredentials`]; this type is intentionally not `Serialize`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboundEndpoint {
    name: String,
    protocol: OutboundProtocol,
    host: String,
    port: u16,
    credentials: Option<OutboundCredentials>,
}

impl OutboundEndpoint {
    /// Exact configured node name, as also carried in [`Decision::target`].
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Upstream protocol to speak to this node.
    pub fn protocol(&self) -> OutboundProtocol {
        self.protocol
    }

    /// Canonical upstream host (IP literal or lowercase ASCII DNS hostname).
    pub fn host(&self) -> &str {
        &self.host
    }

    /// Upstream proxy port, always 1 through 65535.
    pub fn port(&self) -> u16 {
        self.port
    }

    /// Credentials for the upstream handshake, or `None` for no authentication.
    pub fn credentials(&self) -> Option<&OutboundCredentials> {
        self.credentials.as_ref()
    }
}

/// Executable route derived from a validated [`Config`] and [`Decision`].
///
/// `Direct` and `Reject` carry no upstream detail. `NamedProxy` carries the
/// selected node's protocol, canonical host, port and optional credentials so
/// the runtime can perform the upstream handshake without re-parsing YAML or
/// touching private configuration. `Debug` is credential-redacted, and this
/// type deliberately has no `Serialize` implementation: only [`Decision`] and
/// [`ConfigSummary`] are serializable projections.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RoutePlan {
    Direct,
    Reject,
    NamedProxy(OutboundEndpoint),
}

// Internal policy data: never serialized and never part of a Decision or a
// RoutePlan. Only the final named endpoint selected by following these fixed
// choices is exposed to the runtime. No health, latency or automatic choice
// input exists in this type.
#[derive(Clone, PartialEq, Eq)]
struct ManualSelectGroup {
    name: String,
    candidates: Vec<String>,
    selected: String,
}

impl fmt::Debug for ManualSelectGroup {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ManualSelectGroup")
            .field("name", &self.name)
            .field("candidates", &self.candidates)
            .field("selected", &self.selected)
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpNetwork {
    network: IpAddr,
    prefix: u8,
}
impl IpNetwork {
    fn parse(raw: &str) -> Option<Self> {
        let (addr, prefix) = raw.split_once('/')?;
        // The configuration parser trims the complete field, not the inside of
        // a CIDR token. Do not accept signed prefixes or whitespace around the
        // slash: both would make one network have several config spellings.
        if addr.is_empty()
            || prefix.is_empty()
            || !prefix.bytes().all(|b| b.is_ascii_digit())
            || (prefix.len() > 1 && prefix.starts_with('0'))
        {
            return None;
        }
        let addr = IpAddr::from_str(addr).ok()?;
        let prefix: u8 = prefix.parse().ok()?;
        let bits = match addr {
            IpAddr::V4(_) => 32u8,
            IpAddr::V6(_) => 128u8,
        };
        if prefix > bits {
            return None;
        }
        let mask = if prefix == 0 {
            0u128
        } else {
            (!0u128) << (bits - prefix)
        };
        let network = match addr {
            IpAddr::V4(v) => IpAddr::V4(std::net::Ipv4Addr::from(
                (u32::from(v) as u128 & mask) as u32,
            )),
            IpAddr::V6(v) => IpAddr::V6(std::net::Ipv6Addr::from(u128::from(v) & mask)),
        };
        Some(Self { network, prefix })
    }
    fn contains(&self, ip: IpAddr) -> bool {
        match (self.network, ip) {
            (IpAddr::V4(a), IpAddr::V4(b)) => {
                let mask = if self.prefix == 0 {
                    0u32
                } else {
                    (!0u32) << (32 - self.prefix)
                };
                (u32::from(a) & mask) == (u32::from(b) & mask)
            }
            (IpAddr::V6(a), IpAddr::V6(b)) => {
                let mask = if self.prefix == 0 {
                    0u128
                } else {
                    (!0u128) << (128 - self.prefix)
                };
                (u128::from(a) & mask) == (u128::from(b) & mask)
            }
            _ => false,
        }
    }
    fn text(&self) -> String {
        format!("{}/{}", self.network, self.prefix)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuleMatcher {
    Domain(String),
    DomainSuffix(String),
    DomainKeyword(String),
    IpCidr { network: IpNetwork, family: u8 },
    Match,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    pub index: usize,
    pub matcher: RuleMatcher,
    pub target: String,
    pub action: Action,
}
impl Rule {
    pub fn kind(&self) -> &'static str {
        match self.matcher {
            RuleMatcher::Domain(_) => "DOMAIN",
            RuleMatcher::DomainSuffix(_) => "DOMAIN-SUFFIX",
            RuleMatcher::DomainKeyword(_) => "DOMAIN-KEYWORD",
            RuleMatcher::IpCidr { family: 4, .. } => "IP-CIDR",
            RuleMatcher::IpCidr { .. } => "IP-CIDR6",
            RuleMatcher::Match => "MATCH",
        }
    }
    pub fn value(&self) -> Option<String> {
        match &self.matcher {
            RuleMatcher::Domain(v)
            | RuleMatcher::DomainSuffix(v)
            | RuleMatcher::DomainKeyword(v) => Some(v.clone()),
            RuleMatcher::IpCidr { network, .. } => Some(network.text()),
            RuleMatcher::Match => None,
        }
    }
    pub fn view(&self) -> RuleView {
        RuleView {
            index: self.index + 1,
            kind: self.kind().into(),
            value: self.value(),
            target: self.target.clone(),
            action: self.action.clone(),
            no_resolve: matches!(self.matcher, RuleMatcher::IpCidr { .. }),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RuleView {
    pub index: usize,
    pub kind: String,
    pub value: Option<String>,
    pub target: String,
    pub action: Action,
    pub no_resolve: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DeclaredOutbound {
    pub name: String,
    pub kind: String,
    pub group: bool,
}

#[derive(Clone, PartialEq, Eq)]
pub struct Config {
    mode: Mode,
    mixed_port: u16,
    bind_address: IpAddr,
    log_level: String,
    rules: Vec<Rule>,
    declared: Vec<DeclaredOutbound>,
    named_outbounds: Vec<OutboundEndpoint>,
    select_groups: Vec<ManualSelectGroup>,
    ignored_sections: Vec<String>,
    profile: Option<full::FullProfile>,
}

// Manual so legacy configs keep the exact derived representation they had
// before the candidate store existed. Enabled configs include the extra field
// last, and every nested credential type has a redacted Debug implementation.
impl fmt::Debug for Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut debug = f.debug_struct("Config");
        debug
            .field("mode", &self.mode)
            .field("mixed_port", &self.mixed_port)
            .field("bind_address", &self.bind_address)
            .field("log_level", &self.log_level)
            .field("rules", &self.rules)
            .field("declared", &self.declared)
            .field("ignored_sections", &self.ignored_sections);
        if !self.named_outbounds.is_empty() {
            debug.field("named_outbounds", &self.named_outbounds);
        }
        if !self.select_groups.is_empty() {
            debug.field("select_groups", &self.select_groups);
        }
        if let Some(profile) = &self.profile {
            debug.field("profile", profile);
        }
        debug.finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ConfigSummary {
    pub mode: String,
    pub mixed_port: u16,
    pub bind_address: String,
    pub log_level: String,
    pub rule_count: usize,
    pub rules: Vec<RuleView>,
    pub declared_outbounds: Vec<DeclaredOutbound>,
    pub ignored_sections: Vec<String>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Decision {
    pub action: Action,
    pub target: String,
    pub rule: String,
    pub rule_index: Option<usize>,
    pub host: String,
    pub port: u16,
}

impl Config {
    pub fn mode(&self) -> Mode {
        self.mode
    }
    pub fn mixed_port(&self) -> u16 {
        self.mixed_port
    }
    pub fn bind_address(&self) -> IpAddr {
        self.bind_address
    }
    /// Configured logging level name. Immutable for a running engine under
    /// the ADR-0030 reload candidate.
    pub fn log_level(&self) -> &str {
        &self.log_level
    }
    pub fn rules(&self) -> &[Rule] {
        &self.rules
    }
    pub fn summary(&self) -> ConfigSummary {
        if let Some(profile) = &self.profile {
            return profile.legacy_summary(self);
        }
        let mut warnings = Vec::new();
        for section in &self.ignored_sections {
            warnings.push(format!("section '{section}' is not consumed by Yone v0.1"));
        }
        // Legacy configs (including explicit s5-outbound: null) still describe
        // proxies as declarations only. Enabled configs have executable nodes,
        // so that legacy warning would be false and is not emitted.
        if self.named_outbounds.is_empty() {
            let proxy_count = self.declared.iter().filter(|d| !d.group).count();
            let group_count = self.declared.iter().filter(|d| d.group).count();
            if proxy_count > 0 {
                let noun = if proxy_count == 1 {
                    "definition"
                } else {
                    "definitions"
                };
                warnings.push(format!("{proxy_count} proxy {noun} parsed as declarations only; selecting one returns UNSUPPORTED_TARGET"));
            }
            if group_count > 0 {
                let noun = if group_count == 1 { "group" } else { "groups" };
                warnings.push(format!("{group_count} proxy {noun} parsed as declarations only; selecting one returns UNSUPPORTED_TARGET"));
            }
        }
        ConfigSummary {
            mode: self.mode.as_str().into(),
            mixed_port: self.mixed_port,
            bind_address: self.bind_address.to_string(),
            log_level: self.log_level.clone(),
            rule_count: self.rules.len(),
            rules: self.rules.iter().map(Rule::view).collect(),
            declared_outbounds: self.declared.clone(),
            ignored_sections: self.ignored_sections.clone(),
            warnings,
        }
    }

    /// Decide the fate of `host:port`. This is pure: it never resolves DNS or
    /// touches the network. Legacy declaration-only targets are returned as
    /// `Action::UnsupportedTarget`, not as an error, so the runtime can account
    /// for and explicitly refuse them. In an explicitly enabled candidate
    /// config, a rule targeting a validated named outbound returns
    /// `Action::NamedProxy` with the node name in [`Decision::target`]. With
    /// ADR-0029 manual selection enabled, a rule targeting a validated select
    /// group keeps that group's exact name in [`Decision::target`]; the
    /// upstream parameters and resolved final node are not part of the
    /// decision. `Mode::Direct` still short-circuits to `Action::Direct`
    /// without consulting named outbounds or groups.
    pub fn decide(&self, host: &str, port: u16) -> Result<Decision, RouteError> {
        if self.profile.is_some() {
            return self.legacy_decide(host, port);
        }
        let host = normalize_host(host)?;
        if port == 0 {
            return Err(RouteError::new(
                "INVALID_PORT",
                "destination port must be between 1 and 65535",
            ));
        }
        if self.mode == Mode::Direct {
            return Ok(Decision {
                action: Action::Direct,
                target: "DIRECT".into(),
                rule: "mode:direct".into(),
                rule_index: None,
                host,
                port,
            });
        }
        let literal: Option<IpAddr> = host.parse().ok();
        for rule in &self.rules {
            let matched = match &rule.matcher {
                RuleMatcher::Domain(d) => host == *d,
                RuleMatcher::DomainSuffix(s) => host == *s || host.ends_with(&format!(".{s}")),
                RuleMatcher::DomainKeyword(k) => host.contains(k.as_str()),
                RuleMatcher::IpCidr { network, .. } => {
                    literal.map(|ip| network.contains(ip)).unwrap_or(false)
                }
                RuleMatcher::Match => true,
            };
            if matched {
                return Ok(Decision {
                    action: rule.action.clone(),
                    target: rule.target.clone(),
                    rule: describe_rule(rule),
                    rule_index: Some(rule.index + 1),
                    host,
                    port,
                });
            }
        }
        // parse_config requires MATCH in rule mode. Keep this guard so a future
        // constructor cannot accidentally turn a classification miss into DIRECT.
        Err(RouteError::new(
            "NO_MATCHING_RULE",
            "no rule matched and no terminal MATCH rule was present",
        ))
    }

    /// Resolve a [`Decision`] from this configuration into an executable
    /// [`RoutePlan`].
    ///
    /// The decision is checked by re-evaluating `decision.host` and
    /// `decision.port` against this configuration and requiring exact equality.
    /// Any stale or altered decision that differs from that fresh evaluation
    /// fails with `INVALID_DECISION`. This is consistency with the receiver's
    /// policy, not proof of origin or an integrity token: [`Decision`] is plain
    /// policy data, so any value exactly equal to a fresh evaluation (for
    /// example a different valid port under a catch-all rule) is accepted.
    /// `Direct` and `Reject` yield unit plans. `NamedProxy` yields a plan
    /// containing the selected final node's protocol, canonical host, port and
    /// optional credentials. Legacy `UnsupportedTarget` decisions have no
    /// executable plan and produce `UNSUPPORTED_TARGET`; a disabled config
    /// therefore never yields credentials or an upstream endpoint.
    ///
    /// With the ADR-0029 `s5-select: manual-select-v1` candidate, a decision
    /// targeting a manual select group keeps that group's exact name in
    /// [`Decision::target`]. This method follows only the explicitly configured
    /// `select` choices until it reaches a named node and returns that final
    /// node's endpoint. Candidate order, health, latency and reachability are
    /// never consulted. The returned plan carries no group and the decision
    /// carries no credentials or endpoint. An altered target that disagrees
    /// with a fresh evaluation is rejected rather than redirecting the route;
    /// a valid fresh decision for another host or port follows the receiver's
    /// matching rule and its configured selections.
    pub fn resolve_plan(&self, decision: &Decision) -> Result<RoutePlan, RouteError> {
        if self.profile.is_some() {
            return Err(RouteError::new(
                "FULL_PROFILE_API_REQUIRED",
                "full-v2 configurations must be resolved with resolve_context_plan or route_context_plan using their RouteContext and GroupInput",
            ));
        }
        let current = self.decide(&decision.host, decision.port)?;
        if current != *decision {
            return Err(RouteError::new(
                "INVALID_DECISION",
                "decision does not match a fresh evaluation of this configuration",
            ));
        }
        match &current.action {
            Action::Direct => Ok(RoutePlan::Direct),
            Action::Reject => Ok(RoutePlan::Reject),
            Action::NamedProxy => self
                .resolve_named_endpoint(&current.target)
                .map(RoutePlan::NamedProxy)
                .ok_or_else(|| {
                    RouteError::new(
                        "UNKNOWN_NAMED_OUTBOUND",
                        "decision does not name an executable configured outbound",
                    )
                }),
            Action::UnsupportedTarget => Err(RouteError::new(
                "UNSUPPORTED_TARGET",
                "named declarations are not executable without s5-outbound: named-tcp-v1",
            )),
        }
    }

    /// Follow fixed manual choices from a node or group name to the final
    /// configured node. Validation proves acyclicity and that every choice is
    /// a candidate; the hop bound is defensive and returns `None` rather than
    /// looping if an invariant were ever broken.
    fn resolve_named_endpoint(&self, target: &str) -> Option<OutboundEndpoint> {
        let mut name = target;
        for _ in 0..=self.select_groups.len() {
            if let Some(node) = self.named_outbounds.iter().find(|node| node.name == name) {
                return Some(node.clone());
            }
            let group = self.select_groups.iter().find(|group| group.name == name)?;
            name = group.selected.as_str();
        }
        None
    }

    /// Evaluate `host:port` and resolve the resulting route in one call. This
    /// is equivalent to [`Config::decide`] followed by
    /// [`Config::resolve_plan`] and never performs I/O or DNS resolution.
    pub fn route_plan(&self, host: &str, port: u16) -> Result<RoutePlan, RouteError> {
        if self.profile.is_some() {
            return Err(RouteError::new(
                "FULL_PROFILE_API_REQUIRED",
                "full-v2 configurations must be resolved with resolve_context_plan or route_context_plan using their RouteContext and GroupInput",
            ));
        }
        let decision = self.decide(host, port)?;
        self.resolve_plan(&decision)
    }
}

fn describe_rule(rule: &Rule) -> String {
    match rule.value() {
        Some(value) => format!("{},{},{}", rule.kind(), value, rule.target),
        None => format!("{},{}", rule.kind(), rule.target),
    }
}

fn normalize_host(input: &str) -> Result<String, RouteError> {
    let trimmed = input.trim();
    if trimmed.is_empty() || trimmed.len() > 255 {
        return Err(RouteError::new(
            "INVALID_HOST",
            "destination host is empty or too long",
        ));
    }
    if trimmed.starts_with('[') || trimmed.ends_with(']') {
        let candidate = trimmed
            .strip_prefix('[')
            .and_then(|v| v.strip_suffix(']'))
            .ok_or_else(|| RouteError::new("INVALID_HOST", "malformed bracketed IPv6 host"))?;
        return candidate
            .parse::<std::net::Ipv6Addr>()
            .map(|ip| ip.to_string())
            .map_err(|_| {
                RouteError::new("INVALID_HOST", "bracketed host must be an IPv6 literal")
            });
    }
    if let Ok(ip) = IpAddr::from_str(trimmed) {
        return Ok(ip.to_string());
    }
    // A host may carry one root dot. Multiple trailing dots are empty labels,
    // not extra normalization input; reject them before stripping the root.
    let lowered = trimmed.to_ascii_lowercase();
    let domain = lowered.strip_suffix('.').unwrap_or(&lowered);
    if domain.is_empty() || domain.len() > 253 {
        return Err(RouteError::new(
            "INVALID_HOST",
            "destination domain is empty or too long",
        ));
    }
    let valid = domain
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'));
    if !valid || lowered.ends_with("..") || domain.contains("..") || domain.starts_with('.') {
        return Err(RouteError::new(
            "INVALID_HOST",
            "destination domain contains unsupported characters or empty labels",
        ));
    }
    Ok(domain.to_owned())
}

/// Parse the documented, deliberately strict Yone v0.1 configuration subset.
///
/// Without `s5-outbound`, or with `s5-outbound: null`, parsing and every
/// downstream decision retain the legacy declaration-only behavior: unknown
/// top-level sections are reported in the summary and named targets produce
/// `Action::UnsupportedTarget`. With the exact opt-in
/// `s5-outbound: named-tcp-v1`, proxies are strictly validated executable
/// `http`/`socks5` nodes: unknown top-level sections, non-empty proxy groups,
/// unknown proxy fields and malformed nodes are hard errors, and rules may
/// target those nodes to produce `Action::NamedProxy`. Unknown rules and unsafe
/// listener settings remain hard errors in both modes. Errors identify fields
/// and indices only and never reflect proxy credentials or rejected raw values.
/// See ADR-0023 for the proposed candidate contract and its limits.
pub fn parse_config(source: &str) -> Result<Config, ConfigError> {
    if source.len() > MAX_CONFIG_BYTES {
        return Err(ConfigError::new(
            "CONFIG_TOO_LARGE",
            format!("configuration exceeds {MAX_CONFIG_BYTES} bytes"),
        ));
    }
    let root: Value = yaml::parse_value(source).map_err(|e| {
        // Parser diagnostics can quote keys or scalar tokens from the
        // document. Keep a stable category and optional source position,
        // never the parser's raw text or configuration values.
        let location = e
            .location()
            .map(|l| format!(" at line {} column {}", l.line(), l.column()))
            .unwrap_or_default();
        ConfigError::new(
            "CONFIG_YAML_INVALID",
            format!("invalid YAML syntax or limits exceeded{location}"),
        )
    })?;
    let map = root.as_mapping().filter(|m| !m.is_empty()).ok_or_else(|| {
        ConfigError::new(
            "CONFIG_YAML_INVALID",
            "top-level YAML value must be a mapping",
        )
    })?;
    if get(map, "yone-profile").is_some() {
        return full::parse_config_full(map);
    }
    if get(map, "authentication").is_some() {
        // Never downgrade a configuration that attempted to set inbound
        // credentials to the legacy unauthenticated listener.
        return Err(ConfigError::new(
            "UNSUPPORTED_AUTHENTICATION_PROFILE",
            "authentication is supported only with yone-profile: full-v2; refusing to ignore it in any legacy profile",
        ));
    }
    let strict_named = parse_s5_outbound_profile(map)?;
    if strict_named {
        reject_unknown_top_level(map)?;
    }
    // Manual group selection is a second independent opt-in. In legacy mode
    // `s5-select` is just an ignored unknown section; under named-tcp-v1 an
    // explicit value must be the one exact candidate profile.
    let manual_select = strict_named && parse_s5_select_profile(map)?;

    let mode = match get_string(map, "mode", "rule")?
        .to_ascii_lowercase()
        .as_str()
    {
        "rule" => Mode::Rule,
        "direct" => Mode::Direct,
        _ => {
            return Err(ConfigError::new(
                "UNSUPPORTED_MODE",
                "mode is not executable in Yone v0.1; supported: rule, direct",
            ))
        }
    };

    let mixed_port = match get(map, "mixed-port") {
        None | Some(Value::Null) => 7890u16,
        Some(v) => v.as_u64().and_then(|n| u16::try_from(n).ok())
            .ok_or_else(|| ConfigError::new("INVALID_PORT", "mixed-port must be an integer from 0 to 65535 (0 = OS-assigned, for embedding/tests)"))?,
    };

    let bind_address = match get(map, "bind-address") {
        None | Some(Value::Null) => IpAddr::from(std::net::Ipv4Addr::LOCALHOST),
        Some(v) => {
            let raw = as_string(v, "bind-address")?;
            let ip = IpAddr::from_str(raw.trim()).map_err(|_| {
                ConfigError::new(
                    "INVALID_BIND_ADDRESS",
                    "bind-address must be a loopback IP literal",
                )
            })?;
            if !ip.is_loopback() {
                return Err(ConfigError::new(
                    "NON_LOOPBACK_BIND",
                    "Yone v0.1 only binds to loopback; non-loopback bind-address is refused",
                ));
            }
            ip
        }
    };

    match get(map, "allow-lan") {
        None | Some(Value::Null) => {}
        Some(Value::Bool(false)) => {}
        Some(Value::Bool(true)) => {
            return Err(ConfigError::new(
                "UNSUPPORTED_FIELD",
                "allow-lan: true is refused in Yone v0.1; only loopback listeners are implemented",
            ))
        }
        Some(_) => {
            return Err(ConfigError::new(
                "INVALID_CONFIG",
                "allow-lan must be a boolean",
            ))
        }
    }
    if let Some(v) = get(map, "ipv6") {
        if !v.is_null() && !v.is_bool() {
            return Err(ConfigError::new("INVALID_CONFIG", "ipv6 must be a boolean"));
        }
    }
    let log_level = get_string(map, "log-level", "info")?.to_ascii_lowercase();
    if !["silent", "error", "warning", "info", "debug"].contains(&log_level.as_str()) {
        return Err(ConfigError::new(
            "INVALID_CONFIG",
            "log-level must be silent, error, warning, info or debug",
        ));
    }

    let mut declared: Vec<DeclaredOutbound> = Vec::new();
    let mut named_outbounds: Vec<OutboundEndpoint> = Vec::new();
    let mut select_groups: Vec<ManualSelectGroup> = Vec::new();
    if strict_named {
        if !manual_select {
            reject_named_groups(map)?;
        }
        named_outbounds = parse_named_outbounds(map)?;
        declared = named_outbounds
            .iter()
            .map(|node| DeclaredOutbound {
                name: node.name.clone(),
                kind: node.protocol.config_name().to_owned(),
                group: false,
            })
            .collect();
        if manual_select {
            select_groups = parse_select_groups(map, &named_outbounds)?;
            declared.extend(select_groups.iter().map(|group| DeclaredOutbound {
                name: group.name.clone(),
                kind: "select".to_owned(),
                group: true,
            }));
        }
    } else {
        collect_declarations(map, "proxies", false, &mut declared)?;
        collect_declarations(map, "proxy-groups", true, &mut declared)?;
    }

    let mut rules = Vec::new();
    match get(map, "rules") {
        None | Some(Value::Null) => {}
        Some(Value::Sequence(items)) => {
            for (i, item) in items.iter().enumerate() {
                let raw = item.as_str().ok_or_else(|| {
                    ConfigError::rule(
                        i + 1,
                        "INVALID_RULE",
                        "every rules[] entry must be a string",
                    )
                })?;
                rules.push(if strict_named {
                    parse_rule_named(i, raw, &named_outbounds, &select_groups)?
                } else {
                    parse_rule(i, raw, &declared)?
                });
            }
        }
        Some(_) => {
            return Err(ConfigError::new(
                "INVALID_CONFIG",
                "rules must be a sequence of strings",
            ))
        }
    }
    if mode == Mode::Rule {
        if rules.is_empty() {
            return Err(ConfigError::new(
                "MISSING_MATCH",
                "rule mode requires rules ending in a terminal MATCH rule",
            ));
        }
        // Diagnose an early MATCH first: even without a trailing catch-all the
        // actionable error is that the rules after MATCH are unreachable.
        if let Some(index) = rules[..rules.len() - 1]
            .iter()
            .position(|r| matches!(r.matcher, RuleMatcher::Match))
        {
            return Err(ConfigError::rule(
                index + 1,
                "INVALID_RULE",
                "MATCH must be the final rule; rules after MATCH are unreachable",
            ));
        }
        match rules.last().map(|r| &r.matcher) {
            Some(RuleMatcher::Match) => {}
            _ => return Err(ConfigError::new(
                "MISSING_MATCH",
                "rule mode requires a terminal MATCH rule; implicit direct fallback is forbidden",
            )),
        }
    }

    let mut ignored = BTreeSet::new();
    for key in map.keys() {
        let Some(name) = key.as_str() else {
            return Err(ConfigError::new(
                "INVALID_CONFIG",
                "top-level keys must be strings",
            ));
        };
        if !(KNOWN_TOP_LEVEL_KEYS.contains(&name) || manual_select && name == S5_SELECT_KEY) {
            ignored.insert(name.to_owned());
        }
    }
    Ok(Config {
        mode,
        mixed_port,
        bind_address,
        log_level,
        rules,
        declared,
        named_outbounds,
        select_groups,
        ignored_sections: ignored.into_iter().collect(),
        profile: None,
    })
}

fn parse_s5_outbound_profile(map: &Mapping) -> Result<bool, ConfigError> {
    match get(map, S5_OUTBOUND_KEY) {
        None | Some(Value::Null) => Ok(false),
        Some(Value::String(value)) if value == NAMED_TCP_V1_PROFILE => Ok(true),
        Some(_) => Err(ConfigError::new(
            "UNSUPPORTED_S5_OUTBOUND_PROFILE",
            "s5-outbound only accepts the exact value named-tcp-v1; omit it or use null for legacy declaration behavior",
        )),
    }
}

fn reject_unknown_top_level(map: &Mapping) -> Result<(), ConfigError> {
    for key in map.keys() {
        let Some(name) = key.as_str() else {
            return Err(ConfigError::new(
                "INVALID_CONFIG",
                "top-level keys must be strings",
            ));
        };
        if !KNOWN_TOP_LEVEL_KEYS.contains(&name) && name != S5_SELECT_KEY {
            return Err(ConfigError::new(
                "UNKNOWN_TOP_LEVEL_SECTION",
                "top-level section is not supported with s5-outbound: named-tcp-v1",
            ));
        }
    }
    Ok(())
}

fn parse_s5_select_profile(map: &Mapping) -> Result<bool, ConfigError> {
    match get(map, S5_SELECT_KEY) {
        None => Ok(false),
        Some(Value::String(value)) if value == MANUAL_SELECT_V1_PROFILE => Ok(true),
        _ => Err(ConfigError::new(
            "UNSUPPORTED_S5_SELECT_PROFILE",
            "s5-select only accepts the exact value manual-select-v1 alongside s5-outbound: named-tcp-v1",
        )),
    }
}

/// Parse the ADR-0029 manual-selection candidate only when both exact opt-ins
/// are present. A group is a fixed, explicit choice among named references;
/// it contributes no health check, latency estimate, automatic switch or
/// fallback. Error messages contain indices and fixed field names only, never
/// rejected names, candidate values, selections or credentials.
fn parse_select_groups(
    map: &Mapping,
    named: &[OutboundEndpoint],
) -> Result<Vec<ManualSelectGroup>, ConfigError> {
    let Some(value) = get(map, "proxy-groups") else {
        return Ok(Vec::new());
    };
    if value.is_null() {
        return Ok(Vec::new());
    }
    let items = value.as_sequence().ok_or_else(|| {
        ConfigError::new(
            "INVALID_CONFIG",
            "proxy-groups must be a sequence with s5-select: manual-select-v1",
        )
    })?;
    if items.len() > MAX_SELECT_GROUPS {
        return Err(ConfigError::new(
            "TOO_MANY_PROXY_GROUPS",
            format!("proxy-groups declares more than {MAX_SELECT_GROUPS} manual select groups"),
        ));
    }
    let mut groups: Vec<ManualSelectGroup> = Vec::with_capacity(items.len());
    for (index, item) in items.iter().enumerate() {
        let group = parse_select_group(index, item)?;
        if named.iter().any(|node| node.name == group.name)
            || groups.iter().any(|earlier| earlier.name == group.name)
        {
            return Err(ConfigError::new(
                "DUPLICATE_GROUP_NAME",
                format!("proxy-groups[{index}] name collides with another node or group"),
            ));
        }
        groups.push(group);
    }
    // References are resolved after every group has been declared, so forward
    // references (including to later groups) are valid without reordering.
    for group in &groups {
        for member in &group.candidates {
            let known = named.iter().any(|node| node.name == *member)
                || groups.iter().any(|candidate| candidate.name == *member);
            if !known {
                return Err(ConfigError::new(
                    "UNKNOWN_GROUP_MEMBER",
                    "a proxy-groups candidate reference does not name a declared node or group",
                ));
            }
        }
    }
    // Reject cycles across the complete declared group graph, including edges
    // that no explicit selection follows and groups unreachable from rules.
    let count = groups.len();
    let mut indegree = vec![0usize; count];
    let mut outgoing: Vec<Vec<usize>> = vec![Vec::new(); count];
    for (from, group) in groups.iter().enumerate() {
        for member in &group.candidates {
            if let Some(to) = groups.iter().position(|other| other.name == *member) {
                outgoing[from].push(to);
                indegree[to] += 1;
            }
        }
    }
    let mut ready: Vec<usize> = (0..count).filter(|&i| indegree[i] == 0).collect();
    let mut visited = 0usize;
    while let Some(from) = ready.pop() {
        visited += 1;
        for &to in &outgoing[from] {
            indegree[to] -= 1;
            if indegree[to] == 0 {
                ready.push(to);
            }
        }
    }
    if visited != count {
        return Err(ConfigError::new(
            "CYCLIC_PROXY_GROUP",
            "proxy-groups must be acyclic across every declared group reference",
        ));
    }
    Ok(groups)
}

fn parse_select_group(index: usize, item: &Value) -> Result<ManualSelectGroup, ConfigError> {
    let m = item.as_mapping().ok_or_else(|| {
        ConfigError::new(
            "INVALID_PROXY_GROUP",
            format!("proxy-groups[{index}] must be a mapping"),
        )
    })?;
    for key in m.keys() {
        if !key
            .as_str()
            .is_some_and(|field| SELECT_GROUP_FIELDS.contains(&field))
        {
            return Err(ConfigError::new(
                "UNSUPPORTED_PROXY_GROUP_FIELD",
                format!("proxy-groups[{index}] contains an unsupported field; allowed fields: name, type, proxies, select"),
            ));
        }
    }
    let name = match get(m, "name").and_then(Value::as_str) {
        Some(name) if valid_named_outbound_name(name) => name,
        _ => {
            return Err(ConfigError::new(
                "INVALID_GROUP_NAME",
                format!("proxy-groups[{index}] name must be 1 to 64 ASCII graphic characters without whitespace, comma or control characters"),
            ))
        }
    };
    if RESERVED_OUTBOUND_NAMES.contains(&name.to_ascii_uppercase().as_str()) {
        return Err(ConfigError::new(
            "RESERVED_GROUP_NAME",
            format!("proxy-groups[{index}] name is reserved"),
        ));
    }
    match get(m, "type").and_then(Value::as_str) {
        Some("select") => {}
        _ => {
            return Err(ConfigError::new(
                "UNSUPPORTED_PROXY_GROUP_TYPE",
                format!("proxy-groups[{index}] type must be exactly select"),
            ))
        }
    }
    let members = match get(m, "proxies") {
        None | Some(Value::Null) => {
            return Err(ConfigError::new(
                "EMPTY_PROXY_GROUP",
                format!("proxy-groups[{index}] proxies must be a non-empty sequence of candidate references"),
            ))
        }
        Some(Value::Sequence(items)) if items.is_empty() => {
            return Err(ConfigError::new(
                "EMPTY_PROXY_GROUP",
                format!("proxy-groups[{index}] proxies must be a non-empty sequence of candidate references"),
            ))
        }
        Some(Value::Sequence(items)) => {
            if items.len() > MAX_SELECT_GROUP_MEMBERS {
                return Err(ConfigError::new(
                    "TOO_MANY_GROUP_MEMBERS",
                    format!("proxy-groups[{index}] has more than {MAX_SELECT_GROUP_MEMBERS} candidate references"),
                ));
            }
            let mut candidates: Vec<String> = Vec::with_capacity(items.len());
            for member in items {
                let candidate = match member.as_str() {
                    Some(raw) if valid_named_outbound_name(raw) => raw,
                    _ => {
                        return Err(ConfigError::new(
                            "INVALID_GROUP_MEMBER",
                            format!("proxy-groups[{index}] proxies entries must be 1 to 64 ASCII graphic characters without whitespace, comma or control characters"),
                        ))
                    }
                };
                if RESERVED_OUTBOUND_NAMES.contains(&candidate.to_ascii_uppercase().as_str()) {
                    return Err(ConfigError::new(
                        "RESERVED_GROUP_MEMBER",
                        format!("proxy-groups[{index}] proxies contains a reserved builtin reference"),
                    ));
                }
                if candidates.iter().any(|earlier| earlier == candidate) {
                    return Err(ConfigError::new(
                        "DUPLICATE_GROUP_MEMBER",
                        format!("proxy-groups[{index}] proxies lists the same candidate more than once"),
                    ));
                }
                candidates.push(candidate.to_owned());
            }
            candidates
        }
        Some(_) => {
            return Err(ConfigError::new(
                "INVALID_GROUP_CANDIDATES",
                format!("proxy-groups[{index}] proxies must be a sequence of candidate references"),
            ))
        }
    };
    let selected = match get(m, "select").and_then(Value::as_str) {
        Some(raw) if valid_named_outbound_name(raw) => raw,
        _ => {
            return Err(ConfigError::new(
                "INVALID_GROUP_SELECTION",
                format!("proxy-groups[{index}] select must explicitly name one candidate with 1 to 64 ASCII graphic characters without whitespace, comma or control characters"),
            ))
        }
    };
    if !members.iter().any(|candidate| candidate == selected) {
        return Err(ConfigError::new(
            "SELECTION_NOT_CANDIDATE",
            format!("proxy-groups[{index}] select is not in this group's explicit proxies list"),
        ));
    }
    Ok(ManualSelectGroup {
        name: name.to_owned(),
        candidates: members,
        selected: selected.to_owned(),
    })
}

fn reject_named_groups(map: &Mapping) -> Result<(), ConfigError> {
    let Some(value) = get(map, "proxy-groups") else {
        return Ok(());
    };
    if value.is_null() {
        return Ok(());
    }
    let items = value
        .as_sequence()
        .ok_or_else(|| ConfigError::new("INVALID_CONFIG", "proxy-groups must be a sequence"))?;
    if !items.is_empty() {
        return Err(ConfigError::new(
            "UNSUPPORTED_PROXY_GROUPS",
            "proxy-groups are not supported with s5-outbound: named-tcp-v1",
        ));
    }
    Ok(())
}

fn parse_named_outbounds(map: &Mapping) -> Result<Vec<OutboundEndpoint>, ConfigError> {
    let Some(value) = get(map, "proxies") else {
        return Ok(Vec::new());
    };
    if value.is_null() {
        return Ok(Vec::new());
    }
    let items = value.as_sequence().ok_or_else(|| {
        ConfigError::new(
            "INVALID_CONFIG",
            "proxies must be a sequence with s5-outbound: named-tcp-v1",
        )
    })?;
    if items.len() > MAX_NAMED_OUTBOUNDS {
        return Err(ConfigError::new(
            "TOO_MANY_NAMED_OUTBOUNDS",
            format!("proxies declares more than {MAX_NAMED_OUTBOUNDS} named outbounds"),
        ));
    }
    let mut out: Vec<OutboundEndpoint> = Vec::with_capacity(items.len());
    for (index, item) in items.iter().enumerate() {
        let node = parse_named_outbound(index, item)?;
        if out.iter().any(|earlier| earlier.name == node.name) {
            return Err(ConfigError::new(
                "DUPLICATE_OUTBOUND",
                format!("proxies[{index}] duplicates an earlier named outbound"),
            ));
        }
        out.push(node);
    }
    Ok(out)
}

fn parse_named_outbound(index: usize, item: &Value) -> Result<OutboundEndpoint, ConfigError> {
    let m = item.as_mapping().ok_or_else(|| {
        ConfigError::new(
            "INVALID_NAMED_OUTBOUND",
            format!("proxies[{index}] must be a mapping"),
        )
    })?;
    for key in m.keys() {
        if !key
            .as_str()
            .is_some_and(|field| NAMED_OUTBOUND_FIELDS.contains(&field))
        {
            return Err(ConfigError::new(
                "UNSUPPORTED_OUTBOUND_FIELD",
                format!("proxies[{index}] contains an unsupported field; allowed fields: name, type, server, port, username, password"),
            ));
        }
    }
    let name = get(m, "name").and_then(Value::as_str).ok_or_else(|| {
        ConfigError::new(
            "INVALID_OUTBOUND_NAME",
            format!("proxies[{index}] name must be a string"),
        )
    })?;
    if !valid_named_outbound_name(name) {
        return Err(ConfigError::new(
            "INVALID_OUTBOUND_NAME",
            format!("proxies[{index}] name must be 1 to 64 ASCII graphic characters without whitespace, comma or control characters"),
        ));
    }
    if RESERVED_OUTBOUND_NAMES.contains(&name.to_ascii_uppercase().as_str()) {
        return Err(ConfigError::new(
            "RESERVED_OUTBOUND_NAME",
            format!("proxies[{index}] name is reserved"),
        ));
    }
    let raw_type = get(m, "type").and_then(Value::as_str);
    let protocol = match raw_type {
        Some("http") => OutboundProtocol::HttpConnect,
        Some("socks5") => OutboundProtocol::Socks5,
        _ => {
            return Err(ConfigError::new(
                "UNSUPPORTED_OUTBOUND_TYPE",
                format!("proxies[{index}] type must be exactly http or socks5"),
            ))
        }
    };
    let host = get(m, "server")
        .and_then(Value::as_str)
        .and_then(canonical_named_server)
        .ok_or_else(|| {
            ConfigError::new(
                "INVALID_OUTBOUND_SERVER",
                format!(
                    "proxies[{index}] server must be an IP literal or valid ASCII DNS hostname"
                ),
            )
        })?;
    let port = get(m, "port")
        .and_then(Value::as_u64)
        .filter(|port| (1..=65535).contains(port))
        .and_then(|port| u16::try_from(port).ok())
        .ok_or_else(|| {
            ConfigError::new(
                "INVALID_PORT",
                format!("proxies[{index}] port must be a YAML integer from 1 to 65535"),
            )
        })?;
    let credential_error = || {
        ConfigError::new(
            "INVALID_NAMED_CREDENTIALS",
            format!("proxies[{index}] username and password must both be absent or both be non-empty strings of at most 255 bytes without ASCII control characters"),
        )
    };
    let credentials = match (get(m, "username"), get(m, "password")) {
        (None, None) => None,
        (Some(username), Some(password)) => {
            let username = username.as_str().ok_or_else(&credential_error)?;
            let password = password.as_str().ok_or_else(&credential_error)?;
            if !valid_credential(username) || !valid_credential(password) {
                return Err(credential_error());
            }
            Some(OutboundCredentials {
                username: username.to_owned(),
                password: password.to_owned(),
            })
        }
        _ => return Err(credential_error()),
    };
    Ok(OutboundEndpoint {
        name: name.to_owned(),
        protocol,
        host,
        port,
        credentials,
    })
}

/// Strict node name: 1 to 64 ASCII graphic characters, excluding comma.
/// Nothing is trimmed or normalized.
fn valid_named_outbound_name(raw: &str) -> bool {
    !raw.is_empty()
        && raw.len() <= 64
        && raw
            .bytes()
            .all(|byte| (0x21..=0x7e).contains(&byte) && byte != b',')
}

/// Credentials are opaque non-empty byte strings of at most 255 bytes without
/// ASCII controls (including NUL). They are never trimmed or normalized.
fn valid_credential(raw: &str) -> bool {
    !raw.is_empty() && raw.len() <= 255 && !raw.bytes().any(|byte| byte.is_ascii_control())
}

/// Accept an IP literal or a valid ASCII DNS hostname (labels 1..=63 bytes,
/// total <=253 bytes, alphanumeric/hyphen, no leading/trailing hyphen, no root
/// dot, no whitespace, scheme, port or path). The final label must contain at
/// least one ASCII letter, so malformed or non-canonical dotted-numeric IPv4
/// spellings are rejected instead of being accepted as hostnames. IP literals
/// are returned in canonical form and hostnames are lowercased.
fn canonical_named_server(raw: &str) -> Option<String> {
    if let Ok(ip) = raw.parse::<IpAddr>() {
        return Some(ip.to_string());
    }
    if raw.is_empty() || raw.len() > 253 {
        return None;
    }
    if raw
        .rsplit('.')
        .next()
        .is_some_and(|last| last.bytes().all(|byte| byte.is_ascii_digit()))
    {
        return None;
    }
    for label in raw.split('.') {
        let bytes = label.as_bytes();
        if bytes.is_empty() || bytes.len() > 63 {
            return None;
        }
        if bytes[0] == b'-' || bytes[bytes.len() - 1] == b'-' {
            return None;
        }
        if !bytes
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'-')
        {
            return None;
        }
    }
    Some(raw.to_ascii_lowercase())
}

fn get<'a>(map: &'a Mapping, key: &str) -> Option<&'a Value> {
    map.get(Value::String(key.to_owned()))
}
fn as_string<'a>(v: &'a Value, field: &str) -> Result<&'a str, ConfigError> {
    v.as_str()
        .ok_or_else(|| ConfigError::new("INVALID_CONFIG", format!("{field} must be a string")))
}
fn get_string(map: &Mapping, key: &str, default: &str) -> Result<String, ConfigError> {
    match get(map, key) {
        None | Some(Value::Null) => Ok(default.to_owned()),
        Some(v) => Ok(as_string(v, key)?.to_owned()),
    }
}

fn collect_declarations(
    map: &Mapping,
    field: &str,
    group: bool,
    out: &mut Vec<DeclaredOutbound>,
) -> Result<(), ConfigError> {
    let Some(value) = get(map, field) else {
        return Ok(());
    };
    if value.is_null() {
        return Ok(());
    }
    let items = value
        .as_sequence()
        .ok_or_else(|| ConfigError::new("INVALID_CONFIG", format!("{field} must be a sequence")))?;
    for (i, item) in items.iter().enumerate() {
        let m = item.as_mapping().ok_or_else(|| {
            ConfigError::new("INVALID_CONFIG", format!("{field}[{i}] must be a mapping"))
        })?;
        let name = get(m, "name")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                ConfigError::new(
                    "INVALID_CONFIG",
                    format!("{field}[{i}] requires a non-empty string name"),
                )
            })?;
        let kind = get(m, "type")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                ConfigError::new(
                    "INVALID_CONFIG",
                    format!("{field}[{i}] requires a non-empty string type"),
                )
            })?;
        let upper = name.to_ascii_uppercase();
        if [
            "DIRECT",
            "REJECT",
            "REJECT-DROP",
            "PASS",
            "COMPATIBLE",
            "GLOBAL",
        ]
        .contains(&upper.as_str())
        {
            return Err(ConfigError::new(
                "RESERVED_OUTBOUND_NAME",
                format!("{field}[{i}] uses reserved outbound name '{name}'"),
            ));
        }
        if out.iter().any(|d| d.name == name) {
            return Err(ConfigError::new(
                "DUPLICATE_OUTBOUND",
                format!("outbound name '{name}' is declared more than once"),
            ));
        }
        // Intentionally retain only name and type. Credentials in proxy maps are
        // never copied into summaries, logs, errors or FFI responses.
        out.push(DeclaredOutbound {
            name: name.to_owned(),
            kind: kind.to_ascii_lowercase(),
            group,
        });
    }
    Ok(())
}

/// Target namespaces accepted by one rule parser invocation. Legacy
/// declarations resolve to `UnsupportedTarget`; the strict candidate resolves
/// only validated nodes to `NamedProxy`.
enum RuleTargets<'a> {
    Legacy(&'a [DeclaredOutbound]),
    Named {
        nodes: &'a [OutboundEndpoint],
        groups: &'a [ManualSelectGroup],
    },
}

fn parse_rule(index: usize, raw: &str, declared: &[DeclaredOutbound]) -> Result<Rule, ConfigError> {
    parse_rule_with_targets(index, raw, RuleTargets::Legacy(declared))
}

fn parse_rule_named(
    index: usize,
    raw: &str,
    named: &[OutboundEndpoint],
    groups: &[ManualSelectGroup],
) -> Result<Rule, ConfigError> {
    parse_rule_with_targets(
        index,
        raw,
        RuleTargets::Named {
            nodes: named,
            groups,
        },
    )
}

fn parse_rule_with_targets(
    index: usize,
    raw: &str,
    targets: RuleTargets<'_>,
) -> Result<Rule, ConfigError> {
    let n = index + 1;
    let parts: Vec<&str> = raw.split(',').map(str::trim).collect();
    if parts.iter().any(|p| p.is_empty()) {
        return Err(ConfigError::rule(
            n,
            "INVALID_RULE",
            "rule contains an empty field",
        ));
    }
    let kind = parts[0].to_ascii_uppercase();
    let target_raw = match kind.as_str() {
        "MATCH" => {
            if parts.len() != 2 {
                return Err(ConfigError::rule(
                    n,
                    "INVALID_RULE",
                    "MATCH expects exactly: MATCH,target",
                ));
            }
            parts[1]
        }
        "DOMAIN" | "DOMAIN-SUFFIX" | "DOMAIN-KEYWORD" => {
            if parts.len() != 3 {
                return Err(ConfigError::rule(
                    n,
                    "INVALID_RULE",
                    format!("{kind} expects exactly: {kind},value,target"),
                ));
            }
            parts[2]
        }
        "IP-CIDR" | "IP-CIDR6" => {
            if parts.len() < 3 {
                return Err(ConfigError::rule(
                    n,
                    "INVALID_RULE",
                    format!("{kind} expects: {kind},cidr,target,no-resolve"),
                ));
            }
            if parts.len() > 4 || (parts.len() == 4 && !parts[3].eq_ignore_ascii_case("no-resolve"))
            {
                return Err(ConfigError::rule(
                    n,
                    "UNSUPPORTED_RULE_OPTION",
                    format!("{kind} only accepts the no-resolve option"),
                ));
            }
            if parts.len() == 3 {
                return Err(ConfigError::rule(n, "UNSUPPORTED_RULE_OPTION", format!("{kind} requires no-resolve in Yone v0.1 because DNS resolution is not implemented")));
            }
            parts[2]
        }
        "RULE-SET" | "GEOIP" | "GEOSITE" | "PROCESS-NAME" | "PROCESS-PATH" | "DST-PORT"
        | "SRC-PORT" | "IN-PORT" | "IN-IP-CIDR" | "IN-IP-CIDR6" | "SRC-IP-CIDR" | "IN-TYPE"
        | "NETWORK" | "DOMAIN-REGEX" | "DOMAIN-WILDCARD" | "AND" | "OR" | "NOT" | "SUB-RULE" => {
            return Err(ConfigError::rule(n, "UNSUPPORTED_RULE", format!("rule type {kind} is not implemented in Yone v0.1; it is refused rather than skipped")));
        }
        _ => {
            return Err(ConfigError::rule(
                n,
                "UNSUPPORTED_RULE",
                "unknown or unsupported rule type",
            ))
        }
    };
    let target_upper = target_raw.to_ascii_uppercase();
    let (target, action) = match targets {
        RuleTargets::Legacy(declared) => {
            if target_upper == "DIRECT" {
                ("DIRECT".to_owned(), Action::Direct)
            } else if target_upper == "REJECT" {
                ("REJECT".to_owned(), Action::Reject)
            } else if declared.iter().any(|d| d.name == target_raw) {
                (target_raw.to_owned(), Action::UnsupportedTarget)
            } else {
                return Err(ConfigError::rule(
                    n,
                    "UNKNOWN_TARGET",
                    "target is neither DIRECT, REJECT, nor a declared proxy/group",
                ));
            }
        }
        RuleTargets::Named { nodes, groups } => {
            if target_upper == "DIRECT" {
                ("DIRECT".to_owned(), Action::Direct)
            } else if target_upper == "REJECT" {
                ("REJECT".to_owned(), Action::Reject)
            } else if let Some(node) = nodes.iter().find(|node| node.name == target_raw) {
                (node.name.clone(), Action::NamedProxy)
            } else if groups.iter().any(|group| group.name == target_raw) {
                // The decision keeps the rule's selected group name. The plan
                // resolves it by following only explicit select choices.
                (target_raw.to_owned(), Action::NamedProxy)
            } else {
                return Err(ConfigError::rule(
                    n,
                    "UNKNOWN_TARGET",
                    "target is neither DIRECT, REJECT, nor a declared proxy/group",
                ));
            }
        }
    };
    let matcher = match kind.as_str() {
        "MATCH" => RuleMatcher::Match,
        "DOMAIN" => {
            let d = normalize_domain_value(parts[1]).ok_or_else(|| {
                ConfigError::rule(n, "INVALID_RULE", "DOMAIN value is not a valid domain")
            })?;
            RuleMatcher::Domain(d)
        }
        "DOMAIN-SUFFIX" => {
            let d = normalize_domain_value(parts[1]).ok_or_else(|| {
                ConfigError::rule(
                    n,
                    "INVALID_RULE",
                    "DOMAIN-SUFFIX value is not a valid domain",
                )
            })?;
            RuleMatcher::DomainSuffix(d)
        }
        "DOMAIN-KEYWORD" => {
            let k = parts[1].trim_start_matches('.').to_ascii_lowercase();
            if k.is_empty()
                || k.bytes()
                    .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
            {
                return Err(ConfigError::rule(
                    n,
                    "INVALID_RULE",
                    "DOMAIN-KEYWORD value is empty or contains whitespace",
                ));
            }
            RuleMatcher::DomainKeyword(k)
        }
        "IP-CIDR" => {
            let network = IpNetwork::parse(parts[1]).ok_or_else(|| {
                ConfigError::rule(
                    n,
                    "INVALID_RULE",
                    "IP-CIDR has an invalid IPv4 network/prefix",
                )
            })?;
            if !network.network.is_ipv4() {
                return Err(ConfigError::rule(
                    n,
                    "INVALID_RULE",
                    "IP-CIDR requires an IPv4 network; use IP-CIDR6 for IPv6",
                ));
            }
            RuleMatcher::IpCidr { network, family: 4 }
        }
        "IP-CIDR6" => {
            let network = IpNetwork::parse(parts[1]).ok_or_else(|| {
                ConfigError::rule(
                    n,
                    "INVALID_RULE",
                    "IP-CIDR6 has an invalid IPv6 network/prefix",
                )
            })?;
            if !network.network.is_ipv6() {
                return Err(ConfigError::rule(
                    n,
                    "INVALID_RULE",
                    "IP-CIDR6 requires an IPv6 network; use IP-CIDR for IPv4",
                ));
            }
            RuleMatcher::IpCidr { network, family: 6 }
        }
        _ => unreachable!("kind validated above"),
    };
    Ok(Rule {
        index,
        matcher,
        target,
        action,
    })
}

fn normalize_domain_value(raw: &str) -> Option<String> {
    let value = raw
        .trim()
        .trim_start_matches('.')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if value.is_empty() || value.len() > 253 || value.contains("..") {
        return None;
    }
    value
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        .then_some(value)
}
