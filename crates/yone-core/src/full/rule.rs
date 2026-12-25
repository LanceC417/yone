//! Full-v2 rule AST, bounded parser and three-valued evaluator.
//! Evaluation is pure: IP rules never resolve names; they inspect the literal
//! host or RouteContext.resolved_ips supplied by the runtime.

use super::FullProfile;
use crate::full::regex::{valid_wildcard_pattern, wildcard_matches, SafeRegex};
use crate::{
    get, normalize_domain_value, normalize_host, ConfigError, IpNetwork, Mapping, RouteError, Value,
};
use std::net::IpAddr;

pub const MAX_PROFILE_RULES: usize = 4096;
pub const MAX_RULE_LEN: usize = 4096;
pub const MAX_LOGICAL_DEPTH: usize = 8;
pub const MAX_LOGICAL_NODES: usize = 128;
pub const MAX_LOGICAL_CHILDREN: usize = 16;
pub const MAX_PORT_RANGES: usize = 32;
pub const MAX_RESOLVED_IPS: usize = 64;
const MAX_PROCESS_PATH_LEN: usize = 1024;
const MAX_CONTEXT_TEXT_LEN: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Network {
    Tcp,
    Udp,
}

impl Network {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
        }
    }
}

/// The eight HTTP request methods accepted by the explicit full-v2 inbound.
/// SOCKS5 and embedded contexts without a known HTTP method leave this fact
/// absent, so conditions over it evaluate as unknown.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HttpMethod {
    Connect,
    Get,
    Head,
    Post,
    Put,
    Patch,
    Delete,
    Options,
}

impl HttpMethod {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Connect => "CONNECT",
            Self::Get => "GET",
            Self::Head => "HEAD",
            Self::Post => "POST",
            Self::Put => "PUT",
            Self::Patch => "PATCH",
            Self::Delete => "DELETE",
            Self::Options => "OPTIONS",
        }
    }

    /// Parse an exact uppercase wire/config method name without extensions.
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "CONNECT" => Some(Self::Connect),
            "GET" => Some(Self::Get),
            "HEAD" => Some(Self::Head),
            "POST" => Some(Self::Post),
            "PUT" => Some(Self::Put),
            "PATCH" => Some(Self::Patch),
            "DELETE" => Some(Self::Delete),
            "OPTIONS" => Some(Self::Options),
            _ => None,
        }
    }
}

/// Complete caller-supplied routing context. Optional fields model facts the
/// runtime may or may not know; conditions over unknown facts evaluate to an
/// unknown truth value and never match a top-level rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteContext {
    pub host: String,
    pub port: u16,
    pub source_ip: Option<IpAddr>,
    pub source_port: Option<u16>,
    /// Local port of the accepted inbound listener, when known to the caller.
    pub in_port: Option<u16>,
    /// Local IP address of the accepted inbound listener, when known to the caller.
    pub in_ip: Option<IpAddr>,
    pub network: Option<Network>,
    pub inbound: Option<String>,
    pub username: Option<String>,
    pub http_method: Option<HttpMethod>,
    pub uid: Option<u32>,
    pub process_name: Option<String>,
    pub process_path: Option<String>,
    pub resolved_ips: Vec<IpAddr>,
}

impl RouteContext {
    pub fn new(host: impl Into<String>, port: u16) -> Self {
        Self {
            host: host.into(),
            port,
            source_ip: None,
            source_port: None,
            in_port: None,
            in_ip: None,
            network: None,
            inbound: None,
            username: None,
            http_method: None,
            uid: None,
            process_name: None,
            process_path: None,
            resolved_ips: Vec::new(),
        }
    }
    pub fn with_source_ip(mut self, ip: IpAddr) -> Self {
        self.source_ip = Some(ip);
        self
    }
    pub fn with_source_port(mut self, port: u16) -> Self {
        self.source_port = Some(port);
        self
    }
    /// Supply the local port on which the inbound connection was accepted.
    pub fn with_in_port(mut self, port: u16) -> Self {
        self.in_port = Some(port);
        self
    }
    /// Supply the local IP address on which the inbound connection was accepted.
    pub fn with_in_ip(mut self, ip: IpAddr) -> Self {
        self.in_ip = Some(ip);
        self
    }
    pub fn with_network(mut self, network: Network) -> Self {
        self.network = Some(network);
        self
    }
    pub fn with_inbound(mut self, inbound: impl Into<String>) -> Self {
        self.inbound = Some(inbound.into());
        self
    }
    pub fn with_username(mut self, username: impl Into<String>) -> Self {
        self.username = Some(username.into());
        self
    }
    pub fn with_http_method(mut self, method: HttpMethod) -> Self {
        self.http_method = Some(method);
        self
    }
    pub fn with_uid(mut self, uid: u32) -> Self {
        self.uid = Some(uid);
        self
    }
    pub fn with_process_name(mut self, name: impl Into<String>) -> Self {
        self.process_name = Some(name.into());
        self
    }
    pub fn with_process_path(mut self, path: impl Into<String>) -> Self {
        self.process_path = Some(path.into());
        self
    }
    pub fn with_resolved_ips(mut self, ips: impl IntoIterator<Item = IpAddr>) -> Self {
        self.resolved_ips = ips.into_iter().collect();
        self
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProfileAction {
    Direct,
    Reject,
    RejectDrop,
    Pass,
    NamedProxy,
}

impl ProfileAction {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Direct => "DIRECT",
            Self::Reject => "REJECT",
            Self::RejectDrop => "REJECT-DROP",
            Self::Pass => "PASS",
            Self::NamedProxy => "NAMED_PROXY",
        }
    }
}

/// Inclusive port range set. Every range is bounded to 1..=65535.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortSet {
    ranges: Vec<(u16, u16)>,
}

impl PortSet {
    pub fn parse(raw: &str) -> Option<Self> {
        if raw.is_empty() || raw.len() > 256 {
            return None;
        }
        let mut ranges = Vec::new();
        for part in raw.split('/') {
            if part.is_empty() || ranges.len() >= MAX_PORT_RANGES {
                return None;
            }
            let (lo, hi) = match part.split_once('-') {
                Some((a, b)) => (a, b),
                None => (part, part),
            };
            let lo = parse_port_bound(lo)?;
            let hi = parse_port_bound(hi)?;
            if lo > hi {
                return None;
            }
            ranges.push((lo, hi));
        }
        if ranges.is_empty() {
            None
        } else {
            Some(Self { ranges })
        }
    }
    pub fn ranges(&self) -> &[(u16, u16)] {
        &self.ranges
    }
    pub fn matches(&self, port: u16) -> bool {
        self.ranges
            .iter()
            .any(|(lo, hi)| (*lo..=*hi).contains(&port))
    }
}

fn parse_port_bound(raw: &str) -> Option<u16> {
    if raw.is_empty() || raw.len() > 5 || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let port: u16 = raw.parse().ok()?;
    (port != 0).then_some(port)
}

/// Recursive rule condition AST. Destination IP variants carry no_resolve so a
/// leaf inside a logical expression evaluates the same way as a simple rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuleCondition {
    Domain(String),
    DomainSuffix(String),
    DomainKeyword(String),
    DomainWildcard(String),
    DomainRegex(SafeRegex),
    IpCidr {
        network: IpNetwork,
        no_resolve: bool,
    },
    IpCidr6 {
        network: IpNetwork,
        no_resolve: bool,
    },
    IpSuffix {
        network: IpNetwork,
        no_resolve: bool,
    },
    SrcIpCidr(IpNetwork),
    SrcIpCidr6(IpNetwork),
    SrcIpSuffix(IpNetwork),
    DstPort(PortSet),
    SrcPort(PortSet),
    InPort(PortSet),
    InIpCidr(IpNetwork),
    InIpCidr6(IpNetwork),
    Network(Network),
    InType(Vec<String>),
    InUser(String),
    HttpMethod(HttpMethod),
    Uid(u32),
    ProcessName(String),
    ProcessPath(String),
    And(Vec<RuleCondition>),
    Or(Vec<RuleCondition>),
    Not(Box<RuleCondition>),
    Match,
}

impl RuleCondition {
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Domain(_) => "DOMAIN",
            Self::DomainSuffix(_) => "DOMAIN-SUFFIX",
            Self::DomainKeyword(_) => "DOMAIN-KEYWORD",
            Self::DomainWildcard(_) => "DOMAIN-WILDCARD",
            Self::DomainRegex(_) => "DOMAIN-REGEX",
            Self::IpCidr { .. } => "IP-CIDR",
            Self::IpCidr6 { .. } => "IP-CIDR6",
            Self::IpSuffix { .. } => "IP-SUFFIX",
            Self::SrcIpCidr(_) => "SRC-IP-CIDR",
            Self::SrcIpCidr6(_) => "SRC-IP-CIDR6",
            Self::SrcIpSuffix(_) => "SRC-IP-SUFFIX",
            Self::DstPort(_) => "DST-PORT",
            Self::SrcPort(_) => "SRC-PORT",
            Self::InPort(_) => "IN-PORT",
            Self::InIpCidr(_) => "IN-IP-CIDR",
            Self::InIpCidr6(_) => "IN-IP-CIDR6",
            Self::Network(_) => "NETWORK",
            Self::InType(_) => "IN-TYPE",
            Self::InUser(_) => "IN-USER",
            Self::HttpMethod(_) => "HTTP-METHOD",
            Self::Uid(_) => "UID",
            Self::ProcessName(_) => "PROCESS-NAME",
            Self::ProcessPath(_) => "PROCESS-PATH",
            Self::And(_) => "AND",
            Self::Or(_) => "OR",
            Self::Not(_) => "NOT",
            Self::Match => "MATCH",
        }
    }
}

impl IpNetwork {
    /// Stored network address. For IP-SUFFIX this is the unmasked suffix
    /// pattern whose least-significant prefix bits are compared.
    pub fn network(&self) -> IpAddr {
        self.network
    }
    pub fn prefix(&self) -> u8 {
        self.prefix
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileRule {
    number: usize,
    condition: RuleCondition,
    target: String,
    action: ProfileAction,
    text: String,
}

impl ProfileRule {
    /// One-based rule number, matching ConfigError.rule_index and
    /// ProfileDecision.rule_index and passed_rules.
    pub fn index(&self) -> usize {
        self.number
    }
    pub fn kind(&self) -> &'static str {
        self.condition.kind()
    }
    pub fn condition(&self) -> &RuleCondition {
        &self.condition
    }
    pub fn target(&self) -> &str {
        &self.target
    }
    pub fn action(&self) -> ProfileAction {
        self.action
    }
    /// True when this rule is a top-level destination IP rule carrying the
    /// no-resolve modifier (logical rules return false; inspect their AST).
    pub fn no_resolve(&self) -> bool {
        match &self.condition {
            RuleCondition::IpCidr { no_resolve, .. }
            | RuleCondition::IpCidr6 { no_resolve, .. }
            | RuleCondition::IpSuffix { no_resolve, .. } => *no_resolve,
            _ => false,
        }
    }
    pub fn text(&self) -> &str {
        &self.text
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileDecision {
    pub action: ProfileAction,
    pub target: String,
    pub rule: String,
    /// One-based final rule number.
    pub rule_index: usize,
    pub host: String,
    pub port: u16,
    /// One-based rule numbers of earlier matching PASS rules that were skipped
    /// in order before the terminal decision. PASS itself is never returned as
    /// a final ProfileDecision action.
    pub passed_rules: Vec<usize>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Truth {
    True,
    False,
    Unknown,
}

struct NormalizedContext<'a> {
    ctx: &'a RouteContext,
    host: String,
    port: u16,
    literal_ip: Option<IpAddr>,
}

fn runtime_err(code: &str, msg: &str) -> RouteError {
    RouteError::new(code, msg)
}

fn validate_optional_text(
    value: &Option<String>,
    field: &str,
    max_len: usize,
    allow_slash: bool,
) -> Result<(), RouteError> {
    if let Some(text) = value {
        if text.is_empty() || text.len() > max_len || text.bytes().any(|b| b.is_ascii_control()) {
            return Err(runtime_err(
                "INVALID_CONTEXT",
                &format!(
                    "{field} must be a non-empty bounded string without ASCII control characters"
                ),
            ));
        }
        if field == "inbound" {
            let valid = text.split('/').all(|tok| {
                !tok.is_empty()
                    && tok.len() <= 32
                    && tok
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            });
            if !allow_slash || !valid {
                return Err(runtime_err(
                    "INVALID_CONTEXT",
                    "inbound must be slash-separated ASCII token names",
                ));
            }
        }
    }
    Ok(())
}

fn validate_context(ctx: &RouteContext) -> Result<NormalizedContext<'_>, RouteError> {
    let host = normalize_host(&ctx.host)?;
    if ctx.port == 0 {
        return Err(runtime_err(
            "INVALID_PORT",
            "destination port must be between 1 and 65535",
        ));
    }
    if ctx.source_port == Some(0) {
        return Err(runtime_err(
            "INVALID_CONTEXT",
            "source_port must be between 1 and 65535",
        ));
    }
    if ctx.in_port == Some(0) {
        return Err(runtime_err(
            "INVALID_CONTEXT",
            "in_port must be between 1 and 65535",
        ));
    }
    if ctx.resolved_ips.len() > MAX_RESOLVED_IPS {
        return Err(runtime_err(
            "INVALID_CONTEXT",
            "resolved_ips exceeds the bounded context size",
        ));
    }
    validate_optional_text(&ctx.inbound, "inbound", MAX_CONTEXT_TEXT_LEN, true)?;
    validate_optional_text(&ctx.username, "username", MAX_CONTEXT_TEXT_LEN, false)?;
    validate_optional_text(
        &ctx.process_name,
        "process_name",
        MAX_CONTEXT_TEXT_LEN,
        false,
    )?;
    validate_optional_text(
        &ctx.process_path,
        "process_path",
        MAX_PROCESS_PATH_LEN,
        false,
    )?;
    let literal_ip = host.parse::<IpAddr>().ok();
    Ok(NormalizedContext {
        ctx,
        host,
        port: ctx.port,
        literal_ip,
    })
}

impl FullProfile {
    /// Evaluate a routing context and resolve PASS rules internally. The
    /// returned decision always names the terminal rule and lists every
    /// skipped PASS rule in passed_rules. Evaluation performs no DNS, file or
    /// network I/O.
    pub fn decide_context(&self, ctx: &RouteContext) -> Result<ProfileDecision, RouteError> {
        let nctx = validate_context(ctx)?;
        let mut passed_rules = Vec::new();
        for rule in &self.rules {
            if rule.condition.eval(&nctx) == Truth::True {
                match rule.action {
                    ProfileAction::Pass => {
                        passed_rules.push(rule.number);
                    }
                    action => {
                        return Ok(ProfileDecision {
                            action,
                            target: rule.target.clone(),
                            rule: rule.text.clone(),
                            rule_index: rule.number,
                            host: nctx.host.clone(),
                            port: nctx.port,
                            passed_rules,
                        });
                    }
                }
            }
        }
        Err(runtime_err(
            "NO_MATCHING_RULE",
            "no rule matched and no terminal MATCH rule was present",
        ))
    }
}

impl RuleCondition {
    fn eval(&self, nctx: &NormalizedContext<'_>) -> Truth {
        match self {
            Self::Domain(d) => Truth::from(nctx.host == *d),
            Self::DomainSuffix(s) => Truth::from(
                nctx.host == *s
                    || nctx
                        .host
                        .strip_suffix(s.as_str())
                        .is_some_and(|prefix| prefix.ends_with('.')),
            ),
            Self::DomainKeyword(k) => Truth::from(nctx.host.contains(k.as_str())),
            Self::DomainWildcard(p) => Truth::from(wildcard_matches(p, &nctx.host)),
            Self::DomainRegex(r) => Truth::from(r.is_match(&nctx.host)),
            Self::IpCidr {
                network,
                no_resolve,
            } => eval_dest_ip(nctx, *no_resolve, |ip| cidr_matches(network, ip)),
            Self::IpCidr6 {
                network,
                no_resolve,
            } => eval_dest_ip(nctx, *no_resolve, |ip| cidr_matches(network, ip)),
            Self::IpSuffix {
                network,
                no_resolve,
            } => eval_dest_ip(nctx, *no_resolve, |ip| suffix_matches(network, ip)),
            Self::SrcIpCidr(network) => match nctx.ctx.source_ip {
                Some(ip) => Truth::from(cidr_matches(network, ip)),
                None => Truth::Unknown,
            },
            Self::SrcIpCidr6(network) => match nctx.ctx.source_ip {
                Some(ip) => Truth::from(cidr_matches(network, ip)),
                None => Truth::Unknown,
            },
            Self::SrcIpSuffix(network) => match nctx.ctx.source_ip {
                Some(ip) => Truth::from(suffix_matches(network, ip)),
                None => Truth::Unknown,
            },
            Self::DstPort(set) => Truth::from(set.matches(nctx.port)),
            Self::SrcPort(set) => match nctx.ctx.source_port {
                Some(port) => Truth::from(set.matches(port)),
                None => Truth::Unknown,
            },
            Self::InPort(set) => match nctx.ctx.in_port {
                Some(port) => Truth::from(set.matches(port)),
                None => Truth::Unknown,
            },
            Self::InIpCidr(network) | Self::InIpCidr6(network) => match nctx.ctx.in_ip {
                Some(ip) => Truth::from(cidr_matches(network, ip)),
                None => Truth::Unknown,
            },
            Self::Network(expected) => match nctx.ctx.network {
                Some(actual) => Truth::from(actual == *expected),
                None => Truth::Unknown,
            },
            Self::InType(expected) => match &nctx.ctx.inbound {
                Some(inbound) => {
                    let matched = inbound.split('/').any(|actual| {
                        expected
                            .iter()
                            .any(|want| actual.eq_ignore_ascii_case(want))
                    });
                    Truth::from(matched)
                }
                None => Truth::Unknown,
            },
            Self::InUser(expected) => match &nctx.ctx.username {
                Some(actual) => Truth::from(actual == expected),
                None => Truth::Unknown,
            },
            Self::HttpMethod(expected) => match nctx.ctx.http_method {
                Some(actual) => Truth::from(actual == *expected),
                None => Truth::Unknown,
            },
            Self::Uid(expected) => match nctx.ctx.uid {
                Some(actual) => Truth::from(actual == *expected),
                None => Truth::Unknown,
            },
            Self::ProcessName(expected) => match &nctx.ctx.process_name {
                Some(actual) => Truth::from(actual == expected),
                None => Truth::Unknown,
            },
            Self::ProcessPath(expected) => match &nctx.ctx.process_path {
                Some(actual) => Truth::from(actual == expected),
                None => Truth::Unknown,
            },
            Self::And(children) => {
                let mut unknown = false;
                for child in children {
                    match child.eval(nctx) {
                        Truth::False => return Truth::False,
                        Truth::Unknown => unknown = true,
                        Truth::True => {}
                    }
                }
                if unknown {
                    Truth::Unknown
                } else {
                    Truth::True
                }
            }
            Self::Or(children) => {
                let mut unknown = false;
                for child in children {
                    match child.eval(nctx) {
                        Truth::True => return Truth::True,
                        Truth::Unknown => unknown = true,
                        Truth::False => {}
                    }
                }
                if unknown {
                    Truth::Unknown
                } else {
                    Truth::False
                }
            }
            Self::Not(child) => match child.eval(nctx) {
                Truth::True => Truth::False,
                Truth::False => Truth::True,
                Truth::Unknown => Truth::Unknown,
            },
            Self::Match => Truth::True,
        }
    }
}

impl From<bool> for Truth {
    fn from(value: bool) -> Self {
        if value {
            Self::True
        } else {
            Self::False
        }
    }
}

fn eval_dest_ip(
    nctx: &NormalizedContext<'_>,
    no_resolve: bool,
    predicate: impl Fn(IpAddr) -> bool,
) -> Truth {
    if no_resolve {
        return Truth::from(nctx.literal_ip.is_some_and(predicate));
    }
    if let Some(ip) = nctx.literal_ip {
        return Truth::from(predicate(ip));
    }
    if nctx.ctx.resolved_ips.is_empty() {
        return Truth::Unknown;
    }
    Truth::from(nctx.ctx.resolved_ips.iter().copied().any(predicate))
}

fn cidr_matches(network: &IpNetwork, ip: IpAddr) -> bool {
    match (network.network(), ip) {
        (IpAddr::V4(net), IpAddr::V4(addr)) => {
            let prefix = u32::from(network.prefix());
            if prefix > 32 {
                return false;
            }
            let mask = if prefix == 0 {
                0u32
            } else {
                (!0u32) << (32 - prefix)
            };
            (u32::from(net) & mask) == (u32::from(addr) & mask)
        }
        (IpAddr::V6(net), IpAddr::V6(addr)) => {
            let prefix = u32::from(network.prefix());
            if prefix > 128 {
                return false;
            }
            let mask = if prefix == 0 {
                0u128
            } else {
                (!0u128) << (128 - prefix)
            };
            (u128::from(net) & mask) == (u128::from(addr) & mask)
        }
        _ => false,
    }
}

/// IP-SUFFIX matches the least-significant prefix bits of an address pattern,
/// e.g. 8.8.8.8/24 matches any address whose low 24 bits equal 0x080808. The
/// pattern address is stored unmasked, unlike CIDR networks.
fn suffix_matches(network: &IpNetwork, ip: IpAddr) -> bool {
    let prefix = network.prefix();
    match (network.network(), ip) {
        (IpAddr::V4(net), IpAddr::V4(addr)) => {
            if prefix == 0 {
                return true;
            }
            if prefix > 32 {
                return false;
            }
            let mask = (!0u32) >> (32 - prefix);
            (u32::from(net) & mask) == (u32::from(addr) & mask)
        }
        (IpAddr::V6(net), IpAddr::V6(addr)) => {
            if prefix == 0 {
                return true;
            }
            if prefix > 128 {
                return false;
            }
            let mask = (!0u128) >> (128 - prefix);
            (u128::from(net) & mask) == (u128::from(addr) & mask)
        }
        _ => false,
    }
}

fn invalid(number: usize, message: &str) -> ConfigError {
    ConfigError::rule(number, "INVALID_RULE", message)
}

fn parse_network(raw: &str) -> Option<IpNetwork> {
    if raw.is_empty()
        || raw.len() > 128
        || raw
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return None;
    }
    IpNetwork::parse(raw)
}

/// Parse an IP-SUFFIX pattern without canonicalising the host bits away.
/// Syntax matches CIDR: an IP literal, slash, decimal prefix without leading
/// zeros, prefix within the address family width.
fn parse_suffix_pattern(raw: &str) -> Option<IpNetwork> {
    if raw.is_empty()
        || raw.len() > 128
        || raw
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return None;
    }
    let (addr, prefix) = raw.split_once('/')?;
    if prefix.is_empty()
        || !prefix.bytes().all(|b| b.is_ascii_digit())
        || (prefix.len() > 1 && prefix.starts_with('0'))
    {
        return None;
    }
    let addr: IpAddr = addr.parse().ok()?;
    let prefix: u8 = prefix.parse().ok()?;
    let bits = if addr.is_ipv4() { 32u8 } else { 128u8 };
    if prefix > bits {
        return None;
    }
    Some(IpNetwork {
        network: addr,
        prefix,
    })
}

fn valid_keyword(raw: &str) -> Option<String> {
    let keyword = raw.trim().trim_start_matches('.').to_ascii_lowercase();
    if keyword.is_empty()
        || keyword.len() > 253
        || !keyword
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        None
    } else {
        Some(keyword)
    }
}

fn valid_text_value(raw: &str, max_len: usize) -> bool {
    !raw.is_empty() && raw.len() <= max_len && !raw.bytes().any(|b| b.is_ascii_control())
}

fn parse_uid(raw: &str) -> Option<u32> {
    if raw.is_empty() || raw.len() > 10 || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    raw.parse().ok()
}

fn parse_in_types(raw: &str) -> Option<Vec<String>> {
    if raw.is_empty() || raw.len() > 256 {
        return None;
    }
    let mut out: Vec<String> = Vec::new();
    for token in raw.split('/') {
        if token.is_empty()
            || token.len() > 32
            || token
                .bytes()
                .any(|b| !(b.is_ascii_alphanumeric() || b == b'-' || b == b'_'))
        {
            return None;
        }
        let upper = token.to_ascii_uppercase();
        if out.contains(&upper) {
            return None;
        }
        out.push(upper);
        if out.len() > MAX_LOGICAL_CHILDREN {
            return None;
        }
    }
    Some(out)
}

fn is_dest_ip_kind(kind: &str) -> bool {
    matches!(kind, "IP-CIDR" | "IP-CIDR6" | "IP-SUFFIX")
}

fn is_src_ip_kind(kind: &str) -> bool {
    matches!(kind, "SRC-IP-CIDR" | "SRC-IP-CIDR6" | "SRC-IP-SUFFIX")
}

fn is_in_ip_kind(kind: &str) -> bool {
    matches!(kind, "IN-IP-CIDR" | "IN-IP-CIDR6")
}

fn is_ip_kind(kind: &str) -> bool {
    is_dest_ip_kind(kind) || is_src_ip_kind(kind) || is_in_ip_kind(kind)
}

fn parse_leaf_condition(
    kind: &str,
    args: &[String],
    number: usize,
) -> Result<RuleCondition, ConfigError> {
    if kind == "MATCH" {
        return Err(invalid(
            number,
            "MATCH is only permitted as the final top-level rule",
        ));
    }
    if is_ip_kind(kind) {
        if args.is_empty() || args.len() > 2 {
            return Err(invalid(
                number,
                "IP rules require one payload and an optional no-resolve option",
            ));
        }
        let no_resolve = match args.get(1) {
            None => false,
            Some(flag) if flag.eq_ignore_ascii_case("no-resolve") => true,
            Some(_) => {
                return Err(ConfigError::rule(
                    number,
                    "UNSUPPORTED_RULE_OPTION",
                    "the only supported rule option is no-resolve",
                ))
            }
        };
        return parse_ip_leaf(kind, &args[0], no_resolve, number);
    }
    if args.len() != 1 {
        return Err(invalid(
            number,
            "rule condition requires exactly one payload field",
        ));
    }
    let payload = args[0].as_str();
    match kind {
        "DOMAIN" => normalize_domain_value(payload)
            .map(RuleCondition::Domain)
            .ok_or_else(|| invalid(number, "DOMAIN value must be a valid domain name")),
        "DOMAIN-SUFFIX" => normalize_domain_value(payload)
            .map(RuleCondition::DomainSuffix)
            .ok_or_else(|| invalid(number, "DOMAIN-SUFFIX value must be a valid domain suffix")),
        "DOMAIN-KEYWORD" => valid_keyword(payload)
            .map(RuleCondition::DomainKeyword)
            .ok_or_else(|| {
                invalid(
                    number,
                    "DOMAIN-KEYWORD value must be a bounded domain keyword",
                )
            }),
        "DOMAIN-WILDCARD" => {
            if !valid_wildcard_pattern(payload) {
                return Err(invalid(
                    number,
                    "DOMAIN-WILDCARD allows only ASCII alphanumerics, hyphen, underscore, dot, * and ? within length bounds",
                ));
            }
            Ok(RuleCondition::DomainWildcard(payload.to_ascii_lowercase()))
        }
        "DOMAIN-REGEX" => SafeRegex::compile(payload)
            .map(RuleCondition::DomainRegex)
            .map_err(|_| {
                ConfigError::rule(
                    number,
                    "INVALID_REGEX",
                    "DOMAIN-REGEX is not a valid bounded regular expression",
                )
            }),
        "DST-PORT" => PortSet::parse(payload)
            .map(RuleCondition::DstPort)
            .ok_or_else(|| {
                invalid(
                    number,
                    "DST-PORT value must be port numbers or ascending ranges separated by /",
                )
            }),
        "SRC-PORT" => PortSet::parse(payload)
            .map(RuleCondition::SrcPort)
            .ok_or_else(|| {
                invalid(
                    number,
                    "SRC-PORT value must be port numbers or ascending ranges separated by /",
                )
            }),
        "IN-PORT" => PortSet::parse(payload)
            .map(RuleCondition::InPort)
            .ok_or_else(|| {
                invalid(
                    number,
                    "IN-PORT value must be port numbers or ascending ranges separated by /",
                )
            }),
        "NETWORK" => match payload.to_ascii_lowercase().as_str() {
            "tcp" => Ok(RuleCondition::Network(Network::Tcp)),
            "udp" => Ok(RuleCondition::Network(Network::Udp)),
            _ => Err(invalid(number, "NETWORK value must be tcp or udp")),
        },
        "IN-TYPE" => parse_in_types(payload)
            .map(RuleCondition::InType)
            .ok_or_else(|| {
                invalid(
                    number,
                    "IN-TYPE value must be slash-separated ASCII token names",
                )
            }),
        "IN-USER" => {
            if valid_text_value(payload, MAX_CONTEXT_TEXT_LEN) {
                Ok(RuleCondition::InUser(payload.to_owned()))
            } else {
                Err(invalid(
                    number,
                    "IN-USER value must be a non-empty bounded string without controls",
                ))
            }
        }
        "HTTP-METHOD" => HttpMethod::parse(payload)
            .map(RuleCondition::HttpMethod)
            .ok_or_else(|| {
                invalid(
                    number,
                    "HTTP-METHOD value must be exactly CONNECT, GET, HEAD, POST, PUT, PATCH, DELETE or OPTIONS",
                )
            }),
        "UID" => parse_uid(payload).map(RuleCondition::Uid).ok_or_else(|| {
            invalid(
                number,
                "UID value must be an unsigned 32-bit decimal integer",
            )
        }),
        "PROCESS-NAME" => {
            if valid_text_value(payload, MAX_CONTEXT_TEXT_LEN) {
                Ok(RuleCondition::ProcessName(payload.to_owned()))
            } else {
                Err(invalid(
                    number,
                    "PROCESS-NAME value must be a non-empty bounded string without controls",
                ))
            }
        }
        "PROCESS-PATH" => {
            if valid_text_value(payload, MAX_PROCESS_PATH_LEN) {
                Ok(RuleCondition::ProcessPath(payload.to_owned()))
            } else {
                Err(invalid(
                    number,
                    "PROCESS-PATH value must be a non-empty bounded string without controls",
                ))
            }
        }
        _ => Err(ConfigError::rule(
            number,
            "UNSUPPORTED_RULE",
            "rule kind is not supported by the full-v2 profile",
        )),
    }
}

fn parse_ip_leaf(
    kind: &str,
    payload: &str,
    no_resolve: bool,
    number: usize,
) -> Result<RuleCondition, ConfigError> {
    match kind {
        "IP-CIDR" => {
            let network = parse_network(payload)
                .filter(|n| n.network().is_ipv4())
                .ok_or_else(|| invalid(number, "IP-CIDR value must be an IPv4 CIDR"))?;
            Ok(RuleCondition::IpCidr {
                network,
                no_resolve,
            })
        }
        "IP-CIDR6" => {
            let network = parse_network(payload)
                .filter(|n| n.network().is_ipv6())
                .ok_or_else(|| invalid(number, "IP-CIDR6 value must be an IPv6 CIDR"))?;
            Ok(RuleCondition::IpCidr6 {
                network,
                no_resolve,
            })
        }
        "IP-SUFFIX" => {
            let network = parse_suffix_pattern(payload).ok_or_else(|| {
                invalid(
                    number,
                    "IP-SUFFIX value must be an IP suffix pattern with prefix length",
                )
            })?;
            Ok(RuleCondition::IpSuffix {
                network,
                no_resolve,
            })
        }
        "SRC-IP-CIDR" => {
            if no_resolve {
                return Err(ConfigError::rule(
                    number,
                    "UNSUPPORTED_RULE_OPTION",
                    "no-resolve is only valid on destination IP rules",
                ));
            }
            let network = parse_network(payload)
                .filter(|n| n.network().is_ipv4())
                .ok_or_else(|| invalid(number, "SRC-IP-CIDR value must be an IPv4 CIDR"))?;
            Ok(RuleCondition::SrcIpCidr(network))
        }
        "SRC-IP-CIDR6" => {
            if no_resolve {
                return Err(ConfigError::rule(
                    number,
                    "UNSUPPORTED_RULE_OPTION",
                    "no-resolve is only valid on destination IP rules",
                ));
            }
            let network = parse_network(payload)
                .filter(|n| n.network().is_ipv6())
                .ok_or_else(|| invalid(number, "SRC-IP-CIDR6 value must be an IPv6 CIDR"))?;
            Ok(RuleCondition::SrcIpCidr6(network))
        }
        "SRC-IP-SUFFIX" => {
            if no_resolve {
                return Err(ConfigError::rule(
                    number,
                    "UNSUPPORTED_RULE_OPTION",
                    "no-resolve is only valid on destination IP rules",
                ));
            }
            let network = parse_suffix_pattern(payload).ok_or_else(|| {
                invalid(
                    number,
                    "SRC-IP-SUFFIX value must be an IP suffix pattern with prefix length",
                )
            })?;
            Ok(RuleCondition::SrcIpSuffix(network))
        }
        "IN-IP-CIDR" => {
            if no_resolve {
                return Err(ConfigError::rule(
                    number,
                    "UNSUPPORTED_RULE_OPTION",
                    "no-resolve is only valid on destination IP rules",
                ));
            }
            let network = parse_network(payload)
                .filter(|n| n.network().is_ipv4())
                .ok_or_else(|| invalid(number, "IN-IP-CIDR value must be an IPv4 CIDR"))?;
            Ok(RuleCondition::InIpCidr(network))
        }
        "IN-IP-CIDR6" => {
            if no_resolve {
                return Err(ConfigError::rule(
                    number,
                    "UNSUPPORTED_RULE_OPTION",
                    "no-resolve is only valid on destination IP rules",
                ));
            }
            let network = parse_network(payload)
                .filter(|n| n.network().is_ipv6())
                .ok_or_else(|| invalid(number, "IN-IP-CIDR6 value must be an IPv6 CIDR"))?;
            Ok(RuleCondition::InIpCidr6(network))
        }
        _ => Err(invalid(number, "unsupported IP rule kind")),
    }
}

/// Split a rule on ASCII commas that are not nested in (), [] or {} and not
/// escaped with a backslash. Commas inside regex groups or quantifiers and
/// character classes stay in one field.
fn split_top_fields(input: &str) -> Result<Vec<String>, ()> {
    let mut fields = Vec::new();
    let mut paren = 0i32;
    let mut brace = 0i32;
    let mut escaped = false;
    let mut in_class = false;
    let mut start = 0usize;
    for (i, ch) in input.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' => escaped = true,
            '[' if !in_class => in_class = true,
            ']' if in_class => in_class = false,
            '(' if !in_class => paren += 1,
            ')' if !in_class && paren > 0 => paren -= 1,
            '{' if !in_class => brace += 1,
            '}' if !in_class && brace > 0 => brace -= 1,
            ',' if !in_class && paren == 0 && brace == 0 => {
                fields.push(input[start..i].trim().to_owned());
                start = i + 1;
                if fields.len() > 128 {
                    return Err(());
                }
            }
            _ => {}
        }
    }
    fields.push(input[start..].trim().to_owned());
    if fields.iter().any(String::is_empty) {
        return Err(());
    }
    Ok(fields)
}

fn parse_logical(
    kind: &str,
    payload_fields: &[String],
    depth: usize,
    nodes: &mut usize,
    number: usize,
) -> Result<RuleCondition, ConfigError> {
    if depth > MAX_LOGICAL_DEPTH {
        return Err(invalid(
            number,
            "logical rule nesting exceeds the bounded maximum depth",
        ));
    }
    *nodes += 1;
    if *nodes > MAX_LOGICAL_NODES {
        return Err(invalid(
            number,
            "logical rule exceeds the bounded node count",
        ));
    }
    if payload_fields.is_empty() {
        return Err(invalid(
            number,
            "logical rule requires a parenthesized child list",
        ));
    }
    let mut raw_children: Vec<String> = Vec::new();
    if payload_fields.len() == 1 {
        let payload = payload_fields[0].trim();
        let Some(inner) = payload.strip_prefix('(').and_then(|s| s.strip_suffix(')')) else {
            return Err(invalid(
                number,
                "logical rule payload must be enclosed in parentheses",
            ));
        };
        if inner.trim().is_empty() {
            return Err(invalid(number, "logical rule child list must not be empty"));
        }
        match split_top_fields(inner) {
            Ok(items) => {
                if items.len() > MAX_LOGICAL_CHILDREN {
                    return Err(invalid(number, "logical rule has too many children"));
                }
                raw_children = items;
            }
            Err(()) => {
                return Err(invalid(
                    number,
                    "logical rule has malformed child parentheses",
                ));
            }
        }
    } else {
        raw_children.extend(payload_fields.iter().cloned());
    }
    if raw_children.len() > MAX_LOGICAL_CHILDREN {
        return Err(invalid(number, "logical rule has too many children"));
    }
    let mut children = Vec::with_capacity(raw_children.len());
    for item in &raw_children {
        children.push(parse_condition_item(item, depth, nodes, number)?);
    }
    match kind {
        "AND" => {
            if !(2..=MAX_LOGICAL_CHILDREN).contains(&children.len()) {
                return Err(invalid(
                    number,
                    "AND requires between 2 and 16 child conditions",
                ));
            }
            Ok(RuleCondition::And(children))
        }
        "OR" => {
            if !(2..=MAX_LOGICAL_CHILDREN).contains(&children.len()) {
                return Err(invalid(
                    number,
                    "OR requires between 2 and 16 child conditions",
                ));
            }
            Ok(RuleCondition::Or(children))
        }
        "NOT" => {
            if children.len() != 1 {
                return Err(invalid(number, "NOT requires exactly one child condition"));
            }
            Ok(RuleCondition::Not(Box::new(children.remove(0))))
        }
        _ => Err(invalid(number, "unknown logical operator")),
    }
}

fn parse_condition_item(
    item: &str,
    parent_depth: usize,
    nodes: &mut usize,
    number: usize,
) -> Result<RuleCondition, ConfigError> {
    let trimmed = item.trim();
    let Some(inner) = trimmed.strip_prefix('(').and_then(|s| s.strip_suffix(')')) else {
        return Err(invalid(
            number,
            "each logical child must be enclosed in parentheses",
        ));
    };
    if inner.trim().is_empty() {
        return Err(invalid(number, "logical child must not be empty"));
    }
    let fields = split_top_fields(inner)
        .map_err(|_| invalid(number, "logical child has malformed fields"))?;
    let kind = fields[0].to_ascii_uppercase();
    if matches!(kind.as_str(), "AND" | "OR" | "NOT") {
        if fields.len() < 2 {
            return Err(invalid(
                number,
                "nested logical condition requires a child list",
            ));
        }
        parse_logical(&kind, &fields[1..], parent_depth + 1, nodes, number)
    } else {
        *nodes += 1;
        if *nodes > MAX_LOGICAL_NODES {
            return Err(invalid(
                number,
                "logical rule exceeds the bounded node count",
            ));
        }
        parse_leaf_condition(&kind, &fields[1..], number)
    }
}

fn resolve_target(
    raw: &str,
    number: usize,
    known_targets: &std::collections::BTreeSet<String>,
    is_match: bool,
) -> Result<(ProfileAction, String), ConfigError> {
    let builtin = match raw.to_ascii_uppercase().as_str() {
        "DIRECT" => Some((ProfileAction::Direct, "DIRECT")),
        "REJECT" => Some((ProfileAction::Reject, "REJECT")),
        "REJECT-DROP" => Some((ProfileAction::RejectDrop, "REJECT-DROP")),
        "PASS" => Some((ProfileAction::Pass, "PASS")),
        _ => None,
    };
    if let Some((action, canonical)) = builtin {
        if action == ProfileAction::Pass && is_match {
            return Err(invalid(number, "MATCH cannot target PASS"));
        }
        return Ok((action, canonical.to_owned()));
    }
    if known_targets.contains(raw) {
        return Ok((ProfileAction::NamedProxy, raw.to_owned()));
    }
    Err(ConfigError::rule(
        number,
        "UNKNOWN_TARGET",
        "rule target is neither a built-in action nor a declared proxy or proxy group",
    ))
}

fn parse_profile_rule(
    raw: &str,
    number: usize,
    known_targets: &std::collections::BTreeSet<String>,
) -> Result<ProfileRule, ConfigError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_RULE_LEN
        || trimmed.bytes().any(|b| b.is_ascii_control())
    {
        return Err(invalid(
            number,
            "rule must be a non-empty single-line string within the bounded length",
        ));
    }
    let fields = split_top_fields(trimmed)
        .map_err(|_| invalid(number, "rule has unbalanced delimiters or empty fields"))?;
    let kind = fields[0].to_ascii_uppercase();
    if matches!(kind.as_str(), "AND" | "OR" | "NOT") {
        if fields.len() != 3 {
            return Err(invalid(
                number,
                "logical rule syntax is KIND,((CONDITIONS)),TARGET",
            ));
        }
        let mut nodes = 0usize;
        let condition = parse_logical(&kind, &fields[1..2], 1, &mut nodes, number)?;
        let (action, target) = resolve_target(&fields[2], number, known_targets, false)?;
        return Ok(ProfileRule {
            number,
            condition,
            target,
            action,
            text: trimmed.to_owned(),
        });
    }
    if kind == "MATCH" {
        if fields.len() != 2 {
            return Err(invalid(number, "MATCH requires exactly MATCH,TARGET"));
        }
        let (action, target) = resolve_target(&fields[1], number, known_targets, true)?;
        return Ok(ProfileRule {
            number,
            condition: RuleCondition::Match,
            target,
            action,
            text: trimmed.to_owned(),
        });
    }
    if is_ip_kind(&kind) {
        if fields.len() != 3 && fields.len() != 4 {
            return Err(invalid(
                number,
                "IP rules require KIND,PAYLOAD,TARGET with an optional trailing no-resolve",
            ));
        }
        let no_resolve = if fields.len() == 4 {
            if !fields[3].eq_ignore_ascii_case("no-resolve") {
                return Err(ConfigError::rule(
                    number,
                    "UNSUPPORTED_RULE_OPTION",
                    "the only supported rule option is no-resolve",
                ));
            }
            true
        } else {
            false
        };
        let payload = &fields[1];
        let args = if no_resolve {
            vec![payload.clone(), "no-resolve".to_owned()]
        } else {
            vec![payload.clone()]
        };
        let condition = parse_leaf_condition(&kind, &args, number)?;
        let (action, target) = resolve_target(&fields[2], number, known_targets, false)?;
        return Ok(ProfileRule {
            number,
            condition,
            target,
            action,
            text: trimmed.to_owned(),
        });
    }
    if fields.len() != 3 {
        return Err(invalid(number, "rule syntax is KIND,PAYLOAD,TARGET"));
    }
    let condition = parse_leaf_condition(&kind, &fields[1..2], number)?;
    let (action, target) = resolve_target(&fields[2], number, known_targets, false)?;
    Ok(ProfileRule {
        number,
        condition,
        target,
        action,
        text: trimmed.to_owned(),
    })
}

pub(super) fn parse_rules(
    map: &Mapping,
    known_targets: &std::collections::BTreeSet<String>,
) -> Result<Vec<ProfileRule>, ConfigError> {
    let items = match get(map, "rules") {
        None | Some(Value::Null) => &[][..],
        Some(Value::Sequence(items)) => items.as_slice(),
        Some(_) => {
            return Err(ConfigError::new(
                "INVALID_CONFIG",
                "rules must be a sequence of strings",
            ))
        }
    };
    if items.len() > MAX_PROFILE_RULES {
        return Err(ConfigError::new(
            "TOO_MANY_RULES",
            format!("rules declares more than {MAX_PROFILE_RULES} entries"),
        ));
    }
    let mut rules = Vec::with_capacity(items.len());
    for (index, item) in items.iter().enumerate() {
        let number = index + 1;
        let raw = item
            .as_str()
            .ok_or_else(|| invalid(number, "every rules[] entry must be a string"))?;
        rules.push(parse_profile_rule(raw, number, known_targets)?);
    }
    if rules.is_empty() {
        return Err(ConfigError::new(
            "MISSING_MATCH",
            "rule mode requires rules ending in a terminal MATCH rule",
        ));
    }
    if let Some(early) = rules[..rules.len() - 1]
        .iter()
        .find(|r| matches!(r.condition, RuleCondition::Match))
    {
        return Err(ConfigError::rule(
            early.number,
            "INVALID_RULE",
            "MATCH must be the final rule; rules after MATCH are unreachable",
        ));
    }
    if !matches!(
        rules.last().map(|r| &r.condition),
        Some(RuleCondition::Match)
    ) {
        return Err(ConfigError::new(
            "MISSING_MATCH",
            "rule mode requires a terminal MATCH rule; implicit direct fallback is forbidden",
        ));
    }
    Ok(rules)
}
