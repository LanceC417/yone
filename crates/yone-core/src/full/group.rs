//! Proxy groups and deterministic, I/O-free selection planning for full-v2.

use super::FullProfile;
use crate::full::proxy::ProxyNode;
use crate::full::regex::SafeRegex;
use crate::{get, valid_named_outbound_name, ConfigError, Mapping, RouteError, Value};
use std::collections::{BTreeMap, BTreeSet};

pub const MAX_PROXY_GROUPS: usize = 256;
pub const MAX_GROUP_MEMBERS: usize = 256;
pub const MAX_IDLE_HEALTH_INTERVAL: u64 = 86400;

const RESERVED_GROUP_NAMES: [&str; 6] = [
    "DIRECT",
    "REJECT",
    "REJECT-DROP",
    "PASS",
    "COMPATIBLE",
    "GLOBAL",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GroupKind {
    Select,
    UrlTest,
    Fallback,
    LoadBalance,
    Relay,
}

impl GroupKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Select => "select",
            Self::UrlTest => "url-test",
            Self::Fallback => "fallback",
            Self::LoadBalance => "load-balance",
            Self::Relay => "relay",
        }
    }
    pub fn is_automatic(self) -> bool {
        matches!(self, Self::UrlTest | Self::Fallback | Self::LoadBalance)
    }
}

/// Health-check settings. They are configuration only: the core never probes
/// URLs. A runtime feeds observed health into GroupInput instead.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HealthCheck {
    pub url: String,
    pub interval_seconds: u32,
    pub timeout_seconds: u32,
    pub tolerance: u8,
    pub lazy: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyGroup {
    name: String,
    kind: GroupKind,
    proxies: Vec<String>,
    health: Option<HealthCheck>,
    include: Vec<String>,
    exclude: Vec<String>,
    filter: Option<SafeRegex>,
    exclude_filter: Option<SafeRegex>,
}

impl ProxyGroup {
    pub fn name(&self) -> &str {
        &self.name
    }
    pub fn kind(&self) -> GroupKind {
        self.kind
    }
    /// Final explicit member references in deterministic order: proxies,
    /// include entries, regex-filter matches over declared proxy nodes, minus
    /// exclude and exclude-filter removals.
    pub fn proxies(&self) -> &[String] {
        &self.proxies
    }
    pub fn health(&self) -> Option<&HealthCheck> {
        self.health.as_ref()
    }
    pub fn include(&self) -> &[String] {
        &self.include
    }
    pub fn exclude(&self) -> &[String] {
        &self.exclude
    }
    pub fn has_filter(&self) -> bool {
        self.filter.is_some()
    }
    pub fn has_exclude_filter(&self) -> bool {
        self.exclude_filter.is_some()
    }
}

/// Runtime-observed node health. Values are supplied by the caller; a missing
/// entry means the node is not alive. latency_ms orders url-test candidates.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NodeHealth {
    pub alive: bool,
    pub latency_ms: u32,
}

/// Runtime input for group planning. selections maps select group names to a
/// direct member name; omitted selections use the first declared member.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GroupInput {
    pub node_health: BTreeMap<String, NodeHealth>,
    pub selections: BTreeMap<String, String>,
}

impl GroupInput {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn with_health(mut self, node: &str, alive: bool, latency_ms: u32) -> Self {
        self.node_health
            .insert(node.to_owned(), NodeHealth { alive, latency_ms });
        self
    }
    pub fn with_selection(mut self, group: &str, member: &str) -> Self {
        self.selections.insert(group.to_owned(), member.to_owned());
        self
    }
}

/// Deterministic set of leaf proxy nodes reachable from a group, expanded in
/// declaration order regardless of health or manual selections.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupCandidates {
    pub group: String,
    pub kind: GroupKind,
    pub nodes: Vec<ProxyNode>,
}

/// Result of applying a GroupInput to one group. nodes contains one node for
/// select/url-test/fallback, every eligible node in order for load-balance,
/// and the resolved chain in order for relay.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupPlan {
    pub group: String,
    pub kind: GroupKind,
    pub nodes: Vec<ProxyNode>,
}

impl GroupPlan {
    pub fn selected(&self) -> Option<&ProxyNode> {
        self.nodes.first()
    }
}

pub(super) fn parse_groups(
    map: &Mapping,
    proxies: &[ProxyNode],
) -> Result<Vec<ProxyGroup>, ConfigError> {
    let Some(value) = get(map, "proxy-groups") else {
        return Ok(Vec::new());
    };
    if value.is_null() {
        return Ok(Vec::new());
    }
    let items = value.as_sequence().ok_or_else(|| {
        ConfigError::new(
            "INVALID_PROXY_GROUP",
            "proxy-groups must be a sequence in the full-v2 profile",
        )
    })?;
    if items.len() > MAX_PROXY_GROUPS {
        return Err(ConfigError::new(
            "TOO_MANY_PROXY_GROUPS",
            format!("proxy-groups declares more than {MAX_PROXY_GROUPS} groups"),
        ));
    }
    let node_names: BTreeSet<&str> = proxies.iter().map(ProxyNode::name).collect();
    let mut groups: Vec<ProxyGroup> = Vec::with_capacity(items.len());
    let mut group_names: BTreeSet<String> = BTreeSet::new();
    for (index, item) in items.iter().enumerate() {
        let group = parse_group(index, item)?;
        if node_names.contains(group.name.as_str()) {
            return Err(ConfigError::new(
                "DUPLICATE_OUTBOUND",
                format!("proxy-groups[{index}] name duplicates a declared proxy"),
            ));
        }
        if !group_names.insert(group.name.clone()) {
            return Err(ConfigError::new(
                "DUPLICATE_OUTBOUND",
                format!("proxy-groups[{index}] duplicates an earlier group name"),
            ));
        }
        groups.push(group);
    }
    finalize_groups(&mut groups, proxies, &node_names, &group_names)?;
    Ok(groups)
}

fn parse_group(index: usize, item: &Value) -> Result<ProxyGroup, ConfigError> {
    let bad = |code: &str, msg: String| ConfigError::new(code, msg);
    let m = item.as_mapping().ok_or_else(|| {
        bad(
            "INVALID_PROXY_GROUP",
            format!("proxy-groups[{index}] must be a mapping"),
        )
    })?;
    const ALLOWED: [&str; 12] = [
        "name",
        "type",
        "proxies",
        "url",
        "interval",
        "timeout",
        "tolerance",
        "lazy",
        "filter",
        "exclude-filter",
        "include",
        "exclude",
    ];
    for key in m.keys() {
        if !key.as_str().is_some_and(|k| ALLOWED.contains(&k)) {
            return Err(bad(
                "UNSUPPORTED_GROUP_FIELD",
                format!("proxy-groups[{index}] contains an unsupported field"),
            ));
        }
    }
    let name = get(m, "name").and_then(Value::as_str).ok_or_else(|| {
        bad(
            "INVALID_OUTBOUND_NAME",
            format!("proxy-groups[{index}] name must be a string"),
        )
    })?;
    if !valid_named_outbound_name(name) {
        return Err(bad(
            "INVALID_OUTBOUND_NAME",
            format!("proxy-groups[{index}] name must be 1 to 64 ASCII graphic characters without whitespace, comma or control characters"),
        ));
    }
    if RESERVED_GROUP_NAMES.contains(&name.to_ascii_uppercase().as_str()) {
        return Err(bad(
            "RESERVED_OUTBOUND_NAME",
            format!("proxy-groups[{index}] name is reserved"),
        ));
    }
    let kind = match get(m, "type").and_then(Value::as_str) {
        Some("select") => GroupKind::Select,
        Some("url-test") => GroupKind::UrlTest,
        Some("fallback") => GroupKind::Fallback,
        Some("load-balance") => GroupKind::LoadBalance,
        Some("relay") => GroupKind::Relay,
        _ => {
            return Err(bad(
                "UNSUPPORTED_GROUP_TYPE",
                format!("proxy-groups[{index}] type must be select, url-test, fallback, load-balance or relay"),
            ))
        }
    };
    let proxies_value = get(m, "proxies").ok_or_else(|| {
        bad(
            "INVALID_GROUP_OPTION",
            format!("proxy-groups[{index}] requires a proxies sequence"),
        )
    })?;
    let proxies = parse_name_list(proxies_value, index, "proxies", true)?;
    let include = match get(m, "include") {
        None | Some(Value::Null) => Vec::new(),
        Some(v) => parse_name_list(v, index, "include", true)?,
    };
    let exclude = match get(m, "exclude") {
        None | Some(Value::Null) => Vec::new(),
        Some(v) => parse_name_list(v, index, "exclude", false)?,
    };
    let filter = parse_filter(m, index, "filter")?;
    let exclude_filter = parse_filter(m, index, "exclude-filter")?;
    let health_keys = ["url", "interval", "timeout", "tolerance", "lazy"];
    let any_health = health_keys.iter().any(|k| get(m, k).is_some());
    let health = if kind.is_automatic() {
        let url = get(m, "url").and_then(Value::as_str).ok_or_else(|| {
            bad(
                "INVALID_HEALTH_CHECK",
                format!("proxy-groups[{index}] automatic groups require a health-check url"),
            )
        })?;
        if !valid_health_url(url) {
            return Err(bad(
                "INVALID_HEALTH_CHECK",
                format!("proxy-groups[{index}] url must be an http or https URL of 1 to 2048 printable ASCII characters"),
            ));
        }
        let interval = match get(m, "interval") {
            None | Some(Value::Null) => 300u32,
            Some(v) => v
                .as_u64()
                .filter(|n| (1..=MAX_IDLE_HEALTH_INTERVAL).contains(n))
                .map(|n| n as u32)
                .ok_or_else(|| {
                    bad(
                        "INVALID_HEALTH_CHECK",
                        format!("proxy-groups[{index}] interval must be an integer from 1 to {MAX_IDLE_HEALTH_INTERVAL} seconds"),
                    )
                })?,
        };
        let timeout = match get(m, "timeout") {
            None | Some(Value::Null) => 5u32,
            Some(v) => v
                .as_u64()
                .filter(|n| (1..=600).contains(n))
                .map(|n| n as u32)
                .ok_or_else(|| {
                    bad(
                        "INVALID_HEALTH_CHECK",
                        format!("proxy-groups[{index}] timeout must be an integer from 1 to 600 seconds"),
                    )
                })?,
        };
        if timeout > interval {
            return Err(bad(
                "INVALID_HEALTH_CHECK",
                format!("proxy-groups[{index}] timeout must not exceed interval"),
            ));
        }
        let tolerance = match get(m, "tolerance") {
            None | Some(Value::Null) => 0u8,
            Some(v) => v
                .as_u64()
                .filter(|n| *n <= 255)
                .map(|n| n as u8)
                .ok_or_else(|| {
                    bad(
                        "INVALID_HEALTH_CHECK",
                        format!("proxy-groups[{index}] tolerance must be an integer from 0 to 255 milliseconds"),
                    )
                })?,
        };
        let lazy = match get(m, "lazy") {
            None | Some(Value::Null) => true,
            Some(Value::Bool(b)) => *b,
            Some(_) => {
                return Err(bad(
                    "INVALID_HEALTH_CHECK",
                    format!("proxy-groups[{index}] lazy must be a boolean"),
                ))
            }
        };
        Some(HealthCheck {
            url: url.to_owned(),
            interval_seconds: interval,
            timeout_seconds: timeout,
            tolerance,
            lazy,
        })
    } else {
        if any_health {
            return Err(bad(
                "INVALID_GROUP_OPTION",
                format!("proxy-groups[{index}] health-check fields are only valid on url-test, fallback and load-balance"),
            ));
        }
        None
    };
    Ok(ProxyGroup {
        name: name.to_owned(),
        kind,
        proxies,
        health,
        include,
        exclude,
        filter,
        exclude_filter,
    })
}

fn parse_name_list(
    value: &Value,
    index: usize,
    field: &str,
    unique: bool,
) -> Result<Vec<String>, ConfigError> {
    let items = value.as_sequence().ok_or_else(|| {
        ConfigError::new(
            "INVALID_GROUP_OPTION",
            format!("proxy-groups[{index}] {field} must be a sequence of member names"),
        )
    })?;
    if items.len() > MAX_GROUP_MEMBERS {
        return Err(ConfigError::new(
            "INVALID_GROUP_OPTION",
            format!("proxy-groups[{index}] {field} declares more than {MAX_GROUP_MEMBERS} members"),
        ));
    }
    let mut out: Vec<String> = Vec::with_capacity(items.len());
    for item in items {
        let name = item.as_str().ok_or_else(|| {
            ConfigError::new(
                "INVALID_GROUP_OPTION",
                format!("proxy-groups[{index}] {field} entries must be strings"),
            )
        })?;
        if !valid_named_outbound_name(name) {
            return Err(ConfigError::new(
                "INVALID_GROUP_OPTION",
                format!("proxy-groups[{index}] {field} contains an invalid member name"),
            ));
        }
        if unique && out.iter().any(|prev| prev == name) {
            return Err(ConfigError::new(
                "DUPLICATE_GROUP_MEMBER",
                format!("proxy-groups[{index}] {field} contains a duplicate member name"),
            ));
        }
        out.push(name.to_owned());
    }
    Ok(out)
}

fn parse_filter(m: &Mapping, index: usize, field: &str) -> Result<Option<SafeRegex>, ConfigError> {
    match get(m, field) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(pattern)) => SafeRegex::compile(pattern).map(Some).map_err(|_| {
            ConfigError::new(
                "INVALID_GROUP_FILTER",
                format!("proxy-groups[{index}] {field} is not a valid bounded regular expression"),
            )
        }),
        Some(_) => Err(ConfigError::new(
            "INVALID_GROUP_FILTER",
            format!("proxy-groups[{index}] {field} must be a regular expression string"),
        )),
    }
}

fn valid_health_url(url: &str) -> bool {
    if url.is_empty() || url.len() > 2048 || !url.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
        return false;
    }
    let rest = url
        .strip_prefix("http://")
        .or_else(|| url.strip_prefix("https://"));
    rest.is_some_and(|r| !r.is_empty() && !r.starts_with('/'))
}

fn finalize_groups(
    groups: &mut [ProxyGroup],
    proxies: &[ProxyNode],
    node_names: &BTreeSet<&str>,
    group_names: &BTreeSet<String>,
) -> Result<(), ConfigError> {
    for (index, group) in groups.iter_mut().enumerate() {
        let mut members: Vec<String> = Vec::new();
        for name in &group.proxies {
            if !node_names.contains(name.as_str()) && !group_names.contains(name) {
                return Err(ConfigError::new(
                    "UNKNOWN_GROUP_MEMBER",
                    format!("proxy-groups[{index}] references an undeclared proxy or group"),
                ));
            }
            if group.name == *name {
                return Err(ConfigError::new(
                    "PROXY_GROUP_CYCLE",
                    format!("proxy-groups[{index}] references itself"),
                ));
            }
            if !members.iter().any(|prev| prev == name) {
                members.push(name.clone());
            }
        }
        for name in &group.include {
            if !node_names.contains(name.as_str()) && !group_names.contains(name) {
                return Err(ConfigError::new(
                    "UNKNOWN_GROUP_MEMBER",
                    format!(
                        "proxy-groups[{index}] include references an undeclared proxy or group"
                    ),
                ));
            }
            if !members.iter().any(|prev| prev == name) {
                members.push(name.clone());
            }
        }
        if let Some(filter) = &group.filter {
            for node in proxies {
                if filter.is_match(node.name()) && !members.iter().any(|prev| prev == node.name()) {
                    members.push(node.name().to_owned());
                }
            }
        }
        members.retain(|name| {
            !group.exclude.iter().any(|excluded| excluded == name)
                && !group
                    .exclude_filter
                    .as_ref()
                    .is_some_and(|filter| filter.is_match(name))
        });
        if members.is_empty() {
            return Err(ConfigError::new(
                "EMPTY_PROXY_GROUP",
                format!("proxy-groups[{index}] has no members after filtering"),
            ));
        }
        if members.len() > MAX_GROUP_MEMBERS {
            return Err(ConfigError::new(
                "INVALID_GROUP_OPTION",
                format!("proxy-groups[{index}] has more than {MAX_GROUP_MEMBERS} members after filtering"),
            ));
        }
        group.proxies = members;
    }
    // Cycle detection over the group reference graph with three-colour DFS.
    // 0 = unvisited, 1 = visiting, 2 = done.
    let mut colour: BTreeMap<&str, u8> = BTreeMap::new();
    fn visit<'a>(
        name: &'a str,
        by_name: &'a BTreeMap<&'a str, &'a ProxyGroup>,
        colour: &mut BTreeMap<&'a str, u8>,
    ) -> Result<(), ()> {
        match colour.get(name).copied().unwrap_or(0) {
            2 => return Ok(()),
            1 => return Err(()),
            _ => {}
        }
        colour.insert(name, 1);
        if let Some(group) = by_name.get(name) {
            for member in &group.proxies {
                if by_name.contains_key(member.as_str()) {
                    let member_key = *by_name
                        .get_key_value(member.as_str())
                        .map(|(k, _)| k)
                        .unwrap();
                    visit(member_key, by_name, colour)?;
                }
            }
        }
        colour.insert(name, 2);
        Ok(())
    }
    let by_name: BTreeMap<&str, &ProxyGroup> =
        groups.iter().map(|g| (g.name.as_str(), g)).collect();
    for group in groups.iter() {
        if visit(group.name.as_str(), &by_name, &mut colour).is_err() {
            return Err(ConfigError::new(
                "PROXY_GROUP_CYCLE",
                "proxy group references must form an acyclic graph",
            ));
        }
    }
    Ok(())
}

fn runtime_err(code: &str, message: &str) -> RouteError {
    RouteError::new(code, message)
}

fn find_group<'a>(groups: &'a [ProxyGroup], name: &str) -> Result<&'a ProxyGroup, RouteError> {
    groups.iter().find(|g| g.name == name).ok_or_else(|| {
        runtime_err(
            "UNKNOWN_PROXY_GROUP",
            "group is not declared in this profile",
        )
    })
}

fn find_node<'a>(proxies: &'a [ProxyNode], name: &str) -> Option<&'a ProxyNode> {
    proxies.iter().find(|node| node.name() == name)
}

fn validate_group_input(
    groups: &[ProxyGroup],
    proxies: &[ProxyNode],
    input: &GroupInput,
) -> Result<(), RouteError> {
    for (group_name, member) in &input.selections {
        let group = find_group(groups, group_name)?;
        if group.kind != GroupKind::Select {
            return Err(runtime_err(
                "INVALID_GROUP_SELECTION",
                "manual selections are only valid for select groups",
            ));
        }
        if !group.proxies.iter().any(|candidate| candidate == member) {
            return Err(runtime_err(
                "INVALID_GROUP_SELECTION",
                "selected member is not a direct member of the select group",
            ));
        }
    }
    for node_name in input.node_health.keys() {
        if find_node(proxies, node_name).is_none() {
            return Err(runtime_err(
                "INVALID_GROUP_INPUT",
                "node_health contains a name that is not a declared proxy node",
            ));
        }
    }
    Ok(())
}

fn collect_group_nodes(
    group: &ProxyGroup,
    groups: &[ProxyGroup],
    proxies: &[ProxyNode],
    out: &mut Vec<ProxyNode>,
    depth: usize,
    budget: usize,
) -> Result<(), RouteError> {
    if depth > budget {
        return Err(runtime_err(
            "PROXY_GROUP_CYCLE",
            "proxy group nesting exceeds the validated acyclic bound",
        ));
    }
    for member in &group.proxies {
        if let Some(node) = find_node(proxies, member) {
            if !out.iter().any(|prev| prev.name() == node.name()) {
                out.push(node.clone());
            }
        } else {
            let nested = find_group(groups, member)?;
            collect_group_nodes(nested, groups, proxies, out, depth + 1, budget)?;
        }
    }
    Ok(())
}

fn is_alive(input: &GroupInput, name: &str) -> Option<u32> {
    input
        .node_health
        .get(name)
        .filter(|health| health.alive)
        .map(|health| health.latency_ms)
}

/// Resolve the effective node sequence a member contributes inside an
/// automatic or relay group. Nested automatic groups contribute their own
/// health-based result; an empty result means no healthy member was available.
fn conditional_group_nodes(
    group: &ProxyGroup,
    groups: &[ProxyGroup],
    proxies: &[ProxyNode],
    input: &GroupInput,
    depth: usize,
    budget: usize,
) -> Result<Vec<ProxyNode>, RouteError> {
    if depth > budget {
        return Err(runtime_err(
            "PROXY_GROUP_CYCLE",
            "proxy group nesting exceeds the validated acyclic bound",
        ));
    }
    if group.kind.is_automatic() {
        return auto_group_nodes(group, groups, proxies, input, depth, budget);
    }
    let mut out = Vec::new();
    match group.kind {
        GroupKind::Select => {
            let chosen = input
                .selections
                .get(&group.name)
                .map(String::as_str)
                .unwrap_or(&group.proxies[0]);
            if let Some(node) = find_node(proxies, chosen) {
                out.push(node.clone());
            } else {
                let nested = find_group(groups, chosen)?;
                out.extend(conditional_group_nodes(
                    nested,
                    groups,
                    proxies,
                    input,
                    depth + 1,
                    budget,
                )?);
            }
        }
        GroupKind::Relay => {
            for member in &group.proxies {
                if let Some(node) = find_node(proxies, member) {
                    out.push(node.clone());
                } else {
                    let nested = find_group(groups, member)?;
                    out.extend(conditional_group_nodes(
                        nested,
                        groups,
                        proxies,
                        input,
                        depth + 1,
                        budget,
                    )?);
                }
            }
        }
        _ => unreachable!("automatic groups handled above"),
    }
    Ok(out)
}

fn auto_group_nodes(
    group: &ProxyGroup,
    groups: &[ProxyGroup],
    proxies: &[ProxyNode],
    input: &GroupInput,
    depth: usize,
    budget: usize,
) -> Result<Vec<ProxyNode>, RouteError> {
    let mut expanded = Vec::new();
    for member in &group.proxies {
        if let Some(node) = find_node(proxies, member) {
            expanded.push(node.clone());
        } else {
            let nested = find_group(groups, member)?;
            expanded.extend(conditional_group_nodes(
                nested,
                groups,
                proxies,
                input,
                depth + 1,
                budget,
            )?);
        }
    }
    let mut seen = std::collections::BTreeSet::new();
    expanded.retain(|node| {
        is_alive(input, node.name()).is_some() && seen.insert(node.name().to_owned())
    });
    match group.kind {
        GroupKind::UrlTest => {
            let mut best: Option<(u32, ProxyNode)> = None;
            for node in expanded {
                let latency = is_alive(input, node.name()).unwrap_or(u32::MAX);
                if best
                    .as_ref()
                    .is_none_or(|(best_latency, _)| latency < *best_latency)
                {
                    best = Some((latency, node));
                }
            }
            Ok(best.into_iter().map(|(_, node)| node).collect())
        }
        GroupKind::Fallback => Ok(expanded.into_iter().take(1).collect()),
        GroupKind::LoadBalance => Ok(expanded),
        _ => Ok(Vec::new()),
    }
}

fn ensure_executable(nodes: &[ProxyNode]) -> Result<(), RouteError> {
    if nodes.iter().any(|node| !node.is_executable()) {
        return Err(runtime_err(
            "UNSUPPORTED_OUTBOUND_TYPE",
            "selected proxy node type is configuration-only and not executable by yone-core",
        ));
    }
    Ok(())
}

impl FullProfile {
    /// Deterministically expand every leaf reachable from a group in member
    /// declaration order, independent of runtime health or selections.
    pub fn group_candidates(&self, group: &str) -> Result<GroupCandidates, RouteError> {
        let g = find_group(&self.groups, group)?;
        let mut nodes = Vec::new();
        collect_group_nodes(
            g,
            &self.groups,
            &self.proxies,
            &mut nodes,
            0,
            self.groups.len(),
        )?;
        Ok(GroupCandidates {
            group: g.name.clone(),
            kind: g.kind,
            nodes,
        })
    }

    /// Apply runtime health and select decisions to one group without I/O.
    pub fn plan_group(&self, group: &str, input: &GroupInput) -> Result<GroupPlan, RouteError> {
        validate_group_input(&self.groups, &self.proxies, input)?;
        let g = find_group(&self.groups, group)?;
        let nodes = if g.kind.is_automatic() {
            auto_group_nodes(g, &self.groups, &self.proxies, input, 0, self.groups.len())?
        } else {
            conditional_group_nodes(g, &self.groups, &self.proxies, input, 0, self.groups.len())?
        };
        if nodes.is_empty() {
            return Err(runtime_err(
                "NO_AVAILABLE_PROXY",
                "no alive proxy node is available for this group",
            ));
        }
        ensure_executable(&nodes)?;
        Ok(GroupPlan {
            group: g.name.clone(),
            kind: g.kind,
            nodes,
        })
    }
}
