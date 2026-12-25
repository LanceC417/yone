//! Fail-closed guard for full-v2 rule evaluation.
//!
//! Core three-valued rule evaluation skips conditions whose facts are absent.
//! A later MATCH rule must not turn that skipped rule into an invented DIRECT
//! decision. This module mirrors the public core AST evaluation and reports
//! which unavailable facts an actually reached rule needed before the terminal
//! decision. It performs no I/O and DNS is never resolved here.

use std::collections::BTreeSet;
use std::net::IpAddr;
use yone_core::{Config, IpNetwork, ProfileAction, RouteContext, RuleCondition};

struct Eval {
    truth: Option<bool>,
    missing: BTreeSet<&'static str>,
}

impl Eval {
    fn known(value: bool) -> Self {
        Self {
            truth: Some(value),
            missing: BTreeSet::new(),
        }
    }
    fn unknown(field: &'static str) -> Self {
        let mut missing = BTreeSet::new();
        missing.insert(field);
        Self {
            truth: None,
            missing,
        }
    }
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

fn wildcard_matches(pattern: &str, text: &str) -> bool {
    let p = pattern.as_bytes();
    let t = text.as_bytes();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star: Option<usize> = None;
    let mut star_ti = 0usize;
    while ti < t.len() {
        if pi < p.len() && (p[pi] == b'?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star = Some(pi);
            pi += 1;
            star_ti = ti;
        } else if let Some(si) = star {
            pi = si + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

fn eval_dest_ip(
    ctx: &RouteContext,
    literal_ip: Option<IpAddr>,
    no_resolve: bool,
    predicate: impl Fn(IpAddr) -> bool,
) -> Eval {
    if no_resolve {
        return Eval::known(literal_ip.is_some_and(predicate));
    }
    if let Some(ip) = literal_ip {
        return Eval::known(predicate(ip));
    }
    if !ctx.resolved_ips.is_empty() {
        return Eval::known(ctx.resolved_ips.iter().copied().any(predicate));
    }
    Eval::unknown("resolved_ips")
}

fn eval(condition: &RuleCondition, ctx: &RouteContext, host: &str, port: u16) -> Eval {
    let literal_ip = host.parse::<IpAddr>().ok();
    match condition {
        RuleCondition::Domain(domain) => Eval::known(host == domain),
        RuleCondition::DomainSuffix(suffix) => Eval::known(
            host == suffix
                || host
                    .strip_suffix(suffix.as_str())
                    .is_some_and(|prefix| prefix.ends_with('.')),
        ),
        RuleCondition::DomainKeyword(keyword) => Eval::known(host.contains(keyword.as_str())),
        RuleCondition::DomainWildcard(pattern) => Eval::known(wildcard_matches(pattern, host)),
        RuleCondition::DomainRegex(regex) => Eval::known(regex.is_match(host)),
        RuleCondition::IpCidr {
            network,
            no_resolve,
        } => eval_dest_ip(ctx, literal_ip, *no_resolve, |ip| cidr_matches(network, ip)),
        RuleCondition::IpCidr6 {
            network,
            no_resolve,
        } => eval_dest_ip(ctx, literal_ip, *no_resolve, |ip| cidr_matches(network, ip)),
        RuleCondition::IpSuffix {
            network,
            no_resolve,
        } => eval_dest_ip(ctx, literal_ip, *no_resolve, |ip| {
            suffix_matches(network, ip)
        }),
        RuleCondition::SrcIpCidr(network) => match ctx.source_ip {
            Some(ip) => Eval::known(cidr_matches(network, ip)),
            None => Eval::unknown("source_ip"),
        },
        RuleCondition::SrcIpCidr6(network) => match ctx.source_ip {
            Some(ip) => Eval::known(cidr_matches(network, ip)),
            None => Eval::unknown("source_ip"),
        },
        RuleCondition::SrcIpSuffix(network) => match ctx.source_ip {
            Some(ip) => Eval::known(suffix_matches(network, ip)),
            None => Eval::unknown("source_ip"),
        },
        RuleCondition::DstPort(set) => Eval::known(set.matches(port)),
        RuleCondition::SrcPort(set) => match ctx.source_port {
            Some(actual) => Eval::known(set.matches(actual)),
            None => Eval::unknown("source_port"),
        },
        RuleCondition::InPort(set) => match ctx.in_port {
            Some(actual) => Eval::known(set.matches(actual)),
            None => Eval::unknown("in_port"),
        },
        RuleCondition::InIpCidr(network) | RuleCondition::InIpCidr6(network) => match ctx.in_ip {
            Some(ip) => Eval::known(cidr_matches(network, ip)),
            None => Eval::unknown("in_ip"),
        },
        RuleCondition::Network(expected) => match ctx.network {
            Some(actual) => Eval::known(actual == *expected),
            None => Eval::unknown("network"),
        },
        RuleCondition::InType(expected) => match &ctx.inbound {
            Some(inbound) => Eval::known(inbound.split('/').any(|actual| {
                expected
                    .iter()
                    .any(|want| actual.eq_ignore_ascii_case(want))
            })),
            None => Eval::unknown("inbound"),
        },
        RuleCondition::InUser(expected) => match &ctx.username {
            Some(actual) => Eval::known(actual == expected),
            None => Eval::unknown("username"),
        },
        RuleCondition::HttpMethod(expected) => match ctx.http_method {
            Some(actual) => Eval::known(actual == *expected),
            None => Eval::unknown("http_method"),
        },
        RuleCondition::Uid(expected) => match ctx.uid {
            Some(actual) => Eval::known(actual == *expected),
            None => Eval::unknown("uid"),
        },
        RuleCondition::ProcessName(expected) => match &ctx.process_name {
            Some(actual) => Eval::known(actual == expected),
            None => Eval::unknown("process_name"),
        },
        RuleCondition::ProcessPath(expected) => match &ctx.process_path {
            Some(actual) => Eval::known(actual == expected),
            None => Eval::unknown("process_path"),
        },
        RuleCondition::And(children) => {
            let mut merged = BTreeSet::new();
            for child in children {
                let result = eval(child, ctx, host, port);
                match result.truth {
                    Some(false) => return Eval::known(false),
                    Some(true) => {}
                    None => merged.extend(result.missing),
                }
            }
            if merged.is_empty() {
                Eval::known(true)
            } else {
                Eval {
                    truth: None,
                    missing: merged,
                }
            }
        }
        RuleCondition::Or(children) => {
            let mut merged = BTreeSet::new();
            for child in children {
                let result = eval(child, ctx, host, port);
                match result.truth {
                    Some(true) => return Eval::known(true),
                    Some(false) => {}
                    None => merged.extend(result.missing),
                }
            }
            if merged.is_empty() {
                Eval::known(false)
            } else {
                Eval {
                    truth: None,
                    missing: merged,
                }
            }
        }
        RuleCondition::Not(child) => {
            let mut result = eval(child, ctx, host, port);
            result.truth = result.truth.map(|value| !value);
            result
        }
        RuleCondition::Match => Eval::known(true),
    }
}

/// Reject a route when a rule that core would skip needs a fact the runtime
/// does not possess. A definitely false AND child or definitely true OR child
/// still short-circuits exactly as core does, so unrelated unknowns in such
/// branches are not over-rejected. Returns Ok once the terminal rule is
/// proven to depend only on supplied facts (or when core itself will report
/// that no rule matched).
/// First rule reached while mirroring core evaluation that core would skip
/// because it needs facts this runtime does not possess. Returns its one-based
/// index and the stable field names. A terminal True rule before it wins.
pub(crate) fn first_context_gap(
    config: &Config,
    ctx: &RouteContext,
    normalized_host: &str,
) -> Option<(usize, Vec<&'static str>)> {
    let profile = config.profile()?;
    for rule in profile.profile_rules() {
        let result = eval(rule.condition(), ctx, normalized_host, ctx.port);
        match result.truth {
            Some(true) => {
                if rule.action() == ProfileAction::Pass {
                    continue;
                }
                return None;
            }
            Some(false) => continue,
            None => {
                return Some((rule.index(), result.missing.into_iter().collect()));
            }
        }
    }
    None
}

pub(crate) fn ensure_context_resolved(
    config: &Config,
    ctx: &RouteContext,
    normalized_host: &str,
) -> Result<(), yone_core::RouteError> {
    match first_context_gap(config, ctx, normalized_host) {
        Some((index, fields)) => Err(yone_core::RouteError {
            code: "ROUTE_CONTEXT_UNAVAILABLE".to_owned(),
            message: format!(
                "rule {} depends on unavailable route context: {}",
                index,
                fields.join(", ")
            ),
        }),
        None => Ok(()),
    }
}
