//! Offline import-preview candidate (ADR-0031, Proposed).
//!
//! This is an experimental, pure, read-only projection of bounded local
//! bytes. It performs no I/O and returns no live handle. It is intentionally
//! separate from accepted runtime configuration and from FFI capabilities.

use crate::{Action, Config, ConfigError, RuleView, MAX_CONFIG_BYTES};
use serde::Serialize;
use std::collections::HashMap;

/// Draft schema identifier; not a stable wire contract until ADR-0031 is accepted.
pub const IMPORT_PREVIEW_SCHEMA: &str = "yone.import-preview.draft-v1";

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ImportPreviewReport {
    pub schema: String,
    pub offline_only: bool,
    pub live_applicability_checked: bool,
    pub diff_status: PreviewDiffStatus,
    pub candidate: PreviewCandidate,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub baseline: Option<PreviewBaseline>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub diff: Option<PreviewDiff>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PreviewDiffStatus {
    NotRequested,
    Available,
    CandidateInvalid,
    BaselineInvalid,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum PreviewCandidate {
    Valid {
        raw_bytes: usize,
        routing: PreviewRouting,
        named_outbounds: Vec<PreviewNamedOutbound>,
        select_groups: Vec<PreviewSelectGroup>,
    },
    Invalid {
        raw_bytes: usize,
        error_code: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        rule_index: Option<usize>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum PreviewBaseline {
    Valid {
        raw_bytes: usize,
    },
    Invalid {
        raw_bytes: usize,
        error_code: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        rule_index: Option<usize>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PreviewRouting {
    pub mode: String,
    pub rule_count: usize,
    pub action_counts: PreviewActionCounts,
    pub rules: Vec<RuleView>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PreviewActionCounts {
    pub direct: usize,
    pub reject: usize,
    pub unsupported_target: usize,
    pub named_proxy: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PreviewNamedOutbound {
    pub name: String,
    pub protocol: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PreviewSelectGroup {
    pub name: String,
    pub candidates: Vec<String>,
    pub selected: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PreviewStringChange {
    pub before: String,
    pub after: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PreviewRuleModification {
    pub before: RuleView,
    pub after: RuleView,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PreviewRuleDiff {
    pub changed: bool,
    pub reordered: bool,
    pub added: Vec<RuleView>,
    pub removed: Vec<RuleView>,
    pub modified: Vec<PreviewRuleModification>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PreviewNamedChange {
    pub name: String,
    pub before_protocol: String,
    pub after_protocol: String,
    pub endpoint_changed: bool,
    pub credentials_changed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PreviewNamedDiff {
    pub added: Vec<PreviewNamedOutbound>,
    pub removed: Vec<PreviewNamedOutbound>,
    pub modified: Vec<PreviewNamedChange>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PreviewSelectGroupChange {
    pub before: PreviewSelectGroup,
    pub after: PreviewSelectGroup,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PreviewSelectDiff {
    pub added: Vec<PreviewSelectGroup>,
    pub removed: Vec<PreviewSelectGroup>,
    pub modified: Vec<PreviewSelectGroupChange>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PreviewDiff {
    pub changed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mode_changed: Option<PreviewStringChange>,
    pub rules: PreviewRuleDiff,
    pub named_outbounds: PreviewNamedDiff,
    pub select_groups: PreviewSelectDiff,
}

fn protocol_name(protocol: crate::OutboundProtocol) -> String {
    match protocol {
        crate::OutboundProtocol::HttpConnect => "http".into(),
        crate::OutboundProtocol::Socks5 => "socks5".into(),
    }
}

fn named_projection(config: &Config) -> Vec<PreviewNamedOutbound> {
    config
        .named_outbounds
        .iter()
        .map(|node| PreviewNamedOutbound {
            name: node.name().to_owned(),
            protocol: protocol_name(node.protocol()),
        })
        .collect()
}

fn select_projection(config: &Config) -> Vec<PreviewSelectGroup> {
    config
        .select_groups
        .iter()
        .map(|group| PreviewSelectGroup {
            name: group.name.clone(),
            candidates: group.candidates.clone(),
            selected: group.selected.clone(),
        })
        .collect()
}

fn routing_projection(config: &Config) -> PreviewRouting {
    let rules: Vec<RuleView> = config.rules().iter().map(|rule| rule.view()).collect();
    let mut counts = PreviewActionCounts {
        direct: 0,
        reject: 0,
        unsupported_target: 0,
        named_proxy: 0,
    };
    for rule in &rules {
        match rule.action {
            Action::Direct => counts.direct += 1,
            Action::Reject => counts.reject += 1,
            Action::UnsupportedTarget => counts.unsupported_target += 1,
            Action::NamedProxy => counts.named_proxy += 1,
        }
    }
    PreviewRouting {
        mode: config.mode().as_str().into(),
        rule_count: rules.len(),
        action_counts: counts,
        rules,
    }
}

fn validate(bytes: &[u8]) -> Result<Config, (String, Option<usize>)> {
    if bytes.len() > MAX_CONFIG_BYTES {
        return Err(("CONFIG_TOO_LARGE".into(), None));
    }
    let text = std::str::from_utf8(bytes).map_err(|_| ("CONFIG_UTF8_INVALID".to_owned(), None))?;
    crate::parse_config(text).map_err(
        |ConfigError {
             code, rule_index, ..
         }| {
            // Only the stable code and optional rule index are retained. The
            // parser's human message is deliberately not projected.
            (code, rule_index)
        },
    )
}

#[derive(Clone, PartialEq, Eq, Hash)]
struct RuleKey {
    kind: String,
    value: Option<String>,
    target: String,
    action: u8,
    no_resolve: bool,
}

impl RuleKey {
    fn of(rule: &RuleView) -> Self {
        let action = match rule.action {
            Action::Direct => 0,
            Action::Reject => 1,
            Action::UnsupportedTarget => 2,
            Action::NamedProxy => 3,
        };
        Self {
            kind: rule.kind.clone(),
            value: rule.value.clone(),
            target: rule.target.clone(),
            action,
            no_resolve: rule.no_resolve,
        }
    }
}

fn counts(keys: &[RuleKey]) -> HashMap<RuleKey, usize> {
    let mut counts = HashMap::new();
    for key in keys {
        *counts.entry(key.clone()).or_insert(0) += 1;
    }
    counts
}

fn diff_rules(before: &[RuleView], after: &[RuleView]) -> PreviewRuleDiff {
    let before_keys: Vec<RuleKey> = before.iter().map(RuleKey::of).collect();
    let after_keys: Vec<RuleKey> = after.iter().map(RuleKey::of).collect();
    let before_counts = counts(&before_keys);
    let after_counts = counts(&after_keys);
    let mut seen_after: HashMap<RuleKey, usize> = HashMap::new();
    let mut added = Vec::new();
    for (rule, key) in after.iter().zip(&after_keys) {
        let seen = seen_after.entry(key.clone()).or_insert(0);
        *seen += 1;
        if *seen > before_counts.get(key).copied().unwrap_or(0) {
            added.push(rule.clone());
        }
    }
    let mut seen_before: HashMap<RuleKey, usize> = HashMap::new();
    let mut removed = Vec::new();
    for (rule, key) in before.iter().zip(&before_keys) {
        let seen = seen_before.entry(key.clone()).or_insert(0);
        *seen += 1;
        if *seen > after_counts.get(key).copied().unwrap_or(0) {
            removed.push(rule.clone());
        }
    }
    let mut kept_before: HashMap<RuleKey, usize> = HashMap::new();
    let mut common_before = Vec::new();
    for (rule, key) in before.iter().zip(&before_keys) {
        let seen = kept_before.entry(key.clone()).or_insert(0);
        if *seen < after_counts.get(key).copied().unwrap_or(0) {
            *seen += 1;
            common_before.push((rule, key));
        }
    }
    let mut kept_after: HashMap<RuleKey, usize> = HashMap::new();
    let mut common_after = Vec::new();
    for (rule, key) in after.iter().zip(&after_keys) {
        let seen = kept_after.entry(key.clone()).or_insert(0);
        if *seen < before_counts.get(key).copied().unwrap_or(0) {
            *seen += 1;
            common_after.push((rule, key));
        }
    }
    let reordered = common_before.len() == common_after.len()
        && common_before
            .iter()
            .zip(&common_after)
            .any(|((_, left), (_, right))| left != right);
    let mut modified = Vec::new();
    if !reordered && !added.is_empty() && added.len() == removed.len() {
        modified = removed
            .drain(..)
            .zip(added.drain(..))
            .map(|(old, new)| PreviewRuleModification {
                before: old,
                after: new,
            })
            .collect();
    }
    let changed = reordered || !added.is_empty() || !removed.is_empty() || !modified.is_empty();
    PreviewRuleDiff {
        changed,
        reordered,
        added,
        removed,
        modified,
    }
}

fn diff_named(before: &Config, after: &Config) -> PreviewNamedDiff {
    let mut added = Vec::new();
    let mut removed = Vec::new();
    let mut modified = Vec::new();
    for node in named_projection(before) {
        match after
            .named_outbounds
            .iter()
            .find(|other| other.name() == node.name)
        {
            None => removed.push(node),
            Some(next) => {
                let old = before
                    .named_outbounds
                    .iter()
                    .find(|other| other.name() == node.name)
                    .expect("projected node exists in baseline");
                let endpoint_changed = old.host() != next.host() || old.port() != next.port();
                let credentials_changed = old.credentials() != next.credentials();
                let next_protocol = protocol_name(next.protocol());
                if node.protocol != next_protocol || endpoint_changed || credentials_changed {
                    modified.push(PreviewNamedChange {
                        name: node.name,
                        before_protocol: node.protocol,
                        after_protocol: next_protocol,
                        endpoint_changed,
                        credentials_changed,
                    });
                }
            }
        }
    }
    for node in named_projection(after) {
        if !before
            .named_outbounds
            .iter()
            .any(|other| other.name() == node.name)
        {
            added.push(node);
        }
    }
    PreviewNamedDiff {
        added,
        removed,
        modified,
    }
}

fn diff_select(before: &Config, after: &Config) -> PreviewSelectDiff {
    let mut added = Vec::new();
    let mut removed = Vec::new();
    let mut modified = Vec::new();
    for group in select_projection(before) {
        match select_projection(after)
            .into_iter()
            .find(|other| other.name == group.name)
        {
            None => removed.push(group),
            Some(next) if next != group => modified.push(PreviewSelectGroupChange {
                before: group,
                after: next,
            }),
            Some(_) => {}
        }
    }
    for group in select_projection(after) {
        if !select_projection(before)
            .iter()
            .any(|other| other.name == group.name)
        {
            added.push(group);
        }
    }
    PreviewSelectDiff {
        added,
        removed,
        modified,
    }
}

/// Inspect one bounded candidate byte slice and optional explicit baseline.
/// Pure and side-effect free: no filesystem, network, engine, task or parser
/// message text. Credentials are compared only to emit coarse change flags.
pub fn preview_config_bytes(candidate: &[u8], baseline: Option<&[u8]>) -> ImportPreviewReport {
    let base_report = |diff_status, candidate, baseline, diff| ImportPreviewReport {
        schema: IMPORT_PREVIEW_SCHEMA.into(),
        offline_only: true,
        live_applicability_checked: false,
        diff_status,
        candidate,
        baseline,
        diff,
    };
    let parsed = match validate(candidate) {
        Ok(config) => config,
        Err((code, rule_index)) => {
            return base_report(
                PreviewDiffStatus::CandidateInvalid,
                PreviewCandidate::Invalid {
                    raw_bytes: candidate.len(),
                    error_code: code,
                    rule_index,
                },
                None,
                None,
            );
        }
    };
    let candidate_projection = PreviewCandidate::Valid {
        raw_bytes: candidate.len(),
        routing: routing_projection(&parsed),
        named_outbounds: named_projection(&parsed),
        select_groups: select_projection(&parsed),
    };
    let Some(baseline_bytes) = baseline else {
        return base_report(
            PreviewDiffStatus::NotRequested,
            candidate_projection,
            None,
            None,
        );
    };
    let before = match validate(baseline_bytes) {
        Ok(config) => config,
        Err((code, rule_index)) => {
            return base_report(
                PreviewDiffStatus::BaselineInvalid,
                candidate_projection,
                Some(PreviewBaseline::Invalid {
                    raw_bytes: baseline_bytes.len(),
                    error_code: code,
                    rule_index,
                }),
                None,
            );
        }
    };
    let before_rules: Vec<RuleView> = before.rules().iter().map(|r| r.view()).collect();
    let after_rules: Vec<RuleView> = parsed.rules().iter().map(|r| r.view()).collect();
    let mode_before = before.mode().as_str();
    let mode_after = parsed.mode().as_str();
    let mode_changed = (mode_before != mode_after).then(|| PreviewStringChange {
        before: mode_before.into(),
        after: mode_after.into(),
    });
    let rules = diff_rules(&before_rules, &after_rules);
    let named_outbounds = diff_named(&before, &parsed);
    let select_groups = diff_select(&before, &parsed);
    let changed = mode_changed.is_some()
        || rules.changed
        || !named_outbounds.added.is_empty()
        || !named_outbounds.removed.is_empty()
        || !named_outbounds.modified.is_empty()
        || !select_groups.added.is_empty()
        || !select_groups.removed.is_empty()
        || !select_groups.modified.is_empty();
    base_report(
        PreviewDiffStatus::Available,
        candidate_projection,
        Some(PreviewBaseline::Valid {
            raw_bytes: baseline_bytes.len(),
        }),
        Some(PreviewDiff {
            changed,
            mode_changed,
            rules,
            named_outbounds,
            select_groups,
        }),
    )
}
