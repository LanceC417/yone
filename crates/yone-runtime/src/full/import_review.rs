//! Offline compatibility review and redacted configuration diffs for imports.
//!
//! This module is pure: it accepts already-fetched bytes, parses and validates
//! them with the same importer, full-v2 parser, DNS builder and runtime node
//! preflight used by the application path, and never performs network I/O,
//! touches the filesystem or mutates a running engine. Reports contain only
//! fixed codes, counters and names; credentials and raw configuration text
//! are never serialized.

use std::collections::BTreeSet;

use serde::Serialize;
use yone_core::{
    parse_config, Action, Config, Mode, Network, ProfileAction, ProtocolProfile, ProxyNode,
    RuleCondition,
};
use yone_import::{
    classify_payload, import_subscription_with_options, semantic_document_facts, DocumentFacts,
    ImportOptions, ImportReport, ImportedNode, PayloadClass,
};
use yone_transport::TrustAnchors;

use super::dns::build_dns_runtime;
use super::import_apply::{
    build_candidate_yaml, protocol_matches, run_protocol_supported, ImportCollisionPolicy,
};
use super::preflight_named;
use crate::RuntimeError;

/// Version of the machine-readable compatibility matrix schema.
pub const COMPATIBILITY_MATRIX_SCHEMA: &str = "yone.compatibility-matrix.v1";
/// Version of the redacted import review schema.
pub const IMPORT_REVIEW_SCHEMA: &str = "yone.import-review.v1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ReviewDisposition {
    ParseableOnly,
    Executable,
    ExecutableInCurrentMode,
    RequiresHost,
    Rejected,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ReviewFinding {
    pub code: &'static str,
    pub class: ReviewDisposition,
    pub field: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub index: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub protocol: Option<&'static str>,
    pub message: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ReviewNode {
    pub index: usize,
    pub source_index: usize,
    pub name: String,
    pub name_redacted: bool,
    pub protocol: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub transport: Option<&'static str>,
    pub tls: bool,
    pub executable: bool,
    pub runtime_preflight: bool,
    pub disposition: ReviewDisposition,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code: Option<&'static str>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ReviewFeature {
    pub feature: &'static str,
    pub present: bool,
    pub class: ReviewDisposition,
    pub code: &'static str,
    pub field: &'static str,
    pub detail: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ReviewDiff {
    pub changed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub baseline_profile: Option<&'static str>,
    pub nodes_added: Vec<String>,
    pub nodes_replaced: Vec<String>,
    pub nodes_removed: Vec<String>,
    pub nodes_unchanged: usize,
    pub groups_added: Vec<String>,
    pub groups_removed: Vec<String>,
    pub rules_changed: bool,
    pub rules_before: usize,
    pub rules_after: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub default_action_before: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub default_action_after: Option<&'static str>,
    pub generation_effect: &'static str,
    pub change_categories: Vec<&'static str>,
    pub comparison_scope: &'static str,
    pub unknown_scope: Vec<&'static str>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize)]
pub struct ReviewCounts {
    pub nodes: usize,
    pub executable_nodes: usize,
    pub parseable_only_nodes: usize,
    pub rejected_nodes: usize,
    pub rejected_items: usize,
    pub rules: usize,
    pub groups: usize,
    pub findings: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ReviewReport {
    pub schema: &'static str,
    pub offline_only: bool,
    pub applied: bool,
    pub live_applicability_checked: bool,
    pub source_kind: &'static str,
    pub detected_format: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub profile: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub format: Option<&'static str>,
    pub base64_layers: u8,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub inner_format: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub item_policy: Option<&'static str>,
    pub raw_bytes: usize,
    pub parseable: bool,
    pub executable: bool,
    pub executable_in_current_mode: bool,
    pub requires_host: bool,
    pub rejected: bool,
    pub partial: bool,
    pub applicable_for_apply: bool,
    pub would_apply: bool,
    pub disposition: ReviewDisposition,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub default_action: Option<&'static str>,
    pub counts: ReviewCounts,
    pub nodes: Vec<ReviewNode>,
    pub features: Vec<ReviewFeature>,
    pub findings: Vec<ReviewFinding>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub diff: Option<ReviewDiff>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CompatibilityMatrix {
    pub schema: &'static str,
    pub evaluation: &'static str,
    pub protocols: Vec<MatrixProtocol>,
    pub config_features: Vec<MatrixFeature>,
    pub limits: Vec<MatrixLimit>,
    pub unchanged: Vec<&'static str>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MatrixLimit {
    pub item: &'static str,
    pub value: usize,
    pub unit: &'static str,
    pub note: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MatrixProtocol {
    pub protocol: &'static str,
    pub parse: &'static str,
    pub runtime_transports: &'static [&'static str],
    pub supported_variants: &'static [&'static str],
    pub unsupported_variants: &'static [&'static str],
    pub note: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MatrixFeature {
    pub feature: &'static str,
    pub field: &'static str,
    pub class: &'static str,
    pub code: &'static str,
    pub detail: &'static str,
}

impl ReviewNode {
    fn skipped(index: usize, source_index: usize, node: &ImportedNode, code: &'static str) -> Self {
        let (name, name_redacted) = safe_display_name(&node.name, "node", source_index);
        Self {
            index,
            source_index,
            name,
            name_redacted,
            protocol: node.protocol_name(),
            transport: None,
            tls: false,
            executable: false,
            runtime_preflight: false,
            disposition: ReviewDisposition::Rejected,
            code: Some(code),
        }
    }
}

impl ReviewReport {
    fn new(source_kind: &'static str, detected_format: &'static str, raw_bytes: usize) -> Self {
        Self {
            schema: IMPORT_REVIEW_SCHEMA,
            offline_only: true,
            applied: false,
            live_applicability_checked: false,
            source_kind,
            detected_format,
            profile: None,
            format: None,
            base64_layers: 0,
            inner_format: None,
            item_policy: None,
            raw_bytes,
            parseable: false,
            executable: false,
            executable_in_current_mode: false,
            requires_host: false,
            rejected: false,
            partial: false,
            applicable_for_apply: false,
            would_apply: false,
            disposition: ReviewDisposition::Rejected,
            default_action: None,
            counts: ReviewCounts::default(),
            nodes: Vec::new(),
            features: Vec::new(),
            findings: Vec::new(),
            diff: None,
        }
    }

    fn finish(mut self) -> Self {
        let mut executable_nodes = 0usize;
        let mut parseable_only_nodes = 0usize;
        let mut rejected_nodes = 0usize;
        for node in &self.nodes {
            match node.disposition {
                ReviewDisposition::Executable => executable_nodes += 1,
                ReviewDisposition::Rejected => rejected_nodes += 1,
                _ => parseable_only_nodes += 1,
            }
        }
        self.counts.nodes = self.nodes.len();
        self.counts.executable_nodes = executable_nodes;
        self.counts.parseable_only_nodes = parseable_only_nodes;
        self.counts.rejected_nodes = rejected_nodes;
        self.counts.findings = self.findings.len();
        if self.parseable {
            let nodes_ok = self
                .nodes
                .iter()
                .all(|n| n.disposition == ReviewDisposition::Executable);
            self.executable = nodes_ok && !self.requires_host && !self.rejected;
            self.executable_in_current_mode = self.executable
                || (self.source_kind == "config"
                    && self.profile == Some("legacy")
                    && !self.rejected
                    && !self.requires_host
                    && self.executable_in_current_mode);
        }
        if self.findings.iter().any(|finding| {
            finding.code == "RULE_TARGET_NOT_EXECUTABLE" || finding.code == "RULE_TARGET_UNRESOLVED"
        }) {
            self.executable = false;
            self.executable_in_current_mode = false;
        }
        self.disposition = if self.rejected {
            ReviewDisposition::Rejected
        } else if self.requires_host {
            ReviewDisposition::RequiresHost
        } else if self.executable {
            ReviewDisposition::Executable
        } else if self.executable_in_current_mode {
            ReviewDisposition::ExecutableInCurrentMode
        } else {
            ReviewDisposition::ParseableOnly
        };
        self
    }

    fn add(
        &mut self,
        code: &'static str,
        class: ReviewDisposition,
        field: &'static str,
        message: &'static str,
    ) {
        self.findings.push(ReviewFinding {
            code,
            class,
            field: field.to_owned(),
            index: None,
            protocol: None,
            message,
        });
    }
}

#[derive(Debug, Default)]
struct RawFacts {
    keys: std::collections::BTreeMap<String, String>,
    sections: BTreeSet<String>,
    semantic: Option<DocumentFacts>,
}

impl RawFacts {
    fn scan(source: &str) -> Self {
        let mut facts = RawFacts::default();
        let mut current: Option<String> = None;
        for raw_line in source.lines() {
            let line = raw_line.trim_end();
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let indented = line.starts_with(' ') || line.starts_with('\t');
            if indented {
                if let Some(key) = &current {
                    if !trimmed.starts_with('#') {
                        facts.sections.insert(key.clone());
                    }
                }
                continue;
            }
            if trimmed.starts_with('-') {
                continue;
            }
            if let Some((key, value)) = line.split_once(':') {
                let key = key
                    .trim()
                    .trim_matches(|c| c == '"' || c == '\'')
                    .to_ascii_lowercase();
                if !key.is_empty() {
                    let value = value
                        .trim()
                        .trim_matches(|c| c == '"' || c == '\'')
                        .to_owned();
                    facts.keys.insert(key.clone(), value);
                    current = Some(key);
                }
            }
        }
        facts.semantic = semantic_document_facts(source);
        facts
    }
    fn has(&self, key: &str) -> bool {
        if let Some(semantic) = &self.semantic {
            return semantic.keys.contains(&key.to_ascii_lowercase());
        }
        self.keys.contains_key(key)
    }
    fn present_nonempty(&self, key: &str) -> bool {
        if let Some(semantic) = &self.semantic {
            return semantic.nonempty_keys.contains(&key.to_ascii_lowercase());
        }
        let Some(value) = self.keys.get(key) else {
            return false;
        };
        let v = value.trim().to_ascii_lowercase();
        if !v.is_empty() && !matches!(v.as_str(), "null" | "~" | "[]" | "{}") {
            return true;
        }
        self.sections.contains(key)
    }
    fn raw_bool(&self, key: &str) -> bool {
        if key == "allow-lan" {
            if let Some(semantic) = &self.semantic {
                return semantic.allow_lan_enabled;
            }
        }
        self.keys.get(key).map(|v| truthy(v)).unwrap_or(false)
    }
    fn tun_enabled(&self, source: &str) -> bool {
        if let Some(semantic) = &self.semantic {
            return semantic.tun_enabled;
        }
        if let Some(value) = self.keys.get("tun") {
            if !value.trim().is_empty() {
                return truthy(value);
            }
        }
        let mut in_tun = false;
        let mut tun_indent = 0usize;
        for raw_line in source.lines() {
            let line = raw_line.trim_end();
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let indent = line.len() - line.trim_start().len();
            if indent == 0 {
                in_tun = trimmed.starts_with("tun:");
                tun_indent = 0;
                continue;
            }
            if in_tun && indent > tun_indent {
                if let Some((key, value)) = trimmed.split_once(':') {
                    if key.trim().eq_ignore_ascii_case("enable") {
                        return truthy(value);
                    }
                }
            }
        }
        false
    }
}

fn truthy(value: &str) -> bool {
    let token = value
        .trim()
        .trim_matches(|c| c == '"' || c == '\'')
        .split_whitespace()
        .next()
        .unwrap_or("")
        .trim_end_matches('#')
        .to_ascii_lowercase();
    matches!(token.as_str(), "true" | "yes" | "on" | "1")
}

fn protocol_transport(protocol: &ProtocolProfile) -> (Option<&'static str>, bool) {
    let tls = protocol.tls().map(|t| t.enabled).unwrap_or(false);
    let transport = match protocol {
        ProtocolProfile::Http(_) | ProtocolProfile::Socks5(_) | ProtocolProfile::Ss(_) => {
            Some("tcp")
        }
        ProtocolProfile::Vmess(o) => Some(o.transport.as_str()),
        ProtocolProfile::Vless(o) => Some(o.transport.as_str()),
        ProtocolProfile::Trojan(o) => Some(o.transport.as_str()),
        ProtocolProfile::Wireguard(_) => Some("udp"),
        ProtocolProfile::Hysteria2(_) | ProtocolProfile::Tuic(_) | ProtocolProfile::Anytls(_) => {
            None
        }
    };
    (transport, tls)
}

fn uri_credentials_in_plain(name: &[u8]) -> bool {
    let bytes = name;
    let mut index = 0usize;
    while index + 3 <= bytes.len() {
        if &bytes[index..index + 3] == b"://" {
            // A label can sit directly before the URI (`01-http://...` or a
            // digit-led prefix), so the bytes before `://` are not required
            // to form an RFC scheme. A credential-shaped authority is enough
            // to choose the conservative ordinal marker.
            // Different decode passes can expose the authority terminators in
            // a different order (for example `%20` becoming a space before
            // `%2F` becomes a slash). Do not depend on one pass exposing every
            // separator at once: a credential-shaped `@` anywhere after `://`
            // in the bounded view is enough to choose the ordinal marker.
            if bytes[index + 3..].contains(&b'@') {
                return true;
            }
        }
        index += 1;
    }
    false
}

fn percent_decode_once(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0usize;
    while index < bytes.len() {
        if bytes[index] == b'%' && index + 2 < bytes.len() {
            let high = (bytes[index + 1] as char).to_digit(16);
            let low = (bytes[index + 2] as char).to_digit(16);
            if let (Some(high), Some(low)) = (high, low) {
                out.push(((high << 4) | low) as u8);
                index += 3;
                continue;
            }
        }
        out.push(bytes[index]);
        index += 1;
    }
    out
}

pub(crate) fn exposes_uri_credentials(name: &str) -> bool {
    // Names can be percent-encoded share labels whose credential-bearing URI
    // sits at any offset and mixes encoded and literal syntax. Inspect the
    // original and bounded decoded views; if a credential-shaped URI appears,
    // the caller replaces the whole display name with an ordinal marker.
    let mut current = name.as_bytes().to_vec();
    for depth in 0..=8 {
        if uri_credentials_in_plain(&current) {
            return true;
        }
        let next = percent_decode_once(&current);
        // No further escape can be decoded: this is a complete inspection of
        // every representation reachable from the label.
        if next == current {
            return false;
        }
        // The decoding budget is exhausted while escapes remain. The name is
        // undecidable within the bound, so treat it as unsafe to display.
        if depth == 8 {
            return true;
        }
        current = next;
    }
    true
}

fn safe_display_name(raw: &str, kind: &str, ordinal: usize) -> (String, bool) {
    if exposes_uri_credentials(raw) {
        (format!("[redacted {kind} {ordinal}]"), true)
    } else {
        (raw.to_owned(), false)
    }
}

fn review_parsed_proxy(
    index: usize,
    source_index: usize,
    proxy: &ProxyNode,
    trust: &TrustAnchors,
    report: &mut ReviewReport,
) -> ReviewNode {
    let protocol = proxy.protocol();
    let (transport, tls) = protocol_transport(protocol);
    let field = format!("proxies[{source_index}]");
    let (name, name_redacted) = safe_display_name(proxy.name(), "node", source_index);
    if !proxy.is_executable() || !run_protocol_supported_kind(proxy.kind()) {
        report.findings.push(ReviewFinding {
            code: "PROTOCOL_NOT_EXECUTABLE",
            class: ReviewDisposition::ParseableOnly,
            field: field.clone(),
            index: Some(source_index),
            protocol: Some(proxy.kind()),
            message: "the configuration parses this node, but the current runtime cannot execute its protocol",
        });
        return ReviewNode {
            index,
            source_index,
            name,
            name_redacted,
            protocol: proxy.kind(),
            transport,
            tls,
            executable: false,
            runtime_preflight: false,
            disposition: ReviewDisposition::ParseableOnly,
            code: Some("PROTOCOL_NOT_EXECUTABLE"),
        };
    }
    match preflight_named(proxy, trust) {
        Ok(()) => ReviewNode {
            index,
            source_index,
            name,
            name_redacted,
            protocol: proxy.kind(),
            transport,
            tls,
            executable: true,
            runtime_preflight: true,
            disposition: ReviewDisposition::Executable,
            code: None,
        },
        Err(error) if error.unsupported() => {
            let code = error.code();
            report.findings.push(ReviewFinding {
                code: "NODE_OPTION_UNSUPPORTED",
                class: ReviewDisposition::ParseableOnly,
                field: field.clone(),
                index: Some(source_index),
                protocol: Some(proxy.kind()),
                message: "the node parses, but a protocol option combination is not executable by this runtime",
            });
            ReviewNode {
                index,
                source_index,
                name,
                name_redacted,
                protocol: proxy.kind(),
                transport,
                tls,
                executable: false,
                runtime_preflight: false,
                disposition: ReviewDisposition::ParseableOnly,
                code: Some(code),
            }
        }
        Err(error) => {
            let code = error.code();
            report.findings.push(ReviewFinding {
                code: "NODE_RUNTIME_PREFLIGHT_REJECTED",
                class: ReviewDisposition::Rejected,
                field: field.clone(),
                index: Some(source_index),
                protocol: Some(proxy.kind()),
                message: "runtime preflight rejected this node configuration",
            });
            ReviewNode {
                index,
                source_index,
                name,
                name_redacted,
                protocol: proxy.kind(),
                transport,
                tls,
                executable: false,
                runtime_preflight: false,
                disposition: ReviewDisposition::Rejected,
                code: Some(code),
            }
        }
    }
}

fn run_protocol_supported_kind(kind: &str) -> bool {
    matches!(kind, "http" | "socks5" | "ss" | "vless" | "trojan")
}

fn feature(
    feature: &'static str,
    present: bool,
    class: ReviewDisposition,
    code: &'static str,
    field: &'static str,
    detail: &'static str,
) -> ReviewFeature {
    ReviewFeature {
        feature,
        present,
        class,
        code,
        field,
        detail,
    }
}

fn feature_disposition(features: &[ReviewFeature], report: &mut ReviewReport) {
    for item in features {
        if item.class == ReviewDisposition::RequiresHost {
            report.requires_host = true;
        }
        if item.class == ReviewDisposition::Rejected {
            report.rejected = true;
        }
        if item.class != ReviewDisposition::Executable {
            report.findings.push(ReviewFinding {
                code: item.code,
                class: item.class,
                field: item.field.to_owned(),
                index: None,
                protocol: None,
                message: item.detail,
            });
        }
    }
}

fn collect_host_fields(condition: &RuleCondition, fields: &mut BTreeSet<&'static str>) {
    match condition {
        RuleCondition::IpCidr { no_resolve, .. }
        | RuleCondition::IpCidr6 { no_resolve, .. }
        | RuleCondition::IpSuffix { no_resolve, .. }
            if !*no_resolve =>
        {
            fields.insert("resolved_ips");
        }
        RuleCondition::SrcIpCidr(_)
        | RuleCondition::SrcIpCidr6(_)
        | RuleCondition::SrcIpSuffix(_) => {
            fields.insert("source_ip");
        }
        RuleCondition::SrcPort(_) => {
            fields.insert("source_port");
        }
        RuleCondition::InPort(_) => {
            fields.insert("in_port");
        }
        RuleCondition::InIpCidr(_) | RuleCondition::InIpCidr6(_) => {
            fields.insert("in_ip");
        }
        RuleCondition::InUser(_) => {
            fields.insert("username");
        }
        RuleCondition::HttpMethod(_) => {
            fields.insert("http_method");
        }
        RuleCondition::Uid(_) => {
            fields.insert("uid");
        }
        RuleCondition::ProcessName(_) => {
            fields.insert("process_name");
        }
        RuleCondition::ProcessPath(_) => {
            fields.insert("process_path");
        }
        RuleCondition::And(items) | RuleCondition::Or(items) => {
            for item in items {
                collect_host_fields(item, fields);
            }
        }
        RuleCondition::Not(inner) => collect_host_fields(inner, fields),
        _ => {}
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum ResidualCondition {
    False,
    True,
    /// Opaque identifier assigned inside one rule's bounded atom table.
    Atom(usize),
    Not(Box<ResidualCondition>),
    And(Vec<ResidualCondition>),
    Or(Vec<ResidualCondition>),
}

/// Per-rule table of opaque request-dependent atoms. Structural equality of
/// the real bounded `RuleCondition` values assigns identities; no formatted
/// representation (which may intentionally hide regex source) is consulted,
/// and the identifiers never leave this review computation.
struct ResidualAtoms<'a> {
    conditions: Vec<&'a RuleCondition>,
}

impl<'a> ResidualAtoms<'a> {
    fn new() -> Self {
        Self {
            conditions: Vec::new(),
        }
    }

    fn id_for(&mut self, condition: &'a RuleCondition) -> usize {
        if let Some(index) = self
            .conditions
            .iter()
            .position(|existing| *existing == condition)
        {
            index
        } else {
            self.conditions.push(condition);
            self.conditions.len() - 1
        }
    }
}

impl ResidualCondition {
    fn negate(self) -> Self {
        match self {
            Self::True => Self::False,
            Self::False => Self::True,
            Self::Not(inner) => *inner,
            Self::And(items) => Self::or(items.into_iter().map(Self::negate)),
            Self::Or(items) => Self::and(items.into_iter().map(Self::negate)),
            atom @ Self::Atom(_) => Self::Not(Box::new(atom)),
        }
    }

    fn and(items: impl IntoIterator<Item = Self>) -> Self {
        let mut flattened = Vec::new();
        for item in items {
            match item {
                Self::False => return Self::False,
                Self::True => {}
                Self::And(children) => flattened.extend(children),
                other => flattened.push(other),
            }
        }
        flattened.sort();
        flattened.dedup();
        match flattened.len() {
            0 => Self::True,
            1 => flattened.pop().expect("single residual conjunct"),
            _ => Self::And(flattened),
        }
    }

    fn or(items: impl IntoIterator<Item = Self>) -> Self {
        let mut flattened = Vec::new();
        for item in items {
            match item {
                Self::True => return Self::True,
                Self::False => {}
                Self::Or(children) => flattened.extend(children),
                other => flattened.push(other),
            }
        }
        flattened.sort();
        flattened.dedup();
        match flattened.len() {
            0 => Self::False,
            1 => flattened.pop().expect("single residual disjunct"),
            _ => Self::Or(flattened),
        }
    }
}

/// Substitute the facts known to an offline review (the host network is TCP
/// and the candidate inbound is HTTP or SOCKS5) and return a bounded residual
/// condition. The remaining atoms are request-dependent facts. Comparing the
/// normalized residuals tells us whether the two inbound candidates can
/// observe different truth values without enumerating their inputs.
fn residual_under_inbound<'a>(
    condition: &'a RuleCondition,
    inbound: &str,
    atoms: &mut ResidualAtoms<'a>,
) -> ResidualCondition {
    match condition {
        RuleCondition::Match => ResidualCondition::True,
        RuleCondition::Network(Network::Tcp) => ResidualCondition::True,
        RuleCondition::Network(Network::Udp) => ResidualCondition::False,
        RuleCondition::InType(expected) => {
            if expected
                .iter()
                .any(|want| want.eq_ignore_ascii_case(inbound))
            {
                ResidualCondition::True
            } else {
                ResidualCondition::False
            }
        }
        RuleCondition::And(items) => ResidualCondition::and(
            items
                .iter()
                .map(|item| residual_under_inbound(item, inbound, atoms)),
        ),
        RuleCondition::Or(items) => ResidualCondition::or(
            items
                .iter()
                .map(|item| residual_under_inbound(item, inbound, atoms)),
        ),
        RuleCondition::Not(inner) => residual_under_inbound(inner, inbound, atoms).negate(),
        // Request facts are opaque, stable atoms shared by both inbound
        // candidates of this rule. Structural comparison of real conditions
        // keeps distinct regex patterns distinct even though their redacted
        // Debug text intentionally looks identical.
        other => {
            let atom = atoms.id_for(other);
            ResidualCondition::Atom(atom)
        }
    }
}

fn analyze_full_rule_contexts(config: &Config, report: &mut ReviewReport) {
    for rule in config.profile_rules() {
        let mut fields = BTreeSet::new();
        collect_host_fields(rule.condition(), &mut fields);
        let mut atoms = ResidualAtoms::new();
        let http = residual_under_inbound(rule.condition(), "http", &mut atoms);
        let socks5 = residual_under_inbound(rule.condition(), "socks5", &mut atoms);
        if http != socks5 {
            fields.insert("inbound");
        }
        for field in fields {
            report.requires_host = true;
            report.findings.push(ReviewFinding {
                code: "ROUTE_CONTEXT_UNAVAILABLE",
                class: ReviewDisposition::RequiresHost,
                field: format!("rules[{}].{}", rule.index(), field),
                index: Some(rule.index()),
                protocol: None,
                message: if field == "inbound" {
                    "IN-TYPE may depend on whether the host selects an HTTP or SOCKS5 inbound within this rule's other conditions; this is a potential context limitation for some requests, not a claim that every request fails, and other rules remain reviewable"
                } else {
                    "this rule path needs host-supplied request or source context; other rules remain reviewable"
                },
            });
        }
    }
}

fn full_named_target_executable(
    config: &Config,
    target: &str,
    trust: &TrustAnchors,
    visiting: &mut BTreeSet<String>,
) -> bool {
    if let Some(node) = config.proxy_node(target) {
        return run_protocol_supported_kind(node.kind())
            && node.is_executable()
            && preflight_named(node, trust).is_ok();
    }
    let Some(group) = config.proxy_group(target) else {
        return false;
    };
    if !visiting.insert(target.to_owned()) {
        return false;
    }
    let ok = !group.proxies().is_empty()
        && group
            .proxies()
            .iter()
            .all(|member| full_named_target_executable(config, member, trust, visiting));
    visiting.remove(target);
    ok
}

fn analyze_full_rule_targets(config: &Config, trust: &TrustAnchors, report: &mut ReviewReport) {
    for rule in config.profile_rules() {
        if rule.action() != ProfileAction::NamedProxy {
            continue;
        }
        if rule.kind() == "MATCH" {
            continue;
        }
        let mut visiting = BTreeSet::new();
        if !full_named_target_executable(config, rule.target(), trust, &mut visiting) {
            report.findings.push(ReviewFinding {
                code: "RULE_TARGET_NOT_EXECUTABLE",
                class: ReviewDisposition::ParseableOnly,
                field: format!("rules[{}].target", rule.index()),
                index: Some(rule.index()),
                protocol: None,
                message: "this rule targets a node or group that is not executable in the current runtime",
            });
        }
    }
}

fn analyze_full_features(
    config: &Config,
    raw: &RawFacts,
    trust: &TrustAnchors,
    report: &mut ReviewReport,
) -> (Vec<ReviewFeature>, Option<&'static str>) {
    let mut features = Vec::new();
    let profile = config.profile().expect("full profile checked");
    let ext_present = raw.has("external-controller");
    features.push(feature(
        "external_controller",
        ext_present,
        if ext_present {
            ReviewDisposition::RequiresHost
        } else {
            ReviewDisposition::Executable
        },
        if ext_present {
            "HOST_MANAGED_CONTROL_PLANE"
        } else {
            "NOT_CONFIGURED"
        },
        "external-controller",
        if ext_present {
            "host must own any management listener; Yone does not open it"
        } else {
            "not configured"
        },
    ));
    let redir_present = raw.has("redir-port");
    features.push(feature(
        "redir_port",
        redir_present,
        if redir_present {
            ReviewDisposition::Rejected
        } else {
            ReviewDisposition::Executable
        },
        if redir_present {
            "REDIR_PORT_UNSUPPORTED"
        } else {
            "NOT_CONFIGURED"
        },
        "redir-port",
        if redir_present {
            "transparent redirect listeners are not implemented"
        } else {
            "not configured"
        },
    ));
    let tun_on = profile.tun().enable;
    features.push(feature(
        "tun",
        tun_on,
        if tun_on {
            ReviewDisposition::RequiresHost
        } else {
            ReviewDisposition::Executable
        },
        if tun_on {
            "TUN_ENABLE_REQUIRES_HOST"
        } else {
            "TUN_DISABLED"
        },
        "tun.enable",
        if tun_on {
            "TUN device creation and routing are owned by the host; the runtime does not open TUN"
        } else {
            "TUN is disabled in this profile"
        },
    ));
    let allow_lan = profile.allow_lan();
    features.push(feature(
        "allow_lan",
        raw.has("allow-lan"),
        if allow_lan {
            ReviewDisposition::Rejected
        } else {
            ReviewDisposition::Executable
        },
        if allow_lan {
            "ALLOW_LAN_REFUSED"
        } else {
            "ALLOW_LAN_LOCAL_ONLY"
        },
        "allow-lan",
        if allow_lan {
            "non-loopback LAN exposure is refused"
        } else {
            "only loopback listeners are enabled"
        },
    ));
    let providers_present =
        !profile.rule_providers().is_empty() || !profile.proxy_providers().is_empty();
    features.push(feature(
        "providers",
        providers_present,
        if providers_present {
            ReviewDisposition::RequiresHost
        } else {
            ReviewDisposition::Executable
        },
        if providers_present {
            "PROVIDERS_REQUIRE_HOST"
        } else {
            "NO_PROVIDERS"
        },
        "rule-providers/proxy-providers",
        if providers_present {
            "provider fetching is a host responsibility and is not performed by review"
        } else {
            "no providers declared"
        },
    ));
    let auth_present = !profile.authentication().is_empty();
    features.push(feature(
        "authentication",
        auth_present,
        ReviewDisposition::Executable,
        if auth_present {
            "AUTHENTICATION_EXECUTABLE"
        } else {
            "NOT_CONFIGURED"
        },
        "authentication",
        if auth_present {
            "inbound credentials are validated and redacted from review"
        } else {
            "no inbound authentication configured"
        },
    ));
    let dns_config = profile.dns();
    if !dns_config.enable {
        features.push(feature(
            "dns",
            raw.has("dns"),
            ReviewDisposition::Executable,
            "DNS_DISABLED",
            "dns.enable",
            "DNS is disabled; no resolver is constructed",
        ));
    } else {
        match build_dns_runtime(config, None) {
            Ok(_) => features.push(feature(
                "dns",
                true,
                ReviewDisposition::Executable,
                "DNS_EXECUTABLE",
                "dns",
                "DNS configuration is accepted by the offline resolver builder",
            )),
            Err(error) if error.code == "UNSUPPORTED_DNS_FEATURE" => features.push(feature(
                "dns",
                true,
                ReviewDisposition::RequiresHost,
                "DNS_UNSUPPORTED_RUNTIME_FEATURE",
                "dns",
                "the DNS section parses, but this resolver feature requires host handling",
            )),
            Err(_) => features.push(feature(
                "dns",
                true,
                ReviewDisposition::Rejected,
                "DNS_CONFIG_INVALID",
                "dns",
                "the DNS configuration is rejected by the offline resolver builder",
            )),
        }
    }
    let rules = profile.profile_rules();
    let rules_ok = !rules.is_empty()
        && rules.last().map(|r| r.kind() == "MATCH").unwrap_or(false)
        && !rules[..rules.len().saturating_sub(1)]
            .iter()
            .any(|r| r.kind() == "MATCH");
    features.push(feature(
        "rule_order",
        !rules.is_empty(),
        if rules_ok {
            ReviewDisposition::Executable
        } else {
            ReviewDisposition::Rejected
        },
        if rules_ok {
            "ORDERED_TERMINAL_MATCH"
        } else {
            "MISSING_TERMINAL_MATCH"
        },
        "rules",
        if rules_ok {
            "rules are kept in order and end in one terminal MATCH"
        } else {
            "rules must end in exactly one terminal MATCH"
        },
    ));
    let default_action = rules.last().and_then(|rule| {
        if rule.kind() != "MATCH" {
            return None;
        }
        match rule.action() {
            ProfileAction::Direct => Some((
                "DIRECT",
                ReviewDisposition::Executable,
                "DEFAULT_ACTION_DIRECT",
                "terminal MATCH routes DIRECT",
            )),
            ProfileAction::Reject => Some((
                "REJECT",
                ReviewDisposition::Executable,
                "DEFAULT_ACTION_REJECT",
                "terminal MATCH rejects",
            )),
            ProfileAction::RejectDrop => Some((
                "REJECT-DROP",
                ReviewDisposition::Executable,
                "DEFAULT_ACTION_REJECT_DROP",
                "terminal MATCH drops",
            )),
            ProfileAction::Pass => Some((
                "PASS",
                ReviewDisposition::Rejected,
                "DEFAULT_ACTION_PASS_UNSUPPORTED",
                "terminal MATCH PASS is not supported",
            )),
            ProfileAction::NamedProxy => {
                if config.proxy_node(rule.target()).is_some() {
                    if full_named_target_executable(
                        config,
                        rule.target(),
                        trust,
                        &mut BTreeSet::new(),
                    ) {
                        Some((
                            "NAMED_PROXY",
                            ReviewDisposition::Executable,
                            "DEFAULT_ACTION_NAMED_PROXY",
                            "terminal MATCH targets an executable node",
                        ))
                    } else {
                        Some((
                            "NAMED_PROXY",
                            ReviewDisposition::ParseableOnly,
                            "DEFAULT_ACTION_TARGET_NOT_EXECUTABLE",
                            "terminal MATCH targets a non-executable node",
                        ))
                    }
                } else if config.proxy_group(rule.target()).is_some() {
                    if full_named_target_executable(
                        config,
                        rule.target(),
                        trust,
                        &mut BTreeSet::new(),
                    ) {
                        Some((
                            "NAMED_PROXY",
                            ReviewDisposition::Executable,
                            "DEFAULT_ACTION_NAMED_GROUP",
                            "terminal MATCH targets a declared group",
                        ))
                    } else {
                        Some((
                            "NAMED_PROXY",
                            ReviewDisposition::ParseableOnly,
                            "DEFAULT_ACTION_TARGET_NOT_EXECUTABLE",
                            "terminal MATCH targets a group without executable members",
                        ))
                    }
                } else {
                    Some((
                        "NAMED_PROXY",
                        ReviewDisposition::Rejected,
                        "DEFAULT_ACTION_TARGET_MISSING",
                        "terminal MATCH target does not exist",
                    ))
                }
            }
        }
    });
    let (default_action_name, default_action_code, default_action_detail) = match default_action {
        Some((name, class, code, detail)) => {
            features.push(feature(
                "default_action",
                true,
                class,
                code,
                "rules[last]",
                detail,
            ));
            (Some(name), code, detail)
        }
        None => {
            features.push(feature(
                "default_action",
                false,
                ReviewDisposition::Rejected,
                "DEFAULT_ACTION_UNDEFINED",
                "rules",
                "no terminal MATCH default action was found",
            ));
            (
                None,
                "DEFAULT_ACTION_UNDEFINED",
                "no terminal MATCH default action was found",
            )
        }
    };
    let _ = default_action_code;
    let _ = default_action_detail;
    report.default_action = default_action_name;
    (features, default_action_name)
}

fn analyze_legacy_features(
    config: &Config,
    raw: &RawFacts,
    source: &str,
    report: &mut ReviewReport,
) -> (Vec<ReviewFeature>, Option<&'static str>, bool) {
    let mut features = Vec::new();
    let summary = config.summary();
    let ignored = |name: &str| summary.ignored_sections.iter().any(|s| s == name);
    let ext_present = raw.has("external-controller") || ignored("external-controller");
    features.push(feature(
        "external_controller",
        ext_present,
        if ext_present {
            ReviewDisposition::RequiresHost
        } else {
            ReviewDisposition::Executable
        },
        if ext_present {
            "HOST_MANAGED_CONTROL_PLANE"
        } else {
            "NOT_CONFIGURED"
        },
        "external-controller",
        if ext_present {
            "legacy parser ignores this section; management listeners require host handling"
        } else {
            "not configured"
        },
    ));
    let redir_present = raw.has("redir-port") || ignored("redir-port");
    features.push(feature(
        "redir_port",
        redir_present,
        if redir_present {
            ReviewDisposition::Rejected
        } else {
            ReviewDisposition::Executable
        },
        if redir_present {
            "REDIR_PORT_UNSUPPORTED"
        } else {
            "NOT_CONFIGURED"
        },
        "redir-port",
        if redir_present {
            "transparent redirect listeners are not implemented"
        } else {
            "not configured"
        },
    ));
    let tun_present = raw.has("tun") || ignored("tun");
    let tun_on = raw.tun_enabled(source);
    features.push(feature(
        "tun",
        tun_present,
        if tun_on {
            ReviewDisposition::RequiresHost
        } else {
            ReviewDisposition::Executable
        },
        if tun_on {
            "TUN_ENABLE_REQUIRES_HOST"
        } else if tun_present {
            "TUN_DISABLED"
        } else {
            "NOT_CONFIGURED"
        },
        "tun.enable",
        if tun_on {
            "TUN creation and routing require the host; the legacy profile does not open TUN"
        } else {
            "TUN is not enabled"
        },
    ));
    let allow_lan = raw.raw_bool("allow-lan");
    features.push(feature(
        "allow_lan",
        raw.has("allow-lan"),
        if allow_lan {
            ReviewDisposition::Rejected
        } else {
            ReviewDisposition::Executable
        },
        if allow_lan {
            "ALLOW_LAN_REFUSED"
        } else {
            "ALLOW_LAN_LOCAL_ONLY"
        },
        "allow-lan",
        if allow_lan {
            "non-loopback LAN exposure is refused"
        } else {
            "only loopback listeners are enabled"
        },
    ));
    let providers_present = raw.present_nonempty("rule-providers")
        || raw.present_nonempty("proxy-providers")
        || ignored("rule-providers")
        || ignored("proxy-providers");
    features.push(feature(
        "providers",
        providers_present,
        if providers_present {
            ReviewDisposition::RequiresHost
        } else {
            ReviewDisposition::Executable
        },
        if providers_present {
            "PROVIDERS_REQUIRE_HOST"
        } else {
            "NO_PROVIDERS"
        },
        "rule-providers/proxy-providers",
        if providers_present {
            "legacy profile ignores providers; fetching and conversion require the host"
        } else {
            "no providers declared"
        },
    ));
    let auth_present = raw.has("authentication");
    features.push(feature(
        "authentication",
        auth_present,
        if auth_present {
            ReviewDisposition::Rejected
        } else {
            ReviewDisposition::Executable
        },
        if auth_present {
            "UNSUPPORTED_AUTHENTICATION_PROFILE"
        } else {
            "NOT_CONFIGURED"
        },
        "authentication",
        if auth_present {
            "legacy profile refuses inbound authentication"
        } else {
            "no inbound authentication configured"
        },
    ));
    let dns_present = raw.has("dns") || ignored("dns");
    features.push(feature(
        "dns",
        dns_present,
        if dns_present {
            ReviewDisposition::RequiresHost
        } else {
            ReviewDisposition::Executable
        },
        if dns_present {
            "DNS_REQUIRES_HOST"
        } else {
            "NOT_CONFIGURED"
        },
        "dns",
        if dns_present {
            "legacy profile does not consume DNS settings; host-side DNS wiring is required"
        } else {
            "not configured"
        },
    ));
    let rules = config.rules();
    let legacy_target_executable = |target: &str| -> bool {
        if let Some(declared) = summary
            .declared_outbounds
            .iter()
            .find(|declared| declared.name == target && !declared.group)
        {
            return matches!(declared.kind.as_str(), "http" | "socks5" | "https");
        }
        if summary
            .declared_outbounds
            .iter()
            .any(|declared| declared.name == target && declared.group)
        {
            let nodes: Vec<_> = summary
                .declared_outbounds
                .iter()
                .filter(|declared| !declared.group)
                .collect();
            return !nodes.is_empty()
                && nodes
                    .iter()
                    .all(|node| matches!(node.kind.as_str(), "http" | "socks5" | "https"));
        }
        false
    };
    let mut has_named_action = false;
    let mut rule_target_limited = false;
    for rule in rules {
        match &rule.action {
            Action::NamedProxy => {
                has_named_action = true;
                if !legacy_target_executable(&rule.target) {
                    rule_target_limited = true;
                    report.findings.push(ReviewFinding {
                        code: "RULE_TARGET_NOT_EXECUTABLE",
                        class: ReviewDisposition::ParseableOnly,
                        field: format!("rules[{}].target", rule.index),
                        index: Some(rule.index),
                        protocol: None,
                        message: "this rule targets a node or group whose declaration is not executable in the current runtime",
                    });
                }
            }
            Action::UnsupportedTarget => {
                rule_target_limited = true;
                report.findings.push(ReviewFinding {
                    code: "LEGACY_DECLARATION_ONLY_TARGET",
                    class: ReviewDisposition::ParseableOnly,
                    field: format!("rules[{}].target", rule.index),
                    index: Some(rule.index),
                    protocol: None,
                    message: "this rule targets a declaration-only outbound; the rule is parseable but not executable in this mode",
                });
            }
            _ => {}
        }
    }
    let rules_ok = match config.mode() {
        Mode::Direct => true,
        Mode::Rule => {
            let terminal = rules.last().map(|r| r.kind() == "MATCH").unwrap_or(false);
            let early = rules[..rules.len().saturating_sub(1)]
                .iter()
                .any(|r| r.kind() == "MATCH");
            terminal && !early
        }
    };
    features.push(feature(
        "rule_order",
        !rules.is_empty(),
        if rules_ok {
            ReviewDisposition::Executable
        } else {
            ReviewDisposition::Rejected
        },
        if rules_ok {
            "ORDERED_TERMINAL_MATCH"
        } else {
            "MISSING_TERMINAL_MATCH"
        },
        "rules",
        if rules_ok {
            "rules keep source order with a single terminal MATCH in rule mode"
        } else {
            "rules must end in exactly one terminal MATCH in rule mode"
        },
    ));
    let mut default_action_name = None;
    let mut default_action_executable = false;
    match config.mode() {
        Mode::Direct => {
            default_action_name = Some("DIRECT");
            default_action_executable = true;
            features.push(feature(
                "default_action",
                false,
                ReviewDisposition::Executable,
                "DEFAULT_ACTION_DIRECT",
                "mode",
                "direct mode has an explicit DIRECT default",
            ));
        }
        Mode::Rule => match rules.last() {
            Some(rule) if rule.kind() == "MATCH" => match &rule.action {
                Action::Direct => {
                    default_action_name = Some("DIRECT");
                    default_action_executable = true;
                    features.push(feature(
                        "default_action",
                        true,
                        ReviewDisposition::Executable,
                        "DEFAULT_ACTION_DIRECT",
                        "rules[last]",
                        "terminal MATCH routes DIRECT",
                    ));
                }
                Action::Reject => {
                    default_action_name = Some("REJECT");
                    default_action_executable = true;
                    features.push(feature(
                        "default_action",
                        true,
                        ReviewDisposition::Executable,
                        "DEFAULT_ACTION_REJECT",
                        "rules[last]",
                        "terminal MATCH rejects",
                    ));
                }
                Action::NamedProxy => {
                    default_action_name = Some("NAMED_PROXY");
                    default_action_executable = true;
                    features.push(feature(
                        "default_action",
                        true,
                        ReviewDisposition::Executable,
                        "DEFAULT_ACTION_NAMED_PROXY",
                        "rules[last]",
                        "terminal MATCH targets a named candidate outbound",
                    ));
                }
                Action::UnsupportedTarget => {
                    default_action_name = Some("UNSUPPORTED_TARGET");
                    features.push(feature("default_action", true, ReviewDisposition::ParseableOnly,
                            "LEGACY_DECLARATION_ONLY_TARGET", "rules[last]", "terminal MATCH targets a declaration-only node; enable the named profile to execute it"));
                }
            },
            _ => {
                features.push(feature(
                    "default_action",
                    false,
                    ReviewDisposition::Rejected,
                    "DEFAULT_ACTION_UNDEFINED",
                    "rules",
                    "no terminal MATCH default action was found",
                ));
            }
        },
    }
    report.default_action = default_action_name;
    // Unknown legacy sections are findings without echoing arbitrary input keys.
    let known_handled = [
        "external-controller",
        "redir-port",
        "tun",
        "dns",
        "rule-providers",
        "proxy-providers",
    ];
    let unknown_ignored = summary
        .ignored_sections
        .iter()
        .any(|s| !known_handled.contains(&s.as_str()));
    if unknown_ignored {
        features.push(feature(
            "legacy_unknown_section",
            true,
            ReviewDisposition::RequiresHost,
            "LEGACY_UNSUPPORTED_SECTION",
            "root",
            "the legacy parser ignores a section that requires explicit host handling",
        ));
    }
    if has_named_action {
        let named_outbounds_present = summary.declared_outbounds.iter().any(|d| !d.group);
        if named_outbounds_present {
            report.nodes = summary
                .declared_outbounds
                .iter()
                .filter(|d| !d.group)
                .enumerate()
                .map(|(index, d)| {
                    let (protocol, executable) = match d.kind.as_str() {
                        "http" => ("http", true),
                        "socks5" => ("socks5", true),
                        "https" => ("http", true),
                        _ => ("unknown", false),
                    };
                    let tls = d.kind == "https";
                    let (name, name_redacted) = safe_display_name(&d.name, "node", index);
                    ReviewNode {
                        index,
                        source_index: index,
                        name,
                        name_redacted,
                        protocol,
                        transport: Some("tcp"),
                        tls,
                        executable,
                        runtime_preflight: false,
                        disposition: if executable {
                            ReviewDisposition::Executable
                        } else {
                            ReviewDisposition::ParseableOnly
                        },
                        code: if executable {
                            None
                        } else {
                            Some("LEGACY_DECLARATION_ONLY")
                        },
                    }
                })
                .collect();
        }
    } else {
        report.nodes = summary.declared_outbounds.iter().filter(|d| !d.group).enumerate().map(|(index, d)| {
            report.findings.push(ReviewFinding {
                code: "LEGACY_DECLARATION_ONLY",
                class: ReviewDisposition::ParseableOnly,
                field: format!("proxies[{index}]"),
                index: Some(index),
                protocol: None,
                message: "legacy profiles declare nodes but do not execute them without the explicit named profile",
            });
            let protocol = match d.kind.as_str() {
                "http" => "http", "socks5" => "socks5", "https" => "http",
                _ => "unknown",
            };
            let (name, name_redacted) = safe_display_name(&d.name, "node", index);
            ReviewNode { index, source_index: index, name, name_redacted, protocol, transport: None, tls: false,
                executable: false, runtime_preflight: false,
                disposition: ReviewDisposition::ParseableOnly, code: Some("LEGACY_DECLARATION_ONLY") }
        }).collect();
    }
    report.counts.rules = rules.len();
    report.counts.groups = summary
        .declared_outbounds
        .iter()
        .filter(|d| d.group)
        .count();
    report.executable_in_current_mode = rules_ok
        && !rule_target_limited
        && default_action_executable
        && !features.iter().any(|f| {
            f.class == ReviewDisposition::Rejected || f.class == ReviewDisposition::RequiresHost
        });
    (features, default_action_name, has_named_action)
}

fn analyze_error_features(
    code: &str,
    raw: &RawFacts,
    source: &str,
    _report: &mut ReviewReport,
) -> Vec<ReviewFeature> {
    let mut features = Vec::new();
    let parse_failure = |features: &mut Vec<ReviewFeature>,
                         feature_name: &'static str,
                         field: &'static str,
                         present: bool| {
        features.push(feature(
            feature_name,
            present,
            if present {
                ReviewDisposition::ParseableOnly
            } else {
                ReviewDisposition::Executable
            },
            if present {
                "FEATURE_NOT_ASSESSED_AFTER_PARSE_FAILURE"
            } else {
                "NOT_CONFIGURED"
            },
            field,
            if present {
                "present in source but not assessed because the document did not parse"
            } else {
                "not configured"
            },
        ));
    };
    let ext_present = raw.has("external-controller");
    features.push(feature(
        "external_controller",
        ext_present,
        if ext_present {
            ReviewDisposition::RequiresHost
        } else {
            ReviewDisposition::Executable
        },
        if ext_present {
            "HOST_MANAGED_CONTROL_PLANE"
        } else {
            "NOT_CONFIGURED"
        },
        "external-controller",
        if ext_present {
            "the host owns management listeners; this review never opens one"
        } else {
            "not configured"
        },
    ));
    let redir_present = raw.has("redir-port");
    features.push(feature(
        "redir_port",
        redir_present,
        if redir_present {
            ReviewDisposition::Rejected
        } else {
            ReviewDisposition::Executable
        },
        if redir_present {
            "REDIR_PORT_UNSUPPORTED"
        } else {
            "NOT_CONFIGURED"
        },
        "redir-port",
        if redir_present {
            "transparent redirect listeners are not implemented"
        } else {
            "not configured"
        },
    ));
    let tun_present = raw.has("tun");
    let tun_on = raw.tun_enabled(source);
    let tun_invalid = code == "INVALID_TUN_CONFIG" || code == "INVALID_CONFIG" && tun_present;
    features.push(feature(
        "tun",
        tun_present,
        if tun_invalid {
            ReviewDisposition::Rejected
        } else if tun_present {
            ReviewDisposition::RequiresHost
        } else {
            ReviewDisposition::Executable
        },
        if tun_invalid {
            "INVALID_TUN_CONFIG"
        } else if tun_on {
            "TUN_ENABLE_REQUIRES_HOST"
        } else if tun_present {
            "TUN_OPTIONS_REQUIRE_HOST"
        } else {
            "NOT_CONFIGURED"
        },
        "tun.enable",
        if tun_invalid {
            "the TUN section is malformed"
        } else if tun_present {
            "TUN requires host-owned device and routing setup"
        } else {
            "TUN is not configured"
        },
    ));
    let allow_lan_raw = raw.raw_bool("allow-lan");
    let allow_lan_present = raw.has("allow-lan");
    features.push(feature(
        "allow_lan",
        allow_lan_present,
        if allow_lan_raw || (allow_lan_present && code == "INVALID_CONFIG") {
            ReviewDisposition::Rejected
        } else {
            ReviewDisposition::Executable
        },
        if allow_lan_raw {
            "ALLOW_LAN_REFUSED"
        } else if allow_lan_present && code == "INVALID_CONFIG" {
            "ALLOW_LAN_INVALID"
        } else {
            "ALLOW_LAN_LOCAL_ONLY"
        },
        "allow-lan",
        if allow_lan_raw {
            "non-loopback LAN exposure is refused"
        } else if allow_lan_present && code == "INVALID_CONFIG" {
            "allow-lan must be a boolean"
        } else {
            "only loopback listeners are enabled"
        },
    ));
    let providers_present =
        raw.present_nonempty("rule-providers") || raw.present_nonempty("proxy-providers");
    let provider_error = code.contains("PROVIDER");
    features.push(feature(
        "providers",
        providers_present || provider_error,
        if provider_error {
            ReviewDisposition::Rejected
        } else if providers_present {
            ReviewDisposition::RequiresHost
        } else {
            ReviewDisposition::Executable
        },
        if provider_error {
            "PROVIDER_CONFIG_INVALID"
        } else if providers_present {
            "PROVIDERS_REQUIRE_HOST"
        } else {
            "NO_PROVIDERS"
        },
        "rule-providers/proxy-providers",
        if provider_error {
            "provider configuration is rejected by the parser"
        } else if providers_present {
            "provider fetching and conversion require the host"
        } else {
            "no providers declared"
        },
    ));
    let auth_present = raw.has("authentication");
    features.push(feature(
        "authentication",
        auth_present,
        if auth_present || code == "UNSUPPORTED_AUTHENTICATION_PROFILE" {
            ReviewDisposition::Rejected
        } else {
            ReviewDisposition::Executable
        },
        if auth_present || code == "UNSUPPORTED_AUTHENTICATION_PROFILE" {
            "UNSUPPORTED_AUTHENTICATION_PROFILE"
        } else {
            "NOT_CONFIGURED"
        },
        "authentication",
        if auth_present || code == "UNSUPPORTED_AUTHENTICATION_PROFILE" {
            "authentication requires the explicit full-v2 profile"
        } else {
            "not configured"
        },
    ));
    let dns_present = raw.has("dns");
    let dns_feature_error = code.contains("DNS");
    features.push(feature(
        "dns",
        dns_present,
        if dns_feature_error
            && (code.contains("INVALID") || code.contains("UNSUPPORTED") && !dns_present)
        {
            ReviewDisposition::Rejected
        } else if dns_feature_error && code == "UNSUPPORTED_DNS_FEATURE" {
            ReviewDisposition::RequiresHost
        } else if dns_present {
            ReviewDisposition::ParseableOnly
        } else {
            ReviewDisposition::Executable
        },
        if dns_feature_error && code == "UNSUPPORTED_DNS_FEATURE" {
            "DNS_UNSUPPORTED_RUNTIME_FEATURE"
        } else if dns_feature_error {
            "DNS_CONFIG_INVALID"
        } else if dns_present {
            "FEATURE_NOT_ASSESSED_AFTER_PARSE_FAILURE"
        } else {
            "NOT_CONFIGURED"
        },
        "dns",
        if dns_feature_error {
            "the DNS section was rejected during validation"
        } else if dns_present {
            "present in source but not assessed because the document failed to parse"
        } else {
            "not configured"
        },
    ));
    let rule_error = code.contains("RULE") || code == "MISSING_MATCH";
    features.push(feature(
        "rule_order",
        raw.has("rules"),
        if rule_error {
            ReviewDisposition::Rejected
        } else if raw.has("rules") {
            ReviewDisposition::ParseableOnly
        } else {
            ReviewDisposition::Executable
        },
        if rule_error {
            "RULES_INVALID_OR_NON_TERMINAL"
        } else if raw.has("rules") {
            "FEATURE_NOT_ASSESSED_AFTER_PARSE_FAILURE"
        } else {
            "NO_RULES_CONFIGURED"
        },
        "rules",
        if rule_error {
            "rule order or syntax was rejected by the parser"
        } else if raw.has("rules") {
            "rules were not assessed because the document failed to parse"
        } else {
            "no rules declared"
        },
    ));
    features.push(feature(
        "default_action",
        raw.has("rules"),
        if rule_error {
            ReviewDisposition::Rejected
        } else if raw.has("rules") {
            ReviewDisposition::ParseableOnly
        } else {
            ReviewDisposition::Executable
        },
        if rule_error {
            "DEFAULT_ACTION_UNDEFINED"
        } else if raw.has("rules") {
            "FEATURE_NOT_ASSESSED_AFTER_PARSE_FAILURE"
        } else {
            "NO_RULES_CONFIGURED"
        },
        "rules",
        if rule_error {
            "no valid terminal MATCH default action was found"
        } else if raw.has("rules") {
            "default action was not assessed because the document failed to parse"
        } else {
            "no rules declared"
        },
    ));
    let _ = parse_failure;
    features
}

fn static_config_code(code: &str) -> &'static str {
    match code {
        "CONFIG_TOO_LARGE" => "CONFIG_TOO_LARGE",
        "CONFIG_YAML_INVALID" => "CONFIG_YAML_INVALID",
        "FULL_PROFILE_REQUIRED" => "FULL_PROFILE_REQUIRED",
        "UNSUPPORTED_AUTHENTICATION_PROFILE" => "UNSUPPORTED_AUTHENTICATION_PROFILE",
        "UNSUPPORTED_YONE_PROFILE" => "UNSUPPORTED_YONE_PROFILE",
        "UNKNOWN_TOP_LEVEL_SECTION" => "UNKNOWN_TOP_LEVEL_SECTION",
        "UNSUPPORTED_PROFILE_FIELD" => "UNSUPPORTED_PROFILE_FIELD",
        "UNSUPPORTED_FIELD" => "UNSUPPORTED_FIELD",
        "UNSUPPORTED_MODE" => "UNSUPPORTED_MODE",
        "INVALID_CONFIG" => "INVALID_CONFIG",
        "INVALID_PORT" => "INVALID_PORT",
        "INVALID_BIND_ADDRESS" => "INVALID_BIND_ADDRESS",
        "NON_LOOPBACK_BIND" => "NON_LOOPBACK_BIND",
        "MISSING_MATCH" => "MISSING_MATCH",
        "NO_MATCHING_RULE" => "NO_MATCHING_RULE",
        "INVALID_RULE" => "INVALID_RULE",
        "UNSUPPORTED_RULE" => "UNSUPPORTED_RULE",
        "UNSUPPORTED_RULE_OPTION" => "UNSUPPORTED_RULE_OPTION",
        "UNKNOWN_TARGET" => "UNKNOWN_TARGET",
        "INVALID_PROXY" => "INVALID_PROXY",
        "INVALID_PROXY_OPTION" => "INVALID_PROXY_OPTION",
        "INVALID_PROXY_CREDENTIAL" => "INVALID_PROXY_CREDENTIAL",
        "INVALID_TLS_CONFIG" => "INVALID_TLS_CONFIG",
        "INVALID_TRANSPORT" => "INVALID_TRANSPORT",
        "INVALID_OUTBOUND_NAME" => "INVALID_OUTBOUND_NAME",
        "RESERVED_OUTBOUND_NAME" => "RESERVED_OUTBOUND_NAME",
        "UNSAFE_TLS_CONFIG" => "UNSAFE_TLS_CONFIG",
        "DUPLICATE_OUTBOUND" => "DUPLICATE_OUTBOUND",
        "UNSUPPORTED_PROXY_FIELD" => "UNSUPPORTED_PROXY_FIELD",
        "UNSUPPORTED_PROXY_GROUPS" => "UNSUPPORTED_PROXY_GROUPS",
        "UNSUPPORTED_PROXY_GROUP_FIELD" => "UNSUPPORTED_PROXY_GROUP_FIELD",
        "UNSUPPORTED_PROXY_GROUP_TYPE" => "UNSUPPORTED_PROXY_GROUP_TYPE",
        "INVALID_PROXY_GROUP" => "INVALID_PROXY_GROUP",
        "INVALID_GROUP_NAME" => "INVALID_GROUP_NAME",
        "INVALID_GROUP_OPTION" => "INVALID_GROUP_OPTION",
        "INVALID_GROUP_FILTER" => "INVALID_GROUP_FILTER",
        "INVALID_GROUP_MEMBER" => "INVALID_GROUP_MEMBER",
        "UNKNOWN_GROUP_MEMBER" => "UNKNOWN_GROUP_MEMBER",
        "DUPLICATE_GROUP_MEMBER" => "DUPLICATE_GROUP_MEMBER",
        "DUPLICATE_GROUP_NAME" => "DUPLICATE_GROUP_NAME",
        "RESERVED_GROUP_NAME" => "RESERVED_GROUP_NAME",
        "RESERVED_GROUP_MEMBER" => "RESERVED_GROUP_MEMBER",
        "UNKNOWN_PROXY_GROUP" => "UNKNOWN_PROXY_GROUP",
        "PROXY_GROUP_CYCLE" => "PROXY_GROUP_CYCLE",
        "UNSUPPORTED_GROUP_FIELD" => "UNSUPPORTED_GROUP_FIELD",
        "UNSUPPORTED_GROUP_TYPE" => "UNSUPPORTED_GROUP_TYPE",
        "TOO_MANY_PROXIES" => "TOO_MANY_PROXIES",
        "TOO_MANY_PROXY_GROUPS" => "TOO_MANY_PROXY_GROUPS",
        "TOO_MANY_GROUP_MEMBERS" => "TOO_MANY_GROUP_MEMBERS",
        "TOO_MANY_RULES" => "TOO_MANY_RULES",
        "TOO_MANY_NAMED_OUTBOUNDS" => "TOO_MANY_NAMED_OUTBOUNDS",
        "UNSUPPORTED_TUN" => "UNSUPPORTED_TUN",
        "UNSUPPORTED_TUN_FIELD" => "UNSUPPORTED_TUN_FIELD",
        "INVALID_TUN_CONFIG" => "INVALID_TUN_CONFIG",
        "INVALID_DNS_CONFIG" => "INVALID_DNS_CONFIG",
        "INVALID_DNS_SERVER" => "INVALID_DNS_SERVER",
        "UNSUPPORTED_DNS_FIELD" => "UNSUPPORTED_DNS_FIELD",
        "UNSUPPORTED_DNS_FEATURE" => "UNSUPPORTED_DNS_FEATURE",
        "INVALID_PROVIDER_CONFIG" => "INVALID_PROVIDER_CONFIG",
        "INVALID_PROVIDER_FILTER" => "INVALID_PROVIDER_FILTER",
        "INVALID_PROVIDER_FORMAT" => "INVALID_PROVIDER_FORMAT",
        "INVALID_PROVIDER_PATH" => "INVALID_PROVIDER_PATH",
        "INVALID_PROVIDER_URL" => "INVALID_PROVIDER_URL",
        "UNSUPPORTED_PROVIDER_FIELD" => "UNSUPPORTED_PROVIDER_FIELD",
        "INVALID_AUTHENTICATION" => "INVALID_AUTHENTICATION",
        "INVALID_LISTENER_CONFIG" => "INVALID_LISTENER_CONFIG",
        "UNSUPPORTED_LISTENERS" => "UNSUPPORTED_LISTENERS",
        "UNSUPPORTED_S5_OUTBOUND_PROFILE" => "UNSUPPORTED_S5_OUTBOUND_PROFILE",
        "UNSUPPORTED_S5_SELECT_PROFILE" => "UNSUPPORTED_S5_SELECT_PROFILE",
        "INVALID_HEALTH_CHECK" => "INVALID_HEALTH_CHECK",
        "LEGACY_CONFIG_NOT_REPRESENTABLE" => "LEGACY_CONFIG_NOT_REPRESENTABLE",
        _ => "CONFIG_INVALID",
    }
}

fn config_error_field(code: &str) -> &'static str {
    if code.contains("PROXY")
        || code.contains("OUTBOUND")
        || code.contains("TLS")
        || code.contains("TRANSPORT")
        || code.contains("GROUP")
    {
        if code.contains("GROUP") {
            "proxy-groups"
        } else {
            "proxies"
        }
    } else if code.contains("RULE")
        || code == "MISSING_MATCH"
        || code == "NO_MATCHING_RULE"
        || code == "UNKNOWN_TARGET"
    {
        "rules"
    } else if code.contains("DNS") {
        "dns"
    } else if code.contains("TUN") {
        "tun"
    } else if code.contains("PROVIDER") {
        "rule-providers/proxy-providers"
    } else if code.contains("AUTHENTICATION") {
        "authentication"
    } else if code.contains("LISTENER") {
        "listeners"
    } else {
        "root"
    }
}

fn static_import_code(code: &str) -> &'static str {
    match code {
        "INPUT_TOO_LARGE" => "INPUT_TOO_LARGE",
        "EMPTY_INPUT" => "EMPTY_INPUT",
        "INVALID_UTF8" => "INVALID_UTF8",
        "CONTROL_CHARACTER" => "CONTROL_CHARACTER",
        "LINE_TOO_LONG" => "LINE_TOO_LONG",
        "TOO_MANY_NODES" => "TOO_MANY_NODES",
        "TOO_MANY_QUERY_PARAMETERS" => "TOO_MANY_QUERY_PARAMETERS",
        "QUERY_TOO_LONG" => "QUERY_TOO_LONG",
        "BASE64_INVALID" => "BASE64_INVALID",
        "BASE64_NESTING_LIMIT" => "BASE64_NESTING_LIMIT",
        "UNKNOWN_FORMAT" => "UNKNOWN_FORMAT",
        "UNSUPPORTED_SCHEME" => "UNSUPPORTED_SCHEME",
        "UNSUPPORTED_PROTOCOL" => "UNSUPPORTED_PROTOCOL",
        "UNSUPPORTED_TRANSPORT" => "UNSUPPORTED_TRANSPORT",
        "UNSUPPORTED_SECURITY" => "UNSUPPORTED_SECURITY",
        "UNSUPPORTED_PLUGIN" => "UNSUPPORTED_PLUGIN",
        "UNSUPPORTED_FIELD" => "UNSUPPORTED_FIELD",
        "INVALID_FIELD" => "INVALID_FIELD",
        "FIELD_TOO_LONG" => "FIELD_TOO_LONG",
        "MISSING_FIELD" => "MISSING_FIELD",
        "MISSING_PORT" => "MISSING_PORT",
        "INVALID_PORT" => "INVALID_PORT",
        "INVALID_HOST" => "INVALID_HOST",
        "INVALID_UUID" => "INVALID_UUID",
        "EMPTY_CREDENTIAL" => "EMPTY_CREDENTIAL",
        "INSECURE_SKIP_VERIFY" => "INSECURE_SKIP_VERIFY",
        "DUPLICATE_PARAMETER" => "DUPLICATE_PARAMETER",
        "INVALID_URI" => "INVALID_URI",
        "INVALID_JSON" => "INVALID_JSON",
        "JSON_LIMIT_EXCEEDED" => "JSON_LIMIT_EXCEEDED",
        "UNSUPPORTED_SIP008_VERSION" => "UNSUPPORTED_SIP008_VERSION",
        "INVALID_YAML" => "INVALID_YAML",
        "YAML_MISSING_PROXIES" => "YAML_MISSING_PROXIES",
        "YAML_NODE_LIMIT" => "YAML_NODE_LIMIT",
        "YAML_DEPTH_LIMIT" => "YAML_DEPTH_LIMIT",
        "YAML_ALIAS_LIMIT" => "YAML_ALIAS_LIMIT",
        "YAML_UNSUPPORTED_TAG" => "YAML_UNSUPPORTED_TAG",
        "YAML_DUPLICATE_KEY" => "YAML_DUPLICATE_KEY",
        "NO_NODES" => "NO_NODES",
        "SERIALIZATION" => "SERIALIZATION",
        _ => "IMPORT_INVALID",
    }
}

fn last_match_action(config: &Config) -> Option<&'static str> {
    if let Some(profile) = config.profile() {
        let last = profile.profile_rules().last()?;
        if last.kind() != "MATCH" {
            return None;
        }
        return Some(match last.action() {
            ProfileAction::Direct => "DIRECT",
            ProfileAction::Reject => "REJECT",
            ProfileAction::RejectDrop => "REJECT-DROP",
            ProfileAction::Pass => "PASS",
            ProfileAction::NamedProxy => "NAMED_PROXY",
        });
    }
    match config.mode() {
        Mode::Direct => Some("DIRECT"),
        Mode::Rule => config.rules().last().and_then(|rule| {
            if rule.kind() != "MATCH" {
                return None;
            }
            Some(match rule.action {
                Action::Direct => "DIRECT",
                Action::Reject => "REJECT",
                Action::NamedProxy => "NAMED_PROXY",
                Action::UnsupportedTarget => "UNSUPPORTED_TARGET",
            })
        }),
    }
}

fn diff_config(
    before: &Config,
    after: &Config,
    changed_effect: &'static str,
    same_effect: &'static str,
) -> ReviewDiff {
    let before_full = before.is_full_v2();
    let after_full = after.is_full_v2();
    let before_profile = before.profile();
    let after_profile = after.profile();

    let mut nodes_added = Vec::new();
    let mut nodes_replaced = Vec::new();
    let mut nodes_removed = Vec::new();
    let mut nodes_unchanged = 0usize;
    if before_full && after_full {
        let before_nodes = before.proxy_nodes();
        let after_nodes = after.proxy_nodes();
        for (ordinal, node) in after_nodes.iter().enumerate() {
            let display = safe_display_name(node.name(), "node", ordinal).0;
            match before_nodes.iter().find(|n| n.name() == node.name()) {
                None => nodes_added.push(display),
                Some(old) if old == node => nodes_unchanged += 1,
                Some(_) => nodes_replaced.push(display),
            }
        }
        for (ordinal, node) in before_nodes.iter().enumerate() {
            if !after_nodes.iter().any(|n| n.name() == node.name()) {
                nodes_removed.push(safe_display_name(node.name(), "node", ordinal).0);
            }
        }
    } else {
        let before_summary = before.summary();
        let after_summary = after.summary();
        let before_nodes: Vec<_> = before_summary
            .declared_outbounds
            .iter()
            .filter(|d| !d.group)
            .collect();
        let after_nodes: Vec<_> = after_summary
            .declared_outbounds
            .iter()
            .filter(|d| !d.group)
            .collect();
        for (ordinal, node) in after_nodes.iter().enumerate() {
            let display = safe_display_name(&node.name, "node", ordinal).0;
            match before_nodes.iter().find(|n| n.name == node.name) {
                None => nodes_added.push(display),
                Some(old) if old.kind == node.kind => nodes_unchanged += 1,
                Some(_) => nodes_replaced.push(display),
            }
        }
        for (ordinal, node) in before_nodes.iter().enumerate() {
            if !after_nodes.iter().any(|n| n.name == node.name) {
                nodes_removed.push(safe_display_name(&node.name, "node", ordinal).0);
            }
        }
    }

    let before_groups: Vec<String> = if before_full {
        before
            .proxy_groups()
            .iter()
            .enumerate()
            .map(|(i, g)| safe_display_name(g.name(), "group", i).0)
            .collect()
    } else {
        before
            .summary()
            .declared_outbounds
            .iter()
            .filter(|d| d.group)
            .enumerate()
            .map(|(i, g)| safe_display_name(&g.name, "group", i).0)
            .collect()
    };
    let after_groups: Vec<String> = if after_full {
        after
            .proxy_groups()
            .iter()
            .enumerate()
            .map(|(i, g)| safe_display_name(g.name(), "group", i).0)
            .collect()
    } else {
        after
            .summary()
            .declared_outbounds
            .iter()
            .filter(|d| d.group)
            .enumerate()
            .map(|(i, g)| safe_display_name(&g.name, "group", i).0)
            .collect()
    };
    let groups_added: Vec<String> = after_groups
        .iter()
        .filter(|n| !before_groups.contains(n))
        .cloned()
        .collect();
    let groups_removed: Vec<String> = before_groups
        .iter()
        .filter(|n| !after_groups.contains(n))
        .cloned()
        .collect();

    let before_rule_count = if before_full {
        before.profile_rules().len()
    } else {
        before.rules().len()
    };
    let after_rule_count = if after_full {
        after.profile_rules().len()
    } else {
        after.rules().len()
    };
    let rules_changed = if before_full && after_full {
        before.profile_rules() != after.profile_rules()
    } else if !before_full && !after_full {
        before.rules() != after.rules()
    } else {
        before_rule_count != after_rule_count || before != after
    };

    let mut categories: Vec<&'static str> = Vec::new();
    let nodes_changed = if before_full && after_full {
        before.proxy_nodes() != after.proxy_nodes()
    } else {
        let declared = |config: &Config| -> Vec<(String, String, bool)> {
            config
                .summary()
                .declared_outbounds
                .into_iter()
                .map(|d| (d.name, d.kind, d.group))
                .collect()
        };
        declared(before) != declared(after)
    };
    if nodes_changed {
        categories.push("nodes");
    }
    let groups_changed = if before_full && after_full {
        before.proxy_groups() != after.proxy_groups()
    } else {
        let declared_groups = |config: &Config| -> Vec<(String, String)> {
            config
                .summary()
                .declared_outbounds
                .into_iter()
                .filter(|d| d.group)
                .map(|d| (d.name, d.kind))
                .collect()
        };
        declared_groups(before) != declared_groups(after)
    };
    if groups_changed {
        categories.push("groups");
    }
    if rules_changed {
        categories.push("rules");
    }
    if before_full && after_full {
        if before_profile.map(|p| p.authentication()) != after_profile.map(|p| p.authentication()) {
            categories.push("authentication");
        }
        if before.dns() != after.dns() {
            categories.push("dns");
        }
        if before.rule_providers() != after.rule_providers()
            || before.proxy_providers() != after.proxy_providers()
        {
            categories.push("providers");
        }
        if before.tun() != after.tun() {
            categories.push("tun");
        }
        if before.listeners() != after.listeners() {
            categories.push("listeners");
        }
        if before.mixed_port() != after.mixed_port()
            || before.bind_address() != after.bind_address()
            || before.log_level() != after.log_level()
            || before_profile.map(|p| (p.profile_name(), p.ipv6(), p.allow_lan()))
                != after_profile.map(|p| (p.profile_name(), p.ipv6(), p.allow_lan()))
        {
            categories.push("binding");
        }
    } else if before.summary().mode != after.summary().mode
        || before.mixed_port() != after.mixed_port()
        || before.bind_address() != after.bind_address()
        || before.log_level() != after.log_level()
    {
        categories.push("binding");
    }
    let changed = before != after;
    if changed && categories.is_empty() {
        categories.push("config_other");
    }
    ReviewDiff {
        changed,
        baseline_profile: Some(if before_full { "full-v2" } else { "legacy" }),
        nodes_added,
        nodes_replaced,
        nodes_removed,
        nodes_unchanged,
        groups_added,
        groups_removed,
        rules_changed,
        rules_before: before_rule_count,
        rules_after: after_rule_count,
        default_action_before: last_match_action(before),
        default_action_after: last_match_action(after),
        generation_effect: if changed { changed_effect } else { same_effect },
        change_categories: categories,
        comparison_scope: "parsed-configuration-semantics",
        unknown_scope: vec!["unparsed-source-formatting-and-comments"],
    }
}

fn diff_full(
    before: &Config,
    after: &Config,
    changed_effect: &'static str,
    same_effect: &'static str,
) -> ReviewDiff {
    diff_config(before, after, changed_effect, same_effect)
}

fn diff_names_only(
    before: &Config,
    after: &Config,
    changed_effect: &'static str,
    same_effect: &'static str,
) -> ReviewDiff {
    diff_config(before, after, changed_effect, same_effect)
}

fn parse_baseline(baseline_yaml: &str) -> Result<Config, RuntimeError> {
    let baseline = parse_config(baseline_yaml).map_err(|error| {
        RuntimeError::new(
            &error.code,
            format!("baseline configuration review failed: {}", error.message),
        )
    })?;
    if !baseline.is_full_v2() {
        return Err(RuntimeError::new(
            "REVIEW_BASELINE_REQUIRES_FULL_V2",
            "baseline configuration must use the explicit full-v2 profile for application preview",
        ));
    }
    Ok(baseline)
}

/// Review one hand-written or generated configuration without touching the engine.
pub fn review_config(
    source: &str,
    baseline_yaml: Option<&str>,
    trust: &TrustAnchors,
) -> Result<ReviewReport, RuntimeError> {
    let raw = RawFacts::scan(source);
    let mut report = ReviewReport::new("config", "config-yaml", source.len());
    let requested_full = raw
        .keys
        .get("yone-profile")
        .map(|v| v.eq_ignore_ascii_case("full-v2"))
        .unwrap_or(false);
    report.profile = Some(if requested_full { "full-v2" } else { "legacy" });
    match parse_config(source) {
        Err(error) => {
            report.rejected = true;
            let code = static_config_code(&error.code);
            report.add(
                code,
                ReviewDisposition::Rejected,
                config_error_field(&error.code),
                if code == "CONFIG_YAML_INVALID" {
                    "configuration YAML is invalid or exceeds parser limits"
                } else if code == "CONFIG_TOO_LARGE" {
                    "configuration exceeds the maximum accepted byte size"
                } else {
                    "configuration was rejected by the strict parser"
                },
            );
            report.findings.last_mut().expect("finding").index = error.rule_index;
            let features = analyze_error_features(&error.code, &raw, source, &mut report);
            feature_disposition(&features, &mut report);
            report.features = features;
            report.rejected = true;
            Ok(report.finish())
        }
        Ok(config) => {
            report.parseable = true;
            report.profile = Some(if config.is_full_v2() {
                "full-v2"
            } else {
                "legacy"
            });
            let mut features;
            let mut legacy_current = false;
            if config.is_full_v2() {
                let profile = config.profile().expect("full profile");
                report.nodes = profile
                    .proxy_nodes()
                    .iter()
                    .enumerate()
                    .map(|(index, node)| {
                        review_parsed_proxy(index, index, node, trust, &mut report)
                    })
                    .collect();
                report.counts.groups = profile.proxy_groups().len();
                report.counts.rules = profile.profile_rules().len();
                features = analyze_full_features(&config, &raw, trust, &mut report).0;
                analyze_full_rule_contexts(&config, &mut report);
                analyze_full_rule_targets(&config, trust, &mut report);
                let listeners = !profile.listeners().is_empty();
                features.push(feature(
                    "listeners",
                    listeners,
                    if listeners {
                        ReviewDisposition::RequiresHost
                    } else {
                        ReviewDisposition::Executable
                    },
                    if listeners {
                        "LISTENERS_REQUIRE_HOST"
                    } else {
                        "NO_LISTENERS"
                    },
                    "listeners",
                    if listeners {
                        "additional listeners are owned by the host and not opened by this runtime"
                    } else {
                        "no additional listeners declared"
                    },
                ));
                report.executable_in_current_mode = true;
            } else {
                let (legacy_features, _default, _named) =
                    analyze_legacy_features(&config, &raw, source, &mut report);
                features = legacy_features;
                legacy_current = report.executable_in_current_mode;
            }
            feature_disposition(&features, &mut report);
            report.features = features;
            if report
                .nodes
                .iter()
                .any(|n| n.disposition == ReviewDisposition::Rejected)
            {
                report.rejected = true;
            }
            if config.is_full_v2() {
                report.executable_in_current_mode = !report.rejected
                    && !report.requires_host
                    && report
                        .nodes
                        .iter()
                        .all(|n| n.disposition == ReviewDisposition::Executable);
            } else {
                report.executable_in_current_mode =
                    legacy_current && !report.rejected && !report.requires_host;
            }
            report = report.finish();
            // A full configuration check never authorizes applying a whole file.
            report.applicable_for_apply = false;
            report.would_apply = false;
            if let Some(baseline_yaml) = baseline_yaml {
                let baseline = parse_baseline(baseline_yaml)?;
                let diff = if config.is_full_v2() {
                    diff_full(&baseline, &config, "not_applied_by_review", "unchanged")
                } else {
                    diff_names_only(&baseline, &config, "not_applied_by_review", "unchanged")
                };
                report.diff = Some(diff);
            }
            Ok(report)
        }
    }
}

fn review_import_nodes(
    import_report: &ImportReport,
    trust: &TrustAnchors,
    report: &mut ReviewReport,
) -> Result<Option<Config>, RuntimeError> {
    let rendered = import_report.render_proxies_yaml().map_err(|_| {
        RuntimeError::new(
            "REVIEW_SERIALIZATION_FAILED",
            "imported nodes could not be materialized for review",
        )
    })?;
    let synthetic = format!("yone-profile: full-v2\nrules:\n  - MATCH,DIRECT\n{rendered}");
    let parsed = parse_config(&synthetic);
    match parsed {
        Ok(config) => {
            for (index, imported) in import_report.nodes.iter().enumerate() {
                let source_index = import_report
                    .source_indices
                    .get(index)
                    .copied()
                    .unwrap_or(index);
                if !run_protocol_supported(&imported.protocol) {
                    report.findings.push(ReviewFinding {
                        code: "PROTOCOL_NOT_EXECUTABLE", class: ReviewDisposition::ParseableOnly,
                        field: format!("items[{source_index}]"), index: Some(source_index),
                        protocol: Some(imported.protocol_name()),
                        message: "the item parses as a node, but this runtime cannot execute its protocol",
                    });
                    report.nodes.push(ReviewNode::skipped(
                        index,
                        source_index,
                        imported,
                        "PROTOCOL_NOT_EXECUTABLE",
                    ));
                    report.nodes.last_mut().expect("node").disposition =
                        ReviewDisposition::ParseableOnly;
                    continue;
                }
                let Some(proxy) = config.proxy_node(&imported.name) else {
                    report.findings.push(ReviewFinding {
                        code: "NODE_NOT_IN_CANDIDATE",
                        class: ReviewDisposition::Rejected,
                        field: format!("items[{source_index}]"),
                        index: Some(source_index),
                        protocol: Some(imported.protocol_name()),
                        message: "the imported node was not found in the reviewed candidate",
                    });
                    report.nodes.push(ReviewNode::skipped(
                        index,
                        source_index,
                        imported,
                        "NODE_NOT_IN_CANDIDATE",
                    ));
                    continue;
                };
                if !protocol_matches(&imported.protocol, proxy.protocol()) {
                    report.findings.push(ReviewFinding {
                        code: "PROTOCOL_MISMATCH",
                        class: ReviewDisposition::Rejected,
                        field: format!("items[{source_index}]"),
                        index: Some(source_index),
                        protocol: Some(imported.protocol_name()),
                        message:
                            "the materialized candidate protocol differs from the imported node",
                    });
                    report.nodes.push(ReviewNode::skipped(
                        index,
                        source_index,
                        imported,
                        "PROTOCOL_MISMATCH",
                    ));
                    continue;
                }
                let reviewed = review_parsed_proxy(index, source_index, proxy, trust, report);
                report.nodes.push(reviewed);
            }
            Ok(Some(config))
        }
        Err(error) => {
            let code = static_config_code(&error.code);
            report.findings.push(ReviewFinding {
                code,
                class: ReviewDisposition::Rejected,
                field: "items".to_owned(),
                index: error.rule_index,
                protocol: None,
                message: "imported nodes could not be materialized as a valid full-v2 candidate",
            });
            for (index, imported) in import_report.nodes.iter().enumerate() {
                let source_index = import_report
                    .source_indices
                    .get(index)
                    .copied()
                    .unwrap_or(index);
                report
                    .nodes
                    .push(ReviewNode::skipped(index, source_index, imported, code));
            }
            report.rejected = true;
            Ok(None)
        }
    }
}

/// Review already-fetched subscription bytes offline, optionally against a full-v2 baseline.
pub fn review_import(
    input: &[u8],
    baseline_yaml: Option<&str>,
    options: ImportOptions,
    collision: ImportCollisionPolicy,
    trust: &TrustAnchors,
) -> Result<ReviewReport, RuntimeError> {
    match classify_payload(input) {
        Ok(PayloadClass::Config {
            decoded,
            base64_layers,
        }) => {
            let mut report = review_config(&decoded, baseline_yaml, trust)?;
            report.raw_bytes = input.len();
            if base64_layers > 0 {
                report.format = Some("base64-wrapped");
                report.base64_layers = base64_layers;
            }
            Ok(report)
        }
        Ok(PayloadClass::Subscription) | Err(_) => {
            review_subscription_payload(input, baseline_yaml, options, collision, trust)
        }
    }
}

fn review_subscription_payload(
    input: &[u8],
    baseline_yaml: Option<&str>,
    options: ImportOptions,
    collision: ImportCollisionPolicy,
    trust: &TrustAnchors,
) -> Result<ReviewReport, RuntimeError> {
    let mut report = ReviewReport::new("subscription", "subscription", input.len());
    report.item_policy = Some(match options.item_error_policy {
        yone_import::ItemErrorPolicy::RejectAll => "strict",
        yone_import::ItemErrorPolicy::Collect => "collect",
    });
    let baseline = match baseline_yaml {
        Some(yaml) => Some((yaml, parse_baseline(yaml)?)),
        None => None,
    };
    let import_report = match import_subscription_with_options(input, options) {
        Err(error) => {
            report.rejected = true;
            report.findings.push(ReviewFinding {
                code: static_import_code(error.code()),
                class: ReviewDisposition::Rejected,
                field: "input".to_owned(),
                index: None,
                protocol: None,
                message: error.description(),
            });
            report.counts.rejected_items = 1;
            return Ok(report.finish());
        }
        Ok(import_report) => import_report,
    };
    report.parseable = true;
    report.format = Some(import_report.format.as_str());
    report.base64_layers = import_report.base64_layers;
    report.inner_format = import_report.inner_format.map(|f| f.as_str());
    report.partial = !import_report.rejected.is_empty();
    report.counts.rejected_items = import_report.rejected.len();
    for rejected in &import_report.rejected {
        report.findings.push(ReviewFinding {
            code: static_import_code(rejected.error.code()),
            class: ReviewDisposition::Rejected,
            field: format!("items[{}]", rejected.index),
            index: Some(rejected.index),
            protocol: None,
            message: rejected.error.description(),
        });
    }
    if report.partial {
        report.rejected = true;
        report.findings.push(ReviewFinding {
            code: "COLLECT_PARTIAL_REJECTED", class: ReviewDisposition::Rejected,
            field: "items".to_owned(), index: None, protocol: None,
            message: "collect mode skipped malformed items; a partial import must not replace the current generation",
        });
    }
    match baseline {
        Some((yaml, baseline_config)) => {
            let candidate_yaml =
                match build_candidate_yaml(yaml, &baseline_config, &import_report.nodes, collision)
                {
                    Ok((candidate, _added, _replaced)) => candidate,
                    Err(error) => {
                        report.findings.push(ReviewFinding {
                        code: static_runtime_code(&error.code),
                        class: ReviewDisposition::Rejected,
                        field: "items".to_owned(),
                        index: None,
                        protocol: None,
                        message:
                            "the imported nodes could not be merged into the baseline candidate",
                    });
                        for (index, imported) in import_report.nodes.iter().enumerate() {
                            let source_index = import_report
                                .source_indices
                                .get(index)
                                .copied()
                                .unwrap_or(index);
                            report.nodes.push(ReviewNode::skipped(
                                index,
                                source_index,
                                imported,
                                static_runtime_code(&error.code),
                            ));
                        }
                        report.rejected = true;
                        return Ok(report.finish());
                    }
                };
            let candidate = match parse_config(&candidate_yaml) {
                Ok(candidate) if candidate.is_full_v2() => candidate,
                _ => {
                    report.findings.push(ReviewFinding {
                        code: "REVIEW_CANDIDATE_INVALID", class: ReviewDisposition::Rejected,
                        field: "proxies".to_owned(), index: None, protocol: None,
                        message: "the merged candidate no longer parses as full-v2; no application is possible",
                    });
                    report.rejected = true;
                    return Ok(report.finish());
                }
            };
            report.profile = Some("full-v2");
            for (index, imported) in import_report.nodes.iter().enumerate() {
                let source_index = import_report
                    .source_indices
                    .get(index)
                    .copied()
                    .unwrap_or(index);
                if !run_protocol_supported(&imported.protocol) {
                    report.findings.push(ReviewFinding {
                        code: "PROTOCOL_NOT_EXECUTABLE", class: ReviewDisposition::ParseableOnly,
                        field: format!("items[{source_index}]"), index: Some(source_index),
                        protocol: Some(imported.protocol_name()),
                        message: "the item parses as a node, but this runtime cannot execute its protocol",
                    });
                    let mut node = ReviewNode::skipped(
                        index,
                        source_index,
                        imported,
                        "PROTOCOL_NOT_EXECUTABLE",
                    );
                    node.disposition = ReviewDisposition::ParseableOnly;
                    report.nodes.push(node);
                    continue;
                }
                let Some(proxy) = candidate.proxy_node(&imported.name) else {
                    report.findings.push(ReviewFinding {
                        code: "NODE_NOT_IN_CANDIDATE",
                        class: ReviewDisposition::Rejected,
                        field: format!("items[{source_index}]"),
                        index: Some(source_index),
                        protocol: Some(imported.protocol_name()),
                        message: "the imported node was not found in the reviewed candidate",
                    });
                    report.nodes.push(ReviewNode::skipped(
                        index,
                        source_index,
                        imported,
                        "NODE_NOT_IN_CANDIDATE",
                    ));
                    continue;
                };
                if !protocol_matches(&imported.protocol, proxy.protocol()) {
                    report.findings.push(ReviewFinding {
                        code: "PROTOCOL_MISMATCH",
                        class: ReviewDisposition::Rejected,
                        field: format!("items[{source_index}]"),
                        index: Some(source_index),
                        protocol: Some(imported.protocol_name()),
                        message:
                            "the materialized candidate protocol differs from the imported node",
                    });
                    report.nodes.push(ReviewNode::skipped(
                        index,
                        source_index,
                        imported,
                        "PROTOCOL_MISMATCH",
                    ));
                    continue;
                }
                let reviewed = review_parsed_proxy(index, source_index, proxy, trust, &mut report);
                report.nodes.push(reviewed);
            }
            let raw = RawFacts::scan(&candidate_yaml);
            let mut features = analyze_full_features(&candidate, &raw, trust, &mut report).0;
            analyze_full_rule_contexts(&candidate, &mut report);
            analyze_full_rule_targets(&candidate, trust, &mut report);
            let listeners = !candidate
                .profile()
                .map(|p| p.listeners().is_empty())
                .unwrap_or(true);
            features.push(feature(
                "listeners",
                listeners,
                if listeners {
                    ReviewDisposition::RequiresHost
                } else {
                    ReviewDisposition::Executable
                },
                if listeners {
                    "LISTENERS_REQUIRE_HOST"
                } else {
                    "NO_LISTENERS"
                },
                "listeners",
                if listeners {
                    "additional listeners are owned by the host"
                } else {
                    "no additional listeners declared"
                },
            ));
            feature_disposition(&features, &mut report);
            report.features = features;
            if report.rejected || report.requires_host {
                report.executable = false;
                report.executable_in_current_mode = false;
            }
            let mut diff = diff_full(
                &baseline_config,
                &candidate,
                "increments_generation",
                // An explicit Replace publishes a new generation even when the
                // replacement is byte-for-byte semantically identical.
                "increments_generation",
            );
            if report
                .nodes
                .iter()
                .any(|n| n.disposition == ReviewDisposition::Rejected)
            {
                report.rejected = true;
            }
            report = report.finish();
            report.applicable_for_apply =
                report.executable && !report.partial && !report.rejected && !report.requires_host;
            report.would_apply = report.applicable_for_apply;
            if !report.applicable_for_apply {
                diff.generation_effect = "not_applicable_not_published";
            }
            report.diff = Some(diff);
            Ok(report)
        }
        None => {
            let synthetic = review_import_nodes(&import_report, trust, &mut report)?;
            if synthetic.is_none() {
                report.rejected = true;
            }
            if report
                .nodes
                .iter()
                .any(|n| n.disposition == ReviewDisposition::Rejected)
            {
                report.rejected = true;
            }
            report.applicable_for_apply = false;
            report.would_apply = false;
            report.executable = false;
            report.executable_in_current_mode = false;
            Ok(report.finish())
        }
    }
}

fn static_runtime_code(code: &str) -> &'static str {
    match code {
        "IMPORT_NAME_COLLISION" => "IMPORT_NAME_COLLISION",
        "IMPORT_BASELINE_INVALID" => "IMPORT_BASELINE_INVALID",
        "IMPORT_SERIALIZATION_FAILED" => "IMPORT_SERIALIZATION_FAILED",
        "IMPORT_OPTION_UNSUPPORTED" => "IMPORT_OPTION_UNSUPPORTED",
        "IMPORT_NODE_INVALID" => "IMPORT_NODE_INVALID",
        _ => "REVIEW_CANDIDATE_REJECTED",
    }
}
/// Review either a configuration document or a subscription payload.
pub fn review_input(
    input: &[u8],
    baseline_yaml: Option<&str>,
    options: ImportOptions,
    collision: ImportCollisionPolicy,
    trust: &TrustAnchors,
) -> Result<ReviewReport, RuntimeError> {
    review_import(input, baseline_yaml, options, collision, trust)
}

/// Static, machine-readable statement of current offline compatibility.
pub fn compatibility_matrix() -> CompatibilityMatrix {
    CompatibilityMatrix {
        schema: COMPATIBILITY_MATRIX_SCHEMA,
        evaluation: "static-capability-declaration-not-live-io",
        protocols: vec![
            MatrixProtocol {
                protocol: "http", parse: "supported", runtime_transports: &["tcp"],
                supported_variants: &["no-auth", "basic-auth", "tls", "alpn-http/1.1"],
                unsupported_variants: &["skip-cert-verify", "non-tcp-transport", "other-alpn", "sni-or-alpn-without-tls"],
                note: "HTTP proxy nodes execute over TCP; TLS certificate verification cannot be disabled.",
            },
            MatrixProtocol {
                protocol: "socks5", parse: "supported", runtime_transports: &["tcp"],
                supported_variants: &["no-auth", "username-password", "tls", "alpn-http/1.1"],
                unsupported_variants: &["skip-cert-verify", "udp-associate", "other-alpn", "sni-or-alpn-without-tls"],
                note: "SOCKS5 nodes execute TCP CONNECT; UDP associate is not implemented.",
            },
            MatrixProtocol {
                protocol: "ss", parse: "supported", runtime_transports: &["tcp"],
                supported_variants: &["aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305"],
                unsupported_variants: &["aes-192-gcm", "chacha20-poly1305", "2022-eaad-ciphers", "plugins", "udp"],
                note: "Shadowsocks AEAD nodes execute over TCP; UDP relay and plugins are not implemented.",
            },
            MatrixProtocol {
                protocol: "trojan", parse: "supported", runtime_transports: &["tcp", "ws"],
                supported_variants: &["tls", "tcp+tls", "ws+tls", "alpn-http/1.1"],
                unsupported_variants: &["grpc", "non-tls", "other-alpn"],
                note: "Trojan requires TLS and supports TCP or WebSocket transport.",
            },
            MatrixProtocol {
                protocol: "vless", parse: "supported", runtime_transports: &["tcp", "ws"],
                supported_variants: &["none-flow", "tcp", "ws", "tls", "no-tls", "alpn-http/1.1"],
                unsupported_variants: &["xtls-rprx-vision", "grpc", "h2", "other-alpn", "sni-or-alpn-without-tls"],
                note: "VLESS flow must be none; TCP and WebSocket are executable; gRPC and H2 are not.",
            },
            MatrixProtocol {
                protocol: "vmess", parse: "supported", runtime_transports: &[],
                supported_variants: &[], unsupported_variants: &["runtime-execution"],
                note: "VMess configuration is parseable only; it has no executable route plan in this runtime.",
            },
            MatrixProtocol {
                protocol: "wireguard", parse: "supported", runtime_transports: &[],
                supported_variants: &[], unsupported_variants: &["runtime-execution"],
                note: "WireGuard configuration is parseable only; no executable runtime is provided.",
            },
            MatrixProtocol {
                protocol: "hysteria2", parse: "supported", runtime_transports: &[],
                supported_variants: &[], unsupported_variants: &["runtime-execution"],
                note: "Hysteria2 configuration is parseable only; no executable runtime is provided.",
            },
            MatrixProtocol {
                protocol: "tuic", parse: "supported", runtime_transports: &[],
                supported_variants: &[], unsupported_variants: &["runtime-execution"],
                note: "TUIC configuration is parseable only; no executable runtime is provided.",
            },
            MatrixProtocol {
                protocol: "anytls", parse: "supported", runtime_transports: &[],
                supported_variants: &[], unsupported_variants: &["runtime-execution"],
                note: "AnyTLS configuration is parseable only; no executable runtime is provided.",
            },
        ],
        config_features: vec![
            MatrixFeature { feature: "external_controller", field: "external-controller", class: "requires_host", code: "HOST_MANAGED_CONTROL_PLANE", detail: "Host owns management listeners; review never opens a listener." },
            MatrixFeature { feature: "redir_port", field: "redir-port", class: "rejected", code: "REDIR_PORT_UNSUPPORTED", detail: "Transparent redirect listeners are unsupported and never silently enabled." },
            MatrixFeature { feature: "tun", field: "tun.enable", class: "requires_host", code: "TUN_ENABLE_REQUIRES_HOST", detail: "TUN device creation, VPN authorization and routing belong to the host." },
            MatrixFeature { feature: "allow_lan", field: "allow-lan", class: "rejected", code: "ALLOW_LAN_REFUSED", detail: "Non-loopback LAN exposure is refused; loopback-only remains the default." },
            MatrixFeature { feature: "providers", field: "rule-providers/proxy-providers", class: "requires_host", code: "PROVIDERS_REQUIRE_HOST", detail: "Provider fetching and conversion are host responsibilities; offline review performs no fetch." },
            MatrixFeature { feature: "authentication", field: "authentication", class: "executable", code: "AUTHENTICATION_EXECUTABLE", detail: "Inbound authentication is executable only in full-v2 and is omitted from review output." },
            MatrixFeature { feature: "dns", field: "dns", class: "requires_host_or_executable", code: "DNS_EXECUTABLE", detail: "DNS is built offline without lookups; unsupported resolver features require host handling." },
            MatrixFeature { feature: "rule_order", field: "rules", class: "rejected_or_executable", code: "ORDERED_TERMINAL_MATCH", detail: "Rules must remain ordered and end in exactly one terminal MATCH." },
            MatrixFeature { feature: "default_action", field: "rules[last]", class: "rejected_or_executable", code: "DEFAULT_ACTION_DIRECT", detail: "The terminal MATCH action is explicit; unsupported defaults are refused." },
            MatrixFeature { feature: "listeners", field: "listeners", class: "requires_host", code: "LISTENERS_REQUIRE_HOST", detail: "Additional inbound listeners require host handling and are not opened by review." },
        ],
        limits: vec![
            MatrixLimit { item: "config_bytes", value: yone_core::MAX_CONFIG_BYTES, unit: "bytes", note: "Maximum UTF-8 configuration size; larger input is rejected before routing or activation." },
            MatrixLimit { item: "proxy_nodes", value: yone_core::MAX_PROXIES, unit: "nodes", note: "Maximum proxy entries in a full-v2 configuration; imported additions beyond this bound are rejected." },
            MatrixLimit { item: "import_nodes", value: yone_import::MAX_NODES, unit: "nodes", note: "Maximum subscription entries accepted by the importer before applying full-v2 capacity bounds." },
            MatrixLimit { item: "import_input_bytes", value: yone_import::MAX_INPUT_BYTES, unit: "bytes", note: "Maximum already-fetched subscription bytes accepted for offline review." },
        ],
        unchanged: vec![
            "legacy config parsing and decision semantics",
            "preview_config redaction and schema",
            "import_preview schema and strict/collect item behavior",
            "existing FFI methods and error code meanings",
            "explicit FullEngine::apply_import application path",
            "TUN and UDP runtime capability flags remain false",
            "review never performs DNS resolution, dialing, activation or file writes",
        ],
    }
}
