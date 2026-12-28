//! `yone-import` — offline, bounded subscription and share-link import.
//!
//! This crate performs no network I/O and never writes logs. It decodes a
//! single already-fetched subscription or proxy payload into a typed node model
//! or renders an explicit Clash-compatible `proxies:` YAML fragment.
//!
//! Supported formats: plain share/plain-proxy URI lists, a single URI, whole-
//! payload base64/base64url wrapping (at most [`MAX_BASE64_LAYERS`] layers),
//! SIP008 JSON, and Clash/mihomo YAML documents with a `proxies:` list.
//!
//! Policy: the default mode is strict — any malformed item rejects the entire
//! import with a stable [`ImportError`] code and no echoed input. With
//! [`ItemErrorPolicy::Collect`], item-level failures are recorded as
//! [`RejectedItem`] indices/codes while valid nodes are kept. Structural and
//! limit errors always fail the whole call. Certificate-verification bypass
//! (`allowInsecure`, `skip-cert-verify: true`, ...) is always rejected.

mod base64;
pub mod error;
pub mod model;
mod sip008;
mod structured;
mod uri;
mod yaml;

pub use error::{ImportError, RejectedItem};
pub use model::{
    render_proxies_yaml, GrpcConfig, HttpProxyConfig, Hysteria2Config, Hysteria2Obfs, ImportedNode,
    ProtocolKind, ProxyAuth, ProxyProtocol, RealityConfig, SecretString, ShadowsocksConfig,
    ShadowsocksPlugin, Socks5Config, TlsConfig, Transport, TrojanConfig, TuicAuth, TuicConfig,
    VlessConfig, VmessConfig, WebSocketConfig,
};
use std::collections::HashSet;
use std::fmt;

/// Maximum accepted input size in bytes (4 MiB).
pub const MAX_INPUT_BYTES: usize = 4 * 1024 * 1024;
/// Maximum number of nodes / candidate entries accepted from one input.
pub const MAX_NODES: usize = 4096;
/// Maximum bytes in one URI-list line (including comment/blank lines).
pub const MAX_LINE_BYTES: usize = 64 * 1024;
/// Maximum bytes in a node name.
pub const MAX_NAME_BYTES: usize = 256;
/// Maximum query parameters in a single URI.
pub const MAX_QUERY_PARAMS: usize = 64;
/// Maximum raw query string bytes in a single URI.
pub const MAX_QUERY_BYTES: usize = 8 * 1024;
/// Maximum whole-payload base64 wrapping layers.
pub const MAX_BASE64_LAYERS: u8 = 2;
/// Maximum structured (YAML/JSON) nesting depth.
pub const MAX_YAML_DEPTH: usize = 32;
/// Maximum YAML alias indicators in one document.
pub const MAX_YAML_ALIASES: usize = 32;
/// Maximum YAML anchor indicators in one document.
pub const MAX_YAML_ANCHORS: usize = 64;
/// Maximum YAML/JSON value nodes in one structured document.
pub const MAX_STRUCTURED_NODES: usize = 262_144;
/// Maximum bytes in a credential field.
pub const MAX_CREDENTIAL_BYTES: usize = 4096;
pub(crate) const MAX_PATH_BYTES: usize = 2048;
pub(crate) const MAX_PLUGIN_OPTS_BYTES: usize = 2048;

/// Detected source format.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ImportFormat {
    /// Clash / mihomo YAML document with a `proxies:` list.
    ClashYaml,
    /// A newline-separated list of URI or plain proxy lines.
    PlainUriList,
    /// A single URI line (with no other non-comment lines).
    SingleUri,
    /// Whole input was wrapped in one or more bounded base64 layers.
    Base64Wrapped,
    /// SIP008 JSON (`version` 1, `servers` array).
    Sip008Json,
}

impl ImportFormat {
    /// Stable machine-readable label.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::ClashYaml => "clash-yaml",
            Self::PlainUriList => "plain-uri-list",
            Self::SingleUri => "single-uri",
            Self::Base64Wrapped => "base64-wrapped",
            Self::Sip008Json => "sip008-json",
        }
    }
}

impl fmt::Display for ImportFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// What to do when an individual entry inside a structurally valid document
/// fails validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ItemErrorPolicy {
    /// Reject the entire import with the first item error.
    #[default]
    RejectAll,
    /// Keep valid entries and record failed entry ordinals/codes in
    /// [`ImportReport::rejected`]. If no valid node remains, the call still
    /// fails with [`ImportError::NoNodes`].
    Collect,
}

/// Options for [`import_subscription_with_options`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ImportOptions {
    pub item_error_policy: ItemErrorPolicy,
}

impl ImportOptions {
    pub fn strict() -> Self {
        Self {
            item_error_policy: ItemErrorPolicy::RejectAll,
        }
    }

    pub fn collect() -> Self {
        Self {
            item_error_policy: ItemErrorPolicy::Collect,
        }
    }
}

/// Result of a successful import.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportReport {
    /// Outer detected format. For base64 payloads this is `Base64Wrapped`.
    pub format: ImportFormat,
    /// Number of whole-payload base64 layers removed (0 when not wrapped).
    pub base64_layers: u8,
    /// Format of the decoded inner payload when `format == Base64Wrapped`.
    pub inner_format: Option<ImportFormat>,
    /// Validated nodes in source order with unique names.
    pub nodes: Vec<ImportedNode>,
    /// Original zero-based item positions of `nodes` before rejected entries were skipped.
    pub source_indices: Vec<usize>,
    /// Rejected entries in collect mode (always empty in strict mode).
    pub rejected: Vec<RejectedItem>,
}

impl ImportReport {
    /// Render the imported nodes as a Clash-compatible `proxies:` YAML fragment.
    pub fn render_proxies_yaml(&self) -> Result<String, ImportError> {
        render_proxies_yaml(&self.nodes)
    }

    /// True when the payload required whole-payload base64 unwrapping.
    pub fn was_base64_wrapped(&self) -> bool {
        self.format == ImportFormat::Base64Wrapped
    }
}

/// Strict, default-policy import.
pub fn import_subscription(input: &[u8]) -> Result<ImportReport, ImportError> {
    import_subscription_with_options(input, ImportOptions::default())
}

/// Import that keeps valid entries and records rejected ones in the report.
pub fn import_subscription_collect(input: &[u8]) -> Result<ImportReport, ImportError> {
    import_subscription_with_options(input, ImportOptions::collect())
}

/// Import with explicit item-error policy.
pub fn import_subscription_with_options(
    input: &[u8],
    options: ImportOptions,
) -> Result<ImportReport, ImportError> {
    if input.len() > MAX_INPUT_BYTES {
        return Err(ImportError::InputTooLarge);
    }
    if input.is_empty() {
        return Err(ImportError::EmptyInput);
    }
    let text = std::str::from_utf8(input).map_err(|_| ImportError::InvalidUtf8)?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    validate_controls(text)?;
    if trim_ascii(text).is_empty() {
        return Err(ImportError::EmptyInput);
    }

    // Bounded whole-payload base64 unwrapping. Trimmed content that starts as
    // JSON or YAML is never decoded, and decoded content is re-checked for
    // UTF-8/control validity before the next layer.
    let mut layers: u8 = 0;
    let mut current = text.to_owned();
    loop {
        let trimmed = trim_ascii(&current);
        if trimmed.is_empty() {
            return Err(ImportError::EmptyInput);
        }
        if trimmed.starts_with('{')
            || trimmed.starts_with('[')
            || structured::looks_like_yaml(trimmed)
        {
            break;
        }
        if base64::looks_like_base64_wrapper(trimmed) {
            if layers >= MAX_BASE64_LAYERS {
                return Err(ImportError::Base64NestingLimit);
            }
            let decoded = base64::decode_base64(trimmed)?;
            layers += 1;
            let decoded_text = String::from_utf8(decoded).map_err(|_| ImportError::InvalidUtf8)?;
            let decoded_text = decoded_text
                .strip_prefix('\u{feff}')
                .unwrap_or(&decoded_text);
            validate_controls(decoded_text)?;
            if trim_ascii(decoded_text).is_empty() {
                return Err(ImportError::EmptyInput);
            }
            current = decoded_text.to_owned();
            continue;
        }
        break;
    }

    let trimmed = trim_ascii(&current);
    if trimmed.is_empty() {
        return Err(ImportError::EmptyInput);
    }
    let (inner_format, items) = if trimmed.starts_with('{') || trimmed.starts_with('[') {
        let items = sip008::parse_sip008_json(trimmed)?;
        (ImportFormat::Sip008Json, items)
    } else if structured::looks_like_yaml(trimmed) {
        let items = yaml::parse_clash_yaml(trimmed)?;
        (ImportFormat::ClashYaml, items)
    } else {
        let (format, items) = parse_uri_text(trimmed)?;
        (format, items)
    };

    let mut nodes = Vec::new();
    let mut source_indices = Vec::new();
    let mut rejected = Vec::new();
    for (index, item) in items.into_iter().enumerate() {
        match item {
            Ok(node) => {
                nodes.push(node);
                source_indices.push(index);
            }
            Err(error) => match options.item_error_policy {
                ItemErrorPolicy::RejectAll => return Err(error),
                ItemErrorPolicy::Collect => rejected.push(RejectedItem { index, error }),
            },
        }
    }
    if nodes.is_empty() {
        return Err(ImportError::NoNodes);
    }
    deduplicate_names(&mut nodes);
    let (format, inner_format) = if layers > 0 {
        (ImportFormat::Base64Wrapped, Some(inner_format))
    } else {
        (inner_format, None)
    };
    Ok(ImportReport {
        format,
        base64_layers: layers,
        inner_format,
        nodes,
        source_indices,
        rejected,
    })
}

/// Parsed top-level facts used by the offline reviewer to classify a
/// configuration document without guessing from individual lines.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DocumentFacts {
    pub keys: Vec<String>,
    pub nonempty_keys: Vec<String>,
    pub tun_enabled: bool,
    pub allow_lan_enabled: bool,
}

/// Decoded payload class before item parsing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PayloadClass {
    /// A structured document with fields beyond a bare `proxies` list.
    Config { decoded: String, base64_layers: u8 },
    /// A node-only payload (URI list, SIP008, or a single `proxies` mapping).
    Subscription,
}

/// Bounded decode plus structural classification of one import/review payload.
/// Structured YAML/JSON maps with configuration marker keys are configuration
/// documents; bare `proxies`, SIP008 JSON and URI lists remain node imports.
pub fn classify_payload(input: &[u8]) -> Result<PayloadClass, ImportError> {
    if input.len() > MAX_INPUT_BYTES {
        return Err(ImportError::InputTooLarge);
    }
    if input.is_empty() {
        return Err(ImportError::EmptyInput);
    }
    let text = std::str::from_utf8(input).map_err(|_| ImportError::InvalidUtf8)?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    validate_controls(text)?;
    if trim_ascii(text).is_empty() {
        return Err(ImportError::EmptyInput);
    }
    let mut layers: u8 = 0;
    let mut current = text.to_owned();
    loop {
        let trimmed = trim_ascii(&current);
        if trimmed.is_empty() {
            return Err(ImportError::EmptyInput);
        }
        if trimmed.starts_with('{')
            || trimmed.starts_with('[')
            || structured::looks_like_yaml(trimmed)
        {
            break;
        }
        if base64::looks_like_base64_wrapper(trimmed) {
            if layers >= MAX_BASE64_LAYERS {
                return Err(ImportError::Base64NestingLimit);
            }
            let decoded = base64::decode_base64(trimmed)?;
            layers += 1;
            let decoded_text = String::from_utf8(decoded).map_err(|_| ImportError::InvalidUtf8)?;
            let decoded_text = decoded_text
                .strip_prefix('\u{feff}')
                .unwrap_or(&decoded_text);
            validate_controls(decoded_text)?;
            if trim_ascii(decoded_text).is_empty() {
                return Err(ImportError::EmptyInput);
            }
            current = decoded_text.to_owned();
            continue;
        }
        break;
    }
    let trimmed = trim_ascii(&current);
    if trimmed.starts_with('{') || trimmed.starts_with('[') {
        let is_configuration = match structured::parse_json_document(trimmed) {
            Ok(structured::Val::Map(entries)) => entries.iter().any(|(key, _)| {
                matches!(
                    key.to_ascii_lowercase().as_str(),
                    "yone-profile"
                        | "mode"
                        | "mixed-port"
                        | "bind-address"
                        | "allow-lan"
                        | "log-level"
                        | "rules"
                        | "dns"
                        | "tun"
                        | "listeners"
                        | "authentication"
                        | "rule-providers"
                        | "proxy-providers"
                        | "select-groups"
                )
            }),
            _ => false,
        };
        if !is_configuration {
            return Ok(PayloadClass::Subscription);
        }
        return Ok(PayloadClass::Config {
            decoded: current,
            base64_layers: layers,
        });
    }
    if structured::looks_like_yaml(trimmed) {
        let is_bare_proxies = match structured::parse_yaml_document(trimmed) {
            Ok(structured::Val::Map(entries)) => {
                entries.len() == 1 && entries[0].0.eq_ignore_ascii_case("proxies")
            }
            _ => false,
        };
        if !is_bare_proxies {
            return Ok(PayloadClass::Config {
                decoded: current,
                base64_layers: layers,
            });
        }
    }
    Ok(PayloadClass::Subscription)
}

/// Extract semantic top-level facts from a structured YAML or JSON document.
/// Returns `None` when the document cannot be parsed structurally; callers
/// must then fall back to their existing fail-closed error path rather than
/// guessing permissions from raw lines.
pub fn semantic_document_facts(source: &str) -> Option<DocumentFacts> {
    let trimmed = trim_ascii(source.strip_prefix('\u{feff}').unwrap_or(source));
    let value = if trimmed.starts_with('{') {
        structured::parse_json_document(trimmed).ok()?
    } else {
        structured::parse_yaml_document(trimmed).ok()?
    };
    let entries = match value {
        structured::Val::Map(entries) => entries,
        _ => return None,
    };
    let mut facts = DocumentFacts::default();
    for (key, value) in &entries {
        let lower = key.to_ascii_lowercase();
        facts.keys.push(lower.clone());
        if !value_is_empty(value) {
            facts.nonempty_keys.push(lower.clone());
        }
        if lower == "tun" {
            facts.tun_enabled = match value {
                structured::Val::Map(fields) => fields
                    .iter()
                    .find(|(name, _)| name.eq_ignore_ascii_case("enable"))
                    .is_some_and(|(_, enabled)| truthy(enabled)),
                other => truthy(other),
            };
        } else if lower == "allow-lan" {
            facts.allow_lan_enabled = truthy(value);
        }
    }
    Some(facts)
}

fn value_is_empty(value: &structured::Val) -> bool {
    match value {
        structured::Val::Null => true,
        structured::Val::Str(text) => text.is_empty(),
        structured::Val::Seq(items) => items.is_empty(),
        structured::Val::Map(entries) => entries.is_empty(),
        _ => false,
    }
}

fn truthy(value: &structured::Val) -> bool {
    match value {
        structured::Val::Bool(flag) => *flag,
        structured::Val::Int(number) => *number != 0,
        structured::Val::UInt(number) => *number != 0,
        structured::Val::Str(text) => matches!(
            text.to_ascii_lowercase().as_str(),
            "true" | "yes" | "on" | "1"
        ),
        _ => false,
    }
}

fn trim_ascii(s: &str) -> &str {
    s.trim_matches(|c: char| c.is_ascii_whitespace())
}

fn validate_controls(text: &str) -> Result<(), ImportError> {
    if text
        .chars()
        .any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
    {
        return Err(ImportError::ControlCharacter);
    }
    Ok(())
}

type ItemResults = Vec<Result<ImportedNode, ImportError>>;

fn parse_uri_text(trimmed: &str) -> Result<(ImportFormat, ItemResults), ImportError> {
    let mut entries: Vec<&str> = Vec::new();
    for raw_line in trimmed.split('\n') {
        let no_cr = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if no_cr.len() > MAX_LINE_BYTES {
            return Err(ImportError::LineTooLong);
        }
        let line = no_cr.trim_matches([' ', '\t', '\r']);
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        entries.push(line);
    }
    if entries.is_empty() {
        return Err(ImportError::NoNodes);
    }
    if entries.len() > MAX_NODES {
        return Err(ImportError::TooManyNodes);
    }
    let format = if entries.len() == 1 && entries[0].contains("://") {
        ImportFormat::SingleUri
    } else {
        ImportFormat::PlainUriList
    };
    let items = entries
        .into_iter()
        .map(|line| uri::parse_uri_line(line).map(uri::ParsedNode::into_imported))
        .collect();
    Ok((format, items))
}

fn truncate_utf8(base: &str, max: usize) -> &str {
    if base.len() <= max {
        return base;
    }
    let mut end = max;
    while end > 0 && !base.is_char_boundary(end) {
        end -= 1;
    }
    &base[..end]
}

fn deduplicate_names(nodes: &mut [ImportedNode]) {
    let mut used: HashSet<String> = HashSet::with_capacity(nodes.len());
    for node in nodes.iter_mut() {
        let base = truncate_utf8(&node.name, MAX_NAME_BYTES).to_owned();
        if used.contains(&base) {
            let mut suffix: u64 = 2;
            loop {
                let tag = format!(" ({})", suffix);
                let keep = MAX_NAME_BYTES.saturating_sub(tag.len());
                let prefix = truncate_utf8(&base, keep);
                let candidate = format!("{}{}", prefix, tag);
                if used.insert(candidate.clone()) {
                    node.name = candidate;
                    break;
                }
                suffix = suffix.saturating_add(1);
                if suffix == u64::MAX {
                    // Unreachable for a bounded node count; keeps the loop total.
                    node.name = base.clone();
                    break;
                }
            }
        } else {
            used.insert(base.clone());
            node.name = base;
        }
    }
}
