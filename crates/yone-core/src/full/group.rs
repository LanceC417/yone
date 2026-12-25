//! Proxy groups and deterministic, I/O-free selection planning for full-v2.

use super::FullProfile;
use crate::full::proxy::ProxyNode;
use crate::full::regex::SafeRegex;
use crate::{get, valid_named_outbound_name, ConfigError, Mapping, RouteError, Value};
use std::collections::{BTreeMap, BTreeSet};

pub const MAX_PROXY_GROUPS: usize = 256;
pub const MAX_GROUP_MEMBERS: usize = 256;
pub const MAX_IDLE_HEALTH_INTERVAL: u64 = 86400;
pub const MAX_HEALTH_INTERVAL_MS: u64 = 86_400_000;
pub const MAX_HEALTH_TIMEOUT_MS: u64 = 600_000;
pub const MAX_EXPECTED_STATUS_LEN: usize = 127;
pub const MAX_HEALTH_CONSECUTIVE_FAILURES: u8 = 255;
pub const MAX_HEALTH_HEADERS: usize = 16;
pub const MAX_HEALTH_HEADER_NAME_BYTES: usize = 64;
pub const MAX_HEALTH_HEADER_VALUE_BYTES: usize = 1024;
pub const MAX_HEALTH_HEADER_BYTES: usize = 8192;
pub const MAX_HEALTH_EXPECTED_BODY_BYTES: usize = 1024;
pub const MIN_HEALTH_EXPECTED_BODY_BASE64_ENCODED_BYTES: usize = 4;
pub const MAX_HEALTH_EXPECTED_BODY_BASE64_ENCODED_BYTES: usize = 1368;
pub const MIN_HEALTH_EXPECTED_BODY_PREFIX_BYTES: usize = 1;
pub const MIN_HEALTH_REQUEST_BODY_BYTES: usize = 1;
pub const MAX_HEALTH_REQUEST_BODY_BYTES: usize = 1024;
pub const MIN_HEALTH_REQUEST_BODY_BASE64_ENCODED_BYTES: usize = 4;
pub const MAX_HEALTH_REQUEST_BODY_BASE64_ENCODED_BYTES: usize = 1368;
pub const MAX_HEALTH_HOST_HEADER_BYTES: usize = 255;
pub const MAX_HEALTH_USER_AGENT_BYTES: usize = 1024;
pub const MAX_HEALTH_TLS_SERVER_NAME_BYTES: usize = 253;
pub const MAX_HEALTH_CHUNKED_BODY_WIRE_BYTES: usize = 8192;
pub const DEFAULT_HEALTH_MAX_RESPONSE_HEAD_BYTES: usize = 16 * 1024;
pub const MIN_HEALTH_MAX_RESPONSE_HEAD_BYTES: usize = 256;
pub const MAX_HEALTH_MAX_RESPONSE_HEAD_BYTES: usize = 65_536;
pub const MIN_HEALTH_MAX_RESPONSE_HEADER_FIELDS: usize = 1;
pub const MAX_HEALTH_MAX_RESPONSE_HEADER_FIELDS: usize = 256;

const RESERVED_HEALTH_HEADERS: [&str; 12] = [
    "host",
    "user-agent",
    "accept",
    "connection",
    "content-length",
    "transfer-encoding",
    "proxy-authorization",
    "proxy-connection",
    "keep-alive",
    "te",
    "trailer",
    "upgrade",
];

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

/// Final HTTP statuses accepted as a live health probe. This is a bounded
/// bitset over 200..=599, so ranges cannot allocate or overflow. Omission
/// keeps Yone's existing fail-closed 2xx policy rather than matching every
/// response: only an explicit `*` selects all final statuses. Interim 1xx and
/// nonstandard statuses outside 200..=599 never count as alive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExpectedStatus {
    bits: [u64; 7],
}

impl Default for ExpectedStatus {
    fn default() -> Self {
        Self::range(200, 299)
    }
}

impl ExpectedStatus {
    const FIRST: u16 = 200;
    const LAST: u16 = 599;

    pub fn matches(self, status: u16) -> bool {
        (Self::FIRST..=Self::LAST).contains(&status) && {
            let index = usize::from(status - Self::FIRST);
            (self.bits[index / 64] & (1u64 << (index % 64))) != 0
        }
    }

    fn range(first: u16, last: u16) -> Self {
        let mut out = Self { bits: [0; 7] };
        for status in first..=last {
            out.insert(status);
        }
        out
    }

    fn insert(&mut self, status: u16) {
        let index = usize::from(status - Self::FIRST);
        self.bits[index / 64] |= 1u64 << (index % 64);
    }

    fn parse_str(raw: &str) -> Option<Self> {
        if raw.is_empty() || raw.len() > MAX_EXPECTED_STATUS_LEN {
            return None;
        }
        let code = |part: &str| -> Option<u16> {
            if part.len() != 3 || !part.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            let value = part.parse::<u16>().ok()?;
            (Self::FIRST..=Self::LAST).contains(&value).then_some(value)
        };
        if raw == "*" {
            return Some(Self::range(Self::FIRST, Self::LAST));
        }
        let mut out = Self { bits: [0; 7] };
        for term in raw.split('/') {
            let (first, last) = match term.split_once('-') {
                Some((first, last)) => (code(first)?, code(last)?),
                None => {
                    let status = code(term)?;
                    (status, status)
                }
            };
            if first > last {
                return None;
            }
            for status in first..=last {
                out.insert(status);
            }
        }
        Some(out)
    }

    fn parse_value(value: &Value) -> Option<Self> {
        match value {
            Value::Number(number) => number
                .as_u64()
                .and_then(|code| u16::try_from(code).ok())
                .filter(|code| (Self::FIRST..=Self::LAST).contains(code))
                .map(Self::range_code),
            Value::String(raw) => Self::parse_str(raw),
            _ => None,
        }
    }

    fn range_code(code: u16) -> Self {
        Self::range(code, code)
    }
}

/// HTTP method sent for each health probe attempt. Omission or `null` selects
/// `GET`; explicit YAML strings must be exactly `GET`, `HEAD`, `OPTIONS` or
/// `POST`. A `POST` probe sends `Content-Length: 0` by default and may carry
/// one explicitly configured, bounded static request body; other methods never
/// send a request body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HealthProbeMethod {
    Get,
    Head,
    Options,
    Post,
}

impl HealthProbeMethod {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Head => "HEAD",
            Self::Options => "OPTIONS",
            Self::Post => "POST",
        }
    }

    fn parse(value: Option<&Value>) -> Option<Self> {
        match value {
            None | Some(Value::Null) => Some(Self::Get),
            Some(Value::String(raw)) if raw == "GET" => Some(Self::Get),
            Some(Value::String(raw)) if raw == "HEAD" => Some(Self::Head),
            Some(Value::String(raw)) if raw == "OPTIONS" => Some(Self::Options),
            Some(Value::String(raw)) if raw == "POST" => Some(Self::Post),
            _ => None,
        }
    }
}

/// Health-check settings. They are configuration only: the core never probes
/// URLs. A runtime feeds observed health into GroupInput instead.
/// One caller-supplied extra HTTP health-probe header. The value is exposed
/// explicitly through `value()` and omitted from `Debug`; probe summaries
/// never report configured headers.
#[derive(Clone, PartialEq, Eq)]
pub struct HealthHeader {
    name: String,
    value: String,
}

impl HealthHeader {
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Explicitly exposes the configured field value, which may contain a secret.
    pub fn value(&self) -> &str {
        &self.value
    }
}

impl std::fmt::Debug for HealthHeader {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("HealthHeader")
            .field("name", &self.name)
            .field("value", &"<redacted>")
            .finish()
    }
}

/// One configured assertion on a response header returned by a health probe.
/// Names match ignoring ASCII case and response values ignore surrounding OWS.
/// Values compare byte-for-byte after trimming and are omitted from `Debug`;
/// probe summaries never report configured assertions.
#[derive(Clone, PartialEq, Eq)]
pub struct HealthExpectedHeader {
    name: String,
    value: String,
}

impl HealthExpectedHeader {
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Explicitly exposes the configured expected value, which is omitted
    /// from `Debug` and all health snapshots.
    pub fn value(&self) -> &str {
        &self.value
    }
}

impl std::fmt::Debug for HealthExpectedHeader {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("HealthExpectedHeader")
            .field("name", &self.name)
            .field("value", &"<redacted>")
            .finish()
    }
}

/// One exact, bounded response entity-body expectation for a health probe.
/// The configured UTF-8 bytes are compared without normalization and omitted
/// from `Debug`; snapshots never report configured assertions.
#[derive(Clone, PartialEq, Eq)]
pub struct HealthExpectedBody {
    value: String,
}

impl HealthExpectedBody {
    /// Explicitly exposes the configured expectation, which is omitted from
    /// `Debug` and all health snapshots.
    pub fn value(&self) -> &str {
        &self.value
    }
}

impl std::fmt::Debug for HealthExpectedBody {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("HealthExpectedBody")
            .field("value", &"<redacted>")
            .finish()
    }
}

/// One bounded, nonempty response-entity-body prefix expectation for a health
/// probe. Configured UTF-8 bytes are compared without normalization and omitted
/// from `Debug`; snapshots never report configured assertions.
#[derive(Clone, PartialEq, Eq)]
pub struct HealthExpectedBodyPrefix {
    value: String,
}

impl HealthExpectedBodyPrefix {
    /// Explicitly exposes the configured prefix, which is omitted from `Debug`
    /// and all health snapshots.
    pub fn value(&self) -> &str {
        &self.value
    }
}

impl std::fmt::Debug for HealthExpectedBodyPrefix {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("HealthExpectedBodyPrefix")
            .field("value", &"<redacted>")
            .finish()
    }
}

/// One bounded, nonempty static request entity sent with a POST health probe.
/// Its configured UTF-8 bytes are exposed explicitly through `value()` and
/// omitted from `Debug`; snapshots never report the request body.
#[derive(Clone, PartialEq, Eq)]
pub struct HealthRequestBody {
    value: String,
}

impl HealthRequestBody {
    /// Explicitly exposes the configured request bytes, which may contain a
    /// secret and are omitted from `Debug` and all health snapshots.
    pub fn value(&self) -> &str {
        &self.value
    }
}

impl std::fmt::Debug for HealthRequestBody {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("HealthRequestBody")
            .field("value", &"<redacted>")
            .finish()
    }
}

/// One bounded, nonempty static request entity sent with a POST health probe,
/// decoded once from canonical padded standard Base64 during configuration.
/// `bytes()` exposes the raw decoded bytes explicitly; `Debug` and snapshots
/// omit them. The bytes may contain NUL, CR/LF or non-UTF-8 octets.
#[derive(Clone, PartialEq, Eq)]
pub struct HealthRequestBodyBase64 {
    bytes: Vec<u8>,
}

impl HealthRequestBodyBase64 {
    /// Explicitly exposes the decoded request bytes, which may contain a
    /// secret and are omitted from `Debug` and all health snapshots.
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
}

impl std::fmt::Debug for HealthRequestBodyBase64 {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("HealthRequestBodyBase64")
            .field("bytes", &"<redacted>")
            .finish()
    }
}

/// One bounded, nonempty static exact response entity expected for a health
/// probe, decoded once from canonical padded standard Base64 during
/// configuration. `bytes()` exposes the raw expected bytes explicitly;
/// `Debug` and snapshots omit them. The bytes may contain NUL, CR/LF or
/// non-UTF-8 octets.
#[derive(Clone, PartialEq, Eq)]
pub struct HealthExpectedBodyBase64 {
    bytes: Vec<u8>,
}

impl HealthExpectedBodyBase64 {
    /// Explicitly exposes the decoded expected response bytes, which are
    /// omitted from `Debug` and all health snapshots.
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
}

impl std::fmt::Debug for HealthExpectedBodyBase64 {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("HealthExpectedBodyBase64")
            .field("bytes", &"<redacted>")
            .finish()
    }
}

/// One bounded, nonempty static response entity prefix expected for a health
/// probe, decoded once from canonical padded standard Base64 during
/// configuration. `bytes()` exposes the raw expected prefix explicitly;
/// `Debug` and snapshots omit it. Matching compares only those leading bytes
/// exactly, without chunked decoding or ASCII case folding.
#[derive(Clone, PartialEq, Eq)]
pub struct HealthExpectedBodyBase64Prefix {
    bytes: Vec<u8>,
}

impl HealthExpectedBodyBase64Prefix {
    /// Explicitly exposes the decoded expected response prefix bytes, which
    /// are omitted from `Debug` and all health snapshots.
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
}

impl std::fmt::Debug for HealthExpectedBodyBase64Prefix {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("HealthExpectedBodyBase64Prefix")
            .field("bytes", &"<redacted>")
            .finish()
    }
}

/// One bounded, nonempty static override for the Host request field sent with
/// a health probe. `value()` exposes the configured bytes; `Debug` and probe
/// snapshots omit them. It never changes the connection target or TLS identity.
#[derive(Clone, PartialEq, Eq)]
pub struct HealthHostHeader {
    value: String,
}

impl HealthHostHeader {
    /// Explicitly exposes the configured Host field value, which is omitted
    /// from `Debug` and all health snapshots.
    pub fn value(&self) -> &str {
        &self.value
    }
}

impl std::fmt::Debug for HealthHostHeader {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("HealthHostHeader")
            .field("value", &"<redacted>")
            .finish()
    }
}

/// One bounded, nonempty static override for the User-Agent request field
/// sent with a health probe. `value()` exposes the configured bytes; `Debug`
/// and probe snapshots omit them. It never changes the request method,
/// connection target, other headers or response assertions.
#[derive(Clone, PartialEq, Eq)]
pub struct HealthUserAgent {
    value: String,
}

impl HealthUserAgent {
    /// Explicitly exposes the configured User-Agent field value, which is
    /// omitted from `Debug` and all health snapshots.
    pub fn value(&self) -> &str {
        &self.value
    }
}

impl std::fmt::Debug for HealthUserAgent {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("HealthUserAgent")
            .field("value", &"<redacted>")
            .finish()
    }
}

/// One bounded, nonempty static TLS server name for HTTPS health probes.
/// `value()` exposes the configured name; `Debug` and snapshots omit it.
/// It changes only the TLS SNI and certificate-verification identity, never
/// the dial target or HTTP Host field.
#[derive(Clone, PartialEq, Eq)]
pub struct HealthTlsServerName {
    value: String,
}

impl HealthTlsServerName {
    /// Explicitly exposes the configured TLS server name, which is omitted
    /// from `Debug` and all health snapshots.
    pub fn value(&self) -> &str {
        &self.value
    }
}

impl std::fmt::Debug for HealthTlsServerName {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("HealthTlsServerName")
            .field("value", &"<redacted>")
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HealthCheck {
    pub url: String,
    /// HTTP method used for each probe attempt; never redirects or retries.
    pub method: HealthProbeMethod,
    /// Optional bounded static POST request entity. Only valid with `POST`;
    /// absence keeps the zero-length `Content-Length: 0` framing unchanged.
    pub request_body: Option<HealthRequestBody>,
    /// Optional bounded static POST request entity decoded from canonical
    /// padded standard Base64. Only valid with `POST` and mutually exclusive
    /// with `request_body`; absence leaves existing request bytes unchanged.
    pub request_body_base64: Option<HealthRequestBodyBase64>,
    /// Optional bounded static value replacing the default Host field derived
    /// from the URL authority. Absence preserves the derived field unchanged;
    /// the override never changes the dial target, request target or TLS identity.
    pub host_header: Option<HealthHostHeader>,
    /// Optional bounded static value replacing the fixed `User-Agent` field.
    /// Absence preserves `yone-health/1`; it never changes other headers or
    /// the request method, target, body or TLS identity.
    pub user_agent: Option<HealthUserAgent>,
    /// Optional bounded static TLS server name replacing the URL host only for
    /// HTTPS probe SNI and certificate verification. Valid only with `https://`;
    /// absence keeps the URL-derived identity and never affects plain HTTP.
    pub tls_server_name: Option<HealthTlsServerName>,
    /// Extra bounded headers sent with each probe after the fixed defaults.
    pub headers: Vec<HealthHeader>,
    /// Optional bounded assertions on the response headers of each successful
    /// status match. An empty list leaves the status-only behavior unchanged.
    pub expected_headers: Vec<HealthExpectedHeader>,
    /// Compare configured expected response-header values using ASCII-only letter
    /// case equivalence. Only valid with a nonempty `expected_headers` mapping;
    /// absence keeps exact value comparison while names remain case-insensitive.
    pub expected_headers_ascii_case_insensitive: bool,
    /// Bounded response header names that must be absent from each successfully
    /// status-matched response. An empty list leaves responses unrestricted.
    pub forbidden_headers: Vec<String>,
    /// Optional exact response entity-body assertion. Absence leaves header
    /// parsing and interval scheduling unchanged and never reads the body.
    pub expected_body: Option<HealthExpectedBody>,
    /// Optional nonempty response entity-body prefix assertion. It cannot be
    /// combined with `expected_body`; absence preserves exact-only behavior.
    pub expected_body_prefix: Option<HealthExpectedBodyPrefix>,
    /// Optional exact response entity-body assertion over raw decoded bytes
    /// from canonical padded standard Base64. It cannot be combined with
    /// `expected_body` or `expected_body_prefix`.
    pub expected_body_base64: Option<HealthExpectedBodyBase64>,
    /// Optional response entity-body prefix assertion over raw decoded bytes
    /// from canonical padded standard Base64. It is mutually exclusive with
    /// `expected_body`, `expected_body_prefix` and `expected_body_base64`.
    pub expected_body_base64_prefix: Option<HealthExpectedBodyBase64Prefix>,
    /// Explicit opt-in to a strict, bounded `Transfer-Encoding: chunked`
    /// response-body assertion. Only valid with `expected_body` or
    /// `expected_body_prefix`; absence keeps transfer-encoding rejection.
    pub accept_chunked_body: bool,
    /// Compare configured expected-body bytes using ASCII-only letter case
    /// equivalence. Only valid with `expected_body` or
    /// `expected_body_prefix`; absence keeps exact byte comparison.
    pub expected_body_ascii_case_insensitive: bool,
    /// Optional ceiling on the complete response head, including status line,
    /// fields and terminating CRLFCRLF. Absence keeps the 16 KiB default.
    pub max_response_header_bytes: Option<u32>,
    /// Optional ceiling on parsed response header fields, excluding the status
    /// line and terminating blank line. Absence adds no separate count limit.
    pub max_response_header_fields: Option<u16>,
    /// Whole seconds from the legacy `interval` key, or its default of 300.
    /// An explicit `interval_ms` override takes precedence at runtime.
    pub interval_seconds: u32,
    /// Whole seconds from the legacy `timeout` key, or its default of 5.
    /// An explicit `timeout_ms` override takes precedence at runtime.
    pub timeout_seconds: u32,
    /// Explicit `interval-ms` override in milliseconds, if configured.
    /// `interval` and `interval-ms` cannot both specify non-null values.
    pub interval_ms: Option<u32>,
    /// Explicit `timeout-ms` override in milliseconds, if configured.
    /// `timeout` and `timeout-ms` cannot both specify non-null values.
    pub timeout_ms: Option<u32>,
    pub tolerance: u8,
    pub lazy: bool,
    pub expected_status: ExpectedStatus,
    /// Consecutive failed probe rounds before a previously live member is
    /// withdrawn. Omission keeps the fail-fast threshold of one.
    pub max_failed_times: u8,
}

impl HealthCheck {
    /// Effective complete response-head ceiling in bytes. An omitted or null
    /// override keeps the legacy default of 16 KiB; explicit values are
    /// restricted to 256..=65536 during configuration parsing.
    pub fn response_header_limit_bytes(&self) -> usize {
        self.max_response_header_bytes
            .map(|value| value as usize)
            .unwrap_or(DEFAULT_HEALTH_MAX_RESPONSE_HEAD_BYTES)
    }

    /// Optional explicit ceiling on parsed response header fields. Absence
    /// keeps the byte ceiling as the only response-head resource bound.
    pub fn response_header_limit_fields(&self) -> Option<usize> {
        self.max_response_header_fields.map(usize::from)
    }

    /// Effective probe round interval in milliseconds after applying the
    /// optional millisecond override over the legacy whole-second value.
    pub fn interval_milliseconds(&self) -> u32 {
        self.interval_ms
            .unwrap_or_else(|| self.interval_seconds.saturating_mul(1_000))
    }

    /// Effective per-attempt probe timeout in milliseconds after applying the
    /// optional millisecond override over the legacy whole-second value.
    pub fn timeout_milliseconds(&self) -> u32 {
        self.timeout_ms
            .unwrap_or_else(|| self.timeout_seconds.saturating_mul(1_000))
    }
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
/// url_test_preferences maps tolerant url-test groups to the runtime's
/// current effective member. A live preferred member is kept even when a
/// faster candidate exists; hysteresis accounting happens in the runtime,
/// not in this I/O-free planner. A dead or absent preference is ignored.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GroupInput {
    pub node_health: BTreeMap<String, NodeHealth>,
    pub selections: BTreeMap<String, String>,
    pub url_test_preferences: BTreeMap<String, String>,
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
    pub fn with_url_test_preference(mut self, group: &str, member: &str) -> Self {
        self.url_test_preferences
            .insert(group.to_owned(), member.to_owned());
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
    const ALLOWED: [&str; 34] = [
        "name",
        "type",
        "proxies",
        "url",
        "method",
        "request-body",
        "request-body-base64",
        "host-header",
        "user-agent",
        "tls-server-name",
        "headers",
        "expected-headers",
        "expected-headers-ascii-case-insensitive",
        "forbidden-headers",
        "expected-body",
        "expected-body-prefix",
        "expected-body-base64",
        "expected-body-base64-prefix",
        "accept-chunked-body",
        "expected-body-ascii-case-insensitive",
        "max-response-header-bytes",
        "max-response-header-fields",
        "interval",
        "interval-ms",
        "timeout",
        "timeout-ms",
        "tolerance",
        "lazy",
        "expected-status",
        "max-failed-times",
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
    let health_keys = [
        "url",
        "method",
        "request-body",
        "request-body-base64",
        "host-header",
        "user-agent",
        "tls-server-name",
        "headers",
        "expected-headers",
        "expected-headers-ascii-case-insensitive",
        "forbidden-headers",
        "expected-body",
        "expected-body-prefix",
        "expected-body-base64",
        "expected-body-base64-prefix",
        "accept-chunked-body",
        "expected-body-ascii-case-insensitive",
        "max-response-header-bytes",
        "max-response-header-fields",
        "interval",
        "interval-ms",
        "timeout",
        "timeout-ms",
        "tolerance",
        "lazy",
        "expected-status",
        "max-failed-times",
    ];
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
        let method = HealthProbeMethod::parse(get(m, "method")).ok_or_else(|| {
            bad(
                "INVALID_HEALTH_CHECK",
                format!(
                    "proxy-groups[{index}] method must be exactly the string GET, HEAD, OPTIONS or POST"
                ),
            )
        })?;
        let request_body = parse_health_request_body(m, index)?;
        if request_body.is_some() && method != HealthProbeMethod::Post {
            return Err(bad(
                "INVALID_HEALTH_CHECK",
                format!("proxy-groups[{index}] request-body requires method POST"),
            ));
        }
        let request_body_base64 = parse_health_request_body_base64(m, index)?;
        if request_body_base64.is_some() && method != HealthProbeMethod::Post {
            return Err(bad(
                "INVALID_HEALTH_CHECK",
                format!("proxy-groups[{index}] request-body-base64 requires method POST"),
            ));
        }
        if request_body.is_some() && request_body_base64.is_some() {
            return Err(bad(
                "INVALID_HEALTH_CHECK",
                format!(
                    "proxy-groups[{index}] request-body and request-body-base64 cannot both be configured"
                ),
            ));
        }
        let host_header = parse_health_host_header(m, index)?;
        let tls_server_name = parse_health_tls_server_name(m, index)?;
        if tls_server_name.is_some() && !url.starts_with("https://") {
            return Err(bad(
                "INVALID_HEALTH_CHECK",
                format!("proxy-groups[{index}] tls-server-name requires an https URL"),
            ));
        }
        let user_agent = parse_health_user_agent(m, index)?;
        let headers = parse_health_headers(m, index)?;
        let expected_headers = parse_expected_health_headers(m, index)?;
        let forbidden_headers = parse_forbidden_health_headers(m, index, &expected_headers)?;
        let expected_body = parse_expected_health_body(m, index)?;
        let expected_body_prefix = parse_expected_health_body_prefix(m, index)?;
        let expected_body_base64 = parse_expected_health_body_base64(m, index)?;
        let expected_body_base64_prefix = parse_expected_health_body_base64_prefix(m, index)?;
        let max_response_header_bytes = match get(m, "max-response-header-bytes") {
            None | Some(Value::Null) => None,
            Some(v) => Some(
                v.as_u64()
                    .filter(|n| {
                        (MIN_HEALTH_MAX_RESPONSE_HEAD_BYTES as u64
                            ..=MAX_HEALTH_MAX_RESPONSE_HEAD_BYTES as u64)
                            .contains(n)
                    })
                    .map(|n| n as u32)
                    .ok_or_else(|| {
                        bad(
                            "INVALID_HEALTH_CHECK",
                            format!(
                                "proxy-groups[{index}] max-response-header-bytes must be an integer from {MIN_HEALTH_MAX_RESPONSE_HEAD_BYTES} to {MAX_HEALTH_MAX_RESPONSE_HEAD_BYTES}"
                            ),
                        )
                    })?,
            ),
        };
        let max_response_header_fields = match get(m, "max-response-header-fields") {
            None | Some(Value::Null) => None,
            Some(v) => Some(
                v.as_u64()
                    .filter(|n| {
                        (MIN_HEALTH_MAX_RESPONSE_HEADER_FIELDS as u64
                            ..=MAX_HEALTH_MAX_RESPONSE_HEADER_FIELDS as u64)
                            .contains(n)
                    })
                    .map(|n| n as u16)
                    .ok_or_else(|| {
                        bad(
                            "INVALID_HEALTH_CHECK",
                            format!(
                                "proxy-groups[{index}] max-response-header-fields must be an integer from {MIN_HEALTH_MAX_RESPONSE_HEADER_FIELDS} to {MAX_HEALTH_MAX_RESPONSE_HEADER_FIELDS}"
                            ),
                        )
                    })?,
            ),
        };
        let accept_chunked_body = match get(m, "accept-chunked-body") {
            None | Some(Value::Null) => false,
            Some(Value::Bool(value)) => *value,
            Some(_) => {
                return Err(bad(
                    "INVALID_HEALTH_CHECK",
                    format!("proxy-groups[{index}] accept-chunked-body must be a boolean"),
                ))
            }
        };
        let expected_body_ascii_case_insensitive =
            match get(m, "expected-body-ascii-case-insensitive") {
                None | Some(Value::Null) => false,
                Some(Value::Bool(value)) => *value,
                Some(_) => {
                    return Err(bad(
                        "INVALID_HEALTH_CHECK",
                        format!(
                    "proxy-groups[{index}] expected-body-ascii-case-insensitive must be a boolean"
                ),
                    ))
                }
            };
        let expected_headers_ascii_case_insensitive =
            match get(m, "expected-headers-ascii-case-insensitive") {
                None | Some(Value::Null) => false,
                Some(Value::Bool(value)) => *value,
                Some(_) => {
                    return Err(bad(
                        "INVALID_HEALTH_CHECK",
                        format!(
                    "proxy-groups[{index}] expected-headers-ascii-case-insensitive must be a boolean"
                ),
                    ))
                }
            };
        if expected_body.is_some() && expected_body_prefix.is_some() {
            return Err(bad(
                "INVALID_HEALTH_CHECK",
                format!(
                    "proxy-groups[{index}] expected-body and expected-body-prefix cannot both be configured"
                ),
            ));
        }
        if expected_body_base64.is_some()
            && (expected_body.is_some() || expected_body_prefix.is_some())
        {
            return Err(bad(
                "INVALID_HEALTH_CHECK",
                format!(
                    "proxy-groups[{index}] expected-body-base64 cannot be combined with expected-body or expected-body-prefix"
                ),
            ));
        }
        if expected_body_base64_prefix.is_some()
            && (expected_body.is_some()
                || expected_body_prefix.is_some()
                || expected_body_base64.is_some())
        {
            return Err(bad(
                "INVALID_HEALTH_CHECK",
                format!(
                    "proxy-groups[{index}] expected-body-base64-prefix cannot be combined with expected-body, expected-body-prefix or expected-body-base64"
                ),
            ));
        }
        if accept_chunked_body && expected_body.is_none() && expected_body_prefix.is_none() {
            return Err(bad(
                "INVALID_HEALTH_CHECK",
                format!(
                    "proxy-groups[{index}] accept-chunked-body requires expected-body or expected-body-prefix"
                ),
            ));
        }
        if expected_body_ascii_case_insensitive
            && expected_body.is_none()
            && expected_body_prefix.is_none()
        {
            return Err(bad(
                "INVALID_HEALTH_CHECK",
                format!(
                    "proxy-groups[{index}] expected-body-ascii-case-insensitive requires expected-body or expected-body-prefix"
                ),
            ));
        }
        if expected_headers_ascii_case_insensitive && expected_headers.is_empty() {
            return Err(bad(
                "INVALID_HEALTH_CHECK",
                format!(
                    "proxy-groups[{index}] expected-headers-ascii-case-insensitive requires expected-headers"
                ),
            ));
        }
        let interval_ms_value = get(m, "interval-ms");
        if !matches!(get(m, "interval"), None | Some(Value::Null))
            && !matches!(interval_ms_value, None | Some(Value::Null))
        {
            return Err(bad(
                "INVALID_HEALTH_CHECK",
                format!(
                    "proxy-groups[{index}] interval and interval-ms must not both specify a value"
                ),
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
        let interval_ms = match interval_ms_value {
            None | Some(Value::Null) => None,
            Some(v) => Some(
                v.as_u64()
                    .filter(|n| (1..=MAX_HEALTH_INTERVAL_MS).contains(n))
                    .map(|n| n as u32)
                    .ok_or_else(|| {
                        bad(
                            "INVALID_HEALTH_CHECK",
                            format!("proxy-groups[{index}] interval-ms must be an integer from 1 to {MAX_HEALTH_INTERVAL_MS} milliseconds"),
                        )
                    })?,
            ),
        };
        let timeout_ms_value = get(m, "timeout-ms");
        if !matches!(get(m, "timeout"), None | Some(Value::Null))
            && !matches!(timeout_ms_value, None | Some(Value::Null))
        {
            return Err(bad(
                "INVALID_HEALTH_CHECK",
                format!(
                    "proxy-groups[{index}] timeout and timeout-ms must not both specify a value"
                ),
            ));
        }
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
        let timeout_ms = match timeout_ms_value {
            None | Some(Value::Null) => None,
            Some(v) => Some(
                v.as_u64()
                    .filter(|n| (1..=MAX_HEALTH_TIMEOUT_MS).contains(n))
                    .map(|n| n as u32)
                    .ok_or_else(|| {
                        bad(
                            "INVALID_HEALTH_CHECK",
                            format!("proxy-groups[{index}] timeout-ms must be an integer from 1 to {MAX_HEALTH_TIMEOUT_MS} milliseconds"),
                        )
                    })?,
            ),
        };
        let effective_timeout_ms =
            u64::from(timeout_ms.unwrap_or_else(|| timeout.saturating_mul(1_000)));
        let effective_interval_ms =
            u64::from(interval_ms.unwrap_or_else(|| interval.saturating_mul(1_000)));
        if effective_timeout_ms > effective_interval_ms {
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
        let expected_status = match get(m, "expected-status") {
            None | Some(Value::Null) => ExpectedStatus::default(),
            Some(value) => ExpectedStatus::parse_value(value).ok_or_else(|| {
                bad(
                    "INVALID_HEALTH_CHECK",
                    format!(
                        "proxy-groups[{index}] expected-status must be an integer from 200 to 599, quoted '*' alone, or a quoted 1 to {MAX_EXPECTED_STATUS_LEN} character ASCII expression of three-digit status codes and ascending inclusive ranges joined by '/' or '-', all within 200 to 599"
                    ),
                )
            })?,
        };
        let max_failed_times = match get(m, "max-failed-times") {
            None | Some(Value::Null) => 1u8,
            Some(v) => v
                .as_u64()
                .filter(|n| (1..=u64::from(MAX_HEALTH_CONSECUTIVE_FAILURES)).contains(n))
                .map(|n| n as u8)
                .ok_or_else(|| {
                    bad(
                        "INVALID_HEALTH_CHECK",
                        format!(
                            "proxy-groups[{index}] max-failed-times must be an integer from 1 to {MAX_HEALTH_CONSECUTIVE_FAILURES}"
                        ),
                    )
                })?,
        };
        Some(HealthCheck {
            url: url.to_owned(),
            method,
            request_body,
            request_body_base64,
            host_header,
            user_agent,
            tls_server_name,
            headers,
            expected_headers,
            expected_headers_ascii_case_insensitive,
            forbidden_headers,
            expected_body,
            expected_body_prefix,
            expected_body_base64,
            expected_body_base64_prefix,
            accept_chunked_body,
            expected_body_ascii_case_insensitive,
            max_response_header_bytes,
            max_response_header_fields,
            interval_seconds: interval,
            timeout_seconds: timeout,
            interval_ms,
            timeout_ms,
            tolerance,
            lazy,
            expected_status,
            max_failed_times,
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

fn parse_health_headers(m: &Mapping, index: usize) -> Result<Vec<HealthHeader>, ConfigError> {
    let bad = |message: String| ConfigError::new("INVALID_HEALTH_CHECK", message);
    let Some(value) = get(m, "headers") else {
        return Ok(Vec::new());
    };
    if matches!(value, Value::Null) {
        return Ok(Vec::new());
    }
    let Some(map) = value.as_mapping() else {
        return Err(bad(format!(
            "proxy-groups[{index}] headers must be a mapping of at most {MAX_HEALTH_HEADERS} ASCII header names to string values"
        )));
    };
    if map.len() > MAX_HEALTH_HEADERS {
        return Err(bad(format!(
            "proxy-groups[{index}] headers must be a mapping of at most {MAX_HEALTH_HEADERS} ASCII header names to string values"
        )));
    }
    let mut headers = Vec::with_capacity(map.len());
    let mut names = BTreeSet::new();
    let mut total_bytes = 0usize;
    for (raw_name, raw_value) in map {
        let Some(name) = raw_name.as_str() else {
            return Err(bad(format!(
                "proxy-groups[{index}] header names must be ASCII HTTP token strings"
            )));
        };
        let name_ok = (1..=MAX_HEALTH_HEADER_NAME_BYTES).contains(&name.len())
            && name.bytes().all(is_health_header_token_byte);
        if !name_ok {
            return Err(bad(format!(
                "proxy-groups[{index}] header names must be 1 to {MAX_HEALTH_HEADER_NAME_BYTES} ASCII HTTP token bytes and unique ignoring ASCII case"
            )));
        }
        let folded = name.to_ascii_lowercase();
        if RESERVED_HEALTH_HEADERS.contains(&folded.as_str()) {
            return Err(bad(format!(
                "proxy-groups[{index}] headers must not override runtime-managed or hop-by-hop headers"
            )));
        }
        if !names.insert(folded) {
            return Err(bad(format!(
                "proxy-groups[{index}] header names must be 1 to {MAX_HEALTH_HEADER_NAME_BYTES} ASCII HTTP token bytes and unique ignoring ASCII case"
            )));
        }
        let Some(header_value) = raw_value.as_str() else {
            return Err(bad(format!(
                "proxy-groups[{index}] header values must be strings of 1 to {MAX_HEALTH_HEADER_VALUE_BYTES} ASCII bytes without non-tab controls or leading or trailing whitespace"
            )));
        };
        let bytes = header_value.as_bytes();
        let value_ok = (1..=MAX_HEALTH_HEADER_VALUE_BYTES).contains(&bytes.len())
            && bytes
                .iter()
                .all(|byte| *byte == b'\t' || (0x20..=0x7e).contains(byte))
            && matches!(bytes.first(), Some(byte) if (0x21..=0x7e).contains(byte))
            && matches!(bytes.last(), Some(byte) if (0x21..=0x7e).contains(byte));
        if !value_ok {
            return Err(bad(format!(
                "proxy-groups[{index}] header values must be strings of 1 to {MAX_HEALTH_HEADER_VALUE_BYTES} ASCII bytes without non-tab controls or leading or trailing whitespace"
            )));
        }
        total_bytes = total_bytes
            .saturating_add(name.len())
            .saturating_add(bytes.len());
        if total_bytes > MAX_HEALTH_HEADER_BYTES {
            return Err(bad(format!(
                "proxy-groups[{index}] combined health header name and value bytes must not exceed {MAX_HEALTH_HEADER_BYTES}"
            )));
        }
        headers.push(HealthHeader {
            name: name.to_owned(),
            value: header_value.to_owned(),
        });
    }
    headers.sort_by(|left, right| {
        left.name
            .to_ascii_lowercase()
            .cmp(&right.name.to_ascii_lowercase())
    });
    Ok(headers)
}

fn parse_expected_health_headers(
    m: &Mapping,
    index: usize,
) -> Result<Vec<HealthExpectedHeader>, ConfigError> {
    let bad = |message: String| ConfigError::new("INVALID_HEALTH_CHECK", message);
    let Some(value) = get(m, "expected-headers") else {
        return Ok(Vec::new());
    };
    if matches!(value, Value::Null) {
        return Ok(Vec::new());
    }
    let shape_message = format!(
        "proxy-groups[{index}] expected-headers must be a mapping of at most {MAX_HEALTH_HEADERS} ASCII header names to string values"
    );
    let Some(map) = value.as_mapping() else {
        return Err(bad(shape_message));
    };
    if map.len() > MAX_HEALTH_HEADERS {
        return Err(bad(shape_message));
    }
    let name_message = format!(
        "proxy-groups[{index}] expected-headers names must be 1 to {MAX_HEALTH_HEADER_NAME_BYTES} ASCII HTTP token bytes and unique ignoring ASCII case"
    );
    let value_message = format!(
        "proxy-groups[{index}] expected-headers values must be strings of 0 to {MAX_HEALTH_HEADER_VALUE_BYTES} ASCII bytes without non-tab controls or leading or trailing whitespace"
    );
    let mut headers = Vec::with_capacity(map.len());
    let mut names = BTreeSet::new();
    let mut total_bytes = 0usize;
    for (raw_name, raw_value) in map {
        let Some(name) = raw_name.as_str() else {
            return Err(bad(name_message));
        };
        let name_ok = (1..=MAX_HEALTH_HEADER_NAME_BYTES).contains(&name.len())
            && name.bytes().all(is_health_header_token_byte);
        if !name_ok || !names.insert(name.to_ascii_lowercase()) {
            return Err(bad(name_message));
        }
        let Some(expected_value) = raw_value.as_str() else {
            return Err(bad(value_message));
        };
        let bytes = expected_value.as_bytes();
        let value_ok = bytes.len() <= MAX_HEALTH_HEADER_VALUE_BYTES
            && bytes
                .iter()
                .all(|byte| *byte == b'\t' || (0x20..=0x7e).contains(byte))
            && bytes
                .first()
                .is_none_or(|byte| (0x21..=0x7e).contains(byte))
            && bytes.last().is_none_or(|byte| (0x21..=0x7e).contains(byte));
        if !value_ok {
            return Err(bad(value_message));
        }
        total_bytes = total_bytes
            .saturating_add(name.len())
            .saturating_add(bytes.len());
        if total_bytes > MAX_HEALTH_HEADER_BYTES {
            return Err(bad(format!(
                "proxy-groups[{index}] combined expected response header name and value bytes must not exceed {MAX_HEALTH_HEADER_BYTES}"
            )));
        }
        headers.push(HealthExpectedHeader {
            name: name.to_owned(),
            value: expected_value.to_owned(),
        });
    }
    headers.sort_by(|left, right| {
        left.name
            .to_ascii_lowercase()
            .cmp(&right.name.to_ascii_lowercase())
    });
    Ok(headers)
}

/// Parse a bounded sequence of response header names that must be absent.
/// Names keep their original spelling, are sorted case-insensitively, and
/// cannot overlap expected assertions.
fn parse_forbidden_health_headers(
    m: &Mapping,
    index: usize,
    expected: &[HealthExpectedHeader],
) -> Result<Vec<String>, ConfigError> {
    let bad = |message: String| ConfigError::new("INVALID_HEALTH_CHECK", message);
    let Some(value) = get(m, "forbidden-headers") else {
        return Ok(Vec::new());
    };
    if matches!(value, Value::Null) {
        return Ok(Vec::new());
    }
    let shape_message = format!(
        "proxy-groups[{index}] forbidden-headers must be a sequence of 0 to {MAX_HEALTH_HEADERS} ASCII HTTP header name strings"
    );
    let Some(items) = value.as_sequence() else {
        return Err(bad(shape_message));
    };
    if items.len() > MAX_HEALTH_HEADERS {
        return Err(bad(shape_message));
    }
    let entry_message = format!(
        "proxy-groups[{index}] forbidden-headers entries must be 1 to {MAX_HEALTH_HEADER_NAME_BYTES} ASCII HTTP token strings and unique ignoring ASCII case"
    );
    let mut names = BTreeMap::new();
    for raw_name in items {
        let Some(name) = raw_name.as_str() else {
            return Err(bad(entry_message));
        };
        let name_ok = (1..=MAX_HEALTH_HEADER_NAME_BYTES).contains(&name.len())
            && name.bytes().all(is_health_header_token_byte);
        if !name_ok {
            return Err(bad(entry_message));
        }
        let folded = name.to_ascii_lowercase();
        if names.contains_key(&folded) {
            return Err(bad(entry_message));
        }
        names.insert(folded, name.to_owned());
    }
    if expected.iter().any(|header| {
        let folded = header.name.to_ascii_lowercase();
        names.contains_key(&folded)
    }) {
        return Err(bad(format!(
            "proxy-groups[{index}] forbidden-headers and expected-headers must not overlap ignoring ASCII case"
        )));
    }
    Ok(names.into_values().collect())
}

fn parse_expected_health_body(
    m: &Mapping,
    index: usize,
) -> Result<Option<HealthExpectedBody>, ConfigError> {
    let message = format!(
        "proxy-groups[{index}] expected-body must be a string of 0 to {MAX_HEALTH_EXPECTED_BODY_BYTES} UTF-8 bytes"
    );
    match get(m, "expected-body") {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(value)) if value.len() <= MAX_HEALTH_EXPECTED_BODY_BYTES => {
            Ok(Some(HealthExpectedBody {
                value: value.clone(),
            }))
        }
        Some(_) => Err(ConfigError::new("INVALID_HEALTH_CHECK", message)),
    }
}

fn parse_expected_health_body_prefix(
    m: &Mapping,
    index: usize,
) -> Result<Option<HealthExpectedBodyPrefix>, ConfigError> {
    let message = format!(
        "proxy-groups[{index}] expected-body-prefix must be a string of {MIN_HEALTH_EXPECTED_BODY_PREFIX_BYTES} to {MAX_HEALTH_EXPECTED_BODY_BYTES} UTF-8 bytes"
    );
    match get(m, "expected-body-prefix") {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(value))
            if (MIN_HEALTH_EXPECTED_BODY_PREFIX_BYTES..=MAX_HEALTH_EXPECTED_BODY_BYTES)
                .contains(&value.len()) =>
        {
            Ok(Some(HealthExpectedBodyPrefix {
                value: value.clone(),
            }))
        }
        Some(_) => Err(ConfigError::new("INVALID_HEALTH_CHECK", message)),
    }
}

fn parse_expected_health_body_base64(
    m: &Mapping,
    index: usize,
) -> Result<Option<HealthExpectedBodyBase64>, ConfigError> {
    let message = format!(
        "proxy-groups[{index}] expected-body-base64 must be a string of canonical padded standard Base64 encoding 1 to {MAX_HEALTH_EXPECTED_BODY_BYTES} bytes"
    );
    match get(m, "expected-body-base64") {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(value)) => decode_health_body_base64(value)
            .map(|bytes| Some(HealthExpectedBodyBase64 { bytes }))
            .ok_or_else(|| ConfigError::new("INVALID_HEALTH_CHECK", message)),
        Some(_) => Err(ConfigError::new("INVALID_HEALTH_CHECK", message)),
    }
}

fn parse_expected_health_body_base64_prefix(
    m: &Mapping,
    index: usize,
) -> Result<Option<HealthExpectedBodyBase64Prefix>, ConfigError> {
    let message = format!(
        "proxy-groups[{index}] expected-body-base64-prefix must be a string of canonical padded standard Base64 encoding 1 to {MAX_HEALTH_EXPECTED_BODY_BYTES} bytes"
    );
    match get(m, "expected-body-base64-prefix") {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(value)) => decode_health_body_base64(value)
            .map(|bytes| Some(HealthExpectedBodyBase64Prefix { bytes }))
            .ok_or_else(|| ConfigError::new("INVALID_HEALTH_CHECK", message)),
        Some(_) => Err(ConfigError::new("INVALID_HEALTH_CHECK", message)),
    }
}

fn parse_health_request_body(
    m: &Mapping,
    index: usize,
) -> Result<Option<HealthRequestBody>, ConfigError> {
    let message = format!(
        "proxy-groups[{index}] request-body must be a string of {MIN_HEALTH_REQUEST_BODY_BYTES} to {MAX_HEALTH_REQUEST_BODY_BYTES} UTF-8 bytes"
    );
    match get(m, "request-body") {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(value))
            if (MIN_HEALTH_REQUEST_BODY_BYTES..=MAX_HEALTH_REQUEST_BODY_BYTES)
                .contains(&value.len()) =>
        {
            Ok(Some(HealthRequestBody {
                value: value.clone(),
            }))
        }
        Some(_) => Err(ConfigError::new("INVALID_HEALTH_CHECK", message)),
    }
}

fn parse_health_request_body_base64(
    m: &Mapping,
    index: usize,
) -> Result<Option<HealthRequestBodyBase64>, ConfigError> {
    let message = format!(
        "proxy-groups[{index}] request-body-base64 must be a string of canonical padded standard Base64 encoding {MIN_HEALTH_REQUEST_BODY_BYTES} to {MAX_HEALTH_REQUEST_BODY_BYTES} bytes"
    );
    match get(m, "request-body-base64") {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(value)) => decode_health_body_base64(value)
            .map(|bytes| Some(HealthRequestBodyBase64 { bytes }))
            .ok_or_else(|| ConfigError::new("INVALID_HEALTH_CHECK", message)),
        Some(_) => Err(ConfigError::new("INVALID_HEALTH_CHECK", message)),
    }
}

fn base64_sextet(byte: u8) -> Option<u8> {
    match byte {
        b'A'..=b'Z' => Some(byte - b'A'),
        b'a'..=b'z' => Some(byte - b'a' + 26),
        b'0'..=b'9' => Some(byte - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

fn decode_health_body_base64(value: &str) -> Option<Vec<u8>> {
    let encoded = value.as_bytes();
    if !(MIN_HEALTH_EXPECTED_BODY_BASE64_ENCODED_BYTES
        ..=MAX_HEALTH_EXPECTED_BODY_BASE64_ENCODED_BYTES)
        .contains(&encoded.len())
        || !encoded.len().is_multiple_of(4)
    {
        return None;
    }
    let quantum_count = encoded.len() / 4;
    let mut decoded = Vec::with_capacity(quantum_count * 3);
    for (index, quantum) in encoded.chunks_exact(4).enumerate() {
        let last = index + 1 == quantum_count;
        let first = base64_sextet(quantum[0])?;
        let second = base64_sextet(quantum[1])?;
        if quantum[2] == b'=' {
            if !last || quantum[3] != b'=' || second & 0x0f != 0 {
                return None;
            }
            decoded.push((first << 2) | (second >> 4));
            continue;
        }
        let third = base64_sextet(quantum[2])?;
        decoded.push((first << 2) | (second >> 4));
        if quantum[3] == b'=' {
            if !last || third & 0x03 != 0 {
                return None;
            }
            decoded.push((second << 4) | (third >> 2));
            continue;
        }
        let fourth = base64_sextet(quantum[3])?;
        decoded.push((second << 4) | (third >> 2));
        decoded.push((third << 6) | fourth);
    }
    (1..=MAX_HEALTH_EXPECTED_BODY_BYTES)
        .contains(&decoded.len())
        .then_some(decoded)
}

fn parse_health_host_header(
    m: &Mapping,
    index: usize,
) -> Result<Option<HealthHostHeader>, ConfigError> {
    let message = format!(
        "proxy-groups[{index}] host-header must be a string of 1 to {MAX_HEALTH_HOST_HEADER_BYTES} visible ASCII bytes"
    );
    match get(m, "host-header") {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(value))
            if (1..=MAX_HEALTH_HOST_HEADER_BYTES).contains(&value.len())
                && value.bytes().all(|byte| (0x21..=0x7e).contains(&byte)) =>
        {
            Ok(Some(HealthHostHeader {
                value: value.clone(),
            }))
        }
        Some(_) => Err(ConfigError::new("INVALID_HEALTH_CHECK", message)),
    }
}

fn parse_health_user_agent(
    m: &Mapping,
    index: usize,
) -> Result<Option<HealthUserAgent>, ConfigError> {
    let message = format!(
        "proxy-groups[{index}] user-agent must be a string of 1 to {MAX_HEALTH_USER_AGENT_BYTES} ASCII bytes without non-tab controls or leading or trailing whitespace"
    );
    match get(m, "user-agent") {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(value)) => {
            let bytes = value.as_bytes();
            let valid = (1..=MAX_HEALTH_USER_AGENT_BYTES).contains(&bytes.len())
                && bytes
                    .iter()
                    .all(|byte| *byte == b'\t' || (0x20..=0x7e).contains(byte))
                && matches!(bytes.first(), Some(byte) if (0x21..=0x7e).contains(byte))
                && matches!(bytes.last(), Some(byte) if (0x21..=0x7e).contains(byte));
            if valid {
                Ok(Some(HealthUserAgent {
                    value: value.clone(),
                }))
            } else {
                Err(ConfigError::new("INVALID_HEALTH_CHECK", message))
            }
        }
        Some(_) => Err(ConfigError::new("INVALID_HEALTH_CHECK", message)),
    }
}

fn parse_health_tls_server_name(
    m: &Mapping,
    index: usize,
) -> Result<Option<HealthTlsServerName>, ConfigError> {
    let message = format!(
        "proxy-groups[{index}] tls-server-name must be a string of 1 to {MAX_HEALTH_TLS_SERVER_NAME_BYTES} visible ASCII bytes"
    );
    match get(m, "tls-server-name") {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(value))
            if (1..=MAX_HEALTH_TLS_SERVER_NAME_BYTES).contains(&value.len())
                && value.bytes().all(|byte| (0x21..=0x7e).contains(&byte)) =>
        {
            Ok(Some(HealthTlsServerName {
                value: value.clone(),
            }))
        }
        Some(_) => Err(ConfigError::new("INVALID_HEALTH_CHECK", message)),
    }
}

fn is_health_header_token_byte(byte: u8) -> bool {
    matches!(byte,
        b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^' | b'_'
            | b'`' | b'|' | b'~' | b'0'..=b'9' | b'A'..=b'Z' | b'a'..=b'z'
    )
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
    for (group_name, member) in &input.url_test_preferences {
        let Some(group) = groups.iter().find(|group| group.name == *group_name) else {
            return Err(runtime_err(
                "INVALID_GROUP_INPUT",
                "url_test_preferences names a group that is not declared",
            ));
        };
        if group.kind != GroupKind::UrlTest || group.health().is_none_or(|h| h.tolerance == 0) {
            return Err(runtime_err(
                "INVALID_GROUP_INPUT",
                "url_test_preferences is valid only for url-test groups with nonzero tolerance",
            ));
        }
        if !group.proxies.iter().any(|candidate| candidate == member) {
            return Err(runtime_err(
                "INVALID_GROUP_INPUT",
                "preferred member is not a direct member of the url-test group",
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
            if let Some(node) = input
                .url_test_preferences
                .get(&group.name)
                .and_then(|preferred| {
                    expanded
                        .iter()
                        .find(|node| node.name() == preferred)
                        .cloned()
                })
            {
                return Ok(vec![node]);
            }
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
