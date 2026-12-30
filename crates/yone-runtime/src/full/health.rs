//! Explicit-lazy-free, flat automatic group health probing for one published
//! full-v2 generation. Probes use the same strict named-upstream path as
//! client sessions and account nothing to client statistics.
use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context as TaskContext, Poll};
use std::time::{Duration, Instant};

use serde::Serialize;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::{mpsc, oneshot, watch, Semaphore};
use tokio::task::{JoinHandle, JoinSet};
use yone_core::{
    Config, ExpectedStatus, GroupInput, GroupKind, HealthExpectedBody, HealthExpectedBodyBase64,
    HealthExpectedBodyBase64Prefix, HealthExpectedBodyPrefix, HealthExpectedHeader, HealthHeader,
    HealthHostHeader, HealthProbeMethod, HealthRequestBody, HealthRequestBodyBase64,
    HealthTlsServerName, HealthUserAgent, NodeHealth, ProxyNode,
    MAX_HEALTH_CHUNKED_BODY_WIRE_BYTES,
};
use yone_transport::{BoxStream, EgressPolicy, TlsClientBuilder, TrustAnchors};

use super::upstream::{open_named_probe, preflight_named, NoopMeter};
use crate::RuntimeError;

const MAX_HEALTH_URL: usize = 2048;
/// Maximum outstanding on-demand probe requests per automatic group,
/// including a request that has woken the round it is awaiting. Requests are
/// coalesced with the next committed round; an excess request returns
/// `GROUP_HEALTH_BUSY` without cancelling or delaying scheduled probing.
pub const MAX_ON_DEMAND_PROBES_PER_GROUP: usize = 16;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FullHealthSnapshot {
    pub generation: u64,
    pub groups: BTreeMap<String, FullGroupHealthSnapshot>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FullGroupHealthSnapshot {
    pub kind: String,
    pub completed_rounds: u64,
    pub nodes: BTreeMap<String, FullNodeHealthSnapshot>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FullNodeHealthSnapshot {
    pub alive: bool,
    pub latency_ms: Option<u32>,
    pub outcome: String,
    pub attempts: u64,
    /// Raw consecutive failed probe rounds for this member in the owning
    /// runtime generation, saturating at `u8::MAX`. Success resets it to zero;
    /// it is not capped at the configured failure threshold.
    pub consecutive_failures: u8,
}

#[derive(Clone)]
struct HealthUrl {
    https: bool,
    host: String,
    port: u16,
    authority: String,
    request_target: String,
}

impl HealthUrl {
    fn parse(raw: &str) -> Result<Self, RuntimeError> {
        let invalid = || {
            RuntimeError::new(
                "GROUP_HEALTH_INVALID_URL",
                "health-check URL is not a supported strict http(s) URL",
            )
        };
        if raw.is_empty()
            || raw.len() > MAX_HEALTH_URL
            || !raw.bytes().all(|b| (0x21..=0x7e).contains(&b))
        {
            return Err(invalid());
        }
        let (https, rest) = if let Some(rest) = raw.strip_prefix("http://") {
            (false, rest)
        } else if let Some(rest) = raw.strip_prefix("https://") {
            (true, rest)
        } else {
            return Err(invalid());
        };
        if rest.contains('#') {
            return Err(invalid());
        }
        let split = rest.find(['/', '?']).unwrap_or(rest.len());
        let authority_text = &rest[..split];
        let suffix = &rest[split..];
        if authority_text.is_empty()
            || authority_text.contains('@')
            || authority_text.contains('\\')
        {
            return Err(invalid());
        }
        let (host, port_text) = if let Some(bracketed) = authority_text.strip_prefix('[') {
            let end = bracketed.find(']').ok_or_else(invalid)?;
            let host_text = &bracketed[..end];
            if host_text.parse::<Ipv6Addr>().is_err() {
                return Err(invalid());
            }
            let tail = &bracketed[end + 1..];
            let port = if tail.is_empty() {
                None
            } else {
                Some(tail.strip_prefix(':').ok_or_else(invalid)?)
            };
            (host_text.to_owned(), port)
        } else {
            let (name, port) = match authority_text.split_once(':') {
                Some((name, port)) => (name, Some(port)),
                None => (authority_text, None),
            };
            if !valid_host_name(name) {
                return Err(invalid());
            }
            (name.to_ascii_lowercase(), port)
        };
        let port = match port_text {
            Some(text) => {
                if text.is_empty() || text.len() > 5 || !text.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(invalid());
                }
                let value: u32 = text.parse().map_err(|_| invalid())?;
                if value == 0 || value > 65535 {
                    return Err(invalid());
                }
                value as u16
            }
            None => {
                if https {
                    443
                } else {
                    80
                }
            }
        };
        let host_for_authority = if host.contains(':') {
            format!("[{host}]")
        } else {
            host.clone()
        };
        let authority = if (https && port == 443) || (!https && port == 80) {
            host_for_authority
        } else {
            format!("{host_for_authority}:{port}")
        };
        let request_target = if suffix.is_empty() {
            "/".to_owned()
        } else if suffix.starts_with('?') {
            format!("/{suffix}")
        } else {
            suffix.to_owned()
        };
        if request_target.contains('\\')
            || !request_target.bytes().all(|b| (0x21..=0x7e).contains(&b))
        {
            return Err(invalid());
        }
        Ok(Self {
            https,
            host,
            port,
            authority,
            request_target,
        })
    }

    #[cfg(test)]
    fn request_head(&self, method: HealthProbeMethod, headers: &[HealthHeader]) -> String {
        self.request_head_with_content_length(method, headers, 0, None, None)
    }

    fn request_head_with_content_length(
        &self,
        method: HealthProbeMethod,
        headers: &[HealthHeader],
        content_length: usize,
        host_header: Option<&HealthHostHeader>,
        user_agent: Option<&HealthUserAgent>,
    ) -> String {
        let host = host_header.map_or(self.authority.as_str(), HealthHostHeader::value);
        let user_agent = user_agent.map_or("yone-health/1", HealthUserAgent::value);
        let mut head = format!(
            "{} {} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {user_agent}\r\nAccept: */*\r\nConnection: close\r\n",
            method.as_str(), self.request_target
        );
        if method == HealthProbeMethod::Post {
            head.push_str(&format!("Content-Length: {content_length}\r\n"));
        }
        for header in headers {
            head.push_str(header.name());
            head.push_str(": ");
            head.push_str(header.value());
            head.push_str("\r\n");
        }
        head.push_str("\r\n");
        head
    }
}

fn valid_host_name(name: &str) -> bool {
    if name.is_empty() || name.len() > 253 {
        return false;
    }
    if name.parse::<Ipv4Addr>().is_ok() {
        return true;
    }
    name.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            && !label.starts_with('-')
            && !label.ends_with('-')
    })
}

#[derive(Clone)]
struct AutoGroupSpec {
    name: String,
    kind: GroupKind,
    nodes: Vec<ProxyNode>,
    url: HealthUrl,
    method: HealthProbeMethod,
    /// Optional core-validated static POST entity. Absence preserves the
    /// exact zero-length POST request bytes.
    request_body: Option<HealthRequestBody>,
    /// Optional core-validated static POST entity decoded once from canonical
    /// Base64. It is mutually exclusive with `request_body` and may contain
    /// arbitrary nonempty raw bytes; absence keeps existing request bytes.
    request_body_base64: Option<HealthRequestBodyBase64>,
    /// Optional core-validated static Host request-field value. Absence keeps
    /// the URL-derived Host field; this never changes the dial or TLS target.
    host_header: Option<HealthHostHeader>,
    /// Optional core-validated static User-Agent request-field value.
    /// Absence preserves `yone-health/1`; this never changes other fields,
    /// the dial target or TLS identity.
    user_agent: Option<HealthUserAgent>,
    /// Optional core-bounded TLS SNI and certificate identity override for
    /// HTTPS probes. Absence keeps the URL-derived identity; the dial target
    /// and HTTP Host are always independent of this value.
    tls_server_name: Option<HealthTlsServerName>,
    /// Core-validated extra fields appended after fixed probe defaults.
    headers: Vec<HealthHeader>,
    /// Core-validated response field assertions; empty preserves status-only
    /// health classification.
    expected_headers: Vec<HealthExpectedHeader>,
    /// Core-validated ASCII-only letter-case equivalence for configured
    /// expected response-header values. False preserves exact value matching;
    /// field names are always matched ignoring ASCII case.
    expected_headers_ascii_case_insensitive: bool,
    /// Core-validated response header names that must be absent; empty leaves
    /// responses unrestricted.
    forbidden_headers: Vec<String>,
    /// Optional exact entity-body assertion. Absence preserves the original
    /// header-bounded exchange and never reads or validates body framing.
    expected_body: Option<HealthExpectedBody>,
    /// Optional bounded nonempty entity-body prefix assertion. Absence keeps
    /// exact-only or original status/header behavior unchanged.
    expected_body_prefix: Option<HealthExpectedBodyPrefix>,
    /// Optional core-validated exact raw-byte response assertion decoded once
    /// from canonical padded standard Base64. It is mutually exclusive with
    /// the UTF-8 exact/prefix expectations and never uses ASCII folding or the
    /// chunked-body opt-in.
    expected_body_base64: Option<HealthExpectedBodyBase64>,
    /// Optional core-validated raw-byte response prefix decoded once from
    /// canonical padded standard Base64. Mutually exclusive with all other
    /// body expectations; it reads only the prefix exactly, with no chunked
    /// decoding or ASCII folding.
    expected_body_base64_prefix: Option<HealthExpectedBodyBase64Prefix>,
    /// Core-validated opt-in for a strictly decoded, bounded chunked response
    /// entity body. False preserves transfer-encoding rejection.
    accept_chunked_body: bool,
    /// Core-validated ASCII-only letter-case equivalence for a configured
    /// exact or prefix response entity. False preserves byte-exact matching.
    expected_body_ascii_case_insensitive: bool,
    /// Effective complete response-head ceiling validated by core; defaults
    /// to 16 KiB and supports explicit 256..=65536 byte limits.
    max_response_head_bytes: usize,
    /// Optional explicit parsed header-field ceiling validated by core. Absence
    /// leaves the complete-head byte ceiling as the only resource bound.
    max_response_header_fields: Option<usize>,
    interval: Duration,
    timeout: Duration,
    /// Explicit core configuration. Eager groups probe on activation and
    /// after each interval; lazy groups commit only explicitly requested
    /// rounds and never arm a background timer.
    lazy: bool,
    /// Hysteresis in milliseconds for url-test only. Other automatic
    /// groups still require zero and are rejected during preparation.
    tolerance_ms: u32,
    expected_status: ExpectedStatus,
    /// Consecutive failed rounds before a live member becomes unavailable.
    max_failed_times: u8,
}

struct NodeState {
    alive: bool,
    latency_ms: Option<u32>,
    outcome: &'static str,
    attempts: u64,
    consecutive_failures: u8,
}

struct GroupState {
    name: String,
    kind: GroupKind,
    completed_rounds: u64,
    nodes: BTreeMap<String, NodeState>,
    /// Last committed effective member of a tolerant url-test group.
    /// Session routing reads it without mutating health state.
    preferred: Option<String>,
}

struct RuntimeState {
    groups: BTreeMap<String, GroupState>,
}

type ProbeWaiter = oneshot::Sender<FullGroupHealthSnapshot>;

struct ProbeControl {
    trigger: mpsc::Sender<ProbeWaiter>,
    receiver: Mutex<Option<mpsc::Receiver<ProbeWaiter>>>,
    permits: Arc<Semaphore>,
}

pub(super) fn probe_generation_unavailable() -> RuntimeError {
    RuntimeError::new(
        "GROUP_HEALTH_UNAVAILABLE",
        "no active automatic-group probe runtime is available for this generation",
    )
}

pub(crate) struct HealthRuntime {
    generation: u64,
    specs: Vec<AutoGroupSpec>,
    state: Mutex<RuntimeState>,
    cancelled: AtomicBool,
    cancel_tx: watch::Sender<bool>,
    cancel_rx: watch::Receiver<bool>,
    probe_controls: BTreeMap<String, ProbeControl>,
}

impl HealthRuntime {
    pub(crate) fn prepare(
        config: &Config,
        trust: &TrustAnchors,
        generation: u64,
    ) -> Result<Arc<Self>, RuntimeError> {
        if !config.is_full_v2() {
            return Err(RuntimeError::new(
                "FULL_PROFILE_REQUIRED",
                "FullEngine requires a configuration with yone-profile: full-v2",
            ));
        }
        let mut specs = Vec::new();
        let mut groups = BTreeMap::new();
        let mut probe_controls = BTreeMap::new();
        for group in config.proxy_groups() {
            let kind = group.kind();
            if !kind.is_automatic() {
                continue;
            }
            let health = group.health().ok_or_else(|| {
                RuntimeError::new(
                    "GROUP_HEALTH_URL_REQUIRED",
                    "automatic group requires an explicit health-check URL",
                )
            })?;
            if kind != GroupKind::UrlTest && health.tolerance != 0 {
                return Err(RuntimeError::new(
                    "GROUP_HEALTH_TOLERANCE_UNSUPPORTED",
                    "tolerance is supported only for url-test in this runtime; fallback and load-balance require tolerance: 0",
                ));
            }
            let url = HealthUrl::parse(&health.url)?;
            if health.tls_server_name.is_some() && !url.https {
                return Err(RuntimeError::new(
                    "GROUP_HEALTH_TLS_SERVER_NAME_REQUIRES_HTTPS",
                    "health-check tls-server-name requires an https URL",
                ));
            }
            if url.https {
                TlsClientBuilder::new(&url.host).map_err(|_| {
                    RuntimeError::new(
                        "GROUP_HEALTH_INVALID_URL",
                        "health-check HTTPS host is not a valid TLS server name",
                    )
                })?;
                if let Some(server_name) = &health.tls_server_name {
                    TlsClientBuilder::new(server_name.value()).map_err(|_| {
                        RuntimeError::new(
                            "GROUP_HEALTH_INVALID_TLS_SERVER_NAME",
                            "health-check tls-server-name is not a valid TLS DNS or IP server name",
                        )
                    })?;
                }
            }
            let interval_ms = health.interval_milliseconds();
            let timeout_ms = health.timeout_milliseconds();
            if interval_ms == 0 || timeout_ms == 0 || timeout_ms > interval_ms {
                return Err(RuntimeError::new(
                    "GROUP_HEALTH_INVALID_URL",
                    "health-check interval and timeout must be positive",
                ));
            }
            let mut members = Vec::new();
            let mut seen = BTreeSet::new();
            let mut node_states = BTreeMap::new();
            for member in group.proxies() {
                let Some(node) = config.proxy_node(member) else {
                    return Err(RuntimeError::new(
                        "GROUP_NESTING_UNSUPPORTED",
                        "automatic groups in this runtime require flat, directly declared proxy nodes",
                    ));
                };
                if !node.is_executable() {
                    return Err(RuntimeError::new(
                        "UNSUPPORTED_OUTBOUND_TYPE",
                        "automatic group contains a protocol that is not executable by this runtime",
                    ));
                }
                preflight_named(node, trust).map_err(|error| {
                    RuntimeError::new(error.code(), "automatic group member transport or credentials are not executable by this runtime")
                })?;
                if seen.insert(node.name().to_owned()) {
                    node_states.insert(
                        node.name().to_owned(),
                        NodeState {
                            alive: false,
                            latency_ms: None,
                            outcome: "NOT_YET_PROBED",
                            attempts: 0,
                            consecutive_failures: 0,
                        },
                    );
                    members.push(node.clone());
                }
            }
            if members.is_empty() {
                return Err(RuntimeError::new(
                    "GROUP_HEALTH_EMPTY_UNSUPPORTED",
                    "automatic group has no directly declared executable member to probe",
                ));
            }
            groups.insert(
                group.name().to_owned(),
                GroupState {
                    name: group.name().to_owned(),
                    kind,
                    completed_rounds: 0,
                    nodes: node_states,
                    preferred: None,
                },
            );
            let (trigger, receiver) = mpsc::channel(MAX_ON_DEMAND_PROBES_PER_GROUP);
            probe_controls.insert(
                group.name().to_owned(),
                ProbeControl {
                    trigger,
                    receiver: Mutex::new(Some(receiver)),
                    permits: Arc::new(Semaphore::new(MAX_ON_DEMAND_PROBES_PER_GROUP)),
                },
            );
            specs.push(AutoGroupSpec {
                name: group.name().to_owned(),
                kind,
                nodes: members,
                url,
                method: health.method,
                request_body: health.request_body.clone(),
                request_body_base64: health.request_body_base64.clone(),
                host_header: health.host_header.clone(),
                user_agent: health.user_agent.clone(),
                tls_server_name: health.tls_server_name.clone(),
                headers: health.headers.clone(),
                expected_headers: health.expected_headers.clone(),
                expected_headers_ascii_case_insensitive: health
                    .expected_headers_ascii_case_insensitive,
                forbidden_headers: health.forbidden_headers.clone(),
                expected_body: health.expected_body.clone(),
                expected_body_prefix: health.expected_body_prefix.clone(),
                expected_body_base64: health.expected_body_base64.clone(),
                expected_body_base64_prefix: health.expected_body_base64_prefix.clone(),
                accept_chunked_body: health.accept_chunked_body,
                expected_body_ascii_case_insensitive: health.expected_body_ascii_case_insensitive,
                max_response_head_bytes: health.response_header_limit_bytes(),
                max_response_header_fields: health.response_header_limit_fields(),
                interval: Duration::from_millis(u64::from(interval_ms)),
                timeout: Duration::from_millis(u64::from(timeout_ms)),
                lazy: health.lazy,
                tolerance_ms: u32::from(health.tolerance),
                expected_status: health.expected_status,
                max_failed_times: health.max_failed_times,
            });
        }
        let (cancel_tx, cancel_rx) = watch::channel(false);
        Ok(Arc::new(Self {
            generation,
            specs,
            state: Mutex::new(RuntimeState { groups }),
            cancelled: AtomicBool::new(false),
            cancel_tx,
            cancel_rx,
            probe_controls,
        }))
    }

    pub(crate) fn cancel(&self) {
        // Serialize cancellation with commit_round through the state mutex:
        // a round either committed before cancellation (and may be observed
        // by sessions already pinned to this generation) or is rejected.
        {
            let _state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            self.cancelled.store(true, Ordering::Release);
        }
        self.cancel_tx.send_replace(true);
    }

    fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Acquire)
    }

    pub(crate) fn snapshot(&self) -> FullHealthSnapshot {
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        FullHealthSnapshot {
            generation: self.generation,
            groups: state
                .groups
                .iter()
                .map(|(name, group)| (name.clone(), project_group(group)))
                .collect(),
        }
    }

    fn take_probe_receiver(&self, group: &str) -> Option<mpsc::Receiver<ProbeWaiter>> {
        let control = self.probe_controls.get(group)?;
        control
            .receiver
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
    }

    /// Queue one manual round wakeup for a group of this runtime generation.
    /// The caller waits on its private oneshot; cancellation or retirement
    /// drops the receiver and therefore resolves the wait as unavailable.
    pub(crate) async fn probe_group_now(
        &self,
        group: &str,
    ) -> Result<FullGroupHealthSnapshot, RuntimeError> {
        let Some(control) = self.probe_controls.get(group) else {
            return Err(RuntimeError::new(
                "GROUP_NOT_FOUND",
                "no automatic group with this name is configured in this generation",
            ));
        };
        // Bound outstanding callers, not only buffered wakeups: while a
        // manually woken round is in flight its first waiter has already
        // left the channel. Its permit stays held until reply or cancellation.
        let _permit = control.permits.try_acquire().map_err(|_| {
            RuntimeError::new(
                "GROUP_HEALTH_BUSY",
                "the on-demand probe queue for this group is full; retry after an in-flight round completes",
            )
        })?;
        let (reply, reply_rx) = oneshot::channel();
        control.trigger.try_send(reply).map_err(|error| match error {
            mpsc::error::TrySendError::Full(_) => RuntimeError::new(
                "GROUP_HEALTH_BUSY",
                "the on-demand probe queue for this group is full; retry after an in-flight round completes",
            ),
            mpsc::error::TrySendError::Closed(_) => probe_generation_unavailable(),
        })?;
        reply_rx.await.map_err(|_| probe_generation_unavailable())
    }

    fn snapshot_group(&self, group: &str) -> Option<FullGroupHealthSnapshot> {
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.groups.get(group).map(project_group)
    }

    /// Feed only actually observed live measurements to core group planning.
    /// Unprobed and failed nodes contribute no alive entries, so planning fails
    /// closed with NO_AVAILABLE_PROXY. Cancellation stops further commits but
    /// preserves the last committed observations for sessions already pinned
    /// to this generation; new accepts only see the replacement generation.
    /// With a failure threshold above one, a provisionally alive member keeps
    /// its last successful latency until the threshold is reached; that bounded
    /// stale effective state, not the raw failed outcome, is what planning sees.
    pub(crate) fn group_input(&self, group: &str) -> GroupInput {
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let mut input = GroupInput::new();
        let Some(group) = state.groups.get(group) else {
            return input;
        };
        for (name, health) in &group.nodes {
            if health.alive {
                if let Some(latency_ms) = health.latency_ms {
                    input.node_health.insert(
                        name.clone(),
                        NodeHealth {
                            alive: true,
                            latency_ms,
                        },
                    );
                }
            }
        }
        if group.kind == GroupKind::UrlTest {
            if let Some(preferred) = &group.preferred {
                input
                    .url_test_preferences
                    .insert(group.name.clone(), preferred.clone());
            }
        }
        input
    }

    /// Returns true only when this observation was committed to the owning,
    /// non-cancelled generation. A late or cancelled observation returns false
    /// and must not acknowledge an on-demand probe as fresh.
    fn commit_round(&self, spec: &AutoGroupSpec, observed: BTreeMap<String, ProbeOutcome>) -> bool {
        if self.is_cancelled() {
            return false;
        }
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if self.is_cancelled() {
            return false;
        }
        let Some(group) = state.groups.get_mut(&spec.name) else {
            return false;
        };
        if group.name != spec.name || group.kind != spec.kind {
            return false;
        }
        for (node, prior) in &mut group.nodes {
            let outcome = observed
                .get(node)
                .copied()
                .unwrap_or(ProbeOutcome::not_completed());
            prior.outcome = outcome.outcome;
            prior.attempts = prior.attempts.saturating_add(1);
            if outcome.alive {
                prior.consecutive_failures = 0;
                prior.alive = true;
                prior.latency_ms = outcome.latency_ms;
            } else {
                prior.consecutive_failures = prior.consecutive_failures.saturating_add(1);
                if prior.consecutive_failures >= spec.max_failed_times {
                    prior.alive = false;
                    prior.latency_ms = None;
                } else if !prior.alive {
                    // A member that has not yet established a live baseline
                    // stays dead while failures accrue toward the threshold.
                    prior.latency_ms = None;
                }
                // Below the threshold, an already live member retains its
                // previous latency until a success refreshes it or failures
                // reach the configured bound.
            }
        }
        // Tolerance and all routing decisions use the post-threshold effective
        // state, so a provisionally alive incumbent is not displaced by one
        // raw failed probe and a withdrawn incumbent is never retained.
        let effective: BTreeMap<String, ProbeOutcome> = group
            .nodes
            .iter()
            .map(|(name, health)| {
                (
                    name.clone(),
                    ProbeOutcome {
                        alive: health.alive,
                        latency_ms: health.latency_ms,
                        outcome: health.outcome,
                    },
                )
            })
            .collect();
        group.preferred = if spec.kind == GroupKind::UrlTest && spec.tolerance_ms != 0 {
            select_url_test_member(
                &spec.nodes,
                group.preferred.as_deref(),
                spec.tolerance_ms,
                &effective,
            )
        } else {
            None
        };
        group.completed_rounds = group.completed_rounds.saturating_add(1);
        true
    }
}

fn project_group(group: &GroupState) -> FullGroupHealthSnapshot {
    FullGroupHealthSnapshot {
        kind: group.kind.as_str().to_owned(),
        completed_rounds: group.completed_rounds,
        nodes: group
            .nodes
            .iter()
            .map(|(node, health)| {
                (
                    node.clone(),
                    FullNodeHealthSnapshot {
                        alive: health.alive,
                        latency_ms: health.latency_ms,
                        outcome: health.outcome.to_owned(),
                        attempts: health.attempts,
                        consecutive_failures: health.consecutive_failures,
                    },
                )
            })
            .collect(),
    }
}

/// Choose the effective member from one completed probe round. Without a live
/// prior winner, the lowest measured latency wins (ties keep declaration
/// order). With hysteresis, a live prior winner is retained while the best
/// challenger improves on it by no more than `tolerance_ms`; dead or missing
/// prior winners are never retained. The comparison uses wide arithmetic to
/// avoid overflow. A selected member is not retried on dial failure, and this
/// state is scoped to the owning runtime generation.
fn select_url_test_member(
    nodes: &[ProxyNode],
    preferred: Option<&str>,
    tolerance_ms: u32,
    observed: &BTreeMap<String, ProbeOutcome>,
) -> Option<String> {
    let latency = |name: &str| {
        observed
            .get(name)
            .filter(|outcome| outcome.alive)
            .and_then(|outcome| outcome.latency_ms)
    };
    let mut fastest: Option<(&str, u32)> = None;
    for node in nodes {
        let Some(current) = latency(node.name()) else {
            continue;
        };
        if fastest.is_none_or(|(_, best)| current < best) {
            fastest = Some((node.name(), current));
        }
    }
    let (fastest_name, fastest_ms) = fastest?;
    if tolerance_ms != 0 {
        if let Some(prior) = preferred {
            if nodes.iter().any(|node| node.name() == prior) {
                if let Some(prior_ms) = latency(prior) {
                    if prior == fastest_name
                        || u64::from(fastest_ms) + u64::from(tolerance_ms) >= u64::from(prior_ms)
                    {
                        return Some(prior.to_owned());
                    }
                }
            }
        }
    }
    Some(fastest_name.to_owned())
}

#[derive(Clone, Copy)]
struct ProbeOutcome {
    alive: bool,
    latency_ms: Option<u32>,
    outcome: &'static str,
}

impl ProbeOutcome {
    fn failed(code: &'static str) -> Self {
        Self {
            alive: false,
            latency_ms: None,
            outcome: code,
        }
    }

    fn not_completed() -> Self {
        Self::failed("HEALTH_PROBE_NOT_COMPLETED")
    }
}

async fn wait_cancelled(rx: &mut watch::Receiver<bool>) {
    if *rx.borrow() {
        return;
    }
    let _ = rx.changed().await;
}

struct PrefixedStream {
    prefix: Vec<u8>,
    offset: usize,
    inner: BoxStream,
}

impl AsyncRead for PrefixedStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.offset < self.prefix.len() {
            let start = self.offset;
            let take = (self.prefix.len() - start).min(buf.remaining());
            buf.put_slice(&self.prefix[start..start + take]);
            self.offset += take;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut *self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for PrefixedStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut *self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.inner).poll_shutdown(cx)
    }
}

struct ProbeHeader {
    name: String,
    value: String,
}

struct ProbeResponse {
    status: u16,
    headers: Vec<ProbeHeader>,
}

async fn probe_exchange<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    spec: &AutoGroupSpec,
) -> Result<(), &'static str> {
    let request_body = if let Some(body) = &spec.request_body {
        body.value().as_bytes()
    } else if let Some(body) = &spec.request_body_base64 {
        body.bytes()
    } else {
        &[]
    };
    let content_length = request_body.len();
    stream
        .write_all(
            spec.url
                .request_head_with_content_length(
                    spec.method,
                    &spec.headers,
                    content_length,
                    spec.host_header.as_ref(),
                    spec.user_agent.as_ref(),
                )
                .as_bytes(),
        )
        .await
        .map_err(|_| "HEALTH_WRITE_FAILED")?;
    if !request_body.is_empty() {
        stream
            .write_all(request_body)
            .await
            .map_err(|_| "HEALTH_WRITE_FAILED")?;
    }
    stream.flush().await.map_err(|_| "HEALTH_WRITE_FAILED")?;
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 1024];
    loop {
        let n = stream
            .read(&mut chunk)
            .await
            .map_err(|_| "HEALTH_READ_FAILED")?;
        if n == 0 {
            return Err(if buffer.is_empty() {
                "HEALTH_EMPTY_RESPONSE"
            } else {
                "HEALTH_INCOMPLETE_HEAD"
            });
        }
        buffer.extend_from_slice(&chunk[..n]);
        if let Some(position) = buffer.windows(4).position(|window| window == b"\r\n\r\n") {
            let head_len = position + 4;
            if head_len > spec.max_response_head_bytes {
                return Err("HEALTH_RESPONSE_TOO_LARGE");
            }
            let response = parse_probe_response(&buffer[..head_len])?;
            if spec
                .max_response_header_fields
                .is_some_and(|limit| response.headers.len() > limit)
            {
                return Err("HEALTH_RESPONSE_TOO_MANY_HEADERS");
            }
            if !spec.expected_status.matches(response.status) {
                return Err("HEALTH_HTTP_UNEXPECTED_STATUS");
            }
            if !expected_response_headers_match(
                &response,
                &spec.expected_headers,
                spec.expected_headers_ascii_case_insensitive,
            ) {
                return Err("HEALTH_HTTP_UNEXPECTED_HEADER");
            }
            if !forbidden_response_headers_absent(&response, &spec.forbidden_headers) {
                return Err("HEALTH_HTTP_FORBIDDEN_HEADER");
            }
            if let Some(expected) = &spec.expected_body {
                if !expected_response_body_matches_with_framing(
                    stream,
                    spec.method,
                    &response,
                    &buffer[head_len..],
                    expected,
                    spec.accept_chunked_body,
                    spec.expected_body_ascii_case_insensitive,
                )
                .await?
                {
                    return Err("HEALTH_HTTP_UNEXPECTED_BODY");
                }
            } else if let Some(expected) = &spec.expected_body_prefix {
                if !expected_response_body_prefix_matches_with_framing(
                    stream,
                    spec.method,
                    &response,
                    &buffer[head_len..],
                    expected,
                    spec.accept_chunked_body,
                    spec.expected_body_ascii_case_insensitive,
                )
                .await?
                {
                    return Err("HEALTH_HTTP_UNEXPECTED_BODY");
                }
            } else if let Some(expected) = &spec.expected_body_base64 {
                if !expected_response_body_base64_matches_with_framing(
                    stream,
                    spec.method,
                    &response,
                    &buffer[head_len..],
                    expected,
                )
                .await?
                {
                    return Err("HEALTH_HTTP_UNEXPECTED_BODY");
                }
            } else if let Some(expected) = &spec.expected_body_base64_prefix {
                if !expected_response_body_base64_prefix_matches_with_framing(
                    stream,
                    spec.method,
                    &response,
                    &buffer[head_len..],
                    expected,
                )
                .await?
                {
                    return Err("HEALTH_HTTP_UNEXPECTED_BODY");
                }
            }
            return Ok(());
        }
        if buffer.len() > spec.max_response_head_bytes {
            return Err("HEALTH_RESPONSE_TOO_LARGE");
        }
    }
}

fn is_token_byte(byte: u8) -> bool {
    matches!(byte,
        b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^' | b'_'
            | b'|' | b'~' | b'0'..=b'9' | b'A'..=b'Z' | b'a'..=b'z'
    )
}

/// Validate one complete HTTP/1.x response head and retain its status and
/// parsed header fields. Policy matching is separate: a syntactically valid
/// but unexpected status or header assertion is not accepted as alive.
fn parse_probe_response(head: &[u8]) -> Result<ProbeResponse, &'static str> {
    if !head.ends_with(b"\r\n\r\n") {
        return Err("HEALTH_INVALID_RESPONSE");
    }
    let text = std::str::from_utf8(head).map_err(|_| "HEALTH_INVALID_RESPONSE")?;
    let mut lines = text.split("\r\n");
    let status = lines.next().ok_or("HEALTH_INVALID_RESPONSE")?;
    // RFC 9112 status-line: HTTP-version SP status-code [ SP reason-phrase ].
    // The reason phrase may contain spaces (for example 503 Service
    // Unavailable), so only the first two separators delimit fields.
    let (version, tail) = status.split_once(' ').ok_or("HEALTH_INVALID_RESPONSE")?;
    let (code, reason) = match tail.split_once(' ') {
        Some((code, reason)) => (code, Some(reason)),
        None => (tail, None),
    };
    if (version != "HTTP/1.1" && version != "HTTP/1.0")
        || code.len() != 3
        || !code.bytes().all(|b| b.is_ascii_digit())
    {
        return Err("HEALTH_INVALID_RESPONSE");
    }
    if let Some(reason) = reason {
        if reason
            .bytes()
            .any(|b| (b < 0x20 && b != b'\t') || b == 0x7f)
        {
            return Err("HEALTH_INVALID_RESPONSE");
        }
    }
    let mut saw_end = false;
    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            saw_end = true;
            break;
        }
        let (name, value) = line.split_once(':').ok_or("HEALTH_INVALID_RESPONSE")?;
        if name.is_empty() || !name.bytes().all(is_token_byte) {
            return Err("HEALTH_INVALID_RESPONSE");
        }
        if value.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7f) {
            return Err("HEALTH_INVALID_RESPONSE");
        }
        // HTTP field values ignore surrounding SP/HTAB OWS. Internal bytes
        // are retained verbatim for exact expected-value comparison.
        let value = value.trim_matches(|c| c == ' ' || c == '\t');
        headers.push(ProbeHeader {
            name: name.to_owned(),
            value: value.to_owned(),
        });
    }
    if !saw_end {
        return Err("HEALTH_INVALID_RESPONSE");
    }
    let status = code.parse::<u16>().map_err(|_| "HEALTH_INVALID_RESPONSE")?;
    Ok(ProbeResponse { status, headers })
}

fn expected_response_headers_match(
    response: &ProbeResponse,
    expected: &[HealthExpectedHeader],
    ascii_case_insensitive: bool,
) -> bool {
    expected.iter().all(|wanted| {
        let mut observed = false;
        for header in response
            .headers
            .iter()
            .filter(|header| header.name.eq_ignore_ascii_case(wanted.name()))
        {
            observed = true;
            if !expected_header_values_equal(&header.value, wanted.value(), ascii_case_insensitive)
            {
                return false;
            }
        }
        observed
    })
}

/// Every configured assertion name must occur at least once. Surrounding OWS
/// was already removed from the observed value and configured values cannot
/// carry outer OWS. When opted in, only ASCII A-Z/a-z letters compare
/// case-insensitively; other bytes and internal whitespace remain exact.
fn expected_header_values_equal(
    observed: &str,
    wanted: &str,
    ascii_case_insensitive: bool,
) -> bool {
    if ascii_case_insensitive {
        observed.eq_ignore_ascii_case(wanted)
    } else {
        observed == wanted
    }
}

/// Every forbidden field name must be absent under ASCII case folding. Header
/// values, presence of other fields and repeats of the field do not matter:
/// any matching parsed header field rejects the response.
fn forbidden_response_headers_absent(response: &ProbeResponse, forbidden: &[String]) -> bool {
    forbidden.iter().all(|wanted| {
        !response
            .headers
            .iter()
            .any(|header| header.name.eq_ignore_ascii_case(wanted))
    })
}

/// Compare the entity body only after the status and header assertions pass.
/// A configured expectation requires unambiguous Content-Length framing: HEAD
/// and semantically bodyless final statuses carry zero bytes, while any
/// Transfer-Encoding, missing/duplicate/malformed Content-Length, or early
/// EOF fails closed. Bytes outside the declared entity length are never read
/// or included in the comparison.
#[cfg(test)]
async fn expected_response_body_matches<S: AsyncRead + Unpin>(
    stream: &mut S,
    method: HealthProbeMethod,
    response: &ProbeResponse,
    buffered: &[u8],
    expected: &HealthExpectedBody,
) -> Result<bool, &'static str> {
    expected_response_body_matches_with_framing(
        stream, method, response, buffered, expected, false, false,
    )
    .await
}

async fn expected_response_body_matches_with_framing<S: AsyncRead + Unpin>(
    stream: &mut S,
    method: HealthProbeMethod,
    response: &ProbeResponse,
    buffered: &[u8],
    expected: &HealthExpectedBody,
    accept_chunked_body: bool,
    ascii_case_insensitive: bool,
) -> Result<bool, &'static str> {
    expected_response_body_bytes_match(
        stream,
        method,
        response,
        buffered,
        expected.value().as_bytes(),
        BodyMatchOptions {
            exact: true,
            accept_chunked_body,
            ascii_case_insensitive,
        },
    )
    .await
}

/// Compare a nonempty expected prefix only after the status and header
/// assertions pass. Framing is validated exactly as for an exact expectation;
/// a declared length shorter than the prefix fails without reading, while a
/// longer declared length is accepted after the prefix bytes match. Only the
/// configured prefix length is ever read, and a matching prefix never requires
/// the remaining declared entity to arrive.
#[cfg(test)]
async fn expected_response_body_prefix_matches<S: AsyncRead + Unpin>(
    stream: &mut S,
    method: HealthProbeMethod,
    response: &ProbeResponse,
    buffered: &[u8],
    expected: &HealthExpectedBodyPrefix,
) -> Result<bool, &'static str> {
    expected_response_body_prefix_matches_with_framing(
        stream, method, response, buffered, expected, false, false,
    )
    .await
}

async fn expected_response_body_prefix_matches_with_framing<S: AsyncRead + Unpin>(
    stream: &mut S,
    method: HealthProbeMethod,
    response: &ProbeResponse,
    buffered: &[u8],
    expected: &HealthExpectedBodyPrefix,
    accept_chunked_body: bool,
    ascii_case_insensitive: bool,
) -> Result<bool, &'static str> {
    expected_response_body_bytes_match(
        stream,
        method,
        response,
        buffered,
        expected.value().as_bytes(),
        BodyMatchOptions {
            exact: false,
            accept_chunked_body,
            ascii_case_insensitive,
        },
    )
    .await
}

/// Compare a configured raw-byte expectation only after status and header
/// assertions pass. The decoded bytes are matched exactly and only within the
/// existing bounded Content-Length path; no ASCII folding or chunked decoding
/// applies to this binary assertion.
async fn expected_response_body_base64_matches_with_framing<S: AsyncRead + Unpin>(
    stream: &mut S,
    method: HealthProbeMethod,
    response: &ProbeResponse,
    buffered: &[u8],
    expected: &HealthExpectedBodyBase64,
) -> Result<bool, &'static str> {
    expected_response_body_bytes_match(
        stream,
        method,
        response,
        buffered,
        expected.bytes(),
        BodyMatchOptions {
            exact: true,
            accept_chunked_body: false,
            ascii_case_insensitive: false,
        },
    )
    .await
}

/// Compare a configured raw-byte prefix only after status and header
/// assertions pass. Only the decoded prefix length is read through the
/// existing bounded Content-Length path; the remaining entity is never
/// inspected and no ASCII folding or chunked decoding applies.
async fn expected_response_body_base64_prefix_matches_with_framing<S: AsyncRead + Unpin>(
    stream: &mut S,
    method: HealthProbeMethod,
    response: &ProbeResponse,
    buffered: &[u8],
    expected: &HealthExpectedBodyBase64Prefix,
) -> Result<bool, &'static str> {
    expected_response_body_bytes_match(
        stream,
        method,
        response,
        buffered,
        expected.bytes(),
        BodyMatchOptions {
            exact: false,
            accept_chunked_body: false,
            ascii_case_insensitive: false,
        },
    )
    .await
}

fn expected_body_byte_equal(observed: u8, wanted: u8, ascii_case_insensitive: bool) -> bool {
    if ascii_case_insensitive {
        observed.eq_ignore_ascii_case(&wanted)
    } else {
        observed == wanted
    }
}

fn expected_body_bytes_equal(observed: &[u8], wanted: &[u8], ascii_case_insensitive: bool) -> bool {
    if ascii_case_insensitive {
        observed.eq_ignore_ascii_case(wanted)
    } else {
        observed == wanted
    }
}

struct BodyMatchOptions {
    exact: bool,
    accept_chunked_body: bool,
    ascii_case_insensitive: bool,
}

async fn expected_response_body_bytes_match<S: AsyncRead + Unpin>(
    stream: &mut S,
    method: HealthProbeMethod,
    response: &ProbeResponse,
    buffered: &[u8],
    wanted: &[u8],
    options: BodyMatchOptions,
) -> Result<bool, &'static str> {
    let BodyMatchOptions {
        exact,
        accept_chunked_body,
        ascii_case_insensitive,
    } = options;
    if method == HealthProbeMethod::Head
        || (100..=199).contains(&response.status)
        || matches!(response.status, 204 | 205 | 304)
    {
        return Ok(wanted.is_empty());
    }
    let mut encodings = response
        .headers
        .iter()
        .filter(|header| header.name.eq_ignore_ascii_case("transfer-encoding"));
    if let Some(encoding) = encodings.next() {
        if !accept_chunked_body {
            return Err("HEALTH_RESPONSE_UNSUPPORTED_FRAMING");
        }
        // This is a strict one-coding subset, not a general transfer-coding
        // decoder: exactly one "chunked" field, with no list, parameters or
        // Content-Length ambiguity.
        if encodings.next().is_some() || !encoding.value.eq_ignore_ascii_case("chunked") {
            return Err("HEALTH_RESPONSE_UNSUPPORTED_FRAMING");
        }
        if response
            .headers
            .iter()
            .any(|header| header.name.eq_ignore_ascii_case("content-length"))
        {
            return Err("HEALTH_INVALID_RESPONSE");
        }
        return expected_chunked_body_bytes_match(
            stream,
            buffered,
            wanted,
            exact,
            ascii_case_insensitive,
        )
        .await;
    }
    let mut lengths = response
        .headers
        .iter()
        .filter(|header| header.name.eq_ignore_ascii_case("content-length"));
    let Some(header) = lengths.next() else {
        return Err("HEALTH_RESPONSE_UNSUPPORTED_FRAMING");
    };
    if lengths.next().is_some() {
        return Err("HEALTH_INVALID_RESPONSE");
    }
    let digits = header.value.as_bytes();
    if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
        return Err("HEALTH_INVALID_RESPONSE");
    }
    let declared = std::str::from_utf8(digits)
        .map_err(|_| "HEALTH_INVALID_RESPONSE")?
        .parse::<u64>()
        .map_err(|_| "HEALTH_INVALID_RESPONSE")?;
    if exact {
        if declared != wanted.len() as u64 {
            return Ok(false);
        }
    } else if declared < wanted.len() as u64 {
        return Ok(false);
    }
    let length = wanted.len();
    if buffered.len() >= length {
        return Ok(expected_body_bytes_equal(
            &buffered[..length],
            wanted,
            ascii_case_insensitive,
        ));
    }
    let mut body = Vec::with_capacity(length);
    body.extend_from_slice(buffered);
    let mut chunk = [0u8; 1024];
    while body.len() < length {
        let remaining = length - body.len();
        let read = stream
            .read(&mut chunk[..remaining])
            .await
            .map_err(|_| "HEALTH_READ_FAILED")?;
        if read == 0 {
            return Err("HEALTH_INCOMPLETE_BODY");
        }
        body.extend_from_slice(&chunk[..read]);
    }
    Ok(expected_body_bytes_equal(
        &body,
        wanted,
        ascii_case_insensitive,
    ))
}

struct ChunkedWire<'a, S> {
    stream: &'a mut S,
    initial: &'a [u8],
    initial_pos: usize,
    pending: [u8; 1024],
    pending_pos: usize,
    pending_len: usize,
    consumed: usize,
}

impl<'a, S: AsyncRead + Unpin> ChunkedWire<'a, S> {
    fn new(stream: &'a mut S, initial: &'a [u8]) -> Self {
        Self {
            stream,
            initial,
            initial_pos: 0,
            pending: [0u8; 1024],
            pending_pos: 0,
            pending_len: 0,
            consumed: 0,
        }
    }

    /// Return one wire byte, refusing to pull or consume beyond the fixed
    /// budget. Prefetched bytes count only when actually consumed by the
    /// chunked grammar. Stream reads are capped at the remaining budget.
    async fn next_byte(&mut self) -> Result<Option<u8>, &'static str> {
        if self.initial_pos < self.initial.len() {
            if self.consumed >= MAX_HEALTH_CHUNKED_BODY_WIRE_BYTES {
                return Err("HEALTH_CHUNKED_BODY_TOO_LARGE");
            }
            let byte = self.initial[self.initial_pos];
            self.initial_pos += 1;
            self.consumed += 1;
            return Ok(Some(byte));
        }
        if self.pending_pos == self.pending_len {
            let remaining = MAX_HEALTH_CHUNKED_BODY_WIRE_BYTES
                .checked_sub(self.consumed)
                .filter(|remaining| *remaining > 0)
                .ok_or("HEALTH_CHUNKED_BODY_TOO_LARGE")?;
            let cap = remaining.min(self.pending.len());
            let read = self
                .stream
                .read(&mut self.pending[..cap])
                .await
                .map_err(|_| "HEALTH_READ_FAILED")?;
            if read == 0 {
                return Ok(None);
            }
            self.pending_pos = 0;
            self.pending_len = read;
        }
        if self.consumed >= MAX_HEALTH_CHUNKED_BODY_WIRE_BYTES {
            return Err("HEALTH_CHUNKED_BODY_TOO_LARGE");
        }
        let byte = self.pending[self.pending_pos];
        self.pending_pos += 1;
        self.consumed += 1;
        Ok(Some(byte))
    }

    async fn require_crlf(&mut self) -> Result<(), &'static str> {
        match self.next_byte().await? {
            None => return Err("HEALTH_INCOMPLETE_BODY"),
            Some(b'\r') => {}
            Some(_) => return Err("HEALTH_INVALID_RESPONSE"),
        }
        match self.next_byte().await? {
            None => Err("HEALTH_INCOMPLETE_BODY"),
            Some(b'\n') => Ok(()),
            Some(_) => Err("HEALTH_INVALID_RESPONSE"),
        }
    }

    /// Nonempty 1*HEXDIG chunk-size followed by CRLF. Extensions are not
    /// supported; whitespace, sign, empty and overflowing sizes are invalid.
    async fn read_chunk_size(&mut self) -> Result<u64, &'static str> {
        let mut value = 0u64;
        let mut saw_digit = false;
        let mut saw_cr = false;
        loop {
            let Some(byte) = self.next_byte().await? else {
                return Err("HEALTH_INCOMPLETE_BODY");
            };
            if saw_cr {
                if byte != b'\n' {
                    return Err("HEALTH_INVALID_RESPONSE");
                }
                break;
            }
            match byte {
                b'\r' => saw_cr = true,
                b';' => return Err("HEALTH_RESPONSE_UNSUPPORTED_FRAMING"),
                b'0'..=b'9' | b'a'..=b'f' | b'A'..=b'F' => {
                    let digit = (byte as char)
                        .to_digit(16)
                        .ok_or("HEALTH_INVALID_RESPONSE")?;
                    value = value
                        .checked_mul(16)
                        .and_then(|value| value.checked_add(u64::from(digit)))
                        .ok_or("HEALTH_INVALID_RESPONSE")?;
                    saw_digit = true;
                }
                _ => return Err("HEALTH_INVALID_RESPONSE"),
            }
        }
        if !saw_digit {
            return Err("HEALTH_INVALID_RESPONSE");
        }
        Ok(value)
    }

    /// Only an empty trailer section is accepted: the final CRLF following
    /// the last-chunk line must be immediate. A nonempty trailer section is
    /// not decoded or ignored.
    async fn finish_empty_trailers(&mut self) -> Result<(), &'static str> {
        match self.next_byte().await? {
            None => Err("HEALTH_INCOMPLETE_BODY"),
            Some(b'\r') => match self.next_byte().await? {
                None => Err("HEALTH_INCOMPLETE_BODY"),
                Some(b'\n') => Ok(()),
                Some(_) => Err("HEALTH_INVALID_RESPONSE"),
            },
            Some(b'\n') => Err("HEALTH_INVALID_RESPONSE"),
            Some(_) => Err("HEALTH_RESPONSE_UNSUPPORTED_FRAMING"),
        }
    }
}

/// Decode only the strict chunked subset selected by `accept-chunked-body`.
/// Exact matching consumes and validates through the terminal chunk and empty
/// trailers; a guaranteed extra decoded byte is a mismatch. Prefix matching
/// compares only the configured number of decoded bytes and returns as soon
/// as those bytes are available, without validating any later chunk framing.
async fn expected_chunked_body_bytes_match<S: AsyncRead + Unpin>(
    stream: &mut S,
    buffered: &[u8],
    wanted: &[u8],
    exact: bool,
    ascii_case_insensitive: bool,
) -> Result<bool, &'static str> {
    let mut wire = ChunkedWire::new(stream, buffered);
    let mut decoded = 0usize;
    let mut matched = true;
    loop {
        let size = wire.read_chunk_size().await?;
        if size == 0 {
            wire.finish_empty_trailers().await?;
            return Ok(matched && decoded == wanted.len());
        }
        if exact && decoded == wanted.len() {
            return Ok(false);
        }
        let mut remaining = size;
        while remaining > 0 {
            if exact && decoded == wanted.len() {
                return Ok(false);
            }
            let Some(byte) = wire.next_byte().await? else {
                return Err("HEALTH_INCOMPLETE_BODY");
            };
            if !expected_body_byte_equal(byte, wanted[decoded], ascii_case_insensitive) {
                matched = false;
            }
            decoded += 1;
            remaining -= 1;
            if !exact && decoded == wanted.len() {
                return Ok(matched);
            }
        }
        wire.require_crlf().await?;
    }
}

async fn probe_once(
    spec: &AutoGroupSpec,
    node: &ProxyNode,
    trust: &TrustAnchors,
    policy: &EgressPolicy,
) -> ProbeOutcome {
    let started = Instant::now();
    let attempt = async {
        let tunnel = open_named_probe::<NoopMeter>(
            node,
            &spec.url.host,
            spec.url.port,
            trust,
            &mut NoopMeter,
            policy,
        )
        .await
        .map_err(|error| error.code())?;
        if spec.url.https {
            let tls_identity = spec
                .tls_server_name
                .as_ref()
                .map_or(spec.url.host.as_str(), HealthTlsServerName::value);
            let client = TlsClientBuilder::new(tls_identity)
                .map_err(|_| "HEALTH_TLS_CONFIG_ERROR")?
                .trust_anchors(trust.clone())
                .alpn_protocols(["http/1.1"])
                .map_err(|_| "HEALTH_TLS_CONFIG_ERROR")?
                .build()
                .map_err(|_| "HEALTH_TLS_CONFIG_ERROR")?;
            let prefixed = PrefixedStream {
                prefix: tunnel.prefetched,
                offset: 0,
                inner: tunnel.stream,
            };
            let mut tls = client
                .connect(prefixed)
                .await
                .map_err(|_| "HEALTH_TLS_HANDSHAKE_FAILED")?;
            probe_exchange(&mut tls, spec).await?;
        } else {
            let mut prefixed = PrefixedStream {
                prefix: tunnel.prefetched,
                offset: 0,
                inner: tunnel.stream,
            };
            probe_exchange(&mut prefixed, spec).await?;
        }
        Ok(())
    };
    match tokio::time::timeout(spec.timeout, attempt).await {
        Ok(Ok(())) => ProbeOutcome {
            alive: true,
            latency_ms: Some(started.elapsed().as_millis().min(u32::MAX as u128) as u32),
            outcome: "HEALTH_OK",
        },
        Ok(Err(code)) => ProbeOutcome::failed(code),
        Err(_) => ProbeOutcome::failed("HEALTH_TIMEOUT"),
    }
}

async fn run_group(
    runtime: Arc<HealthRuntime>,
    spec: AutoGroupSpec,
    trust: TrustAnchors,
    policy: EgressPolicy,
    mut cancel: watch::Receiver<bool>,
    mut on_demand: mpsc::Receiver<ProbeWaiter>,
) {
    // Eager groups start with the existing immediate round followed by
    // interval rounds. Lazy groups have no automatic round at all: they wait
    // solely for an explicit probe_group_now wakeup, and after that round
    // return to waiting rather than arming an interval timer. Committed lazy
    // observations therefore remain in effect until an explicit refresh;
    // callers opt into that staleness trade-off with lazy: true.
    let mut due = !spec.lazy;
    let mut pending: Vec<ProbeWaiter> = Vec::new();
    loop {
        if *cancel.borrow() || runtime.is_cancelled() {
            break;
        }
        if !due {
            if spec.lazy {
                let waiter = tokio::select! {
                    biased;
                    _ = wait_cancelled(&mut cancel) => break,
                    waiter = on_demand.recv() => waiter,
                };
                let Some(waiter) = waiter else {
                    break;
                };
                pending.push(waiter);
            } else {
                tokio::select! {
                    biased;
                    _ = wait_cancelled(&mut cancel) => break,
                    _ = tokio::time::sleep(spec.interval) => {}
                    waiter = on_demand.recv(), if !on_demand.is_closed() => {
                        if let Some(waiter) = waiter {
                            pending.push(waiter);
                        }
                    }
                }
            }
            if *cancel.borrow() || runtime.is_cancelled() {
                break;
            }
        }
        due = false;
        let mut probes: JoinSet<(String, ProbeOutcome)> = JoinSet::new();
        for node in &spec.nodes {
            let node = node.clone();
            let spec = spec.clone();
            let trust = trust.clone();
            let policy = policy.clone();
            probes.spawn(async move {
                let name = node.name().to_owned();
                let outcome = probe_once(&spec, &node, &trust, &policy).await;
                (name, outcome)
            });
        }
        let mut observed = BTreeMap::new();
        let mut cancelled = false;
        loop {
            tokio::select! {
                biased;
                _ = wait_cancelled(&mut cancel) => {
                    cancelled = true;
                    break;
                }
                joined = probes.join_next() => {
                    match joined {
                        Some(Ok((name, outcome))) => {
                            observed.insert(name, outcome);
                        }
                        Some(Err(_)) => continue,
                        None => break,
                    }
                }
            }
        }
        if cancelled {
            probes.abort_all();
            while probes.join_next().await.is_some() {}
            break;
        }
        if !runtime.commit_round(&spec, observed) {
            break;
        }
        let Some(snapshot) = runtime.snapshot_group(&spec.name) else {
            break;
        };
        // Sharing only after a committed round makes the wakeup a real
        // observation. Requests already queued when that round commits share
        // its snapshot instead of launching another overlapping round. A
        // request that only enqueues after this drain wakes the next round.
        for waiter in pending.drain(..) {
            let _ = waiter.send(snapshot.clone());
        }
        while let Ok(waiter) = on_demand.try_recv() {
            let _ = waiter.send(snapshot.clone());
        }
    }
}

async fn run_generation(runtime: Arc<HealthRuntime>, trust: TrustAnchors, policy: EgressPolicy) {
    let mut groups = JoinSet::new();
    for spec in &runtime.specs {
        let Some(on_demand) = runtime.take_probe_receiver(&spec.name) else {
            continue;
        };
        groups.spawn(run_group(
            runtime.clone(),
            spec.clone(),
            trust.clone(),
            policy.clone(),
            runtime.cancel_rx.clone(),
            on_demand,
        ));
    }
    let mut cancel = runtime.cancel_rx.clone();
    wait_cancelled(&mut cancel).await;
    while groups.join_next().await.is_some() {}
}

struct GenerationTask {
    runtime: Arc<HealthRuntime>,
    handle: JoinHandle<()>,
}

/// One scheduler per run. Reload candidates are delivered over a channel so
/// synchronous reload never needs an ambient Tokio runtime handle.
pub(crate) struct HealthScheduler {
    initial: Option<(Arc<HealthRuntime>, EgressPolicy)>,
    trust: TrustAnchors,
    commands: mpsc::UnboundedReceiver<(
        Arc<HealthRuntime>,
        EgressPolicy,
        Option<tokio::sync::oneshot::Receiver<()>>,
    )>,
    shutdown: watch::Receiver<bool>,
    current: Option<GenerationTask>,
    retired: JoinSet<()>,
}

impl HealthScheduler {
    pub(crate) fn new(
        initial: Arc<HealthRuntime>,
        policy: EgressPolicy,
        trust: TrustAnchors,
        commands: mpsc::UnboundedReceiver<(
            Arc<HealthRuntime>,
            EgressPolicy,
            Option<tokio::sync::oneshot::Receiver<()>>,
        )>,
        shutdown: watch::Receiver<bool>,
    ) -> Self {
        Self {
            initial: Some((initial, policy)),
            trust,
            commands,
            shutdown,
            current: None,
            retired: JoinSet::new(),
        }
    }

    fn spawn(&mut self, runtime: Arc<HealthRuntime>, policy: EgressPolicy) {
        if runtime.is_cancelled() {
            return;
        }
        let handle = tokio::spawn(run_generation(runtime.clone(), self.trust.clone(), policy));
        self.current = Some(GenerationTask { runtime, handle });
    }

    fn retire_current(&mut self) {
        if let Some(old) = self.current.take() {
            old.runtime.cancel();
            // Retain the join handle in a JoinSet rather than an ever-growing
            // Vec so completed generations are reaped during normal reloads.
            self.retired.spawn(async move {
                let _ = old.handle.await;
            });
        }
    }

    pub(crate) async fn run(mut self) {
        if let Some((initial, policy)) = self.initial.take() {
            self.spawn(initial, policy);
        }
        loop {
            tokio::select! {
                biased;
                _ = wait_cancelled(&mut self.shutdown) => break,
                completed = self.retired.join_next(), if !self.retired.is_empty() => {
                    // A cancelled generation panicked or exited; the JoinSet
                    // removed its handle. Other generations stay tracked.
                    let _ = completed;
                }
                command = self.commands.recv() => {
                    match command {
                        Some((runtime, policy, ready)) => {
                            // Reload publishes a two-phase command: wait until the
                            // engine has activated this epoch before spawning probes,
                            // so a failed publication never starts a candidate and a
                            // failed send never invalidates the active epoch.
                            if let Some(ready) = ready {
                                if ready.await.is_err() {
                                    continue;
                                }
                            }
                            self.retire_current();
                            self.spawn(runtime, policy);
                        }
                        None => break,
                    }
                }
            }
        }
        // Cancel the active generation, then join every generation task and
        // its child probes before the run can publish stopped.
        self.retire_current();
        while self.retired.join_next().await.is_some() {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use yone_core::parse_config;

    fn nodes() -> Vec<ProxyNode> {
        let config = parse_config(
            "yone-profile: full-v2\nmode: rule\nproxies:\n  - {name: alpha, type: http, server: a.example, port: 8080}\n  - {name: beta, type: http, server: b.example, port: 8080}\n  - {name: gamma, type: http, server: g.example, port: 8080}\nrules:\n  - MATCH,DIRECT\n",
        )
        .expect("test config");
        ["alpha", "beta", "gamma"]
            .into_iter()
            .map(|name| config.proxy_node(name).expect("declared node").clone())
            .collect()
    }

    fn outcome(alive: bool, latency_ms: Option<u32>) -> ProbeOutcome {
        ProbeOutcome {
            alive,
            latency_ms,
            outcome: "TEST",
        }
    }

    fn observed(items: &[(&str, bool, Option<u32>)]) -> BTreeMap<String, ProbeOutcome> {
        items
            .iter()
            .map(|(name, alive, latency_ms)| ((*name).to_owned(), outcome(*alive, *latency_ms)))
            .collect()
    }

    #[test]
    fn url_test_selects_lowest_live_latency_with_declared_tie_order() {
        let nodes = nodes();
        assert_eq!(
            select_url_test_member(&nodes, None, 0, &observed(&[])),
            None
        );
        let all_dead = observed(&[
            ("alpha", false, Some(1)),
            ("beta", false, Some(2)),
            ("gamma", false, Some(3)),
        ]);
        assert_eq!(select_url_test_member(&nodes, None, 0, &all_dead), None);
        let missing_latency = observed(&[("alpha", true, None), ("beta", true, Some(20))]);
        assert_eq!(
            select_url_test_member(&nodes, None, 0, &missing_latency).as_deref(),
            Some("beta")
        );
        let tied = observed(&[("alpha", true, Some(20)), ("beta", true, Some(20))]);
        assert_eq!(
            select_url_test_member(&nodes, Some("beta"), 0, &tied).as_deref(),
            Some("alpha")
        );
        let values = observed(&[
            ("alpha", true, Some(20)),
            ("beta", true, Some(30)),
            ("gamma", true, Some(10)),
        ]);
        assert_eq!(
            select_url_test_member(&nodes, Some("alpha"), 0, &values).as_deref(),
            Some("gamma")
        );
    }

    #[test]
    fn url_test_retains_only_a_live_declared_preferred_member_within_tolerance() {
        let nodes = nodes();
        let values = observed(&[
            ("alpha", true, Some(100)),
            ("beta", true, Some(30)),
            ("gamma", true, Some(50)),
        ]);
        assert_eq!(
            select_url_test_member(&nodes, Some("alpha"), 70, &values).as_deref(),
            Some("alpha")
        );
        assert_eq!(
            select_url_test_member(&nodes, Some("alpha"), 69, &values).as_deref(),
            Some("beta")
        );
        // A prior winner that is already fastest remains selected.
        assert_eq!(
            select_url_test_member(&nodes, Some("beta"), 10, &values).as_deref(),
            Some("beta")
        );
        // Failed, unfinished and undeclared prior winners are ignored.
        let alpha_dead = observed(&[("alpha", false, Some(1)), ("beta", true, Some(30))]);
        assert_eq!(
            select_url_test_member(&nodes, Some("alpha"), 255, &alpha_dead).as_deref(),
            Some("beta")
        );
        let alpha_unfinished = observed(&[("alpha", true, None), ("beta", true, Some(30))]);
        assert_eq!(
            select_url_test_member(&nodes, Some("alpha"), 255, &alpha_unfinished).as_deref(),
            Some("beta")
        );
        assert_eq!(
            select_url_test_member(&nodes, Some("unknown"), 255, &values).as_deref(),
            Some("beta")
        );
        let absent = observed(&[("beta", true, Some(30))]);
        assert_eq!(
            select_url_test_member(&nodes, Some("alpha"), 255, &absent).as_deref(),
            Some("beta")
        );
    }

    #[test]
    fn url_test_tolerance_arithmetic_does_not_overflow() {
        let nodes = nodes();
        let max_preferred = observed(&[("alpha", true, Some(u32::MAX)), ("beta", true, Some(0))]);
        // The improvement exceeds tolerance even at the largest preferred latency.
        assert_eq!(
            select_url_test_member(&nodes, Some("alpha"), 255, &max_preferred).as_deref(),
            Some("beta")
        );
        assert_eq!(
            select_url_test_member(&nodes, Some("alpha"), 0, &max_preferred).as_deref(),
            Some("beta")
        );
        let boundary = observed(&[
            ("alpha", true, Some(u32::MAX)),
            ("beta", true, Some(u32::MAX - 255)),
        ]);
        assert_eq!(
            select_url_test_member(&nodes, Some("alpha"), 255, &boundary).as_deref(),
            Some("alpha")
        );
    }

    fn threshold_runtime(kind: &str, tolerance: u8, max_failed_times: u8) -> Arc<HealthRuntime> {
        let source = format!(
            "yone-profile: full-v2\nmode: rule\nproxies:\n  - {{name: alpha, type: http, server: 127.0.0.1, port: 18080}}\n  - {{name: beta, type: http, server: 127.0.0.1, port: 18081}}\nproxy-groups:\n  - {{name: g, type: {kind}, proxies: [alpha, beta], url: http://h.example/, interval: 1, timeout: 1, tolerance: {tolerance}, max-failed-times: {max_failed_times}, lazy: false}}\nrules:\n  - MATCH,g\n"
        );
        let config = parse_config(&source).expect("threshold fixture config");
        HealthRuntime::prepare(&config, &TrustAnchors::Webpki, 7)
            .expect("prepare threshold runtime")
    }

    fn commit(runtime: &HealthRuntime, items: &[(&str, bool, Option<u32>)]) {
        assert!(runtime.commit_round(&runtime.specs[0], observed(items)));
    }

    #[test]
    fn failure_threshold_requires_a_live_baseline_and_retains_it_until_the_bound() {
        let runtime = threshold_runtime("fallback", 0, 3);
        let initial = runtime.snapshot();
        for name in ["alpha", "beta"] {
            let node = &initial.groups["g"].nodes[name];
            assert!(!node.alive && node.latency_ms.is_none());
            assert_eq!(node.outcome, "NOT_YET_PROBED");
            assert_eq!(node.attempts, 0);
            assert_eq!(node.consecutive_failures, 0);
        }
        // Failures before the first successful observation never make a node
        // alive, even while the consecutive failure count is below the bound.
        for round in 1..=2 {
            commit(&runtime, &[("alpha", false, None)]);
            let snapshot = runtime.snapshot();
            let alpha = &snapshot.groups["g"].nodes["alpha"];
            assert!(
                !alpha.alive && alpha.latency_ms.is_none(),
                "round {round}: {alpha:?}"
            );
            assert_eq!(alpha.attempts, round);
            assert_eq!(alpha.consecutive_failures, round as u8);
            assert!(runtime.group_input("g").node_health.is_empty());
        }
        // Recovery resets the streak, then failures below the bound retain the
        // last successful latency and usable effective state.
        commit(&runtime, &[("alpha", true, Some(41))]);
        let recovered = runtime.snapshot();
        let alpha = &recovered.groups["g"].nodes["alpha"];
        assert!(alpha.alive);
        assert_eq!(alpha.latency_ms, Some(41));
        assert_eq!(alpha.consecutive_failures, 0);
        for round in 1..=2 {
            commit(&runtime, &[("alpha", false, None)]);
            let snapshot = runtime.snapshot();
            let alpha = &snapshot.groups["g"].nodes["alpha"];
            assert!(alpha.alive, "round {round}: {alpha:?}");
            assert_eq!(alpha.latency_ms, Some(41));
            assert_eq!(alpha.outcome, "TEST");
            assert_eq!(alpha.consecutive_failures, round as u8);
            assert!(!runtime.group_input("g").node_health.is_empty());
        }
        // Reaching the bound withdraws the node; no routing input remains.
        commit(&runtime, &[("alpha", false, None)]);
        let snapshot = runtime.snapshot();
        let alpha = &snapshot.groups["g"].nodes["alpha"];
        assert!(!alpha.alive);
        assert_eq!(alpha.latency_ms, None);
        assert_eq!(alpha.attempts, 6);
        assert_eq!(alpha.consecutive_failures, 3);
        assert!(!runtime.group_input("g").node_health.contains_key("alpha"));
        // A success re-establishes liveness and resets the streak.
        commit(&runtime, &[("alpha", true, Some(27))]);
        let repaired = runtime.snapshot();
        let alpha = &repaired.groups["g"].nodes["alpha"];
        assert!(alpha.alive);
        assert_eq!(alpha.latency_ms, Some(27));
        assert_eq!(alpha.consecutive_failures, 0);
        commit(&runtime, &[("alpha", false, None)]);
        let snapshot = runtime.snapshot();
        let alpha = &snapshot.groups["g"].nodes["alpha"];
        assert!(alpha.alive);
        assert_eq!(alpha.latency_ms, Some(27));
        assert_eq!(alpha.attempts, 8);
        assert_eq!(alpha.consecutive_failures, 1);
        // Unfinished probes count as failures only toward this generation's
        // bound; beta never established liveness.
        let beta = &snapshot.groups["g"].nodes["beta"];
        assert!(!beta.alive && beta.latency_ms.is_none());
        assert_eq!(beta.outcome, "HEALTH_PROBE_NOT_COMPLETED");
        assert_eq!(beta.attempts, 8);
        assert_eq!(beta.consecutive_failures, 8);
        assert_eq!(alpha.outcome, "TEST");
    }

    #[test]
    fn threshold_is_fail_fast_by_default_and_extreme_streaks_saturate() {
        let fast = threshold_runtime("fallback", 0, 1);
        let initial = fast.snapshot();
        let alpha = &initial.groups["g"].nodes["alpha"];
        assert!(!alpha.alive && alpha.latency_ms.is_none());
        assert_eq!(alpha.outcome, "NOT_YET_PROBED");
        assert_eq!(alpha.attempts, 0);
        assert_eq!(alpha.consecutive_failures, 0);
        commit(&fast, &[("alpha", true, Some(10))]);
        let measured = fast.snapshot();
        let alpha = &measured.groups["g"].nodes["alpha"];
        assert!(alpha.alive);
        assert_eq!(alpha.latency_ms, Some(10));
        assert_eq!(alpha.consecutive_failures, 0);
        commit(&fast, &[("alpha", false, None)]);
        let snapshot = fast.snapshot();
        let alpha = &snapshot.groups["g"].nodes["alpha"];
        assert!(!alpha.alive && alpha.latency_ms.is_none());
        assert_eq!(alpha.attempts, 2);
        assert_eq!(alpha.consecutive_failures, 1);

        let slow = threshold_runtime("load-balance", 0, 255);
        commit(&slow, &[("alpha", true, Some(99))]);
        for round in 1..=254u64 {
            commit(&slow, &[("alpha", false, None)]);
            let snapshot = slow.snapshot();
            let alpha = &snapshot.groups["g"].nodes["alpha"];
            assert!(alpha.alive, "pending round {round}: {alpha:?}");
            assert_eq!(alpha.latency_ms, Some(99));
            assert_eq!(alpha.attempts, round + 1);
            assert_eq!(alpha.consecutive_failures, round as u8);
        }
        commit(&slow, &[("alpha", false, None)]);
        let withdrawn = slow.snapshot();
        let alpha = &withdrawn.groups["g"].nodes["alpha"];
        assert!(!alpha.alive && alpha.latency_ms.is_none());
        assert_eq!(alpha.consecutive_failures, 255);
        for _ in 0..4 {
            commit(&slow, &[("alpha", false, None)]);
        }
        let snapshot = slow.snapshot();
        let alpha = &snapshot.groups["g"].nodes["alpha"];
        assert!(!alpha.alive && alpha.latency_ms.is_none());
        assert_eq!(alpha.attempts, 260);
        assert_eq!(alpha.consecutive_failures, 255);
        assert!(slow.group_input("g").node_health.is_empty());
        // A recovery clears even a saturated streak.
        commit(&slow, &[("alpha", true, Some(12))]);
        let cleared = slow.snapshot();
        let alpha = &cleared.groups["g"].nodes["alpha"];
        assert!(alpha.alive);
        assert_eq!(alpha.latency_ms, Some(12));
        assert_eq!(alpha.consecutive_failures, 0);
        commit(&slow, &[("alpha", false, None)]);
        let snapshot = slow.snapshot();
        let alpha = &snapshot.groups["g"].nodes["alpha"];
        assert!(alpha.alive);
        assert_eq!(alpha.latency_ms, Some(12));
        assert_eq!(alpha.attempts, 262);
        assert_eq!(alpha.consecutive_failures, 1);
    }

    #[test]
    fn url_test_tolerance_uses_effective_post_threshold_state() {
        let runtime = threshold_runtime("url-test", 20, 2);
        // alpha is the initial fastest member and becomes the preferred one.
        commit(
            &runtime,
            &[("alpha", true, Some(30)), ("beta", true, Some(40))],
        );
        assert_eq!(
            runtime.snapshot().groups["g"].nodes["alpha"].latency_ms,
            Some(30)
        );
        let initial = runtime.snapshot();
        assert_eq!(initial.groups["g"].nodes["alpha"].consecutive_failures, 0);
        assert_eq!(initial.groups["g"].nodes["beta"].consecutive_failures, 0);
        assert_eq!(
            runtime.group_input("g").url_test_preferences["g"].as_str(),
            "alpha"
        );
        // A pending failure keeps alpha's live latency; beta's improvement of
        // 10ms is still within alpha's 20ms tolerance, so alpha remains chosen.
        commit(
            &runtime,
            &[("alpha", false, None), ("beta", true, Some(20))],
        );
        let snapshot = runtime.snapshot();
        let alpha = &snapshot.groups["g"].nodes["alpha"];
        assert!(alpha.alive);
        assert_eq!(alpha.latency_ms, Some(30));
        assert_eq!(alpha.outcome, "TEST");
        assert_eq!(alpha.consecutive_failures, 1);
        assert_eq!(snapshot.groups["g"].nodes["beta"].consecutive_failures, 0);
        let input = runtime.group_input("g");
        assert_eq!(input.url_test_preferences["g"], "alpha");
        assert_eq!(input.node_health["alpha"].latency_ms, 30);
        // The second consecutive failure reaches the bound and withdraws alpha.
        // The preference moves to the actually live challenger without carrying
        // the withdrawn incumbent's latency or preference forward.
        commit(
            &runtime,
            &[("alpha", false, None), ("beta", true, Some(20))],
        );
        let snapshot = runtime.snapshot();
        let alpha = &snapshot.groups["g"].nodes["alpha"];
        assert!(!alpha.alive && alpha.latency_ms.is_none());
        assert_eq!(alpha.consecutive_failures, 2);
        let input = runtime.group_input("g");
        assert_eq!(input.url_test_preferences["g"], "beta");
        assert!(!input.node_health.contains_key("alpha"));
        assert_eq!(input.node_health["beta"].latency_ms, 20);
        // A recovered alpha participates from fresh measurements without
        // inheriting the withdrawn incumbent preference. beta is the current
        // incumbent at 40ms; alpha's 30ms improvement is within tolerance.
        commit(
            &runtime,
            &[("alpha", true, Some(30)), ("beta", true, Some(40))],
        );
        let recovered = runtime.snapshot();
        assert_eq!(recovered.groups["g"].nodes["alpha"].consecutive_failures, 0);
        let input = runtime.group_input("g");
        assert_eq!(input.url_test_preferences["g"], "beta");
        assert_eq!(input.node_health["alpha"].latency_ms, 30);
        assert_eq!(input.node_health["beta"].latency_ms, 40);

        // A retained incumbent is still displaced when a challenger improves
        // by more than tolerance, even while the incumbent's failure is pending.
        let switching = threshold_runtime("url-test", 20, 2);
        commit(
            &switching,
            &[("alpha", true, Some(30)), ("beta", true, Some(100))],
        );
        assert_eq!(
            switching.group_input("g").url_test_preferences["g"],
            "alpha"
        );
        commit(
            &switching,
            &[("alpha", false, None), ("beta", true, Some(5))],
        );
        let snapshot = switching.snapshot();
        let alpha = &snapshot.groups["g"].nodes["alpha"];
        assert!(alpha.alive);
        assert_eq!(alpha.latency_ms, Some(30));
        assert_eq!(alpha.consecutive_failures, 1);
        let input = switching.group_input("g");
        assert_eq!(input.url_test_preferences["g"], "beta");
        assert_eq!(input.node_health["beta"].latency_ms, 5);
        assert_eq!(input.node_health["alpha"].latency_ms, 30);
    }

    #[test]
    fn serialized_snapshot_exposes_raw_counter_without_probe_configuration() {
        let runtime = threshold_runtime("url-test", 20, 3);
        commit(
            &runtime,
            &[("alpha", true, Some(17)), ("beta", false, None)],
        );
        commit(&runtime, &[("alpha", false, None), ("beta", false, None)]);
        let value = serde_json::to_value(runtime.snapshot()).expect("serializable snapshot");
        assert_eq!(value["generation"], 7);
        let group = &value["groups"]["g"];
        assert_eq!(group["kind"], "url-test");
        assert_eq!(group["completed_rounds"], 2);
        let alpha = &group["nodes"]["alpha"];
        let keys: BTreeSet<&str> = alpha
            .as_object()
            .expect("node object")
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(
            keys,
            BTreeSet::from([
                "alive",
                "attempts",
                "consecutive_failures",
                "latency_ms",
                "outcome"
            ])
        );
        assert_eq!(alpha["alive"], true);
        assert_eq!(alpha["latency_ms"], 17);
        assert_eq!(alpha["outcome"], "TEST");
        assert_eq!(alpha["attempts"], 2);
        assert_eq!(alpha["consecutive_failures"], 1);
        let beta = &group["nodes"]["beta"];
        assert_eq!(beta["alive"], false);
        assert!(beta["latency_ms"].is_null());
        assert_eq!(beta["consecutive_failures"], 2);
        let serialized = value.to_string();
        for private in [
            "h.example",
            "max-failed-times",
            "max_failed_times",
            "tolerance",
            "\"url\":",
        ] {
            assert!(
                !serialized.contains(private),
                "unexpected serialized field: {private}"
            );
        }
    }

    #[test]
    fn prepared_request_heads_keep_fixed_defaults_and_append_only_configured_headers() {
        let plain = parse_config(
            "yone-profile: full-v2\nmode: rule\nproxies:\n  - {name: alpha, type: http, server: 127.0.0.1, port: 18080}\nproxy-groups:\n  - {name: g, type: url-test, proxies: [alpha], url: http://h.example/health?x=1, method: GET}\nrules:\n  - MATCH,g\n",
        )
        .expect("default request fixture");
        let plain =
            HealthRuntime::prepare(&plain, &TrustAnchors::Webpki, 1).expect("prepare plain");
        let spec = &plain.specs[0];
        assert_eq!(
            spec.url.request_head(spec.method, &spec.headers),
            "GET /health?x=1 HTTP/1.1\r\nHost: h.example\r\nUser-Agent: yone-health/1\r\nAccept: */*\r\nConnection: close\r\n\r\n"
        );

        let custom = parse_config(
            "yone-profile: full-v2\nmode: rule\nproxies:\n  - {name: alpha, type: http, server: 127.0.0.1, port: 18080}\nproxy-groups:\n  - name: g\n    type: url-test\n    proxies: [alpha]\n    url: http://h.example/health?x=1\n    method: HEAD\n    headers:\n      X-Trace: 'abc 123'\n      Authorization: \"Bearer  top-secret-header-token\"\nrules:\n  - MATCH,g\n",
        )
        .expect("custom request fixture");
        let custom =
            HealthRuntime::prepare(&custom, &TrustAnchors::Webpki, 1).expect("prepare custom");
        let spec = &custom.specs[0];
        assert_eq!(spec.method, HealthProbeMethod::Head);
        assert_eq!(
            spec.url.request_head(spec.method, &spec.headers),
            "HEAD /health?x=1 HTTP/1.1\r\nHost: h.example\r\nUser-Agent: yone-health/1\r\nAccept: */*\r\nConnection: close\r\nAuthorization: Bearer  top-secret-header-token\r\nX-Trace: abc 123\r\n\r\n"
        );
        let debug = format!("{:?}", custom.snapshot());
        assert!(!debug.contains("top-secret-header-token"));
        assert!(debug.contains("NOT_YET_PROBED"));
        let serialized = serde_json::to_string(&custom.snapshot()).expect("serialize snapshot");
        assert!(!serialized.contains("top-secret-header-token"));
        assert!(!serialized.contains("Authorization"));
        assert!(!serialized.contains("X-Trace"));

        let post = parse_config(
            "yone-profile: full-v2\nmode: rule\nproxies:\n  - {name: alpha, type: http, server: 127.0.0.1, port: 18080}\nproxy-groups:\n  - name: g\n    type: url-test\n    proxies: [alpha]\n    url: http://h.example/health?x=1\n    method: POST\n    headers:\n      X-Trace: 'abc 123'\n      Authorization: \"Bearer  top-secret-header-token\"\nrules:\n  - MATCH,g\n",
        )
        .expect("post request fixture");
        let post = HealthRuntime::prepare(&post, &TrustAnchors::Webpki, 1).expect("prepare post");
        let spec = &post.specs[0];
        assert_eq!(spec.method, HealthProbeMethod::Post);
        assert_eq!(
            spec.url.request_head(spec.method, &spec.headers),
            "POST /health?x=1 HTTP/1.1\r\nHost: h.example\r\nUser-Agent: yone-health/1\r\nAccept: */*\r\nConnection: close\r\nContent-Length: 0\r\nAuthorization: Bearer  top-secret-header-token\r\nX-Trace: abc 123\r\n\r\n"
        );
    }

    #[test]
    fn response_header_assertions_trim_ows_match_names_ignoring_case_and_require_all_occurrences() {
        let config = parse_config(
            "yone-profile: full-v2\nmode: rule\nproxies:\n  - {name: alpha, type: http, server: 127.0.0.1, port: 18080}\nproxy-groups:\n  - name: g\n    type: url-test\n    proxies: [alpha]\n    url: http://h.example/health\n    expected-headers:\n      X-Only: one\n      X-Health: 'Ready Token'\n      X-Empty: ''\nrules:\n  - MATCH,g\n",
        )
        .expect("expected-header fixture");
        let runtime =
            HealthRuntime::prepare(&config, &TrustAnchors::Webpki, 1).expect("prepare assertions");
        let spec = &runtime.specs[0];
        assert!(spec.headers.is_empty());
        assert_eq!(spec.expected_headers.len(), 3);
        let response = parse_probe_response(
            b"HTTP/1.1 204 No Content\r\nx-health:\t Ready Token \t\r\nX-Empty:\t \t\r\nX-Only:  one\t \r\nx-health: Ready Token\r\n\r\n",
        )
        .expect("valid response");
        assert_eq!(response.status, 204);
        let observed: Vec<(&str, &str)> = response
            .headers
            .iter()
            .map(|header| (header.name.as_str(), header.value.as_str()))
            .collect();
        assert_eq!(
            observed,
            vec![
                ("x-health", "Ready Token"),
                ("X-Empty", ""),
                ("X-Only", "one"),
                ("x-health", "Ready Token"),
            ]
        );
        assert!(expected_response_headers_match(
            &response,
            &spec.expected_headers,
            false,
        ));
        for mismatch in [
            b"HTTP/1.1 204 No Content\r\nX-Empty:\t \t\r\nX-Only: one\r\n\r\n".as_slice(),
            b"HTTP/1.1 204 No Content\r\nx-health: ready token\r\nX-Empty:\r\nX-Only: one\r\n\r\n".as_slice(),
            b"HTTP/1.1 204 No Content\r\nX-Health: Ready Token\r\nX-Empty:\r\nX-Only:  one  two \r\n\r\n".as_slice(),
            b"HTTP/1.1 204 No Content\r\nX-Health: Ready Token\r\nX-Empty:\r\nX-Only: one\r\nx-only: TWO\r\n\r\n".as_slice(),
            b"HTTP/1.1 204 No Content\r\nX-Health: Ready Token\r\nX-Empty:\r\nX-Only: one\r\nX-Empty: not-empty\r\n\r\n".as_slice(),
        ] {
            let response = parse_probe_response(mismatch).expect("syntactically valid");
            assert!(!expected_response_headers_match(
                &response,
                &spec.expected_headers,
                false,
            ));
        }
    }

    #[test]
    fn expected_header_values_opt_in_to_ascii_only_case_folding_and_still_require_all_fields() {
        let config = parse_config(
            "yone-profile: full-v2\nmode: rule\nproxies:\n  - {name: alpha, type: http, server: 127.0.0.1, port: 18080}\nproxy-groups:\n  - name: g\n    type: url-test\n    proxies: [alpha]\n    url: http://h.example/health\n    expected-headers:\n      X-Mixed: 'AZ[az]{\x60} 09'\n      X-Health: 'Ready Token'\n      X-Empty: ''\n    expected-headers-ascii-case-insensitive: true\nrules:\n  - MATCH,g\n",
        )
        .expect("case-folded expected-header fixture");
        let runtime = HealthRuntime::prepare(&config, &TrustAnchors::Webpki, 1)
            .expect("prepare folded header assertions");
        let spec = &runtime.specs[0];
        assert!(spec.expected_headers_ascii_case_insensitive);
        assert_eq!(spec.expected_headers.len(), 3);

        // Names always ignore ASCII case. With the explicit opt-in, every
        // occurrence's value folds only ASCII letters; punctuation, digits,
        // non-ASCII characters and internal whitespace remain exact.
        let accepted = parse_probe_response(
            b"HTTP/1.1 204 No Content\r\nx-health: rEaDy tOkEn\r\nX-Empty:\r\nX-Mixed: az[AZ]{\x60} 09\r\nx-health: READY TOKEN\r\n\r\n",
        )
        .expect("valid folded response");
        assert!(expected_response_headers_match(
            &accepted,
            &spec.expected_headers,
            true,
        ));
        assert!(!expected_response_headers_match(
            &accepted,
            &spec.expected_headers,
            false,
        ));
        for rejected in [
            b"HTTP/1.1 204 No Content\r\nX-Empty:\r\nX-Mixed: az[AZ]{\x60} 09\r\n\r\n".as_slice(),
            b"HTTP/1.1 204 No Content\r\nx-health: READY TOKEN\r\nX-Empty:\r\nX-Mixed: az[AZ]{\x60} 09\r\nx-health: rEaDy  tOkEn\r\n\r\n".as_slice(),
            b"HTTP/1.1 204 No Content\r\nX-Health: READY TOKEN\r\nX-Empty: x\r\nX-Mixed: az[AZ]{\x60} 09\r\n\r\n".as_slice(),
            b"HTTP/1.1 204 No Content\r\nX-Health: READY TOKEN\r\nX-Empty:\r\nX-Mixed: az(AZ){\x60} 09\r\n\r\n".as_slice(),
            b"HTTP/1.1 204 No Content\r\nX-Health: R\xc3\x89ADY TOKEN\r\nX-Empty:\r\nX-Mixed: az[AZ]{\x60} 09\r\n\r\n".as_slice(),
            b"HTTP/1.1 204 No Content\r\nX-Health: READY\tTOKEN\r\nX-Empty:\r\nX-Mixed: az[AZ]{\x60} 09\r\n\r\n".as_slice(),
        ] {
            let response = parse_probe_response(rejected).expect("syntactically valid");
            assert!(!expected_response_headers_match(
                &response,
                &spec.expected_headers,
                true,
            ));
        }
        assert!(expected_header_values_equal(
            "Ready\u{00e9}!",
            "ready\u{00e9}!",
            true
        ));
        assert!(!expected_header_values_equal(
            "Ready\u{00c9}!",
            "ready\u{00e9}!",
            true
        ));
        assert!(!expected_header_values_equal(
            "Ready-\u{212a}",
            "ready-k",
            true
        ));
        assert!(!expected_header_values_equal("A  B", "a b", true));
        assert!(expected_header_values_equal("42", "42", true));
        assert!(expected_header_values_equal("", "", true));
        assert!(!expected_header_values_equal("", " ", false));
        assert!(expected_header_values_equal("Exact", "Exact", false));
        assert!(!expected_header_values_equal("Exact", "exact", false));
    }

    #[tokio::test]
    async fn expected_response_body_assertion_requires_exact_declared_length_and_reads_no_beyond() {
        use std::io::Cursor;
        let expectation = |body: &str| -> HealthExpectedBody {
            let source = format!(
                "yone-profile: full-v2\nmode: rule\nproxies:\n  - {{name: alpha, type: http, server: 127.0.0.1, port: 18080}}\nproxy-groups:\n  - {{name: g, type: url-test, proxies: [alpha], url: http://h.example/health, expected-body: '{body}'}}\nrules:\n  - MATCH,g\n"
            );
            let config = parse_config(&source).expect("expected-body fixture");
            HealthRuntime::prepare(&config, &TrustAnchors::Webpki, 1)
                .expect("prepare body assertions")
                .specs[0]
                .expected_body
                .clone()
                .expect("explicit expected-body")
        };
        let ready = expectation("ready!");
        let empty = expectation("");
        let response = |status: u16, headers: &[(&str, &str)]| ProbeResponse {
            status,
            headers: headers
                .iter()
                .map(|(name, value)| ProbeHeader {
                    name: (*name).to_owned(),
                    value: (*value).to_owned(),
                })
                .collect(),
        };
        let six = response(200, &[("Content-Length", "6")]);
        // A complete buffered body is compared only through its declared length.
        let mut stream = Cursor::new(b"must-not-be-read".as_slice());
        assert_eq!(
            expected_response_body_matches(
                &mut stream,
                HealthProbeMethod::Get,
                &six,
                b"ready!!",
                &ready
            )
            .await,
            Ok(true)
        );
        assert_eq!(stream.position(), 0);
        assert_eq!(
            expected_response_body_matches(
                &mut stream,
                HealthProbeMethod::Get,
                &six,
                b"ready?!",
                &ready
            )
            .await,
            Ok(false)
        );
        assert_eq!(stream.position(), 0);
        // A partial buffered body reads exactly the remaining declared bytes.
        let mut stream = Cursor::new(b"dy!trailing".as_slice());
        assert_eq!(
            expected_response_body_matches(
                &mut stream,
                HealthProbeMethod::Get,
                &six,
                b"rea",
                &ready
            )
            .await,
            Ok(true)
        );
        assert_eq!(stream.position(), 3);
        let mut stream = Cursor::new(b"dy?trailing".as_slice());
        assert_eq!(
            expected_response_body_matches(
                &mut stream,
                HealthProbeMethod::Get,
                &six,
                b"rea",
                &ready
            )
            .await,
            Ok(false)
        );
        assert_eq!(stream.position(), 3);
        // A declared length that differs from the configured body fails without reading.
        for declared in ["0", "5", "7", "18446744073709551615"] {
            let response = response(200, &[("Content-Length", declared)]);
            let mut stream = Cursor::new(b"dy!trailing".as_slice());
            assert_eq!(
                expected_response_body_matches(
                    &mut stream,
                    HealthProbeMethod::Get,
                    &response,
                    b"rea",
                    &ready
                )
                .await,
                Ok(false),
                "{declared}"
            );
            assert_eq!(stream.position(), 0, "{declared}");
        }
        // Premature EOF before the declared length is an incomplete response.
        for (buffered, source) in [
            (b"ready".as_slice(), b"".as_slice()),
            (b"rea".as_slice(), b"dy".as_slice()),
        ] {
            let mut stream = Cursor::new(source);
            assert_eq!(
                expected_response_body_matches(
                    &mut stream,
                    HealthProbeMethod::Get,
                    &six,
                    buffered,
                    &ready
                )
                .await,
                Err("HEALTH_INCOMPLETE_BODY")
            );
        }
        // Only an unambiguous single Content-Length header frames the entity.
        for headers in [
            vec![("Transfer-Encoding", "chunked")],
            vec![("transfer-encoding", "identity"), ("Content-Length", "6")],
            vec![("Content-Type", "text/plain")],
        ] {
            let response = response(200, &headers);
            let mut stream = Cursor::new(b"dy!".as_slice());
            assert_eq!(
                expected_response_body_matches(
                    &mut stream,
                    HealthProbeMethod::Get,
                    &response,
                    b"rea",
                    &ready
                )
                .await,
                Err("HEALTH_RESPONSE_UNSUPPORTED_FRAMING"),
                "{headers:?}"
            );
            assert_eq!(stream.position(), 0);
        }
        for headers in [
            vec![("Content-Length", "6"), ("content-length", "6")],
            vec![("Content-Length", "6"), ("Content-Length", "7")],
        ] {
            let response = response(200, &headers);
            let mut stream = Cursor::new(b"dy!".as_slice());
            assert_eq!(
                expected_response_body_matches(
                    &mut stream,
                    HealthProbeMethod::Get,
                    &response,
                    b"rea",
                    &ready
                )
                .await,
                Err("HEALTH_INVALID_RESPONSE"),
                "{headers:?}"
            );
            assert_eq!(stream.position(), 0);
        }
        for bad in [
            "",
            "+6",
            "-1",
            "6 ",
            " 6",
            "6x",
            "6, 6",
            "18446744073709551616",
        ] {
            let response = response(200, &[("Content-Length", bad)]);
            let mut stream = Cursor::new(b"dy!".as_slice());
            assert_eq!(
                expected_response_body_matches(
                    &mut stream,
                    HealthProbeMethod::Get,
                    &response,
                    b"rea",
                    &ready
                )
                .await,
                Err("HEALTH_INVALID_RESPONSE"),
                "{bad:?}"
            );
            assert_eq!(stream.position(), 0);
        }
        // HEAD and bodyless final status classes assert an empty configured body
        // without requiring or reading entity framing.
        for status in [204u16, 205, 304] {
            let unframed = response(status, &[("Transfer-Encoding", "chunked")]);
            for expected in [&ready, &empty] {
                let mut stream = Cursor::new(b"must-not-be-read".as_slice());
                assert_eq!(
                    expected_response_body_matches(
                        &mut stream,
                        HealthProbeMethod::Get,
                        &unframed,
                        b"leftover",
                        expected
                    )
                    .await,
                    Ok(expected.value().is_empty()),
                    "{status} {expected:?}"
                );
                assert_eq!(stream.position(), 0);
            }
        }
        for (status, method) in [
            (200u16, HealthProbeMethod::Head),
            (204, HealthProbeMethod::Head),
            (204, HealthProbeMethod::Get),
        ] {
            let unframed = response(status, &[]);
            let mut stream = Cursor::new(b"must-not-be-read".as_slice());
            assert_eq!(
                expected_response_body_matches(&mut stream, method, &unframed, b"", &empty).await,
                Ok(true),
                "{status} {method:?}"
            );
            assert_eq!(
                expected_response_body_matches(&mut stream, method, &unframed, b"", &ready).await,
                Ok(false),
                "{status} {method:?}"
            );
            assert_eq!(stream.position(), 0);
        }
        // An empty configured body still requires unambiguous framing on GET.
        let zero = response(200, &[("Content-Length", "0")]);
        let unframed = response(200, &[]);
        let mut stream = Cursor::new(b"must-not-be-read".as_slice());
        assert_eq!(
            expected_response_body_matches(&mut stream, HealthProbeMethod::Get, &zero, b"", &empty)
                .await,
            Ok(true)
        );
        assert_eq!(
            expected_response_body_matches(
                &mut stream,
                HealthProbeMethod::Get,
                &unframed,
                b"",
                &empty
            )
            .await,
            Err("HEALTH_RESPONSE_UNSUPPORTED_FRAMING")
        );
        assert_eq!(stream.position(), 0);
    }

    #[tokio::test]
    async fn expected_response_body_prefix_checks_only_declared_prefix_bytes_and_requires_framing()
    {
        use std::io::Cursor;
        let expectation = |prefix: &str| -> HealthExpectedBodyPrefix {
            let source = format!(
                "yone-profile: full-v2\nmode: rule\nproxies:\n  - {{name: alpha, type: http, server: 127.0.0.1, port: 18080}}\nproxy-groups:\n  - {{name: g, type: url-test, proxies: [alpha], url: http://h.example/health, expected-body-prefix: '{prefix}'}}\nrules:\n  - MATCH,g\n"
            );
            let config = parse_config(&source).expect("expected-body-prefix fixture");
            let runtime = HealthRuntime::prepare(&config, &TrustAnchors::Webpki, 1)
                .expect("prepare prefix assertion");
            assert!(runtime.specs[0].expected_body.is_none());
            runtime.specs[0]
                .expected_body_prefix
                .clone()
                .expect("explicit expected-body-prefix")
        };
        let prefix = expectation("rea");
        let unicode = expectation("é!");
        let response = |status: u16, headers: &[(&str, &str)]| ProbeResponse {
            status,
            headers: headers
                .iter()
                .map(|(name, value)| ProbeHeader {
                    name: (*name).to_owned(),
                    value: (*value).to_owned(),
                })
                .collect(),
        };
        let six = response(200, &[("Content-Length", "6")]);
        // Complete buffered bodies compare only their prefix bytes.
        let mut stream = Cursor::new(b"must-not-be-read".as_slice());
        assert_eq!(
            expected_response_body_prefix_matches(
                &mut stream,
                HealthProbeMethod::Get,
                &six,
                b"ready!",
                &prefix
            )
            .await,
            Ok(true)
        );
        assert_eq!(stream.position(), 0);
        assert_eq!(
            expected_response_body_prefix_matches(
                &mut stream,
                HealthProbeMethod::Get,
                &six,
                b"reXdy!",
                &prefix
            )
            .await,
            Ok(false)
        );
        assert_eq!(stream.position(), 0);
        // A longer declaration is accepted without awaiting or retaining its remainder.
        let mut stream = Cursor::new(b"ady!!never-consumed".as_slice());
        assert_eq!(
            expected_response_body_prefix_matches(
                &mut stream,
                HealthProbeMethod::Get,
                &six,
                b"re",
                &prefix
            )
            .await,
            Ok(true)
        );
        assert_eq!(stream.position(), 1);
        let mut stream = Cursor::new(b"dX!never-consumed".as_slice());
        assert_eq!(
            expected_response_body_prefix_matches(
                &mut stream,
                HealthProbeMethod::Get,
                &six,
                b"re",
                &prefix
            )
            .await,
            Ok(false)
        );
        assert_eq!(stream.position(), 1);
        // A huge declaration still reads only the short prefix.
        let huge = response(200, &[("Content-Length", "18446744073709551615")]);
        let mut stream = Cursor::new(b"ready!remainder".as_slice());
        assert_eq!(
            expected_response_body_prefix_matches(
                &mut stream,
                HealthProbeMethod::Get,
                &huge,
                b"",
                &prefix
            )
            .await,
            Ok(true)
        );
        assert_eq!(stream.position(), 3);
        let mut stream = Cursor::new(b"xyz!remainder".as_slice());
        assert_eq!(
            expected_response_body_prefix_matches(
                &mut stream,
                HealthProbeMethod::Get,
                &huge,
                b"",
                &prefix
            )
            .await,
            Ok(false)
        );
        assert_eq!(stream.position(), 3);
        // Unicode is compared as configured bytes even when split across reads.
        let mut stream = Cursor::new([0xa9, b'!', b'x'].as_slice());
        assert_eq!(
            expected_response_body_prefix_matches(
                &mut stream,
                HealthProbeMethod::Get,
                &six,
                &[0xc3],
                &unicode
            )
            .await,
            Ok(true)
        );
        assert_eq!(stream.position(), 2);
        let mut stream = Cursor::new([0xa8, b'!'].as_slice());
        assert_eq!(
            expected_response_body_prefix_matches(
                &mut stream,
                HealthProbeMethod::Get,
                &six,
                &[0xc3],
                &unicode
            )
            .await,
            Ok(false)
        );
        assert_eq!(stream.position(), 2);
        // A declaration shorter than the nonempty prefix fails without reading.
        for declared in ["0", "1", "2"] {
            let short = response(200, &[("Content-Length", declared)]);
            let mut stream = Cursor::new(b"rea".as_slice());
            assert_eq!(
                expected_response_body_prefix_matches(
                    &mut stream,
                    HealthProbeMethod::Get,
                    &short,
                    b"",
                    &prefix
                )
                .await,
                Ok(false),
                "{declared}"
            );
            assert_eq!(stream.position(), 0);
        }
        // A declaration exactly the prefix length succeeds from buffered bytes.
        let sized = response(200, &[("Content-Length", "3")]);
        let mut stream = Cursor::new(b"not-read".as_slice());
        assert_eq!(
            expected_response_body_prefix_matches(
                &mut stream,
                HealthProbeMethod::Get,
                &sized,
                b"ready remainder",
                &prefix
            )
            .await,
            Ok(true)
        );
        assert_eq!(stream.position(), 0);
        // EOF before the prefix is complete remains an incomplete response.
        for (declared, buffered, source) in [
            ("6", b"re".as_slice(), b"".as_slice()),
            ("18446744073709551615", b"".as_slice(), b"re".as_slice()),
        ] {
            let response = response(200, &[("Content-Length", declared)]);
            let mut stream = Cursor::new(source);
            assert_eq!(
                expected_response_body_prefix_matches(
                    &mut stream,
                    HealthProbeMethod::Get,
                    &response,
                    buffered,
                    &prefix
                )
                .await,
                Err("HEALTH_INCOMPLETE_BODY"),
                "{declared} {buffered:?} {source:?}"
            );
        }
        // Prefix mode retains strict unambiguous framing and never reads on framing errors.
        for (headers, expected) in [
            (
                vec![("Transfer-Encoding", "chunked")],
                Err("HEALTH_RESPONSE_UNSUPPORTED_FRAMING"),
            ),
            (
                vec![("transfer-encoding", "identity"), ("Content-Length", "6")],
                Err("HEALTH_RESPONSE_UNSUPPORTED_FRAMING"),
            ),
            (
                vec![("Content-Type", "text/plain")],
                Err("HEALTH_RESPONSE_UNSUPPORTED_FRAMING"),
            ),
            (
                vec![("Content-Length", "6"), ("content-length", "6")],
                Err("HEALTH_INVALID_RESPONSE"),
            ),
            (
                vec![("Content-Length", "6"), ("Content-Length", "7")],
                Err("HEALTH_INVALID_RESPONSE"),
            ),
            (
                vec![("Content-Length", "+6")],
                Err("HEALTH_INVALID_RESPONSE"),
            ),
            (
                vec![("Content-Length", "6, 6")],
                Err("HEALTH_INVALID_RESPONSE"),
            ),
            (
                vec![("Content-Length", "18446744073709551616")],
                Err("HEALTH_INVALID_RESPONSE"),
            ),
        ] {
            let response = response(200, &headers);
            let mut stream = Cursor::new(b"ready!".as_slice());
            assert_eq!(
                expected_response_body_prefix_matches(
                    &mut stream,
                    HealthProbeMethod::Get,
                    &response,
                    b"rea",
                    &prefix
                )
                .await,
                expected,
                "{headers:?}"
            );
            assert_eq!(stream.position(), 0, "{headers:?}");
        }
        // HEAD and bodyless statuses never carry a nonempty prefix and read nothing.
        for (status, method) in [
            (200u16, HealthProbeMethod::Head),
            (204, HealthProbeMethod::Head),
            (204, HealthProbeMethod::Get),
            (205, HealthProbeMethod::Get),
            (304, HealthProbeMethod::Get),
        ] {
            let unframed = response(status, &[("Transfer-Encoding", "chunked")]);
            let mut stream = Cursor::new(b"must-not-be-read".as_slice());
            assert_eq!(
                expected_response_body_prefix_matches(
                    &mut stream,
                    method,
                    &unframed,
                    b"rea",
                    &prefix
                )
                .await,
                Ok(false),
                "{status} {method:?}"
            );
            assert_eq!(stream.position(), 0);
        }
        let zero = response(200, &[("Content-Length", "0")]);
        let mut stream = Cursor::new(b"must-not-be-read".as_slice());
        assert_eq!(
            expected_response_body_prefix_matches(
                &mut stream,
                HealthProbeMethod::Get,
                &zero,
                b"",
                &prefix
            )
            .await,
            Ok(false)
        );
        assert_eq!(stream.position(), 0);
    }

    #[tokio::test]
    async fn response_header_field_ceiling_counts_only_complete_parsed_fields_before_status_matching(
    ) {
        fn spec(limit: Option<usize>) -> AutoGroupSpec {
            let field = limit.map_or_else(String::new, |value| {
                format!(", max-response-header-fields: {value}")
            });
            let source = format!(
                "yone-profile: full-v2\nmode: rule\nproxies:\n  - {{name: alpha, type: http, server: 127.0.0.1, port: 18080}}\nproxy-groups:\n  - {{name: g, type: url-test, proxies: [alpha], url: http://h.example/health{field}}}\nrules:\n  - MATCH,g\n"
            );
            let config = parse_config(&source).expect("header-field ceiling fixture");
            let runtime = HealthRuntime::prepare(&config, &TrustAnchors::Webpki, 1)
                .expect("prepare header-field ceiling");
            runtime.specs[0].clone()
        }

        fn head(status: &str, lines: &[String]) -> Vec<u8> {
            let mut response = format!("HTTP/1.1 {status}\r\n");
            for line in lines {
                response.push_str(line);
                response.push_str("\r\n");
            }
            response.push_str("\r\n");
            response.into_bytes()
        }

        fn numbered(count: usize) -> Vec<String> {
            (0..count)
                .map(|index| format!("X-Field-{index}: value"))
                .collect()
        }

        async fn exchange(
            spec: AutoGroupSpec,
            response: Vec<u8>,
        ) -> (Result<(), &'static str>, Vec<u8>) {
            let (mut client, mut peer) = tokio::io::duplex(65_536);
            peer.write_all(&response)
                .await
                .expect("queue response head");
            let result = probe_exchange(&mut client, &spec).await;
            drop(client);
            let mut request = Vec::new();
            peer.read_to_end(&mut request)
                .await
                .expect("capture request");
            (result, request)
        }

        // Omitting the key adds no field-count rejection beyond the byte bound,
        // including more fields than the largest configurable explicit ceiling.
        let (result, request) = exchange(spec(None), head("204 No Content", &numbered(300))).await;
        assert_eq!(result, Ok(()));
        assert!(request.starts_with(b"GET /health HTTP/1.1\r\nHost: h.example\r\n"));

        // The status line and terminating empty line are not fields. Equal
        // ceilings accept zero through that many fields, including empty values.
        for (limit, lines, expected) in [
            (1, vec![], Ok(())),
            (1, vec!["X-One: value".to_owned()], Ok(())),
            (1, vec!["X-Empty:".to_owned()], Ok(())),
            (
                1,
                vec!["X-One: value".to_owned(), "X-Two: value".to_owned()],
                Err("HEALTH_RESPONSE_TOO_MANY_HEADERS"),
            ),
            (
                2,
                vec!["X-Dup: one".to_owned(), "x-dup: two".to_owned()],
                Ok(()),
            ),
            (
                1,
                vec!["X-Dup: one".to_owned(), "x-dup: two".to_owned()],
                Err("HEALTH_RESPONSE_TOO_MANY_HEADERS"),
            ),
        ] {
            let label = format!("limit={limit} fields={lines:?}");
            let (result, _) = exchange(spec(Some(limit)), head("204 No Content", &lines)).await;
            assert_eq!(result, expected, "{label}");
        }
        let inclusive = numbered(256);
        let (result, _) = exchange(spec(Some(256)), head("204 No Content", &inclusive)).await;
        assert_eq!(result, Ok(()));
        let over = numbered(257);
        let (result, _) = exchange(spec(Some(256)), head("204 No Content", &over)).await;
        assert_eq!(result, Err("HEALTH_RESPONSE_TOO_MANY_HEADERS"));

        // Complete head syntax is validated before the field ceiling. Once the
        // head parses, exceeding the ceiling wins over expected-status matching.
        let malformed = vec!["X-One: value".to_owned(), "Malformed-Field".to_owned()];
        let (result, _) =
            exchange(spec(Some(1)), head("503 Service Unavailable", &malformed)).await;
        assert_eq!(result, Err("HEALTH_INVALID_RESPONSE"));
        let pair = vec!["X-One: value".to_owned(), "X-Two: value".to_owned()];
        let (result, _) = exchange(spec(Some(1)), head("503 Service Unavailable", &pair)).await;
        assert_eq!(result, Err("HEALTH_RESPONSE_TOO_MANY_HEADERS"));
        let (result, _) = exchange(spec(Some(2)), head("503 Service Unavailable", &pair)).await;
        assert_eq!(result, Err("HEALTH_HTTP_UNEXPECTED_STATUS"));
    }

    #[tokio::test]
    async fn expected_chunked_body_exact_mode_is_strict_bounded_and_opt_in() {
        use std::io::Cursor;
        let prepared = |body: &str| -> AutoGroupSpec {
            let source = format!(
                "yone-profile: full-v2\nmode: rule\nproxies:\n  - {{name: alpha, type: http, server: 127.0.0.1, port: 18080}}\nproxy-groups:\n  - {{name: g, type: url-test, proxies: [alpha], url: http://h.example/health, expected-body: '{body}', accept-chunked-body: true}}\nrules:\n  - MATCH,g\n"
            );
            let config = parse_config(&source).expect("chunked-body fixture");
            let spec = HealthRuntime::prepare(&config, &TrustAnchors::Webpki, 1)
                .expect("prepare chunked-body assertion")
                .specs[0]
                .clone();
            assert!(spec.accept_chunked_body);
            spec
        };
        let spec = prepared("ready!");
        let ready = spec.expected_body.clone().expect("exact expected body");
        let ten = prepared("0123456789")
            .expected_body
            .clone()
            .expect("ten-byte expected body");
        let empty = prepared("")
            .expected_body
            .clone()
            .expect("empty expected body");
        let single_byte = prepared("x");
        let one = single_byte
            .expected_body
            .clone()
            .expect("one-byte expected body");
        let response = |status: u16, headers: &[(&str, &str)]| ProbeResponse {
            status,
            headers: headers
                .iter()
                .map(|(name, value)| ProbeHeader {
                    name: (*name).to_owned(),
                    value: (*value).to_owned(),
                })
                .collect(),
        };
        let chunked = response(200, &[("Transfer-Encoding", "ChUnKeD")]);
        async fn matches<S: AsyncRead + Unpin>(
            stream: &mut S,
            response: &ProbeResponse,
            buffered: &[u8],
            wanted: &HealthExpectedBody,
            accept: bool,
        ) -> Result<bool, &'static str> {
            expected_response_body_matches_with_framing(
                stream,
                HealthProbeMethod::Get,
                response,
                buffered,
                wanted,
                accept,
                false,
            )
            .await
        }

        // Absence of the opt-in retains rejection before any body decoding,
        // even for an otherwise valid chunked representation.
        let valid = b"6\r\nready!\r\n0\r\n\r\n";
        let mut stream = Cursor::new(b"must-not-read".as_slice());
        assert_eq!(
            matches(&mut stream, &chunked, valid, &ready, false).await,
            Err("HEALTH_RESPONSE_UNSUPPORTED_FRAMING")
        );
        assert_eq!(stream.position(), 0);

        // Complete buffered and streamed encodings, multiple chunks, leading
        // zeros and uppercase hexadecimal digits are accepted. Bytes after
        // the terminal chunk are never consumed.
        for wire in [
            valid.as_slice(),
            b"3\r\nrea\r\n3\r\ndy!\r\n0\r\n\r\n".as_slice(),
            b"0006\r\nready!\r\n0000\r\n\r\n".as_slice(),
            b"6\r\nready!\r\n0\r\n\r\nignored-after-terminal".as_slice(),
        ] {
            let mut stream = Cursor::new(b"must-not-read".as_slice());
            assert_eq!(
                matches(&mut stream, &chunked, wire, &ready, true).await,
                Ok(true)
            );
            assert_eq!(stream.position(), 0);
        }
        let mut stream = Cursor::new(b"dy!\r\n0\r\n\r\nignored-after-terminal".as_slice());
        assert_eq!(
            matches(&mut stream, &chunked, b"6\r\nrea", &ready, true).await,
            Ok(true)
        );
        let mut stream = Cursor::new(b"A\r\n0123456789\r\n0\r\n\r\n".as_slice());
        assert_eq!(
            matches(&mut stream, &chunked, b"", &ten, true).await,
            Ok(true)
        );
        // An empty exact expectation accepts only an actual zero-byte entity.
        let mut stream = Cursor::new(b"must-not-read".as_slice());
        for wire in [b"0\r\n\r\n".as_slice(), b"0000\r\n\r\n".as_slice()] {
            assert_eq!(
                matches(&mut stream, &chunked, wire, &empty, true).await,
                Ok(true)
            );
        }
        for wire in [
            b"5\r\nready\r\n0\r\n\r\n".as_slice(),
            b"6\r\nReady!\r\n0\r\n\r\n".as_slice(),
            b"7\r\nready!!\r\n0\r\n\r\n".as_slice(),
            b"6\r\nready!\r\n1\r\n!\r\n0\r\n\r\n".as_slice(),
            b"1\r\nx\r\n0\r\n\r\n".as_slice(),
        ] {
            let mut stream = Cursor::new(b"must-not-read".as_slice());
            let wanted = if wire.starts_with(b"1") {
                &empty
            } else {
                &ready
            };
            assert_eq!(
                matches(&mut stream, &chunked, wire, wanted, true).await,
                Ok(false),
                "{wire:?}"
            );
            assert_eq!(stream.position(), 0);
        }

        // The opt-in is a one-coding subset. Duplicate or combined codings,
        // extensions and nonempty trailers are unsupported, not ignored.
        let mut stream = Cursor::new(b"must-not-read".as_slice());
        for headers in [
            vec![("Transfer-Encoding", "gzip, chunked")],
            vec![("transfer-encoding", "identity")],
            vec![("Transfer-Encoding", "")],
            vec![
                ("Transfer-Encoding", "chunked"),
                ("transfer-encoding", "chunked"),
            ],
        ] {
            let ham = response(200, &headers);
            assert_eq!(
                matches(&mut stream, &ham, valid, &ready, true).await,
                Err("HEALTH_RESPONSE_UNSUPPORTED_FRAMING"),
                "{headers:?}"
            );
        }
        for headers in [
            vec![("Transfer-Encoding", "chunked"), ("Content-Length", "6")],
            vec![
                ("Content-Length", "999"),
                ("Transfer-Encoding", "chunked"),
                ("content-length", "0"),
            ],
        ] {
            let ambiguous = response(200, &headers);
            assert_eq!(
                matches(&mut stream, &ambiguous, valid, &ready, true).await,
                Err("HEALTH_INVALID_RESPONSE"),
                "{headers:?}"
            );
        }
        assert_eq!(stream.position(), 0);
        for wire in [
            b"6;ext=1\r\nready!\r\n0\r\n\r\n".as_slice(),
            b";ext\r\n".as_slice(),
            b"6\r\nready!\r\n0\r\nX-Trailer: value\r\n\r\n".as_slice(),
        ] {
            assert_eq!(
                matches(&mut stream, &chunked, wire, &ready, true).await,
                Err("HEALTH_RESPONSE_UNSUPPORTED_FRAMING"),
                "{wire:?}"
            );
        }
        let mut stream = Cursor::new(b"".as_slice());
        for wire in [
            b"".as_slice(),
            b"6\r\nrea".as_slice(),
            b"6\r\nready!".as_slice(),
            b"6\r\nready!\r".as_slice(),
            b"6\r\nready!\r\n0\r\n".as_slice(),
            b"6\r\nready!\r\n0\r\n\r".as_slice(),
            b"0\r\n".as_slice(),
        ] {
            assert_eq!(
                matches(&mut stream, &chunked, wire, &ready, true).await,
                Err("HEALTH_INCOMPLETE_BODY"),
                "{wire:?}"
            );
        }
        for wire in [
            b"\r\n".as_slice(),
            b"6\nready!\r\n0\r\n\r\n".as_slice(),
            b"6\rX".as_slice(),
            b"6 \r\n".as_slice(),
            b" 6\r\n".as_slice(),
            b"+6\r\n".as_slice(),
            b"0x6\r\n".as_slice(),
            b"0G\r\n".as_slice(),
            b"10000000000000000\r\n".as_slice(),
            b"6\r\nready!\n0\r\n\r\n".as_slice(),
            b"6\r\nready!\r\n0\n".as_slice(),
            b"6\r\nready!\r\n0\r\n\rX".as_slice(),
        ] {
            assert_eq!(
                matches(&mut stream, &chunked, wire, &ready, true).await,
                Err("HEALTH_INVALID_RESPONSE"),
                "{wire:?}"
            );
        }
        assert_eq!(stream.position(), 0);

        // The opt-in still accepts ordinary unambiguous Content-Length framing.
        let length = response(200, &[("Content-Length", "6")]);
        assert_eq!(
            matches(&mut stream, &length, b"ready!", &ready, true).await,
            Ok(true)
        );
        assert_eq!(
            matches(&mut stream, &length, b"Ready!", &ready, true).await,
            Ok(false)
        );
        // HEAD and semantically bodyless statuses do not decode even a
        // configured chunked encoding.
        for (status, method) in [
            (200, HealthProbeMethod::Head),
            (204, HealthProbeMethod::Get),
            (205, HealthProbeMethod::Get),
            (304, HealthProbeMethod::Get),
            (100, HealthProbeMethod::Get),
        ] {
            let head = response(status, &[("Transfer-Encoding", "chunked")]);
            assert_eq!(
                expected_response_body_matches_with_framing(
                    &mut stream,
                    method,
                    &head,
                    b"",
                    &empty,
                    true,
                    false,
                )
                .await,
                Ok(true),
                "{status} {method:?}"
            );
        }
        assert_eq!(stream.position(), 0);

        // The fixed bound counts wire bytes only from the entity, inclusive.
        assert_eq!(MAX_HEALTH_CHUNKED_BODY_WIRE_BYTES, 8192);
        let mut boundary = vec![b'0'; MAX_HEALTH_CHUNKED_BODY_WIRE_BYTES - 11];
        boundary.extend_from_slice(b"1\r\nx\r\n0\r\n\r\n");
        assert_eq!(boundary.len(), MAX_HEALTH_CHUNKED_BODY_WIRE_BYTES);
        assert_eq!(
            matches(&mut stream, &chunked, &boundary, &one, true).await,
            Ok(true)
        );
        assert_eq!(stream.position(), 0);
        let mut beyond = vec![b'0'; MAX_HEALTH_CHUNKED_BODY_WIRE_BYTES - 10];
        beyond.extend_from_slice(b"1\r\nx\r\n0\r\n\r\n");
        assert_eq!(beyond.len(), MAX_HEALTH_CHUNKED_BODY_WIRE_BYTES + 1);
        let mut stream = Cursor::new(beyond.as_slice());
        assert_eq!(
            matches(&mut stream, &chunked, b"", &one, true).await,
            Err("HEALTH_CHUNKED_BODY_TOO_LARGE")
        );
        assert!(stream.position() <= MAX_HEALTH_CHUNKED_BODY_WIRE_BYTES as u64);
        let mut stream = Cursor::new(b"must-not-read".as_slice());
        assert_eq!(
            matches(&mut stream, &chunked, &beyond, &one, false).await,
            Err("HEALTH_RESPONSE_UNSUPPORTED_FRAMING")
        );
        assert_eq!(stream.position(), 0);
    }

    #[tokio::test]
    async fn expected_chunked_body_prefix_stops_at_wanted_bytes_and_validates_only_needed_frames() {
        use std::io::Cursor;
        let source = "yone-profile: full-v2\nmode: rule\nproxies:\n  - {name: alpha, type: http, server: 127.0.0.1, port: 18080}\nproxy-groups:\n  - {name: g, type: url-test, proxies: [alpha], url: http://h.example/health, expected-body-prefix: 'rea', accept-chunked-body: true}\nrules:\n  - MATCH,g\n";
        let config = parse_config(source).expect("chunked-prefix fixture");
        let spec = HealthRuntime::prepare(&config, &TrustAnchors::Webpki, 1)
            .expect("prepare chunked-prefix assertion")
            .specs[0]
            .clone();
        assert!(spec.accept_chunked_body);
        assert!(spec.expected_body.is_none());
        let prefix = spec
            .expected_body_prefix
            .clone()
            .expect("nonempty expected prefix");
        let chunked = ProbeResponse {
            status: 200,
            headers: vec![ProbeHeader {
                name: "Transfer-Encoding".to_owned(),
                value: "chunked".to_owned(),
            }],
        };
        async fn matches<S: AsyncRead + Unpin>(
            stream: &mut S,
            response: &ProbeResponse,
            buffered: &[u8],
            wanted: &HealthExpectedBodyPrefix,
            accept: bool,
        ) -> Result<bool, &'static str> {
            expected_response_body_prefix_matches_with_framing(
                stream,
                HealthProbeMethod::Get,
                response,
                buffered,
                wanted,
                accept,
                false,
            )
            .await
        }
        let mut stream = Cursor::new(b"must-not-read".as_slice());
        assert_eq!(
            matches(
                &mut stream,
                &chunked,
                b"3\r\nrea\r\n0\r\n\r\n",
                &prefix,
                false
            )
            .await,
            Err("HEALTH_RESPONSE_UNSUPPORTED_FRAMING")
        );
        assert_eq!(stream.position(), 0);

        // Matching bytes may span chunks and return immediately at the wanted
        // decoded length. No later chunk frame or trailer is required.
        let mut stream = Cursor::new(b"must-not-read".as_slice());
        for wire in [
            b"3\r\nrea\r\n0\r\n\r\n".as_slice(),
            b"1\r\nr\r\n2\r\nea\r\n0\r\n\r\n".as_slice(),
            b"0003\r\nrea".as_slice(),
            b"3\r\nrea-bytes-beyond-prefix-never-validated".as_slice(),
        ] {
            assert_eq!(
                matches(&mut stream, &chunked, wire, &prefix, true).await,
                Ok(true),
                "{wire:?}"
            );
        }
        assert_eq!(stream.position(), 0);
        let mut stream = Cursor::new(b"ea\r\nignored".as_slice());
        assert_eq!(
            matches(&mut stream, &chunked, b"1\r\nr\r\n2\r\n", &prefix, true).await,
            Ok(true)
        );
        // Conversely mismatch is decided at the configured length without
        // inspecting malformed bytes after that decision point.
        for wire in [
            b"3\r\nreXgarbage".as_slice(),
            b"3\r\nreX".as_slice(),
            b"1\r\nr\r\n2\r\neX-garbage".as_slice(),
        ] {
            assert_eq!(
                matches(&mut stream, &chunked, wire, &prefix, true).await,
                Ok(false),
                "{wire:?}"
            );
        }
        // A valid terminal before enough prefix bytes is a nonmatch after
        // validating the terminal and empty trailer section.
        for wire in [
            b"2\r\nre\r\n0\r\n\r\n".as_slice(),
            b"0\r\n\r\n".as_slice(),
            b"1\r\nr\r\n0\r\n\r\nignored".as_slice(),
        ] {
            assert_eq!(
                matches(&mut stream, &chunked, wire, &prefix, true).await,
                Ok(false),
                "{wire:?}"
            );
        }
        let mut stream = Cursor::new(b"".as_slice());
        for (wire, expected) in [
            (
                b"3;ext\r\nrea".as_slice(),
                "HEALTH_RESPONSE_UNSUPPORTED_FRAMING",
            ),
            (
                b"0\r\nX-Trailer: value\r\n\r\n".as_slice(),
                "HEALTH_RESPONSE_UNSUPPORTED_FRAMING",
            ),
            (b"X\r\n".as_slice(), "HEALTH_INVALID_RESPONSE"),
            (b"3\n".as_slice(), "HEALTH_INVALID_RESPONSE"),
            (b"1\r\nr\n".as_slice(), "HEALTH_INVALID_RESPONSE"),
            (b"3\r\nre".as_slice(), "HEALTH_INCOMPLETE_BODY"),
            (b"1\r\nr\r\n2\r\ne".as_slice(), "HEALTH_INCOMPLETE_BODY"),
            (b"0\r\n".as_slice(), "HEALTH_INCOMPLETE_BODY"),
            (b"0\r\n\r".as_slice(), "HEALTH_INCOMPLETE_BODY"),
        ] {
            assert_eq!(
                matches(&mut stream, &chunked, wire, &prefix, true).await,
                Err(expected),
                "{wire:?}"
            );
        }
        // The wire bound is also consumed before prefix bytes are reached.
        let mut overhead = vec![b'0'; MAX_HEALTH_CHUNKED_BODY_WIRE_BYTES - 5];
        overhead.extend_from_slice(b"3\r\nrea");
        assert_eq!(overhead.len(), MAX_HEALTH_CHUNKED_BODY_WIRE_BYTES + 1);
        assert_eq!(
            matches(&mut stream, &chunked, &overhead, &prefix, true).await,
            Err("HEALTH_CHUNKED_BODY_TOO_LARGE")
        );
        // A plain unambiguous Content-Length remains supported and reads only
        // the configured prefix bytes. Bodyless exemptions precede decoding.
        let length = ProbeResponse {
            status: 200,
            headers: vec![ProbeHeader {
                name: "Content-Length".to_owned(),
                value: "6".to_owned(),
            }],
        };
        assert_eq!(
            matches(&mut stream, &length, b"ready!", &prefix, true).await,
            Ok(true)
        );
        let head = ProbeResponse {
            status: 204,
            headers: vec![ProbeHeader {
                name: "Transfer-Encoding".to_owned(),
                value: "chunked".to_owned(),
            }],
        };
        assert_eq!(
            matches(&mut stream, &head, b"must-not-read", &prefix, true).await,
            Ok(false)
        );
        assert_eq!(stream.position(), 0);
    }

    #[tokio::test]
    async fn bounded_post_request_body_is_written_verbatim_with_byte_length_and_write_failures_are_not_retried(
    ) {
        use yone_core::parse_config;

        fn prepare(method: &str, request_body: Option<&str>) -> AutoGroupSpec {
            let body = request_body.map_or_else(String::new, |value| {
                format!("    request-body: \"{value}\"\n")
            });
            let source = format!(
                "yone-profile: full-v2\nmode: rule\nproxies:\n  - {{name: alpha, type: http, server: 127.0.0.1, port: 18080}}\nproxy-groups:\n  - name: Auto\n    type: url-test\n    proxies: [alpha]\n    url: http://h.example/health\n    method: {method}\n{body}    lazy: true\nrules:\n  - MATCH,Auto\n"
            );
            let config = parse_config(&source).expect("bounded POST fixture");
            HealthRuntime::prepare(&config, &TrustAnchors::Webpki, 1)
                .expect("prepare bounded POST")
                .specs[0]
                .clone()
        }

        async fn exchange(spec: &AutoGroupSpec) -> (Result<(), &'static str>, Vec<u8>, Vec<u8>) {
            let (mut client, mut peer) = tokio::io::duplex(8192);
            let response = b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n";
            peer.write_all(response)
                .await
                .expect("queue probe response");
            let result = probe_exchange(&mut client, spec).await;
            drop(client);
            let mut request = Vec::new();
            peer.read_to_end(&mut request)
                .await
                .expect("capture probe request");
            let mut configured_headers = Vec::new();
            for header in &spec.headers {
                configured_headers.extend_from_slice(header.name().as_bytes());
                configured_headers.extend_from_slice(b": ");
                configured_headers.extend_from_slice(header.value().as_bytes());
                configured_headers.extend_from_slice(b"\r\n");
            }
            (result, request, configured_headers)
        }

        for method in ["GET", "HEAD", "OPTIONS"] {
            let (result, request, _) = exchange(&prepare(method, None)).await;
            assert_eq!(result, Ok(()));
            assert_eq!(
                request,
                format!("{method} /health HTTP/1.1\r\nHost: h.example\r\nUser-Agent: yone-health/1\r\nAccept: */*\r\nConnection: close\r\n\r\n").into_bytes(),
                "{method}"
            );
        }
        let (result, request, _) = exchange(&prepare("POST", None)).await;
        assert_eq!(result, Ok(()));
        assert_eq!(request, b"POST /health HTTP/1.1\r\nHost: h.example\r\nUser-Agent: yone-health/1\r\nAccept: */*\r\nConnection: close\r\nContent-Length: 0\r\n\r\n");

        let spec = prepare("POST", Some("  é!\\nsecond\\tline\\r\\n  "));
        let body = spec.request_body.as_ref().expect("configured body").value();
        assert_eq!(body, "  é!\nsecond\tline\r\n  ");
        assert_ne!(body.len(), body.chars().count());
        let expected = format!("POST /health HTTP/1.1\r\nHost: h.example\r\nUser-Agent: yone-health/1\r\nAccept: */*\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}", body.len());
        let (result, request, _) = exchange(&spec).await;
        assert_eq!(result, Ok(()));
        assert_eq!(request, expected.as_bytes());

        #[derive(Default)]
        struct RejectingStream {
            accepted: usize,
            limit: usize,
            writes: Vec<usize>,
            flushes: usize,
        }
        impl AsyncWrite for RejectingStream {
            fn poll_write(
                mut self: Pin<&mut Self>,
                _cx: &mut TaskContext<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                self.writes.push(buf.len());
                if self.accepted >= self.limit {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "synthetic write reject",
                    )));
                }
                let n = buf.len().min(self.limit - self.accepted);
                self.accepted += n;
                Poll::Ready(Ok(n))
            }
            fn poll_flush(
                mut self: Pin<&mut Self>,
                _cx: &mut TaskContext<'_>,
            ) -> Poll<io::Result<()>> {
                self.flushes += 1;
                Poll::Ready(Ok(()))
            }
            fn poll_shutdown(
                self: Pin<&mut Self>,
                _cx: &mut TaskContext<'_>,
            ) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }
        impl AsyncRead for RejectingStream {
            fn poll_read(
                self: Pin<&mut Self>,
                _cx: &mut TaskContext<'_>,
                _buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                panic!("must not read after a failed request write");
            }
        }
        let head = format!("POST /health HTTP/1.1\r\nHost: h.example\r\nUser-Agent: yone-health/1\r\nAccept: */*\r\nConnection: close\r\nContent-Length: {}\r\n\r\n", body.len());
        for (limit, expected_writes) in [(5usize, 2usize), (head.len() + 3, 3usize)] {
            let mut stream = RejectingStream {
                limit,
                ..RejectingStream::default()
            };
            assert_eq!(
                probe_exchange(&mut stream, &spec).await,
                Err("HEALTH_WRITE_FAILED"),
                "limit={limit}"
            );
            assert_eq!(stream.writes.len(), expected_writes, "limit={limit}");
            assert_eq!(stream.accepted, limit);
            assert_eq!(stream.flushes, 0);
        }
    }

    #[test]
    fn expected_body_ascii_case_insensitive_comparison_folds_only_ascii_letters() {
        for observed in 0u8..=u8::MAX {
            for wanted in 0u8..=u8::MAX {
                assert_eq!(
                    expected_body_byte_equal(observed, wanted, false),
                    observed == wanted,
                    "{observed:#04x} {wanted:#04x}"
                );
                let case_only = observed != wanted
                    && observed.is_ascii_alphabetic()
                    && wanted.is_ascii_alphabetic()
                    && observed.eq_ignore_ascii_case(&wanted);
                assert_eq!(
                    expected_body_byte_equal(observed, wanted, true),
                    observed == wanted || case_only,
                    "{observed:#04x} {wanted:#04x}"
                );
            }
        }
        for (observed, wanted, expected) in [
            ("rEADY-é!z".as_bytes(), "Ready-é!Z".as_bytes(), true),
            ("rEADY-É!z".as_bytes(), "Ready-é!Z".as_bytes(), false),
            ("rEADY-é?z".as_bytes(), "Ready-é!Z".as_bytes(), false),
            (&b" Ready"[..], &b"ready "[..], false),
            (&b"ready"[..], &b"ready"[..], true),
        ] {
            assert_eq!(
                expected_body_bytes_equal(observed, wanted, false),
                observed == wanted
            );
            assert_eq!(
                expected_body_bytes_equal(observed, wanted, true),
                expected,
                "{observed:?} {wanted:?}"
            );
        }
        assert!(!expected_body_bytes_equal(b"ready!", b"ready", true));
        assert!(!expected_body_bytes_equal(b"ready", b"ready!", true));
    }

    #[tokio::test]
    async fn expected_body_ascii_case_insensitive_matches_exact_prefix_and_chunked_under_existing_bounds(
    ) {
        use std::io::Cursor;
        let prepared = |options: &str| -> AutoGroupSpec {
            let source = format!(
                "yone-profile: full-v2\nmode: rule\nproxies:\n  - {{name: alpha, type: http, server: 127.0.0.1, port: 18080}}\nproxy-groups:\n  - {{name: g, type: url-test, proxies: [alpha], url: http://h.example/health, {options}}}\nrules:\n  - MATCH,g\n"
            );
            let config = parse_config(&source).expect("ascii-case body fixture");
            HealthRuntime::prepare(&config, &TrustAnchors::Webpki, 1)
                .expect("prepare ascii-case body assertion")
                .specs[0]
                .clone()
        };
        let framed = |name: &str, value: &str| ProbeResponse {
            status: 200,
            headers: vec![ProbeHeader {
                name: name.to_owned(),
                value: value.to_owned(),
            }],
        };
        let mixed = b"rEADY-\xC3\xA9!z";
        let accent_upper = b"rEADY-\xC3\x89!z";
        let punctuation = b"rEADY-\xC3\xA9?z";
        let original = b"Ready-\xC3\xA9!Z";

        let exact_fold =
            prepared("expected-body: 'Ready-é!Z', expected-body-ascii-case-insensitive: true");
        assert!(exact_fold.expected_body_ascii_case_insensitive);
        let exact_wanted = exact_fold.expected_body.clone().expect("folded exact body");
        assert_eq!(exact_wanted.value(), "Ready-é!Z");
        for (declared, buffered, expected) in [
            ("10", &mixed[..], Ok(true)),
            ("10", &original[..], Ok(true)),
            ("10", &accent_upper[..], Ok(false)),
            ("10", &punctuation[..], Ok(false)),
            ("9", &mixed[..], Ok(false)),
            ("11", b"rEADY-\xC3\xA9!z?", Ok(false)),
        ] {
            let response = framed("Content-Length", declared);
            let mut stream = Cursor::new(b"must-not-read".as_slice());
            assert_eq!(
                expected_response_body_matches_with_framing(
                    &mut stream,
                    HealthProbeMethod::Get,
                    &response,
                    buffered,
                    &exact_wanted,
                    false,
                    true,
                )
                .await,
                expected,
                "exact declared={declared} buffered={buffered:?}"
            );
            assert_eq!(stream.position(), 0);
        }
        let response = framed("Content-Length", "10");
        let mut stream = Cursor::new(b"\xC3\xA9!zignored".as_slice());
        assert_eq!(
            expected_response_body_matches_with_framing(
                &mut stream,
                HealthProbeMethod::Get,
                &response,
                b"rEADY-",
                &exact_wanted,
                false,
                true,
            )
            .await,
            Ok(true)
        );
        assert_eq!(stream.position(), 4);

        let exact_bytewise =
            prepared("expected-body: 'Ready-é!Z', expected-body-ascii-case-insensitive: false");
        assert!(!exact_bytewise.expected_body_ascii_case_insensitive);
        let bytewise_wanted = exact_bytewise.expected_body.clone().expect("exact body");
        for (buffered, expected) in [(&mixed[..], Ok(false)), (&original[..], Ok(true))] {
            let mut stream = Cursor::new(b"must-not-read".as_slice());
            assert_eq!(
                expected_response_body_matches_with_framing(
                    &mut stream,
                    HealthProbeMethod::Get,
                    &response,
                    buffered,
                    &bytewise_wanted,
                    false,
                    false,
                )
                .await,
                expected
            );
            assert_eq!(stream.position(), 0);
        }

        let prefix_fold = prepared(
            "expected-body-prefix: 'Ready-é!', expected-body-ascii-case-insensitive: true",
        );
        assert!(prefix_fold.expected_body_ascii_case_insensitive);
        let prefix_wanted = prefix_fold
            .expected_body_prefix
            .clone()
            .expect("folded prefix body");
        assert_eq!(prefix_wanted.value(), "Ready-é!");
        let prefix = b"rEADY-\xC3\xA9!";
        assert_eq!(prefix.len(), 9);
        for (declared, buffered, expected) in [
            ("4096", &b"rEADY-\xC3\xA9!ignored-tail"[..], Ok(true)),
            ("4096", &b"rEADY-\xC3\x89!ignored-tail"[..], Ok(false)),
            ("4096", &b"rEADY-\xC3\xA9?ignored-tail"[..], Ok(false)),
            ("8", &b"rEADY-\xC3\xA9!ignored-tail"[..], Ok(false)),
            ("9", &b"rEADY-\xC3\xA9!"[..], Ok(true)),
        ] {
            let response = framed("Content-Length", declared);
            let mut stream = Cursor::new(b"must-not-read".as_slice());
            assert_eq!(
                expected_response_body_prefix_matches_with_framing(
                    &mut stream,
                    HealthProbeMethod::Get,
                    &response,
                    buffered,
                    &prefix_wanted,
                    false,
                    true,
                )
                .await,
                expected,
                "prefix declared={declared} buffered={buffered:?}"
            );
            assert_eq!(stream.position(), 0);
        }
        let mut stream = Cursor::new(b"\xC3\xA9!not-prefix-bytes".as_slice());
        assert_eq!(
            expected_response_body_prefix_matches_with_framing(
                &mut stream,
                HealthProbeMethod::Get,
                &framed("Content-Length", "4096"),
                b"rEADY-",
                &prefix_wanted,
                false,
                true,
            )
            .await,
            Ok(true)
        );
        assert_eq!(stream.position(), 3);
        let prefix_bytewise = prepared(
            "expected-body-prefix: 'Ready-é!', expected-body-ascii-case-insensitive: false",
        );
        assert!(!prefix_bytewise.expected_body_ascii_case_insensitive);
        let bytewise_prefix_wanted = prefix_bytewise
            .expected_body_prefix
            .clone()
            .expect("bytewise prefix fixture");
        let mut stream = Cursor::new(b"must-not-read".as_slice());
        assert_eq!(
            expected_response_body_prefix_matches_with_framing(
                &mut stream,
                HealthProbeMethod::Get,
                &framed("Content-Length", "4096"),
                b"rEADY-\xC3\xA9!",
                &bytewise_prefix_wanted,
                false,
                false,
            )
            .await,
            Ok(false)
        );
        assert_eq!(stream.position(), 0);

        let exact_chunked = prepared(
            "expected-body: 'Ready-é!Z', accept-chunked-body: true, expected-body-ascii-case-insensitive: true",
        );
        assert!(exact_chunked.accept_chunked_body);
        assert!(exact_chunked.expected_body_ascii_case_insensitive);
        let chunked_wanted = exact_chunked.expected_body.clone().expect("chunked exact");
        let chunked = framed("Transfer-Encoding", "chunked");
        let folded_wire = b"A\r\nrEADY-\xC3\xA9!z\r\n0\r\n\r\n";
        for (wire, expected) in [
            (&folded_wire[..], Ok(true)),
            (&b"A\r\nrEADY-\xC3\x89!z\r\n0\r\n\r\n"[..], Ok(false)),
            (&b"A\r\nrEADY-\xC3\xA9?z\r\n0\r\n\r\n"[..], Ok(false)),
            (
                &b"A\r\nrEADY-\xC3\xA9!z\r\n1\r\nx\r\n0\r\n\r\n"[..],
                Ok(false),
            ),
            (
                &b"A;ext=1\r\nrEADY-\xC3\xA9!z\r\n0\r\n\r\n"[..],
                Err("HEALTH_RESPONSE_UNSUPPORTED_FRAMING"),
            ),
        ] {
            let mut buffered_stream = Cursor::new(b"must-not-read".as_slice());
            assert_eq!(
                expected_response_body_matches_with_framing(
                    &mut buffered_stream,
                    HealthProbeMethod::Get,
                    &chunked,
                    wire,
                    &chunked_wanted,
                    true,
                    true,
                )
                .await,
                expected,
                "buffered chunked {wire:?}"
            );
            assert_eq!(buffered_stream.position(), 0);
        }
        let incomplete_wire = b"A\r\nrEADY-\xC3\xA9!z\r\n0\r\n";
        let mut empty_stream = Cursor::new(b"".as_slice());
        assert_eq!(
            expected_response_body_matches_with_framing(
                &mut empty_stream,
                HealthProbeMethod::Get,
                &chunked,
                incomplete_wire,
                &chunked_wanted,
                true,
                true,
            )
            .await,
            Err("HEALTH_INCOMPLETE_BODY")
        );
        assert_eq!(empty_stream.position(), 0);

        let mut stream = Cursor::new(folded_wire.as_slice());
        assert_eq!(
            expected_response_body_matches_with_framing(
                &mut stream,
                HealthProbeMethod::Get,
                &chunked,
                b"",
                &chunked_wanted,
                true,
                true,
            )
            .await,
            Ok(true)
        );
        assert_eq!(stream.position(), folded_wire.len() as u64);

        let prefix_chunked = prepared(
            "expected-body-prefix: 'Ready-é!', accept-chunked-body: true, expected-body-ascii-case-insensitive: true",
        );
        let chunked_prefix_wanted = prefix_chunked
            .expected_body_prefix
            .clone()
            .expect("chunked folded prefix");
        let mut stream = Cursor::new(b"must-not-read".as_slice());
        assert_eq!(
            expected_response_body_prefix_matches_with_framing(
                &mut stream,
                HealthProbeMethod::Get,
                &chunked,
                b"9\r\nrEADY-\xC3\xA9!\r\nnot-a-chunk-tail",
                &chunked_prefix_wanted,
                true,
                true,
            )
            .await,
            Ok(true)
        );
        assert_eq!(stream.position(), 0);
        for wire in [
            &b"9\r\nrEADY-\xC3\x89!\r\n0\r\n\r\n"[..],
            &b"9\r\nrEADY-\xC3\xA9?\r\n0\r\n\r\n"[..],
        ] {
            let mut stream = Cursor::new(b"must-not-read".as_slice());
            assert_eq!(
                expected_response_body_prefix_matches_with_framing(
                    &mut stream,
                    HealthProbeMethod::Get,
                    &chunked,
                    wire,
                    &chunked_prefix_wanted,
                    true,
                    true,
                )
                .await,
                Ok(false),
                "{wire:?}"
            );
            assert_eq!(stream.position(), 0);
        }
    }

    #[test]
    fn forbidden_response_header_matching_is_exact_ascii_case_folded_name_presence_only() {
        let response = ProbeResponse {
            status: 204,
            headers: vec![
                ProbeHeader {
                    name: "Connection".to_owned(),
                    value: "close".to_owned(),
                },
                ProbeHeader {
                    name: "X-Health".to_owned(),
                    value: "forbidden-header-value".to_owned(),
                },
                ProbeHeader {
                    name: "x-trace".to_owned(),
                    value: String::new(),
                },
                ProbeHeader {
                    name: "X-Health-Probe".to_owned(),
                    value: "different-name".to_owned(),
                },
            ],
        };
        assert!(forbidden_response_headers_absent(&response, &[]));
        assert!(forbidden_response_headers_absent(
            &response,
            &["Server".to_owned(), "Set-Cookie".to_owned()]
        ));
        assert!(!forbidden_response_headers_absent(
            &response,
            &["X-Health".to_owned()]
        ));
        assert!(!forbidden_response_headers_absent(
            &response,
            &["x-health".to_owned()]
        ));
        assert!(!forbidden_response_headers_absent(
            &response,
            &["X-HEALTH".to_owned()]
        ));
        assert!(!forbidden_response_headers_absent(
            &response,
            &["X-Trace".to_owned()]
        ));
        assert!(!forbidden_response_headers_absent(
            &response,
            &["Server".to_owned(), "Connection".to_owned()]
        ));
        assert!(forbidden_response_headers_absent(
            &response,
            &["X-Health-Probe-Extra".to_owned(), "Via".to_owned()]
        ));
        let repeated = ProbeResponse {
            status: 204,
            headers: vec![
                ProbeHeader {
                    name: "X-Health".to_owned(),
                    value: "allowed-looking".to_owned(),
                },
                ProbeHeader {
                    name: "x-health".to_owned(),
                    value: String::new(),
                },
            ],
        };
        assert!(!forbidden_response_headers_absent(
            &repeated,
            &["X-Health".to_owned()]
        ));
        let no_forbidden = ProbeResponse {
            status: 204,
            headers: Vec::new(),
        };
        assert!(forbidden_response_headers_absent(
            &no_forbidden,
            &["Server".to_owned(), "X-Health".to_owned()]
        ));
    }

    #[tokio::test]
    async fn explicit_host_header_replaces_only_the_fixed_host_field_for_all_probe_methods() {
        let prepared = |options: &str| -> AutoGroupSpec {
            let source = format!(
                "yone-profile: full-v2\nmode: rule\nproxies:\n  - {{name: alpha, type: http, server: 127.0.0.1, port: 18080}}\nproxy-groups:\n  - {{name: g, type: url-test, proxies: [alpha], url: http://h.example/health, {options}}}\nrules:\n  - MATCH,g\n"
            );
            let config = parse_config(&source).expect("Host override fixture");
            HealthRuntime::prepare(&config, &TrustAnchors::Webpki, 1)
                .expect("prepare Host override")
                .specs[0]
                .clone()
        };
        async fn exchange(spec: &AutoGroupSpec) -> (Result<(), &'static str>, Vec<u8>) {
            let (mut client, mut peer) = tokio::io::duplex(8192);
            peer.write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                .await
                .expect("queue probe response");
            let result = probe_exchange(&mut client, spec).await;
            drop(client);
            let mut request = Vec::new();
            peer.read_to_end(&mut request)
                .await
                .expect("capture probe request");
            (result, request)
        }
        let default = prepared("method: GET");
        assert!(default.host_header.is_none());
        let (result, request) = exchange(&default).await;
        assert_eq!(result, Ok(()));
        assert_eq!(request, b"GET /health HTTP/1.1\r\nHost: h.example\r\nUser-Agent: yone-health/1\r\nAccept: */*\r\nConnection: close\r\n\r\n");

        for (options, expected_host, expected_request) in [
            (
                "method: GET, host-header: 'Vhost-Secret.Example:8443', headers: {X-Trace: 'alpha  beta'}",
                "Vhost-Secret.Example:8443",
                "GET /health HTTP/1.1\r\nHost: Vhost-Secret.Example:8443\r\nUser-Agent: yone-health/1\r\nAccept: */*\r\nConnection: close\r\nX-Trace: alpha  beta\r\n\r\n",
            ),
            (
                "method: HEAD, host-header: 'HOST.Upper.Example'",
                "HOST.Upper.Example",
                "HEAD /health HTTP/1.1\r\nHost: HOST.Upper.Example\r\nUser-Agent: yone-health/1\r\nAccept: */*\r\nConnection: close\r\n\r\n",
            ),
            (
                "method: OPTIONS, host-header: '[2001:db8::1]:8443'",
                "[2001:db8::1]:8443",
                "OPTIONS /health HTTP/1.1\r\nHost: [2001:db8::1]:8443\r\nUser-Agent: yone-health/1\r\nAccept: */*\r\nConnection: close\r\n\r\n",
            ),
        ] {
            let spec = prepared(options);
            let host = spec.host_header.as_ref().expect("configured Host override");
            assert_eq!(host.value(), expected_host);
            let (result, request) = exchange(&spec).await;
            assert_eq!(result, Ok(()));
            assert_eq!(String::from_utf8(request).unwrap(), expected_request);
        }
        let post = prepared("method: POST, host-header: 'Vhost-Secret.Example:8443', headers: {X-Trace: 'alpha  beta'}, request-body: 'secret-post-body-é'");
        let body = post.request_body.as_ref().expect("configured body").value();
        assert_eq!(body, "secret-post-body-é");
        assert_eq!(
            post.host_header.as_ref().unwrap().value(),
            "Vhost-Secret.Example:8443"
        );
        let expected = format!(
            "POST /health HTTP/1.1\r\nHost: Vhost-Secret.Example:8443\r\nUser-Agent: yone-health/1\r\nAccept: */*\r\nConnection: close\r\nContent-Length: {}\r\nX-Trace: alpha  beta\r\n\r\n{body}",
            body.len()
        );
        let (result, request) = exchange(&post).await;
        assert_eq!(result, Ok(()));
        assert_eq!(String::from_utf8(request).unwrap(), expected);
    }

    #[test]
    fn tls_server_name_preparation_preserves_defaults_and_rejects_invalid_override_names() {
        use yone_core::parse_config;

        let prepared = |url: &str, extra: &str| {
            let source = format!(
                "yone-profile: full-v2\nmode: rule\nproxies:\n  - {{name: alpha, type: http, server: 127.0.0.1, port: 18080}}\nproxy-groups:\n  - name: Auto\n    type: url-test\n    proxies: [alpha]\n    url: {url}\n    lazy: true\n{extra}rules:\n  - MATCH,Auto\n"
            );
            let config = parse_config(&source).expect("TLS server-name fixture");
            HealthRuntime::prepare(&config, &TrustAnchors::Webpki, 1)
        };
        for url in ["https://localhost/health", "http://h.example/health"] {
            let runtime = prepared(url, "").expect("default probe identity");
            assert!(runtime.specs[0].tls_server_name.is_none());
        }
        for value in [
            "Probe-Vhost.Example",
            "localhost",
            "127.0.0.1",
            "[2001:db8::1]",
        ] {
            let runtime = prepared(
                "https://127.0.0.1/health",
                &format!("    tls-server-name: '{value}'\n"),
            )
            .expect("valid explicit TLS server name");
            let name = runtime.specs[0]
                .tls_server_name
                .as_ref()
                .expect("prepared TLS override");
            assert_eq!(name.value(), value);
            assert_eq!(
                format!("{name:?}"),
                "HealthTlsServerName { value: \"<redacted>\" }"
            );
            assert_eq!(runtime.specs[0].url.authority, "127.0.0.1");
        }
        let invalid_override = "invalid_tls_name.example";
        for value in [
            "bad_name.example".to_owned(),
            "-bad.example".to_owned(),
            "bad-.example".to_owned(),
            "bad..example".to_owned(),
            "127.0.0.256".to_owned(),
            format!("{}.example", "a".repeat(64)),
            invalid_override.to_owned(),
        ] {
            let error = prepared(
                "https://127.0.0.1/health",
                &format!("    tls-server-name: '{value}'\n"),
            )
            .err()
            .expect("invalid override name must fail preparation");
            assert_eq!(
                error.code, "GROUP_HEALTH_INVALID_TLS_SERVER_NAME",
                "{value}"
            );
            assert_eq!(
                error.message,
                "health-check tls-server-name is not a valid TLS DNS or IP server name"
            );
            assert!(!error.message.contains(&value));
            assert!(!error.message.contains(invalid_override));
        }
    }

    #[tokio::test]
    async fn explicit_user_agent_replaces_only_the_fixed_field_for_all_probe_methods() {
        let prepared = |options: &str| -> AutoGroupSpec {
            let source = format!(
                "yone-profile: full-v2\nmode: rule\nproxies:\n  - {{name: alpha, type: http, server: 127.0.0.1, port: 18080}}\nproxy-groups:\n  - {{name: g, type: url-test, proxies: [alpha], url: http://h.example/health, {options}}}\nrules:\n  - MATCH,g\n"
            );
            let config = parse_config(&source).expect("User-Agent override fixture");
            HealthRuntime::prepare(&config, &TrustAnchors::Webpki, 1)
                .expect("prepare User-Agent override")
                .specs[0]
                .clone()
        };
        async fn exchange(spec: &AutoGroupSpec) -> (Result<(), &'static str>, Vec<u8>) {
            let (mut client, mut peer) = tokio::io::duplex(8192);
            peer.write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                .await
                .expect("queue probe response");
            let result = probe_exchange(&mut client, spec).await;
            drop(client);
            let mut request = Vec::new();
            peer.read_to_end(&mut request)
                .await
                .expect("capture probe request");
            (result, request)
        }
        let default = prepared("method: GET");
        assert!(default.user_agent.is_none());
        let (result, request) = exchange(&default).await;
        assert_eq!(result, Ok(()));
        assert_eq!(request, b"GET /health HTTP/1.1\r\nHost: h.example\r\nUser-Agent: yone-health/1\r\nAccept: */*\r\nConnection: close\r\n\r\n");

        for (options, expected_agent, expected_request) in [
            (
                "method: GET, user-agent: 'Monitor-Agent/2.0 (health check)', headers: {X-Trace: 'alpha  beta'}",
                "Monitor-Agent/2.0 (health check)",
                "GET /health HTTP/1.1\r\nHost: h.example\r\nUser-Agent: Monitor-Agent/2.0 (health check)\r\nAccept: */*\r\nConnection: close\r\nX-Trace: alpha  beta\r\n\r\n",
            ),
            (
                r#"method: HEAD, user-agent: "Tab-Agent\twith tab""#,
                "Tab-Agent\twith tab",
                "HEAD /health HTTP/1.1\r\nHost: h.example\r\nUser-Agent: Tab-Agent\twith tab\r\nAccept: */*\r\nConnection: close\r\n\r\n",
            ),
            (
                "method: OPTIONS, user-agent: 'Opt-Agent!~#[]'",
                "Opt-Agent!~#[]",
                "OPTIONS /health HTTP/1.1\r\nHost: h.example\r\nUser-Agent: Opt-Agent!~#[]\r\nAccept: */*\r\nConnection: close\r\n\r\n",
            ),
            (
                "method: POST, host-header: 'Vhost.Example', user-agent: 'Post-Agent/1.0', headers: {X-Trace: 'alpha  beta'}, request-body: 'secret-post-body'",
                "Post-Agent/1.0",
                "POST /health HTTP/1.1\r\nHost: Vhost.Example\r\nUser-Agent: Post-Agent/1.0\r\nAccept: */*\r\nConnection: close\r\nContent-Length: 16\r\nX-Trace: alpha  beta\r\n\r\nsecret-post-body",
            ),
        ] {
            let spec = prepared(options);
            let agent = spec.user_agent.as_ref().expect("explicit User-Agent override");
            assert_eq!(agent.value(), expected_agent);
            assert_eq!(
                format!("{agent:?}"),
                "HealthUserAgent { value: \"<redacted>\" }"
            );
            assert!(!format!("{agent:?}").contains(expected_agent));
            let (result, request) = exchange(&spec).await;
            assert_eq!(result, Ok(()), "{options}");
            assert_eq!(String::from_utf8(request).unwrap(), expected_request);
        }
    }

    #[tokio::test]
    async fn bounded_base64_post_request_body_is_decoded_written_once_and_write_failures_are_not_retried(
    ) {
        let prepared = |options: &str| -> AutoGroupSpec {
            let source = format!(
                "yone-profile: full-v2\nmode: rule\nproxies:\n  - {{name: alpha, type: http, server: 127.0.0.1, port: 18080}}\nproxy-groups:\n  - {{name: g, type: url-test, proxies: [alpha], url: http://h.example/health, {options}}}\nrules:\n  - MATCH,g\n"
            );
            let config = parse_config(&source).expect("Base64 request-body fixture");
            HealthRuntime::prepare(&config, &TrustAnchors::Webpki, 1)
                .expect("prepare Base64 request body")
                .specs[0]
                .clone()
        };
        async fn exchange(spec: &AutoGroupSpec) -> (Result<(), &'static str>, Vec<u8>) {
            let (mut client, mut peer) = tokio::io::duplex(8192);
            peer.write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                .await
                .expect("queue probe response");
            let result = probe_exchange(&mut client, spec).await;
            drop(client);
            let mut request = Vec::new();
            peer.read_to_end(&mut request)
                .await
                .expect("capture probe request");
            (result, request)
        }
        for (method, expected) in [
            ("GET", "GET /health HTTP/1.1\r\nHost: h.example\r\nUser-Agent: yone-health/1\r\nAccept: */*\r\nConnection: close\r\n\r\n"),
            ("HEAD", "HEAD /health HTTP/1.1\r\nHost: h.example\r\nUser-Agent: yone-health/1\r\nAccept: */*\r\nConnection: close\r\n\r\n"),
            ("OPTIONS", "OPTIONS /health HTTP/1.1\r\nHost: h.example\r\nUser-Agent: yone-health/1\r\nAccept: */*\r\nConnection: close\r\n\r\n"),
            ("POST", "POST /health HTTP/1.1\r\nHost: h.example\r\nUser-Agent: yone-health/1\r\nAccept: */*\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"),
        ] {
            let spec = prepared(&format!("method: {method}"));
            assert!(spec.request_body.is_none() && spec.request_body_base64.is_none());
            let (result, request) = exchange(&spec).await;
            assert_eq!(result, Ok(()), "{method}");
            assert_eq!(request, expected.as_bytes(), "{method} without a configured body is unchanged");
        }

        let binary: &[u8] = &[0, 1, 2, 127, 128, 254, 255, 13, 10, 65, 66, 67, 0, 255];
        let binary_encoded = "AAECf4D+/w0KQUJDAP8=";
        let max_encoded = format!("{}AA==", "AAAA".repeat(341));
        let max_decoded = vec![0u8; 1024];
        for (encoded, expected_bytes, trace_header) in [
            ("AA==", vec![0u8], false),
            ("Zg==", b"f".to_vec(), false),
            (binary_encoded, binary.to_vec(), true),
            (max_encoded.as_str(), max_decoded.clone(), false),
        ] {
            let options = if trace_header {
                format!("method: POST, headers: {{X-Trace: 'alpha  beta'}}, request-body-base64: '{encoded}'")
            } else {
                format!("method: POST, request-body-base64: '{encoded}'")
            };
            let spec = prepared(&options);
            assert!(spec.request_body.is_none());
            let decoded = spec
                .request_body_base64
                .as_ref()
                .expect("decoded Base64 request entity");
            assert_eq!(decoded.bytes(), expected_bytes.as_slice());
            let debug = format!("{decoded:?}");
            assert_eq!(debug, "HealthRequestBodyBase64 { bytes: \"<redacted>\" }");
            assert!(!debug.contains(encoded) && !debug.contains("AAAA"));
            let mut expected = format!(
                "POST /health HTTP/1.1\r\nHost: h.example\r\nUser-Agent: yone-health/1\r\nAccept: */*\r\nConnection: close\r\nContent-Length: {}\r\n",
                expected_bytes.len()
            )
            .into_bytes();
            if trace_header {
                expected.extend_from_slice(b"X-Trace: alpha  beta\r\n");
            }
            expected.extend_from_slice(b"\r\n");
            expected.extend_from_slice(&expected_bytes);
            let (result, request) = exchange(&spec).await;
            assert_eq!(result, Ok(()), "{encoded}");
            assert_eq!(request, expected, "{encoded}");
        }

        #[derive(Default)]
        struct RejectingStream {
            accepted: usize,
            limit: usize,
            writes: Vec<usize>,
            flushes: usize,
        }
        impl AsyncWrite for RejectingStream {
            fn poll_write(
                mut self: Pin<&mut Self>,
                _cx: &mut TaskContext<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                self.writes.push(buf.len());
                if self.accepted >= self.limit {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "synthetic write reject",
                    )));
                }
                let n = buf.len().min(self.limit - self.accepted);
                self.accepted += n;
                Poll::Ready(Ok(n))
            }
            fn poll_flush(
                mut self: Pin<&mut Self>,
                _cx: &mut TaskContext<'_>,
            ) -> Poll<io::Result<()>> {
                self.flushes += 1;
                Poll::Ready(Ok(()))
            }
            fn poll_shutdown(
                self: Pin<&mut Self>,
                _cx: &mut TaskContext<'_>,
            ) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }
        impl AsyncRead for RejectingStream {
            fn poll_read(
                self: Pin<&mut Self>,
                _cx: &mut TaskContext<'_>,
                _buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                panic!("must not read after a failed request write");
            }
        }
        let spec = prepared(&format!(
            "method: POST, request-body-base64: '{binary_encoded}'"
        ));
        let head = format!(
            "POST /health HTTP/1.1\r\nHost: h.example\r\nUser-Agent: yone-health/1\r\nAccept: */*\r\nConnection: close\r\nContent-Length: {}\r\n\r\n",
            binary.len()
        );
        for (limit, expected_writes) in [(5usize, 2usize), (head.len() + 3, 3usize)] {
            let mut stream = RejectingStream {
                limit,
                ..RejectingStream::default()
            };
            assert_eq!(
                probe_exchange(&mut stream, &spec).await,
                Err("HEALTH_WRITE_FAILED"),
                "limit={limit}"
            );
            assert_eq!(stream.writes.len(), expected_writes, "limit={limit}");
            assert_eq!(stream.accepted, limit);
            assert_eq!(stream.flushes, 0);
        }
    }

    #[tokio::test]
    async fn expected_body_base64_matches_binary_bytes_exactly_with_existing_content_length_bounds()
    {
        use std::io::Cursor;
        let prepared = |options: &str| -> AutoGroupSpec {
            let source = format!(
                "yone-profile: full-v2\nmode: rule\nproxies:\n  - {{name: alpha, type: http, server: 127.0.0.1, port: 18080}}\nproxy-groups:\n  - {{name: g, type: url-test, proxies: [alpha], url: http://h.example/health, {options}}}\nrules:\n  - MATCH,g\n"
            );
            let config = parse_config(&source).expect("Base64 response-body fixture");
            HealthRuntime::prepare(&config, &TrustAnchors::Webpki, 1)
                .expect("prepare Base64 response body")
                .specs[0]
                .clone()
        };
        let binary: &[u8] = &[0, 1, 2, 127, 128, 254, 255, 13, 10, 65, 66, 67, 0, 255];
        let binary_encoded = "AAECf4D+/w0KQUJDAP8=";
        let spec = prepared(&format!("expected-body-base64: '{binary_encoded}'"));
        let wanted = spec
            .expected_body_base64
            .as_ref()
            .expect("decoded Base64 response entity");
        assert_eq!(wanted.bytes(), binary);
        let response = |status: u16, headers: &[(&str, &str)]| ProbeResponse {
            status,
            headers: headers
                .iter()
                .map(|(name, value)| ProbeHeader {
                    name: (*name).to_owned(),
                    value: (*value).to_owned(),
                })
                .collect(),
        };
        let framed = response(200, &[("Content-Length", "14")]);
        let mut stream = Cursor::new(b"trailing".as_slice());
        let mut complete = binary.to_vec();
        complete.extend_from_slice(b"trailing");
        assert_eq!(
            expected_response_body_base64_matches_with_framing(
                &mut stream,
                HealthProbeMethod::Get,
                &framed,
                &complete,
                wanted
            )
            .await,
            Ok(true)
        );
        assert_eq!(stream.position(), 0);
        let mut wrong = binary.to_vec();
        wrong[1] ^= 1;
        wrong.extend_from_slice(b"trailing");
        let mut stream = Cursor::new(b"unread".as_slice());
        assert_eq!(
            expected_response_body_base64_matches_with_framing(
                &mut stream,
                HealthProbeMethod::Get,
                &framed,
                &wrong,
                wanted
            )
            .await,
            Ok(false)
        );
        assert_eq!(stream.position(), 0);
        for declared in ["0", "13", "15", "18446744073709551615"] {
            let other_length = response(200, &[("Content-Length", declared)]);
            let mut stream = Cursor::new(b"unread".as_slice());
            assert_eq!(
                expected_response_body_base64_matches_with_framing(
                    &mut stream,
                    HealthProbeMethod::Get,
                    &other_length,
                    binary,
                    wanted
                )
                .await,
                Ok(false),
                "{declared}"
            );
            assert_eq!(stream.position(), 0, "{declared}");
        }
        let mut stream = Cursor::new(&binary[5..]);
        assert_eq!(
            expected_response_body_base64_matches_with_framing(
                &mut stream,
                HealthProbeMethod::Get,
                &framed,
                &binary[..5],
                wanted
            )
            .await,
            Ok(true)
        );
        assert_eq!(stream.position(), (binary.len() - 5) as u64);
        let mut wrong_tail = binary[5..].to_vec();
        wrong_tail[0] ^= 1;
        let mut stream = Cursor::new(wrong_tail.as_slice());
        assert_eq!(
            expected_response_body_base64_matches_with_framing(
                &mut stream,
                HealthProbeMethod::Get,
                &framed,
                &binary[..5],
                wanted
            )
            .await,
            Ok(false)
        );
        assert_eq!(stream.position(), wrong_tail.len() as u64);
        let mut stream = Cursor::new(&binary[5..10]);
        assert_eq!(
            expected_response_body_base64_matches_with_framing(
                &mut stream,
                HealthProbeMethod::Get,
                &framed,
                &binary[..5],
                wanted
            )
            .await,
            Err("HEALTH_INCOMPLETE_BODY")
        );
        assert_eq!(stream.position(), 5);
        let mut stream = Cursor::new(b"unread".as_slice());
        assert_eq!(
            expected_response_body_base64_matches_with_framing(
                &mut stream,
                HealthProbeMethod::Get,
                &framed,
                b"",
                wanted
            )
            .await,
            Err("HEALTH_INCOMPLETE_BODY")
        );
        assert_eq!(stream.position(), 6);
        let ascii = prepared("expected-body-base64: 'QWJD'");
        let ascii_wanted = ascii.expected_body_base64.as_ref().unwrap();
        assert_eq!(ascii_wanted.bytes(), b"AbC");
        let three = response(200, &[("Content-Length", "3")]);
        for (observed, expected) in [("AbC", true), ("abc", false), ("ABC", false)] {
            let mut stream = Cursor::new(b"unread".as_slice());
            assert_eq!(
                expected_response_body_base64_matches_with_framing(
                    &mut stream,
                    HealthProbeMethod::Get,
                    &three,
                    observed.as_bytes(),
                    ascii_wanted
                )
                .await,
                Ok(expected),
                "{observed}"
            );
            assert_eq!(stream.position(), 0);
        }
        for headers in [
            vec![("Transfer-Encoding", "chunked")],
            vec![("Transfer-Encoding", "identity"), ("Content-Length", "14")],
            vec![("Content-Type", "application/octet-stream")],
        ] {
            let unsupported = response(200, &headers);
            let mut stream = Cursor::new(b"unread".as_slice());
            assert_eq!(
                expected_response_body_base64_matches_with_framing(
                    &mut stream,
                    HealthProbeMethod::Get,
                    &unsupported,
                    binary,
                    wanted
                )
                .await,
                Err("HEALTH_RESPONSE_UNSUPPORTED_FRAMING"),
                "{headers:?}"
            );
            assert_eq!(stream.position(), 0);
        }
        for headers in [
            vec![("Content-Length", "14"), ("content-length", "14")],
            vec![("Content-Length", "14"), ("Content-Length", "15")],
        ] {
            let duplicate = response(200, &headers);
            let mut stream = Cursor::new(b"unread".as_slice());
            assert_eq!(
                expected_response_body_base64_matches_with_framing(
                    &mut stream,
                    HealthProbeMethod::Get,
                    &duplicate,
                    binary,
                    wanted
                )
                .await,
                Err("HEALTH_INVALID_RESPONSE"),
                "{headers:?}"
            );
            assert_eq!(stream.position(), 0);
        }
        for bad in ["", "+14", "14 ", "14x", "18446744073709551616"] {
            let invalid = response(200, &[("Content-Length", bad)]);
            let mut stream = Cursor::new(b"unread".as_slice());
            assert_eq!(
                expected_response_body_base64_matches_with_framing(
                    &mut stream,
                    HealthProbeMethod::Get,
                    &invalid,
                    binary,
                    wanted
                )
                .await,
                Err("HEALTH_INVALID_RESPONSE"),
                "{bad:?}"
            );
            assert_eq!(stream.position(), 0);
        }
        for (status, method) in [
            (204u16, HealthProbeMethod::Get),
            (205, HealthProbeMethod::Get),
            (304, HealthProbeMethod::Get),
            (101, HealthProbeMethod::Get),
            (200, HealthProbeMethod::Head),
        ] {
            let bodyless = response(status, &[("Transfer-Encoding", "chunked")]);
            let mut stream = Cursor::new(b"unread".as_slice());
            assert_eq!(
                expected_response_body_base64_matches_with_framing(
                    &mut stream,
                    method,
                    &bodyless,
                    b"leftover",
                    wanted
                )
                .await,
                Ok(false),
                "{status} {method:?}"
            );
            assert_eq!(stream.position(), 0);
        }
        let (mut client, mut peer) = tokio::io::duplex(8192);
        let mut wire =
            b"HTTP/1.1 200 OK\r\nContent-Length: 14\r\nConnection: close\r\n\r\n".to_vec();
        wire.extend_from_slice(binary);
        wire.extend_from_slice(b"trailing-unread");
        peer.write_all(&wire).await.expect("queue binary response");
        assert_eq!(probe_exchange(&mut client, &spec).await, Ok(()));
        drop(client);
        let mut request = Vec::new();
        peer.read_to_end(&mut request).await.expect("capture GET");
        assert_eq!(
            request,
            b"GET /health HTTP/1.1\r\nHost: h.example\r\nUser-Agent: yone-health/1\r\nAccept: */*\r\nConnection: close\r\n\r\n"
        );
        let (mut client, mut peer) = tokio::io::duplex(8192);
        peer.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\nabc")
            .await
            .expect("queue case-mismatched response");
        assert_eq!(
            probe_exchange(&mut client, &ascii).await,
            Err("HEALTH_HTTP_UNEXPECTED_BODY")
        );
        drop(client);
        let mut request = Vec::new();
        peer.read_to_end(&mut request).await.expect("capture GET");
        assert_eq!(
            request,
            b"GET /health HTTP/1.1\r\nHost: h.example\r\nUser-Agent: yone-health/1\r\nAccept: */*\r\nConnection: close\r\n\r\n"
        );
    }
    #[tokio::test]
    async fn expected_body_base64_prefix_reads_only_the_decoded_prefix_exactly_under_existing_content_length_bounds(
    ) {
        use std::io::Cursor;
        let prepared = |options: &str| -> AutoGroupSpec {
            let source = format!(
                "yone-profile: full-v2\nmode: rule\nproxies:\n  - {{name: alpha, type: http, server: 127.0.0.1, port: 18080}}\nproxy-groups:\n  - {{name: g, type: url-test, proxies: [alpha], url: http://h.example/health, {options}}}\nrules:\n  - MATCH,g\n"
            );
            let config = parse_config(&source).expect("Base64 prefix fixture");
            HealthRuntime::prepare(&config, &TrustAnchors::Webpki, 1)
                .expect("prepare Base64 response prefix")
                .specs[0]
                .clone()
        };
        let binary: &[u8] = &[0, 1, 2, 127, 128, 254, 255, 13, 10, 65, 66, 67, 0, 255];
        let binary_encoded = "AAECf4D+/w0KQUJDAP8=";
        let spec = prepared(&format!("expected-body-base64-prefix: '{binary_encoded}'"));
        let wanted = spec
            .expected_body_base64_prefix
            .as_ref()
            .expect("decoded Base64 response prefix");
        assert_eq!(wanted.bytes(), binary);
        assert!(spec.expected_body_base64.is_none());
        assert!(spec.expected_body.is_none());
        assert!(spec.expected_body_prefix.is_none());
        assert!(!spec.accept_chunked_body);
        assert!(!spec.expected_body_ascii_case_insensitive);
        let response = |status: u16, headers: &[(&str, &str)]| ProbeResponse {
            status,
            headers: headers
                .iter()
                .map(|(name, value)| ProbeHeader {
                    name: (*name).to_owned(),
                    value: (*value).to_owned(),
                })
                .collect(),
        };
        let mut complete = binary.to_vec();
        complete.extend_from_slice(b"trailing-unread");
        for declared in ["14", "15", "4096", "65536", "18446744073709551615"] {
            let framed = response(200, &[("Content-Length", declared)]);
            let mut stream = Cursor::new(b"unread".as_slice());
            assert_eq!(
                expected_response_body_base64_prefix_matches_with_framing(
                    &mut stream,
                    HealthProbeMethod::Get,
                    &framed,
                    &complete,
                    wanted
                )
                .await,
                Ok(true),
                "{declared}"
            );
            assert_eq!(stream.position(), 0, "{declared}");
        }
        let framed = response(200, &[("Content-Length", "65536")]);
        let mut stream = Cursor::new(&complete[5..]);
        assert_eq!(
            expected_response_body_base64_prefix_matches_with_framing(
                &mut stream,
                HealthProbeMethod::Get,
                &framed,
                &binary[..5],
                wanted
            )
            .await,
            Ok(true)
        );
        assert_eq!(stream.position(), (binary.len() - 5) as u64);
        let mut wrong_last = complete.clone();
        wrong_last[13] ^= 1;
        let mut stream = Cursor::new(b"unread".as_slice());
        assert_eq!(
            expected_response_body_base64_prefix_matches_with_framing(
                &mut stream,
                HealthProbeMethod::Get,
                &framed,
                &wrong_last,
                wanted
            )
            .await,
            Ok(false)
        );
        assert_eq!(stream.position(), 0);
        let mut wrong_tail = complete[5..].to_vec();
        wrong_tail[8] ^= 1;
        let mut stream = Cursor::new(wrong_tail.as_slice());
        assert_eq!(
            expected_response_body_base64_prefix_matches_with_framing(
                &mut stream,
                HealthProbeMethod::Get,
                &framed,
                &binary[..5],
                wanted
            )
            .await,
            Ok(false)
        );
        assert_eq!(stream.position(), (binary.len() - 5) as u64);
        for declared in ["0", "1", "13"] {
            let shorter = response(200, &[("Content-Length", declared)]);
            let mut stream = Cursor::new(b"unread".as_slice());
            assert_eq!(
                expected_response_body_base64_prefix_matches_with_framing(
                    &mut stream,
                    HealthProbeMethod::Get,
                    &shorter,
                    binary,
                    wanted
                )
                .await,
                Ok(false),
                "{declared}"
            );
            assert_eq!(stream.position(), 0, "{declared}");
        }
        let mut stream = Cursor::new(&binary[5..13]);
        assert_eq!(
            expected_response_body_base64_prefix_matches_with_framing(
                &mut stream,
                HealthProbeMethod::Get,
                &framed,
                &binary[..5],
                wanted
            )
            .await,
            Err("HEALTH_INCOMPLETE_BODY")
        );
        assert_eq!(stream.position(), 8);
        let mut stream = Cursor::new(b"".as_slice());
        assert_eq!(
            expected_response_body_base64_prefix_matches_with_framing(
                &mut stream,
                HealthProbeMethod::Get,
                &framed,
                &binary[..13],
                wanted
            )
            .await,
            Err("HEALTH_INCOMPLETE_BODY")
        );
        assert_eq!(stream.position(), 0);
        let ascii = prepared("expected-body-base64-prefix: 'QWJD'");
        let ascii_wanted = ascii.expected_body_base64_prefix.as_ref().unwrap();
        assert_eq!(ascii_wanted.bytes(), b"AbC");
        let longer = response(200, &[("Content-Length", "4096")]);
        for (observed, expected) in [
            ("AbC", true),
            ("AbC-tail", true),
            ("abc-tail", false),
            ("ABC-tail", false),
            ("abC-tail", false),
        ] {
            let mut stream = Cursor::new(b"unread".as_slice());
            assert_eq!(
                expected_response_body_base64_prefix_matches_with_framing(
                    &mut stream,
                    HealthProbeMethod::Get,
                    &longer,
                    observed.as_bytes(),
                    ascii_wanted
                )
                .await,
                Ok(expected),
                "{observed}"
            );
            assert_eq!(stream.position(), 0, "{observed}");
        }
        for headers in [
            vec![("Transfer-Encoding", "chunked")],
            vec![("Transfer-Encoding", "chunked"), ("Content-Length", "14")],
            vec![("Transfer-Encoding", "identity"), ("Content-Length", "14")],
            vec![("Content-Type", "application/octet-stream")],
        ] {
            let unsupported = response(200, &headers);
            let mut stream = Cursor::new(b"unread".as_slice());
            assert_eq!(
                expected_response_body_base64_prefix_matches_with_framing(
                    &mut stream,
                    HealthProbeMethod::Get,
                    &unsupported,
                    &complete,
                    wanted
                )
                .await,
                Err("HEALTH_RESPONSE_UNSUPPORTED_FRAMING"),
                "{headers:?}"
            );
            assert_eq!(stream.position(), 0);
        }
        for headers in [
            vec![("Content-Length", "14"), ("content-length", "14")],
            vec![("Content-Length", "14"), ("Content-Length", "15")],
        ] {
            let duplicate = response(200, &headers);
            let mut stream = Cursor::new(b"unread".as_slice());
            assert_eq!(
                expected_response_body_base64_prefix_matches_with_framing(
                    &mut stream,
                    HealthProbeMethod::Get,
                    &duplicate,
                    &complete,
                    wanted
                )
                .await,
                Err("HEALTH_INVALID_RESPONSE"),
                "{headers:?}"
            );
            assert_eq!(stream.position(), 0);
        }
        for bad in ["", "+14", "14 ", "14x", "18446744073709551616"] {
            let invalid = response(200, &[("Content-Length", bad)]);
            let mut stream = Cursor::new(b"unread".as_slice());
            assert_eq!(
                expected_response_body_base64_prefix_matches_with_framing(
                    &mut stream,
                    HealthProbeMethod::Get,
                    &invalid,
                    &complete,
                    wanted
                )
                .await,
                Err("HEALTH_INVALID_RESPONSE"),
                "{bad:?}"
            );
            assert_eq!(stream.position(), 0);
        }
        for (status, method) in [
            (204u16, HealthProbeMethod::Get),
            (205, HealthProbeMethod::Get),
            (304, HealthProbeMethod::Get),
            (101, HealthProbeMethod::Get),
            (200, HealthProbeMethod::Head),
        ] {
            let bodyless = response(status, &[("Transfer-Encoding", "chunked")]);
            let mut stream = Cursor::new(b"unread".as_slice());
            assert_eq!(
                expected_response_body_base64_prefix_matches_with_framing(
                    &mut stream,
                    method,
                    &bodyless,
                    &complete,
                    wanted
                )
                .await,
                Ok(false),
                "{status} {method:?}"
            );
            assert_eq!(stream.position(), 0);
        }
        let expected_request = b"GET /health HTTP/1.1\r\nHost: h.example\r\nUser-Agent: yone-health/1\r\nAccept: */*\r\nConnection: close\r\n\r\n";
        let (mut client, mut peer) = tokio::io::duplex(8192);
        let mut wire =
            b"HTTP/1.1 200 OK\r\nContent-Length: 65536\r\nConnection: close\r\n\r\n".to_vec();
        wire.extend_from_slice(binary);
        wire.extend_from_slice(b"trailing-unread");
        peer.write_all(&wire).await.expect("queue held-open prefix");
        assert_eq!(probe_exchange(&mut client, &spec).await, Ok(()));
        drop(client);
        let mut request = Vec::new();
        peer.read_to_end(&mut request).await.expect("capture GET");
        assert_eq!(request, expected_request);
        let (mut client, mut peer) = tokio::io::duplex(8192);
        let mut wire =
            b"HTTP/1.1 200 OK\r\nContent-Length: 65536\r\nConnection: close\r\n\r\n".to_vec();
        wire.extend_from_slice(&wrong_last[..14]);
        wire.extend_from_slice(b"trailing-unread");
        peer.write_all(&wire)
            .await
            .expect("queue mismatched prefix");
        assert_eq!(
            probe_exchange(&mut client, &spec).await,
            Err("HEALTH_HTTP_UNEXPECTED_BODY")
        );
        drop(client);
        let mut request = Vec::new();
        peer.read_to_end(&mut request).await.expect("capture GET");
        assert_eq!(request, expected_request);
    }
}
