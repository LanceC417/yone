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
use tokio::sync::{mpsc, watch};
use tokio::task::{JoinHandle, JoinSet};
use yone_core::{Config, GroupInput, GroupKind, NodeHealth, ProxyNode};
use yone_transport::{BoxStream, TlsClientBuilder, TrustAnchors};

use super::upstream::{open_named, preflight_named, NoopMeter};
use crate::RuntimeError;

const MAX_PROBE_HEAD: usize = 16 * 1024;
const MAX_HEALTH_URL: usize = 2048;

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

    fn request_head(&self) -> String {
        format!(
            "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: yone-health/1\r\nAccept: */*\r\nConnection: close\r\n\r\n",
            self.request_target, self.authority
        )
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
    interval: Duration,
    timeout: Duration,
}

struct NodeState {
    alive: bool,
    latency_ms: Option<u32>,
    outcome: &'static str,
    attempts: u64,
}

struct GroupState {
    name: String,
    kind: GroupKind,
    completed_rounds: u64,
    nodes: BTreeMap<String, NodeState>,
}

struct RuntimeState {
    groups: BTreeMap<String, GroupState>,
}

pub(crate) struct HealthRuntime {
    generation: u64,
    specs: Vec<AutoGroupSpec>,
    state: Mutex<RuntimeState>,
    cancelled: AtomicBool,
    cancel_tx: watch::Sender<bool>,
    cancel_rx: watch::Receiver<bool>,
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
            if health.lazy {
                return Err(RuntimeError::new(
                    "GROUP_HEALTH_LAZY_UNSUPPORTED",
                    "automatic groups require explicit lazy: false in this runtime; lazy probing is not implemented",
                ));
            }
            if health.tolerance != 0 {
                return Err(RuntimeError::new(
                    "GROUP_HEALTH_TOLERANCE_UNSUPPORTED",
                    "automatic groups require tolerance: 0 in this runtime; failure-tolerance state is not implemented",
                ));
            }
            let url = HealthUrl::parse(&health.url)?;
            if url.https {
                TlsClientBuilder::new(&url.host).map_err(|_| {
                    RuntimeError::new(
                        "GROUP_HEALTH_INVALID_URL",
                        "health-check HTTPS host is not a valid TLS server name",
                    )
                })?;
            }
            if health.interval_seconds == 0 || health.timeout_seconds == 0 {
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
                },
            );
            specs.push(AutoGroupSpec {
                name: group.name().to_owned(),
                kind,
                nodes: members,
                url,
                interval: Duration::from_secs(health.interval_seconds as u64),
                timeout: Duration::from_secs(health.timeout_seconds as u64),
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
                .map(|(name, group)| {
                    (
                        name.clone(),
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
                                        },
                                    )
                                })
                                .collect(),
                        },
                    )
                })
                .collect(),
        }
    }

    /// Feed only actually observed live measurements to core group planning.
    /// Unprobed and failed nodes contribute no alive entries, so planning fails
    /// closed with NO_AVAILABLE_PROXY. Cancellation stops further commits but
    /// preserves the last committed observations for sessions already pinned
    /// to this generation; new accepts only see the replacement generation.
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
        input
    }

    fn commit_round(&self, spec: &AutoGroupSpec, observed: BTreeMap<String, ProbeOutcome>) {
        if self.is_cancelled() {
            return;
        }
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if self.is_cancelled() {
            return;
        }
        let Some(group) = state.groups.get_mut(&spec.name) else {
            return;
        };
        if group.name != spec.name || group.kind != spec.kind {
            return;
        }
        for (node, prior) in &mut group.nodes {
            let outcome = observed
                .get(node)
                .copied()
                .unwrap_or(ProbeOutcome::not_completed());
            prior.alive = outcome.alive;
            prior.latency_ms = outcome.latency_ms;
            prior.outcome = outcome.outcome;
            prior.attempts = prior.attempts.saturating_add(1);
        }
        group.completed_rounds = group.completed_rounds.saturating_add(1);
    }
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

async fn probe_exchange<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    url: &HealthUrl,
) -> Result<(), &'static str> {
    stream
        .write_all(url.request_head().as_bytes())
        .await
        .map_err(|_| "HEALTH_WRITE_FAILED")?;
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
            if head_len > MAX_PROBE_HEAD {
                return Err("HEALTH_RESPONSE_TOO_LARGE");
            }
            return parse_probe_response(&buffer[..head_len]);
        }
        if buffer.len() > MAX_PROBE_HEAD {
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

fn parse_probe_response(head: &[u8]) -> Result<(), &'static str> {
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
    }
    if !saw_end {
        return Err("HEALTH_INVALID_RESPONSE");
    }
    let status: u16 = code.parse().map_err(|_| "HEALTH_INVALID_RESPONSE")?;
    if (200..=299).contains(&status) {
        Ok(())
    } else {
        Err("HEALTH_HTTP_NON_2XX")
    }
}

async fn probe_once(spec: &AutoGroupSpec, node: &ProxyNode, trust: &TrustAnchors) -> ProbeOutcome {
    let started = Instant::now();
    let attempt = async {
        let tunnel =
            open_named::<NoopMeter>(node, &spec.url.host, spec.url.port, trust, &mut NoopMeter)
                .await
                .map_err(|error| error.code())?;
        if spec.url.https {
            let client = TlsClientBuilder::new(&spec.url.host)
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
            probe_exchange(&mut tls, &spec.url).await
        } else {
            let mut prefixed = PrefixedStream {
                prefix: tunnel.prefetched,
                offset: 0,
                inner: tunnel.stream,
            };
            probe_exchange(&mut prefixed, &spec.url).await
        }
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
    mut cancel: watch::Receiver<bool>,
) {
    loop {
        if *cancel.borrow() || runtime.is_cancelled() {
            break;
        }
        let mut probes: JoinSet<(String, ProbeOutcome)> = JoinSet::new();
        for node in &spec.nodes {
            let node = node.clone();
            let spec = spec.clone();
            let trust = trust.clone();
            probes.spawn(async move {
                let name = node.name().to_owned();
                let outcome = probe_once(&spec, &node, &trust).await;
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
        runtime.commit_round(&spec, observed);
        if *cancel.borrow() || runtime.is_cancelled() {
            break;
        }
        tokio::select! {
            biased;
            _ = wait_cancelled(&mut cancel) => break,
            _ = tokio::time::sleep(spec.interval) => {}
        }
    }
}

async fn run_generation(runtime: Arc<HealthRuntime>, trust: TrustAnchors) {
    let mut groups = JoinSet::new();
    for spec in &runtime.specs {
        groups.spawn(run_group(
            runtime.clone(),
            spec.clone(),
            trust.clone(),
            runtime.cancel_rx.clone(),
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
    initial: Option<Arc<HealthRuntime>>,
    trust: TrustAnchors,
    commands: mpsc::UnboundedReceiver<Arc<HealthRuntime>>,
    shutdown: watch::Receiver<bool>,
    current: Option<GenerationTask>,
    retired: JoinSet<()>,
}

impl HealthScheduler {
    pub(crate) fn new(
        initial: Arc<HealthRuntime>,
        trust: TrustAnchors,
        commands: mpsc::UnboundedReceiver<Arc<HealthRuntime>>,
        shutdown: watch::Receiver<bool>,
    ) -> Self {
        Self {
            initial: Some(initial),
            trust,
            commands,
            shutdown,
            current: None,
            retired: JoinSet::new(),
        }
    }

    fn spawn(&mut self, runtime: Arc<HealthRuntime>) {
        if runtime.is_cancelled() {
            return;
        }
        let handle = tokio::spawn(run_generation(runtime.clone(), self.trust.clone()));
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
        if let Some(initial) = self.initial.take() {
            self.spawn(initial);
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
                        Some(runtime) => {
                            self.retire_current();
                            self.spawn(runtime);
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
