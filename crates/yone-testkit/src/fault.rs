//! Deterministic transport and operation faults for test environments.
//!
//! A [`FaultPlan`] holds rules that fire at most once. [`FaultEnv`] decorates an
//! existing `RuntimeEnv` and wraps streams returned by `accept`/`connect`; it
//! never adds a production fault hook. Byte positions count only bytes that
//! successfully crossed the wrapped stream in each direction. Before reaching
//! a planned position, reads and writes are capped so the fault lands exactly
//! there instead of being skipped by a larger underlying transfer.
//!
//! Operation rules separately target a normalized `connect` address,
//! `resolve(host, port)` lookup, requested `bind` address, or `accept`
//! invocation by zero-based attempt ordinal. An operation error or stall
//! prevents the inner environment operation from being called.

use std::fmt;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::task::{JoinHandle, JoinSet};
use yone_runtime::{Elapsed, ObservationTarget, RuntimeEnv};

/// Which side of a connection produced a stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FaultRole {
    /// A stream returned by `RuntimeEnv::connect` (an outbound dial).
    Connected,
    /// A stream returned by `RuntimeEnv::accept` (an inbound session).
    Accepted,
}

/// Transfer direction observed at the wrapped stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FaultDirection {
    Read,
    Write,
}

/// Effect of one planned fault.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FaultKind {
    /// Fail the triggering operation once with the supplied OS-style error category.
    Error(io::ErrorKind),
    /// Return `ConnectionReset` now and on every later read, write, flush or shutdown.
    Reset,
    /// Never wake this direction again; an explicit deadline must cancel the waiter.
    Stall,
}

/// One position-based rule; `at` is the number of bytes already transferred.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FaultRule {
    pub role: FaultRole,
    pub direction: FaultDirection,
    pub at: usize,
    pub kind: FaultKind,
}

impl FaultRule {
    pub fn new(role: FaultRole, direction: FaultDirection, at: usize, kind: FaultKind) -> Self {
        Self {
            role,
            direction,
            at,
            kind,
        }
    }

    pub fn error(
        role: FaultRole,
        direction: FaultDirection,
        at: usize,
        kind: io::ErrorKind,
    ) -> Self {
        Self::new(role, direction, at, FaultKind::Error(kind))
    }

    pub fn reset(role: FaultRole, direction: FaultDirection, at: usize) -> Self {
        Self::new(role, direction, at, FaultKind::Reset)
    }

    pub fn stall(role: FaultRole, direction: FaultDirection, at: usize) -> Self {
        Self::new(role, direction, at, FaultKind::Stall)
    }
}

impl fmt::Display for FaultRule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{:?} {:?} at byte {} ({:?})",
            self.role, self.direction, self.at, self.kind
        )
    }
}

/// Evidence that a rule fired. `stream` is a deterministic per-plan stream ordinal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FaultHit {
    pub stream: u64,
    pub rule: FaultRule,
}

#[derive(Debug)]
struct RuleState {
    rule: FaultRule,
    fired: bool,
}

/// A request-level environment operation that can fail or stall before I/O.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OperationFault {
    Connect,
    Resolve,
    Bind,
    Accept,
}

/// Destination or phase selected by an operation-level rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OperationTarget {
    Connect(SocketAddr),
    Resolve {
        host: String,
        port: u16,
    },
    /// The requested bind address, before port zero is assigned by the OS.
    Bind(SocketAddr),
    Accept,
}

impl OperationTarget {
    pub fn connect(addr: SocketAddr) -> Self {
        Self::Connect(addr)
    }

    /// Resolve targets compare hosts case-insensitively without a trailing dot.
    pub fn resolve(host: &str, port: u16) -> Self {
        Self::Resolve {
            host: normalize_resolve_host(host),
            port,
        }
    }

    pub fn bind(addr: SocketAddr) -> Self {
        Self::Bind(addr)
    }

    pub fn accept() -> Self {
        Self::Accept
    }

    fn normalized(&self) -> Self {
        match self {
            Self::Connect(addr) => Self::Connect(*addr),
            Self::Resolve { host, port } => Self::resolve(host, *port),
            Self::Bind(addr) => Self::Bind(*addr),
            Self::Accept => Self::Accept,
        }
    }
}

impl fmt::Display for OperationTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Connect(addr) => write!(f, "Connect {addr}"),
            Self::Resolve { host, port } => write!(f, "Resolve {host}:{port}"),
            Self::Bind(addr) => write!(f, "Bind {addr}"),
            Self::Accept => write!(f, "Accept"),
        }
    }
}

/// Effect of one operation-level fault.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OperationFaultKind {
    Error(io::ErrorKind),
    Stall,
}

/// One operation rule; `at` counts attempts for the same normalized target.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OperationFaultRule {
    pub target: OperationTarget,
    pub at: usize,
    pub kind: OperationFaultKind,
}

impl OperationFaultRule {
    pub fn connect(addr: SocketAddr, at: usize, kind: OperationFaultKind) -> Self {
        Self {
            target: OperationTarget::connect(addr),
            at,
            kind,
        }
    }

    pub fn resolve(host: &str, port: u16, at: usize, kind: OperationFaultKind) -> Self {
        Self {
            target: OperationTarget::resolve(host, port),
            at,
            kind,
        }
    }

    pub fn bind(addr: SocketAddr, at: usize, kind: OperationFaultKind) -> Self {
        Self {
            target: OperationTarget::bind(addr),
            at,
            kind,
        }
    }

    pub fn accept(at: usize, kind: OperationFaultKind) -> Self {
        Self {
            target: OperationTarget::accept(),
            at,
            kind,
        }
    }
}

impl fmt::Display for OperationFaultRule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} attempt {} ({:?})", self.target, self.at, self.kind)
    }
}

/// Evidence that an operation rule fired.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OperationFaultHit {
    pub rule: OperationFaultRule,
}

#[derive(Debug)]
struct OperationRuleState {
    rule: OperationFaultRule,
    fired: bool,
}

#[derive(Debug, Default)]
struct PlanState {
    rules: Vec<RuleState>,
    hits: Vec<FaultHit>,
    next_stream: u64,
    operation_rules: Vec<OperationRuleState>,
    operation_attempts: Vec<(OperationTarget, usize)>,
    operation_hits: Vec<OperationFaultHit>,
}

/// Report of planned faults that never fired.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FaultExhaustion {
    pub remaining: Vec<FaultRule>,
    pub remaining_operations: Vec<OperationFaultRule>,
}

impl fmt::Display for FaultExhaustion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let remaining = self.remaining.len() + self.remaining_operations.len();
        write!(f, "{remaining} planned fault(s) not hit")?;
        for (index, rule) in self
            .remaining
            .iter()
            .map(ToString::to_string)
            .chain(self.remaining_operations.iter().map(ToString::to_string))
            .enumerate()
        {
            if index == 0 {
                write!(f, ": ")?;
            } else {
                write!(f, "; ")?;
            }
            write!(f, "{rule}")?;
        }
        Ok(())
    }
}

impl std::error::Error for FaultExhaustion {}

/// Shared plan observed by a [`FaultEnv`] and all its wrapped streams.
#[derive(Clone, Debug, Default)]
pub struct FaultPlan {
    state: Arc<Mutex<PlanState>>,
}

impl FaultPlan {
    pub fn new() -> Self {
        Self::default()
    }

    /// Appends a rule; multiple rules may share a position and fire in order.
    pub fn with(mut self, rule: FaultRule) -> Self {
        self.add(rule);
        self
    }

    /// Appends a rule to an existing plan.
    pub fn add(&mut self, rule: FaultRule) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.rules.push(RuleState { rule, fired: false });
    }

    /// Appends an operation rule; rules fire in registration order.
    pub fn with_operation(mut self, rule: OperationFaultRule) -> Self {
        self.add_operation(rule);
        self
    }

    /// Appends an operation rule to an existing plan.
    pub fn add_operation(&mut self, rule: OperationFaultRule) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state
            .operation_rules
            .push(OperationRuleState { rule, fired: false });
    }

    /// Operation rules that fired, in firing order.
    pub fn operation_hits(&self) -> Vec<OperationFaultHit> {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .operation_hits
            .clone()
    }

    /// Unfired operation rules in registration order.
    pub fn remaining_operations(&self) -> Vec<OperationFaultRule> {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .operation_rules
            .iter()
            .filter(|item| !item.fired)
            .map(|item| item.rule.clone())
            .collect()
    }

    /// Rules that actually fired, in firing order.
    pub fn hits(&self) -> Vec<FaultHit> {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .hits
            .clone()
    }

    /// Unfired rules in registration order.
    pub fn remaining(&self) -> Vec<FaultRule> {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .rules
            .iter()
            .filter(|r| !r.fired)
            .map(|r| r.rule)
            .collect()
    }

    /// True only when every planned rule fired exactly once.
    pub fn is_exhausted(&self) -> bool {
        self.remaining().is_empty() && self.remaining_operations().is_empty()
    }

    /// Fails with diagnostics naming every rule that was never reached.
    pub fn assert_exhausted(&self) -> Result<(), FaultExhaustion> {
        let remaining = self.remaining();
        let remaining_operations = self.remaining_operations();
        if remaining.is_empty() && remaining_operations.is_empty() {
            Ok(())
        } else {
            Err(FaultExhaustion {
                remaining,
                remaining_operations,
            })
        }
    }

    fn register_stream(&self) -> u64 {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let id = state.next_stream;
        state.next_stream += 1;
        id
    }

    fn take(
        &self,
        stream: u64,
        role: FaultRole,
        direction: FaultDirection,
        at: usize,
    ) -> Option<FaultHit> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let index = state.rules.iter().position(|item| {
            !item.fired
                && item.rule.role == role
                && item.rule.direction == direction
                && item.rule.at == at
        })?;
        let rule = state.rules[index].rule;
        state.rules[index].fired = true;
        let hit = FaultHit { stream, rule };
        state.hits.push(hit);
        Some(hit)
    }

    fn next_boundary(
        &self,
        role: FaultRole,
        direction: FaultDirection,
        after: usize,
    ) -> Option<usize> {
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state
            .rules
            .iter()
            .filter(|item| {
                !item.fired
                    && item.rule.role == role
                    && item.rule.direction == direction
                    && item.rule.at > after
            })
            .map(|item| item.rule.at)
            .min()
    }

    fn take_operation(&self, target: &OperationTarget) -> Option<OperationFaultHit> {
        let target = target.normalized();
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let attempt = match state
            .operation_attempts
            .iter_mut()
            .find(|(seen, _)| *seen == target)
        {
            Some((_, attempt)) => {
                let current = *attempt;
                *attempt += 1;
                current
            }
            None => {
                state.operation_attempts.push((target.clone(), 1));
                0
            }
        };
        let index = state.operation_rules.iter().position(|item| {
            !item.fired && item.rule.target.normalized() == target && item.rule.at == attempt
        })?;
        state.operation_rules[index].fired = true;
        let hit = OperationFaultHit {
            rule: state.operation_rules[index].rule.clone(),
        };
        state.operation_hits.push(hit.clone());
        Some(hit)
    }
}

fn normalize_resolve_host(host: &str) -> String {
    host.trim_end_matches('.').to_ascii_lowercase()
}

fn reset_error() -> io::Error {
    io::Error::new(
        io::ErrorKind::ConnectionReset,
        "injected persistent connection reset",
    )
}

fn fault_error(hit: FaultHit, kind: io::ErrorKind) -> io::Error {
    io::Error::new(
        kind,
        format!(
            "injected {kind:?} at byte {} on {:?} {:?} stream {}",
            hit.rule.at, hit.rule.role, hit.rule.direction, hit.stream
        ),
    )
}

fn operation_error(hit: OperationFaultHit, kind: io::ErrorKind) -> io::Error {
    io::Error::new(kind, format!("injected operation fault: {}", hit.rule))
}

/// A stream decorator that fires planned faults at exact byte positions.
#[derive(Debug)]
pub struct FaultStream<S> {
    inner: S,
    plan: FaultPlan,
    role: FaultRole,
    id: u64,
    read_position: usize,
    write_position: usize,
    reset: bool,
    read_stalled: bool,
    write_stalled: bool,
}

impl<S> FaultStream<S> {
    /// Wraps `inner`, counting positions from zero for this new stream.
    pub fn wrap(inner: S, role: FaultRole, plan: FaultPlan) -> Self {
        let id = plan.register_stream();
        Self {
            inner,
            plan,
            role,
            id,
            read_position: 0,
            write_position: 0,
            reset: false,
            read_stalled: false,
            write_stalled: false,
        }
    }

    pub fn is_reset(&self) -> bool {
        self.reset
    }
    pub fn read_position(&self) -> usize {
        self.read_position
    }
    pub fn write_position(&self) -> usize {
        self.write_position
    }
    pub fn inner(&self) -> &S {
        &self.inner
    }
    pub fn inner_mut(&mut self) -> &mut S {
        &mut self.inner
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for FaultStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if self.reset {
            return Poll::Ready(Err(reset_error()));
        }
        if self.read_stalled {
            return Poll::Pending;
        }
        let position = self.read_position;
        if let Some(hit) = self
            .plan
            .take(self.id, self.role, FaultDirection::Read, position)
        {
            match hit.rule.kind {
                FaultKind::Error(kind) => return Poll::Ready(Err(fault_error(hit, kind))),
                FaultKind::Reset => {
                    self.reset = true;
                    return Poll::Ready(Err(reset_error()));
                }
                FaultKind::Stall => {
                    self.read_stalled = true;
                    return Poll::Pending;
                }
            }
        }
        let max_len = self
            .plan
            .next_boundary(self.role, FaultDirection::Read, position)
            .map(|boundary| boundary - position)
            .unwrap_or(usize::MAX)
            .min(buf.remaining());
        // ReadBuf::take() marks its window uninitialized for the caller.
        // A decorator cannot use unsafe assume_init to publish what the inner
        // reader initialized; pre-initialize the parent window safely, then
        // hand the inner reader an ordinary initialized ReadBuf over it.
        let initialized = buf.initialize_unfilled_to(max_len);
        let mut limited = ReadBuf::new(initialized);
        let result = Pin::new(&mut self.inner).poll_read(cx, &mut limited);
        let read = limited.filled().len();
        if let Poll::Ready(Ok(())) = &result {
            buf.advance(read);
            self.read_position += read;
        }
        result
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for FaultStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if self.reset {
            return Poll::Ready(Err(reset_error()));
        }
        if self.write_stalled {
            return Poll::Pending;
        }
        let position = self.write_position;
        if let Some(hit) = self
            .plan
            .take(self.id, self.role, FaultDirection::Write, position)
        {
            match hit.rule.kind {
                FaultKind::Error(kind) => return Poll::Ready(Err(fault_error(hit, kind))),
                FaultKind::Reset => {
                    self.reset = true;
                    return Poll::Ready(Err(reset_error()));
                }
                FaultKind::Stall => {
                    self.write_stalled = true;
                    return Poll::Pending;
                }
            }
        }
        let max_len = self
            .plan
            .next_boundary(self.role, FaultDirection::Write, position)
            .map(|boundary| boundary - position)
            .unwrap_or(usize::MAX)
            .min(buf.len());
        let result = Pin::new(&mut self.inner).poll_write(cx, &buf[..max_len]);
        if let Poll::Ready(Ok(written)) = &result {
            self.write_position += *written;
        }
        result
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.reset {
            return Poll::Ready(Err(reset_error()));
        }
        if self.write_stalled {
            return Poll::Pending;
        }
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.reset {
            return Poll::Ready(Err(reset_error()));
        }
        if self.write_stalled {
            return Poll::Pending;
        }
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Decorates a `RuntimeEnv`; accepted and connected streams are wrapped with
/// the shared plan, and `bind`/`accept`/`connect`/`resolve` can be
/// intercepted before delegating to the inner environment.
#[derive(Clone, Debug)]
pub struct FaultEnv<E> {
    inner: E,
    plan: FaultPlan,
}

impl<E> FaultEnv<E> {
    pub fn with_plan(inner: E, plan: FaultPlan) -> Self {
        Self { inner, plan }
    }
    pub fn inner(&self) -> &E {
        &self.inner
    }
    pub fn plan(&self) -> &FaultPlan {
        &self.plan
    }
}

impl<E: RuntimeEnv> RuntimeEnv for FaultEnv<E>
where
    E::Listener: Sync,
{
    type Stream = FaultStream<E::Stream>;
    type Listener = E::Listener;

    fn now(&self) -> Duration {
        self.inner.now()
    }

    fn timeout<F>(
        &self,
        duration: Duration,
        future: F,
    ) -> impl Future<Output = Result<F::Output, Elapsed>> + Send
    where
        F: Future + Send,
    {
        self.inner.timeout(duration, future)
    }

    fn bind(
        &self,
        addr: SocketAddr,
    ) -> impl Future<Output = io::Result<(Self::Listener, SocketAddr)>> + Send {
        let inner = self.inner.clone();
        let plan = self.plan.clone();
        async move {
            if let Some(hit) = plan.take_operation(&OperationTarget::Bind(addr)) {
                return match hit.rule.kind {
                    OperationFaultKind::Error(kind) => Err(operation_error(hit, kind)),
                    OperationFaultKind::Stall => std::future::pending().await,
                };
            }
            inner.bind(addr).await
        }
    }

    fn accept(
        &self,
        listener: &Self::Listener,
    ) -> impl Future<Output = io::Result<(Self::Stream, SocketAddr)>> + Send {
        let inner = self.inner.clone();
        let plan = self.plan.clone();
        async move {
            if let Some(hit) = plan.take_operation(&OperationTarget::Accept) {
                return match hit.rule.kind {
                    OperationFaultKind::Error(kind) => Err(operation_error(hit, kind)),
                    OperationFaultKind::Stall => std::future::pending().await,
                };
            }
            let (stream, peer) = inner.accept(listener).await?;
            Ok((FaultStream::wrap(stream, FaultRole::Accepted, plan), peer))
        }
    }

    fn connect(&self, addr: SocketAddr) -> impl Future<Output = io::Result<Self::Stream>> + Send {
        let inner = self.inner.clone();
        let plan = self.plan.clone();
        async move {
            let target = OperationTarget::Connect(addr);
            if let Some(hit) = plan.take_operation(&target) {
                return match hit.rule.kind {
                    OperationFaultKind::Error(kind) => Err(operation_error(hit, kind)),
                    OperationFaultKind::Stall => std::future::pending().await,
                };
            }
            let stream = inner.connect(addr).await?;
            Ok(FaultStream::wrap(stream, FaultRole::Connected, plan))
        }
    }

    fn resolve(
        &self,
        host: &str,
        port: u16,
    ) -> impl Future<Output = io::Result<Vec<SocketAddr>>> + Send {
        let inner = self.inner.clone();
        let plan = self.plan.clone();
        let host = host.to_owned();
        async move {
            let target = OperationTarget::Resolve {
                host: host.clone(),
                port,
            };
            if let Some(hit) = plan.take_operation(&target) {
                return match hit.rule.kind {
                    OperationFaultKind::Error(kind) => Err(operation_error(hit, kind)),
                    OperationFaultKind::Stall => std::future::pending().await,
                };
            }
            inner.resolve(&host, port).await
        }
    }

    fn yield_now(&self) -> impl Future<Output = ()> + Send {
        self.inner.yield_now()
    }

    fn spawn<F>(&self, future: F) -> JoinHandle<F::Output>
    where
        F: Future + Send + 'static,
        F::Output: Send + 'static,
    {
        self.inner.spawn(future)
    }

    fn spawn_tracked<F>(&self, tasks: &mut JoinSet<()>, future: F)
    where
        F: Future<Output = ()> + Send + 'static,
    {
        self.inner.spawn_tracked(tasks, future)
    }

    fn observe_tracked_len(&self, len: usize) {
        // Reap notifications must reach the inner adapter: a decorator that
        // forwards tracked tasks but swallows this observation reports a
        // tracked collection that never drains.
        self.inner.observe_tracked_len(len)
    }

    fn session_limit(&self) -> usize {
        self.inner.session_limit()
    }

    fn observation_target(&self) -> Option<ObservationTarget> {
        self.inner.observation_target()
    }
}
