//! Real loopback mixed-inbound session execution for full-v2.
//!
//! Every request is decided from the immutable snapshot pinned at accept:
//! decide_context -> resolve_context_plan -> validated manual group selection.
//! Unsupported plan kinds or protocols terminate before any upstream dial and
//! never degrade to DIRECT. Secrets never appear in replies, errors or stats.
use super::context::{ensure_context_resolved, first_context_gap};
use super::health::HealthRuntime;
use super::stats::{FullStats, SessionEnd, SessionGuard};
use super::upstream::{open_named, UpstreamError};
use super::LoadBalanceState;
use crate::{
    parse_authority, parse_http_request, read_http_head, socks_reply, target_from_http,
    DIAL_TIMEOUT, HANDSHAKE_TIMEOUT,
};
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use yone_core::{
    Config, GroupInput, GroupKind, Network, ProfileAction, ProfileRoutePlan, ProxyNode,
    RouteContext, MAX_RESOLVED_IPS,
};
use yone_dns::DnsResolver;
use yone_transport::TrustAnchors;

const ESTABLISHED_REPLY: &[u8] =
    b"HTTP/1.1 200 Connection Established\r\nProxy-Agent: Yone\r\n\r\n";

enum ResolvedRoute {
    Direct {
        /// Present only when runtime DNS supplied the DIRECT destination.
        /// Such a dial uses these numeric socket addresses, never a hostname.
        resolved: Option<Vec<SocketAddr>>,
    },
    Reject {
        drop: bool,
    },
    Named(Box<ProxyNode>),
}

#[derive(Clone, Copy)]
struct RuntimePlan<'a> {
    health: Option<&'a HealthRuntime>,
    load_balance: Option<&'a LoadBalanceState>,
}

#[derive(Clone, Copy)]
enum RouteFailure {
    Unsupported,
    Failed,
}

fn map_route_error(code: &str) -> RouteFailure {
    match code {
        "UNSUPPORTED_OUTBOUND_TYPE"
        | "UNSUPPORTED_PROXY_PROTOCOL"
        | "UNSUPPORTED_PROXY_GROUP"
        | "UNSUPPORTED_TRANSPORT"
        | "UNSUPPORTED_RULE"
        | "UNSUPPORTED_DNS"
        | "UNSUPPORTED_NETWORK"
        | "ROUTE_CONTEXT_UNAVAILABLE" => RouteFailure::Unsupported,
        _ => RouteFailure::Failed,
    }
}

struct RouteQuery<'a> {
    config: &'a Config,
    selections: &'a BTreeMap<String, String>,
    peer: SocketAddr,
    inbound: &'static str,
    host: &'a str,
    port: u16,
}

/// Snapshot-pinned inputs shared by both proxy protocol handlers.
#[derive(Clone, Copy)]
struct SessionRoute<'a> {
    config: &'a Config,
    selections: &'a BTreeMap<String, String>,
    runtime: RuntimePlan<'a>,
    trust: &'a TrustAnchors,
    resolver: Option<&'a DnsResolver>,
    /// One absolute deadline covers protocol setup, route/DNS work, dial and
    /// negotiation. Established byte relays are deliberately outside it.
    deadline: tokio::time::Instant,
}

/// Resolve policy and group planning for one TCP connection, using the
/// snapshot-pinned DNS resolver only when needed. A domain that can reach a
/// named proxy (or reject) without IP facts is never resolved locally and
/// keeps its original hostname. Rules needing resolved_ips trigger one DNS
/// lookup; a final DIRECT domain also requires resolved addresses for dialing.
/// DNS failure or an unusable route context fails closed, never falling back
/// to system resolution or DIRECT. Runtime-only unsupported group/transport
/// forms produce an explicit failure.
async fn resolve_route(
    query: RouteQuery<'_>,
    resolver: Option<&DnsResolver>,
    runtime: RuntimePlan<'_>,
    guard: &mut SessionGuard,
    deadline: tokio::time::Instant,
) -> Result<ResolvedRoute, RouteFailure> {
    let RouteQuery {
        config,
        selections,
        peer,
        inbound,
        host,
        port,
    } = query;
    let mut ctx = RouteContext::new(host, port)
        .with_network(Network::Tcp)
        .with_inbound(inbound)
        .with_source_ip(peer.ip())
        .with_source_port(peer.port());
    let dns_enabled = config.dns().enable;
    if dns_enabled && resolver.is_none() {
        // The lifecycle always publishes a resolver with enabled DNS. Refuse
        // rather than silently using the historical system resolver if that
        // invariant is ever broken.
        return Err(RouteFailure::Failed);
    }
    let is_ip_literal = host.parse::<IpAddr>().is_ok();
    let mut decision = config
        .decide_context(&ctx)
        .map_err(|e| map_route_error(&e.code))?;
    let initial_gap = first_context_gap(config, &ctx, &decision.host);
    let rule_needs_ip_facts = matches!(
        &initial_gap,
        Some((_, fields)) if fields.len() == 1 && fields[0] == "resolved_ips"
    );
    // A final DIRECT domain needs a resolved literal even if the matching rule
    // did not inspect IP facts. Unknown unrelated facts make the context
    // unusable as-is, so they must not trigger an unnecessary DNS query.
    let direct_needs_ip_facts = initial_gap.is_none() && decision.action == ProfileAction::Direct;
    let lookup_target =
        dns_enabled && !is_ip_literal && (rule_needs_ip_facts || direct_needs_ip_facts);
    let mut resolved_for_dial = None;
    if lookup_target {
        let resolver = resolver.ok_or(RouteFailure::Failed)?;
        let mut addresses =
            match tokio::time::timeout_at(deadline, resolver.resolve(host, port)).await {
                Ok(Ok(addresses)) => addresses,
                _ => return Err(RouteFailure::Failed),
            };
        if addresses.is_empty() {
            return Err(RouteFailure::Failed);
        }
        let mut ips = Vec::new();
        for address in &addresses {
            // A custom embedding transport only supplies DNS answers; direct
            // dialing always targets the client's requested port.
            if !ips.contains(&address.ip()) {
                ips.push(address.ip());
            }
        }
        if ips.len() > MAX_RESOLVED_IPS {
            return Err(RouteFailure::Failed);
        }
        ctx = ctx.with_resolved_ips(ips);
        decision = config
            .decide_context(&ctx)
            .map_err(|e| map_route_error(&e.code))?;
        if decision.action == ProfileAction::Direct {
            for address in &mut addresses {
                address.set_port(port);
            }
            resolved_for_dial = Some(addresses);
        }
    }
    ensure_context_resolved(config, &ctx, &decision.host).map_err(|e| map_route_error(&e.code))?;
    if decision.action == ProfileAction::Pass {
        return Err(RouteFailure::Unsupported);
    }
    if decision.action == ProfileAction::NamedProxy {
        if let Some(group) = config.proxy_group(&decision.target) {
            guard.set_group(group.name());
            if !group.kind().is_automatic() && group.kind() != GroupKind::Select {
                return Err(RouteFailure::Unsupported);
            }
            if group.kind() == GroupKind::Select {
                // A select group is executable here only through its chosen
                // direct member. Reject nested group references before core
                // planning, so they cannot depend on unrelated observed health
                // or be misreported as an ordinary availability failure.
                let chosen = selections
                    .get(group.name())
                    .map(String::as_str)
                    .or_else(|| group.proxies().first().map(String::as_str));
                if chosen.is_none_or(|member| config.proxy_node(member).is_none()) {
                    return Err(RouteFailure::Unsupported);
                }
            }
        } else if let Some(node) = config.proxy_node(&decision.target) {
            // Attribute even an early core planner rejection (for example an
            // outbound type disabled by the compiled core) to the selected
            // node. This is observability only and performs no dial.
            guard.set_node(node.name(), node.kind());
        }
    }
    // Only actual health observations recorded for this pinned generation
    // are visible to the core planner. Missing or cancelled health yields an
    // empty map, which core maps to NO_AVAILABLE_PROXY without dialing.
    let node_health = match (
        decision.action == ProfileAction::NamedProxy,
        config.proxy_group(&decision.target),
    ) {
        (true, Some(group)) if group.kind().is_automatic() => runtime
            .health
            .map(|health| health.group_input(group.name()).node_health)
            .unwrap_or_default(),
        _ => BTreeMap::new(),
    };
    let input = GroupInput {
        node_health,
        selections: selections.clone(),
    };
    let plan = config
        .resolve_context_plan(&ctx, &decision, &input)
        .map_err(|e| map_route_error(&e.code))?;
    match plan {
        ProfileRoutePlan::Direct => {
            if dns_enabled && !is_ip_literal && resolved_for_dial.is_none() {
                return Err(RouteFailure::Failed);
            }
            Ok(ResolvedRoute::Direct {
                resolved: resolved_for_dial,
            })
        }
        ProfileRoutePlan::Reject => Ok(ResolvedRoute::Reject { drop: false }),
        ProfileRoutePlan::RejectDrop => Ok(ResolvedRoute::Reject { drop: true }),
        ProfileRoutePlan::NamedProxy(node) => {
            guard.set_node(node.name(), node.kind());
            if !node.is_executable() {
                return Err(RouteFailure::Unsupported);
            }
            Ok(ResolvedRoute::Named(Box::new(node)))
        }
        ProfileRoutePlan::Group(group_plan) => {
            guard.set_group(&group_plan.group);
            if group_plan.kind.is_automatic() {
                return select_automatic(&group_plan, config, runtime, guard);
            }
            // Multi-hop relay chains and nested automatic plans are not
            // implemented by this runtime. They are rejected before dialing.
            if group_plan.kind != GroupKind::Select || group_plan.nodes.len() != 1 {
                return Err(RouteFailure::Unsupported);
            }
            let Some(group) = config.proxy_group(&group_plan.group) else {
                return Err(RouteFailure::Failed);
            };
            let Some(chosen) = input
                .selections
                .get(group.name())
                .map(String::as_str)
                .or_else(|| group.proxies().first().map(String::as_str))
            else {
                return Err(RouteFailure::Failed);
            };
            // Only a direct executable member is supported; nested select
            // chains and selected automatic groups fail closed.
            let Some(node) = config.proxy_node(chosen) else {
                return Err(RouteFailure::Unsupported);
            };
            let Some(planned) = group_plan.selected() else {
                return Err(RouteFailure::Unsupported);
            };
            if planned.name() != node.name() || node.name() != chosen {
                return Err(RouteFailure::Unsupported);
            }
            guard.set_node(node.name(), node.kind());
            if !node.is_executable() {
                return Err(RouteFailure::Unsupported);
            }
            Ok(ResolvedRoute::Named(Box::new(node.clone())))
        }
    }
}

/// Choose one member of a flat automatic group from the core plan. Url-test
/// and fallback already selected the winning node in core; load-balance gets
/// its round-robin offset over core's already-filtered alive node list. No
/// retry of another member occurs after a dial or relay failure.
fn select_automatic(
    group_plan: &yone_core::GroupPlan,
    config: &Config,
    runtime: RuntimePlan<'_>,
    guard: &mut SessionGuard,
) -> Result<ResolvedRoute, RouteFailure> {
    if group_plan.nodes.is_empty() {
        return Err(RouteFailure::Failed);
    }
    let group = config
        .proxy_group(&group_plan.group)
        .ok_or(RouteFailure::Failed)?;
    if group.kind() != group_plan.kind {
        return Err(RouteFailure::Unsupported);
    }
    // Runtime preparation only admits flat executable members. Re-check the
    // complete candidate list here so a malformed/unsupported plan can never
    // become an implicit DIRECT or bypass protocol validation.
    for planned in &group_plan.nodes {
        let Some(node) = config.proxy_node(planned.name()) else {
            return Err(RouteFailure::Unsupported);
        };
        if !node.is_executable() {
            return Err(RouteFailure::Unsupported);
        }
    }
    let planned = match group_plan.kind {
        GroupKind::LoadBalance => {
            let Some(state) = runtime.load_balance else {
                return Err(RouteFailure::Failed);
            };
            let index = state.next_index(&group_plan.group, group_plan.nodes.len());
            group_plan.nodes.get(index).ok_or(RouteFailure::Failed)?
        }
        GroupKind::UrlTest | GroupKind::Fallback => {
            group_plan.selected().ok_or(RouteFailure::Failed)?
        }
        _ => return Err(RouteFailure::Unsupported),
    };
    let Some(node) = config.proxy_node(planned.name()) else {
        return Err(RouteFailure::Unsupported);
    };
    guard.set_node(node.name(), node.kind());
    if !node.is_executable() {
        return Err(RouteFailure::Unsupported);
    }
    Ok(ResolvedRoute::Named(Box::new(node.clone())))
}

#[allow(clippy::too_many_arguments)]
async fn resolve_http_route(
    config: &Config,
    selections: &BTreeMap<String, String>,
    peer: SocketAddr,
    host: &str,
    port: u16,
    resolver: Option<&DnsResolver>,
    runtime: RuntimePlan<'_>,
    guard: &mut SessionGuard,
    deadline: tokio::time::Instant,
) -> Result<ResolvedRoute, RouteFailure> {
    resolve_route(
        RouteQuery {
            config,
            selections,
            peer,
            inbound: "http",
            host,
            port,
        },
        resolver,
        runtime,
        guard,
        deadline,
    )
    .await
}

async fn timed_read_exact<S: AsyncRead + Unpin + ?Sized>(
    stream: &mut S,
    buffer: &mut [u8],
    deadline: tokio::time::Instant,
) -> Result<(), ()> {
    match tokio::time::timeout_at(deadline, stream.read_exact(buffer)).await {
        Ok(Ok(_)) => Ok(()),
        _ => Err(()),
    }
}

async fn write_all_timed<S: AsyncWrite + Unpin + ?Sized>(
    stream: &mut S,
    bytes: &[u8],
    deadline: tokio::time::Instant,
) -> Result<(), ()> {
    tokio::time::timeout_at(deadline, stream.write_all(bytes))
        .await
        .ok()
        .and_then(|r| r.ok())
        .ok_or(())
}

/// Write a protocol-control reply while counting exactly the bytes accepted
/// by the socket. A partial write followed by an error is still observable.
async fn write_tracked<S: AsyncWrite + Unpin + ?Sized>(
    stream: &mut S,
    bytes: &[u8],
    guard: &mut SessionGuard,
    down: bool,
    deadline: tokio::time::Instant,
) -> Result<(), ()> {
    let mut offset = 0usize;
    while offset < bytes.len() {
        let written = match tokio::time::timeout_at(deadline, stream.write(&bytes[offset..])).await
        {
            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => return Err(()),
            Ok(Ok(n)) => n,
        };
        offset = offset.saturating_add(written);
        if down {
            guard.handshake_down(written);
        } else {
            guard.handshake_up(written);
        }
    }
    Ok(())
}

async fn send_socks<S: AsyncWrite + Unpin + ?Sized>(
    stream: &mut S,
    code: u8,
    guard: &mut SessionGuard,
    deadline: tokio::time::Instant,
) -> bool {
    let reply = socks_reply(code);
    write_tracked(stream, &reply, guard, true, deadline)
        .await
        .is_ok()
}

async fn send_http_error<S: AsyncWrite + Unpin + ?Sized>(
    stream: &mut S,
    status: u16,
    reason: &str,
    detail: &str,
    guard: &mut SessionGuard,
    deadline: tokio::time::Instant,
) -> bool {
    let body = format!("Yone: {detail}\n");
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    write_tracked(stream, head.as_bytes(), guard, true, deadline)
        .await
        .is_ok()
        && write_tracked(stream, body.as_bytes(), guard, true, deadline)
            .await
            .is_ok()
}

async fn dial_direct(
    host: &str,
    port: u16,
    resolved: Option<&[SocketAddr]>,
    deadline: tokio::time::Instant,
) -> Result<TcpStream, ()> {
    if let Some(addresses) = resolved {
        // Runtime DNS supplied these numeric destinations. Try only those
        // addresses (with the client's requested port) within one total dial
        // budget; no hostname lookup or fallback connection on failure.
        let dial_deadline = deadline.min(tokio::time::Instant::now() + DIAL_TIMEOUT);
        for address in addresses {
            let remaining = dial_deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                break;
            }
            let target = SocketAddr::new(address.ip(), port);
            if let Ok(Ok(stream)) =
                tokio::time::timeout_at(dial_deadline, TcpStream::connect(target)).await
            {
                return Ok(stream);
            }
        }
        return Err(());
    }
    let dial_deadline = deadline.min(tokio::time::Instant::now() + DIAL_TIMEOUT);
    match tokio::time::timeout_at(dial_deadline, TcpStream::connect((host, port))).await {
        Ok(Ok(stream)) => Ok(stream),
        _ => Err(()),
    }
}

async fn dial_named(
    node: &ProxyNode,
    host: &str,
    port: u16,
    trust: &TrustAnchors,
    guard: &mut SessionGuard,
    deadline: tokio::time::Instant,
) -> Result<super::upstream::NamedTunnel, UpstreamError> {
    let dial_deadline = deadline.min(tokio::time::Instant::now() + DIAL_TIMEOUT);
    match tokio::time::timeout_at(dial_deadline, open_named(node, host, port, trust, guard)).await {
        Ok(result) => result,
        Err(_) => Err(UpstreamError::Failed("UPSTREAM_DIAL_TIMEOUT")),
    }
}

/// Full-duplex byte relay with optional pipelined bytes already read by the
/// inbound/upstream handshake. Half-close propagates FIN in each direction.
async fn relay<S: AsyncRead + AsyncWrite + Unpin>(
    client: &mut TcpStream,
    upstream: S,
    client_prefetched: &[u8],
    upstream_prefetched: &[u8],
    deadline: tokio::time::Instant,
) -> Result<(u64, u64), ()> {
    let mut up = 0u64;
    let mut down = 0u64;
    let (mut cr, mut cw) = client.split();
    let (mut ur, mut uw) = tokio::io::split(upstream);
    if !client_prefetched.is_empty() {
        write_all_timed(&mut uw, client_prefetched, deadline).await?;
        up = up.saturating_add(client_prefetched.len() as u64);
    }
    if !upstream_prefetched.is_empty() {
        write_all_timed(&mut cw, upstream_prefetched, deadline).await?;
        down = down.saturating_add(upstream_prefetched.len() as u64);
    }
    let c2u = async {
        let mut buffer = [0u8; 16 * 1024];
        let mut total = 0u64;
        loop {
            let n = match ur.read(&mut buffer).await {
                Ok(0) => {
                    let _ = cw.shutdown().await;
                    break Ok::<u64, ()>(total);
                }
                Ok(n) => n,
                Err(_) => break Err(()),
            };
            cw.write_all(&buffer[..n]).await.map_err(|_| ())?;
            total = total.saturating_add(n as u64);
        }
    };
    let u2c = async {
        let mut buffer = [0u8; 16 * 1024];
        let mut total = 0u64;
        loop {
            let n = match cr.read(&mut buffer).await {
                Ok(0) => {
                    let _ = uw.shutdown().await;
                    break Ok::<u64, ()>(total);
                }
                Ok(n) => n,
                Err(_) => break Err(()),
            };
            uw.write_all(&buffer[..n]).await.map_err(|_| ())?;
            total = total.saturating_add(n as u64);
        }
    };
    // Naming follows the upstream direction: c2u is upstream->client.
    let (to_client, to_upstream) = tokio::try_join!(c2u, u2c).map_err(|_| ())?;
    Ok((
        up.saturating_add(to_upstream),
        down.saturating_add(to_client),
    ))
}

/// Forward exactly one bodyless plain HTTP response. Once the rewritten
/// request head is written, client bytes are never copied upstream again:
/// HTTP upgrade and CONNECT use the separate bidirectional relay above.
async fn relay_http_response<S: AsyncRead + Unpin>(
    upstream: &mut S,
    client: &mut TcpStream,
    prefetched: &[u8],
) -> Result<u64, ()> {
    let mut down = 0u64;
    if !prefetched.is_empty() {
        client.write_all(prefetched).await.map_err(|_| ())?;
        down = down.saturating_add(prefetched.len() as u64);
    }
    let mut buffer = [0u8; 16 * 1024];
    loop {
        let n = upstream.read(&mut buffer).await.map_err(|_| ())?;
        if n == 0 {
            break;
        }
        client.write_all(&buffer[..n]).await.map_err(|_| ())?;
        down = down.saturating_add(n as u64);
    }
    client.flush().await.map_err(|_| ())?;
    client.shutdown().await.map_err(|_| ())?;
    // A shutdown socket with unread client bytes can reset before the peer
    // reads the response. Discard only already-ready input, never await and
    // never forward those bytes upstream.
    crate::discard_ready_client_bytes(client)
        .await
        .map_err(|_| ())?;
    Ok(down)
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn handle_session(
    mut client: TcpStream,
    peer: SocketAddr,
    config: Arc<Config>,
    selections: BTreeMap<String, String>,
    health: Option<Arc<HealthRuntime>>,
    load_balance: Option<Arc<LoadBalanceState>>,
    stats: Arc<FullStats>,
    trust: TrustAnchors,
    resolver: Option<Arc<DnsResolver>>,
) {
    let runtime = RuntimePlan {
        health: health.as_deref(),
        load_balance: load_balance.as_deref(),
    };
    let deadline = tokio::time::Instant::now() + HANDSHAKE_TIMEOUT;
    let mut guard = SessionGuard::new(stats);
    let mut first = [0u8; 1];
    if timed_read_exact(&mut client, &mut first, deadline)
        .await
        .is_err()
    {
        guard.finish(SessionEnd::Failed);
        return;
    }
    guard.handshake_up(1);
    let resolver = resolver.as_deref();
    let route = SessionRoute {
        config: &config,
        selections: &selections,
        runtime,
        trust: &trust,
        resolver,
        deadline,
    };
    let end = if first[0] == 0x05 {
        handle_socks5(&mut client, peer, route, &mut guard).await
    } else {
        handle_http(&mut client, peer, first[0], route, &mut guard).await
    };
    guard.finish(end);
}

async fn handle_socks5(
    client: &mut TcpStream,
    peer: SocketAddr,
    route: SessionRoute<'_>,
    guard: &mut SessionGuard,
) -> SessionEnd {
    let SessionRoute {
        config,
        selections,
        runtime,
        trust,
        resolver,
        deadline,
    } = route;
    let mut count = [0u8; 1];
    if timed_read_exact(client, &mut count, deadline)
        .await
        .is_err()
    {
        return SessionEnd::Failed;
    }
    guard.handshake_up(1);
    let mut methods = vec![0u8; count[0] as usize];
    if !methods.is_empty() {
        if timed_read_exact(client, &mut methods, deadline)
            .await
            .is_err()
        {
            return SessionEnd::Failed;
        }
        guard.handshake_up(methods.len());
    }
    if !methods.contains(&0u8) {
        let _ = write_tracked(client, &[5, 0xff], guard, true, deadline).await;
        return SessionEnd::Unsupported;
    }
    if write_tracked(client, &[5, 0], guard, true, deadline)
        .await
        .is_err()
    {
        return SessionEnd::Failed;
    }
    let mut request = [0u8; 4];
    if timed_read_exact(client, &mut request, deadline)
        .await
        .is_err()
    {
        return SessionEnd::Failed;
    }
    guard.handshake_up(4);
    if request[0] != 5 {
        let _ = send_socks(client, 1, guard, deadline).await;
        return SessionEnd::Failed;
    }
    if request[2] != 0 {
        let _ = send_socks(client, 1, guard, deadline).await;
        return SessionEnd::Failed;
    }
    if request[1] != 1 {
        let _ = send_socks(client, 7, guard, deadline).await;
        return SessionEnd::Unsupported;
    }
    let host = match request[3] {
        1 => {
            let mut raw = [0u8; 4];
            if timed_read_exact(client, &mut raw, deadline).await.is_err() {
                return SessionEnd::Failed;
            }
            guard.handshake_up(4);
            Ipv4Addr::from(raw).to_string()
        }
        4 => {
            let mut raw = [0u8; 16];
            if timed_read_exact(client, &mut raw, deadline).await.is_err() {
                return SessionEnd::Failed;
            }
            guard.handshake_up(16);
            Ipv6Addr::from(raw).to_string()
        }
        3 => {
            let mut length = [0u8; 1];
            if timed_read_exact(client, &mut length, deadline)
                .await
                .is_err()
            {
                return SessionEnd::Failed;
            }
            guard.handshake_up(1);
            if length[0] == 0 {
                let _ = send_socks(client, 1, guard, deadline).await;
                return SessionEnd::Failed;
            }
            let mut raw = vec![0u8; length[0] as usize];
            if timed_read_exact(client, &mut raw, deadline).await.is_err() {
                return SessionEnd::Failed;
            }
            guard.handshake_up(raw.len());
            let Ok(host) = std::str::from_utf8(&raw) else {
                let _ = send_socks(client, 1, guard, deadline).await;
                return SessionEnd::Failed;
            };
            if host
                .bytes()
                .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
            {
                let _ = send_socks(client, 1, guard, deadline).await;
                return SessionEnd::Failed;
            }
            host.to_owned()
        }
        _ => {
            let _ = send_socks(client, 8, guard, deadline).await;
            return SessionEnd::Unsupported;
        }
    };
    let mut port_raw = [0u8; 2];
    if timed_read_exact(client, &mut port_raw, deadline)
        .await
        .is_err()
    {
        return SessionEnd::Failed;
    }
    guard.handshake_up(2);
    let port = u16::from_be_bytes(port_raw);
    let route = match resolve_route(
        RouteQuery {
            config,
            selections,
            peer,
            inbound: "socks5",
            host: &host,
            port,
        },
        resolver,
        runtime,
        guard,
        deadline,
    )
    .await
    {
        Ok(route) => route,
        Err(RouteFailure::Unsupported) => {
            let _ = send_socks(client, 1, guard, deadline).await;
            return SessionEnd::Unsupported;
        }
        Err(RouteFailure::Failed) => {
            let _ = send_socks(client, 1, guard, deadline).await;
            return SessionEnd::Failed;
        }
    };
    match route {
        ResolvedRoute::Reject { drop } => {
            if !drop {
                let _ = send_socks(client, 2, guard, deadline).await;
            }
            SessionEnd::Rejected { drop }
        }
        ResolvedRoute::Direct { resolved } => {
            let Ok(upstream) = dial_direct(&host, port, resolved.as_deref(), deadline).await else {
                let _ = send_socks(client, 5, guard, deadline).await;
                return SessionEnd::Failed;
            };
            if !send_socks(client, 0, guard, deadline).await {
                return SessionEnd::Failed;
            }
            match relay(client, upstream, &[], &[], deadline).await {
                Ok((up, down)) => SessionEnd::Direct { up, down },
                Err(()) => SessionEnd::Failed,
            }
        }
        ResolvedRoute::Named(node) => {
            let tunnel = match dial_named(&node, &host, port, trust, guard, deadline).await {
                Ok(tunnel) => tunnel,
                Err(error) => {
                    let _ = send_socks(client, 1, guard, deadline).await;
                    return if error.unsupported() {
                        SessionEnd::Unsupported
                    } else {
                        SessionEnd::NamedFailed
                    };
                }
            };
            if !send_socks(client, 0, guard, deadline).await {
                return SessionEnd::NamedFailed;
            }
            match relay(client, tunnel.stream, &[], &tunnel.prefetched, deadline).await {
                Ok((up, down)) => SessionEnd::Proxied { up, down },
                Err(()) => SessionEnd::NamedFailed,
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_http(
    client: &mut TcpStream,
    peer: SocketAddr,
    first: u8,
    route: SessionRoute<'_>,
    guard: &mut SessionGuard,
) -> SessionEnd {
    let SessionRoute {
        config,
        selections,
        runtime,
        trust,
        resolver,
        deadline,
    } = route;
    let prefix = [first];
    let (head, leftover) =
        match tokio::time::timeout_at(deadline, read_http_head(client, &prefix)).await {
            Ok(Ok(value)) => value,
            _ => {
                let _ = send_http_error(
                    client,
                    400,
                    "Bad Request",
                    "incomplete HTTP proxy request",
                    guard,
                    deadline,
                )
                .await;
                return SessionEnd::Failed;
            }
        };
    guard.handshake_up(head.len().saturating_sub(1));
    let request = match parse_http_request(&head) {
        Ok(request) => request,
        Err(()) => {
            let _ = send_http_error(
                client,
                400,
                "Bad Request",
                "malformed HTTP proxy request",
                guard,
                deadline,
            )
            .await;
            return SessionEnd::Failed;
        }
    };
    if request.method == "CONNECT" {
        let Some((host, port)) = parse_authority(&request.target) else {
            let _ = send_http_error(
                client,
                400,
                "Bad Request",
                "CONNECT target must be host:port",
                guard,
                deadline,
            )
            .await;
            return SessionEnd::Failed;
        };
        let route = match resolve_http_route(
            config, selections, peer, &host, port, resolver, runtime, guard, deadline,
        )
        .await
        {
            Ok(route) => route,
            Err(RouteFailure::Unsupported) => {
                let _ = send_http_error(
                    client,
                    502,
                    "Bad Gateway",
                    "selected full-v2 target is not executable in this build",
                    guard,
                    deadline,
                )
                .await;
                return SessionEnd::Unsupported;
            }
            Err(RouteFailure::Failed) => {
                let _ = send_http_error(
                    client,
                    502,
                    "Bad Gateway",
                    "full-v2 route resolution failed",
                    guard,
                    deadline,
                )
                .await;
                return SessionEnd::Failed;
            }
        };
        match route {
            ResolvedRoute::Reject { drop } => {
                if !drop {
                    let _ = send_http_error(
                        client,
                        403,
                        "Forbidden",
                        "blocked by REJECT rule",
                        guard,
                        deadline,
                    )
                    .await;
                }
                SessionEnd::Rejected { drop }
            }
            ResolvedRoute::Direct { resolved } => {
                let Ok(upstream) = dial_direct(&host, port, resolved.as_deref(), deadline).await
                else {
                    let _ = send_http_error(
                        client,
                        502,
                        "Bad Gateway",
                        "DIRECT upstream connection failed",
                        guard,
                        deadline,
                    )
                    .await;
                    return SessionEnd::Failed;
                };
                if write_tracked(client, ESTABLISHED_REPLY, guard, true, deadline)
                    .await
                    .is_err()
                {
                    return SessionEnd::Failed;
                }
                match relay(client, upstream, &leftover, &[], deadline).await {
                    Ok((up, down)) => SessionEnd::Direct { up, down },
                    Err(()) => SessionEnd::Failed,
                }
            }
            ResolvedRoute::Named(node) => {
                let tunnel = match dial_named(&node, &host, port, trust, guard, deadline).await {
                    Ok(tunnel) => tunnel,
                    Err(error) => {
                        let _ = send_http_error(
                            client,
                            502,
                            "Bad Gateway",
                            "named upstream connection failed",
                            guard,
                            deadline,
                        )
                        .await;
                        return if error.unsupported() {
                            SessionEnd::Unsupported
                        } else {
                            SessionEnd::NamedFailed
                        };
                    }
                };
                if write_tracked(client, ESTABLISHED_REPLY, guard, true, deadline)
                    .await
                    .is_err()
                {
                    return SessionEnd::NamedFailed;
                }
                match relay(
                    client,
                    tunnel.stream,
                    &leftover,
                    &tunnel.prefetched,
                    deadline,
                )
                .await
                {
                    Ok((up, down)) => SessionEnd::Proxied { up, down },
                    Err(()) => SessionEnd::NamedFailed,
                }
            }
        }
    } else {
        if request.method != "GET" && request.method != "HEAD" {
            let _ = send_http_error(
                client,
                501,
                "Not Implemented",
                "only CONNECT and bodyless plain GET/HEAD are supported",
                guard,
                deadline,
            )
            .await;
            return SessionEnd::Unsupported;
        }
        if request.find("transfer-encoding").is_some()
            || request
                .find("content-length")
                .is_some_and(|value| value != "0")
        {
            let _ = send_http_error(
                client,
                501,
                "Not Implemented",
                "request bodies are not supported on plain HTTP forwarding",
                guard,
                deadline,
            )
            .await;
            return SessionEnd::Unsupported;
        }
        if !leftover.is_empty() {
            let _ = send_http_error(
                client,
                400,
                "Bad Request",
                "unexpected request bytes after header",
                guard,
                deadline,
            )
            .await;
            return SessionEnd::Failed;
        }
        let Ok((host, port, Some(mut path), replacement_host)) = target_from_http(&request) else {
            let _ = send_http_error(
                client,
                400,
                "Bad Request",
                "invalid plain HTTP proxy target",
                guard,
                deadline,
            )
            .await;
            return SessionEnd::Failed;
        };
        // RFC 9110 origin-form excludes a fragment. Legacy target_from_http
        // already strips it from absolute-form; strip it from origin-form too
        // so the upstream request line never carries client fragment bytes.
        if replacement_host.is_none() {
            if let Some(fragment) = path.find('#') {
                path.truncate(fragment);
            }
            if !path.starts_with('/') {
                let _ = send_http_error(
                    client,
                    400,
                    "Bad Request",
                    "invalid plain HTTP origin-form path",
                    guard,
                    deadline,
                )
                .await;
                return SessionEnd::Failed;
            }
        }
        let route = match resolve_http_route(
            config, selections, peer, &host, port, resolver, runtime, guard, deadline,
        )
        .await
        {
            Ok(route) => route,
            Err(RouteFailure::Unsupported) => {
                let _ = send_http_error(
                    client,
                    502,
                    "Bad Gateway",
                    "selected full-v2 target is not executable in this build",
                    guard,
                    deadline,
                )
                .await;
                return SessionEnd::Unsupported;
            }
            Err(RouteFailure::Failed) => {
                let _ = send_http_error(
                    client,
                    502,
                    "Bad Gateway",
                    "full-v2 route resolution failed",
                    guard,
                    deadline,
                )
                .await;
                return SessionEnd::Failed;
            }
        };
        if let ResolvedRoute::Reject { drop } = route {
            if !drop {
                let _ = send_http_error(
                    client,
                    403,
                    "Forbidden",
                    "blocked by REJECT rule",
                    guard,
                    deadline,
                )
                .await;
            }
            return SessionEnd::Rejected { drop };
        }
        let mut rewritten =
            format!("{} {} HTTP/{}\r\n", request.method, path, request.version).into_bytes();
        for (name, value) in &request.headers {
            let lower = name.to_ascii_lowercase();
            if request.is_hop_by_hop(&lower) {
                continue;
            }
            if replacement_host.is_some() && lower == "host" {
                continue;
            }
            rewritten.extend_from_slice(name.as_bytes());
            rewritten.extend_from_slice(b": ");
            rewritten.extend_from_slice(value.as_bytes());
            rewritten.extend_from_slice(b"\r\n");
        }
        if let Some(host_value) = replacement_host {
            rewritten.extend_from_slice(b"Host: ");
            rewritten.extend_from_slice(host_value.as_bytes());
            rewritten.extend_from_slice(b"\r\n");
        }
        rewritten.extend_from_slice(b"Connection: close\r\n\r\n");
        match route {
            ResolvedRoute::Direct { resolved } => {
                let Ok(mut upstream) =
                    dial_direct(&host, port, resolved.as_deref(), deadline).await
                else {
                    let _ = send_http_error(
                        client,
                        502,
                        "Bad Gateway",
                        "DIRECT upstream connection failed",
                        guard,
                        deadline,
                    )
                    .await;
                    return SessionEnd::Failed;
                };
                if write_all_timed(&mut upstream, &rewritten, deadline)
                    .await
                    .is_err()
                {
                    return SessionEnd::Failed;
                }
                // Plain HTTP writes exactly one request head. Half-close the
                // DIRECT upstream write side so EOF is observable to origin
                // servers while the response reads remain open.
                if upstream.shutdown().await.is_err() {
                    return SessionEnd::Failed;
                }
                match relay_http_response(&mut upstream, client, &[]).await {
                    Ok(down) => SessionEnd::Direct {
                        up: rewritten.len() as u64,
                        down,
                    },
                    Err(()) => SessionEnd::Failed,
                }
            }
            ResolvedRoute::Named(node) => {
                let mut tunnel = match dial_named(&node, &host, port, trust, guard, deadline).await
                {
                    Ok(tunnel) => tunnel,
                    Err(error) => {
                        let _ = send_http_error(
                            client,
                            502,
                            "Bad Gateway",
                            "named upstream connection failed",
                            guard,
                            deadline,
                        )
                        .await;
                        return if error.unsupported() {
                            SessionEnd::Unsupported
                        } else {
                            SessionEnd::NamedFailed
                        };
                    }
                };
                if write_all_timed(&mut tunnel.stream, &rewritten, deadline)
                    .await
                    .is_err()
                {
                    return SessionEnd::NamedFailed;
                }
                match relay_http_response(&mut tunnel.stream, client, &tunnel.prefetched).await {
                    Ok(down) => SessionEnd::Proxied {
                        up: rewritten.len() as u64,
                        down,
                    },
                    Err(()) => SessionEnd::NamedFailed,
                }
            }
            ResolvedRoute::Reject { .. } => unreachable!("rejected before request rewrite"),
        }
    }
}

/// Exposed to engine tests only: fixed no-I/O duration helper.
#[allow(dead_code)]
fn _timeout_type_check(duration: Duration) -> Duration {
    duration
}
