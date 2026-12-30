//! Real loopback mixed-inbound session execution for full-v2.
//!
//! Every request is decided from the immutable snapshot pinned at accept:
//! decide_context -> resolve_context_plan -> validated manual group selection.
//! Unsupported plan kinds or protocols terminate before any upstream dial and
//! never degrade to DIRECT. Secrets never appear in replies, errors or stats.
use super::connections::ConnectionBinding;
use super::context::{ensure_context_resolved, first_context_gap};
use super::health::HealthRuntime;
use super::stats::{SessionEnd, SessionGuard};
use super::upstream::{open_named, UpstreamError};
use super::LoadBalanceState;
use crate::{
    parse_authority, parse_http_request, read_http_head, socks_reply, target_from_http,
    DIAL_TIMEOUT, HANDSHAKE_TIMEOUT,
};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use yone_core::{
    Config, GroupInput, GroupKind, HttpMethod, InboundCredential, Network, ProfileAction,
    ProfileRoutePlan, ProxyNode, RouteContext, MAX_INBOUND_CREDENTIAL_BYTES, MAX_RESOLVED_IPS,
};
use yone_dns::DnsResolver;
use yone_transport::{box_stream, BoxStream, EgressPolicy, TrustAnchors};

const ESTABLISHED_REPLY: &[u8] =
    b"HTTP/1.1 200 Connection Established\r\nProxy-Agent: Yone\r\n\r\n";
/// Largest request body buffered for one explicitly framed plain HTTP POST, PUT,
/// PATCH or DELETE write. This is not a streaming upload API: bytes outside this bound
/// are rejected.
pub(crate) const MAX_PLAIN_BODY_BYTES: usize = 64 * 1024;

#[derive(Clone, Copy)]
struct PlainRejection {
    status: u16,
    reason: &'static str,
    detail: &'static str,
}

/// Validate the single bounded body framing shared by the four exact uppercase
/// write methods. Each keeps its own stable diagnostics; framing is otherwise
/// identical and does not interpret the opaque bytes.
fn plain_body_length(request: &crate::HttpRequest, method: &str) -> Result<usize, PlainRejection> {
    let Some((required, invalid, too_large)) = (match method {
        "POST" => Some((
            "plain HTTP POST requires exactly one Content-Length",
            "invalid Content-Length on plain HTTP POST",
            "plain HTTP POST body exceeds the 65536-byte limit",
        )),
        "PUT" => Some((
            "plain HTTP PUT requires exactly one Content-Length",
            "invalid Content-Length on plain HTTP PUT",
            "plain HTTP PUT body exceeds the 65536-byte limit",
        )),
        "PATCH" => Some((
            "plain HTTP PATCH requires exactly one Content-Length",
            "invalid Content-Length on plain HTTP PATCH",
            "plain HTTP PATCH body exceeds the 65536-byte limit",
        )),
        "DELETE" => Some((
            "plain HTTP DELETE requires exactly one Content-Length",
            "invalid Content-Length on plain HTTP DELETE",
            "plain HTTP DELETE body exceeds the 65536-byte limit",
        )),
        _ => None,
    }) else {
        unreachable!("plain_body_length is called only for supported write methods")
    };
    if request.find("transfer-encoding").is_some() {
        return Err(PlainRejection {
            status: 501,
            reason: "Not Implemented",
            detail: "transfer-encoding is not supported on plain HTTP forwarding",
        });
    }
    if request.find("expect").is_some() {
        return Err(PlainRejection {
            status: 417,
            reason: "Expectation Failed",
            detail: "Expect is not supported on plain HTTP forwarding",
        });
    }
    let Some(raw) = request.find("content-length") else {
        return Err(PlainRejection {
            status: 411,
            reason: "Length Required",
            detail: required,
        });
    };
    if raw.is_empty() || !raw.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(PlainRejection {
            status: 400,
            reason: "Bad Request",
            detail: invalid,
        });
    }
    raw.parse::<usize>()
        .ok()
        .filter(|length| *length <= MAX_PLAIN_BODY_BYTES)
        .ok_or(PlainRejection {
            status: 413,
            reason: "Payload Too Large",
            detail: too_large,
        })
}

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
    /// Local port of the accepted proxy listener, when the socket exposes it.
    local_port: Option<u16>,
    /// Local address of the accepted proxy listener, when the socket exposes it.
    local_ip: Option<IpAddr>,
    inbound: &'static str,
    /// Only an inbound-verified credential's username, never a raw header.
    username: Option<&'a str>,
    /// Present only for an explicitly recognized HTTP inbound method.
    http_method: Option<HttpMethod>,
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
    /// Explicit egress policy pinned to the accepted publication epoch.
    egress: &'a EgressPolicy,
    local_port: Option<u16>,
    local_ip: Option<IpAddr>,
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
        local_port,
        local_ip,
        inbound,
        username,
        http_method,
        host,
        port,
    } = query;
    let mut ctx = RouteContext::new(host, port)
        .with_network(Network::Tcp)
        .with_inbound(inbound)
        .with_source_ip(peer.ip())
        .with_source_port(peer.port());
    if let Some(local_port) = local_port {
        ctx = ctx.with_in_port(local_port);
    }
    if let Some(local_ip) = local_ip {
        ctx = ctx.with_in_ip(local_ip);
    }
    if let Some(username) = username {
        ctx = ctx.with_username(username);
    }
    if let Some(method) = http_method {
        ctx = ctx.with_http_method(method);
    }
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
    let mut input = match (
        decision.action == ProfileAction::NamedProxy,
        config.proxy_group(&decision.target),
    ) {
        (true, Some(group)) if group.kind().is_automatic() => runtime
            .health
            .map(|health| health.group_input(group.name()))
            .unwrap_or_default(),
        _ => GroupInput::new(),
    };
    input.selections = selections.clone();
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
    local_port: Option<u16>,
    local_ip: Option<IpAddr>,
    username: Option<&str>,
    http_method: Option<HttpMethod>,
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
            local_port,
            local_ip,
            inbound: "http",
            username,
            http_method,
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

/// Write all bytes while accounting each successful partial write as business
/// traffic on the live connection record. A partial write followed by an error
/// keeps the bytes that actually crossed the socket without counting failed
/// attempts or retrying into legacy success totals.
async fn write_counted<S: AsyncWrite + Unpin + ?Sized>(
    stream: &mut S,
    bytes: &[u8],
    binding: Option<&ConnectionBinding>,
    up: bool,
) -> Result<usize, ()> {
    let mut offset = 0usize;
    while offset < bytes.len() {
        let written = match stream.write(&bytes[offset..]).await {
            Ok(0) | Err(_) => return Err(()),
            Ok(written) => written,
        };
        offset = offset.saturating_add(written);
        if let Some(binding) = binding {
            if up {
                binding.add_business_up(written);
            } else {
                binding.add_business_down(written);
            }
        }
    }
    Ok(offset)
}

async fn write_counted_timed<S: AsyncWrite + Unpin + ?Sized>(
    stream: &mut S,
    bytes: &[u8],
    deadline: tokio::time::Instant,
    binding: Option<&ConnectionBinding>,
    up: bool,
) -> Result<usize, ()> {
    let mut offset = 0usize;
    while offset < bytes.len() {
        let written = match tokio::time::timeout_at(deadline, stream.write(&bytes[offset..])).await
        {
            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => return Err(()),
            Ok(Ok(written)) => written,
        };
        offset = offset.saturating_add(written);
        if let Some(binding) = binding {
            if up {
                binding.add_business_up(written);
            } else {
                binding.add_business_down(written);
            }
        }
    }
    Ok(offset)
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

async fn send_socks_auth_reply<S: AsyncWrite + Unpin + ?Sized>(
    stream: &mut S,
    status: u8,
    guard: &mut SessionGuard,
    deadline: tokio::time::Instant,
) -> Result<(), ()> {
    write_tracked(stream, &[1, status], guard, true, deadline).await
}

async fn socks_auth_read<S: AsyncRead + Unpin + ?Sized>(
    stream: &mut S,
    buffer: &mut [u8],
    guard: &mut SessionGuard,
    deadline: tokio::time::Instant,
) -> Result<(), ()> {
    timed_read_exact(stream, buffer, deadline).await?;
    guard.handshake_up(buffer.len());
    Ok(())
}

/// RFC 1929 username/password subnegotiation after offering method 0x02.
/// Both lengths are observed one byte at a time; an unaccepted pair receives
/// only status 0x01 and never reaches request parsing or upstream routing.
async fn authenticate_socks5<'a>(
    client: &mut TcpStream,
    credentials: &'a [InboundCredential],
    guard: &mut SessionGuard,
    deadline: tokio::time::Instant,
) -> Option<&'a InboundCredential> {
    let mut version = [0u8; 1];
    if socks_auth_read(client, &mut version, guard, deadline)
        .await
        .is_err()
    {
        return None;
    }
    if version[0] != 1 {
        let _ = send_socks_auth_reply(client, 1, guard, deadline).await;
        return None;
    }
    let mut username_len = [0u8; 1];
    if socks_auth_read(client, &mut username_len, guard, deadline)
        .await
        .is_err()
    {
        return None;
    }
    if username_len[0] == 0 {
        let _ = send_socks_auth_reply(client, 1, guard, deadline).await;
        return None;
    }
    let mut username = vec![0u8; usize::from(username_len[0])];
    if socks_auth_read(client, &mut username, guard, deadline)
        .await
        .is_err()
    {
        return None;
    }
    let mut password_len = [0u8; 1];
    if socks_auth_read(client, &mut password_len, guard, deadline)
        .await
        .is_err()
    {
        return None;
    }
    if password_len[0] == 0 {
        let _ = send_socks_auth_reply(client, 1, guard, deadline).await;
        return None;
    }
    let mut password = vec![0u8; usize::from(password_len[0])];
    if socks_auth_read(client, &mut password, guard, deadline)
        .await
        .is_err()
    {
        return None;
    }
    // The verified pair is returned only for this connection's routing context.
    let accepted = matching_credential(credentials, &username, &password);
    let status = if accepted.is_some() { 0 } else { 1 };
    if send_socks_auth_reply(client, status, guard, deadline)
        .await
        .is_err()
    {
        return None;
    }
    accepted
}

async fn send_http_error<S: AsyncWrite + Unpin + ?Sized>(
    stream: &mut S,
    status: u16,
    reason: &str,
    detail: &str,
    guard: &mut SessionGuard,
    deadline: tokio::time::Instant,
) -> bool {
    send_http_error_with_header(stream, status, reason, detail, "", guard, deadline).await
}

async fn send_http_error_with_header<S: AsyncWrite + Unpin + ?Sized>(
    stream: &mut S,
    status: u16,
    reason: &str,
    detail: &str,
    extra_header: &str,
    guard: &mut SessionGuard,
    deadline: tokio::time::Instant,
) -> bool {
    let body = format!("Yone: {detail}\n");
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\n{extra_header}Content-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    write_tracked(stream, head.as_bytes(), guard, true, deadline)
        .await
        .is_ok()
        && write_tracked(stream, body.as_bytes(), guard, true, deadline)
            .await
            .is_ok()
}

fn inbound_credentials(config: &Config) -> &[InboundCredential] {
    config
        .profile()
        .map_or(&[], yone_core::FullProfile::authentication)
}

/// Non-short-circuiting equality over the longer of two bounded byte strings.
/// Padding avoids revealing the configured component's length through an early
/// mismatch return. This is not a claim of formally verified side-channel
/// freedom for every compiler, CPU or network timing environment.
fn constant_time_bytes_equal(left: &[u8], right: &[u8]) -> bool {
    let rounds = left.len().max(right.len());
    let mut difference = left.len() ^ right.len();
    for index in 0..rounds {
        let a = left.get(index).copied().unwrap_or(0);
        let b = right.get(index).copied().unwrap_or(0);
        difference |= usize::from(a ^ b);
    }
    difference == 0
}

fn matching_credential<'a>(
    credentials: &'a [InboundCredential],
    username: &[u8],
    password: &[u8],
) -> Option<&'a InboundCredential> {
    let mut matched = None;
    for credential in credentials {
        let configured_username = credential.username().expose_secret().as_bytes();
        let configured_password = credential.password().expose_secret().as_bytes();
        // Bitwise, not short-circuiting: every configured pair is checked even
        // when the first component of one pair differs from the offered value.
        let pair_matches = constant_time_bytes_equal(username, configured_username)
            & constant_time_bytes_equal(password, configured_password);
        if pair_matches {
            matched = Some(credential);
        }
    }
    matched
}

#[cfg(test)]
fn credentials_match(credentials: &[InboundCredential], username: &[u8], password: &[u8]) -> bool {
    matching_credential(credentials, username, password).is_some()
}

/// Validate an HTTP Proxy-Authorization field against the snapshot's explicit
/// RFC 7617 Basic credentials. Only canonical padded standard Base64 is
/// accepted; malformed, duplicated or missing fields fail closed. Open mode
/// returns `Ok(None)`; a configured listener returns the verified pair only
/// on success. The caller must still remove proxy-authorization before
/// forwarding a plain HTTP request upstream.
fn http_proxy_identity<'a>(
    request: &crate::HttpRequest,
    credentials: &'a [InboundCredential],
) -> Result<Option<&'a InboundCredential>, ()> {
    if credentials.is_empty() {
        return Ok(None);
    }
    let mut fields = request
        .headers
        .iter()
        .filter(|(name, _)| name == "proxy-authorization");
    let Some((_, value)) = fields.next() else {
        return Err(());
    };
    if fields.next().is_some() {
        return Err(());
    }
    let Some((scheme, encoded)) = value.split_once(' ') else {
        return Err(());
    };
    if !scheme.eq_ignore_ascii_case("basic") {
        return Err(());
    }
    let encoded = encoded.trim_start_matches(' ');
    let max_token_bytes = (MAX_INBOUND_CREDENTIAL_BYTES * 2 + 1).div_ceil(3) * 4;
    if encoded.is_empty() || encoded.len() > max_token_bytes {
        return Err(());
    }
    let decoded = BASE64.decode(encoded.as_bytes()).map_err(|_| ())?;
    // Reject alternate spellings: non-zero pad bits, missing padding, stray
    // whitespace and anything else that is not the single canonical encoding.
    if BASE64.encode(&decoded) != encoded {
        return Err(());
    }
    let Some(separator) = decoded.iter().position(|byte| *byte == b':') else {
        return Err(());
    };
    let (username, password) = decoded.split_at(separator);
    let password = &password[1..];
    if username.is_empty() || password.is_empty() {
        return Err(());
    }
    matching_credential(credentials, username, password)
        .map(Some)
        .ok_or(())
}

#[cfg(test)]
fn http_proxy_authorized(request: &crate::HttpRequest, credentials: &[InboundCredential]) -> bool {
    http_proxy_identity(request, credentials).is_ok()
}

async fn connect_direct_addr(
    policy: &EgressPolicy,
    target: SocketAddr,
    deadline: tokio::time::Instant,
) -> Result<BoxStream, ()> {
    #[cfg(feature = "controlled-egress")]
    if let Some(context) = policy.controlled_context() {
        return match tokio::time::timeout_at(
            deadline,
            yone_transport::controlled_egress::connect_tcp_addr_with_context(
                context,
                target,
                yone_transport::controlled_egress::EgressPurpose::DirectTcp,
            ),
        )
        .await
        {
            Ok(Ok(stream)) => Ok(box_stream(stream)),
            _ => Err(()),
        };
    }
    let _ = policy;
    match tokio::time::timeout_at(deadline, TcpStream::connect(target)).await {
        Ok(Ok(stream)) => Ok(box_stream(stream)),
        _ => Err(()),
    }
}

async fn connect_direct_host(
    policy: &EgressPolicy,
    host: &str,
    port: u16,
    deadline: tokio::time::Instant,
) -> Result<BoxStream, ()> {
    #[cfg(feature = "controlled-egress")]
    if let Some(context) = policy.controlled_context() {
        return match tokio::time::timeout_at(
            deadline,
            yone_transport::controlled_egress::connect_tcp_host_with_context(
                context,
                host,
                port,
                yone_transport::controlled_egress::EgressPurpose::DirectTcp,
            ),
        )
        .await
        {
            Ok(Ok(stream)) => Ok(box_stream(stream)),
            _ => Err(()),
        };
    }
    let _ = policy;
    match tokio::time::timeout_at(deadline, TcpStream::connect((host, port))).await {
        Ok(Ok(stream)) => Ok(box_stream(stream)),
        _ => Err(()),
    }
}

async fn dial_direct(
    host: &str,
    port: u16,
    resolved: Option<&[SocketAddr]>,
    policy: &EgressPolicy,
    deadline: tokio::time::Instant,
) -> Result<BoxStream, ()> {
    let dial_deadline = deadline.min(tokio::time::Instant::now() + DIAL_TIMEOUT);
    if let Some(addresses) = resolved {
        // Runtime DNS supplied these numeric destinations. Try only those
        // addresses (with the client's requested port) within one total dial
        // budget; no hostname lookup or fallback connection on failure.
        for address in addresses {
            let remaining = dial_deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                break;
            }
            let target = SocketAddr::new(address.ip(), port);
            if let Ok(stream) = connect_direct_addr(policy, target, dial_deadline).await {
                return Ok(stream);
            }
        }
        return Err(());
    }
    connect_direct_host(policy, host, port, dial_deadline).await
}

async fn dial_named(
    node: &ProxyNode,
    host: &str,
    port: u16,
    trust: &TrustAnchors,
    policy: &EgressPolicy,
    guard: &mut SessionGuard,
    deadline: tokio::time::Instant,
) -> Result<super::upstream::NamedTunnel, UpstreamError> {
    guard.set_stage("dialing");
    let dial_deadline = deadline.min(tokio::time::Instant::now() + DIAL_TIMEOUT);
    match tokio::time::timeout_at(
        dial_deadline,
        open_named(node, host, port, trust, guard, policy),
    )
    .await
    {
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
    binding: Option<ConnectionBinding>,
) -> Result<(u64, u64), ()> {
    let mut up = 0u64;
    let mut down = 0u64;
    let (mut cr, mut cw) = client.split();
    let (mut ur, mut uw) = tokio::io::split(upstream);
    if !client_prefetched.is_empty() {
        up = write_counted_timed(&mut uw, client_prefetched, deadline, binding.as_ref(), true)
            .await? as u64;
    }
    if !upstream_prefetched.is_empty() {
        down = write_counted_timed(
            &mut cw,
            upstream_prefetched,
            deadline,
            binding.as_ref(),
            false,
        )
        .await? as u64;
    }
    let binding_down = binding.clone();
    let binding_up = binding;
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
            let written =
                write_counted(&mut cw, &buffer[..n], binding_down.as_ref(), false).await?;
            total = total.saturating_add(written as u64);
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
            let written = write_counted(&mut uw, &buffer[..n], binding_up.as_ref(), true).await?;
            total = total.saturating_add(written as u64);
        }
    };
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
    binding: Option<ConnectionBinding>,
) -> Result<u64, ()> {
    let mut down = 0u64;
    if !prefetched.is_empty() {
        down = down.saturating_add(
            write_counted(client, prefetched, binding.as_ref(), false).await? as u64,
        );
    }
    let mut buffer = [0u8; 16 * 1024];
    loop {
        let n = upstream.read(&mut buffer).await.map_err(|_| ())?;
        if n == 0 {
            break;
        }
        down = down.saturating_add(
            write_counted(client, &buffer[..n], binding.as_ref(), false).await? as u64,
        );
    }
    client.flush().await.map_err(|_| ())?;
    client.shutdown().await.map_err(|_| ())?;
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
    trust: TrustAnchors,
    resolver: Option<Arc<DnsResolver>>,
    egress: EgressPolicy,
    guard: &mut SessionGuard,
) {
    let runtime = RuntimePlan {
        health: health.as_deref(),
        load_balance: load_balance.as_deref(),
    };
    let deadline = tokio::time::Instant::now() + HANDSHAKE_TIMEOUT;
    let local_addr = client.local_addr().ok();
    let local_port = local_addr.map(|address| address.port());
    let local_ip = local_addr.map(|address| address.ip());
    guard.set_stage("handshake");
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
        egress: &egress,
        local_port,
        local_ip,
        deadline,
    };
    let end = if first[0] == 0x05 {
        handle_socks5(&mut client, peer, route, guard).await
    } else {
        handle_http(&mut client, peer, first[0], route, guard).await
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
        egress,
        local_port,
        local_ip,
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
    let credentials = inbound_credentials(config);
    let authenticated = if credentials.is_empty() {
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
        None
    } else {
        // Configured authentication always selects username/password even if
        // the client also offers no-auth; never downgrade the chosen method.
        if !methods.contains(&2u8) {
            let _ = write_tracked(client, &[5, 0xff], guard, true, deadline).await;
            return SessionEnd::Unsupported;
        }
        if write_tracked(client, &[5, 2], guard, true, deadline)
            .await
            .is_err()
        {
            return SessionEnd::Failed;
        }
        match authenticate_socks5(client, credentials, guard, deadline).await {
            Some(credential) => Some(credential),
            None => return SessionEnd::Failed,
        }
    };
    // Open mode has no username fact; only RFC 1929 success supplies one.
    let username = authenticated.map(|credential| credential.username().expose_secret());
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
            local_port,
            local_ip,
            inbound: "socks5",
            username,
            // SOCKS5 CONNECT carries no HTTP request method fact.
            http_method: None,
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
            guard.set_stage("dialing");
            let Ok(upstream) =
                dial_direct(&host, port, resolved.as_deref(), egress, deadline).await
            else {
                let _ = send_socks(client, 5, guard, deadline).await;
                return SessionEnd::Failed;
            };
            if !send_socks(client, 0, guard, deadline).await {
                return SessionEnd::Failed;
            }
            guard.set_stage("relaying");
            match relay(client, upstream, &[], &[], deadline, guard.meter()).await {
                Ok((up, down)) => SessionEnd::Direct { up, down },
                Err(()) => SessionEnd::Failed,
            }
        }
        ResolvedRoute::Named(node) => {
            let tunnel = match dial_named(&node, &host, port, trust, egress, guard, deadline).await
            {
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
            guard.set_stage("relaying");
            match relay(
                client,
                tunnel.stream,
                &[],
                &tunnel.prefetched,
                deadline,
                guard.meter(),
            )
            .await
            {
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
        egress,
        local_port,
        local_ip,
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
    let Ok(identity) = http_proxy_identity(&request, inbound_credentials(config)) else {
        let _ = send_http_error_with_header(
            client,
            407,
            "Proxy Authentication Required",
            "proxy authentication required",
            "Proxy-Authenticate: Basic realm=\"Yone\"\r\n",
            guard,
            deadline,
        )
        .await;
        return SessionEnd::Failed;
    };
    // The request is authenticated for every method below; open mode yields no
    // username fact and therefore IN-USER remains unavailable in that mode.
    let username = identity.map(|credential| credential.username().expose_secret());
    let http_method = HttpMethod::parse(&request.method);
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
            config,
            selections,
            peer,
            local_port,
            local_ip,
            username,
            http_method,
            &host,
            port,
            resolver,
            runtime,
            guard,
            deadline,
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
                guard.set_stage("dialing");
                let Ok(upstream) =
                    dial_direct(&host, port, resolved.as_deref(), egress, deadline).await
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
                guard.set_stage("relaying");
                match relay(client, upstream, &leftover, &[], deadline, guard.meter()).await {
                    Ok((up, down)) => SessionEnd::Direct { up, down },
                    Err(()) => SessionEnd::Failed,
                }
            }
            ResolvedRoute::Named(node) => {
                let tunnel =
                    match dial_named(&node, &host, port, trust, egress, guard, deadline).await {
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
                guard.set_stage("relaying");
                match relay(
                    client,
                    tunnel.stream,
                    &leftover,
                    &tunnel.prefetched,
                    deadline,
                    guard.meter(),
                )
                .await
                {
                    Ok((up, down)) => SessionEnd::Proxied { up, down },
                    Err(()) => SessionEnd::NamedFailed,
                }
            }
        }
    } else {
        // POST, PUT, PATCH and DELETE share the single bounded opaque-body path.
        // GET, HEAD and OPTIONS retain stricter bodyless checks; OPTIONS is not
        // asked to describe the origin's capabilities or alter its response.
        // Every other method stays outside this forwarding API without routing.
        let body_length = if matches!(request.method.as_str(), "POST" | "PUT" | "PATCH" | "DELETE")
        {
            match plain_body_length(&request, &request.method) {
                Ok(length) => Some(length),
                Err(error) => {
                    let _ = send_http_error(
                        client,
                        error.status,
                        error.reason,
                        error.detail,
                        guard,
                        deadline,
                    )
                    .await;
                    return if error.status == 501 {
                        SessionEnd::Unsupported
                    } else {
                        SessionEnd::Failed
                    };
                }
            }
        } else if matches!(request.method.as_str(), "GET" | "HEAD" | "OPTIONS") {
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
            None
        } else {
            let _ = send_http_error(
                client,
                501,
                "Not Implemented",
                "only CONNECT, plain GET/HEAD/OPTIONS and bounded POST/PUT/PATCH/DELETE are supported",
                guard,
                deadline,
            )
            .await;
            return SessionEnd::Unsupported;
        };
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
        let mut request_body = Vec::new();
        if let Some(length) = body_length {
            if leftover.len() > length {
                let _ = send_http_error(
                    client,
                    400,
                    "Bad Request",
                    "unexpected request bytes after body",
                    guard,
                    deadline,
                )
                .await;
                return SessionEnd::Failed;
            }
            // Reserve only the already validated bound, then reuse the bytes
            // read with the head. No framing byte is interpreted as a body byte.
            request_body.reserve(length);
            request_body.extend_from_slice(&leftover);
            let received = request_body.len();
            if received < length {
                request_body.resize(length, 0);
                if timed_read_exact(client, &mut request_body[received..], deadline)
                    .await
                    .is_err()
                {
                    let _ = send_http_error(
                        client,
                        400,
                        "Bad Request",
                        "incomplete HTTP request body",
                        guard,
                        deadline,
                    )
                    .await;
                    return SessionEnd::Failed;
                }
            }
        }
        let route = match resolve_http_route(
            config,
            selections,
            peer,
            local_port,
            local_ip,
            username,
            http_method,
            &host,
            port,
            resolver,
            runtime,
            guard,
            deadline,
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
            if body_length.is_some() && lower == "content-length" {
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
        if let Some(length) = body_length {
            // Forward canonical proxy framing, independent of harmless leading
            // zeroes or spacing in the single validated inbound header.
            rewritten.extend_from_slice(format!("Content-Length: {length}\r\n").as_bytes());
        }
        rewritten.extend_from_slice(b"Connection: close\r\n\r\n");
        let mut forward = rewritten;
        forward.extend_from_slice(&request_body);
        match route {
            ResolvedRoute::Direct { resolved } => {
                guard.set_stage("dialing");
                let Ok(mut upstream) =
                    dial_direct(&host, port, resolved.as_deref(), egress, deadline).await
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
                if write_counted_timed(
                    &mut upstream,
                    &forward,
                    deadline,
                    guard.meter().as_ref(),
                    true,
                )
                .await
                .is_err()
                {
                    return SessionEnd::Failed;
                }
                // Plain HTTP writes exactly one rewritten request (head plus
                // any fully buffered bounded write body). Half-close the DIRECT write
                // side so EOF is observable while response reads remain open.
                if upstream.shutdown().await.is_err() {
                    return SessionEnd::Failed;
                }
                guard.set_stage("relaying");
                match relay_http_response(&mut upstream, client, &[], guard.meter()).await {
                    Ok(down) => SessionEnd::Direct {
                        up: forward.len() as u64,
                        down,
                    },
                    Err(()) => SessionEnd::Failed,
                }
            }
            ResolvedRoute::Named(node) => {
                let mut tunnel =
                    match dial_named(&node, &host, port, trust, egress, guard, deadline).await {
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
                if write_counted_timed(
                    &mut tunnel.stream,
                    &forward,
                    deadline,
                    guard.meter().as_ref(),
                    true,
                )
                .await
                .is_err()
                {
                    return SessionEnd::NamedFailed;
                }
                guard.set_stage("relaying");
                match relay_http_response(
                    &mut tunnel.stream,
                    client,
                    &tunnel.prefetched,
                    guard.meter(),
                )
                .await
                {
                    Ok(down) => SessionEnd::Proxied {
                        up: forward.len() as u64,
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

#[cfg(test)]
mod inbound_auth_tests {
    use super::*;
    use yone_core::parse_config;

    fn configured(auth: &str) -> Config {
        let source =
            format!("yone-profile: full-v2\nmode: rule\n{auth}\nrules:\n  - MATCH,DIRECT\n");
        parse_config(&source).expect("valid authentication fixture")
    }

    fn request_with_headers(headers: &str) -> crate::HttpRequest {
        let raw = format!("GET http://127.0.0.1:1/ HTTP/1.1\r\nHost: origin\r\n{headers}\r\n");
        crate::parse_http_request(raw.as_bytes()).expect("valid HTTP fixture")
    }

    fn basic(username: &str, password: &str) -> String {
        format!(
            "Basic {}",
            BASE64.encode(format!("{username}:{password}").as_bytes())
        )
    }

    fn header_value(request: &str, value: &str) -> crate::HttpRequest {
        request_with_headers(&format!("{request}: {value}\r\n"))
    }

    #[test]
    fn missing_or_null_configuration_accepts_credential_free_requests() {
        for config in [configured(""), configured("authentication: null")] {
            let credentials = inbound_credentials(&config);
            assert!(credentials.is_empty());
            assert!(http_proxy_authorized(
                &request_with_headers(""),
                credentials
            ));
            assert!(http_proxy_authorized(
                &request_with_headers("Proxy-Authorization: arbitrary\r\n"),
                credentials
            ));
        }
    }

    #[test]
    fn canonical_basic_auth_matches_exact_users_and_opaque_passwords() {
        let config =
            configured("authentication:\n  - 'alice:s3cret'\n  - 'bob:pa:ss:word'\n  - 'dave:pw'");
        let credentials = inbound_credentials(&config);
        for (username, password) in [("alice", "s3cret"), ("bob", "pa:ss:word"), ("dave", "pw")] {
            let request = header_value("Proxy-Authorization", &basic(username, password));
            assert!(http_proxy_authorized(&request, credentials));
        }
        let token = BASE64.encode("alice:s3cret");
        for value in [
            format!("basic {token}"),
            format!("BASIC   {token}"),
            format!("bAsIc {token}"),
        ] {
            assert!(http_proxy_authorized(
                &header_value("Proxy-Authorization", &value),
                credentials
            ));
        }
        for (username, password) in [
            ("alice", "s3cret "),
            ("alice", "s3cret:"),
            ("alice", "S3cret"),
            ("Alice", "s3cret"),
            ("alice", "pa:ss:word"),
            ("bob", "s3cret"),
            ("bob", "pa:ss"),
            ("mallory", "s3cret"),
            ("", "s3cret"),
            ("alice", ""),
            ("alice:s3cret", "x"),
        ] {
            let request = header_value("Proxy-Authorization", &basic(username, password));
            assert!(
                !http_proxy_authorized(&request, credentials),
                "unexpected match for {username:?}"
            );
        }
    }

    #[test]
    fn malformed_oversized_and_duplicate_http_authorization_fail_closed() {
        let config = configured("authentication:\n  - 'alice:s3cret'\n  - 'dave:pw'");
        let credentials = inbound_credentials(&config);
        let valid = basic("alice", "s3cret");
        let token = BASE64.encode("alice:s3cret");
        let canonical_padded = BASE64.encode("dave:pw");
        assert!(canonical_padded.ends_with("=="));
        let mut altered = canonical_padded.clone().into_bytes();
        let position = altered.len() - 3;
        let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let index = alphabet
            .iter()
            .position(|byte| *byte == altered[position])
            .expect("alphabet symbol");
        assert!(index % 4 == 0, "last symbol has unused low bits");
        altered[position] = alphabet[index + 1];
        let noncanonical = String::from_utf8(altered).unwrap();
        assert_ne!(noncanonical, canonical_padded);
        assert!(
            !http_proxy_authorized(
                &header_value("Proxy-Authorization", &format!("Basic {noncanonical}")),
                credentials
            ),
            "non-zero pad bits must not be an alternate spelling"
        );

        let oversized = format!("Basic {}", "A".repeat(685));
        let long_but_valid_base64 = format!("Basic {}", BASE64.encode([b'a'; 516]));
        assert!(long_but_valid_base64.len() > oversized.len());
        for value in [
            String::new(),
            valid.clone() + "=",
            format!("Basic {token}="),
            format!("Basic {token} trailing"),
            "Basic".to_owned(),
            "Basic ".to_owned(),
            "Bearer ".to_owned() + &token,
            format!("Basic\t{token}"),
            "Basic !!!!".to_owned(),
            format!("Basic {}", token.replacen('Y', " ", 1)),
            format!("Basic {}", token.to_ascii_lowercase()),
            oversized,
            long_but_valid_base64,
        ] {
            let request = header_value("Proxy-Authorization", &value);
            assert!(
                !http_proxy_authorized(&request, credentials),
                "malformed value accepted: {value:?}"
            );
        }
        let duplicates =
            format!("Proxy-Authorization: {valid}\r\nProxy-Authorization: Bearer x\r\n");
        assert!(!http_proxy_authorized(
            &request_with_headers(&duplicates),
            credentials
        ));
        let repeated_valid =
            format!("Proxy-Authorization: {valid}\r\nProxy-Authorization: {valid}\r\n");
        assert!(!http_proxy_authorized(
            &request_with_headers(&repeated_valid),
            credentials
        ));
        let plausible_name = format!("Proxy-Authorization-Backup: {valid}\r\n");
        assert!(!http_proxy_authorized(
            &request_with_headers(&plausible_name),
            credentials
        ));
    }

    #[test]
    fn maximum_length_credentials_fit_the_exact_basic_token_bound() {
        let username = "u".repeat(MAX_INBOUND_CREDENTIAL_BYTES);
        let password = "p".repeat(MAX_INBOUND_CREDENTIAL_BYTES);
        let config = configured(&format!("authentication:\n  - '{username}:{password}'"));
        let credentials = inbound_credentials(&config);
        let token = BASE64.encode(format!("{username}:{password}"));
        assert_eq!(token.len(), 684);
        assert!(http_proxy_authorized(
            &header_value("Proxy-Authorization", &format!("Basic {token}")),
            credentials
        ));
        let extended = format!("Basic {token}A");
        assert!(!http_proxy_authorized(
            &header_value("Proxy-Authorization", &extended),
            credentials
        ));
    }

    #[test]
    fn verified_http_basic_identity_is_only_returned_for_a_matching_pair() {
        let open = configured("");
        assert!(matches!(
            http_proxy_identity(&request_with_headers(""), inbound_credentials(&open)),
            Ok(None)
        ));
        let config = configured("authentication:\n  - 'alice:s3cret'\n  - 'bob:pa:ss:word'");
        let credentials = inbound_credentials(&config);
        assert!(matches!(
            http_proxy_identity(&request_with_headers(""), credentials),
            Err(())
        ));
        for (username, password) in [("alice", "s3cret"), ("bob", "pa:ss:word")] {
            let request = header_value("Proxy-Authorization", &basic(username, password));
            let verified = http_proxy_identity(&request, credentials)
                .expect("canonical credentials")
                .expect("verified configured pair");
            assert_eq!(verified.username().expose_secret(), username);
            assert_eq!(verified.password().expose_secret(), password);
        }
        for (username, password) in [
            ("alice", "pa:ss:word"),
            ("bob", "s3cret"),
            ("mallory", "pw"),
        ] {
            let request = header_value("Proxy-Authorization", &basic(username, password));
            assert!(matches!(
                http_proxy_identity(&request, credentials),
                Err(())
            ));
        }
    }

    #[test]
    fn constant_time_byte_comparison_checks_full_lengths_and_contents() {
        assert!(constant_time_bytes_equal(b"", b""));
        assert!(constant_time_bytes_equal(b"abc:def", b"abc:def"));
        assert!(!constant_time_bytes_equal(b"abc", b"abcd"));
        assert!(!constant_time_bytes_equal(b"abc", b"abd"));
        assert!(!constant_time_bytes_equal(b"", b"\0"));
        assert!(!credentials_match(
            inbound_credentials(&configured("")),
            b"",
            b""
        ));
    }
}
