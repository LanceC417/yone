//! Real loopback mixed-inbound session execution for full-v2.
//!
//! Every request is decided from the immutable snapshot pinned at accept:
//! decide_context -> resolve_context_plan -> validated manual group selection.
//! Unsupported plan kinds or protocols terminate before any upstream dial and
//! never degrade to DIRECT. Secrets never appear in replies, errors or stats.
use super::context::ensure_context_resolved;
use super::stats::{FullStats, SessionEnd, SessionGuard};
use super::upstream::{open_named, UpstreamError};
use crate::{
    parse_authority, parse_http_request, read_http_head, socks_reply, target_from_http,
    DIAL_TIMEOUT, HANDSHAKE_TIMEOUT,
};
use std::collections::BTreeMap;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use yone_core::{
    Config, GroupInput, GroupKind, Network, ProfileAction, ProfileRoutePlan, ProxyNode,
    RouteContext,
};
use yone_transport::TrustAnchors;

const ESTABLISHED_REPLY: &[u8] =
    b"HTTP/1.1 200 Connection Established\r\nProxy-Agent: Yone\r\n\r\n";

enum ResolvedRoute {
    Direct,
    Reject { drop: bool },
    Named(Box<ProxyNode>),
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

/// Resolve policy and group planning for one TCP connection. This function
/// performs no I/O. Runtime-only unsupported group/transport forms produce an
/// explicit failure, never DIRECT fallback.
fn resolve_route(
    config: &Config,
    selections: &BTreeMap<String, String>,
    peer: SocketAddr,
    inbound: &'static str,
    host: &str,
    port: u16,
    guard: &mut SessionGuard,
) -> Result<ResolvedRoute, RouteFailure> {
    let ctx = RouteContext::new(host, port)
        .with_network(Network::Tcp)
        .with_inbound(inbound)
        .with_source_ip(peer.ip())
        .with_source_port(peer.port());
    let decision = config
        .decide_context(&ctx)
        .map_err(|e| map_route_error(&e.code))?;
    ensure_context_resolved(config, &ctx, &decision.host).map_err(|e| map_route_error(&e.code))?;
    if decision.action == ProfileAction::Pass {
        return Err(RouteFailure::Unsupported);
    }
    if decision.action == ProfileAction::NamedProxy {
        if let Some(group) = config.proxy_group(&decision.target) {
            guard.set_group(group.name());
            if group.kind() != GroupKind::Select {
                return Err(RouteFailure::Unsupported);
            }
        } else if let Some(node) = config.proxy_node(&decision.target) {
            // Attribute even an early core planner rejection (for example an
            // outbound type disabled by the compiled core) to the selected
            // node. This is observability only and performs no dial.
            guard.set_node(node.name(), node.kind());
        }
    }
    let input = GroupInput {
        node_health: BTreeMap::new(),
        selections: selections.clone(),
    };
    let plan = config
        .resolve_context_plan(&ctx, &decision, &input)
        .map_err(|e| map_route_error(&e.code))?;
    match plan {
        ProfileRoutePlan::Direct => Ok(ResolvedRoute::Direct),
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
            // Automatic health probes and multi-hop relay chains are not
            // implemented by this runtime. Their core plans are intentionally
            // rejected instead of silently selecting a member.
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

fn resolve_http_route(
    config: &Config,
    selections: &BTreeMap<String, String>,
    peer: SocketAddr,
    host: &str,
    port: u16,
    guard: &mut SessionGuard,
) -> Result<ResolvedRoute, RouteFailure> {
    resolve_route(config, selections, peer, "http", host, port, guard)
}

async fn timed_read_exact<S: AsyncRead + Unpin + ?Sized>(
    stream: &mut S,
    buffer: &mut [u8],
) -> Result<(), ()> {
    match tokio::time::timeout(HANDSHAKE_TIMEOUT, stream.read_exact(buffer)).await {
        Ok(Ok(_)) => Ok(()),
        _ => Err(()),
    }
}

async fn write_all_timed<S: AsyncWrite + Unpin + ?Sized>(
    stream: &mut S,
    bytes: &[u8],
) -> Result<(), ()> {
    tokio::time::timeout(HANDSHAKE_TIMEOUT, stream.write_all(bytes))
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
) -> Result<(), ()> {
    let mut offset = 0usize;
    while offset < bytes.len() {
        let written =
            match tokio::time::timeout(HANDSHAKE_TIMEOUT, stream.write(&bytes[offset..])).await {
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
) -> bool {
    let reply = socks_reply(code);
    write_tracked(stream, &reply, guard, true).await.is_ok()
}

async fn send_http_error<S: AsyncWrite + Unpin + ?Sized>(
    stream: &mut S,
    status: u16,
    reason: &str,
    detail: &str,
    guard: &mut SessionGuard,
) -> bool {
    let body = format!("Yone: {detail}\n");
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    write_tracked(stream, head.as_bytes(), guard, true)
        .await
        .is_ok()
        && write_tracked(stream, body.as_bytes(), guard, true)
            .await
            .is_ok()
}

async fn dial_direct(host: &str, port: u16) -> Result<TcpStream, ()> {
    match tokio::time::timeout(DIAL_TIMEOUT, TcpStream::connect((host, port))).await {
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
) -> Result<super::upstream::NamedTunnel, UpstreamError> {
    match tokio::time::timeout(DIAL_TIMEOUT, open_named(node, host, port, trust, guard)).await {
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
) -> Result<(u64, u64), ()> {
    let mut up = 0u64;
    let mut down = 0u64;
    let (mut cr, mut cw) = client.split();
    let (mut ur, mut uw) = tokio::io::split(upstream);
    if !client_prefetched.is_empty() {
        write_all_timed(&mut uw, client_prefetched).await?;
        up = up.saturating_add(client_prefetched.len() as u64);
    }
    if !upstream_prefetched.is_empty() {
        write_all_timed(&mut cw, upstream_prefetched).await?;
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

pub(crate) async fn handle_session(
    mut client: TcpStream,
    peer: SocketAddr,
    config: Arc<Config>,
    selections: BTreeMap<String, String>,
    stats: Arc<FullStats>,
    trust: TrustAnchors,
) {
    let mut guard = SessionGuard::new(stats);
    let mut first = [0u8; 1];
    if timed_read_exact(&mut client, &mut first).await.is_err() {
        guard.finish(SessionEnd::Failed);
        return;
    }
    guard.handshake_up(1);
    let end = if first[0] == 0x05 {
        handle_socks5(&mut client, peer, &config, &selections, &trust, &mut guard).await
    } else {
        handle_http(
            &mut client,
            peer,
            first[0],
            &config,
            &selections,
            &trust,
            &mut guard,
        )
        .await
    };
    guard.finish(end);
}

async fn handle_socks5(
    client: &mut TcpStream,
    peer: SocketAddr,
    config: &Config,
    selections: &BTreeMap<String, String>,
    trust: &TrustAnchors,
    guard: &mut SessionGuard,
) -> SessionEnd {
    let mut count = [0u8; 1];
    if timed_read_exact(client, &mut count).await.is_err() {
        return SessionEnd::Failed;
    }
    guard.handshake_up(1);
    let mut methods = vec![0u8; count[0] as usize];
    if !methods.is_empty() {
        if timed_read_exact(client, &mut methods).await.is_err() {
            return SessionEnd::Failed;
        }
        guard.handshake_up(methods.len());
    }
    if !methods.contains(&0u8) {
        let _ = write_tracked(client, &[5, 0xff], guard, true).await;
        return SessionEnd::Unsupported;
    }
    if write_tracked(client, &[5, 0], guard, true).await.is_err() {
        return SessionEnd::Failed;
    }
    let mut request = [0u8; 4];
    if timed_read_exact(client, &mut request).await.is_err() {
        return SessionEnd::Failed;
    }
    guard.handshake_up(4);
    if request[0] != 5 {
        let _ = send_socks(client, 1, guard).await;
        return SessionEnd::Failed;
    }
    if request[2] != 0 {
        let _ = send_socks(client, 1, guard).await;
        return SessionEnd::Failed;
    }
    if request[1] != 1 {
        let _ = send_socks(client, 7, guard).await;
        return SessionEnd::Unsupported;
    }
    let host = match request[3] {
        1 => {
            let mut raw = [0u8; 4];
            if timed_read_exact(client, &mut raw).await.is_err() {
                return SessionEnd::Failed;
            }
            guard.handshake_up(4);
            Ipv4Addr::from(raw).to_string()
        }
        4 => {
            let mut raw = [0u8; 16];
            if timed_read_exact(client, &mut raw).await.is_err() {
                return SessionEnd::Failed;
            }
            guard.handshake_up(16);
            Ipv6Addr::from(raw).to_string()
        }
        3 => {
            let mut length = [0u8; 1];
            if timed_read_exact(client, &mut length).await.is_err() {
                return SessionEnd::Failed;
            }
            guard.handshake_up(1);
            if length[0] == 0 {
                let _ = send_socks(client, 1, guard).await;
                return SessionEnd::Failed;
            }
            let mut raw = vec![0u8; length[0] as usize];
            if timed_read_exact(client, &mut raw).await.is_err() {
                return SessionEnd::Failed;
            }
            guard.handshake_up(raw.len());
            let Ok(host) = std::str::from_utf8(&raw) else {
                let _ = send_socks(client, 1, guard).await;
                return SessionEnd::Failed;
            };
            if host
                .bytes()
                .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
            {
                let _ = send_socks(client, 1, guard).await;
                return SessionEnd::Failed;
            }
            host.to_owned()
        }
        _ => {
            let _ = send_socks(client, 8, guard).await;
            return SessionEnd::Unsupported;
        }
    };
    let mut port_raw = [0u8; 2];
    if timed_read_exact(client, &mut port_raw).await.is_err() {
        return SessionEnd::Failed;
    }
    guard.handshake_up(2);
    let port = u16::from_be_bytes(port_raw);
    let route = match resolve_route(config, selections, peer, "socks5", &host, port, guard) {
        Ok(route) => route,
        Err(RouteFailure::Unsupported) => {
            let _ = send_socks(client, 1, guard).await;
            return SessionEnd::Unsupported;
        }
        Err(RouteFailure::Failed) => {
            let _ = send_socks(client, 1, guard).await;
            return SessionEnd::Failed;
        }
    };
    match route {
        ResolvedRoute::Reject { drop } => {
            if !drop {
                let _ = send_socks(client, 2, guard).await;
            }
            SessionEnd::Rejected { drop }
        }
        ResolvedRoute::Direct => {
            let Ok(upstream) = dial_direct(&host, port).await else {
                let _ = send_socks(client, 5, guard).await;
                return SessionEnd::Failed;
            };
            if !send_socks(client, 0, guard).await {
                return SessionEnd::Failed;
            }
            match relay(client, upstream, &[], &[]).await {
                Ok((up, down)) => SessionEnd::Direct { up, down },
                Err(()) => SessionEnd::Failed,
            }
        }
        ResolvedRoute::Named(node) => {
            let tunnel = match dial_named(&node, &host, port, trust, guard).await {
                Ok(tunnel) => tunnel,
                Err(error) => {
                    let _ = send_socks(client, 1, guard).await;
                    return if error.unsupported() {
                        SessionEnd::Unsupported
                    } else {
                        SessionEnd::NamedFailed
                    };
                }
            };
            if !send_socks(client, 0, guard).await {
                return SessionEnd::NamedFailed;
            }
            match relay(client, tunnel.stream, &[], &tunnel.prefetched).await {
                Ok((up, down)) => SessionEnd::Proxied { up, down },
                Err(()) => SessionEnd::NamedFailed,
            }
        }
    }
}

async fn handle_http(
    client: &mut TcpStream,
    peer: SocketAddr,
    first: u8,
    config: &Config,
    selections: &BTreeMap<String, String>,
    trust: &TrustAnchors,
    guard: &mut SessionGuard,
) -> SessionEnd {
    let prefix = [first];
    let (head, leftover) =
        match tokio::time::timeout(HANDSHAKE_TIMEOUT, read_http_head(client, &prefix)).await {
            Ok(Ok(value)) => value,
            _ => {
                let _ = send_http_error(
                    client,
                    400,
                    "Bad Request",
                    "incomplete HTTP proxy request",
                    guard,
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
            )
            .await;
            return SessionEnd::Failed;
        };
        let route = match resolve_http_route(config, selections, peer, &host, port, guard) {
            Ok(route) => route,
            Err(RouteFailure::Unsupported) => {
                let _ = send_http_error(
                    client,
                    502,
                    "Bad Gateway",
                    "selected full-v2 target is not executable in this build",
                    guard,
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
                )
                .await;
                return SessionEnd::Failed;
            }
        };
        match route {
            ResolvedRoute::Reject { drop } => {
                if !drop {
                    let _ =
                        send_http_error(client, 403, "Forbidden", "blocked by REJECT rule", guard)
                            .await;
                }
                SessionEnd::Rejected { drop }
            }
            ResolvedRoute::Direct => {
                let Ok(upstream) = dial_direct(&host, port).await else {
                    let _ = send_http_error(
                        client,
                        502,
                        "Bad Gateway",
                        "DIRECT upstream connection failed",
                        guard,
                    )
                    .await;
                    return SessionEnd::Failed;
                };
                if write_tracked(client, ESTABLISHED_REPLY, guard, true)
                    .await
                    .is_err()
                {
                    return SessionEnd::Failed;
                }
                match relay(client, upstream, &leftover, &[]).await {
                    Ok((up, down)) => SessionEnd::Direct { up, down },
                    Err(()) => SessionEnd::Failed,
                }
            }
            ResolvedRoute::Named(node) => {
                let tunnel = match dial_named(&node, &host, port, trust, guard).await {
                    Ok(tunnel) => tunnel,
                    Err(error) => {
                        let _ = send_http_error(
                            client,
                            502,
                            "Bad Gateway",
                            "named upstream connection failed",
                            guard,
                        )
                        .await;
                        return if error.unsupported() {
                            SessionEnd::Unsupported
                        } else {
                            SessionEnd::NamedFailed
                        };
                    }
                };
                if write_tracked(client, ESTABLISHED_REPLY, guard, true)
                    .await
                    .is_err()
                {
                    return SessionEnd::NamedFailed;
                }
                match relay(client, tunnel.stream, &leftover, &tunnel.prefetched).await {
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
                )
                .await;
                return SessionEnd::Failed;
            }
        }
        let route = match resolve_http_route(config, selections, peer, &host, port, guard) {
            Ok(route) => route,
            Err(RouteFailure::Unsupported) => {
                let _ = send_http_error(
                    client,
                    502,
                    "Bad Gateway",
                    "selected full-v2 target is not executable in this build",
                    guard,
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
                )
                .await;
                return SessionEnd::Failed;
            }
        };
        if let ResolvedRoute::Reject { drop } = route {
            if !drop {
                let _ = send_http_error(client, 403, "Forbidden", "blocked by REJECT rule", guard)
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
            ResolvedRoute::Direct => {
                let Ok(mut upstream) = dial_direct(&host, port).await else {
                    let _ = send_http_error(
                        client,
                        502,
                        "Bad Gateway",
                        "DIRECT upstream connection failed",
                        guard,
                    )
                    .await;
                    return SessionEnd::Failed;
                };
                if write_all_timed(&mut upstream, &rewritten).await.is_err() {
                    return SessionEnd::Failed;
                }
                match relay(client, upstream, &[], &[]).await {
                    Ok((up, down)) => SessionEnd::Direct {
                        up: up.saturating_add(rewritten.len() as u64),
                        down,
                    },
                    Err(()) => SessionEnd::Failed,
                }
            }
            ResolvedRoute::Named(node) => {
                let mut tunnel = match dial_named(&node, &host, port, trust, guard).await {
                    Ok(tunnel) => tunnel,
                    Err(error) => {
                        let _ = send_http_error(
                            client,
                            502,
                            "Bad Gateway",
                            "named upstream connection failed",
                            guard,
                        )
                        .await;
                        return if error.unsupported() {
                            SessionEnd::Unsupported
                        } else {
                            SessionEnd::NamedFailed
                        };
                    }
                };
                if write_all_timed(&mut tunnel.stream, &rewritten)
                    .await
                    .is_err()
                {
                    return SessionEnd::NamedFailed;
                }
                match relay(client, tunnel.stream, &[], &tunnel.prefetched).await {
                    Ok((up, down)) => SessionEnd::Proxied {
                        up: up.saturating_add(rewritten.len() as u64),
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
