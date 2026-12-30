#![allow(unused_imports)]
//! Synthetic loopback VLESS and Trojan runtime tests over strict TLS or WSS.
//!
//! Every server below is a local synthetic peer on 127.0.0.1. The CA,
//! localhost certificate and UUID are repository test fixtures only. Positive
//! results prove strict verification against the repository test CA; they do
//! not prove public WebPKI behavior, real remote interoperability or audit
//! readiness. No public network, real credentials or production server is used.

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::ServerConfig;
use sha2::{Digest, Sha224};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::timeout;
use tokio_rustls::server::TlsStream;
use tokio_rustls::TlsAcceptor;
use yone_core::parse_config;
use yone_runtime::{FullEngine, FullStatsSnapshot, TrustAnchors};

#[path = "support/secure_fixtures.rs"]
mod fixtures;
use fixtures::*;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn vless_over_tls_trusted_custom_ca_forwards_http_and_socks_echo() {
    let echo = spawn_echo().await;
    let peer = spawn_secure_peer(SecureKind::Tls, echo.addr).await;
    let proxy = format!(
        "{{name: vless-tls, type: vless, server: 127.0.0.1, port: {}, uuid: {UUID}, tls: true, sni: localhost}}",
        peer.addr.port()
    );
    let source = yaml(&proxy, "  - MATCH,vless-tls\n");
    let engine = engine_for(&source, TrustAnchors::Custom(vec![TEST_CA.to_vec()]));
    let inbound = started(&engine).await;

    let first: Vec<u8> = (0..40_019usize)
        .map(|i| ((i * 17 + i / 197 + 11) % 256) as u8)
        .collect();
    let second: Vec<u8> = (0..521usize).map(|i| ((i * 29 + 7) % 256) as u8).collect();
    let mut total = 0u64;
    for (index, (kind, payload)) in [("http", first), ("socks", second)].into_iter().enumerate() {
        let mut tunnel = if kind == "http" {
            let authority = format!("127.0.0.1:{}", echo.addr.port());
            let (stream, head) = http_connect(inbound, &authority).await;
            assert!(
                head.starts_with(b"HTTP/1.1 200 "),
                "VLESS over TLS CONNECT failed: {}",
                String::from_utf8_lossy(&head)
            );
            stream
        } else {
            let (stream, reply) = socks_connect(inbound, "127.0.0.1", echo.addr.port()).await;
            assert_eq!(reply[1], 0, "VLESS over TLS SOCKS5 failed: {reply:?}");
            stream
        };
        timeout(IO, tunnel.write_all(&payload))
            .await
            .expect("VLESS TLS payload write timeout")
            .unwrap();
        let mut echoed = vec![0u8; payload.len()];
        timeout(IO, tunnel.read_exact(&mut echoed))
            .await
            .expect("VLESS TLS echo read timeout")
            .expect("VLESS TLS early EOF");
        assert_eq!(echoed, payload, "{kind}: VLESS over TLS echo changed");
        timeout(IO, tunnel.shutdown())
            .await
            .expect("VLESS TLS shutdown timeout")
            .unwrap();
        let mut tail = Vec::new();
        timeout(IO, tunnel.read_to_end(&mut tail))
            .await
            .expect("VLESS TLS tail read timeout")
            .expect("VLESS TLS tail read failed");
        assert!(
            tail.is_empty(),
            "{kind}: unexpected trailing bytes after VLESS TLS echo: {tail:?}"
        );
        drop(tunnel);

        let count = (index + 1) as u64;
        total += payload.len() as u64;
        let stats = wait_stats(&engine, kind, |s| s.legacy.proxied == count).await;
        assert_eq!(
            (
                stats.legacy.accepted,
                stats.legacy.direct,
                stats.legacy.proxied,
                stats.legacy.failed,
                stats.legacy.unsupported,
                stats.legacy.named_failed,
                stats.legacy.cancelled,
            ),
            (count, 0, count, 0, 0, 0, 0),
            "{kind}: {stats:?}"
        );
        assert_eq!(
            (stats.legacy.bytes_up, stats.legacy.bytes_down),
            (total, total),
            "{kind}: VLESS TLS plaintext accounting"
        );
        let node = stats.by_node.get("vless-tls").expect("vless-tls stats");
        assert_eq!(
            (
                node.sessions,
                node.succeeded,
                node.failed,
                node.unsupported,
                node.cancelled,
                node.bytes_up,
                node.bytes_down,
            ),
            (count, count, 0, 0, 0, total, total)
        );
        assert_eq!(
            stats.by_protocol.get("vless").map(|p| (
                p.sessions,
                p.succeeded,
                p.failed,
                p.bytes_up,
                p.bytes_down,
            )),
            Some((count, count, 0, total, total))
        );
    }
    wait_counter(&peer.state.headers_ok, 2, "VLESS TLS parsed headers").await;
    wait_counter(
        &peer.state.protocol_completed,
        2,
        "VLESS TLS completed relays",
    )
    .await;
    assert_eq!(
        (
            peer.state.tcp_accepted.load(Ordering::SeqCst),
            peer.state.tls_completed.load(Ordering::SeqCst),
            peer.state.headers_ok.load(Ordering::SeqCst),
            peer.state.protocol_completed.load(Ordering::SeqCst),
            peer.state.ws_handshake_completed.load(Ordering::SeqCst),
            peer.state.client_binary_frames.load(Ordering::SeqCst),
        ),
        (2, 2, 2, 2, 0, 0),
        "two authenticated TLS connections carried raw VLESS, not WebSocket frames"
    );
    peer.state.assert_clean();
    assert_eq!(echo.hits.load(Ordering::SeqCst), 2);
    for rendered in [
        serde_json::to_string(&engine.status()).unwrap(),
        format!("{:?}", engine.status()),
    ] {
        assert!(
            !rendered.contains(UUID),
            "VLESS TLS UUID leaked in status/debug"
        );
    }
    let stopped = timeout(IO, engine.stop()).await.expect("stop timeout");
    assert_eq!(stopped.state, "stopped");
    for rendered in [
        serde_json::to_string(&stopped).unwrap(),
        format!("{:?}", stopped),
    ] {
        assert!(!rendered.contains(UUID), "VLESS UUID leaked after stop");
    }
    peer.close();
    echo.close();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn vless_over_wss_trusted_custom_ca_frames_and_echoes_masked_payload() {
    let echo = spawn_echo().await;
    let peer = spawn_secure_peer(SecureKind::Wss, echo.addr).await;
    let proxy = format!(
        "{{name: vless-wss, type: vless, server: 127.0.0.1, port: {}, uuid: {UUID}, tls: true, sni: localhost, network: ws, ws-opts: {{path: {WS_PATH}}}}}",
        peer.addr.port()
    );
    let source = yaml(&proxy, "  - MATCH,vless-wss\n");
    let engine = engine_for(&source, TrustAnchors::Custom(vec![TEST_CA.to_vec()]));
    let inbound = started(&engine).await;
    let payload: Vec<u8> = (0..40_021usize)
        .map(|i| ((i * 37 + i / 211 + 5) % 256) as u8)
        .collect();
    let authority = format!("127.0.0.1:{}", echo.addr.port());
    let (mut tunnel, head) = http_connect(inbound, &authority).await;
    assert!(
        head.starts_with(b"HTTP/1.1 200 "),
        "VLESS over WSS CONNECT failed: {}",
        String::from_utf8_lossy(&head)
    );
    timeout(IO, tunnel.write_all(&payload))
        .await
        .expect("VLESS WSS payload write timeout")
        .unwrap();
    let mut echoed = vec![0u8; payload.len()];
    timeout(IO, tunnel.read_exact(&mut echoed))
        .await
        .expect("VLESS WSS echo read timeout")
        .expect("VLESS WSS early EOF");
    assert_eq!(echoed, payload, "VLESS over WSS echo changed");
    timeout(IO, tunnel.shutdown())
        .await
        .expect("VLESS WSS shutdown timeout")
        .unwrap();
    let mut tail = Vec::new();
    timeout(IO, tunnel.read_to_end(&mut tail))
        .await
        .expect("VLESS WSS tail read timeout")
        .expect("VLESS WSS tail read failed");
    assert!(
        tail.is_empty(),
        "unexpected trailing bytes after VLESS WSS echo: {tail:?}"
    );
    drop(tunnel);

    let stats = wait_stats(&engine, "vless-wss", |s| s.legacy.proxied == 1).await;
    assert_eq!(
        (
            stats.legacy.accepted,
            stats.legacy.direct,
            stats.legacy.proxied,
            stats.legacy.failed,
            stats.legacy.unsupported,
            stats.legacy.named_failed,
            stats.legacy.cancelled,
        ),
        (1, 0, 1, 0, 0, 0, 0),
        "{stats:?}"
    );
    assert_eq!(
        (stats.legacy.bytes_up, stats.legacy.bytes_down),
        (payload.len() as u64, payload.len() as u64),
        "VLESS WSS plaintext accounting"
    );
    let node = stats.by_node.get("vless-wss").expect("vless-wss stats");
    assert_eq!(
        (
            node.sessions,
            node.succeeded,
            node.failed,
            node.unsupported,
            node.cancelled,
            node.bytes_up,
            node.bytes_down,
        ),
        (1, 1, 0, 0, 0, payload.len() as u64, payload.len() as u64)
    );
    assert_eq!(
        stats.by_protocol.get("vless").map(|p| (
            p.sessions,
            p.succeeded,
            p.failed,
            p.bytes_up,
            p.bytes_down,
        )),
        Some((1, 1, 0, payload.len() as u64, payload.len() as u64))
    );
    wait_counter(&peer.state.headers_ok, 1, "VLESS WSS parsed header").await;
    wait_counter(
        &peer.state.protocol_completed,
        1,
        "VLESS WSS completed relay",
    )
    .await;
    assert_eq!(
        (
            peer.state.tcp_accepted.load(Ordering::SeqCst),
            peer.state.tls_completed.load(Ordering::SeqCst),
            peer.state.ws_handshake_completed.load(Ordering::SeqCst),
            peer.state.headers_ok.load(Ordering::SeqCst),
            peer.state.protocol_completed.load(Ordering::SeqCst),
        ),
        (1, 1, 1, 1, 1)
    );
    let client_frames = peer.state.client_binary_frames.load(Ordering::SeqCst);
    let server_frames = peer.state.server_binary_frames.load(Ordering::SeqCst);
    assert!(
        client_frames >= 3,
        "large payload must traverse multiple masked client frames, saw {client_frames}"
    );
    assert!(
        server_frames >= 2,
        "large echo must return across multiple unmasked server frames, saw {server_frames}"
    );
    peer.state.assert_clean();
    assert_eq!(echo.hits.load(Ordering::SeqCst), 1);
    for rendered in [
        serde_json::to_string(&engine.status()).unwrap(),
        format!("{:?}", engine.status()),
    ] {
        assert!(
            !rendered.contains(UUID),
            "VLESS WSS UUID leaked in status/debug"
        );
    }
    let stopped = timeout(IO, engine.stop()).await.expect("stop timeout");
    assert_eq!(stopped.state, "stopped");
    for rendered in [
        serde_json::to_string(&stopped).unwrap(),
        format!("{:?}", stopped),
    ] {
        assert!(!rendered.contains(UUID), "VLESS UUID leaked after stop");
    }
    peer.close();
    echo.close();
}

async fn assert_secure_vless_refused(
    kind: SecureKind,
    trust: TrustAnchors,
    node: &str,
    label: &str,
) {
    let echo = spawn_echo().await;
    let peer = spawn_secure_peer(kind, echo.addr).await;
    let proxy = match kind {
        SecureKind::Tls => format!(
            "{{name: {node}, type: vless, server: 127.0.0.1, port: {}, uuid: {UUID}, tls: true, sni: localhost}}",
            peer.addr.port()
        ),
        SecureKind::Wss => format!(
            "{{name: {node}, type: vless, server: 127.0.0.1, port: {}, uuid: {UUID}, tls: true, sni: localhost, network: ws, ws-opts: {{path: {WS_PATH}}}}}",
            peer.addr.port()
        ),
        SecureKind::TrojanWss => {
            panic!("VLESS refusal helper does not construct a Trojan proxy")
        }
    };
    let source = yaml(&proxy, &format!("  - MATCH,{node}\n"));
    let engine = engine_for(&source, trust);
    let inbound = started(&engine).await;
    let authority = format!("127.0.0.1:{}", echo.addr.port());
    let (stream, head) = http_connect(inbound, &authority).await;
    assert!(
        head.starts_with(b"HTTP/1.1 502 "),
        "{label}: secure VLESS with rejected trust must fail with 502, got {}",
        String::from_utf8_lossy(&head)
    );
    drop(stream);
    let stats = wait_stats(&engine, label, |s| s.legacy.failed == 1).await;
    assert_eq!(
        (
            stats.legacy.accepted,
            stats.legacy.direct,
            stats.legacy.proxied,
            stats.legacy.failed,
            stats.legacy.unsupported,
            stats.legacy.named_failed,
            stats.legacy.cancelled,
        ),
        (1, 0, 0, 1, 0, 1, 0),
        "{label}: {stats:?}"
    );
    let node_stats = stats.by_node.get(node).expect("failed VLESS node stats");
    assert_eq!(
        (
            node_stats.sessions,
            node_stats.succeeded,
            node_stats.failed,
            node_stats.unsupported,
        ),
        (1, 0, 1, 0),
        "{label}: {node_stats:?}"
    );
    assert_eq!(
        stats
            .by_protocol
            .get("vless")
            .map(|p| (p.sessions, p.succeeded, p.failed, p.unsupported,)),
        Some((1, 0, 1, 0)),
        "{label}: protocol breakdown"
    );
    wait_counter(
        &peer.state.tcp_accepted,
        1,
        &format!("{label}: peer saw the attempted handshake"),
    )
    .await;
    // Give the peer task a moment to observe the rejected TLS handshake, as in
    // the existing custom-anchor tests. No protocol bytes may follow.
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(
        (
            peer.state.tls_completed.load(Ordering::SeqCst),
            peer.state.ws_handshake_completed.load(Ordering::SeqCst),
            peer.state.headers_ok.load(Ordering::SeqCst),
            peer.state.protocol_completed.load(Ordering::SeqCst),
            peer.state.client_binary_frames.load(Ordering::SeqCst),
            peer.state.server_binary_frames.load(Ordering::SeqCst),
        ),
        (0, 0, 0, 0, 0, 0),
        "{label}: untrusted client must not complete TLS, WebSocket or VLESS"
    );
    assert_eq!(
        echo.hits.load(Ordering::SeqCst),
        0,
        "{label}: rejected trust must never fall back to DIRECT echo target"
    );
    for rendered in [
        serde_json::to_string(&engine.status()).unwrap(),
        format!("{:?}", engine.status()),
    ] {
        assert!(
            !rendered.contains(UUID),
            "{label}: VLESS UUID leaked in status/debug"
        );
    }
    let stopped = timeout(IO, engine.stop()).await.expect("stop timeout");
    assert_eq!(stopped.state, "stopped");
    for rendered in [
        serde_json::to_string(&stopped).unwrap(),
        format!("{:?}", stopped),
    ] {
        assert!(!rendered.contains(UUID), "{label}: UUID leaked after stop");
    }
    peer.close();
    echo.close();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn vless_over_tls_refuses_default_and_wrong_custom_anchor_without_direct_fallback() {
    assert_secure_vless_refused(
        SecureKind::Tls,
        TrustAnchors::Webpki,
        "vless-tls-webpki",
        "VLESS TLS with default WebPKI",
    )
    .await;
    assert_secure_vless_refused(
        SecureKind::Tls,
        TrustAnchors::Custom(vec![UNTRUSTED_CA.to_vec()]),
        "vless-tls-wrong-ca",
        "VLESS TLS with wrong custom CA",
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn vless_over_wss_refuses_default_and_wrong_custom_anchor_without_direct_fallback() {
    assert_secure_vless_refused(
        SecureKind::Wss,
        TrustAnchors::Webpki,
        "vless-wss-webpki",
        "VLESS WSS with default WebPKI",
    )
    .await;
    assert_secure_vless_refused(
        SecureKind::Wss,
        TrustAnchors::Custom(vec![UNTRUSTED_CA.to_vec()]),
        "vless-wss-wrong-ca",
        "VLESS WSS with wrong custom CA",
    )
    .await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn trojan_over_wss_trusted_custom_ca_frames_and_echoes_masked_payload() {
    let echo = spawn_echo().await;
    let peer = spawn_secure_peer(SecureKind::TrojanWss, echo.addr).await;
    let proxy = format!(
        "{{name: trojan-wss, type: trojan, server: 127.0.0.1, port: {}, password: {TROJAN_PASSWORD}, tls: true, sni: localhost, network: ws, ws-opts: {{path: {TROJAN_WS_PATH}}}}}",
        peer.addr.port()
    );
    let source = yaml(&proxy, "  - MATCH,trojan-wss\n");
    let engine = engine_for(&source, TrustAnchors::Custom(vec![TEST_CA.to_vec()]));
    let inbound = started(&engine).await;
    let payload: Vec<u8> = (0..40_021usize)
        .map(|i| ((i * 53 + i / 173 + 17) % 256) as u8)
        .collect();
    let authority = format!("127.0.0.1:{}", echo.addr.port());
    let (mut tunnel, head) = http_connect(inbound, &authority).await;
    assert!(
        head.starts_with(b"HTTP/1.1 200 "),
        "Trojan over WSS CONNECT failed: {}",
        String::from_utf8_lossy(&head)
    );
    timeout(IO, tunnel.write_all(&payload))
        .await
        .expect("Trojan WSS payload write timeout")
        .unwrap();
    let mut echoed = vec![0u8; payload.len()];
    timeout(IO, tunnel.read_exact(&mut echoed))
        .await
        .expect("Trojan WSS echo read timeout")
        .expect("Trojan WSS early EOF");
    assert_eq!(echoed, payload, "Trojan over WSS echo changed");
    timeout(IO, tunnel.shutdown())
        .await
        .expect("Trojan WSS shutdown timeout")
        .unwrap();
    let mut tail = Vec::new();
    timeout(IO, tunnel.read_to_end(&mut tail))
        .await
        .expect("Trojan WSS tail read timeout")
        .expect("Trojan WSS tail read failed");
    assert!(
        tail.is_empty(),
        "unexpected trailing bytes after Trojan WSS echo: {tail:?}"
    );
    drop(tunnel);
    let stats = wait_stats(&engine, "trojan-wss", |s| s.legacy.proxied == 1).await;
    assert_eq!(
        (
            stats.legacy.accepted,
            stats.legacy.direct,
            stats.legacy.proxied,
            stats.legacy.failed,
            stats.legacy.unsupported,
            stats.legacy.named_failed,
            stats.legacy.cancelled,
        ),
        (1, 0, 1, 0, 0, 0, 0),
        "{stats:?}"
    );
    assert_eq!(
        (stats.legacy.bytes_up, stats.legacy.bytes_down),
        (payload.len() as u64, payload.len() as u64),
        "Trojan WSS plaintext accounting"
    );
    let node = stats.by_node.get("trojan-wss").expect("trojan-wss stats");
    assert_eq!(
        (
            node.sessions,
            node.succeeded,
            node.failed,
            node.unsupported,
            node.cancelled,
            node.bytes_up,
            node.bytes_down,
        ),
        (1, 1, 0, 0, 0, payload.len() as u64, payload.len() as u64)
    );
    assert_eq!(
        stats.by_protocol.get("trojan").map(|p| (
            p.sessions,
            p.succeeded,
            p.failed,
            p.bytes_up,
            p.bytes_down,
        )),
        Some((1, 1, 0, payload.len() as u64, payload.len() as u64))
    );
    wait_counter(&peer.state.headers_ok, 1, "Trojan WSS parsed header").await;
    wait_counter(
        &peer.state.protocol_completed,
        1,
        "Trojan WSS completed relay",
    )
    .await;
    assert_eq!(
        (
            peer.state.tcp_accepted.load(Ordering::SeqCst),
            peer.state.tls_completed.load(Ordering::SeqCst),
            peer.state.ws_handshake_completed.load(Ordering::SeqCst),
            peer.state.headers_ok.load(Ordering::SeqCst),
            peer.state.protocol_completed.load(Ordering::SeqCst),
        ),
        (1, 1, 1, 1, 1)
    );
    let client_frames = peer.state.client_binary_frames.load(Ordering::SeqCst);
    let server_frames = peer.state.server_binary_frames.load(Ordering::SeqCst);
    assert!(
        client_frames >= 3,
        "large payload must traverse multiple masked client frames, saw {client_frames}"
    );
    assert!(
        server_frames >= 2,
        "large echo must return across multiple unmasked server frames, saw {server_frames}"
    );
    peer.state.assert_clean();
    assert_eq!(echo.hits.load(Ordering::SeqCst), 1);
    for rendered in [
        serde_json::to_string(&engine.status()).unwrap(),
        format!("{:?}", engine.status()),
    ] {
        assert!(
            !rendered.contains(TROJAN_PASSWORD),
            "Trojan WSS password leaked in status/debug"
        );
    }
    let stopped = timeout(IO, engine.stop()).await.expect("stop timeout");
    assert_eq!(stopped.state, "stopped");
    for rendered in [
        serde_json::to_string(&stopped).unwrap(),
        format!("{:?}", stopped),
    ] {
        assert!(
            !rendered.contains(TROJAN_PASSWORD),
            "Trojan WSS password leaked after stop"
        );
    }
    peer.close();
    echo.close();
}
async fn assert_trojan_wss_refused(trust: TrustAnchors, node: &str, label: &str) {
    let echo = spawn_echo().await;
    let peer = spawn_secure_peer(SecureKind::TrojanWss, echo.addr).await;
    let proxy = format!(
        "{{name: {node}, type: trojan, server: 127.0.0.1, port: {}, password: {TROJAN_PASSWORD}, tls: true, sni: localhost, network: ws, ws-opts: {{path: {TROJAN_WS_PATH}}}}}",
        peer.addr.port()
    );
    let source = yaml(&proxy, &format!("  - MATCH,{node}\n"));
    let engine = engine_for(&source, trust);
    let inbound = started(&engine).await;
    let authority = format!("127.0.0.1:{}", echo.addr.port());
    let (stream, head) = http_connect(inbound, &authority).await;
    assert!(
        head.starts_with(b"HTTP/1.1 502 "),
        "{label}: Trojan WSS with rejected trust must fail with 502, got {}",
        String::from_utf8_lossy(&head)
    );
    drop(stream);
    let stats = wait_stats(&engine, label, |s| s.legacy.failed == 1).await;
    assert_eq!(
        (
            stats.legacy.accepted,
            stats.legacy.direct,
            stats.legacy.proxied,
            stats.legacy.failed,
            stats.legacy.unsupported,
            stats.legacy.named_failed,
            stats.legacy.cancelled,
        ),
        (1, 0, 0, 1, 0, 1, 0),
        "{label}: {stats:?}"
    );
    let node_stats = stats.by_node.get(node).expect("failed Trojan node stats");
    assert_eq!(
        (
            node_stats.sessions,
            node_stats.succeeded,
            node_stats.failed,
            node_stats.unsupported,
        ),
        (1, 0, 1, 0),
        "{label}: {node_stats:?}"
    );
    assert_eq!(
        stats
            .by_protocol
            .get("trojan")
            .map(|p| (p.sessions, p.succeeded, p.failed, p.unsupported)),
        Some((1, 0, 1, 0)),
        "{label}: protocol breakdown"
    );
    wait_counter(
        &peer.state.tcp_accepted,
        1,
        &format!("{label}: attempted TCP"),
    )
    .await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(
        (
            peer.state.tls_completed.load(Ordering::SeqCst),
            peer.state.ws_handshake_completed.load(Ordering::SeqCst),
            peer.state.headers_ok.load(Ordering::SeqCst),
            peer.state.protocol_completed.load(Ordering::SeqCst),
            peer.state.client_binary_frames.load(Ordering::SeqCst),
            peer.state.server_binary_frames.load(Ordering::SeqCst),
        ),
        (0, 0, 0, 0, 0, 0),
        "{label}: rejected trust must not advance TLS, WebSocket or Trojan"
    );
    assert_eq!(
        echo.hits.load(Ordering::SeqCst),
        0,
        "{label}: rejected trust must never fall back to DIRECT echo target"
    );
    for rendered in [
        serde_json::to_string(&engine.status()).unwrap(),
        format!("{:?}", engine.status()),
    ] {
        assert!(
            !rendered.contains(TROJAN_PASSWORD),
            "{label}: password leaked"
        );
    }
    let stopped = timeout(IO, engine.stop()).await.expect("stop timeout");
    assert_eq!(stopped.state, "stopped");
    for rendered in [
        serde_json::to_string(&stopped).unwrap(),
        format!("{:?}", stopped),
    ] {
        assert!(
            !rendered.contains(TROJAN_PASSWORD),
            "{label}: password leaked after stop"
        );
    }
    peer.close();
    echo.close();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn trojan_over_wss_refuses_default_and_wrong_custom_anchor_without_direct_fallback() {
    assert_trojan_wss_refused(
        TrustAnchors::Webpki,
        "trojan-wss-webpki",
        "Trojan WSS with default WebPKI",
    )
    .await;
    assert_trojan_wss_refused(
        TrustAnchors::Custom(vec![UNTRUSTED_CA.to_vec()]),
        "trojan-wss-wrong-ca",
        "Trojan WSS with wrong custom CA",
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn vless_over_wss_trusted_custom_headers_are_exactly_appended_and_redacted() {
    let echo = spawn_echo().await;
    let peer = spawn_secure_peer(SecureKind::Wss, echo.addr).await;
    let port = peer.addr.port();
    let proxy = format!(
        "name: vless-wss-headers\n    type: vless\n    server: 127.0.0.1\n    port: {port}\n    uuid: {UUID}\n    tls: true\n    sni: localhost\n    network: ws\n    ws-opts:\n      path: {WS_PATH}\n      headers:\n        X-Trace: \"alpha  beta\"\n        Authorization: \"Bearer synthetic-ws-header-secret\"\n        Cookie: \"session=opaque-cookie-value; theme=dark\"\n        Origin: \"https://origin.example\"\n        X-API-Key: \"synthetic-key-value\"\n"
    );
    let source = yaml(&proxy, "  - MATCH,vless-wss-headers\n");
    let engine = engine_for(&source, TrustAnchors::Custom(vec![TEST_CA.to_vec()]));
    let inbound = started(&engine).await;
    let payload = b"VLESS WSS custom headers echo payload";
    let authority = format!("127.0.0.1:{}", echo.addr.port());
    let (mut tunnel, head) = http_connect(inbound, &authority).await;
    assert!(
        head.starts_with(b"HTTP/1.1 200 "),
        "VLESS WSS custom-header CONNECT failed: {}",
        String::from_utf8_lossy(&head)
    );
    timeout(IO, tunnel.write_all(payload))
        .await
        .expect("VLESS WSS custom-header write timeout")
        .unwrap();
    let mut echoed = vec![0u8; payload.len()];
    timeout(IO, tunnel.read_exact(&mut echoed))
        .await
        .expect("VLESS WSS custom-header echo timeout")
        .expect("VLESS WSS custom-header early EOF");
    assert_eq!(echoed, payload);
    timeout(IO, tunnel.shutdown())
        .await
        .expect("VLESS WSS custom-header shutdown timeout")
        .unwrap();
    let mut tail = Vec::new();
    timeout(IO, tunnel.read_to_end(&mut tail))
        .await
        .expect("VLESS WSS custom-header tail timeout")
        .expect("VLESS WSS custom-header tail read");
    assert!(
        tail.is_empty(),
        "unexpected VLESS WSS trailing bytes: {tail:?}"
    );
    drop(tunnel);
    let stats = wait_stats(&engine, "vless-wss-headers", |s| s.legacy.proxied == 1).await;
    assert_eq!(
        (
            stats.legacy.accepted,
            stats.legacy.direct,
            stats.legacy.proxied,
            stats.legacy.failed,
            stats.legacy.unsupported,
            stats.legacy.named_failed,
            stats.legacy.cancelled
        ),
        (1, 0, 1, 0, 0, 0, 0),
        "{stats:?}"
    );
    assert_eq!(
        (stats.legacy.bytes_up, stats.legacy.bytes_down),
        (payload.len() as u64, payload.len() as u64)
    );
    wait_counter(&peer.state.headers_ok, 1, "VLESS WSS custom headers").await;
    wait_counter(
        &peer.state.protocol_completed,
        1,
        "VLESS WSS custom headers relay",
    )
    .await;
    assert_eq!(
        (
            peer.state.tcp_accepted.load(Ordering::SeqCst),
            peer.state.tls_completed.load(Ordering::SeqCst),
            peer.state.ws_handshake_completed.load(Ordering::SeqCst),
            peer.state.headers_ok.load(Ordering::SeqCst),
            peer.state.protocol_completed.load(Ordering::SeqCst)
        ),
        (1, 1, 1, 1, 1)
    );
    assert_eq!(echo.hits.load(Ordering::SeqCst), 1);
    peer.state.assert_clean();
    let captures = peer.state.handshake_requests.lock().unwrap().clone();
    assert_eq!(captures.len(), 1);
    let prefix = format!("GET {WS_PATH} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: ");
    let custom_tail = "\r\nSec-WebSocket-Version: 13\r\nAuthorization: Bearer synthetic-ws-header-secret\r\nCookie: session=opaque-cookie-value; theme=dark\r\nOrigin: https://origin.example\r\nX-API-Key: synthetic-key-value\r\nX-Trace: alpha  beta\r\n\r\n";
    let raw = &captures[0];
    assert!(
        raw.starts_with(prefix.as_bytes()),
        "unexpected VLESS WSS fixed headers: {}",
        String::from_utf8_lossy(raw)
    );
    assert!(
        raw.ends_with(custom_tail.as_bytes()),
        "unexpected VLESS WSS custom headers: {}",
        String::from_utf8_lossy(raw)
    );
    let key = &raw[prefix.len()..raw.len() - custom_tail.len()];
    assert_eq!(
        key.len(),
        24,
        "WebSocket key must be one standard base64 nonce"
    );
    assert!(key
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=')));
    for rendered in [
        serde_json::to_string(&engine.status()).unwrap(),
        format!("{:?}", engine.status()),
    ] {
        for secret in [
            "synthetic-ws-header-secret",
            "opaque-cookie-value",
            "synthetic-key-value",
            "alpha  beta",
            "X-API-Key",
            "Authorization",
        ] {
            assert!(
                !rendered.contains(secret),
                "VLESS WSS custom header material leaked: {secret}"
            );
        }
    }
    let stopped = timeout(IO, engine.stop()).await.expect("stop timeout");
    assert_eq!(stopped.state, "stopped");
    for rendered in [
        serde_json::to_string(&stopped).unwrap(),
        format!("{:?}", stopped),
    ] {
        for secret in [
            "synthetic-ws-header-secret",
            "opaque-cookie-value",
            "synthetic-key-value",
            "alpha  beta",
        ] {
            assert!(
                !rendered.contains(secret),
                "VLESS WSS custom header material leaked after stop: {secret}"
            );
        }
    }
    peer.close();
    echo.close();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn trojan_over_wss_trusted_custom_headers_preserve_order_empty_value_and_redaction() {
    let echo = spawn_echo().await;
    let peer = spawn_secure_peer(SecureKind::TrojanWss, echo.addr).await;
    let port = peer.addr.port();
    let proxy = format!(
        "name: trojan-wss-headers\n    type: trojan\n    server: 127.0.0.1\n    port: {port}\n    password: {TROJAN_PASSWORD}\n    tls: true\n    sni: localhost\n    network: ws\n    ws-opts:\n      path: {TROJAN_WS_PATH}\n      headers:\n        X-Trace: \"gamma  delta\"\n        Origin: \"https://trojan-origin.example\"\n        X-Empty: \"\"\n        Authorization: \"Bearer synthetic-trojan-wss-header-secret\"\n"
    );
    let source = yaml(&proxy, "  - MATCH,trojan-wss-headers\n");
    let engine = engine_for(&source, TrustAnchors::Custom(vec![TEST_CA.to_vec()]));
    let inbound = started(&engine).await;
    let payload: Vec<u8> = (0..1_537usize)
        .map(|i| ((i * 29 + i / 31 + 7) % 256) as u8)
        .collect();
    let authority = format!("127.0.0.1:{}", echo.addr.port());
    let (mut tunnel, head) = http_connect(inbound, &authority).await;
    assert!(
        head.starts_with(b"HTTP/1.1 200 "),
        "Trojan WSS custom-header CONNECT failed: {}",
        String::from_utf8_lossy(&head)
    );
    timeout(IO, tunnel.write_all(&payload))
        .await
        .expect("Trojan WSS custom-header write timeout")
        .unwrap();
    let mut echoed = vec![0u8; payload.len()];
    timeout(IO, tunnel.read_exact(&mut echoed))
        .await
        .expect("Trojan WSS custom-header echo timeout")
        .expect("Trojan WSS custom-header early EOF");
    assert_eq!(echoed, payload);
    timeout(IO, tunnel.shutdown())
        .await
        .expect("Trojan WSS custom-header shutdown timeout")
        .unwrap();
    let mut tail = Vec::new();
    timeout(IO, tunnel.read_to_end(&mut tail))
        .await
        .expect("Trojan WSS custom-header tail timeout")
        .expect("Trojan WSS custom-header tail read");
    assert!(
        tail.is_empty(),
        "unexpected Trojan WSS trailing bytes: {tail:?}"
    );
    drop(tunnel);
    let stats = wait_stats(&engine, "trojan-wss-headers", |s| s.legacy.proxied == 1).await;
    assert_eq!(
        (
            stats.legacy.accepted,
            stats.legacy.direct,
            stats.legacy.proxied,
            stats.legacy.failed,
            stats.legacy.unsupported,
            stats.legacy.named_failed,
            stats.legacy.cancelled
        ),
        (1, 0, 1, 0, 0, 0, 0),
        "{stats:?}"
    );
    assert_eq!(
        (stats.legacy.bytes_up, stats.legacy.bytes_down),
        (payload.len() as u64, payload.len() as u64)
    );
    wait_counter(&peer.state.headers_ok, 1, "Trojan WSS custom headers").await;
    wait_counter(
        &peer.state.protocol_completed,
        1,
        "Trojan WSS custom headers relay",
    )
    .await;
    assert_eq!(
        (
            peer.state.tcp_accepted.load(Ordering::SeqCst),
            peer.state.tls_completed.load(Ordering::SeqCst),
            peer.state.ws_handshake_completed.load(Ordering::SeqCst),
            peer.state.headers_ok.load(Ordering::SeqCst),
            peer.state.protocol_completed.load(Ordering::SeqCst)
        ),
        (1, 1, 1, 1, 1)
    );
    assert_eq!(echo.hits.load(Ordering::SeqCst), 1);
    peer.state.assert_clean();
    let captures = peer.state.handshake_requests.lock().unwrap().clone();
    assert_eq!(captures.len(), 1);
    let prefix = format!("GET {TROJAN_WS_PATH} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: ");
    let custom_tail = "\r\nSec-WebSocket-Version: 13\r\nAuthorization: Bearer synthetic-trojan-wss-header-secret\r\nOrigin: https://trojan-origin.example\r\nX-Empty: \r\nX-Trace: gamma  delta\r\n\r\n";
    let raw = &captures[0];
    assert!(
        raw.starts_with(prefix.as_bytes()),
        "unexpected Trojan WSS fixed headers: {}",
        String::from_utf8_lossy(raw)
    );
    assert!(
        raw.ends_with(custom_tail.as_bytes()),
        "unexpected Trojan WSS custom headers: {}",
        String::from_utf8_lossy(raw)
    );
    let key = &raw[prefix.len()..raw.len() - custom_tail.len()];
    assert_eq!(
        key.len(),
        24,
        "WebSocket key must be one standard base64 nonce"
    );
    assert!(key
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=')));
    for rendered in [
        serde_json::to_string(&engine.status()).unwrap(),
        format!("{:?}", engine.status()),
    ] {
        for secret in [
            TROJAN_PASSWORD,
            "synthetic-trojan-wss-header-secret",
            "gamma  delta",
            "X-Empty",
            "Authorization",
        ] {
            assert!(
                !rendered.contains(secret),
                "Trojan WSS custom header material leaked: {secret}"
            );
        }
    }
    let stopped = timeout(IO, engine.stop()).await.expect("stop timeout");
    assert_eq!(stopped.state, "stopped");
    for rendered in [
        serde_json::to_string(&stopped).unwrap(),
        format!("{:?}", stopped),
    ] {
        for secret in [
            TROJAN_PASSWORD,
            "synthetic-trojan-wss-header-secret",
            "gamma  delta",
        ] {
            assert!(
                !rendered.contains(secret),
                "Trojan WSS material leaked after stop: {secret}"
            );
        }
    }
    peer.close();
    echo.close();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn plaintext_vless_ws_custom_headers_are_sent_in_order_without_tls() {
    let echo = spawn_echo().await;
    let peer = spawn_plain_vless_ws_peer(echo.addr).await;
    let port = peer.addr.port();
    let proxy = format!(
        "name: vless-ws-plain-headers\n    type: vless\n    server: 127.0.0.1\n    port: {port}\n    uuid: {UUID}\n    tls: false\n    network: ws\n    ws-opts:\n      path: {WS_PATH}\n      headers:\n        X-Trace: \"plain  wire marker\"\n        Authorization: \"Bearer synthetic-plain-ws-header-secret\"\n        X-Empty: \"\"\n"
    );
    let source = yaml(&proxy, "  - MATCH,vless-ws-plain-headers\n");
    let engine = engine_for(&source, TrustAnchors::Webpki);
    let inbound = started(&engine).await;
    let payload = b"plaintext VLESS WebSocket header echo";
    let authority = format!("127.0.0.1:{}", echo.addr.port());
    let (mut tunnel, head) = http_connect(inbound, &authority).await;
    assert!(
        head.starts_with(b"HTTP/1.1 200 "),
        "plain WS CONNECT failed: {}",
        String::from_utf8_lossy(&head)
    );
    timeout(IO, tunnel.write_all(payload))
        .await
        .expect("plain WS write timeout")
        .unwrap();
    let mut echoed = vec![0u8; payload.len()];
    timeout(IO, tunnel.read_exact(&mut echoed))
        .await
        .expect("plain WS echo timeout")
        .expect("plain WS echo EOF");
    assert_eq!(echoed, payload);
    timeout(IO, tunnel.shutdown())
        .await
        .expect("plain WS shutdown timeout")
        .unwrap();
    let mut tail = Vec::new();
    timeout(IO, tunnel.read_to_end(&mut tail))
        .await
        .expect("plain WS tail timeout")
        .expect("plain WS tail read");
    assert!(
        tail.is_empty(),
        "unexpected plain WS trailing bytes: {tail:?}"
    );
    drop(tunnel);
    let stats = wait_stats(&engine, "vless-ws-plain-headers", |s| s.legacy.proxied == 1).await;
    assert_eq!(
        (
            stats.legacy.accepted,
            stats.legacy.direct,
            stats.legacy.proxied,
            stats.legacy.failed,
            stats.legacy.unsupported,
            stats.legacy.named_failed,
            stats.legacy.cancelled
        ),
        (1, 0, 1, 0, 0, 0, 0),
        "{stats:?}"
    );
    assert_eq!(
        (stats.legacy.bytes_up, stats.legacy.bytes_down),
        (payload.len() as u64, payload.len() as u64)
    );
    wait_counter(&peer.state.headers_ok, 1, "plain VLESS WS custom headers").await;
    wait_counter(
        &peer.state.protocol_completed,
        1,
        "plain VLESS WS custom headers relay",
    )
    .await;
    assert_eq!(
        (
            peer.state.tcp_accepted.load(Ordering::SeqCst),
            peer.state.tls_completed.load(Ordering::SeqCst),
            peer.state.ws_handshake_completed.load(Ordering::SeqCst),
            peer.state.headers_ok.load(Ordering::SeqCst),
            peer.state.protocol_completed.load(Ordering::SeqCst)
        ),
        (1, 0, 1, 1, 1),
        "plain WS peer must not run TLS or bump TLS counters"
    );
    assert_eq!(echo.hits.load(Ordering::SeqCst), 1);
    peer.state.assert_clean();
    let captures = peer.state.handshake_requests.lock().unwrap().clone();
    assert_eq!(captures.len(), 1);
    let prefix = format!("GET {WS_PATH} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: ");
    let custom_tail = "\r\nSec-WebSocket-Version: 13\r\nAuthorization: Bearer synthetic-plain-ws-header-secret\r\nX-Empty: \r\nX-Trace: plain  wire marker\r\n\r\n";
    let raw = &captures[0];
    assert!(
        raw.starts_with(prefix.as_bytes()),
        "unexpected plain WS fixed headers: {}",
        String::from_utf8_lossy(raw)
    );
    assert!(
        raw.ends_with(custom_tail.as_bytes()),
        "unexpected plain WS custom headers: {}",
        String::from_utf8_lossy(raw)
    );
    let key = &raw[prefix.len()..raw.len() - custom_tail.len()];
    assert_eq!(
        key.len(),
        24,
        "WebSocket key must be one standard base64 nonce"
    );
    assert!(key
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=')));
    for rendered in [
        serde_json::to_string(&engine.status()).unwrap(),
        format!("{:?}", engine.status()),
    ] {
        for secret in [
            "synthetic-plain-ws-header-secret",
            "plain  wire marker",
            "X-Trace",
            "Authorization",
        ] {
            assert!(
                !rendered.contains(secret),
                "plain WS custom header material leaked: {secret}"
            );
        }
    }
    let stopped = timeout(IO, engine.stop()).await.expect("stop timeout");
    assert_eq!(stopped.state, "stopped");
    for rendered in [
        serde_json::to_string(&stopped).unwrap(),
        format!("{:?}", stopped),
    ] {
        for secret in ["synthetic-plain-ws-header-secret", "plain  wire marker"] {
            assert!(
                !rendered.contains(secret),
                "plain WS custom header material leaked after stop: {secret}"
            );
        }
    }
    peer.close();
    echo.close();
}
