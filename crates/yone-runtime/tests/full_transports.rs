#![allow(unused_imports)]
//! Real loopback protocol tests for named full-v2 transports.
//!
//! Each positive peer is a synthetic server on 127.0.0.1 that independently
//! authenticates/parses the client protocol, dials the requested local echo
//! target and relays actual TCP bytes. No external network or credentials are
//! used. The default runtime trust remains WebPKI-only; explicit custom test
//! trust anchors are exercised separately in `full_tls_trust.rs`.

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::timeout;
use yone_core::parse_config;
use yone_runtime::{FullEngine, FullStatsSnapshot};
#[path = "support/transports_fixtures.rs"]
mod fixtures;
use fixtures::*;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shadowsocks_aead_real_loopback_for_http_and_socks_inbound() {
    let echo = spawn_echo().await;
    let password = "synthetic-ss-aead-secret";
    for (index, (cipher, inbound)) in [("aes-128-gcm", "http"), ("aes-256-gcm", "socks")]
        .into_iter()
        .enumerate()
    {
        let server = spawn_synthetic_ss(cipher, password, SsBehavior::Echo).await;
        let proxies = format!("proxies:\n  - {{name: ss-node, type: ss, server: 127.0.0.1, port: {}, cipher: {cipher}, password: {password}}}\n", server.addr.port());
        let source = yaml(&proxies, "  - MATCH,ss-node\n");
        let (engine, proxy) = started(&source).await;
        let payload: Vec<u8> = (0..40_001usize)
            .map(|i| ((i * 31 + i / 251 + index) % 256) as u8)
            .collect();
        let mut tunnel = open_inbound(proxy, inbound, echo.addr.port()).await;
        timeout(IO, tunnel.write_all(&payload))
            .await
            .expect("payload write timeout")
            .unwrap();
        let mut echoed = vec![0u8; payload.len()];
        read_exact_timed(&mut tunnel, &mut echoed).await;
        assert_eq!(echoed, payload, "{cipher}: actual SS AEAD bytes changed");
        tunnel.shutdown().await.unwrap();
        let tail = read_to_end_timed(&mut tunnel).await;
        assert!(
            tail.is_empty(),
            "{cipher}: unexpected trailing bytes {tail:?}"
        );
        drop(tunnel);
        let stats = wait_stats(&engine, cipher, |s| s.legacy.proxied == 1).await;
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
            "{cipher}: {stats:?}"
        );
        assert_eq!(
            (stats.legacy.bytes_up, stats.legacy.bytes_down),
            (payload.len() as u64, payload.len() as u64),
            "{cipher}: plaintext byte accounting"
        );
        let node = stats.by_node.get("ss-node").expect("ss node stats");
        assert_eq!(
            (
                node.sessions,
                node.succeeded,
                node.failed,
                node.unsupported,
                node.cancelled,
                node.bytes_up,
                node.bytes_down
            ),
            (1, 1, 0, 0, 0, payload.len() as u64, payload.len() as u64)
        );
        assert_eq!(
            stats.by_protocol.get("ss").map(|p| (
                p.sessions,
                p.succeeded,
                p.bytes_up,
                p.bytes_down
            )),
            Some((1, 1, payload.len() as u64, payload.len() as u64))
        );
        assert_eq!(
            (
                server.accepted.load(Ordering::SeqCst),
                server.authenticated.load(Ordering::SeqCst)
            ),
            (1, 1),
            "{cipher}: peer must authenticate real AEAD frames"
        );
        for rendered in [
            serde_json::to_string(&engine.status()).unwrap(),
            format!("{:?}", engine.status()),
        ] {
            assert!(
                !rendered.contains(password),
                "SS password leaked in status/debug"
            );
        }
        let stopped = timeout(IO, engine.stop()).await.expect("stop timeout");
        assert_eq!(stopped.state, "stopped");
        server.close();
    }
    assert_eq!(
        echo.hits.load(Ordering::SeqCst),
        2,
        "both real relays dialed the local echo target"
    );
    echo.close();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shadowsocks_chacha20_ietf_poly1305_real_loopback_for_http_and_socks_inbound() {
    let echo = spawn_echo().await;
    let password = "synthetic-chacha20-poly1305-secret";
    for (index, (inbound, payload_len)) in [("http", 40_001usize), ("socks", 65_537)]
        .into_iter()
        .enumerate()
    {
        // The synthetic peer authenticates and seals every packet with the
        // independent RFC 8439 reference above, not the runtime codec.
        let server = spawn_synthetic_ss("chacha20-ietf-poly1305", password, SsBehavior::Echo).await;
        let proxies = format!(
            "proxies:\n  - {{name: ss-chacha, type: ss, server: 127.0.0.1, port: {}, cipher: chacha20-ietf-poly1305, password: {password}}}\n",
            server.addr.port()
        );
        let (engine, proxy) = started(&yaml(&proxies, "  - MATCH,ss-chacha\n")).await;
        let payload: Vec<u8> = (0..payload_len)
            .map(|i| ((i * 31 + i / 251 + index * 17) % 256) as u8)
            .collect();
        let mut tunnel = open_inbound(proxy, inbound, echo.addr.port()).await;
        timeout(IO, tunnel.write_all(&payload))
            .await
            .expect("chacha payload write timeout")
            .unwrap();
        let mut echoed = vec![0u8; payload.len()];
        read_exact_timed(&mut tunnel, &mut echoed).await;
        assert_eq!(
            echoed, payload,
            "{inbound}: actual ChaCha20-Poly1305 echo changed"
        );
        tunnel.shutdown().await.unwrap();
        let tail = read_to_end_timed(&mut tunnel).await;
        assert!(
            tail.is_empty(),
            "{inbound}: unexpected trailing bytes {tail:?}"
        );
        drop(tunnel);
        let label = format!("shadowsocks chacha20-ietf-poly1305 {inbound}");
        let stats = wait_stats(&engine, &label, |s| s.legacy.proxied == 1).await;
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
            "{label}: {stats:?}"
        );
        assert_eq!(
            (stats.legacy.bytes_up, stats.legacy.bytes_down),
            (payload.len() as u64, payload.len() as u64),
            "{label}: plaintext byte accounting"
        );
        let node = stats.by_node.get("ss-chacha").expect("ss-chacha stats");
        assert_eq!(
            (
                node.sessions,
                node.succeeded,
                node.failed,
                node.unsupported,
                node.cancelled,
                node.bytes_up,
                node.bytes_down
            ),
            (1, 1, 0, 0, 0, payload.len() as u64, payload.len() as u64)
        );
        assert_eq!(
            stats.by_protocol.get("ss").map(|p| (
                p.sessions,
                p.succeeded,
                p.bytes_up,
                p.bytes_down
            )),
            Some((1, 1, payload.len() as u64, payload.len() as u64))
        );
        assert_eq!(
            (
                server.accepted.load(Ordering::SeqCst),
                server.authenticated.load(Ordering::SeqCst)
            ),
            (1, 1),
            "{label}: synthetic peer must authenticate independently sealed packet frames"
        );
        for rendered in [
            serde_json::to_string(&engine.status()).unwrap(),
            format!("{:?}", engine.status()),
        ] {
            assert!(
                !rendered.contains(password),
                "ChaCha Shadowsocks password leaked in status/debug"
            );
        }
        let stopped = timeout(IO, engine.stop()).await.expect("stop timeout");
        assert_eq!(stopped.state, "stopped");
        server.close();
    }
    assert_eq!(
        echo.hits.load(Ordering::SeqCst),
        2,
        "both ChaCha relays dialed the local echo target"
    );
    echo.close();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shadowsocks_chacha20_ietf_poly1305_tampered_reply_fail_closed_no_direct() {
    let echo = spawn_echo().await;
    let secret = "synthetic-chacha-tamper-secret";
    let server =
        spawn_synthetic_ss("chacha20-ietf-poly1305", secret, SsBehavior::CorruptReply).await;
    let proxies = format!(
        "proxies:\n  - {{name: ss-chacha-tamper, type: ss, server: 127.0.0.1, port: {}, cipher: chacha20-ietf-poly1305, password: {secret}}}\n",
        server.addr.port()
    );
    let (engine, proxy) = started(&yaml(&proxies, "  - MATCH,ss-chacha-tamper\n")).await;
    let authority = format!("127.0.0.1:{}", echo.addr.port());
    let (mut tunnel, head) = http_connect(proxy, &authority).await;
    assert!(
        head.starts_with(b"HTTP/1.1 200 "),
        "ChaCha SS transport is lazy: {}",
        String::from_utf8_lossy(&head)
    );
    let payload = b"chacha-must-never-accept-unauthenticated-reply";
    timeout(IO, tunnel.write_all(payload))
        .await
        .expect("write timeout")
        .unwrap();
    let _ = tunnel.shutdown().await;
    let mut reply = Vec::new();
    let _ = timeout(IO, tunnel.read_to_end(&mut reply)).await;
    assert!(
        reply.is_empty(),
        "unauthenticated ChaCha reply reached the client: {reply:?}"
    );
    drop(tunnel);
    let stats = wait_stats(&engine, "chacha tampered reply", |s| s.legacy.failed == 1).await;
    assert_eq!(
        (
            stats.legacy.accepted,
            stats.legacy.direct,
            stats.legacy.proxied,
            stats.legacy.unsupported,
            stats.legacy.named_failed,
            stats.legacy.cancelled
        ),
        (1, 0, 0, 0, 1, 0),
        "{stats:?}"
    );
    let node = stats
        .by_node
        .get("ss-chacha-tamper")
        .expect("ss-chacha-tamper stats");
    assert_eq!(
        (node.sessions, node.succeeded, node.failed, node.unsupported),
        (1, 0, 1, 0)
    );
    assert_eq!(
        (
            server.accepted.load(Ordering::SeqCst),
            server.authenticated.load(Ordering::SeqCst)
        ),
        (1, 1),
        "real ChaCha client request authenticated independently; only the peer reply was tampered"
    );
    assert_eq!(
        echo.hits.load(Ordering::SeqCst),
        0,
        "tampered ChaCha peer must not trigger a DIRECT fallback"
    );
    for rendered in [
        serde_json::to_string(&engine.status()).unwrap(),
        format!("{:?}", engine.status()),
    ] {
        assert!(
            !rendered.contains(secret),
            "ChaCha Shadowsocks password leaked in status/debug"
        );
    }
    assert_eq!(
        timeout(IO, engine.stop())
            .await
            .expect("stop timeout")
            .state,
        "stopped"
    );
    echo.close();
    server.close();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shadowsocks_unsupported_cipher_and_tampered_reply_fail_closed_no_direct() {
    let echo = spawn_echo().await;
    let probe = spawn_probe_listener().await;
    let proxies = format!("proxies:\n  - {{name: ss-bad, type: ss, server: 127.0.0.1, port: {}, cipher: aes-192-gcm, password: synthetic-ss-unsupported}}\n", probe.addr.port());
    let (engine, proxy) = started(&yaml(&proxies, "  - MATCH,ss-bad\n")).await;
    let (stream, head) = http_connect(proxy, "ss-unsupported.invalid:443").await;
    assert!(
        head.starts_with(b"HTTP/1.1 502 "),
        "unsupported SS cipher: {}",
        String::from_utf8_lossy(&head)
    );
    drop(stream);
    let stats = wait_stats(&engine, "ss unsupported cipher", |s| {
        s.legacy.unsupported == 1
    })
    .await;
    assert_eq!(
        (
            stats.legacy.direct,
            stats.legacy.proxied,
            stats.legacy.failed,
            stats.legacy.named_failed
        ),
        (0, 0, 0, 0)
    );
    let node = stats.by_node.get("ss-bad").expect("ss-bad stats");
    assert_eq!(
        (node.sessions, node.unsupported, node.succeeded, node.failed),
        (1, 1, 0, 0)
    );
    assert_eq!(stats.by_protocol.get("ss").map(|p| p.unsupported), Some(1));
    assert_eq!(
        probe.accepted.load(Ordering::SeqCst),
        0,
        "unsupported cipher must be refused before dialing"
    );
    assert_eq!(echo.hits.load(Ordering::SeqCst), 0);
    assert_eq!(
        timeout(IO, engine.stop())
            .await
            .expect("stop timeout")
            .state,
        "stopped"
    );
    probe.close();

    let secret = "synthetic-ss-good-secret";
    let server = spawn_synthetic_ss("aes-128-gcm", secret, SsBehavior::CorruptReply).await;
    let proxies = format!("proxies:\n  - {{name: ss-tamper, type: ss, server: 127.0.0.1, port: {}, cipher: aes-128-gcm, password: {secret}}}\n", server.addr.port());
    let (engine, proxy) = started(&yaml(&proxies, "  - MATCH,ss-tamper\n")).await;
    let authority = format!("127.0.0.1:{}", echo.addr.port());
    let (mut tunnel, head) = http_connect(proxy, &authority).await;
    assert!(
        head.starts_with(b"HTTP/1.1 200 "),
        "SS transport is lazy: {}",
        String::from_utf8_lossy(&head)
    );
    let payload = b"must-never-be-accepted-after-unauthenticated-ss-reply";
    timeout(IO, tunnel.write_all(payload))
        .await
        .expect("write timeout")
        .unwrap();
    let _ = tunnel.shutdown().await;
    let mut reply = Vec::new();
    let _ = timeout(IO, tunnel.read_to_end(&mut reply)).await;
    assert!(
        reply.is_empty(),
        "tampered AEAD reply reached the client: {reply:?}"
    );
    drop(tunnel);
    let stats = wait_stats(&engine, "ss tampered reply", |s| s.legacy.failed == 1).await;
    assert_eq!(
        (
            stats.legacy.accepted,
            stats.legacy.direct,
            stats.legacy.proxied,
            stats.legacy.unsupported,
            stats.legacy.named_failed,
            stats.legacy.cancelled
        ),
        (1, 0, 0, 0, 1, 0),
        "{stats:?}"
    );
    let node = stats.by_node.get("ss-tamper").expect("ss-tamper stats");
    assert_eq!(
        (node.sessions, node.succeeded, node.failed, node.unsupported),
        (1, 0, 1, 0)
    );
    assert_eq!(
        (
            server.accepted.load(Ordering::SeqCst),
            server.authenticated.load(Ordering::SeqCst)
        ),
        (1, 1),
        "real client AEAD request authenticated; only server reply was tampered"
    );
    assert_eq!(
        echo.hits.load(Ordering::SeqCst),
        0,
        "tampered peer must not trigger a DIRECT fallback"
    );
    assert_eq!(
        timeout(IO, engine.stop())
            .await
            .expect("stop timeout")
            .state,
        "stopped"
    );
    server.close();
    echo.close();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn vless_plain_tcp_real_loopback_forwarding_and_uuid_header_failures() {
    let echo = spawn_echo().await;
    let server = spawn_synthetic_vless(
        [
            0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x41, 0x11, 0x81, 0x11, 0x11, 0x11, 0x11, 0x11,
            0x11, 0x11,
        ],
        VlessReply::Echo,
    )
    .await;
    let proxies = format!("proxies:\n  - {{name: vless-node, type: vless, server: 127.0.0.1, port: {}, uuid: {UUID}, tls: false}}\n", server.addr.port());
    let (engine, proxy) = started(&yaml(&proxies, "  - MATCH,vless-node\n")).await;
    let first: Vec<u8> = (0..40_003usize)
        .map(|i| ((i * 17 + i / 197) % 256) as u8)
        .collect();
    let second: Vec<u8> = (0..513usize).map(|i| ((i * 29 + 7) % 256) as u8).collect();
    let mut total = 0u64;
    for (index, (kind, payload)) in [("http", first), ("socks", second)].into_iter().enumerate() {
        let mut tunnel = open_inbound(proxy, kind, echo.addr.port()).await;
        timeout(IO, tunnel.write_all(&payload))
            .await
            .expect("VLESS payload write timeout")
            .unwrap();
        let mut echoed = vec![0u8; payload.len()];
        read_exact_timed(&mut tunnel, &mut echoed).await;
        assert_eq!(echoed, payload, "{kind}: VLESS plaintext bytes changed");
        tunnel.shutdown().await.unwrap();
        let tail = read_to_end_timed(&mut tunnel).await;
        assert!(tail.is_empty(), "{kind}: unexpected trailing bytes");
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
                stats.legacy.cancelled
            ),
            (count, 0, count, 0, 0, 0, 0),
            "{kind}: {stats:?}"
        );
        assert_eq!(
            (stats.legacy.bytes_up, stats.legacy.bytes_down),
            (total, total),
            "{kind}: plaintext accounting"
        );
        let node = stats.by_node.get("vless-node").expect("vless node stats");
        assert_eq!(
            (
                node.sessions,
                node.succeeded,
                node.failed,
                node.unsupported,
                node.cancelled,
                node.bytes_up,
                node.bytes_down
            ),
            (count, count, 0, 0, 0, total, total)
        );
        assert_eq!(
            stats.by_protocol.get("vless").map(|p| (
                p.sessions,
                p.succeeded,
                p.failed,
                p.bytes_up,
                p.bytes_down
            )),
            Some((count, count, 0, total, total))
        );
    }
    assert_eq!(
        (
            server.accepted.load(Ordering::SeqCst),
            server.headers_ok.load(Ordering::SeqCst)
        ),
        (2, 2),
        "both VLESS requests carried exact version/UUID/addons/cmd/port/target framing"
    );
    assert_eq!(
        echo.hits.load(Ordering::SeqCst),
        2,
        "both VLESS relays actually dialed the requested echo target"
    );
    for rendered in [
        serde_json::to_string(&engine.status()).unwrap(),
        format!("{:?}", engine.status()),
    ] {
        assert!(
            !rendered.contains(UUID),
            "VLESS UUID leaked in status/debug"
        );
    }
    assert_eq!(
        timeout(IO, engine.stop())
            .await
            .expect("stop timeout")
            .state,
        "stopped"
    );
    server.close();

    // A syntactically complete but invalid VLESS response version is a named failure.
    let bad = spawn_synthetic_vless(
        [
            0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x41, 0x11, 0x81, 0x11, 0x11, 0x11, 0x11, 0x11,
            0x11, 0x11,
        ],
        VlessReply::BadVersion,
    )
    .await;
    let proxies = format!("proxies:\n  - {{name: vless-bad-reply, type: vless, server: 127.0.0.1, port: {}, uuid: {UUID}, tls: false}}\n", bad.addr.port());
    let (engine, proxy) = started(&yaml(&proxies, "  - MATCH,vless-bad-reply\n")).await;
    let disposition = format!("127.0.0.1:{}", echo.addr.port());
    let (stream, head) = http_connect(proxy, &disposition).await;
    assert!(
        head.starts_with(b"HTTP/1.1 502 "),
        "bad VLESS response version: {}",
        String::from_utf8_lossy(&head)
    );
    drop(stream);
    let stats = wait_stats(&engine, "vless bad version", |s| s.legacy.failed == 1).await;
    assert_eq!(
        (
            stats.legacy.direct,
            stats.legacy.proxied,
            stats.legacy.unsupported,
            stats.legacy.named_failed,
            stats.legacy.cancelled
        ),
        (0, 0, 0, 1, 0),
        "{stats:?}"
    );
    let node = stats
        .by_node
        .get("vless-bad-reply")
        .expect("vless-bad-reply stats");
    assert_eq!(
        (node.sessions, node.succeeded, node.failed, node.unsupported),
        (1, 0, 1, 0)
    );
    assert_eq!(stats.by_protocol.get("vless").map(|p| p.failed), Some(1));
    assert_eq!(
        (
            bad.accepted.load(Ordering::SeqCst),
            bad.headers_ok.load(Ordering::SeqCst)
        ),
        (1, 1),
        "client sent a valid request before the peer gave a bad response"
    );
    assert_eq!(
        echo.hits.load(Ordering::SeqCst),
        2,
        "failed VLESS handshake must not dial target directly"
    );
    assert_eq!(
        timeout(IO, engine.stop())
            .await
            .expect("stop timeout")
            .state,
        "stopped"
    );
    bad.close();

    // The peer expects 0x11..; a different configured UUID is rejected before any reply.
    let wrong = spawn_synthetic_vless(
        [
            0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x41, 0x11, 0x81, 0x11, 0x11, 0x11, 0x11, 0x11,
            0x11, 0x11,
        ],
        VlessReply::Echo,
    )
    .await;
    let wrong_uuid = "22222222-2222-4222-8222-222222222222";
    let proxies = format!("proxies:\n  - {{name: vless-wrong-uuid, type: vless, server: 127.0.0.1, port: {}, uuid: {wrong_uuid}, tls: false}}\n", wrong.addr.port());
    let (engine, proxy) = started(&yaml(&proxies, "  - MATCH,vless-wrong-uuid\n")).await;
    let (stream, head) = http_connect(proxy, &disposition).await;
    assert!(
        head.starts_with(b"HTTP/1.1 502 "),
        "wrong VLESS UUID: {}",
        String::from_utf8_lossy(&head)
    );
    drop(stream);
    let stats = wait_stats(&engine, "vless wrong uuid", |s| s.legacy.failed == 1).await;
    assert_eq!(
        (
            stats.legacy.direct,
            stats.legacy.proxied,
            stats.legacy.unsupported,
            stats.legacy.named_failed,
            stats.legacy.cancelled
        ),
        (0, 0, 0, 1, 0),
        "{stats:?}"
    );
    let node = stats
        .by_node
        .get("vless-wrong-uuid")
        .expect("vless-wrong-uuid stats");
    assert_eq!(
        (node.sessions, node.succeeded, node.failed, node.unsupported),
        (1, 0, 1, 0)
    );
    assert_eq!(
        (
            wrong.accepted.load(Ordering::SeqCst),
            wrong.headers_ok.load(Ordering::SeqCst)
        ),
        (1, 0),
        "peer received wrong UUID bytes and refused the request"
    );
    assert_eq!(
        echo.hits.load(Ordering::SeqCst),
        2,
        "wrong VLESS UUID must not dial target directly"
    );
    let stopped = timeout(IO, engine.stop()).await.expect("stop timeout");
    assert_eq!(stopped.state, "stopped");
    assert_eq!(
        echo.hits.load(Ordering::SeqCst),
        2,
        "tunnel counters stay unchanged through stop"
    );
    for rendered in [
        serde_json::to_string(&stopped).unwrap(),
        format!("{:?}", stopped),
    ] {
        assert!(!rendered.contains(wrong_uuid) && !rendered.contains(UUID));
    }
    wrong.close();
    echo.close();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn strict_tls_named_http_and_trojan_refuse_untrusted_loopback_without_direct_fallback() {
    let probe = spawn_probe_listener().await;
    let trojan_secret = "synthetic-trojan-tls-secret";
    let proxies = format!(concat!(
        "proxies:\n",
        "  - {{name: http-tls, type: http, server: 127.0.0.1, port: {port}, tls: true}}\n",
        "  - {{name: trojan-tls, type: trojan, server: 127.0.0.1, port: {port}, password: {secret}, tls: true}}\n"
    ), port = probe.addr.port(), secret = trojan_secret);
    let rules = "  - DOMAIN,tls-http.invalid,http-tls\n  - DOMAIN,tls-trojan.invalid,trojan-tls\n  - MATCH,REJECT\n";
    let source = yaml(&proxies, rules);
    let (engine, proxy) = started(&source).await;

    let (stream, head) = http_connect(proxy, "tls-http.invalid:443").await;
    assert!(
        head.starts_with(b"HTTP/1.1 502 "),
        "untrusted HTTP/TLS peer: {}",
        String::from_utf8_lossy(&head)
    );
    drop(stream);
    let stats = wait_stats(&engine, "http tls negative", |s| s.legacy.failed == 1).await;
    assert_eq!(
        (
            stats.legacy.direct,
            stats.legacy.proxied,
            stats.legacy.unsupported,
            stats.legacy.named_failed,
            stats.legacy.cancelled
        ),
        (0, 0, 0, 1, 0),
        "{stats:?}"
    );
    let node = stats.by_node.get("http-tls").expect("http-tls stats");
    assert_eq!(
        (node.sessions, node.succeeded, node.failed, node.unsupported),
        (1, 0, 1, 0)
    );
    assert_eq!(stats.by_protocol.get("http").map(|p| p.failed), Some(1));
    assert_eq!(
        probe.accepted.load(Ordering::SeqCst),
        1,
        "HTTP node dialed its strict-TLS peer once"
    );

    let (stream, head) = http_connect(proxy, "tls-trojan.invalid:443").await;
    assert!(
        head.starts_with(b"HTTP/1.1 502 "),
        "untrusted Trojan/TLS peer: {}",
        String::from_utf8_lossy(&head)
    );
    drop(stream);
    let stats = wait_stats(&engine, "trojan tls negative", |s| s.legacy.failed == 2).await;
    assert_eq!(
        (
            stats.legacy.accepted,
            stats.legacy.direct,
            stats.legacy.proxied,
            stats.legacy.unsupported,
            stats.legacy.named_failed,
            stats.legacy.cancelled
        ),
        (2, 0, 0, 0, 2, 0),
        "{stats:?}"
    );
    let node = stats.by_node.get("trojan-tls").expect("trojan-tls stats");
    assert_eq!(
        (node.sessions, node.succeeded, node.failed, node.unsupported),
        (1, 0, 1, 0)
    );
    assert_eq!(stats.by_protocol.get("trojan").map(|p| p.failed), Some(1));
    assert_eq!(
        probe.accepted.load(Ordering::SeqCst),
        2,
        "Trojan node also dialed its TLS peer once; no auth was attempted in cleartext"
    );
    let seen = probe.first_bytes.lock().unwrap().clone();
    assert!(seen.len() >= 2 && seen[0] == 0x16, "peers received TLS ClientHello record bytes, not cleartext proxy credentials/requests: {:?}", &seen[..seen.len().min(16)]);
    assert!(!seen
        .windows(trojan_secret.len())
        .any(|w| w == trojan_secret.as_bytes()));
    for rendered in [
        serde_json::to_string(&engine.status()).unwrap(),
        format!("{:?}", engine.status()),
    ] {
        assert!(
            !rendered.contains(trojan_secret),
            "Trojan secret leaked in status/debug"
        );
    }
    assert_eq!(
        timeout(IO, engine.stop())
            .await
            .expect("stop timeout")
            .state,
        "stopped"
    );
    probe.close();
}
