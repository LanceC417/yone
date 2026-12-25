//! Synthetic HTTP and trusted-TLS loopback peers for explicit automatic-group
//! probe headers. The CA and certificate are local test fixtures, not public
//! WebPKI or external interoperability evidence.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::ServerConfig;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use tokio::time::timeout;
use tokio_rustls::TlsAcceptor;
use yone_core::parse_config;
use yone_runtime::{FullEngine, FullHealthSnapshot, TrustAnchors};

const IO: Duration = Duration::from_secs(5);
const MAX_HEAD: usize = 16 * 1024;
const TEST_CA: &[u8] = include_bytes!("../../yone-transport/tests/fixtures/certs/test_ca.der");
const SERVER_CERT: &[u8] =
    include_bytes!("../../yone-transport/tests/fixtures/certs/server_localhost.der");
const SERVER_KEY: &[u8] =
    include_bytes!("../../yone-transport/tests/fixtures/certs/server_localhost.key.der");
const IP_SERVER_CERT: &[u8] =
    include_bytes!("../../yone-transport/tests/fixtures/certs/server_ip.der");
const IP_SERVER_KEY: &[u8] =
    include_bytes!("../../yone-transport/tests/fixtures/certs/server_ip.key.der");
const UNTRUSTED_SERVER_CERT: &[u8] =
    include_bytes!("../../yone-transport/tests/fixtures/certs/server_untrusted.der");
const UNTRUSTED_SERVER_KEY: &[u8] =
    include_bytes!("../../yone-transport/tests/fixtures/certs/server_untrusted.key.der");

#[derive(Default)]
struct Captured {
    outer: Mutex<Vec<Vec<u8>>>,
    inner: Mutex<Vec<Vec<u8>>>,
    sni: Mutex<Vec<Option<String>>>,
    tls_rejections: Mutex<usize>,
    errors: Mutex<Vec<String>>,
}

impl Captured {
    fn fail(&self, message: String) {
        self.errors.lock().unwrap().push(message);
    }

    fn assert_clean(&self) {
        let errors = self.errors.lock().unwrap().clone();
        assert!(errors.is_empty(), "synthetic probe peer errors: {errors:?}");
    }
}

struct ProbePeer {
    addr: SocketAddr,
    captured: Arc<Captured>,
    handle: JoinHandle<()>,
}

impl ProbePeer {
    fn close(&self) {
        self.handle.abort();
    }
}

async fn read_head<S: AsyncRead + Unpin>(stream: &mut S, label: &str) -> Result<Vec<u8>, String> {
    let mut bytes = Vec::new();
    let mut chunk = [0u8; 512];
    loop {
        let count = timeout(IO, stream.read(&mut chunk))
            .await
            .map_err(|_| format!("{label} timed out"))?
            .map_err(|error| format!("{label} read failed: {error}"))?;
        if count == 0 {
            return Err(format!("{label} ended before complete HTTP head"));
        }
        bytes.extend_from_slice(&chunk[..count]);
        if let Some(position) = bytes.windows(4).position(|window| window == b"\r\n\r\n") {
            let head_end = position + 4;
            let head = std::str::from_utf8(&bytes[..head_end])
                .map_err(|_| format!("{label} non-ASCII request head"))?;
            let mut content_length = 0usize;
            for line in head.split("\r\n").skip(1) {
                if let Some(value) = line.strip_prefix("Content-Length: ") {
                    content_length = value
                        .parse::<usize>()
                        .map_err(|_| format!("{label} malformed test request Content-Length"))?;
                }
            }
            let total = head_end + content_length;
            while bytes.len() < total {
                let count = timeout(IO, stream.read(&mut chunk))
                    .await
                    .map_err(|_| format!("{label} request body timed out"))?
                    .map_err(|error| format!("{label} request body read failed: {error}"))?;
                if count == 0 {
                    return Err(format!("{label} ended before declared request body"));
                }
                bytes.extend_from_slice(&chunk[..count]);
            }
            if bytes.len() != total {
                return Err(format!(
                    "{label} included bytes beyond declared request body"
                ));
            }
            return Ok(bytes);
        }
        if bytes.len() > MAX_HEAD {
            return Err(format!("{label} exceeded bounded head buffer"));
        }
    }
}

fn plain_config(port: u16) -> String {
    format!(
        "yone-profile: full-v2\nmode: rule\nmixed-port: 0\nbind-address: 127.0.0.1\nlog-level: info\nproxies:\n  - {{name: upstream, type: http, server: 127.0.0.1, port: {port}}}\nproxy-groups:\n  - name: Auto\n    type: url-test\n    proxies: [upstream]\n    url: \"http://h.example/health?probe=wire\"\n    method: GET\n    interval: 3600\n    timeout: 4\n    lazy: true\n    expected-status: 204\n    headers:\n      X-Trace: \"alpha  beta\"\n      Authorization: \"Bearer  synthetic-plain-header-secret\"\nrules:\n  - MATCH,Auto\n"
    )
}

fn secure_config(port: u16) -> String {
    format!(
        "yone-profile: full-v2\nmode: rule\nmixed-port: 0\nbind-address: 127.0.0.1\nlog-level: info\nproxies:\n  - {{name: upstream, type: http, server: 127.0.0.1, port: {port}}}\nproxy-groups:\n  - name: Auto\n    type: fallback\n    proxies: [upstream]\n    url: \"https://localhost/secure/check?wire=1\"\n    method: HEAD\n    interval: 3600\n    timeout: 4\n    lazy: true\n    headers:\n      X-Trace: tls-wire\n      X-Api-Key: synthetic-tls-header-secret\nrules:\n  - MATCH,Auto\n"
    )
}

async fn start_engine(source: &str, trust: TrustAnchors) -> FullEngine {
    let config = parse_config(source)
        .unwrap_or_else(|error| panic!("fixture rejected: {} {}", error.code, error.message));
    let engine = FullEngine::with_trust_anchors(config, trust);
    let status = timeout(IO, engine.start())
        .await
        .expect("start timeout")
        .expect("start failed");
    assert_eq!(status.state, "running");
    engine
}

async fn stop_engine(engine: &FullEngine) {
    assert_eq!(timeout(IO, engine.stop()).await.unwrap().state, "stopped");
}

fn assert_sanitized(snapshot: &FullHealthSnapshot, secrets: &[&str]) {
    let debug = format!("{snapshot:?}");
    for secret in secrets {
        assert!(!debug.contains(secret), "health snapshot exposed {secret}");
    }
    for header in [
        "Authorization",
        "X-Trace",
        "X-Api-Key",
        "headers",
        "expected-headers",
        "expected_headers",
        "request-body-base64",
        "request_body_base64",
        "HealthRequestBodyBase64",
        "expected-body-base64-prefix",
        "expected_body_base64_prefix",
        "HealthExpectedBodyBase64Prefix",
        "expected-body-base64",
        "expected_body_base64",
        "HealthExpectedBodyBase64",
        "forbidden-headers",
        "forbidden_headers",
        "expected-body",
        "expected_body",
        "expected-body-ascii-case-insensitive",
        "expected_body_ascii_case_insensitive",
        "expected-headers-ascii-case-insensitive",
        "expected_headers_ascii_case_insensitive",
        "host-header",
        "host_header",
        "user-agent",
        "user_agent",
        "User-Agent",
        "HealthUserAgent",
        "tls-server-name",
        "tls_server_name",
        "HealthTlsServerName",
        "X-Health",
        "Content-Type",
    ] {
        assert!(!debug.contains(header), "health snapshot exposed {header}");
    }
    assert_eq!(snapshot.groups.len(), 1);
    assert_eq!(snapshot.groups["Auto"].completed_rounds, 1);
    let node = &snapshot.groups["Auto"].nodes["upstream"];
    assert!(node.alive);
    assert_eq!(node.outcome, "HEALTH_OK");
    assert_eq!(node.attempts, 1);
    assert_eq!(node.consecutive_failures, 0);
    assert!(node.latency_ms.is_some());
}

async fn spawn_plain_peer(response: impl Into<String>) -> ProbePeer {
    spawn_plain_peer_with(response.into(), false).await
}

async fn spawn_held_plain_peer(response: impl Into<String>) -> ProbePeer {
    spawn_plain_peer_with(response, true).await
}

async fn spawn_plain_peer_with(response: impl Into<String>, hold_open: bool) -> ProbePeer {
    spawn_plain_peer_mode(response.into(), hold_open, false).await
}

async fn spawn_plain_peer_bytes(response: impl Into<Vec<u8>>) -> ProbePeer {
    spawn_plain_peer_mode(response, false, false).await
}

async fn spawn_held_plain_peer_bytes(response: impl Into<Vec<u8>>) -> ProbePeer {
    spawn_plain_peer_mode(response, true, false).await
}

async fn spawn_plain_peer_mode(
    response: impl Into<Vec<u8>>,
    hold_open: bool,
    tolerate_client_close: bool,
) -> ProbePeer {
    let response = response.into();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let captured = Arc::new(Captured::default());
    let task_captured = captured.clone();
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut tcp, _)) = listener.accept().await else {
                break;
            };
            let captured = task_captured.clone();
            let response = response.clone();
            tokio::spawn(async move {
                let outer = match read_head(&mut tcp, "outer CONNECT").await {
                    Ok(head) => head,
                    Err(error) => return captured.fail(error),
                };
                captured.outer.lock().unwrap().push(outer);
                if let Err(error) = tcp
                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .await
                {
                    return captured.fail(format!("CONNECT reply failed: {error}"));
                }
                let inner = match read_head(&mut tcp, "inner plain probe").await {
                    Ok(head) => head,
                    Err(error) => return captured.fail(error),
                };
                captured.inner.lock().unwrap().push(inner);
                if let Err(error) = tcp.write_all(&response).await {
                    if tolerate_client_close {
                        return;
                    }
                    return captured.fail(format!("probe status write failed: {error}"));
                }
                if hold_open {
                    std::future::pending::<()>().await;
                } else {
                    let _ = tcp.shutdown().await;
                }
            });
        }
    });
    ProbePeer {
        addr,
        captured,
        handle,
    }
}

#[allow(deprecated)] // Explicit ring provider matches the loopback TLS fixtures.
fn acceptor_with_certificate(alpn: Option<&[u8]>, cert: &[u8], key: &[u8]) -> TlsAcceptor {
    let mut config =
        ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(cert.to_vec())],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.to_vec())),
            )
            .unwrap();
    if let Some(protocol) = alpn {
        config.alpn_protocols = vec![protocol.to_vec()];
    }
    TlsAcceptor::from(Arc::new(config))
}

async fn spawn_tls_peer(response: impl Into<String>) -> ProbePeer {
    spawn_tls_peer_with(response.into(), false).await
}

async fn spawn_held_tls_peer(response: impl Into<String>) -> ProbePeer {
    spawn_tls_peer_with(response, true).await
}

async fn spawn_tls_peer_with(response: impl Into<String>, hold_open: bool) -> ProbePeer {
    spawn_tls_peer_mode(response.into(), hold_open, SERVER_CERT, SERVER_KEY, false).await
}

async fn spawn_tls_peer_bytes(response: impl Into<Vec<u8>>) -> ProbePeer {
    spawn_tls_peer_mode(response, false, SERVER_CERT, SERVER_KEY, false).await
}

async fn spawn_held_tls_peer_bytes(response: impl Into<Vec<u8>>) -> ProbePeer {
    spawn_tls_peer_mode(response, true, SERVER_CERT, SERVER_KEY, false).await
}

async fn spawn_tls_peer_with_certificate(
    response: impl Into<String>,
    certificate: &[u8],
    key: &[u8],
    tolerate_tls_rejection: bool,
) -> ProbePeer {
    spawn_tls_peer_mode(
        response.into(),
        false,
        certificate,
        key,
        tolerate_tls_rejection,
    )
    .await
}

async fn spawn_tls_peer_mode(
    response: impl Into<Vec<u8>>,
    hold_open: bool,
    certificate: &[u8],
    key: &[u8],
    tolerate_tls_rejection: bool,
) -> ProbePeer {
    let response = response.into();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let captured = Arc::new(Captured::default());
    let task_captured = captured.clone();
    let tls = acceptor_with_certificate(Some(b"http/1.1"), certificate, key);
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut tcp, _)) = listener.accept().await else {
                break;
            };
            let captured = task_captured.clone();
            let tls = tls.clone();
            let response = response.clone();
            tokio::spawn(async move {
                let outer = match read_head(&mut tcp, "outer TLS CONNECT").await {
                    Ok(head) => head,
                    Err(error) => return captured.fail(error),
                };
                captured.outer.lock().unwrap().push(outer);
                if let Err(error) = tcp
                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .await
                {
                    return captured.fail(format!("TLS CONNECT reply failed: {error}"));
                }
                let mut stream = match timeout(IO, tls.accept(tcp)).await {
                    Ok(Ok(stream)) => {
                        let sni = stream
                            .get_ref()
                            .1
                            .server_name()
                            .map(str::to_ascii_lowercase);
                        captured.sni.lock().unwrap().push(sni);
                        stream
                    }
                    Ok(Err(error)) => {
                        if tolerate_tls_rejection {
                            *captured.tls_rejections.lock().unwrap() += 1;
                            return;
                        }
                        return captured.fail(format!("TLS accept failed: {error}"));
                    }
                    Err(_) => return captured.fail("TLS accept timed out".to_owned()),
                };
                let inner = match read_head(&mut stream, "inner TLS probe").await {
                    Ok(head) => head,
                    Err(error) => return captured.fail(error),
                };
                captured.inner.lock().unwrap().push(inner);
                if let Err(error) = stream.write_all(&response).await {
                    return captured.fail(format!("TLS probe status write failed: {error}"));
                }
                if hold_open {
                    std::future::pending::<()>().await;
                } else {
                    let _ = stream.shutdown().await;
                }
            });
        }
    });
    ProbePeer {
        addr,
        captured,
        handle,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn on_demand_plain_probe_sends_exact_bounded_headers_and_keeps_snapshots_sanitized() {
    let peer = spawn_plain_peer(
        "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
    )
    .await;
    let engine = start_engine(&plain_config(peer.addr.port()), TrustAnchors::Webpki).await;
    let before = engine.health();
    assert!(before.groups["Auto"].nodes["upstream"].outcome == "NOT_YET_PROBED");
    assert_eq!(before.groups["Auto"].completed_rounds, 0);

    let result = timeout(IO, engine.probe_group_now("Auto"))
        .await
        .expect("on-demand plain probe timeout")
        .expect("on-demand plain probe");
    assert_eq!(result.kind, "url-test");
    assert_eq!(result.completed_rounds, 1);
    let node = &result.nodes["upstream"];
    assert!(node.alive && node.latency_ms.is_some());
    assert_eq!(node.outcome, "HEALTH_OK");
    assert_eq!((node.attempts, node.consecutive_failures), (1, 0));
    let snapshot = engine.health();
    assert_eq!(snapshot.generation, 1);
    assert_sanitized(
        &snapshot,
        &[
            "synthetic-plain-header-secret",
            "alpha  beta",
            "h.example/health",
            "127.0.0.1",
        ],
    );

    let outer = peer.captured.outer.lock().unwrap().clone();
    let inner = peer.captured.inner.lock().unwrap().clone();
    assert_eq!(outer.len(), 1);
    assert_eq!(inner.len(), 1);
    assert_eq!(
        String::from_utf8(outer[0].clone()).unwrap(),
        "CONNECT h.example:80 HTTP/1.1\r\nHost: h.example:80\r\n\r\n"
    );
    assert_eq!(
        String::from_utf8(inner[0].clone()).unwrap(),
        "GET /health?probe=wire HTTP/1.1\r\nHost: h.example\r\nUser-Agent: yone-health/1\r\nAccept: */*\r\nConnection: close\r\nAuthorization: Bearer  synthetic-plain-header-secret\r\nX-Trace: alpha  beta\r\n\r\n"
    );
    peer.captured.assert_clean();
    stop_engine(&engine).await;
    peer.close();
    let _ = peer.handle.await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn expected_response_headers_match_plain_and_trusted_tls_responses_without_wire_changes() {
    let plain_response = "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\nContent-Type:\t application/json; charset=utf-8 \t\r\nX-Health:  Ready Token\t \r\nX-Unconfigured: ignored\r\nx-health: Ready Token\r\nX-Empty:\t \t\r\n\r\n";
    let plain = spawn_plain_peer(plain_response).await;
    let plain_source = plain_config(plain.addr.port()).replacen(
        "rules:\n",
        "    expected-headers:\n      X-Health: 'Ready Token'\n      content-type: 'application/json; charset=utf-8'\n      X-Empty: ''\n      Connection: close\nrules:\n",
        1,
    );
    assert!(plain_source.contains("expected-headers:"));
    let engine = start_engine(&plain_source, TrustAnchors::Webpki).await;
    let before = engine.health();
    assert_eq!(before.groups["Auto"].completed_rounds, 0);
    assert_eq!(
        before.groups["Auto"].nodes["upstream"].outcome,
        "NOT_YET_PROBED"
    );
    assert!(plain.captured.outer.lock().unwrap().is_empty());
    assert!(plain.captured.inner.lock().unwrap().is_empty());
    let result = timeout(IO, engine.probe_group_now("Auto"))
        .await
        .expect("on-demand plain assertion probe timeout")
        .expect("on-demand plain assertion probe");
    assert_eq!(result.completed_rounds, 1);
    let node = &result.nodes["upstream"];
    assert!(node.alive && node.latency_ms.is_some());
    assert_eq!(node.outcome, "HEALTH_OK");
    assert_eq!((node.attempts, node.consecutive_failures), (1, 0));
    let snapshot = engine.health();
    assert_sanitized(
        &snapshot,
        &[
            "synthetic-plain-header-secret",
            "alpha  beta",
            "h.example/health",
            "127.0.0.1",
            "Ready Token",
            "application/json; charset=utf-8",
        ],
    );
    // Assertions apply only to inbound response fields; the request wire
    // bytes remain identical to the status-only probe fixture.
    let outer = plain.captured.outer.lock().unwrap().clone();
    let inner = plain.captured.inner.lock().unwrap().clone();
    assert_eq!(outer.len(), 1);
    assert_eq!(inner.len(), 1);
    assert_eq!(
        String::from_utf8(outer[0].clone()).unwrap(),
        "CONNECT h.example:80 HTTP/1.1\r\nHost: h.example:80\r\n\r\n"
    );
    assert_eq!(
        String::from_utf8(inner[0].clone()).unwrap(),
        "GET /health?probe=wire HTTP/1.1\r\nHost: h.example\r\nUser-Agent: yone-health/1\r\nAccept: */*\r\nConnection: close\r\nAuthorization: Bearer  synthetic-plain-header-secret\r\nX-Trace: alpha  beta\r\n\r\n"
    );
    plain.captured.assert_clean();
    stop_engine(&engine).await;
    plain.close();
    let _ = plain.handle.await;

    let tls_response = "HTTP/1.1 200 OK\r\nContent-Type: application/json; charset=utf-8\r\nX-Health: ready-tls-token\r\nX-Empty:\t \t\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";
    let tls = spawn_tls_peer(tls_response).await;
    let secure_source = secure_config(tls.addr.port()).replacen(
        "    headers:\n",
        "    expected-headers:\n      x-health: ready-tls-token\n      Content-Type: 'application/json; charset=utf-8'\n      X-Empty: ''\n    headers:\n",
        1,
    );
    assert!(secure_source.contains("expected-headers:"));
    let engine = start_engine(&secure_source, TrustAnchors::Custom(vec![TEST_CA.to_vec()])).await;
    let before = engine.health();
    assert_eq!(before.groups["Auto"].completed_rounds, 0);
    assert_eq!(
        before.groups["Auto"].nodes["upstream"].outcome,
        "NOT_YET_PROBED"
    );
    assert!(tls.captured.outer.lock().unwrap().is_empty());
    assert!(tls.captured.inner.lock().unwrap().is_empty());
    let result = timeout(IO, engine.probe_group_now("Auto"))
        .await
        .expect("on-demand TLS assertion probe timeout")
        .expect("on-demand TLS assertion probe");
    assert_eq!(result.kind, "fallback");
    assert_eq!(result.completed_rounds, 1);
    let node = &result.nodes["upstream"];
    assert!(node.alive && node.latency_ms.is_some());
    assert_eq!(node.outcome, "HEALTH_OK");
    assert_eq!((node.attempts, node.consecutive_failures), (1, 0));
    let snapshot = engine.health();
    assert_sanitized(
        &snapshot,
        &[
            "synthetic-tls-header-secret",
            "tls-wire",
            "localhost/secure/check",
            "127.0.0.1",
            "ready-tls-token",
            "application/json; charset=utf-8",
        ],
    );
    let outer = tls.captured.outer.lock().unwrap().clone();
    let inner = tls.captured.inner.lock().unwrap().clone();
    assert_eq!(outer.len(), 1);
    assert_eq!(inner.len(), 1);
    assert_eq!(
        String::from_utf8(outer[0].clone()).unwrap(),
        "CONNECT localhost:443 HTTP/1.1\r\nHost: localhost:443\r\n\r\n"
    );
    // Decrypted observation at the explicitly trusted synthetic TLS peer.
    assert_eq!(
        String::from_utf8(inner[0].clone()).unwrap(),
        "HEAD /secure/check?wire=1 HTTP/1.1\r\nHost: localhost\r\nUser-Agent: yone-health/1\r\nAccept: */*\r\nConnection: close\r\nX-Api-Key: synthetic-tls-header-secret\r\nX-Trace: tls-wire\r\n\r\n"
    );
    tls.captured.assert_clean();
    stop_engine(&engine).await;
    tls.close();
    let _ = tls.handle.await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn configured_ascii_case_insensitive_bodies_match_exact_plain_and_prefix_trusted_tls_without_wire_changes(
) {
    let plain_body = "rEaDy-42-é";
    let plain_response = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Health: Ready Case\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        plain_body.len(),
        plain_body
    );
    let plain = spawn_held_plain_peer(plain_response).await;
    let plain_source = plain_config(plain.addr.port()).replacen(
        "    expected-status: 204\n    headers:\n",
        "    expected-status: 200\n    expected-headers:\n      X-Health: Ready Case\n      Content-Type: application/json\n    expected-body: 'Ready-42-é'\n    expected-body-ascii-case-insensitive: true\n    headers:\n",
        1,
    );
    assert!(plain_source.contains("expected-body-ascii-case-insensitive: true"));
    let engine = start_engine(&plain_source, TrustAnchors::Webpki).await;
    let before = engine.health();
    assert_eq!(before.groups["Auto"].completed_rounds, 0);
    assert_eq!(
        before.groups["Auto"].nodes["upstream"].outcome,
        "NOT_YET_PROBED"
    );
    assert!(plain.captured.outer.lock().unwrap().is_empty());
    assert!(plain.captured.inner.lock().unwrap().is_empty());
    let result = timeout(IO, engine.probe_group_now("Auto"))
        .await
        .expect("on-demand plain ASCII-folded exact-body probe timeout")
        .expect("on-demand plain ASCII-folded exact-body probe");
    assert_eq!(result.completed_rounds, 1);
    let node = &result.nodes["upstream"];
    assert!(node.alive && node.latency_ms.is_some());
    assert_eq!(node.outcome, "HEALTH_OK");
    assert_eq!((node.attempts, node.consecutive_failures), (1, 0));
    let snapshot = engine.health();
    assert_eq!(snapshot.generation, 1);
    assert_sanitized(
        &snapshot,
        &[
            "synthetic-plain-header-secret",
            "alpha  beta",
            "h.example/health",
            "Ready-42-é",
            "rEaDy-42-é",
            "Ready Case",
            "application/json",
        ],
    );
    let outer = plain.captured.outer.lock().unwrap().clone();
    let inner = plain.captured.inner.lock().unwrap().clone();
    assert_eq!((outer.len(), inner.len()), (1, 1));
    assert_eq!(
        String::from_utf8(outer[0].clone()).unwrap(),
        "CONNECT h.example:80 HTTP/1.1\r\nHost: h.example:80\r\n\r\n"
    );
    assert_eq!(
        String::from_utf8(inner[0].clone()).unwrap(),
        "GET /health?probe=wire HTTP/1.1\r\nHost: h.example\r\nUser-Agent: yone-health/1\r\nAccept: */*\r\nConnection: close\r\nAuthorization: Bearer  synthetic-plain-header-secret\r\nX-Trace: alpha  beta\r\n\r\n"
    );
    plain.captured.assert_clean();
    stop_engine(&engine).await;
    plain.close();
    let _ = plain.handle.await;

    let tls_prefix = "tLs-PrEfIx-é!";
    let tls_response = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nX-Health: Tls-Case\r\nContent-Length: 60000\r\nConnection: close\r\n\r\n{}",
        tls_prefix
    );
    let tls = spawn_held_tls_peer(tls_response).await;
    let secure_source = secure_config(tls.addr.port())
        .replacen("    method: HEAD\n", "    method: POST\n", 1)
        .replacen(
            "    headers:\n",
            "    expected-headers:\n      X-Health: Tls-Case\n    expected-body-prefix: 'Tls-Prefix-é!'\n    expected-body-ascii-case-insensitive: true\n    forbidden-headers: [Server, Via]\n    headers:\n",
            1,
        );
    assert!(secure_source.contains("method: POST"));
    assert!(secure_source.contains("expected-body-prefix: 'Tls-Prefix-é!'"));
    let engine = start_engine(&secure_source, TrustAnchors::Custom(vec![TEST_CA.to_vec()])).await;
    let before = engine.health();
    assert_eq!(before.groups["Auto"].completed_rounds, 0);
    assert_eq!(
        before.groups["Auto"].nodes["upstream"].outcome,
        "NOT_YET_PROBED"
    );
    assert!(tls.captured.outer.lock().unwrap().is_empty());
    assert!(tls.captured.inner.lock().unwrap().is_empty());
    let result = timeout(IO, engine.probe_group_now("Auto"))
        .await
        .expect("on-demand TLS ASCII-folded prefix probe timeout")
        .expect("on-demand TLS ASCII-folded prefix probe");
    assert_eq!(result.kind, "fallback");
    assert_eq!(result.completed_rounds, 1);
    let node = &result.nodes["upstream"];
    assert!(node.alive && node.latency_ms.is_some());
    assert_eq!(node.outcome, "HEALTH_OK");
    assert_eq!((node.attempts, node.consecutive_failures), (1, 0));
    let snapshot = engine.health();
    assert_eq!(snapshot.generation, 1);
    assert_sanitized(
        &snapshot,
        &[
            "synthetic-tls-header-secret",
            "tls-wire",
            "localhost/secure/check",
            "Tls-Prefix-é!",
            "tLs-PrEfIx-é!",
            "Tls-Case",
            "text/plain",
            "Server",
            "Via",
        ],
    );
    let outer = tls.captured.outer.lock().unwrap().clone();
    let inner = tls.captured.inner.lock().unwrap().clone();
    assert_eq!((outer.len(), inner.len()), (1, 1));
    assert_eq!(
        String::from_utf8(outer[0].clone()).unwrap(),
        "CONNECT localhost:443 HTTP/1.1\r\nHost: localhost:443\r\n\r\n"
    );
    assert_eq!(
        String::from_utf8(inner[0].clone()).unwrap(),
        "POST /secure/check?wire=1 HTTP/1.1\r\nHost: localhost\r\nUser-Agent: yone-health/1\r\nAccept: */*\r\nConnection: close\r\nContent-Length: 0\r\nX-Api-Key: synthetic-tls-header-secret\r\nX-Trace: tls-wire\r\n\r\n"
    );
    tls.captured.assert_clean();
    stop_engine(&engine).await;
    tls.close();
    let _ = tls.handle.await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ascii_folded_body_mismatches_and_response_precedence_fail_closed_without_snapshot_leaks() {
    let with_length = |headers: &str, body: &str| {
        format!(
            "{headers}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    };
    let cases: Vec<(String, &str)> = vec![
        (
            with_length(
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nX-Health: Ready-Neg\r\n",
                "rEaDY-é?",
            ),
            "HEALTH_HTTP_UNEXPECTED_BODY",
        ),
        (
            with_length(
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nX-Health: Ready-Neg\r\n",
                "Ready-É!",
            ),
            "HEALTH_HTTP_UNEXPECTED_BODY",
        ),
        (
            with_length(
                "HTTP/1.1 201 Created\r\nContent-Type: text/plain\r\nX-Health: Ready-Neg\r\n",
                "not-ready",
            ),
            "HEALTH_HTTP_UNEXPECTED_STATUS",
        ),
        (
            with_length(
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nX-Health: ready-neg\r\n",
                "not-ready",
            ),
            "HEALTH_HTTP_UNEXPECTED_HEADER",
        ),
        (
            with_length(
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nX-Health: Ready-Neg\r\nServer: forbidden-peer\r\n",
                "not-ready",
            ),
            "HEALTH_HTTP_FORBIDDEN_HEADER",
        ),
        (
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nX-Health: Ready-Neg\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n9\r\nrEaDY-é?\r\n0\r\n\r\n".to_string(),
            "HEALTH_RESPONSE_UNSUPPORTED_FRAMING",
        ),
        (
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nX-Health: Ready-Neg\r\nContent-Length: 9\r\nConnection: close\r\n\r\nread".to_string(),
            "HEALTH_INCOMPLETE_BODY",
        ),
    ];
    for (index, (response, expected_outcome)) in cases.into_iter().enumerate() {
        let peer = spawn_plain_peer(response).await;
        let source = plain_config(peer.addr.port()).replacen(
            "    expected-status: 204\n    headers:\n",
            "    expected-status: 200\n    expected-headers:\n      X-Health: Ready-Neg\n    expected-body: 'Ready-é!'\n    expected-body-ascii-case-insensitive: true\n    forbidden-headers: [Server, X-Forbidden]\n    headers:\n",
            1,
        );
        assert!(source.contains("expected-body-ascii-case-insensitive: true"));
        let engine = start_engine(&source, TrustAnchors::Webpki).await;
        let before = engine.health();
        assert_eq!(before.groups["Auto"].completed_rounds, 0);
        assert_eq!(
            before.groups["Auto"].nodes["upstream"].outcome,
            "NOT_YET_PROBED"
        );
        let result = timeout(IO, engine.probe_group_now("Auto"))
            .await
            .unwrap_or_else(|_| panic!("case {index} probe timeout"))
            .unwrap_or_else(|error| panic!("case {index} probe error: {error:?}"));
        assert_eq!(result.completed_rounds, 1, "case {index}");
        let node = &result.nodes["upstream"];
        assert!(!node.alive, "case {index}");
        assert_eq!(node.latency_ms, None, "case {index}");
        assert_eq!(node.outcome, expected_outcome, "case {index}");
        assert_eq!(
            (node.attempts, node.consecutive_failures),
            (1, 1),
            "case {index}"
        );
        let snapshot = engine.health();
        let debug = format!("{snapshot:?}");
        assert_eq!(snapshot.generation, 1, "case {index}");
        for leaked in [
            "expected-body-ascii-case-insensitive",
            "expected_body_ascii_case_insensitive",
            "expected-body",
            "expected_body",
            "forbidden-headers",
            "forbidden_headers",
            "X-Health",
            "X-Forbidden",
            "Ready-Neg",
            "Ready-é!",
            "rEaDY",
            "Ready-É",
            "nope",
            "not-ready",
            "ready-neg",
            "forbidden-peer",
            "Server",
            "application/json",
            "text/plain",
            "synthetic-plain-header-secret",
            "alpha  beta",
            "h.example/health",
        ] {
            assert!(
                !debug.contains(leaked),
                "case {index} snapshot exposed {leaked}"
            );
        }
        let outer = peer.captured.outer.lock().unwrap().clone();
        let inner = peer.captured.inner.lock().unwrap().clone();
        assert_eq!((outer.len(), inner.len()), (1, 1), "case {index}");
        assert_eq!(
            String::from_utf8(outer[0].clone()).unwrap(),
            "CONNECT h.example:80 HTTP/1.1\r\nHost: h.example:80\r\n\r\n",
            "case {index}"
        );
        assert_eq!(
            String::from_utf8(inner[0].clone()).unwrap(),
            "GET /health?probe=wire HTTP/1.1\r\nHost: h.example\r\nUser-Agent: yone-health/1\r\nAccept: */*\r\nConnection: close\r\nAuthorization: Bearer  synthetic-plain-header-secret\r\nX-Trace: alpha  beta\r\n\r\n",
            "case {index}"
        );
        peer.captured.assert_clean();
        stop_engine(&engine).await;
        peer.close();
        let _ = peer.handle.await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn configured_host_header_overrides_only_the_inner_probe_field_on_plain_and_trusted_tls() {
    let plain = spawn_plain_peer("HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n").await;
    let plain_source = plain_config(plain.addr.port()).replacen(
        "    method: GET\n",
        "    method: GET\n    host-header: 'Vhost-Secret.Example:8443'\n",
        1,
    );
    assert_eq!(plain_source.matches("host-header:").count(), 1);
    let engine = start_engine(&plain_source, TrustAnchors::Webpki).await;
    let before = engine.health();
    assert_eq!(before.groups["Auto"].completed_rounds, 0);
    assert_eq!(
        before.groups["Auto"].nodes["upstream"].outcome,
        "NOT_YET_PROBED"
    );
    assert!(plain.captured.outer.lock().unwrap().is_empty());
    assert!(plain.captured.inner.lock().unwrap().is_empty());
    let result = timeout(IO, engine.probe_group_now("Auto"))
        .await
        .expect("on-demand plain Host override probe timeout")
        .expect("on-demand plain Host override probe");
    assert_eq!(result.completed_rounds, 1);
    let node = &result.nodes["upstream"];
    assert!(node.alive && node.latency_ms.is_some());
    assert_eq!(node.outcome, "HEALTH_OK");
    assert_eq!((node.attempts, node.consecutive_failures), (1, 0));
    let snapshot = engine.health();
    assert_eq!(snapshot.generation, 1);
    assert_sanitized(
        &snapshot,
        &[
            "synthetic-plain-header-secret",
            "alpha  beta",
            "h.example/health",
            "Vhost-Secret.Example:8443",
            "Vhost-Secret",
        ],
    );
    let outer = plain.captured.outer.lock().unwrap().clone();
    let inner = plain.captured.inner.lock().unwrap().clone();
    assert_eq!((outer.len(), inner.len()), (1, 1));
    assert_eq!(
        String::from_utf8(outer[0].clone()).unwrap(),
        "CONNECT h.example:80 HTTP/1.1\r\nHost: h.example:80\r\n\r\n"
    );
    assert_eq!(
        String::from_utf8(inner[0].clone()).unwrap(),
        "GET /health?probe=wire HTTP/1.1\r\nHost: Vhost-Secret.Example:8443\r\nUser-Agent: yone-health/1\r\nAccept: */*\r\nConnection: close\r\nAuthorization: Bearer  synthetic-plain-header-secret\r\nX-Trace: alpha  beta\r\n\r\n"
    );
    plain.captured.assert_clean();
    stop_engine(&engine).await;
    plain.close();
    let _ = plain.handle.await;

    let tls =
        spawn_tls_peer("HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
    let secure_source = secure_config(tls.addr.port()).replacen(
        "    method: HEAD\n",
        "    method: HEAD\n    host-header: 'Tls-Vhost-Secret.Example:9443'\n",
        1,
    );
    assert_eq!(secure_source.matches("host-header:").count(), 1);
    let engine = start_engine(&secure_source, TrustAnchors::Custom(vec![TEST_CA.to_vec()])).await;
    let before = engine.health();
    assert_eq!(before.groups["Auto"].completed_rounds, 0);
    assert_eq!(
        before.groups["Auto"].nodes["upstream"].outcome,
        "NOT_YET_PROBED"
    );
    assert!(tls.captured.outer.lock().unwrap().is_empty());
    assert!(tls.captured.inner.lock().unwrap().is_empty());
    let result = timeout(IO, engine.probe_group_now("Auto"))
        .await
        .expect("on-demand trusted-TLS Host override probe timeout")
        .expect("on-demand trusted-TLS Host override probe");
    assert_eq!(result.kind, "fallback");
    assert_eq!(result.completed_rounds, 1);
    let node = &result.nodes["upstream"];
    assert!(node.alive && node.latency_ms.is_some());
    assert_eq!(node.outcome, "HEALTH_OK");
    assert_eq!((node.attempts, node.consecutive_failures), (1, 0));
    let snapshot = engine.health();
    assert_eq!(snapshot.generation, 1);
    assert_sanitized(
        &snapshot,
        &[
            "synthetic-tls-header-secret",
            "tls-wire",
            "localhost/secure/check",
            "Tls-Vhost-Secret.Example:9443",
            "Tls-Vhost-Secret",
        ],
    );
    let outer = tls.captured.outer.lock().unwrap().clone();
    let inner = tls.captured.inner.lock().unwrap().clone();
    assert_eq!((outer.len(), inner.len()), (1, 1));
    assert_eq!(
        String::from_utf8(outer[0].clone()).unwrap(),
        "CONNECT localhost:443 HTTP/1.1\r\nHost: localhost:443\r\n\r\n"
    );
    assert_eq!(
        String::from_utf8(inner[0].clone()).unwrap(),
        "HEAD /secure/check?wire=1 HTTP/1.1\r\nHost: Tls-Vhost-Secret.Example:9443\r\nUser-Agent: yone-health/1\r\nAccept: */*\r\nConnection: close\r\nX-Api-Key: synthetic-tls-header-secret\r\nX-Trace: tls-wire\r\n\r\n"
    );
    tls.captured.assert_clean();
    stop_engine(&engine).await;
    tls.close();
    let _ = tls.handle.await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn failed_host_override_probe_is_sent_once_and_keeps_raw_failure_accounting_without_leaks() {
    let peer = spawn_plain_peer(
        "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
    )
    .await;
    let source = plain_config(peer.addr.port()).replacen(
        "    method: GET\n",
        "    method: GET\n    host-header: 'Denied-Vhost-Secret.Example:8080'\n",
        1,
    );
    assert_eq!(source.matches("host-header:").count(), 1);
    let engine = start_engine(&source, TrustAnchors::Webpki).await;
    let before = engine.health();
    assert_eq!(before.groups["Auto"].completed_rounds, 0);
    assert_eq!(
        before.groups["Auto"].nodes["upstream"].outcome,
        "NOT_YET_PROBED"
    );
    assert!(peer.captured.outer.lock().unwrap().is_empty());
    assert!(peer.captured.inner.lock().unwrap().is_empty());
    let result = timeout(IO, engine.probe_group_now("Auto"))
        .await
        .expect("on-demand failing Host override probe timeout")
        .expect("on-demand failing Host override probe");
    assert_eq!(result.completed_rounds, 1);
    let node = &result.nodes["upstream"];
    assert!(!node.alive);
    assert_eq!(node.latency_ms, None);
    assert_eq!(node.outcome, "HEALTH_HTTP_UNEXPECTED_STATUS");
    assert_eq!((node.attempts, node.consecutive_failures), (1, 1));
    let snapshot = engine.health();
    assert_eq!(snapshot.generation, 1);
    assert_eq!(snapshot.groups["Auto"].completed_rounds, 1);
    assert!(!snapshot.groups["Auto"].nodes["upstream"].alive);
    let debug = format!("{snapshot:?}");
    for leaked in [
        "host-header",
        "host_header",
        "HealthHostHeader",
        "Denied-Vhost-Secret.Example:8080",
        "Denied-Vhost-Secret",
        "Denied-Vhost",
        "synthetic-plain-header-secret",
        "alpha  beta",
        "Authorization",
        "X-Trace",
        "h.example/health",
        "headers",
    ] {
        assert!(!debug.contains(leaked), "snapshot exposed {leaked}");
    }
    let outer = peer.captured.outer.lock().unwrap().clone();
    let inner = peer.captured.inner.lock().unwrap().clone();
    assert_eq!((outer.len(), inner.len()), (1, 1));
    assert_eq!(
        String::from_utf8(outer[0].clone()).unwrap(),
        "CONNECT h.example:80 HTTP/1.1\r\nHost: h.example:80\r\n\r\n"
    );
    assert_eq!(
        String::from_utf8(inner[0].clone()).unwrap(),
        "GET /health?probe=wire HTTP/1.1\r\nHost: Denied-Vhost-Secret.Example:8080\r\nUser-Agent: yone-health/1\r\nAccept: */*\r\nConnection: close\r\nAuthorization: Bearer  synthetic-plain-header-secret\r\nX-Trace: alpha  beta\r\n\r\n"
    );
    peer.captured.assert_clean();
    stop_engine(&engine).await;
    peer.close();
    let _ = peer.handle.await;
}

fn response_head_of_len(total: usize, status_line: &str) -> String {
    let prefix = format!("{status_line}\r\nContent-Length: 0\r\nX-Fill: ");
    let suffix = "\r\n\r\n";
    let padding = total
        .checked_sub(prefix.len() + suffix.len())
        .expect("synthetic head length accommodates framing");
    format!("{prefix}{}{suffix}", "h".repeat(padding))
}

fn plain_head_limit_config(port: u16, limit: Option<usize>) -> String {
    let source = plain_config(port).replacen(
        "    expected-status: 204\n",
        "    expected-status: 200\n",
        1,
    );
    limit.map_or(source.clone(), |limit| {
        source.replacen(
            "    expected-status: 200\n",
            &format!("    expected-status: 200\n    max-response-header-bytes: {limit}\n"),
            1,
        )
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn configured_response_head_ceiling_accepts_inclusive_limits_on_plain_and_trusted_tls() {
    for (limit, total) in [
        (Some(256), 256),
        (None, MAX_HEAD),
        (Some(32768), 32768),
        (Some(65536), 65536),
    ] {
        let response = response_head_of_len(total, "HTTP/1.1 200 OK");
        assert_eq!(response.len(), total);
        let peer = spawn_plain_peer(response).await;
        let source = plain_head_limit_config(peer.addr.port(), limit);
        if let Some(limit) = limit {
            assert!(source.contains(&format!("max-response-header-bytes: {limit}")));
        }
        let engine = start_engine(&source, TrustAnchors::Webpki).await;
        let before = engine.health();
        assert_eq!(
            before.groups["Auto"].completed_rounds, 0,
            "{limit:?}/{total}"
        );
        assert_eq!(
            before.groups["Auto"].nodes["upstream"].outcome,
            "NOT_YET_PROBED"
        );
        assert!(peer.captured.outer.lock().unwrap().is_empty());
        assert!(peer.captured.inner.lock().unwrap().is_empty());
        let result = timeout(IO, engine.probe_group_now("Auto"))
            .await
            .expect("on-demand head-limit probe timeout")
            .expect("on-demand head-limit probe");
        assert_eq!(result.kind, "url-test");
        assert_eq!(result.completed_rounds, 1);
        let snapshot = engine.health();
        assert_eq!(snapshot.generation, 1);
        assert_sanitized(
            &snapshot,
            &[
                "synthetic-plain-header-secret",
                "alpha  beta",
                "h.example/health",
                "X-Fill",
                "max-response-header-bytes",
            ],
        );
        let outer = peer.captured.outer.lock().unwrap().clone();
        let inner = peer.captured.inner.lock().unwrap().clone();
        assert_eq!(outer.len(), 1);
        assert_eq!(inner.len(), 1);
        assert_eq!(
            String::from_utf8(outer[0].clone()).unwrap(),
            "CONNECT h.example:80 HTTP/1.1\r\nHost: h.example:80\r\n\r\n"
        );
        assert_eq!(String::from_utf8(inner[0].clone()).unwrap(), "GET /health?probe=wire HTTP/1.1\r\nHost: h.example\r\nUser-Agent: yone-health/1\r\nAccept: */*\r\nConnection: close\r\nAuthorization: Bearer  synthetic-plain-header-secret\r\nX-Trace: alpha  beta\r\n\r\n");
        peer.captured.assert_clean();
        stop_engine(&engine).await;
        peer.close();
        let _ = peer.handle.await;
    }
    let tls_response = response_head_of_len(32768, "HTTP/1.1 200 OK");
    let tls = spawn_tls_peer(tls_response).await;
    let secure_source = secure_config(tls.addr.port()).replacen(
        "rules:\n",
        "    max-response-header-bytes: 32768\nrules:\n",
        1,
    );
    assert!(secure_source.contains("max-response-header-bytes: 32768\n"));
    let engine = start_engine(&secure_source, TrustAnchors::Custom(vec![TEST_CA.to_vec()])).await;
    let before = engine.health();
    assert_eq!(before.groups["Auto"].completed_rounds, 0);
    assert_eq!(
        before.groups["Auto"].nodes["upstream"].outcome,
        "NOT_YET_PROBED"
    );
    let result = timeout(IO, engine.probe_group_now("Auto"))
        .await
        .expect("on-demand TLS head-limit probe timeout")
        .expect("on-demand TLS head-limit probe");
    assert_eq!(result.kind, "fallback");
    let node = &result.nodes["upstream"];
    assert!(node.alive && node.latency_ms.is_some());
    assert_eq!(node.outcome, "HEALTH_OK");
    assert_eq!((node.attempts, node.consecutive_failures), (1, 0));
    let snapshot = engine.health();
    assert_eq!(snapshot.generation, 1);
    let debug = format!("{snapshot:?}");
    for private in [
        "max-response-header-bytes",
        "X-Fill",
        "synthetic-tls-header-secret",
        "tls-wire",
        "Content-Length",
    ] {
        assert!(
            !debug.contains(private),
            "TLS head-limit snapshot exposed {private}"
        );
    }
    let outer = tls.captured.outer.lock().unwrap().clone();
    let inner = tls.captured.inner.lock().unwrap().clone();
    assert_eq!((outer.len(), inner.len()), (1, 1));
    assert_eq!(
        String::from_utf8(outer[0].clone()).unwrap(),
        "CONNECT localhost:443 HTTP/1.1\r\nHost: localhost:443\r\n\r\n"
    );
    let inner = String::from_utf8(inner[0].clone()).unwrap();
    assert!(inner.starts_with("HEAD /secure/check?wire=1 HTTP/1.1\r\nHost: localhost\r\n"));
    assert!(inner.contains("X-Api-Key: synthetic-tls-header-secret\r\nX-Trace: tls-wire\r\n\r\n"));
    tls.captured.assert_clean();
    stop_engine(&engine).await;
    tls.close();
    let _ = tls.handle.await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn response_head_limit_rejects_overage_before_status_checks_and_preserves_raw_failure_accounting(
) {
    for (label, limit, total, status) in [
        (
            "default ceiling precedes status classification",
            None,
            MAX_HEAD + 1,
            "HTTP/1.1 418 Im a teapot",
        ),
        (
            "minimum explicit ceiling rejects one byte over",
            Some(256),
            257,
            "HTTP/1.1 200 OK",
        ),
        (
            "explicit ceiling rejects overage even with expected status",
            Some(32768),
            32769,
            "HTTP/1.1 200 OK",
        ),
    ] {
        let response = response_head_of_len(total, status);
        assert_eq!(response.len(), total);
        let peer = spawn_plain_peer_mode(response, false, true).await;
        let source = plain_head_limit_config(peer.addr.port(), limit);
        let engine = start_engine(&source, TrustAnchors::Webpki).await;
        let before = engine.health();
        assert_eq!(before.groups["Auto"].completed_rounds, 0, "{label}");
        assert_eq!(
            before.groups["Auto"].nodes["upstream"].outcome,
            "NOT_YET_PROBED"
        );
        assert!(peer.captured.outer.lock().unwrap().is_empty());
        let result = timeout(IO, engine.probe_group_now("Auto"))
            .await
            .unwrap_or_else(|_| panic!("{label}: probe timeout"))
            .unwrap_or_else(|error| panic!("{label}: {} {}", error.code, error.message));
        assert_eq!(result.completed_rounds, 1, "{label}");
        let node = &result.nodes["upstream"];
        assert!(!node.alive, "{label}");
        assert_eq!(node.outcome, "HEALTH_RESPONSE_TOO_LARGE", "{label}");
        assert_eq!(node.attempts, 1, "{label}");
        assert_eq!(node.consecutive_failures, 1, "{label}");
        assert!(node.latency_ms.is_none(), "{label}");
        let snapshot = engine.health();
        assert_eq!(snapshot.generation, 1, "{label}");
        assert_eq!(
            snapshot.groups["Auto"].nodes["upstream"].outcome,
            "HEALTH_RESPONSE_TOO_LARGE"
        );
        let debug = format!("{snapshot:?}");
        for private in [
            "max-response-header-bytes",
            "expected-status",
            "X-Fill",
            "synthetic-plain-header-secret",
            "alpha  beta",
            "h.example/health",
            "127.0.0.1",
        ] {
            assert!(
                !debug.contains(private),
                "{label}: snapshot exposed {private}"
            );
        }
        assert_eq!(peer.captured.outer.lock().unwrap().len(), 1, "{label}");
        assert_eq!(peer.captured.inner.lock().unwrap().len(), 1, "{label}");
        peer.captured.assert_clean();
        stop_engine(&engine).await;
        peer.close();
        let _ = peer.handle.await;
    }
    let tls_response = response_head_of_len(MAX_HEAD + 1, "HTTP/1.1 200 OK");
    let tls = spawn_tls_peer(tls_response).await;
    let engine = start_engine(
        &secure_config(tls.addr.port()),
        TrustAnchors::Custom(vec![TEST_CA.to_vec()]),
    )
    .await;
    let before = engine.health();
    assert_eq!(before.groups["Auto"].completed_rounds, 0);
    assert_eq!(
        before.groups["Auto"].nodes["upstream"].outcome,
        "NOT_YET_PROBED"
    );
    let result = timeout(IO, engine.probe_group_now("Auto"))
        .await
        .expect("on-demand TLS default head-limit failure timeout")
        .expect("on-demand TLS default head-limit failure probe");
    assert_eq!(result.kind, "fallback");
    let node = &result.nodes["upstream"];
    assert!(!node.alive && node.latency_ms.is_none());
    assert_eq!(node.outcome, "HEALTH_RESPONSE_TOO_LARGE");
    assert_eq!((node.attempts, node.consecutive_failures), (1, 1));
    let snapshot = engine.health();
    assert_eq!(snapshot.generation, 1);
    let debug = format!("{snapshot:?}");
    for private in [
        "max-response-header-bytes",
        "X-Fill",
        "synthetic-tls-header-secret",
        "tls-wire",
        "Content-Length",
    ] {
        assert!(
            !debug.contains(private),
            "TLS default head-limit snapshot exposed {private}"
        );
    }
    assert_eq!(tls.captured.outer.lock().unwrap().len(), 1);
    assert_eq!(tls.captured.inner.lock().unwrap().len(), 1);
    stop_engine(&engine).await;
    tls.close();
    let _ = tls.handle.await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mismatched_or_missing_expected_headers_fail_after_status_matching_without_leaking_assertions(
) {
    let cases = [
        (
            "missing expected header",
            "HTTP/1.1 204 No Content\r\nContent-Type: application/json; charset=utf-8\r\nX-Empty:\t \r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
            "HEALTH_HTTP_UNEXPECTED_HEADER",
        ),
        (
            "case-sensitive value mismatch",
            "HTTP/1.1 204 No Content\r\nContent-Type: application/json; charset=utf-8\r\nX-Health: Ready token\r\nX-Empty:\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
            "HEALTH_HTTP_UNEXPECTED_HEADER",
        ),
        (
            "internal whitespace mismatch",
            "HTTP/1.1 204 No Content\r\nContent-Type: application/json; charset=utf-8\r\nX-Health: Ready  Token\r\nX-Empty:\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
            "HEALTH_HTTP_UNEXPECTED_HEADER",
        ),
        (
            "conflicting duplicate response field",
            "HTTP/1.1 204 No Content\r\nContent-Type: application/json; charset=utf-8\r\nX-Health: Ready Token\r\nX-Empty:\r\nX-Health: lower-value\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
            "HEALTH_HTTP_UNEXPECTED_HEADER",
        ),
        (
            "nonempty value for empty expectation",
            "HTTP/1.1 204 No Content\r\nContent-Type: application/json; charset=utf-8\r\nX-Health: Ready Token\r\nX-Empty: unexpected\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
            "HEALTH_HTTP_UNEXPECTED_HEADER",
        ),
        (
            "status failure takes precedence over missing headers",
            "HTTP/1.1 205 Reset Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            "HEALTH_HTTP_UNEXPECTED_STATUS",
        ),
    ];
    for (label, response, expected_outcome) in cases {
        let peer = spawn_plain_peer(response).await;
        let source = plain_config(peer.addr.port()).replacen(
            "rules:\n",
            "    expected-headers:\n      X-Health: 'Ready Token'\n      content-type: 'application/json; charset=utf-8'\n      X-Empty: ''\nrules:\n",
            1,
        );
        let engine = start_engine(&source, TrustAnchors::Webpki).await;
        let result = timeout(IO, engine.probe_group_now("Auto"))
            .await
            .unwrap_or_else(|_| panic!("{label}: probe timeout"))
            .unwrap_or_else(|error| panic!("{label}: {} {}", error.code, error.message));
        assert_eq!(result.completed_rounds, 1, "{label}");
        let node = &result.nodes["upstream"];
        assert!(!node.alive, "{label}");
        assert_eq!(node.outcome, expected_outcome, "{label}");
        assert_eq!(node.attempts, 1, "{label}");
        assert_eq!(node.consecutive_failures, 1, "{label}");
        assert!(node.latency_ms.is_none(), "{label}");
        let snapshot = engine.health();
        assert_eq!(snapshot.generation, 1, "{label}");
        assert_eq!(
            snapshot.groups["Auto"].nodes["upstream"].outcome, expected_outcome,
            "{label}"
        );
        let debug = format!("{snapshot:?}");
        for private in [
            "expected-headers",
            "expected_headers",
            "X-Health",
            "x-health",
            "content-type",
            "X-Empty",
            "Ready Token",
            "application/json",
            "unexpected",
            "lower-value",
        ] {
            assert!(
                !debug.contains(private),
                "{label}: snapshot exposed {private}"
            );
        }
        assert_eq!(peer.captured.outer.lock().unwrap().len(), 1, "{label}");
        assert_eq!(peer.captured.inner.lock().unwrap().len(), 1, "{label}");
        peer.captured.assert_clean();
        stop_engine(&engine).await;
        peer.close();
        let _ = peer.handle.await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn options_probe_is_exact_on_plain_and_trusted_tls_peers_and_remains_on_demand() {
    let plain = spawn_plain_peer(
        "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
    )
    .await;
    let plain_source = plain_config(plain.addr.port());
    assert!(plain_source.contains("    method: GET\n"));
    let plain_source = plain_source.replacen("    method: GET\n", "    method: OPTIONS\n", 1);
    let engine = start_engine(&plain_source, TrustAnchors::Webpki).await;
    let before = engine.health();
    assert_eq!(before.groups["Auto"].completed_rounds, 0);
    assert_eq!(
        before.groups["Auto"].nodes["upstream"].outcome,
        "NOT_YET_PROBED"
    );
    assert!(plain.captured.outer.lock().unwrap().is_empty());
    assert!(plain.captured.inner.lock().unwrap().is_empty());
    let result = timeout(IO, engine.probe_group_now("Auto"))
        .await
        .expect("on-demand plain OPTIONS probe timeout")
        .expect("on-demand plain OPTIONS probe");
    assert_eq!(result.completed_rounds, 1);
    assert_sanitized(
        &engine.health(),
        &[
            "synthetic-plain-header-secret",
            "alpha  beta",
            "h.example/health",
            "127.0.0.1",
        ],
    );
    let outer = plain.captured.outer.lock().unwrap().clone();
    let inner = plain.captured.inner.lock().unwrap().clone();
    assert_eq!(outer.len(), 1);
    assert_eq!(inner.len(), 1);
    assert_eq!(
        String::from_utf8(outer[0].clone()).unwrap(),
        "CONNECT h.example:80 HTTP/1.1\r\nHost: h.example:80\r\n\r\n"
    );
    assert_eq!(
        String::from_utf8(inner[0].clone()).unwrap(),
        "OPTIONS /health?probe=wire HTTP/1.1\r\nHost: h.example\r\nUser-Agent: yone-health/1\r\nAccept: */*\r\nConnection: close\r\nAuthorization: Bearer  synthetic-plain-header-secret\r\nX-Trace: alpha  beta\r\n\r\n"
    );
    plain.captured.assert_clean();
    stop_engine(&engine).await;
    plain.close();
    let _ = plain.handle.await;

    let tls =
        spawn_tls_peer("HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
    let secure_source = secure_config(tls.addr.port());
    assert!(secure_source.contains("    method: HEAD\n"));
    let secure_source = secure_source.replacen("    method: HEAD\n", "    method: OPTIONS\n", 1);
    let engine = start_engine(&secure_source, TrustAnchors::Custom(vec![TEST_CA.to_vec()])).await;
    let before = engine.health();
    assert_eq!(before.groups["Auto"].completed_rounds, 0);
    assert_eq!(
        before.groups["Auto"].nodes["upstream"].outcome,
        "NOT_YET_PROBED"
    );
    assert!(tls.captured.outer.lock().unwrap().is_empty());
    assert!(tls.captured.inner.lock().unwrap().is_empty());
    let result = timeout(IO, engine.probe_group_now("Auto"))
        .await
        .expect("on-demand TLS OPTIONS probe timeout")
        .expect("on-demand TLS OPTIONS probe");
    assert_eq!(result.kind, "fallback");
    assert_eq!(result.completed_rounds, 1);
    assert_sanitized(
        &engine.health(),
        &[
            "synthetic-tls-header-secret",
            "tls-wire",
            "localhost/secure/check",
            "127.0.0.1",
        ],
    );
    let outer = tls.captured.outer.lock().unwrap().clone();
    let inner = tls.captured.inner.lock().unwrap().clone();
    assert_eq!(outer.len(), 1);
    assert_eq!(inner.len(), 1);
    assert_eq!(
        String::from_utf8(outer[0].clone()).unwrap(),
        "CONNECT localhost:443 HTTP/1.1\r\nHost: localhost:443\r\n\r\n"
    );
    // Decrypted observation at the explicitly trusted synthetic TLS peer.
    assert_eq!(
        String::from_utf8(inner[0].clone()).unwrap(),
        "OPTIONS /secure/check?wire=1 HTTP/1.1\r\nHost: localhost\r\nUser-Agent: yone-health/1\r\nAccept: */*\r\nConnection: close\r\nX-Api-Key: synthetic-tls-header-secret\r\nX-Trace: tls-wire\r\n\r\n"
    );
    tls.captured.assert_clean();
    stop_engine(&engine).await;
    tls.close();
    let _ = tls.handle.await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn post_probe_adds_fixed_zero_content_length_on_plain_and_trusted_tls_peers_and_remains_on_demand(
) {
    let plain = spawn_plain_peer(
        "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
    )
    .await;
    let plain_source = plain_config(plain.addr.port());
    assert!(plain_source.contains("    method: GET\n"));
    let plain_source = plain_source.replacen("    method: GET\n", "    method: POST\n", 1);
    let engine = start_engine(&plain_source, TrustAnchors::Webpki).await;
    let before = engine.health();
    assert_eq!(before.groups["Auto"].completed_rounds, 0);
    assert_eq!(
        before.groups["Auto"].nodes["upstream"].outcome,
        "NOT_YET_PROBED"
    );
    assert!(plain.captured.outer.lock().unwrap().is_empty());
    assert!(plain.captured.inner.lock().unwrap().is_empty());
    let result = timeout(IO, engine.probe_group_now("Auto"))
        .await
        .expect("on-demand plain POST probe timeout")
        .expect("on-demand plain POST probe");
    assert_eq!(result.completed_rounds, 1);
    let snapshot = engine.health();
    assert_sanitized(
        &snapshot,
        &[
            "synthetic-plain-header-secret",
            "alpha  beta",
            "h.example/health",
            "127.0.0.1",
        ],
    );
    let node = &snapshot.groups["Auto"].nodes["upstream"];
    assert!(node.alive);
    assert_eq!(node.outcome, "HEALTH_OK");
    assert_eq!(node.attempts, 1);
    assert_eq!(node.consecutive_failures, 0);
    assert!(node.latency_ms.is_some());
    let outer = plain.captured.outer.lock().unwrap().clone();
    let inner = plain.captured.inner.lock().unwrap().clone();
    assert_eq!(outer.len(), 1);
    assert_eq!(inner.len(), 1);
    assert_eq!(
        String::from_utf8(outer[0].clone()).unwrap(),
        "CONNECT h.example:80 HTTP/1.1\r\nHost: h.example:80\r\n\r\n"
    );
    assert_eq!(
        String::from_utf8(inner[0].clone()).unwrap(),
        "POST /health?probe=wire HTTP/1.1\r\nHost: h.example\r\nUser-Agent: yone-health/1\r\nAccept: */*\r\nConnection: close\r\nContent-Length: 0\r\nAuthorization: Bearer  synthetic-plain-header-secret\r\nX-Trace: alpha  beta\r\n\r\n"
    );
    plain.captured.assert_clean();
    stop_engine(&engine).await;
    plain.close();
    let _ = plain.handle.await;

    let tls =
        spawn_tls_peer("HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
    let secure_source = secure_config(tls.addr.port());
    assert!(secure_source.contains("    method: HEAD\n"));
    let secure_source = secure_source.replacen("    method: HEAD\n", "    method: POST\n", 1);
    let engine = start_engine(&secure_source, TrustAnchors::Custom(vec![TEST_CA.to_vec()])).await;
    let before = engine.health();
    assert_eq!(before.groups["Auto"].completed_rounds, 0);
    assert_eq!(
        before.groups["Auto"].nodes["upstream"].outcome,
        "NOT_YET_PROBED"
    );
    assert!(tls.captured.outer.lock().unwrap().is_empty());
    assert!(tls.captured.inner.lock().unwrap().is_empty());
    let result = timeout(IO, engine.probe_group_now("Auto"))
        .await
        .expect("on-demand TLS POST probe timeout")
        .expect("on-demand TLS POST probe");
    assert_eq!(result.kind, "fallback");
    assert_eq!(result.completed_rounds, 1);
    let snapshot = engine.health();
    assert_sanitized(
        &snapshot,
        &[
            "synthetic-tls-header-secret",
            "tls-wire",
            "localhost/secure/check",
            "127.0.0.1",
        ],
    );
    let node = &snapshot.groups["Auto"].nodes["upstream"];
    assert!(node.alive);
    assert_eq!(node.outcome, "HEALTH_OK");
    assert_eq!(node.attempts, 1);
    assert_eq!(node.consecutive_failures, 0);
    assert!(node.latency_ms.is_some());
    let outer = tls.captured.outer.lock().unwrap().clone();
    let inner = tls.captured.inner.lock().unwrap().clone();
    assert_eq!(outer.len(), 1);
    assert_eq!(inner.len(), 1);
    assert_eq!(
        String::from_utf8(outer[0].clone()).unwrap(),
        "CONNECT localhost:443 HTTP/1.1\r\nHost: localhost:443\r\n\r\n"
    );
    // Decrypted observation at the explicitly trusted synthetic TLS peer.
    assert_eq!(
        String::from_utf8(inner[0].clone()).unwrap(),
        "POST /secure/check?wire=1 HTTP/1.1\r\nHost: localhost\r\nUser-Agent: yone-health/1\r\nAccept: */*\r\nConnection: close\r\nContent-Length: 0\r\nX-Api-Key: synthetic-tls-header-secret\r\nX-Trace: tls-wire\r\n\r\n"
    );
    tls.captured.assert_clean();
    stop_engine(&engine).await;
    tls.close();
    let _ = tls.handle.await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn on_demand_https_probe_sends_custom_headers_inside_explicitly_trusted_tls() {
    let peer =
        spawn_tls_peer("HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
    let engine = start_engine(
        &secure_config(peer.addr.port()),
        TrustAnchors::Custom(vec![TEST_CA.to_vec()]),
    )
    .await;
    let result = timeout(IO, engine.probe_group_now("Auto"))
        .await
        .expect("on-demand HTTPS probe timeout")
        .expect("on-demand HTTPS probe");
    assert_eq!(result.kind, "fallback");
    assert_eq!(result.completed_rounds, 1);
    let node = &result.nodes["upstream"];
    assert!(node.alive && node.latency_ms.is_some());
    assert_eq!(node.outcome, "HEALTH_OK");
    assert_eq!((node.attempts, node.consecutive_failures), (1, 0));
    let snapshot = engine.health();
    assert_eq!(snapshot.generation, 1);
    assert_sanitized(
        &snapshot,
        &[
            "synthetic-tls-header-secret",
            "tls-wire",
            "localhost/secure/check",
            "127.0.0.1",
        ],
    );

    let outer = peer.captured.outer.lock().unwrap().clone();
    let inner = peer.captured.inner.lock().unwrap().clone();
    assert_eq!(outer.len(), 1);
    assert_eq!(inner.len(), 1);
    assert_eq!(
        String::from_utf8(outer[0].clone()).unwrap(),
        "CONNECT localhost:443 HTTP/1.1\r\nHost: localhost:443\r\n\r\n"
    );
    // This is the decrypted synthetic TLS server's observation of the inner
    // probe, not a wire capture of plaintext outside TLS.
    assert_eq!(
        String::from_utf8(inner[0].clone()).unwrap(),
        "HEAD /secure/check?wire=1 HTTP/1.1\r\nHost: localhost\r\nUser-Agent: yone-health/1\r\nAccept: */*\r\nConnection: close\r\nX-Api-Key: synthetic-tls-header-secret\r\nX-Trace: tls-wire\r\n\r\n"
    );
    peer.captured.assert_clean();
    stop_engine(&engine).await;
    peer.close();
    let _ = peer.handle.await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mismatched_or_unframed_expected_bodies_fail_after_status_and_header_checks() {
    let expected = "expected-secret-body";
    assert_eq!(expected.len(), 20);
    let n = expected.len();
    let wrong_same_length = format!("{}BODY", &expected[..n - 4]);
    assert_eq!(wrong_same_length.len(), n);
    let cases = vec![
        (
            "status assertion precedes mismatched headers and invalid framing",
            "HTTP/1.1 201 Created\r\nX-Health: wrong-header-value\r\nTransfer-Encoding: chunked\r\n\r\nnot-the-body".to_string(),
            "HEALTH_HTTP_UNEXPECTED_STATUS",
        ),
        (
            "header assertion precedes invalid framing and mismatched body",
            format!("HTTP/1.1 200 OK\r\nX-Health: wrong-header-value\r\nTransfer-Encoding: chunked\r\nContent-Length: {n}\r\n\r\n{expected}"),
            "HEALTH_HTTP_UNEXPECTED_HEADER",
        ),
        (
            "transfer-encoding rejects even beside matching content-length",
            format!("HTTP/1.1 200 OK\r\nX-Health: ready-header\r\nTransfer-Encoding: chunked\r\nContent-Length: {n}\r\n\r\n{expected}"),
            "HEALTH_RESPONSE_UNSUPPORTED_FRAMING",
        ),
        (
            "missing content-length is unsupported framing",
            format!("HTTP/1.1 200 OK\r\nX-Health: ready-header\r\n\r\n{expected}"),
            "HEALTH_RESPONSE_UNSUPPORTED_FRAMING",
        ),
        (
            "duplicate content-length is invalid",
            format!("HTTP/1.1 200 OK\r\nX-Health: ready-header\r\nContent-Length: {n}\r\nContent-Length: {n}\r\n\r\n{expected}"),
            "HEALTH_INVALID_RESPONSE",
        ),
        (
            "signed content-length is invalid",
            format!("HTTP/1.1 200 OK\r\nX-Health: ready-header\r\nContent-Length: +{n}\r\n\r\n{expected}"),
            "HEALTH_INVALID_RESPONSE",
        ),
        (
            "overflowing content-length is invalid",
            format!("HTTP/1.1 200 OK\r\nX-Health: ready-header\r\nContent-Length: 18446744073709551616\r\n\r\n{expected}"),
            "HEALTH_INVALID_RESPONSE",
        ),
        (
            "declared shorter than configured body fails without reading",
            format!("HTTP/1.1 200 OK\r\nX-Health: ready-header\r\nContent-Length: {}\r\n\r\n{expected}", n - 1),
            "HEALTH_HTTP_UNEXPECTED_BODY",
        ),
        (
            "declared longer than configured body fails without reading",
            format!("HTTP/1.1 200 OK\r\nX-Health: ready-header\r\nContent-Length: {}\r\n\r\n{expected}", n + 1),
            "HEALTH_HTTP_UNEXPECTED_BODY",
        ),
        (
            "declared length matches but entity differs in case",
            format!("HTTP/1.1 200 OK\r\nX-Health: ready-header\r\nContent-Length: {n}\r\n\r\n{wrong_same_length}"),
            "HEALTH_HTTP_UNEXPECTED_BODY",
        ),
        (
            "early EOF before declared length is incomplete",
            format!("HTTP/1.1 200 OK\r\nX-Health: ready-header\r\nContent-Length: {n}\r\n\r\n{}", &expected[..n - 1]),
            "HEALTH_INCOMPLETE_BODY",
        ),
    ];
    for (label, response, expected_outcome) in cases {
        let peer = spawn_plain_peer(response).await;
        let source = plain_config(peer.addr.port())
            .replacen("    expected-status: 204\n", "    expected-status: 200\n", 1)
            .replacen(
                "rules:\n",
                "    expected-headers:\n      X-Health: ready-header\n    expected-body: 'expected-secret-body'\nrules:\n",
                1,
            );
        let engine = start_engine(&source, TrustAnchors::Webpki).await;
        let before = engine.health();
        assert_eq!(before.groups["Auto"].completed_rounds, 0, "{label}");
        assert_eq!(
            before.groups["Auto"].nodes["upstream"].outcome, "NOT_YET_PROBED",
            "{label}"
        );
        assert!(peer.captured.outer.lock().unwrap().is_empty(), "{label}");
        assert!(peer.captured.inner.lock().unwrap().is_empty(), "{label}");
        let result = timeout(IO, engine.probe_group_now("Auto"))
            .await
            .unwrap_or_else(|_| panic!("{label}: probe timeout"))
            .unwrap_or_else(|error| panic!("{label}: {} {}", error.code, error.message));
        assert_eq!(result.completed_rounds, 1, "{label}");
        let node = &result.nodes["upstream"];
        assert!(!node.alive, "{label}");
        assert_eq!(node.outcome, expected_outcome, "{label}");
        assert_eq!(node.attempts, 1, "{label}");
        assert_eq!(node.consecutive_failures, 1, "{label}");
        assert!(node.latency_ms.is_none(), "{label}");
        let snapshot = engine.health();
        assert_eq!(snapshot.generation, 1, "{label}");
        assert_eq!(
            snapshot.groups["Auto"].nodes["upstream"].outcome, expected_outcome,
            "{label}"
        );
        let debug = format!("{snapshot:?}");
        for private in [
            "expected-body",
            "expected_body",
            "expected-headers",
            "expected_headers",
            "expected-secret",
            "expected-secret-BODY",
            "expected-secret-bod",
            "ready-header",
            "wrong-header-value",
            "X-Health",
            "x-health",
            "not-the-body",
        ] {
            assert!(
                !debug.contains(private),
                "{label}: snapshot exposed {private}"
            );
        }
        assert_eq!(peer.captured.outer.lock().unwrap().len(), 1, "{label}");
        assert_eq!(peer.captured.inner.lock().unwrap().len(), 1, "{label}");
        peer.captured.assert_clean();
        stop_engine(&engine).await;
        peer.close();
        let _ = peer.handle.await;
    }

    let tls_expected = "tls-expected-ok";
    let tls_wrong = "tls-expected-NO";
    assert_eq!(tls_expected.len(), tls_wrong.len());
    let tls_response = format!(
        "HTTP/1.1 200 OK\r\nX-Health: tls-ready\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        tls_expected.len(),
        tls_wrong,
    );
    let tls = spawn_tls_peer(tls_response).await;
    let secure_source = secure_config(tls.addr.port())
        .replacen("    method: HEAD\n", "    method: GET\n", 1)
        .replacen(
            "rules:\n",
            "    expected-headers:\n      X-Health: tls-ready\n    expected-body: 'tls-expected-ok'\nrules:\n",
            1,
        );
    let engine = start_engine(&secure_source, TrustAnchors::Custom(vec![TEST_CA.to_vec()])).await;
    let before = engine.health();
    assert_eq!(before.groups["Auto"].completed_rounds, 0);
    assert!(tls.captured.outer.lock().unwrap().is_empty());
    assert!(tls.captured.inner.lock().unwrap().is_empty());
    let result = timeout(IO, engine.probe_group_now("Auto"))
        .await
        .expect("on-demand TLS body mismatch timeout")
        .expect("on-demand TLS body mismatch probe");
    assert_eq!(result.completed_rounds, 1);
    let node = &result.nodes["upstream"];
    assert!(!node.alive && node.latency_ms.is_none());
    assert_eq!(node.outcome, "HEALTH_HTTP_UNEXPECTED_BODY");
    assert_eq!((node.attempts, node.consecutive_failures), (1, 1));
    let snapshot = engine.health();
    assert_eq!(snapshot.generation, 1);
    let debug = format!("{snapshot:?}");
    for private in [
        "expected-body",
        "expected_body",
        "expected-headers",
        "expected_headers",
        "tls-expected-ok",
        "tls-expected-NO",
        "tls-ready",
        "X-Health",
        "synthetic-tls-header-secret",
        "tls-wire",
    ] {
        assert!(!debug.contains(private), "TLS snapshot exposed {private}");
    }
    assert_eq!(tls.captured.outer.lock().unwrap().len(), 1);
    assert_eq!(tls.captured.inner.lock().unwrap().len(), 1);
    tls.captured.assert_clean();
    stop_engine(&engine).await;
    tls.close();
    let _ = tls.handle.await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn configured_post_request_bodies_reach_plain_and_trusted_tls_peers_once_without_snapshot_leaks(
) {
    let plain_body = "  {\"probe\":\"secret-request-body-é\"}  ";
    let plain_peer = spawn_plain_peer(
        "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
    )
    .await;
    let plain_source = plain_config(plain_peer.addr.port())
        .replacen("    method: GET\n", "    method: POST\n", 1)
        .replacen(
            "    lazy: true\n",
            &format!("    lazy: true\n    request-body: '{plain_body}'\n"),
            1,
        );
    let engine = start_engine(&plain_source, TrustAnchors::Webpki).await;
    let before = engine.health();
    assert_eq!(before.groups["Auto"].completed_rounds, 0);
    assert_eq!(
        before.groups["Auto"].nodes["upstream"].outcome,
        "NOT_YET_PROBED"
    );
    assert!(plain_peer.captured.outer.lock().unwrap().is_empty());
    assert!(plain_peer.captured.inner.lock().unwrap().is_empty());
    let result = timeout(IO, engine.probe_group_now("Auto"))
        .await
        .expect("plain request-body probe timeout")
        .expect("plain request-body probe");
    assert_eq!(result.kind, "url-test");
    assert_eq!(result.completed_rounds, 1);
    let node = &result.nodes["upstream"];
    assert!(node.alive && node.latency_ms.is_some());
    assert_eq!(node.outcome, "HEALTH_OK");
    assert_eq!((node.attempts, node.consecutive_failures), (1, 0));
    let snapshot = engine.health();
    assert_eq!(snapshot.generation, 1);
    assert_sanitized(
        &snapshot,
        &[
            "synthetic-plain-header-secret",
            "alpha  beta",
            "secret-request-body-é",
            "probe",
            "request-body",
            "request_body",
            "Content-Length",
        ],
    );
    let outer = plain_peer.captured.outer.lock().unwrap().clone();
    let inner = plain_peer.captured.inner.lock().unwrap().clone();
    assert_eq!((outer.len(), inner.len()), (1, 1));
    assert_eq!(
        String::from_utf8(outer[0].clone()).unwrap(),
        "CONNECT h.example:80 HTTP/1.1\r\nHost: h.example:80\r\n\r\n"
    );
    let mut expected = format!("POST /health?probe=wire HTTP/1.1\r\nHost: h.example\r\nUser-Agent: yone-health/1\r\nAccept: */*\r\nConnection: close\r\nContent-Length: {}\r\nAuthorization: Bearer  synthetic-plain-header-secret\r\nX-Trace: alpha  beta\r\n\r\n", plain_body.len()).into_bytes();
    expected.extend_from_slice(plain_body.as_bytes());
    assert_eq!(inner[0], expected);
    plain_peer.captured.assert_clean();
    stop_engine(&engine).await;
    plain_peer.close();
    let _ = plain_peer.handle.await;

    let tls_body = "tls-request-body-é!\nnext\tline";
    let yaml_body = "tls-request-body-é!\\nnext\\tline";
    let tls_peer = spawn_tls_peer(
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
    )
    .await;
    let secure_source = secure_config(tls_peer.addr.port())
        .replacen("    method: HEAD\n", "    method: POST\n", 1)
        .replacen(
            "    lazy: true\n",
            &format!("    lazy: true\n    request-body: \"{yaml_body}\"\n"),
            1,
        );
    let engine = start_engine(&secure_source, TrustAnchors::Custom(vec![TEST_CA.to_vec()])).await;
    let before = engine.health();
    assert_eq!(before.groups["Auto"].completed_rounds, 0);
    assert_eq!(
        before.groups["Auto"].nodes["upstream"].outcome,
        "NOT_YET_PROBED"
    );
    assert!(tls_peer.captured.outer.lock().unwrap().is_empty());
    assert!(tls_peer.captured.inner.lock().unwrap().is_empty());
    let result = timeout(IO, engine.probe_group_now("Auto"))
        .await
        .expect("TLS request-body probe timeout")
        .expect("TLS request-body probe");
    assert_eq!(result.kind, "fallback");
    assert_eq!(result.completed_rounds, 1);
    let node = &result.nodes["upstream"];
    assert!(node.alive && node.latency_ms.is_some());
    assert_eq!(node.outcome, "HEALTH_OK");
    assert_eq!((node.attempts, node.consecutive_failures), (1, 0));
    let snapshot = engine.health();
    assert_eq!(snapshot.generation, 1);
    assert_sanitized(
        &snapshot,
        &[
            "synthetic-tls-header-secret",
            "tls-wire",
            "tls-request-body",
            "next",
            "request-body",
            "request_body",
            "Content-Length",
        ],
    );
    let outer = tls_peer.captured.outer.lock().unwrap().clone();
    let inner = tls_peer.captured.inner.lock().unwrap().clone();
    assert_eq!((outer.len(), inner.len()), (1, 1));
    assert_eq!(
        String::from_utf8(outer[0].clone()).unwrap(),
        "CONNECT localhost:443 HTTP/1.1\r\nHost: localhost:443\r\n\r\n"
    );
    let mut expected = format!("POST /secure/check?wire=1 HTTP/1.1\r\nHost: localhost\r\nUser-Agent: yone-health/1\r\nAccept: */*\r\nConnection: close\r\nContent-Length: {}\r\nX-Api-Key: synthetic-tls-header-secret\r\nX-Trace: tls-wire\r\n\r\n", tls_body.len()).into_bytes();
    expected.extend_from_slice(tls_body.as_bytes());
    assert_eq!(inner[0], expected);
    tls_peer.captured.assert_clean();
    stop_engine(&engine).await;
    tls_peer.close();
    let _ = tls_peer.handle.await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn failed_post_probe_sends_configured_body_once_and_keeps_raw_failure_accounting_without_leaks(
) {
    let body = "secret-negative-request-body-é";
    let peer = spawn_plain_peer(
        "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
    )
    .await;
    let source = plain_config(peer.addr.port())
        .replacen("    method: GET\n", "    method: POST\n", 1)
        .replacen(
            "    lazy: true\n",
            &format!("    lazy: true\n    request-body: '{body}'\n"),
            1,
        );
    let engine = start_engine(&source, TrustAnchors::Webpki).await;
    let before = engine.health();
    assert_eq!(before.groups["Auto"].completed_rounds, 0);
    assert!(peer.captured.outer.lock().unwrap().is_empty());
    assert!(peer.captured.inner.lock().unwrap().is_empty());
    let result = timeout(IO, engine.probe_group_now("Auto"))
        .await
        .expect("failed POST request-body probe timeout")
        .expect("failed POST request-body probe");
    assert_eq!(result.completed_rounds, 1);
    let node = &result.nodes["upstream"];
    assert!(!node.alive && node.latency_ms.is_none());
    assert_eq!(node.outcome, "HEALTH_HTTP_UNEXPECTED_STATUS");
    assert_eq!((node.attempts, node.consecutive_failures), (1, 1));
    let snapshot = engine.health();
    assert_eq!(snapshot.generation, 1);
    let debug = format!("{snapshot:?}");
    for private in [
        "secret-negative-request-body-é",
        "secret-negative-request-body",
        "request-body",
        "request_body",
        "Content-Length",
        "synthetic-plain-header-secret",
        "alpha  beta",
    ] {
        assert!(
            !debug.contains(private),
            "failed POST snapshot exposed {private}"
        );
    }
    let outer = peer.captured.outer.lock().unwrap().clone();
    let inner = peer.captured.inner.lock().unwrap().clone();
    assert_eq!((outer.len(), inner.len()), (1, 1));
    let mut expected = format!("POST /health?probe=wire HTTP/1.1\r\nHost: h.example\r\nUser-Agent: yone-health/1\r\nAccept: */*\r\nConnection: close\r\nContent-Length: {}\r\nAuthorization: Bearer  synthetic-plain-header-secret\r\nX-Trace: alpha  beta\r\n\r\n", body.len()).into_bytes();
    expected.extend_from_slice(body.as_bytes());
    assert_eq!(inner[0], expected);
    assert_eq!(
        inner[0]
            .windows(body.len())
            .filter(|window| *window == body.as_bytes())
            .count(),
        1
    );
    peer.captured.assert_clean();
    stop_engine(&engine).await;
    peer.close();
    let _ = peer.handle.await;
}

fn plain_field_limit_config(port: u16, limit: usize, extra: &str) -> String {
    let additions = format!("    max-response-header-fields: {limit}\n{extra}");
    plain_config(port).replacen("rules:\n", &format!("{additions}rules:\n"), 1)
}

fn plain_fields_response(status: &str, fields: &[String]) -> String {
    let mut response = format!("HTTP/1.1 {status}\r\n");
    for field in fields {
        response.push_str(field);
        response.push_str("\r\n");
    }
    response.push_str("\r\n");
    response
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn response_header_field_ceiling_accepts_equal_counts_on_plain_and_trusted_tls_without_wire_changes(
) {
    let plain_response = "HTTP/1.1 204 No Content\r\nX-One: alpha\r\nX-Two: beta\r\n\r\n";
    let peer = spawn_plain_peer(plain_response).await;
    let source = plain_field_limit_config(peer.addr.port(), 2, "");
    assert!(source.contains("    max-response-header-fields: 2\nrules:\n"));
    let engine = start_engine(&source, TrustAnchors::Webpki).await;
    let before = engine.health();
    assert_eq!(before.groups["Auto"].completed_rounds, 0);
    assert_eq!(
        before.groups["Auto"].nodes["upstream"].outcome,
        "NOT_YET_PROBED"
    );
    assert!(peer.captured.outer.lock().unwrap().is_empty());
    assert!(peer.captured.inner.lock().unwrap().is_empty());
    let result = timeout(IO, engine.probe_group_now("Auto"))
        .await
        .expect("plain field-limit probe timeout")
        .expect("plain field-limit probe");
    assert_eq!(result.kind, "url-test");
    assert_eq!(result.completed_rounds, 1);
    let snapshot = engine.health();
    assert_eq!(snapshot.generation, 1);
    assert_sanitized(
        &snapshot,
        &[
            "synthetic-plain-header-secret",
            "alpha  beta",
            "h.example/health",
            "max-response-header-fields",
            "max_response_header_fields",
            "X-One",
            "X-Two",
            "X-Health",
        ],
    );
    let outer = peer.captured.outer.lock().unwrap().clone();
    let inner = peer.captured.inner.lock().unwrap().clone();
    assert_eq!(outer.len(), 1);
    assert_eq!(inner.len(), 1);
    assert_eq!(
        String::from_utf8(outer[0].clone()).unwrap(),
        "CONNECT h.example:80 HTTP/1.1\r\nHost: h.example:80\r\n\r\n"
    );
    assert_eq!(
        String::from_utf8(inner[0].clone()).unwrap(),
        "GET /health?probe=wire HTTP/1.1\r\nHost: h.example\r\nUser-Agent: yone-health/1\r\nAccept: */*\r\nConnection: close\r\nAuthorization: Bearer  synthetic-plain-header-secret\r\nX-Trace: alpha  beta\r\n\r\n"
    );
    peer.captured.assert_clean();
    stop_engine(&engine).await;
    peer.close();
    let _ = peer.handle.await;

    // Three parsed fields equal the explicit limit; the kept-open TLS peer
    // proves completion does not wait for connection close.
    let tls = spawn_held_tls_peer(
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nX-One: one\r\nContent-Length: 0\r\n\r\n",
    )
    .await;
    let secure_source = secure_config(tls.addr.port()).replacen(
        "rules:\n",
        "    max-response-header-fields: 3\nrules:\n",
        1,
    );
    assert!(secure_source.contains("    max-response-header-fields: 3\nrules:\n"));
    let engine = start_engine(&secure_source, TrustAnchors::Custom(vec![TEST_CA.to_vec()])).await;
    let before = engine.health();
    assert_eq!(before.groups["Auto"].completed_rounds, 0);
    assert_eq!(
        before.groups["Auto"].nodes["upstream"].outcome,
        "NOT_YET_PROBED"
    );
    assert!(tls.captured.outer.lock().unwrap().is_empty());
    assert!(tls.captured.inner.lock().unwrap().is_empty());
    let result = timeout(IO, engine.probe_group_now("Auto"))
        .await
        .expect("TLS field-limit probe timeout")
        .expect("TLS field-limit probe");
    assert_eq!(result.kind, "fallback");
    assert_eq!(result.completed_rounds, 1);
    let node = &result.nodes["upstream"];
    assert!(node.alive && node.latency_ms.is_some());
    assert_eq!(node.outcome, "HEALTH_OK");
    assert_eq!((node.attempts, node.consecutive_failures), (1, 0));
    let snapshot = engine.health();
    assert_eq!(snapshot.generation, 1);
    let debug = format!("{snapshot:?}");
    for private in [
        "max-response-header-fields",
        "max_response_header_fields",
        "Content-Type",
        "X-One",
        "synthetic-tls-header-secret",
        "tls-wire",
    ] {
        assert!(
            !debug.contains(private),
            "TLS field-limit snapshot exposed {private}"
        );
    }
    let outer = tls.captured.outer.lock().unwrap().clone();
    let inner = tls.captured.inner.lock().unwrap().clone();
    assert_eq!((outer.len(), inner.len()), (1, 1));
    assert_eq!(
        String::from_utf8(outer[0].clone()).unwrap(),
        "CONNECT localhost:443 HTTP/1.1\r\nHost: localhost:443\r\n\r\n"
    );
    assert_eq!(
        String::from_utf8(inner[0].clone()).unwrap(),
        "HEAD /secure/check?wire=1 HTTP/1.1\r\nHost: localhost\r\nUser-Agent: yone-health/1\r\nAccept: */*\r\nConnection: close\r\nX-Api-Key: synthetic-tls-header-secret\r\nX-Trace: tls-wire\r\n\r\n"
    );
    tls.captured.assert_clean();
    stop_engine(&engine).await;
    tls.close();
    let _ = tls.handle.await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn response_header_field_overage_fails_closed_before_status_or_header_assertions_without_leaks(
) {
    let header_check = "    expected-headers:\n      X-First: expected\n";
    let byte_check = "    max-response-header-bytes: 256\n";
    let oversized = vec![
        "X-First: one".to_owned(),
        "X-Second: two".to_owned(),
        format!("X-Fill: {}", "h".repeat(260)),
    ];
    let cases = [
        (
            "matching status with one extra field",
            1usize,
            "",
            plain_fields_response(
                "204 No Content",
                &["X-First: one".to_owned(), "X-Second: two".to_owned()],
            ),
            "HEALTH_RESPONSE_TOO_MANY_HEADERS",
        ),
        (
            "field ceiling precedes expected-status mismatch",
            1,
            "",
            plain_fields_response(
                "503 Service Unavailable",
                &["X-First: one".to_owned(), "X-Second: two".to_owned()],
            ),
            "HEALTH_RESPONSE_TOO_MANY_HEADERS",
        ),
        (
            "within field ceiling reaches expected-header assertion",
            1,
            header_check,
            plain_fields_response("204 No Content", &["X-First: wrong".to_owned()]),
            "HEALTH_HTTP_UNEXPECTED_HEADER",
        ),
        (
            "field ceiling precedes expected-header mismatch",
            1,
            header_check,
            plain_fields_response(
                "204 No Content",
                &["X-First: wrong".to_owned(), "X-Second: two".to_owned()],
            ),
            "HEALTH_RESPONSE_TOO_MANY_HEADERS",
        ),
        (
            "byte ceiling precedes field ceiling",
            1,
            byte_check,
            plain_fields_response("204 No Content", &oversized),
            "HEALTH_RESPONSE_TOO_LARGE",
        ),
    ];
    for (label, limit, extra, response, expected_outcome) in cases {
        let peer = spawn_held_plain_peer(response).await;
        let source = plain_field_limit_config(peer.addr.port(), limit, extra);
        let engine = start_engine(&source, TrustAnchors::Webpki).await;
        let before = engine.health();
        assert_eq!(before.groups["Auto"].completed_rounds, 0, "{label}");
        assert_eq!(
            before.groups["Auto"].nodes["upstream"].outcome, "NOT_YET_PROBED",
            "{label}"
        );
        assert!(peer.captured.outer.lock().unwrap().is_empty(), "{label}");
        assert!(peer.captured.inner.lock().unwrap().is_empty(), "{label}");
        let result = timeout(IO, engine.probe_group_now("Auto"))
            .await
            .unwrap_or_else(|_| panic!("{label}: probe timeout"))
            .unwrap_or_else(|error| panic!("{label}: {} {}", error.code, error.message));
        assert_eq!(result.completed_rounds, 1, "{label}");
        let node = &result.nodes["upstream"];
        assert!(!node.alive, "{label}");
        assert_eq!(node.outcome, expected_outcome, "{label}");
        assert_eq!(node.attempts, 1, "{label}");
        assert_eq!(node.consecutive_failures, 1, "{label}");
        assert!(node.latency_ms.is_none(), "{label}");
        let snapshot = engine.health();
        assert_eq!(snapshot.generation, 1, "{label}");
        assert_eq!(
            snapshot.groups["Auto"].nodes["upstream"].outcome, expected_outcome,
            "{label}"
        );
        let debug = format!("{snapshot:?}");
        for private in [
            "max-response-header-fields",
            "max_response_header_fields",
            "max-response-header-bytes",
            "max_response_header_bytes",
            "X-First",
            "X-Second",
            "X-Fill",
            "synthetic-plain-header-secret",
            "alpha  beta",
            "h.example/health",
        ] {
            assert!(
                !debug.contains(private),
                "{label}: snapshot exposed {private}"
            );
        }
        assert_eq!(peer.captured.outer.lock().unwrap().len(), 1, "{label}");
        assert_eq!(peer.captured.inner.lock().unwrap().len(), 1, "{label}");
        peer.captured.assert_clean();
        stop_engine(&engine).await;
        peer.close();
        let _ = peer.handle.await;
    }

    let tls =
        spawn_held_tls_peer("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nX-One: alpha\r\n\r\n")
            .await;
    let secure_source = secure_config(tls.addr.port()).replacen(
        "rules:\n",
        "    max-response-header-fields: 1\nrules:\n",
        1,
    );
    let engine = start_engine(&secure_source, TrustAnchors::Custom(vec![TEST_CA.to_vec()])).await;
    let before = engine.health();
    assert_eq!(before.groups["Auto"].completed_rounds, 0);
    assert_eq!(
        before.groups["Auto"].nodes["upstream"].outcome,
        "NOT_YET_PROBED"
    );
    assert!(tls.captured.outer.lock().unwrap().is_empty());
    assert!(tls.captured.inner.lock().unwrap().is_empty());
    let result = timeout(IO, engine.probe_group_now("Auto"))
        .await
        .expect("TLS field-overage probe timeout")
        .expect("TLS field-overage probe");
    assert_eq!(result.kind, "fallback");
    assert_eq!(result.completed_rounds, 1);
    let node = &result.nodes["upstream"];
    assert!(!node.alive && node.latency_ms.is_none());
    assert_eq!(node.outcome, "HEALTH_RESPONSE_TOO_MANY_HEADERS");
    assert_eq!((node.attempts, node.consecutive_failures), (1, 1));
    let snapshot = engine.health();
    assert_eq!(snapshot.generation, 1);
    let debug = format!("{snapshot:?}");
    for private in [
        "max-response-header-fields",
        "max_response_header_fields",
        "Content-Type",
        "X-One",
        "synthetic-tls-header-secret",
        "tls-wire",
    ] {
        assert!(
            !debug.contains(private),
            "TLS field-overage snapshot exposed {private}"
        );
    }
    assert_eq!(tls.captured.outer.lock().unwrap().len(), 1);
    assert_eq!(tls.captured.inner.lock().unwrap().len(), 1);
    tls.captured.assert_clean();
    stop_engine(&engine).await;
    tls.close();
    let _ = tls.handle.await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn expected_body_is_opt_in_and_empty_or_head_expectations_finish_while_peers_stay_open() {
    // A declared zero-byte GET expectation accepts an empty framed body and waits for no EOF.
    {
        let peer = spawn_held_plain_peer(
            "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        )
        .await;
        let source = plain_config(peer.addr.port())
            .replacen(
                "    expected-status: 204\n",
                "    expected-status: 200\n",
                1,
            )
            .replacen("rules:\n", "    expected-body: ''\nrules:\n", 1);
        let engine = start_engine(&source, TrustAnchors::Webpki).await;
        let before = engine.health();
        assert_eq!(before.groups["Auto"].completed_rounds, 0);
        assert!(peer.captured.outer.lock().unwrap().is_empty());
        assert!(peer.captured.inner.lock().unwrap().is_empty());
        let result = timeout(IO, engine.probe_group_now("Auto"))
            .await
            .expect("empty expected-body probe timeout")
            .expect("empty expected-body probe");
        assert_eq!(result.completed_rounds, 1);
        let node = &result.nodes["upstream"];
        assert!(node.alive && node.latency_ms.is_some());
        assert_eq!(node.outcome, "HEALTH_OK");
        assert_eq!((node.attempts, node.consecutive_failures), (1, 0));
        assert_eq!(engine.health().generation, 1);
        assert_eq!(peer.captured.outer.lock().unwrap().len(), 1);
        assert_eq!(peer.captured.inner.lock().unwrap().len(), 1);
        peer.captured.assert_clean();
        stop_engine(&engine).await;
        peer.close();
        let _ = peer.handle.await;
    }
    // A semantically bodyless GET with an empty expectation needs no framing or peer close.
    {
        let peer =
            spawn_held_plain_peer("HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n").await;
        let source = plain_config(peer.addr.port()).replacen(
            "rules:\n",
            "    expected-body: ''\nrules:\n",
            1,
        );
        let engine = start_engine(&source, TrustAnchors::Webpki).await;
        let before = engine.health();
        assert_eq!(before.groups["Auto"].completed_rounds, 0);
        assert!(peer.captured.outer.lock().unwrap().is_empty());
        assert!(peer.captured.inner.lock().unwrap().is_empty());
        let result = timeout(IO, engine.probe_group_now("Auto"))
            .await
            .expect("bodyless 204 probe timeout")
            .expect("bodyless 204 probe");
        assert_eq!(result.completed_rounds, 1);
        let node = &result.nodes["upstream"];
        assert!(node.alive && node.latency_ms.is_some());
        assert_eq!(node.outcome, "HEALTH_OK");
        assert_eq!((node.attempts, node.consecutive_failures), (1, 0));
        assert_eq!(engine.health().generation, 1);
        assert_eq!(peer.captured.outer.lock().unwrap().len(), 1);
        assert_eq!(peer.captured.inner.lock().unwrap().len(), 1);
        peer.captured.assert_clean();
        stop_engine(&engine).await;
        peer.close();
        let _ = peer.handle.await;
    }
    // Without expected-body the declared entity is never awaited or compared.
    {
        let peer = spawn_held_plain_peer(
            "HTTP/1.1 200 OK\r\nContent-Length: 20\r\nConnection: close\r\n\r\n",
        )
        .await;
        let source = plain_config(peer.addr.port()).replacen(
            "    expected-status: 204\n",
            "    expected-status: 200\n",
            1,
        );
        let engine = start_engine(&source, TrustAnchors::Webpki).await;
        let before = engine.health();
        assert_eq!(before.groups["Auto"].completed_rounds, 0);
        assert!(peer.captured.outer.lock().unwrap().is_empty());
        assert!(peer.captured.inner.lock().unwrap().is_empty());
        let result = timeout(IO, engine.probe_group_now("Auto"))
            .await
            .expect("absent expected-body probe timeout")
            .expect("absent expected-body probe");
        assert_eq!(result.completed_rounds, 1);
        let node = &result.nodes["upstream"];
        assert!(node.alive && node.latency_ms.is_some());
        assert_eq!(node.outcome, "HEALTH_OK");
        assert_eq!((node.attempts, node.consecutive_failures), (1, 0));
        assert_eq!(engine.health().generation, 1);
        assert_eq!(peer.captured.outer.lock().unwrap().len(), 1);
        assert_eq!(peer.captured.inner.lock().unwrap().len(), 1);
        peer.captured.assert_clean();
        stop_engine(&engine).await;
        peer.close();
        let _ = peer.handle.await;
    }
    // HEAD carries no entity even when its headers advertise a content length.
    {
        let peer = spawn_held_tls_peer(
            "HTTP/1.1 200 OK\r\nContent-Length: 123\r\nConnection: close\r\n\r\n",
        )
        .await;
        let source = secure_config(peer.addr.port()).replacen(
            "rules:\n",
            "    expected-body: ''\nrules:\n",
            1,
        );
        let engine = start_engine(&source, TrustAnchors::Custom(vec![TEST_CA.to_vec()])).await;
        let before = engine.health();
        assert_eq!(before.groups["Auto"].completed_rounds, 0);
        assert!(peer.captured.outer.lock().unwrap().is_empty());
        assert!(peer.captured.inner.lock().unwrap().is_empty());
        let result = timeout(IO, engine.probe_group_now("Auto"))
            .await
            .expect("HEAD empty expected-body probe timeout")
            .expect("HEAD empty expected-body probe");
        assert_eq!(result.completed_rounds, 1);
        let node = &result.nodes["upstream"];
        assert!(node.alive && node.latency_ms.is_some());
        assert_eq!(node.outcome, "HEALTH_OK");
        assert_eq!((node.attempts, node.consecutive_failures), (1, 0));
        assert_eq!(engine.health().generation, 1);
        assert_eq!(peer.captured.outer.lock().unwrap().len(), 1);
        assert_eq!(peer.captured.inner.lock().unwrap().len(), 1);
        peer.captured.assert_clean();
        stop_engine(&engine).await;
        peer.close();
        let _ = peer.handle.await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn expected_response_body_matches_plain_and_trusted_tls_responses_without_changing_requests()
{
    let plain_body = "plain-body-ok-42";
    let plain_response = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Health: Ready Plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        plain_body.len(),
        plain_body
    );
    // The peer deliberately keeps the connection open after the declared bytes.
    let plain = spawn_held_plain_peer(plain_response).await;
    let plain_source = plain_config(plain.addr.port())
        .replacen("    expected-status: 204\n", "    expected-status: 200\n", 1)
        .replacen(
            "rules:\n",
            "    expected-headers:\n      X-Health: 'Ready Plain'\n      Content-Type: application/json\n    expected-body: 'plain-body-ok-42'\nrules:\n",
            1,
        );
    assert!(plain_source.contains("expected-body:"));
    let engine = start_engine(&plain_source, TrustAnchors::Webpki).await;
    let before = engine.health();
    assert_eq!(before.groups["Auto"].completed_rounds, 0);
    assert_eq!(
        before.groups["Auto"].nodes["upstream"].outcome,
        "NOT_YET_PROBED"
    );
    assert!(plain.captured.outer.lock().unwrap().is_empty());
    assert!(plain.captured.inner.lock().unwrap().is_empty());
    let result = timeout(IO, engine.probe_group_now("Auto"))
        .await
        .expect("on-demand plain body probe timeout")
        .expect("on-demand plain body probe");
    assert_eq!(result.completed_rounds, 1);
    let node = &result.nodes["upstream"];
    assert!(node.alive && node.latency_ms.is_some());
    assert_eq!(node.outcome, "HEALTH_OK");
    assert_eq!((node.attempts, node.consecutive_failures), (1, 0));
    let snapshot = engine.health();
    assert_eq!(snapshot.generation, 1);
    assert_sanitized(
        &snapshot,
        &[
            "synthetic-plain-header-secret",
            "alpha  beta",
            "h.example/health",
            "127.0.0.1",
            "plain-body-ok-42",
            "Ready Plain",
            "application/json",
        ],
    );
    let outer = plain.captured.outer.lock().unwrap().clone();
    let inner = plain.captured.inner.lock().unwrap().clone();
    assert_eq!(outer.len(), 1);
    assert_eq!(inner.len(), 1);
    assert_eq!(
        String::from_utf8(outer[0].clone()).unwrap(),
        "CONNECT h.example:80 HTTP/1.1\r\nHost: h.example:80\r\n\r\n"
    );
    assert_eq!(
        String::from_utf8(inner[0].clone()).unwrap(),
        "GET /health?probe=wire HTTP/1.1\r\nHost: h.example\r\nUser-Agent: yone-health/1\r\nAccept: */*\r\nConnection: close\r\nAuthorization: Bearer  synthetic-plain-header-secret\r\nX-Trace: alpha  beta\r\n\r\n"
    );
    plain.captured.assert_clean();
    stop_engine(&engine).await;
    plain.close();
    let _ = plain.handle.await;

    let tls_body = "tls-body-ok-7";
    let tls_response = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nX-Health: tls-ready\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        tls_body.len(),
        tls_body,
    );
    let tls = spawn_held_tls_peer(tls_response).await;
    let secure_source = secure_config(tls.addr.port())
        .replacen("    method: HEAD\n", "    method: POST\n", 1)
        .replacen(
            "rules:\n",
            "    expected-headers:\n      X-Health: tls-ready\n      Content-Type: text/plain\n    expected-body: 'tls-body-ok-7'\nrules:\n",
            1,
        );
    assert!(secure_source.contains("expected-body:"));
    let engine = start_engine(&secure_source, TrustAnchors::Custom(vec![TEST_CA.to_vec()])).await;
    let before = engine.health();
    assert_eq!(before.groups["Auto"].completed_rounds, 0);
    assert_eq!(
        before.groups["Auto"].nodes["upstream"].outcome,
        "NOT_YET_PROBED"
    );
    assert!(tls.captured.outer.lock().unwrap().is_empty());
    assert!(tls.captured.inner.lock().unwrap().is_empty());
    let result = timeout(IO, engine.probe_group_now("Auto"))
        .await
        .expect("on-demand TLS body probe timeout")
        .expect("on-demand TLS body probe");
    assert_eq!(result.kind, "fallback");
    assert_eq!(result.completed_rounds, 1);
    let node = &result.nodes["upstream"];
    assert!(node.alive && node.latency_ms.is_some());
    assert_eq!(node.outcome, "HEALTH_OK");
    assert_eq!((node.attempts, node.consecutive_failures), (1, 0));
    let snapshot = engine.health();
    assert_eq!(snapshot.generation, 1);
    assert_sanitized(
        &snapshot,
        &[
            "synthetic-tls-header-secret",
            "tls-wire",
            "localhost/secure/check",
            "127.0.0.1",
            "tls-body-ok-7",
            "tls-ready",
            "text/plain",
        ],
    );
    let outer = tls.captured.outer.lock().unwrap().clone();
    let inner = tls.captured.inner.lock().unwrap().clone();
    assert_eq!(outer.len(), 1);
    assert_eq!(inner.len(), 1);
    assert_eq!(
        String::from_utf8(outer[0].clone()).unwrap(),
        "CONNECT localhost:443 HTTP/1.1\r\nHost: localhost:443\r\n\r\n"
    );
    // Decrypted observation at the explicitly trusted synthetic TLS peer.
    assert_eq!(
        String::from_utf8(inner[0].clone()).unwrap(),
        "POST /secure/check?wire=1 HTTP/1.1\r\nHost: localhost\r\nUser-Agent: yone-health/1\r\nAccept: */*\r\nConnection: close\r\nContent-Length: 0\r\nX-Api-Key: synthetic-tls-header-secret\r\nX-Trace: tls-wire\r\n\r\n"
    );
    tls.captured.assert_clean();
    stop_engine(&engine).await;
    tls.close();
    let _ = tls.handle.await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn expected_body_prefix_matches_plain_and_trusted_tls_while_peers_keep_long_entities_open() {
    let plain_prefix = "ready-prefix-é!";
    assert_eq!(plain_prefix.len(), 16);
    let plain_response = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Health: ready-prefix\r\nContent-Length: 65536\r\nConnection: close\r\n\r\n{plain_prefix}"
    );
    let plain = spawn_held_plain_peer(plain_response).await;
    let plain_source = plain_config(plain.addr.port())
        .replacen("    expected-status: 204\n", "    expected-status: 200\n", 1)
        .replacen(
            "rules:\n",
            "    expected-headers:\n      X-Health: ready-prefix\n      Content-Type: application/json\n    expected-body-prefix: 'ready-prefix-é!'\nrules:\n",
            1,
        );
    assert!(
        plain_source.contains("expected-body-prefix:") && !plain_source.contains("expected-body:")
    );
    let engine = start_engine(&plain_source, TrustAnchors::Webpki).await;
    let before = engine.health();
    assert_eq!(before.groups["Auto"].completed_rounds, 0);
    assert_eq!(
        before.groups["Auto"].nodes["upstream"].outcome,
        "NOT_YET_PROBED"
    );
    assert!(plain.captured.outer.lock().unwrap().is_empty());
    assert!(plain.captured.inner.lock().unwrap().is_empty());
    let result = timeout(IO, engine.probe_group_now("Auto"))
        .await
        .expect("on-demand plain prefix probe timeout")
        .expect("on-demand plain prefix probe");
    assert_eq!(result.kind, "url-test");
    assert_eq!(result.completed_rounds, 1);
    let node = &result.nodes["upstream"];
    assert!(node.alive && node.latency_ms.is_some());
    assert_eq!(node.outcome, "HEALTH_OK");
    assert_eq!((node.attempts, node.consecutive_failures), (1, 0));
    let snapshot = engine.health();
    assert_eq!(snapshot.generation, 1);
    assert_sanitized(
        &snapshot,
        &[
            "synthetic-plain-header-secret",
            "alpha  beta",
            "h.example/health",
            "127.0.0.1",
            plain_prefix,
            "ready-prefix",
            "application/json",
        ],
    );
    let outer = plain.captured.outer.lock().unwrap().clone();
    let inner = plain.captured.inner.lock().unwrap().clone();
    assert_eq!(outer.len(), 1);
    assert_eq!(inner.len(), 1);
    assert_eq!(
        String::from_utf8(outer[0].clone()).unwrap(),
        "CONNECT h.example:80 HTTP/1.1\r\nHost: h.example:80\r\n\r\n"
    );
    assert_eq!(String::from_utf8(inner[0].clone()).unwrap(), "GET /health?probe=wire HTTP/1.1\r\nHost: h.example\r\nUser-Agent: yone-health/1\r\nAccept: */*\r\nConnection: close\r\nAuthorization: Bearer  synthetic-plain-header-secret\r\nX-Trace: alpha  beta\r\n\r\n");
    plain.captured.assert_clean();
    stop_engine(&engine).await;
    plain.close();
    let _ = plain.handle.await;

    let tls_prefix = "tls-prefixé!";
    let tls_response = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nX-Health: tls-ready\r\nContent-Length: 60000\r\nConnection: close\r\n\r\n{tls_prefix}"
    );
    let tls = spawn_held_tls_peer(tls_response).await;
    let secure_source = secure_config(tls.addr.port())
        .replacen("    method: HEAD\n", "    method: POST\n", 1)
        .replacen(
            "rules:\n",
            "    expected-headers:\n      X-Health: tls-ready\n      Content-Type: text/plain\n    expected-body-prefix: 'tls-prefixé!'\nrules:\n",
            1,
        );
    assert!(
        secure_source.contains("expected-body-prefix:")
            && !secure_source.contains("expected-body:")
    );
    let engine = start_engine(&secure_source, TrustAnchors::Custom(vec![TEST_CA.to_vec()])).await;
    let before = engine.health();
    assert_eq!(before.groups["Auto"].completed_rounds, 0);
    assert_eq!(
        before.groups["Auto"].nodes["upstream"].outcome,
        "NOT_YET_PROBED"
    );
    assert!(tls.captured.outer.lock().unwrap().is_empty());
    assert!(tls.captured.inner.lock().unwrap().is_empty());
    let result = timeout(IO, engine.probe_group_now("Auto"))
        .await
        .expect("on-demand TLS prefix probe timeout")
        .expect("on-demand TLS prefix probe");
    assert_eq!(result.kind, "fallback");
    assert_eq!(result.completed_rounds, 1);
    let node = &result.nodes["upstream"];
    assert!(node.alive && node.latency_ms.is_some());
    assert_eq!(node.outcome, "HEALTH_OK");
    assert_eq!((node.attempts, node.consecutive_failures), (1, 0));
    let snapshot = engine.health();
    assert_eq!(snapshot.generation, 1);
    assert_sanitized(
        &snapshot,
        &[
            "synthetic-tls-header-secret",
            "tls-wire",
            "localhost/secure/check",
            "127.0.0.1",
            tls_prefix,
            "tls-ready",
            "text/plain",
        ],
    );
    let outer = tls.captured.outer.lock().unwrap().clone();
    let inner = tls.captured.inner.lock().unwrap().clone();
    assert_eq!(outer.len(), 1);
    assert_eq!(inner.len(), 1);
    assert_eq!(
        String::from_utf8(outer[0].clone()).unwrap(),
        "CONNECT localhost:443 HTTP/1.1\r\nHost: localhost:443\r\n\r\n"
    );
    // Decrypted observation at the explicitly trusted synthetic TLS peer.
    assert_eq!(String::from_utf8(inner[0].clone()).unwrap(), "POST /secure/check?wire=1 HTTP/1.1\r\nHost: localhost\r\nUser-Agent: yone-health/1\r\nAccept: */*\r\nConnection: close\r\nContent-Length: 0\r\nX-Api-Key: synthetic-tls-header-secret\r\nX-Trace: tls-wire\r\n\r\n");
    tls.captured.assert_clean();
    stop_engine(&engine).await;
    tls.close();
    let _ = tls.handle.await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn expected_body_prefix_fails_closed_after_status_and_header_checks_without_leaking_assertions(
) {
    let prefix = "ready-prefix-é!";
    let n = prefix.len();
    assert_eq!(n, 16);
    let wrong_same_length = "Ready-prefix-é!";
    assert_eq!(wrong_same_length.len(), n);
    let cases = vec![
        (
            "status assertion precedes mismatched headers and invalid prefix framing",
            "HTTP/1.1 201 Created\r\nX-Health: wrong-header-value\r\nTransfer-Encoding: chunked\r\n\r\nnot-the-body".to_string(),
            "HEALTH_HTTP_UNEXPECTED_STATUS",
        ),
        (
            "header assertion precedes invalid framing and a matching prefix",
            format!("HTTP/1.1 200 OK\r\nX-Health: wrong-header-value\r\nTransfer-Encoding: chunked\r\nContent-Length: {n}\r\n\r\n{prefix}"),
            "HEALTH_HTTP_UNEXPECTED_HEADER",
        ),
        (
            "transfer-encoding rejects even beside a matching declared length and prefix",
            format!("HTTP/1.1 200 OK\r\nX-Health: ready-header\r\nTransfer-Encoding: chunked\r\nContent-Length: {n}\r\n\r\n{prefix}"),
            "HEALTH_RESPONSE_UNSUPPORTED_FRAMING",
        ),
        (
            "missing content-length is unsupported framing",
            format!("HTTP/1.1 200 OK\r\nX-Health: ready-header\r\n\r\n{prefix}"),
            "HEALTH_RESPONSE_UNSUPPORTED_FRAMING",
        ),
        (
            "duplicate content-length is invalid",
            format!("HTTP/1.1 200 OK\r\nX-Health: ready-header\r\nContent-Length: {n}\r\nContent-Length: {n}\r\n\r\n{prefix}"),
            "HEALTH_INVALID_RESPONSE",
        ),
        (
            "signed content-length is invalid",
            format!("HTTP/1.1 200 OK\r\nX-Health: ready-header\r\nContent-Length: +{n}\r\n\r\n{prefix}"),
            "HEALTH_INVALID_RESPONSE",
        ),
        (
            "overflowing content-length is invalid",
            format!("HTTP/1.1 200 OK\r\nX-Health: ready-header\r\nContent-Length: 18446744073709551616\r\n\r\n{prefix}"),
            "HEALTH_INVALID_RESPONSE",
        ),
        (
            "declared length shorter than the prefix fails without reading",
            format!("HTTP/1.1 200 OK\r\nX-Health: ready-header\r\nContent-Length: {}\r\n\r\n{prefix}", n - 1),
            "HEALTH_HTTP_UNEXPECTED_BODY",
        ),
        (
            "declared length matching the prefix still compares bytes exactly",
            format!("HTTP/1.1 200 OK\r\nX-Health: ready-header\r\nContent-Length: {n}\r\n\r\n{wrong_same_length}"),
            "HEALTH_HTTP_UNEXPECTED_BODY",
        ),
        (
            "huge declaration does not accept a mismatched prefix",
            format!("HTTP/1.1 200 OK\r\nX-Health: ready-header\r\nContent-Length: 18446744073709551615\r\n\r\n{wrong_same_length}"),
            "HEALTH_HTTP_UNEXPECTED_BODY",
        ),
        (
            "early EOF before the full prefix is incomplete",
            format!("HTTP/1.1 200 OK\r\nX-Health: ready-header\r\nContent-Length: {n}\r\n\r\n{}", &prefix[..n - 1]),
            "HEALTH_INCOMPLETE_BODY",
        ),
    ];
    for (label, response, expected_outcome) in cases {
        let peer = spawn_plain_peer(response).await;
        let source = plain_config(peer.addr.port())
            .replacen("    expected-status: 204\n", "    expected-status: 200\n", 1)
            .replacen(
                "rules:\n",
                "    expected-headers:\n      X-Health: ready-header\n    expected-body-prefix: 'ready-prefix-é!'\nrules:\n",
                1,
            );
        let engine = start_engine(&source, TrustAnchors::Webpki).await;
        let before = engine.health();
        assert_eq!(before.groups["Auto"].completed_rounds, 0, "{label}");
        assert_eq!(
            before.groups["Auto"].nodes["upstream"].outcome, "NOT_YET_PROBED",
            "{label}"
        );
        assert!(peer.captured.outer.lock().unwrap().is_empty(), "{label}");
        assert!(peer.captured.inner.lock().unwrap().is_empty(), "{label}");
        let result = timeout(IO, engine.probe_group_now("Auto"))
            .await
            .unwrap_or_else(|_| panic!("{label}: probe timeout"))
            .unwrap_or_else(|error| panic!("{label}: {} {}", error.code, error.message));
        assert_eq!(result.completed_rounds, 1, "{label}");
        let node = &result.nodes["upstream"];
        assert!(!node.alive, "{label}");
        assert_eq!(node.outcome, expected_outcome, "{label}");
        assert_eq!(node.attempts, 1, "{label}");
        assert_eq!(node.consecutive_failures, 1, "{label}");
        assert!(node.latency_ms.is_none(), "{label}");
        let snapshot = engine.health();
        assert_eq!(snapshot.generation, 1, "{label}");
        assert_eq!(
            snapshot.groups["Auto"].nodes["upstream"].outcome, expected_outcome,
            "{label}"
        );
        let debug = format!("{snapshot:?}");
        for private in [
            "expected-body",
            "expected_body",
            "expected-body-prefix",
            "expected_body_prefix",
            "ready-prefix",
            "Ready-prefix",
            "not-the-body",
            "ready-header",
            "wrong-header-value",
            "X-Health",
        ] {
            assert!(
                !debug.contains(private),
                "{label}: snapshot exposed {private}"
            );
        }
        assert_eq!(peer.captured.outer.lock().unwrap().len(), 1, "{label}");
        assert_eq!(peer.captured.inner.lock().unwrap().len(), 1, "{label}");
        peer.captured.assert_clean();
        stop_engine(&engine).await;
        peer.close();
        let _ = peer.handle.await;
    }

    // Trusted TLS HEAD is semantically bodyless and cannot satisfy a nonempty prefix.
    let tls =
        spawn_tls_peer("HTTP/1.1 200 OK\r\nContent-Length: 123\r\nConnection: close\r\n\r\n").await;
    let secure_source = secure_config(tls.addr.port()).replacen(
        "rules:\n",
        "    expected-body-prefix: 'ready-prefix-é!'\nrules:\n",
        1,
    );
    let engine = start_engine(&secure_source, TrustAnchors::Custom(vec![TEST_CA.to_vec()])).await;
    let before = engine.health();
    assert_eq!(before.groups["Auto"].completed_rounds, 0);
    assert!(tls.captured.outer.lock().unwrap().is_empty());
    assert!(tls.captured.inner.lock().unwrap().is_empty());
    let result = timeout(IO, engine.probe_group_now("Auto"))
        .await
        .expect("on-demand HEAD prefix failure timeout")
        .expect("on-demand HEAD prefix failure probe");
    assert_eq!(result.kind, "fallback");
    assert_eq!(result.completed_rounds, 1);
    let node = &result.nodes["upstream"];
    assert!(!node.alive && node.latency_ms.is_none());
    assert_eq!(node.outcome, "HEALTH_HTTP_UNEXPECTED_BODY");
    assert_eq!((node.attempts, node.consecutive_failures), (1, 1));
    let snapshot = engine.health();
    assert_eq!(snapshot.generation, 1);
    let debug = format!("{snapshot:?}");
    for private in [
        "ready-prefix",
        "expected-body",
        "expected_body",
        "Content-Length",
        "synthetic-tls-header-secret",
        "tls-wire",
    ] {
        assert!(
            !debug.contains(private),
            "TLS prefix snapshot exposed {private}"
        );
    }
    assert_eq!(tls.captured.outer.lock().unwrap().len(), 1);
    assert_eq!(tls.captured.inner.lock().unwrap().len(), 1);
    tls.captured.assert_clean();
    stop_engine(&engine).await;
    tls.close();
    let _ = tls.handle.await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn configured_chunked_bodies_match_exact_and_prefix_on_plain_and_trusted_tls_while_peers_stay_open(
) {
    let exact_body = "ready!\nchunked";
    assert_eq!(exact_body.len(), 14);
    let plain_response = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nX-Health: ready\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n006\r\nready!\r\n1\r\n\n\r\n7\r\nchunked\r\n0\r\n\r\n";
    let plain = spawn_held_plain_peer(plain_response).await;
    let plain_source = plain_config(plain.addr.port())
        .replacen("    expected-status: 204\n", "    expected-status: 200\n", 1)
        .replacen(
            "rules:\n",
            "    expected-body: |-\n      ready!\n      chunked\n    accept-chunked-body: true\nrules:\n",
            1,
        );
    assert!(plain_source.contains("accept-chunked-body: true"));
    let engine = start_engine(&plain_source, TrustAnchors::Webpki).await;
    let before = engine.health();
    assert_eq!(before.groups["Auto"].completed_rounds, 0);
    assert_eq!(
        before.groups["Auto"].nodes["upstream"].outcome,
        "NOT_YET_PROBED"
    );
    assert!(plain.captured.outer.lock().unwrap().is_empty());
    assert!(plain.captured.inner.lock().unwrap().is_empty());
    let result = timeout(IO, engine.probe_group_now("Auto"))
        .await
        .expect("on-demand plain chunked probe timeout")
        .expect("on-demand plain chunked probe");
    assert_eq!(result.kind, "url-test");
    assert_eq!(result.completed_rounds, 1);
    let snapshot = engine.health();
    assert_eq!(snapshot.generation, 1);
    assert_sanitized(
        &snapshot,
        &[
            "synthetic-plain-header-secret",
            "alpha  beta",
            "h.example/health",
            "127.0.0.1",
            "ready!",
            "chunked",
            "Transfer-Encoding",
            "accept-chunked-body",
            "accept_chunked_body",
        ],
    );
    let outer = plain.captured.outer.lock().unwrap().clone();
    let inner = plain.captured.inner.lock().unwrap().clone();
    assert_eq!(outer.len(), 1);
    assert_eq!(inner.len(), 1);
    assert_eq!(
        String::from_utf8(outer[0].clone()).unwrap(),
        "CONNECT h.example:80 HTTP/1.1\r\nHost: h.example:80\r\n\r\n"
    );
    assert_eq!(String::from_utf8(inner[0].clone()).unwrap(), "GET /health?probe=wire HTTP/1.1\r\nHost: h.example\r\nUser-Agent: yone-health/1\r\nAccept: */*\r\nConnection: close\r\nAuthorization: Bearer  synthetic-plain-header-secret\r\nX-Trace: alpha  beta\r\n\r\n");
    plain.captured.assert_clean();
    stop_engine(&engine).await;
    plain.close();
    let _ = plain.handle.await;

    let tls_prefix = "tls-prefixé!";
    assert_eq!(tls_prefix.len(), 13);
    // The peer supplies only one prefix chunk and stays open without a terminal chunk or trailers.
    let tls_response = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nX-Health: tls-ready\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\nD\r\ntls-prefixé!\r\nnot-a-chunk-tail";
    let tls = spawn_held_tls_peer(tls_response).await;
    let secure_source = secure_config(tls.addr.port())
        .replacen("    method: HEAD\n", "    method: POST\n", 1)
        .replacen(
            "rules:\n",
            "    expected-body-prefix: 'tls-prefixé!'\n    accept-chunked-body: true\nrules:\n",
            1,
        );
    assert!(secure_source.contains("accept-chunked-body: true"));
    let engine = start_engine(&secure_source, TrustAnchors::Custom(vec![TEST_CA.to_vec()])).await;
    let before = engine.health();
    assert_eq!(before.groups["Auto"].completed_rounds, 0);
    assert_eq!(
        before.groups["Auto"].nodes["upstream"].outcome,
        "NOT_YET_PROBED"
    );
    assert!(tls.captured.outer.lock().unwrap().is_empty());
    assert!(tls.captured.inner.lock().unwrap().is_empty());
    let result = timeout(IO, engine.probe_group_now("Auto"))
        .await
        .expect("on-demand TLS chunked prefix timeout")
        .expect("on-demand TLS chunked prefix probe");
    assert_eq!(result.kind, "fallback");
    assert_eq!(result.completed_rounds, 1);
    let snapshot = engine.health();
    assert_eq!(snapshot.generation, 1);
    assert_sanitized(
        &snapshot,
        &[
            "synthetic-tls-header-secret",
            "tls-wire",
            "localhost/secure/check",
            "127.0.0.1",
            tls_prefix,
            "tls-ready",
            "text/plain",
            "not-a-chunk-tail",
            "Transfer-Encoding",
            "accept-chunked-body",
            "accept_chunked_body",
        ],
    );
    let outer = tls.captured.outer.lock().unwrap().clone();
    let inner = tls.captured.inner.lock().unwrap().clone();
    assert_eq!(outer.len(), 1);
    assert_eq!(inner.len(), 1);
    assert_eq!(
        String::from_utf8(outer[0].clone()).unwrap(),
        "CONNECT localhost:443 HTTP/1.1\r\nHost: localhost:443\r\n\r\n"
    );
    assert_eq!(String::from_utf8(inner[0].clone()).unwrap(), "POST /secure/check?wire=1 HTTP/1.1\r\nHost: localhost\r\nUser-Agent: yone-health/1\r\nAccept: */*\r\nConnection: close\r\nContent-Length: 0\r\nX-Api-Key: synthetic-tls-header-secret\r\nX-Trace: tls-wire\r\n\r\n");
    tls.captured.assert_clean();
    stop_engine(&engine).await;
    tls.close();
    let _ = tls.handle.await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn disallowed_malformed_incomplete_or_oversized_chunked_bodies_fail_closed_without_leaks() {
    fn chunked_response(transfer_headers: &str, extra_headers: &str, wire: &str) -> String {
        format!("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nX-Health: ready\r\n{transfer_headers}{extra_headers}Connection: close\r\n\r\n{wire}")
    }
    let te = "Transfer-Encoding: chunked\r\n";
    let valid = "6\r\nready!\r\n0\r\n\r\n";
    let huge = format!("{}6\r\nready!\r\n0\r\n\r\n", "0".repeat(8192));
    let cases = [
        (
            "default opt-out still rejects chunked",
            None,
            "",
            chunked_response(te, "", valid),
            "HEALTH_RESPONSE_UNSUPPORTED_FRAMING",
        ),
        (
            "explicit false still rejects chunked",
            Some("false"),
            "",
            chunked_response(te, "", valid),
            "HEALTH_RESPONSE_UNSUPPORTED_FRAMING",
        ),
        (
            "valid terminal framing with wrong bytes",
            Some("true"),
            "",
            chunked_response(te, "", "6\r\nready?\r\n0\r\n\r\n"),
            "HEALTH_HTTP_UNEXPECTED_BODY",
        ),
        (
            "chunk extensions are not supported",
            Some("true"),
            "",
            chunked_response(te, "", "6;ext=x\r\nready!\r\n0\r\n\r\n"),
            "HEALTH_RESPONSE_UNSUPPORTED_FRAMING",
        ),
        (
            "nonempty trailers are not supported",
            Some("true"),
            "",
            chunked_response(te, "", "6\r\nready!\r\n0\r\nX-Trailer: value\r\n\r\n"),
            "HEALTH_RESPONSE_UNSUPPORTED_FRAMING",
        ),
        (
            "chunked with Content-Length is invalid",
            Some("true"),
            "",
            chunked_response(te, "Content-Length: 6\r\n", valid),
            "HEALTH_INVALID_RESPONSE",
        ),
        (
            "invalid chunk-size line",
            Some("true"),
            "",
            chunked_response(te, "", "6 \r\nready!\r\n0\r\n\r\n"),
            "HEALTH_INVALID_RESPONSE",
        ),
        (
            "bare LF chunk framing is invalid",
            Some("true"),
            "",
            chunked_response(te, "", "6\nready!\n0\n\n"),
            "HEALTH_INVALID_RESPONSE",
        ),
        (
            "incomplete terminal trailer",
            Some("true"),
            "",
            chunked_response(te, "", "6\r\nready!\r\n0\r\n"),
            "HEALTH_INCOMPLETE_BODY",
        ),
        (
            "other transfer codings remain unsupported",
            Some("true"),
            "",
            chunked_response("Transfer-Encoding: gzip\r\n", "", "ready!"),
            "HEALTH_RESPONSE_UNSUPPORTED_FRAMING",
        ),
        (
            "duplicate transfer codings remain unsupported",
            Some("true"),
            "",
            chunked_response(
                "Transfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n",
                "",
                valid,
            ),
            "HEALTH_RESPONSE_UNSUPPORTED_FRAMING",
        ),
        (
            "wire ceiling precedes terminal framing",
            Some("true"),
            "",
            chunked_response(te, "", &huge),
            "HEALTH_CHUNKED_BODY_TOO_LARGE",
        ),
        (
            "status assertion precedes chunk parsing",
            Some("true"),
            "",
            "HTTP/1.1 201 Created\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\nZZZ"
                .to_owned(),
            "HEALTH_HTTP_UNEXPECTED_STATUS",
        ),
        (
            "response header assertion precedes chunk parsing",
            Some("true"),
            "    expected-headers:\n      X-Health: wanted\n",
            chunked_response(te, "", "ZZZ"),
            "HEALTH_HTTP_UNEXPECTED_HEADER",
        ),
    ];
    for (label, opt_in, header_rule, response, expected_outcome) in cases {
        let peer = spawn_plain_peer(response).await;
        let opt = opt_in.map_or_else(String::new, |value| {
            format!("    accept-chunked-body: {value}\n")
        });
        let source = plain_config(peer.addr.port())
            .replacen(
                "    expected-status: 204\n",
                "    expected-status: 200\n",
                1,
            )
            .replacen(
                "rules:\n",
                &format!("{header_rule}    expected-body: 'ready!'\n{opt}rules:\n"),
                1,
            );
        let engine = start_engine(&source, TrustAnchors::Webpki).await;
        let before = engine.health();
        assert_eq!(before.groups["Auto"].completed_rounds, 0, "{label}");
        assert_eq!(
            before.groups["Auto"].nodes["upstream"].outcome, "NOT_YET_PROBED",
            "{label}"
        );
        let result = timeout(IO, engine.probe_group_now("Auto"))
            .await
            .unwrap_or_else(|_| panic!("{label}: probe timeout"))
            .unwrap_or_else(|error| panic!("{label}: {} {}", error.code, error.message));
        assert_eq!(result.completed_rounds, 1, "{label}");
        let node = &result.nodes["upstream"];
        assert!(!node.alive && node.latency_ms.is_none(), "{label}");
        assert_eq!(node.outcome, expected_outcome, "{label}");
        assert_eq!(
            (node.attempts, node.consecutive_failures),
            (1, 1),
            "{label}"
        );
        let snapshot = engine.health();
        assert_eq!(snapshot.generation, 1, "{label}");
        let debug = format!("{snapshot:?}");
        for private in [
            "ready!",
            "expected-body",
            "expected_body",
            "expected-headers",
            "expected_headers",
            "X-Health",
            "wanted",
            "Transfer-Encoding",
            "accept-chunked-body",
            "accept_chunked_body",
            "synthetic-plain-header-secret",
            "alpha  beta",
            "h.example/health",
        ] {
            assert!(
                !debug.contains(private),
                "{label}: snapshot exposed {private}"
            );
        }
        assert_eq!(peer.captured.outer.lock().unwrap().len(), 1, "{label}");
        assert_eq!(peer.captured.inner.lock().unwrap().len(), 1, "{label}");
        peer.captured.assert_clean();
        stop_engine(&engine).await;
        peer.close();
        let _ = peer.handle.await;
    }

    let prefix_peer = spawn_plain_peer(chunked_response(te, "", valid)).await;
    let prefix_source = plain_config(prefix_peer.addr.port())
        .replacen(
            "    expected-status: 204\n",
            "    expected-status: 200\n",
            1,
        )
        .replacen(
            "rules:\n",
            "    expected-body-prefix: 'ready-longer'\n    accept-chunked-body: true\nrules:\n",
            1,
        );
    let engine = start_engine(&prefix_source, TrustAnchors::Webpki).await;
    let result = timeout(IO, engine.probe_group_now("Auto"))
        .await
        .expect("short chunked prefix timeout")
        .expect("short chunked prefix probe");
    let node = &result.nodes["upstream"];
    assert!(!node.alive && node.latency_ms.is_none());
    assert_eq!(node.outcome, "HEALTH_HTTP_UNEXPECTED_BODY");
    assert_eq!((node.attempts, node.consecutive_failures), (1, 1));
    let snapshot = engine.health();
    assert_eq!(snapshot.generation, 1);
    assert!(!format!("{snapshot:?}").contains("ready-longer"));
    prefix_peer.captured.assert_clean();
    stop_engine(&engine).await;
    prefix_peer.close();
    let _ = prefix_peer.handle.await;

    let tls_response = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\nD\r\nshort";
    let tls = spawn_tls_peer(tls_response).await;
    let secure_source = secure_config(tls.addr.port())
        .replacen("    method: HEAD\n", "    method: POST\n", 1)
        .replacen(
            "rules:\n",
            "    expected-body-prefix: 'tls-prefixé!'\n    accept-chunked-body: true\nrules:\n",
            1,
        );
    let engine = start_engine(&secure_source, TrustAnchors::Custom(vec![TEST_CA.to_vec()])).await;
    let before = engine.health();
    assert_eq!(before.groups["Auto"].completed_rounds, 0);
    assert_eq!(
        before.groups["Auto"].nodes["upstream"].outcome,
        "NOT_YET_PROBED"
    );
    let result = timeout(IO, engine.probe_group_now("Auto"))
        .await
        .expect("TLS incomplete chunked prefix timeout")
        .expect("TLS incomplete chunked prefix probe");
    assert_eq!(result.kind, "fallback");
    assert_eq!(result.completed_rounds, 1);
    let node = &result.nodes["upstream"];
    assert!(!node.alive && node.latency_ms.is_none());
    assert_eq!(node.outcome, "HEALTH_INCOMPLETE_BODY");
    assert_eq!((node.attempts, node.consecutive_failures), (1, 1));
    let snapshot = engine.health();
    assert_eq!(snapshot.generation, 1);
    let debug = format!("{snapshot:?}");
    for private in [
        "tls-prefix",
        "expected-body",
        "expected_body",
        "accept-chunked-body",
        "Transfer-Encoding",
        "Content-Type",
        "synthetic-tls-header-secret",
        "tls-wire",
    ] {
        assert!(
            !debug.contains(private),
            "TLS incomplete chunked snapshot exposed {private}"
        );
    }
    assert_eq!(tls.captured.outer.lock().unwrap().len(), 1);
    assert_eq!(tls.captured.inner.lock().unwrap().len(), 1);
    tls.captured.assert_clean();
    stop_engine(&engine).await;
    tls.close();
    let _ = tls.handle.await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn absent_forbidden_response_headers_allow_plain_and_trusted_tls_body_assertions_without_wire_or_snapshot_changes(
) {
    let plain_response = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 6\r\nX-Health:\t Ready Token \t\r\nX-Trace: observed-allowed\r\nConnection: close\r\n\r\nready!";
    let plain = spawn_plain_peer(plain_response).await;
    let plain_source = plain_config(plain.addr.port()).replacen(
        "    expected-status: 204\n    headers:\n",
        "    expected-status: 200\n    expected-headers:\n      X-Health: Ready Token\n    expected-body: 'ready!'\n    forbidden-headers: [Server, Set-Cookie, X-Powered-By, X-Health-Probe]\n    headers:\n",
        1,
    );
    assert!(plain_source.contains("forbidden-headers:"));
    assert!(plain_source.contains("expected-body: 'ready!'"));
    let engine = start_engine(&plain_source, TrustAnchors::Webpki).await;
    let before = engine.health();
    assert_eq!(before.groups["Auto"].completed_rounds, 0);
    assert_eq!(
        before.groups["Auto"].nodes["upstream"].outcome,
        "NOT_YET_PROBED"
    );
    assert!(plain.captured.outer.lock().unwrap().is_empty());
    assert!(plain.captured.inner.lock().unwrap().is_empty());
    let result = timeout(IO, engine.probe_group_now("Auto"))
        .await
        .expect("on-demand plain forbidden-header probe timeout")
        .expect("on-demand plain forbidden-header probe");
    assert_eq!(result.completed_rounds, 1);
    let node = &result.nodes["upstream"];
    assert!(node.alive && node.latency_ms.is_some());
    assert_eq!(node.outcome, "HEALTH_OK");
    assert_eq!((node.attempts, node.consecutive_failures), (1, 0));
    let snapshot = engine.health();
    assert_eq!(snapshot.generation, 1);
    assert_sanitized(
        &snapshot,
        &[
            "synthetic-plain-header-secret",
            "alpha  beta",
            "h.example/health",
            "127.0.0.1",
            "Ready Token",
            "text/plain",
            "ready!",
            "observed-allowed",
            "Server",
            "Set-Cookie",
            "X-Powered-By",
            "X-Health-Probe",
        ],
    );
    let outer = plain.captured.outer.lock().unwrap().clone();
    let inner = plain.captured.inner.lock().unwrap().clone();
    assert_eq!((outer.len(), inner.len()), (1, 1));
    assert_eq!(
        String::from_utf8(outer[0].clone()).unwrap(),
        "CONNECT h.example:80 HTTP/1.1\r\nHost: h.example:80\r\n\r\n"
    );
    assert_eq!(
        String::from_utf8(inner[0].clone()).unwrap(),
        "GET /health?probe=wire HTTP/1.1\r\nHost: h.example\r\nUser-Agent: yone-health/1\r\nAccept: */*\r\nConnection: close\r\nAuthorization: Bearer  synthetic-plain-header-secret\r\nX-Trace: alpha  beta\r\n\r\n"
    );
    plain.captured.assert_clean();
    stop_engine(&engine).await;
    plain.close();
    let _ = plain.handle.await;

    let tls_response = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nX-Health: tls-ready\r\nContent-Length: 10\r\nConnection: close\r\n\r\ntls-ready!";
    let tls = spawn_tls_peer(tls_response).await;
    let secure_source = secure_config(tls.addr.port())
        .replacen("    method: HEAD\n", "    method: POST\n", 1)
        .replacen(
            "    headers:\n",
            "    expected-headers:\n      X-Health: tls-ready\n    expected-body: 'tls-ready!'\n    forbidden-headers: [Server, Via, X-Powered-By, X-Health-Probe]\n    headers:\n",
            1,
        );
    assert!(secure_source.contains("method: POST"));
    assert!(secure_source.contains("forbidden-headers:"));
    let engine = start_engine(&secure_source, TrustAnchors::Custom(vec![TEST_CA.to_vec()])).await;
    let before = engine.health();
    assert_eq!(before.groups["Auto"].completed_rounds, 0);
    assert_eq!(
        before.groups["Auto"].nodes["upstream"].outcome,
        "NOT_YET_PROBED"
    );
    assert!(tls.captured.outer.lock().unwrap().is_empty());
    assert!(tls.captured.inner.lock().unwrap().is_empty());
    let result = timeout(IO, engine.probe_group_now("Auto"))
        .await
        .expect("on-demand trusted-TLS forbidden-header probe timeout")
        .expect("on-demand trusted-TLS forbidden-header probe");
    assert_eq!(result.kind, "fallback");
    assert_eq!(result.completed_rounds, 1);
    let node = &result.nodes["upstream"];
    assert!(node.alive && node.latency_ms.is_some());
    assert_eq!(node.outcome, "HEALTH_OK");
    assert_eq!((node.attempts, node.consecutive_failures), (1, 0));
    let snapshot = engine.health();
    assert_eq!(snapshot.generation, 1);
    assert_sanitized(
        &snapshot,
        &[
            "synthetic-tls-header-secret",
            "tls-wire",
            "localhost/secure/check",
            "127.0.0.1",
            "tls-ready",
            "text/plain",
            "Via",
            "Server",
            "X-Powered-By",
            "X-Health-Probe",
        ],
    );
    let outer = tls.captured.outer.lock().unwrap().clone();
    let inner = tls.captured.inner.lock().unwrap().clone();
    assert_eq!((outer.len(), inner.len()), (1, 1));
    assert_eq!(
        String::from_utf8(outer[0].clone()).unwrap(),
        "CONNECT localhost:443 HTTP/1.1\r\nHost: localhost:443\r\n\r\n"
    );
    assert_eq!(
        String::from_utf8(inner[0].clone()).unwrap(),
        "POST /secure/check?wire=1 HTTP/1.1\r\nHost: localhost\r\nUser-Agent: yone-health/1\r\nAccept: */*\r\nConnection: close\r\nContent-Length: 0\r\nX-Api-Key: synthetic-tls-header-secret\r\nX-Trace: tls-wire\r\n\r\n"
    );
    tls.captured.assert_clean();
    stop_engine(&engine).await;
    tls.close();
    let _ = tls.handle.await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn forbidden_response_headers_reject_matching_fields_after_status_and_header_checks_without_leaks(
) {
    let expected = "    expected-headers:\n      X-Allowed: expected-token\n";
    let cases = [
        (
            "exact-match",
            "HTTP/1.1 204 No Content\r\nX-Allowed: expected-token\r\nX-Health: forbidden-header-value\r\nConnection: close\r\n\r\n",
            "204",
            expected,
            false,
            "HEALTH_HTTP_FORBIDDEN_HEADER",
        ),
        (
            "mixed-case-match",
            "HTTP/1.1 204 No Content\r\nX-Allowed: expected-token\r\nx-health: forbidden-header-value\r\nConnection: close\r\n\r\n",
            "204",
            expected,
            false,
            "HEALTH_HTTP_FORBIDDEN_HEADER",
        ),
        (
            "one-of-repeated",
            "HTTP/1.1 204 No Content\r\nX-Allowed: expected-token\r\nX-Health: benign-looking\r\nx-health: forbidden-header-value\r\nConnection: close\r\n\r\n",
            "204",
            expected,
            false,
            "HEALTH_HTTP_FORBIDDEN_HEADER",
        ),
        (
            "empty-value",
            "HTTP/1.1 204 No Content\r\nX-Allowed: expected-token\r\nX-Health:\t \r\nConnection: close\r\n\r\n",
            "204",
            expected,
            false,
            "HEALTH_HTTP_FORBIDDEN_HEADER",
        ),
        (
            "other-list-member",
            "HTTP/1.1 204 No Content\r\nX-Allowed: expected-token\r\nSet-Cookie: forbidden-cookie=present\r\nConnection: close\r\n\r\n",
            "204",
            expected,
            false,
            "HEALTH_HTTP_FORBIDDEN_HEADER",
        ),
        (
            "status-before-forbidden",
            "HTTP/1.1 503 Service Unavailable\r\nX-Allowed: expected-token\r\nX-Health: forbidden-header-value\r\nConnection: close\r\n\r\n",
            "204",
            expected,
            false,
            "HEALTH_HTTP_UNEXPECTED_STATUS",
        ),
        (
            "expected-header-before-forbidden",
            "HTTP/1.1 204 No Content\r\nX-Allowed: wrong-token\r\nX-Health: forbidden-header-value\r\nConnection: close\r\n\r\n",
            "204",
            expected,
            false,
            "HEALTH_HTTP_UNEXPECTED_HEADER",
        ),
        (
            "field-ceiling-before-forbidden",
            "HTTP/1.1 204 No Content\r\nX-Health: forbidden-header-value\r\nX-Extra: second-field\r\nConnection: close\r\n\r\n",
            "204",
            "    max-response-header-fields: 1\n",
            false,
            "HEALTH_RESPONSE_TOO_MANY_HEADERS",
        ),
        (
            "forbidden-before-body",
            "HTTP/1.1 200 OK\r\nX-Allowed: expected-token\r\nX-Health: forbidden-header-value\r\nContent-Length: 16\r\nConnection: close\r\n\r\nshort",
            "200",
            "    expected-headers:\n      X-Allowed: expected-token\n    expected-body: '0123456789abcdef'\n",
            true,
            "HEALTH_HTTP_FORBIDDEN_HEADER",
        ),
    ];
    for (label, response, expected_status, extra, hold_open, outcome) in cases {
        let peer = if hold_open {
            spawn_held_plain_peer(response).await
        } else {
            spawn_plain_peer(response).await
        };
        let source = plain_config(peer.addr.port()).replacen(
            "    expected-status: 204\n    headers:\n",
            &format!(
                "    expected-status: {expected_status}\n    forbidden-headers: [Server, X-Health, Set-Cookie]\n{extra}    headers:\n"
            ),
            1,
        );
        assert!(source.contains("forbidden-headers:"), "{label}");
        assert_eq!(source.matches("forbidden-headers:").count(), 1, "{label}");
        let engine = start_engine(&source, TrustAnchors::Webpki).await;
        let before = engine.health();
        assert_eq!(before.groups["Auto"].completed_rounds, 0, "{label}");
        assert_eq!(
            before.groups["Auto"].nodes["upstream"].outcome, "NOT_YET_PROBED",
            "{label}"
        );
        let result = timeout(IO, engine.probe_group_now("Auto"))
            .await
            .unwrap_or_else(|_| panic!("{label} on-demand forbidden-header probe timeout"))
            .unwrap_or_else(|error| {
                panic!("{label} probe failed: {} {}", error.code, error.message)
            });
        assert_eq!(result.completed_rounds, 1, "{label}");
        let node = &result.nodes["upstream"];
        assert!(!node.alive, "{label}");
        assert_eq!(node.latency_ms, None, "{label}");
        assert_eq!(node.outcome, outcome, "{label}");
        assert_eq!(
            (node.attempts, node.consecutive_failures),
            (1, 1),
            "{label}"
        );
        let snapshot = engine.health();
        assert_eq!(snapshot.generation, 1, "{label}");
        assert_eq!(snapshot.groups["Auto"].completed_rounds, 1, "{label}");
        assert!(!snapshot.groups["Auto"].nodes["upstream"].alive, "{label}");
        let debug = format!("{snapshot:?}");
        for leaked in [
            "forbidden-header-value",
            "forbidden-cookie",
            "wrong-token",
            "expected-token",
            "X-Allowed",
            "X-Health",
            "x-health",
            "Set-Cookie",
            "Server",
            "forbidden-headers",
            "forbidden_headers",
            "synthetic-plain-header-secret",
            "alpha  beta",
            "h.example/health",
            "0123456789abcdef",
            "short",
        ] {
            assert!(!debug.contains(leaked), "{label} snapshot exposed {leaked}");
        }
        let outer = peer.captured.outer.lock().unwrap().clone();
        let inner = peer.captured.inner.lock().unwrap().clone();
        assert_eq!((outer.len(), inner.len()), (1, 1), "{label}");
        assert_eq!(
            String::from_utf8(outer[0].clone()).unwrap(),
            "CONNECT h.example:80 HTTP/1.1\r\nHost: h.example:80\r\n\r\n",
            "{label}"
        );
        assert_eq!(
            String::from_utf8(inner[0].clone()).unwrap(),
            "GET /health?probe=wire HTTP/1.1\r\nHost: h.example\r\nUser-Agent: yone-health/1\r\nAccept: */*\r\nConnection: close\r\nAuthorization: Bearer  synthetic-plain-header-secret\r\nX-Trace: alpha  beta\r\n\r\n",
            "{label}"
        );
        peer.captured.assert_clean();
        stop_engine(&engine).await;
        peer.close();
        let _ = peer.handle.await;
    }

    let tls = spawn_tls_peer(
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nX-Allowed: expected-token\r\nX-Health: tls-forbidden-secret\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
    )
    .await;
    let secure_source = secure_config(tls.addr.port()).replacen(
        "    headers:\n",
        "    expected-headers:\n      X-Allowed: expected-token\n    forbidden-headers: [Server, X-Health]\n    headers:\n",
        1,
    );
    assert!(secure_source.contains("method: HEAD"));
    assert_eq!(secure_source.matches("forbidden-headers:").count(), 1);
    let engine = start_engine(&secure_source, TrustAnchors::Custom(vec![TEST_CA.to_vec()])).await;
    let before = engine.health();
    assert_eq!(before.groups["Auto"].completed_rounds, 0);
    assert_eq!(
        before.groups["Auto"].nodes["upstream"].outcome,
        "NOT_YET_PROBED"
    );
    assert!(tls.captured.outer.lock().unwrap().is_empty());
    assert!(tls.captured.inner.lock().unwrap().is_empty());
    let result = timeout(IO, engine.probe_group_now("Auto"))
        .await
        .expect("on-demand trusted-TLS forbidden-header probe timeout")
        .expect("on-demand trusted-TLS forbidden-header probe");
    assert_eq!(result.kind, "fallback");
    assert_eq!(result.completed_rounds, 1);
    let node = &result.nodes["upstream"];
    assert!(!node.alive);
    assert_eq!(node.latency_ms, None);
    assert_eq!(node.outcome, "HEALTH_HTTP_FORBIDDEN_HEADER");
    assert_eq!((node.attempts, node.consecutive_failures), (1, 1));
    let snapshot = engine.health();
    assert_eq!(snapshot.generation, 1);
    assert_eq!(snapshot.groups["Auto"].completed_rounds, 1);
    assert!(!snapshot.groups["Auto"].nodes["upstream"].alive);
    let debug = format!("{snapshot:?}");
    for leaked in [
        "tls-forbidden-secret",
        "expected-token",
        "X-Allowed",
        "X-Health",
        "text/plain",
        "forbidden-headers",
        "forbidden_headers",
        "Server",
        "synthetic-tls-header-secret",
        "tls-wire",
        "localhost/secure/check",
    ] {
        assert!(!debug.contains(leaked), "TLS snapshot exposed {leaked}");
    }
    let outer = tls.captured.outer.lock().unwrap().clone();
    let inner = tls.captured.inner.lock().unwrap().clone();
    assert_eq!((outer.len(), inner.len()), (1, 1));
    assert_eq!(
        String::from_utf8(outer[0].clone()).unwrap(),
        "CONNECT localhost:443 HTTP/1.1\r\nHost: localhost:443\r\n\r\n"
    );
    assert_eq!(
        String::from_utf8(inner[0].clone()).unwrap(),
        "HEAD /secure/check?wire=1 HTTP/1.1\r\nHost: localhost\r\nUser-Agent: yone-health/1\r\nAccept: */*\r\nConnection: close\r\nX-Api-Key: synthetic-tls-header-secret\r\nX-Trace: tls-wire\r\n\r\n"
    );
    tls.captured.assert_clean();
    stop_engine(&engine).await;
    tls.close();
    let _ = tls.handle.await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn configured_ascii_case_insensitive_expected_headers_match_plain_and_trusted_tls_without_wire_changes(
) {
    let plain_response = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Health: rEaDy tOkEn\r\nx-health: READY TOKEN\r\nX-Trace-Empty:\t \t\r\nX-Mix: az[AZ]{|}~ 09\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    let plain = spawn_held_plain_peer(plain_response).await;
    let plain_source = plain_config(plain.addr.port()).replacen(
        "    expected-status: 204\n    headers:\n",
        "    expected-status: 200\n    expected-headers:\n      X-Mix: 'AZ[az]{|}~ 09'\n      X-Health: 'Ready Token'\n      X-Trace-Empty: ''\n    expected-headers-ascii-case-insensitive: true\n    headers:\n",
        1,
    );
    assert_eq!(
        plain_source
            .matches("expected-headers-ascii-case-insensitive: true")
            .count(),
        1
    );
    let engine = start_engine(&plain_source, TrustAnchors::Webpki).await;
    let before = engine.health();
    assert_eq!(before.groups["Auto"].completed_rounds, 0);
    assert_eq!(
        before.groups["Auto"].nodes["upstream"].outcome,
        "NOT_YET_PROBED"
    );
    assert!(plain.captured.outer.lock().unwrap().is_empty());
    assert!(plain.captured.inner.lock().unwrap().is_empty());
    let result = timeout(IO, engine.probe_group_now("Auto"))
        .await
        .expect("on-demand plain ASCII-folded expected-header probe timeout")
        .expect("on-demand plain ASCII-folded expected-header probe");
    assert_eq!(result.completed_rounds, 1);
    let node = &result.nodes["upstream"];
    assert!(node.alive && node.latency_ms.is_some());
    assert_eq!(node.outcome, "HEALTH_OK");
    assert_eq!((node.attempts, node.consecutive_failures), (1, 0));
    let snapshot = engine.health();
    assert_eq!(snapshot.generation, 1);
    assert_sanitized(
        &snapshot,
        &[
            "synthetic-plain-header-secret",
            "alpha  beta",
            "h.example/health",
            "Ready Token",
            "rEaDy tOkEn",
            "READY TOKEN",
            "X-Mix",
            "X-Trace-Empty",
            "AZ[az]{|}~ 09",
            "az[AZ]{|}~ 09",
            "application/json",
        ],
    );
    let outer = plain.captured.outer.lock().unwrap().clone();
    let inner = plain.captured.inner.lock().unwrap().clone();
    assert_eq!((outer.len(), inner.len()), (1, 1));
    assert_eq!(
        String::from_utf8(outer[0].clone()).unwrap(),
        "CONNECT h.example:80 HTTP/1.1\r\nHost: h.example:80\r\n\r\n"
    );
    assert_eq!(
        String::from_utf8(inner[0].clone()).unwrap(),
        "GET /health?probe=wire HTTP/1.1\r\nHost: h.example\r\nUser-Agent: yone-health/1\r\nAccept: */*\r\nConnection: close\r\nAuthorization: Bearer  synthetic-plain-header-secret\r\nX-Trace: alpha  beta\r\n\r\n"
    );
    plain.captured.assert_clean();
    stop_engine(&engine).await;
    plain.close();
    let _ = plain.handle.await;

    let tls_response = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nX-Health: tLs-CaSe vAlUe\r\nx-health: TLS-CASE VALUE\r\nX-Empty:\r\nX-Mix: a-z_A-Z 09\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    let tls = spawn_held_tls_peer(tls_response).await;
    let secure_source = secure_config(tls.addr.port())
        .replacen("    method: HEAD\n", "    method: POST\n", 1)
        .replacen(
            "    headers:\n",
            "    expected-headers:\n      X-Mix: 'A-Z_a-z 09'\n      X-Health: 'TLS-Case Value'\n      X-Empty: ''\n    expected-headers-ascii-case-insensitive: true\n    headers:\n",
            1,
        );
    assert!(secure_source.contains("method: POST"));
    assert_eq!(
        secure_source
            .matches("expected-headers-ascii-case-insensitive: true")
            .count(),
        1
    );
    let engine = start_engine(&secure_source, TrustAnchors::Custom(vec![TEST_CA.to_vec()])).await;
    let before = engine.health();
    assert_eq!(before.groups["Auto"].completed_rounds, 0);
    assert_eq!(
        before.groups["Auto"].nodes["upstream"].outcome,
        "NOT_YET_PROBED"
    );
    assert!(tls.captured.outer.lock().unwrap().is_empty());
    assert!(tls.captured.inner.lock().unwrap().is_empty());
    let result = timeout(IO, engine.probe_group_now("Auto"))
        .await
        .expect("on-demand trusted-TLS ASCII-folded expected-header probe timeout")
        .expect("on-demand trusted-TLS ASCII-folded expected-header probe");
    assert_eq!(result.kind, "fallback");
    assert_eq!(result.completed_rounds, 1);
    let node = &result.nodes["upstream"];
    assert!(node.alive && node.latency_ms.is_some());
    assert_eq!(node.outcome, "HEALTH_OK");
    assert_eq!((node.attempts, node.consecutive_failures), (1, 0));
    let snapshot = engine.health();
    assert_eq!(snapshot.generation, 1);
    assert_sanitized(
        &snapshot,
        &[
            "synthetic-tls-header-secret",
            "tls-wire",
            "localhost/secure/check",
            "TLS-Case Value",
            "tLs-CaSe vAlUe",
            "TLS-CASE VALUE",
            "A-Z_a-z 09",
            "a-z_A-Z 09",
            "X-Mix",
            "X-Empty",
            "text/plain",
        ],
    );
    let outer = tls.captured.outer.lock().unwrap().clone();
    let inner = tls.captured.inner.lock().unwrap().clone();
    assert_eq!((outer.len(), inner.len()), (1, 1));
    assert_eq!(
        String::from_utf8(outer[0].clone()).unwrap(),
        "CONNECT localhost:443 HTTP/1.1\r\nHost: localhost:443\r\n\r\n"
    );
    assert_eq!(
        String::from_utf8(inner[0].clone()).unwrap(),
        "POST /secure/check?wire=1 HTTP/1.1\r\nHost: localhost\r\nUser-Agent: yone-health/1\r\nAccept: */*\r\nConnection: close\r\nContent-Length: 0\r\nX-Api-Key: synthetic-tls-header-secret\r\nX-Trace: tls-wire\r\n\r\n"
    );
    tls.captured.assert_clean();
    stop_engine(&engine).await;
    tls.close();
    let _ = tls.handle.await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ascii_folded_expected_header_mismatches_and_response_precedence_fail_closed_without_snapshot_leaks(
) {
    let with_length = |headers: &str, body: &str| {
        format!(
            "{headers}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    };
    let case = |status: &str, fields: &str, body: &str| {
        with_length(
            &format!("{status}Content-Type: text/plain\r\n{fields}"),
            body,
        )
    };
    let cases: Vec<(String, &str)> = vec![
        (
            case(
                "HTTP/1.1 200 OK\r\n",
                "X-Health: rEaDy  tOkEn\r\nX-Ascii: rEaDy-x\r\nX-Empty:\r\nServer: forbidden-peer\r\n",
                "not-ready-body",
            ),
            "HEALTH_HTTP_UNEXPECTED_HEADER",
        ),
        (
            case(
                "HTTP/1.1 200 OK\r\n",
                "X-Health: rEaDy tOkEn\r\nX-Ascii: rEaDy-k\r\nX-Empty:\r\n",
                "Ready-Body-é",
            ),
            "HEALTH_HTTP_UNEXPECTED_HEADER",
        ),
        (
            case(
                "HTTP/1.1 200 OK\r\n",
                "X-Health: rEaDy  tOkEn\r\nX-Ascii: rEaDy-K\r\nX-Empty:\r\n",
                "Ready-Body-é",
            ),
            "HEALTH_HTTP_UNEXPECTED_HEADER",
        ),
        (
            case(
                "HTTP/1.1 200 OK\r\n",
                "X-Health: rEaDy  tOkEn\r\nX-Ascii: rEaDy-k\r\n",
                "Ready-Body-é",
            ),
            "HEALTH_HTTP_UNEXPECTED_HEADER",
        ),
        (
            case(
                "HTTP/1.1 200 OK\r\n",
                "X-Health: rEaDy  tOkEn\r\nX-Ascii: rEaDy-k\r\nX-Empty: x\r\n",
                "Ready-Body-é",
            ),
            "HEALTH_HTTP_UNEXPECTED_HEADER",
        ),
        (
            case(
                "HTTP/1.1 200 OK\r\n",
                "X-Health: rEaDy  tOkEn\r\nX-Ascii: rEaDy-k\r\nx-ascii: READY-K-EXTRA\r\nX-Empty:\r\n",
                "Ready-Body-é",
            ),
            "HEALTH_HTTP_UNEXPECTED_HEADER",
        ),
        (
            case(
                "HTTP/1.1 200 OK\r\n",
                "X-Health: rEaDy  tOkEn\r\nX-Ascii: rEaDy_K\r\nX-Empty:\r\n",
                "Ready-Body-é",
            ),
            "HEALTH_HTTP_UNEXPECTED_HEADER",
        ),
        (
            case(
                "HTTP/1.1 201 Created\r\n",
                "X-Health: rEaDy  tOkEn\r\nX-Ascii: rEaDy-k\r\nX-Empty:\r\n",
                "Ready-Body-é",
            ),
            "HEALTH_HTTP_UNEXPECTED_STATUS",
        ),
        (
            case(
                "HTTP/1.1 200 OK\r\n",
                "X-Health: rEaDy  tOkEn\r\nX-Ascii: rEaDy-k\r\nX-Empty:\r\nServer: forbidden-peer\r\n",
                "not-ready-body",
            ),
            "HEALTH_HTTP_FORBIDDEN_HEADER",
        ),
        (
            case(
                "HTTP/1.1 200 OK\r\n",
                "X-Health: rEaDy  tOkEn\r\nX-Ascii: rEaDy-k\r\nX-Empty:\r\n",
                "ready-body-é",
            ),
            "HEALTH_HTTP_UNEXPECTED_BODY",
        ),
    ];
    for (index, (response, expected_outcome)) in cases.into_iter().enumerate() {
        let peer = spawn_plain_peer(response).await;
        let source = plain_config(peer.addr.port()).replacen(
            "    expected-status: 204\n    headers:\n",
            "    expected-status: 200\n    expected-headers:\n      X-Health: 'Ready  Token'\n      X-Ascii: 'Ready-K'\n      X-Empty: ''\n    expected-headers-ascii-case-insensitive: true\n    forbidden-headers: [Server, X-Forbidden]\n    expected-body: 'Ready-Body-é'\n    headers:\n",
            1,
        );
        assert_eq!(
            source
                .matches("expected-headers-ascii-case-insensitive: true")
                .count(),
            1
        );
        let engine = start_engine(&source, TrustAnchors::Webpki).await;
        let before = engine.health();
        assert_eq!(before.groups["Auto"].completed_rounds, 0, "case {index}");
        assert_eq!(
            before.groups["Auto"].nodes["upstream"].outcome, "NOT_YET_PROBED",
            "case {index}"
        );
        let result = timeout(IO, engine.probe_group_now("Auto"))
            .await
            .unwrap_or_else(|_| panic!("case {index} probe timeout"))
            .unwrap_or_else(|error| panic!("case {index} probe error: {error:?}"));
        assert_eq!(result.completed_rounds, 1, "case {index}");
        let node = &result.nodes["upstream"];
        assert!(!node.alive, "case {index}");
        assert_eq!(node.latency_ms, None, "case {index}");
        assert_eq!(node.outcome, expected_outcome, "case {index}");
        assert_eq!(
            (node.attempts, node.consecutive_failures),
            (1, 1),
            "case {index}"
        );
        let snapshot = engine.health();
        let debug = format!("{snapshot:?}");
        assert_eq!(snapshot.generation, 1, "case {index}");
        assert_eq!(snapshot.groups["Auto"].completed_rounds, 1, "case {index}");
        assert!(
            !snapshot.groups["Auto"].nodes["upstream"].alive,
            "case {index}"
        );
        for leaked in [
            "expected-headers-ascii-case-insensitive",
            "expected_headers_ascii_case_insensitive",
            "expected-headers",
            "expected_headers",
            "forbidden-headers",
            "forbidden_headers",
            "expected-body",
            "expected_body",
            "X-Health",
            "X-Ascii",
            "X-Empty",
            "X-Forbidden",
            "Ready  Token",
            "rEaDy  tOkEn",
            "Ready-K",
            "rEaDy-k",
            "rEaDy-x",
            "rEaDy_K",
            "rEaDy-K",
            "READY-K-EXTRA",
            "Ready-Body-é",
            "ready-body-é",
            "not-ready-body",
            "forbidden-peer",
            "text/plain",
            "Server",
            "synthetic-plain-header-secret",
            "alpha  beta",
            "h.example/health",
        ] {
            assert!(
                !debug.contains(leaked),
                "case {index} snapshot exposed {leaked}"
            );
        }
        let outer = peer.captured.outer.lock().unwrap().clone();
        let inner = peer.captured.inner.lock().unwrap().clone();
        assert_eq!((outer.len(), inner.len()), (1, 1), "case {index}");
        assert_eq!(
            String::from_utf8(outer[0].clone()).unwrap(),
            "CONNECT h.example:80 HTTP/1.1\r\nHost: h.example:80\r\n\r\n",
            "case {index}"
        );
        assert_eq!(
            String::from_utf8(inner[0].clone()).unwrap(),
            "GET /health?probe=wire HTTP/1.1\r\nHost: h.example\r\nUser-Agent: yone-health/1\r\nAccept: */*\r\nConnection: close\r\nAuthorization: Bearer  synthetic-plain-header-secret\r\nX-Trace: alpha  beta\r\n\r\n",
            "case {index}"
        );
        peer.captured.assert_clean();
        stop_engine(&engine).await;
        peer.close();
        let _ = peer.handle.await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn configured_tls_server_name_overrides_identity_and_sni_without_changing_dial_target_or_http_host(
) {
    const RESPONSE: &str = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    let dns_override = spawn_tls_peer(RESPONSE).await;
    let source = secure_config(dns_override.addr.port())
        .replacen(
            "url: \"https://localhost/secure/check?wire=1\"",
            "url: \"https://127.0.0.1/secure/check?wire=1\"",
            1,
        )
        .replacen(
            "    method: HEAD\n",
            "    method: HEAD\n    tls-server-name: 'proxy.test'\n",
            1,
        );
    assert_eq!(source.matches("tls-server-name:").count(), 1);
    assert!(source.contains("url: \"https://127.0.0.1/secure/check?wire=1\""));
    let engine = start_engine(&source, TrustAnchors::Custom(vec![TEST_CA.to_vec()])).await;
    let before = engine.health();
    assert_eq!(before.groups["Auto"].completed_rounds, 0);
    assert_eq!(
        before.groups["Auto"].nodes["upstream"].outcome,
        "NOT_YET_PROBED"
    );
    assert!(dns_override.captured.outer.lock().unwrap().is_empty());
    assert!(dns_override.captured.inner.lock().unwrap().is_empty());
    let result = timeout(IO, engine.probe_group_now("Auto"))
        .await
        .expect("on-demand TLS DNS override probe timeout")
        .expect("on-demand TLS DNS override probe");
    assert_eq!(result.kind, "fallback");
    assert_eq!(result.completed_rounds, 1);
    assert_sanitized(
        &engine.health(),
        &[
            "synthetic-tls-header-secret",
            "tls-wire",
            "localhost/secure/check",
            "proxy.test",
            "127.0.0.1",
            "tls-server-name",
            "tls_server_name",
            "HealthTlsServerName",
        ],
    );
    let outer = dns_override.captured.outer.lock().unwrap().clone();
    let inner = dns_override.captured.inner.lock().unwrap().clone();
    assert_eq!((outer.len(), inner.len()), (1, 1));
    assert_eq!(
        String::from_utf8(outer[0].clone()).unwrap(),
        "CONNECT 127.0.0.1:443 HTTP/1.1\r\nHost: 127.0.0.1:443\r\n\r\n"
    );
    assert_eq!(
        String::from_utf8(inner[0].clone()).unwrap(),
        "HEAD /secure/check?wire=1 HTTP/1.1\r\nHost: 127.0.0.1\r\nUser-Agent: yone-health/1\r\nAccept: */*\r\nConnection: close\r\nX-Api-Key: synthetic-tls-header-secret\r\nX-Trace: tls-wire\r\n\r\n"
    );
    assert_eq!(
        *dns_override.captured.sni.lock().unwrap(),
        vec![Some("proxy.test".to_owned())]
    );
    assert_eq!(*dns_override.captured.tls_rejections.lock().unwrap(), 0);
    dns_override.captured.assert_clean();
    stop_engine(&engine).await;
    dns_override.close();
    let _ = dns_override.handle.await;

    let ip_override =
        spawn_tls_peer_with_certificate(RESPONSE, IP_SERVER_CERT, IP_SERVER_KEY, false).await;
    let source = secure_config(ip_override.addr.port()).replacen(
        "    method: HEAD\n",
        "    method: HEAD\n    tls-server-name: '127.0.0.1'\n",
        1,
    );
    assert_eq!(source.matches("tls-server-name:").count(), 1);
    assert!(source.contains("url: \"https://localhost/secure/check?wire=1\""));
    let engine = start_engine(&source, TrustAnchors::Custom(vec![TEST_CA.to_vec()])).await;
    let before = engine.health();
    assert_eq!(before.groups["Auto"].completed_rounds, 0);
    assert_eq!(
        before.groups["Auto"].nodes["upstream"].outcome,
        "NOT_YET_PROBED"
    );
    assert!(ip_override.captured.outer.lock().unwrap().is_empty());
    assert!(ip_override.captured.inner.lock().unwrap().is_empty());
    let result = timeout(IO, engine.probe_group_now("Auto"))
        .await
        .expect("on-demand TLS IP override probe timeout")
        .expect("on-demand TLS IP override probe");
    assert_eq!(result.kind, "fallback");
    assert_eq!(result.completed_rounds, 1);
    assert_sanitized(
        &engine.health(),
        &[
            "synthetic-tls-header-secret",
            "tls-wire",
            "localhost/secure/check",
            "127.0.0.1",
            "tls-server-name",
            "tls_server_name",
            "HealthTlsServerName",
        ],
    );
    let outer = ip_override.captured.outer.lock().unwrap().clone();
    let inner = ip_override.captured.inner.lock().unwrap().clone();
    assert_eq!((outer.len(), inner.len()), (1, 1));
    assert_eq!(
        String::from_utf8(outer[0].clone()).unwrap(),
        "CONNECT localhost:443 HTTP/1.1\r\nHost: localhost:443\r\n\r\n"
    );
    assert_eq!(
        String::from_utf8(inner[0].clone()).unwrap(),
        "HEAD /secure/check?wire=1 HTTP/1.1\r\nHost: localhost\r\nUser-Agent: yone-health/1\r\nAccept: */*\r\nConnection: close\r\nX-Api-Key: synthetic-tls-header-secret\r\nX-Trace: tls-wire\r\n\r\n"
    );
    assert_eq!(
        *ip_override.captured.sni.lock().unwrap(),
        vec![None],
        "an IP literal override must verify the IP SAN without sending SNI"
    );
    assert_eq!(*ip_override.captured.tls_rejections.lock().unwrap(), 0);
    ip_override.captured.assert_clean();
    stop_engine(&engine).await;
    ip_override.close();
    let _ = ip_override.handle.await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn invalid_tls_server_name_overrides_and_untrusted_chains_fail_handshake_once_without_plaintext_or_leaks(
) {
    const RESPONSE: &str = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    let cases = [
        (
            SERVER_CERT,
            SERVER_KEY,
            "https://127.0.0.1/secure/check?wire=1",
            "wrong.example.test",
            "CONNECT 127.0.0.1:443 HTTP/1.1\r\nHost: 127.0.0.1:443\r\n\r\n",
        ),
        (
            SERVER_CERT,
            SERVER_KEY,
            "https://localhost/secure/check?wire=1",
            "127.0.0.1",
            "CONNECT localhost:443 HTTP/1.1\r\nHost: localhost:443\r\n\r\n",
        ),
        (
            UNTRUSTED_SERVER_CERT,
            UNTRUSTED_SERVER_KEY,
            "https://127.0.0.1/secure/check?wire=1",
            "localhost",
            "CONNECT 127.0.0.1:443 HTTP/1.1\r\nHost: 127.0.0.1:443\r\n\r\n",
        ),
    ];
    for (index, (certificate, key, url, override_name, expected_outer)) in
        cases.into_iter().enumerate()
    {
        let peer = spawn_tls_peer_with_certificate(RESPONSE, certificate, key, true).await;
        let source = secure_config(peer.addr.port())
            .replacen(
                "url: \"https://localhost/secure/check?wire=1\"",
                &format!("url: \"{url}\""),
                1,
            )
            .replacen(
                "    method: HEAD\n",
                &format!("    method: HEAD\n    tls-server-name: '{override_name}'\n"),
                1,
            );
        assert_eq!(source.matches("tls-server-name:").count(), 1);
        let engine = start_engine(&source, TrustAnchors::Custom(vec![TEST_CA.to_vec()])).await;
        let before = engine.health();
        assert_eq!(before.groups["Auto"].completed_rounds, 0, "case {index}");
        assert_eq!(
            before.groups["Auto"].nodes["upstream"].outcome, "NOT_YET_PROBED",
            "case {index}"
        );
        assert!(
            peer.captured.outer.lock().unwrap().is_empty(),
            "case {index}"
        );
        assert!(
            peer.captured.inner.lock().unwrap().is_empty(),
            "case {index}"
        );
        let result = timeout(IO, engine.probe_group_now("Auto"))
            .await
            .expect("on-demand failing TLS override probe timeout")
            .expect("on-demand failing TLS override probe");
        assert_eq!(result.kind, "fallback", "case {index}");
        assert_eq!(result.completed_rounds, 1, "case {index}");
        let node = &result.nodes["upstream"];
        assert!(!node.alive, "case {index}");
        assert_eq!(node.latency_ms, None, "case {index}");
        assert_eq!(node.outcome, "HEALTH_TLS_HANDSHAKE_FAILED", "case {index}");
        assert_eq!(
            (node.attempts, node.consecutive_failures),
            (1, 1),
            "case {index}"
        );
        let snapshot = engine.health();
        assert_eq!(snapshot.generation, 1, "case {index}");
        assert_eq!(snapshot.groups["Auto"].completed_rounds, 1, "case {index}");
        assert!(
            !snapshot.groups["Auto"].nodes["upstream"].alive,
            "case {index}"
        );
        let debug = format!("{snapshot:?}");
        let mut leaks = vec![
            "tls-server-name",
            "tls_server_name",
            "HealthTlsServerName",
            "synthetic-tls-header-secret",
            "tls-wire",
            "X-Api-Key",
            "X-Trace",
            "localhost/secure/check",
            "headers",
        ];
        match index {
            0 => leaks.push("wrong.example.test"),
            1 => leaks.push("127.0.0.1"),
            _ => {}
        }
        for leaked in leaks {
            assert!(
                !debug.contains(leaked),
                "case {index} snapshot exposed {leaked}"
            );
        }
        timeout(IO, async {
            loop {
                let rejected = *peer.captured.tls_rejections.lock().unwrap();
                if rejected >= 1 {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("TLS peer did not finish rejecting the handshake");
        let outer = peer.captured.outer.lock().unwrap().clone();
        let inner = peer.captured.inner.lock().unwrap().clone();
        assert_eq!((outer.len(), inner.len()), (1, 0), "case {index}");
        assert_eq!(
            String::from_utf8(outer[0].clone()).unwrap(),
            expected_outer,
            "case {index}"
        );
        assert!(inner.is_empty(), "case {index}");
        assert_eq!(
            *peer.captured.tls_rejections.lock().unwrap(),
            1,
            "case {index}"
        );
        assert!(peer.captured.sni.lock().unwrap().is_empty(), "case {index}");
        peer.captured.assert_clean();
        stop_engine(&engine).await;
        peer.close();
        let _ = peer.handle.await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn configured_user_agent_overrides_only_the_inner_probe_field_on_plain_and_trusted_tls() {
    let plain = spawn_plain_peer("HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n").await;
    let plain_source = plain_config(plain.addr.port()).replacen(
        "    method: GET\n",
        "    method: GET\n    user-agent: 'Monitor-Agent/2.0 (health check)'\n",
        1,
    );
    assert_eq!(plain_source.matches("user-agent:").count(), 1);
    let engine = start_engine(&plain_source, TrustAnchors::Webpki).await;
    let before = engine.health();
    assert_eq!(before.groups["Auto"].completed_rounds, 0);
    assert_eq!(
        before.groups["Auto"].nodes["upstream"].outcome,
        "NOT_YET_PROBED"
    );
    assert!(plain.captured.outer.lock().unwrap().is_empty());
    assert!(plain.captured.inner.lock().unwrap().is_empty());
    let result = timeout(IO, engine.probe_group_now("Auto"))
        .await
        .expect("on-demand plain User-Agent probe timeout")
        .expect("on-demand plain User-Agent probe");
    assert_eq!(result.completed_rounds, 1);
    let node = &result.nodes["upstream"];
    assert!(node.alive && node.latency_ms.is_some());
    assert_eq!(node.outcome, "HEALTH_OK");
    assert_eq!((node.attempts, node.consecutive_failures), (1, 0));
    let snapshot = engine.health();
    assert_eq!(snapshot.generation, 1);
    assert_sanitized(
        &snapshot,
        &[
            "synthetic-plain-header-secret",
            "alpha  beta",
            "h.example/health",
            "Monitor-Agent/2.0 (health check)",
            "Monitor-Agent",
        ],
    );
    let outer = plain.captured.outer.lock().unwrap().clone();
    let inner = plain.captured.inner.lock().unwrap().clone();
    assert_eq!((outer.len(), inner.len()), (1, 1));
    assert_eq!(
        String::from_utf8(outer[0].clone()).unwrap(),
        "CONNECT h.example:80 HTTP/1.1\r\nHost: h.example:80\r\n\r\n"
    );
    assert_eq!(
        String::from_utf8(inner[0].clone()).unwrap(),
        "GET /health?probe=wire HTTP/1.1\r\nHost: h.example\r\nUser-Agent: Monitor-Agent/2.0 (health check)\r\nAccept: */*\r\nConnection: close\r\nAuthorization: Bearer  synthetic-plain-header-secret\r\nX-Trace: alpha  beta\r\n\r\n"
    );
    plain.captured.assert_clean();
    stop_engine(&engine).await;
    plain.close();
    let _ = plain.handle.await;

    let tls =
        spawn_tls_peer("HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
    let secure_source = secure_config(tls.addr.port()).replacen(
        "    method: HEAD\n",
        "    method: HEAD\n    user-agent: 'Tls-Monitor/2.0 (trusted)'\n",
        1,
    );
    assert_eq!(secure_source.matches("user-agent:").count(), 1);
    let engine = start_engine(&secure_source, TrustAnchors::Custom(vec![TEST_CA.to_vec()])).await;
    let before = engine.health();
    assert_eq!(before.groups["Auto"].completed_rounds, 0);
    assert_eq!(
        before.groups["Auto"].nodes["upstream"].outcome,
        "NOT_YET_PROBED"
    );
    assert!(tls.captured.outer.lock().unwrap().is_empty());
    assert!(tls.captured.inner.lock().unwrap().is_empty());
    let result = timeout(IO, engine.probe_group_now("Auto"))
        .await
        .expect("on-demand TLS User-Agent probe timeout")
        .expect("on-demand TLS User-Agent probe");
    assert_eq!(result.completed_rounds, 1);
    let node = &result.nodes["upstream"];
    assert!(node.alive && node.latency_ms.is_some());
    assert_eq!(node.outcome, "HEALTH_OK");
    assert_eq!((node.attempts, node.consecutive_failures), (1, 0));
    let snapshot = engine.health();
    assert_eq!(snapshot.generation, 1);
    assert_sanitized(
        &snapshot,
        &[
            "synthetic-tls-header-secret",
            "tls-wire",
            "localhost/secure/check",
            "Tls-Monitor/2.0 (trusted)",
            "Tls-Monitor",
        ],
    );
    let outer = tls.captured.outer.lock().unwrap().clone();
    let inner = tls.captured.inner.lock().unwrap().clone();
    assert_eq!((outer.len(), inner.len()), (1, 1));
    assert_eq!(
        String::from_utf8(outer[0].clone()).unwrap(),
        "CONNECT localhost:443 HTTP/1.1\r\nHost: localhost:443\r\n\r\n"
    );
    assert_eq!(
        String::from_utf8(inner[0].clone()).unwrap(),
        "HEAD /secure/check?wire=1 HTTP/1.1\r\nHost: localhost\r\nUser-Agent: Tls-Monitor/2.0 (trusted)\r\nAccept: */*\r\nConnection: close\r\nX-Api-Key: synthetic-tls-header-secret\r\nX-Trace: tls-wire\r\n\r\n"
    );
    tls.captured.assert_clean();
    stop_engine(&engine).await;
    tls.close();
    let _ = tls.handle.await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn failed_user_agent_probe_is_sent_once_and_keeps_raw_failure_accounting_without_leaks() {
    let plain = spawn_plain_peer(
        "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
    )
    .await;
    let plain_source = plain_config(plain.addr.port()).replacen(
        "    method: GET\n",
        "    method: GET\n    user-agent: 'Denied-Agent/1.0 (secret-probe)'\n",
        1,
    );
    let engine = start_engine(&plain_source, TrustAnchors::Webpki).await;
    let before = engine.health();
    assert_eq!(before.groups["Auto"].completed_rounds, 0);
    assert_eq!(
        before.groups["Auto"].nodes["upstream"].outcome,
        "NOT_YET_PROBED"
    );
    assert!(plain.captured.outer.lock().unwrap().is_empty());
    assert!(plain.captured.inner.lock().unwrap().is_empty());
    let result = timeout(IO, engine.probe_group_now("Auto"))
        .await
        .expect("failed plain User-Agent probe timeout")
        .expect("failed plain User-Agent probe");
    assert_eq!(result.completed_rounds, 1);
    let node = &result.nodes["upstream"];
    assert!(!node.alive);
    assert_eq!(node.latency_ms, None);
    assert_eq!(node.outcome, "HEALTH_HTTP_UNEXPECTED_STATUS");
    assert_eq!((node.attempts, node.consecutive_failures), (1, 1));
    let snapshot = engine.health();
    assert_eq!(snapshot.generation, 1);
    let debug = format!("{snapshot:?}");
    for leaked in [
        "user-agent",
        "user_agent",
        "User-Agent",
        "HealthUserAgent",
        "Denied-Agent/1.0 (secret-probe)",
        "Denied-Agent",
        "secret-probe",
        "synthetic-plain-header-secret",
        "alpha  beta",
        "h.example/health",
        "Authorization",
        "X-Trace",
    ] {
        assert!(!debug.contains(leaked), "snapshot exposed {leaked}");
    }
    let outer = plain.captured.outer.lock().unwrap().clone();
    let inner = plain.captured.inner.lock().unwrap().clone();
    assert_eq!((outer.len(), inner.len()), (1, 1));
    assert_eq!(
        String::from_utf8(outer[0].clone()).unwrap(),
        "CONNECT h.example:80 HTTP/1.1\r\nHost: h.example:80\r\n\r\n"
    );
    assert_eq!(
        String::from_utf8(inner[0].clone()).unwrap(),
        "GET /health?probe=wire HTTP/1.1\r\nHost: h.example\r\nUser-Agent: Denied-Agent/1.0 (secret-probe)\r\nAccept: */*\r\nConnection: close\r\nAuthorization: Bearer  synthetic-plain-header-secret\r\nX-Trace: alpha  beta\r\n\r\n"
    );
    plain.captured.assert_clean();
    stop_engine(&engine).await;
    plain.close();
    let _ = plain.handle.await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn configured_base64_post_request_bodies_reach_plain_and_trusted_tls_peers_once_without_snapshot_leaks(
) {
    let raw_plain: &[u8] = &[0, 1, 2, 127, 128, 254, 255, 13, 10, 65, 66, 67, 0, 255];
    let encoded_plain = "AAECf4D+/w0KQUJDAP8=";
    let plain = spawn_plain_peer("HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n").await;
    let plain_source = plain_config(plain.addr.port()).replacen(
        "    method: GET\n",
        &format!("    method: POST\n    request-body-base64: '{encoded_plain}'\n"),
        1,
    );
    assert_eq!(plain_source.matches("request-body-base64:").count(), 1);
    assert!(plain_source.contains("method: POST"));
    let engine = start_engine(&plain_source, TrustAnchors::Webpki).await;
    let before = engine.health();
    assert_eq!(before.groups["Auto"].completed_rounds, 0);
    assert_eq!(
        before.groups["Auto"].nodes["upstream"].outcome,
        "NOT_YET_PROBED"
    );
    assert!(plain.captured.outer.lock().unwrap().is_empty());
    assert!(plain.captured.inner.lock().unwrap().is_empty());
    let result = timeout(IO, engine.probe_group_now("Auto"))
        .await
        .expect("on-demand plain Base64 body probe timeout")
        .expect("on-demand plain Base64 body probe");
    assert_eq!(result.completed_rounds, 1);
    let node = &result.nodes["upstream"];
    assert!(node.alive && node.latency_ms.is_some());
    assert_eq!(node.outcome, "HEALTH_OK");
    assert_eq!((node.attempts, node.consecutive_failures), (1, 0));
    let snapshot = engine.health();
    assert_eq!(snapshot.generation, 1);
    assert_sanitized(
        &snapshot,
        &[
            "synthetic-plain-header-secret",
            "alpha  beta",
            "h.example/health",
            encoded_plain,
            "AAECf4D+",
            "Content-Length",
        ],
    );
    let outer = plain.captured.outer.lock().unwrap().clone();
    let inner = plain.captured.inner.lock().unwrap().clone();
    assert_eq!((outer.len(), inner.len()), (1, 1));
    assert_eq!(
        String::from_utf8(outer[0].clone()).unwrap(),
        "CONNECT h.example:80 HTTP/1.1\r\nHost: h.example:80\r\n\r\n"
    );
    let mut expected = b"POST /health?probe=wire HTTP/1.1\r\nHost: h.example\r\nUser-Agent: yone-health/1\r\nAccept: */*\r\nConnection: close\r\nContent-Length: 14\r\nAuthorization: Bearer  synthetic-plain-header-secret\r\nX-Trace: alpha  beta\r\n\r\n".to_vec();
    expected.extend_from_slice(raw_plain);
    assert_eq!(inner[0], expected);
    plain.captured.assert_clean();
    stop_engine(&engine).await;
    plain.close();
    let _ = plain.handle.await;

    let raw_tls: &[u8] = &[
        0xff, 0x00, 0x80, 0x0d, 0x0a, 0x73, 0x65, 0x63, 0x72, 0x65, 0x74, 0x2d, 0x62, 0x69, 0x6e,
        0x61, 0x72, 0x79, 0xc3, 0xa9, 0x00,
    ];
    let encoded_tls = "/wCADQpzZWNyZXQtYmluYXJ5w6kA";
    let tls =
        spawn_tls_peer("HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
    let secure_source = secure_config(tls.addr.port()).replacen(
        "    method: HEAD\n",
        &format!("    method: POST\n    request-body-base64: '{encoded_tls}'\n"),
        1,
    );
    assert_eq!(secure_source.matches("request-body-base64:").count(), 1);
    assert!(secure_source.contains("method: POST"));
    let engine = start_engine(&secure_source, TrustAnchors::Custom(vec![TEST_CA.to_vec()])).await;
    let before = engine.health();
    assert_eq!(before.groups["Auto"].completed_rounds, 0);
    assert_eq!(
        before.groups["Auto"].nodes["upstream"].outcome,
        "NOT_YET_PROBED"
    );
    assert!(tls.captured.outer.lock().unwrap().is_empty());
    assert!(tls.captured.inner.lock().unwrap().is_empty());
    let result = timeout(IO, engine.probe_group_now("Auto"))
        .await
        .expect("on-demand TLS Base64 body probe timeout")
        .expect("on-demand TLS Base64 body probe");
    assert_eq!(result.kind, "fallback");
    assert_eq!(result.completed_rounds, 1);
    let node = &result.nodes["upstream"];
    assert!(node.alive && node.latency_ms.is_some());
    assert_eq!(node.outcome, "HEALTH_OK");
    assert_eq!((node.attempts, node.consecutive_failures), (1, 0));
    let snapshot = engine.health();
    assert_eq!(snapshot.generation, 1);
    assert_sanitized(
        &snapshot,
        &[
            "synthetic-tls-header-secret",
            "tls-wire",
            "localhost/secure/check",
            encoded_tls,
            "c2VjcmV0LWJpbmFyeQ",
            "secret-binary",
            "Content-Length",
        ],
    );
    let outer = tls.captured.outer.lock().unwrap().clone();
    let inner = tls.captured.inner.lock().unwrap().clone();
    assert_eq!((outer.len(), inner.len()), (1, 1));
    assert_eq!(
        String::from_utf8(outer[0].clone()).unwrap(),
        "CONNECT localhost:443 HTTP/1.1\r\nHost: localhost:443\r\n\r\n"
    );
    let mut expected = b"POST /secure/check?wire=1 HTTP/1.1\r\nHost: localhost\r\nUser-Agent: yone-health/1\r\nAccept: */*\r\nConnection: close\r\nContent-Length: 21\r\nX-Api-Key: synthetic-tls-header-secret\r\nX-Trace: tls-wire\r\n\r\n".to_vec();
    expected.extend_from_slice(raw_tls);
    assert_eq!(inner[0], expected);
    tls.captured.assert_clean();
    stop_engine(&engine).await;
    tls.close();
    let _ = tls.handle.await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn failed_base64_post_probe_is_sent_once_and_keeps_raw_failure_accounting_without_leaks() {
    let raw: &[u8] = &[
        0xff, 0x00, 0x80, 0x0d, 0x0a, 0x73, 0x65, 0x63, 0x72, 0x65, 0x74, 0x2d, 0x62, 0x69, 0x6e,
        0x61, 0x72, 0x79, 0xc3, 0xa9, 0x00,
    ];
    let encoded = "/wCADQpzZWNyZXQtYmluYXJ5w6kA";
    let plain = spawn_plain_peer(
        "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
    )
    .await;
    let plain_source = plain_config(plain.addr.port()).replacen(
        "    method: GET\n",
        &format!("    method: POST\n    request-body-base64: '{encoded}'\n"),
        1,
    );
    assert_eq!(plain_source.matches("request-body-base64:").count(), 1);
    assert!(plain_source.contains("expected-status: 204"));
    let engine = start_engine(&plain_source, TrustAnchors::Webpki).await;
    let before = engine.health();
    assert_eq!(before.groups["Auto"].completed_rounds, 0);
    assert_eq!(
        before.groups["Auto"].nodes["upstream"].outcome,
        "NOT_YET_PROBED"
    );
    assert!(plain.captured.outer.lock().unwrap().is_empty());
    assert!(plain.captured.inner.lock().unwrap().is_empty());
    let result = timeout(IO, engine.probe_group_now("Auto"))
        .await
        .expect("failed Base64 body probe timeout")
        .expect("failed Base64 body probe");
    assert_eq!(result.completed_rounds, 1);
    let node = &result.nodes["upstream"];
    assert!(!node.alive);
    assert_eq!(node.latency_ms, None);
    assert_eq!(node.outcome, "HEALTH_HTTP_UNEXPECTED_STATUS");
    assert_eq!((node.attempts, node.consecutive_failures), (1, 1));
    let snapshot = engine.health();
    assert_eq!(snapshot.generation, 1);
    let debug = format!("{snapshot:?}");
    for leaked in [
        "synthetic-plain-header-secret",
        "alpha  beta",
        "h.example/health",
        encoded,
        "c2VjcmV0LWJpbmFyeQ",
        "secret-binary",
        "Content-Length",
        "Authorization",
        "X-Trace",
        "request-body-base64",
        "request_body_base64",
        "HealthRequestBodyBase64",
    ] {
        assert!(!debug.contains(leaked), "snapshot exposed {leaked}");
    }
    let outer = plain.captured.outer.lock().unwrap().clone();
    let inner = plain.captured.inner.lock().unwrap().clone();
    assert_eq!((outer.len(), inner.len()), (1, 1));
    assert_eq!(
        String::from_utf8(outer[0].clone()).unwrap(),
        "CONNECT h.example:80 HTTP/1.1\r\nHost: h.example:80\r\n\r\n"
    );
    let mut expected = b"POST /health?probe=wire HTTP/1.1\r\nHost: h.example\r\nUser-Agent: yone-health/1\r\nAccept: */*\r\nConnection: close\r\nContent-Length: 21\r\nAuthorization: Bearer  synthetic-plain-header-secret\r\nX-Trace: alpha  beta\r\n\r\n".to_vec();
    expected.extend_from_slice(raw);
    assert_eq!(inner[0], expected);
    assert_eq!(inner[0].windows(4).filter(|w| *w == b"\r\n\r\n").count(), 1);
    assert!(!inner[0]
        .windows(encoded.len())
        .any(|window| window == encoded.as_bytes()));
    plain.captured.assert_clean();
    stop_engine(&engine).await;
    plain.close();
    let _ = plain.handle.await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn configured_base64_expected_bodies_match_binary_plain_and_trusted_tls_responses_without_wire_changes(
) {
    let raw_plain: &[u8] = &[0, 1, 2, 127, 128, 254, 255, 13, 10, 65, 66, 67, 0, 255];
    let encoded_plain = "AAECf4D+/w0KQUJDAP8=";
    let mut plain_response = b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nX-Health: Ready-Binary\r\nContent-Length: 14\r\nConnection: close\r\n\r\n".to_vec();
    plain_response.extend_from_slice(raw_plain);
    plain_response.extend_from_slice(b"trailing-unread");
    let plain = spawn_held_plain_peer_bytes(plain_response).await;
    let plain_source = plain_config(plain.addr.port()).replacen(
        "    expected-status: 204\n    headers:\n",
        &format!(
            "    expected-status: 200\n    expected-headers:\n      X-Health: Ready-Binary\n      Content-Type: application/octet-stream\n    expected-body-base64: '{encoded_plain}'\n    headers:\n"
        ),
        1,
    );
    assert_eq!(plain_source.matches("expected-body-base64:").count(), 1);
    assert!(plain_source.contains("expected-body-base64: 'AAECf4D+/w0KQUJDAP8='"));
    let engine = start_engine(&plain_source, TrustAnchors::Webpki).await;
    let before = engine.health();
    assert_eq!(before.groups["Auto"].completed_rounds, 0);
    assert_eq!(
        before.groups["Auto"].nodes["upstream"].outcome,
        "NOT_YET_PROBED"
    );
    assert!(plain.captured.outer.lock().unwrap().is_empty());
    assert!(plain.captured.inner.lock().unwrap().is_empty());
    let result = timeout(IO, engine.probe_group_now("Auto"))
        .await
        .expect("on-demand plain binary response probe timeout")
        .expect("on-demand plain binary response probe");
    assert_eq!(result.kind, "url-test");
    assert_eq!(result.completed_rounds, 1);
    let node = &result.nodes["upstream"];
    assert!(node.alive && node.latency_ms.is_some());
    assert_eq!(node.outcome, "HEALTH_OK");
    assert_eq!((node.attempts, node.consecutive_failures), (1, 0));
    let snapshot = engine.health();
    assert_eq!(snapshot.generation, 1);
    assert_sanitized(
        &snapshot,
        &[
            "synthetic-plain-header-secret",
            "alpha  beta",
            "h.example/health",
            encoded_plain,
            "AAECf4D+",
            "Ready-Binary",
            "ready-binary",
            "application/octet-stream",
            "trailing-unread",
        ],
    );
    let outer = plain.captured.outer.lock().unwrap().clone();
    let inner = plain.captured.inner.lock().unwrap().clone();
    assert_eq!((outer.len(), inner.len()), (1, 1));
    assert_eq!(
        String::from_utf8(outer[0].clone()).unwrap(),
        "CONNECT h.example:80 HTTP/1.1\r\nHost: h.example:80\r\n\r\n"
    );
    assert_eq!(
        inner[0],
        b"GET /health?probe=wire HTTP/1.1\r\nHost: h.example\r\nUser-Agent: yone-health/1\r\nAccept: */*\r\nConnection: close\r\nAuthorization: Bearer  synthetic-plain-header-secret\r\nX-Trace: alpha  beta\r\n\r\n".to_vec()
    );
    assert!(!inner[0]
        .windows(encoded_plain.len())
        .any(|window| window == encoded_plain.as_bytes()));
    plain.captured.assert_clean();
    stop_engine(&engine).await;
    plain.close();
    let _ = plain.handle.await;

    let raw_tls: &[u8] = &[
        0xff, 0x00, 0x80, 0x0d, 0x0a, 0x73, 0x65, 0x63, 0x72, 0x65, 0x74, 0x2d, 0x62, 0x69, 0x6e,
        0x61, 0x72, 0x79, 0xc3, 0xa9, 0x00,
    ];
    let encoded_tls = "/wCADQpzZWNyZXQtYmluYXJ5w6kA";
    let mut tls_response = b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nX-Health: Tls-Binary-Ready\r\nContent-Length: 21\r\nConnection: close\r\n\r\n".to_vec();
    tls_response.extend_from_slice(raw_tls);
    tls_response.extend_from_slice(b"tls-trailing-unread");
    let tls = spawn_held_tls_peer_bytes(tls_response).await;
    let secure_source = secure_config(tls.addr.port()).replacen(
        "    method: HEAD\n",
        &format!(
            "    method: GET\n    expected-headers:\n      X-Health: Tls-Binary-Ready\n      Content-Type: application/octet-stream\n    expected-body-base64: '{encoded_tls}'\n"
        ),
        1,
    );
    assert_eq!(secure_source.matches("expected-body-base64:").count(), 1);
    assert!(secure_source.contains("method: GET"));
    let engine = start_engine(&secure_source, TrustAnchors::Custom(vec![TEST_CA.to_vec()])).await;
    let before = engine.health();
    assert_eq!(before.groups["Auto"].completed_rounds, 0);
    assert_eq!(
        before.groups["Auto"].nodes["upstream"].outcome,
        "NOT_YET_PROBED"
    );
    assert!(tls.captured.outer.lock().unwrap().is_empty());
    assert!(tls.captured.inner.lock().unwrap().is_empty());
    let result = timeout(IO, engine.probe_group_now("Auto"))
        .await
        .expect("on-demand trusted TLS binary response probe timeout")
        .expect("on-demand trusted TLS binary response probe");
    assert_eq!(result.kind, "fallback");
    assert_eq!(result.completed_rounds, 1);
    let node = &result.nodes["upstream"];
    assert!(node.alive && node.latency_ms.is_some());
    assert_eq!(node.outcome, "HEALTH_OK");
    assert_eq!((node.attempts, node.consecutive_failures), (1, 0));
    let snapshot = engine.health();
    assert_eq!(snapshot.generation, 1);
    assert_sanitized(
        &snapshot,
        &[
            "synthetic-tls-header-secret",
            "tls-wire",
            "localhost/secure/check",
            encoded_tls,
            "/wCADQp",
            "secret-binary",
            "Tls-Binary-Ready",
            "tls-binary-ready",
            "application/octet-stream",
            "tls-trailing-unread",
        ],
    );
    let outer = tls.captured.outer.lock().unwrap().clone();
    let inner = tls.captured.inner.lock().unwrap().clone();
    assert_eq!((outer.len(), inner.len()), (1, 1));
    assert_eq!(
        String::from_utf8(outer[0].clone()).unwrap(),
        "CONNECT localhost:443 HTTP/1.1\r\nHost: localhost:443\r\n\r\n"
    );
    assert_eq!(
        inner[0],
        b"GET /secure/check?wire=1 HTTP/1.1\r\nHost: localhost\r\nUser-Agent: yone-health/1\r\nAccept: */*\r\nConnection: close\r\nX-Api-Key: synthetic-tls-header-secret\r\nX-Trace: tls-wire\r\n\r\n".to_vec()
    );
    assert!(!inner[0]
        .windows(encoded_tls.len())
        .any(|window| window == encoded_tls.as_bytes()));
    tls.captured.assert_clean();
    stop_engine(&engine).await;
    tls.close();
    let _ = tls.handle.await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn base64_expected_body_mismatches_framing_failures_and_precedence_fail_closed_without_leaks()
{
    let raw: &[u8] = &[0, 1, 2, 127, 128, 254, 255, 13, 10, 65, 66, 67, 0, 255];
    let encoded = "AAECf4D+/w0KQUJDAP8=";
    let wire = |status: &str, headers: &str, body: &[u8]| -> Vec<u8> {
        let mut response =
            format!("HTTP/1.1 {status}\r\n{headers}Connection: close\r\n\r\n").into_bytes();
        response.extend_from_slice(body);
        response
    };
    let binary_headers =
        |length: usize| format!("X-Health: Ready-Binary\r\nContent-Length: {length}\r\n");
    let mut wrong_binary = raw.to_vec();
    wrong_binary[1] ^= 1;
    let mut long_binary = raw.to_vec();
    long_binary.push(0);
    let cases: Vec<(Vec<u8>, &'static str, &'static str)> = vec![
        (
            wire(
                "201 Created",
                "X-Health: Ready-Binary\r\nTransfer-Encoding: chunked\r\n",
                b"3\r\nfoo\r\n0\r\n\r\n",
            ),
            "Zm9v",
            "HEALTH_HTTP_UNEXPECTED_STATUS",
        ),
        (
            wire(
                "200 OK",
                "X-Health: ready-binary\r\nTransfer-Encoding: chunked\r\n",
                b"3\r\nfoo\r\n0\r\n\r\n",
            ),
            "Zm9v",
            "HEALTH_HTTP_UNEXPECTED_HEADER",
        ),
        (
            wire(
                "200 OK",
                "X-Health: Ready-Binary\r\nServer: synthetic-forbidden\r\nContent-Length: 3\r\n",
                b"bar",
            ),
            "Zm9v",
            "HEALTH_HTTP_FORBIDDEN_HEADER",
        ),
        (
            wire(
                "200 OK",
                "X-Health: Ready-Binary\r\nContent-Length: 3\r\n",
                b"abc",
            ),
            "QWJD",
            "HEALTH_HTTP_UNEXPECTED_BODY",
        ),
        (
            wire("200 OK", &binary_headers(14), &wrong_binary),
            encoded,
            "HEALTH_HTTP_UNEXPECTED_BODY",
        ),
        (
            wire("200 OK", &binary_headers(13), &raw[..13]),
            encoded,
            "HEALTH_HTTP_UNEXPECTED_BODY",
        ),
        (
            wire("200 OK", &binary_headers(15), &long_binary),
            encoded,
            "HEALTH_HTTP_UNEXPECTED_BODY",
        ),
        (
            wire(
                "200 OK",
                "X-Health: Ready-Binary\r\nTransfer-Encoding: chunked\r\n",
                b"3\r\nfoo\r\n0\r\n\r\n",
            ),
            "Zm9v",
            "HEALTH_RESPONSE_UNSUPPORTED_FRAMING",
        ),
        (
            wire("200 OK", "X-Health: Ready-Binary\r\n", b"foo"),
            "Zm9v",
            "HEALTH_RESPONSE_UNSUPPORTED_FRAMING",
        ),
        (
            wire(
                "200 OK",
                "X-Health: Ready-Binary\r\nContent-Length: 3\r\nContent-Length: 3\r\n",
                b"foo",
            ),
            "Zm9v",
            "HEALTH_INVALID_RESPONSE",
        ),
        (
            wire(
                "200 OK",
                "X-Health: Ready-Binary\r\nContent-Length: 3x\r\n",
                b"foo",
            ),
            "Zm9v",
            "HEALTH_INVALID_RESPONSE",
        ),
        (
            wire("200 OK", &binary_headers(14), &raw[..5]),
            encoded,
            "HEALTH_INCOMPLETE_BODY",
        ),
        (
            wire("204 No Content", "X-Health: Ready-Binary\r\n", b""),
            "Zm9v",
            "HEALTH_HTTP_UNEXPECTED_BODY",
        ),
    ];
    for (index, (response, expected_b64, expected_outcome)) in cases.into_iter().enumerate() {
        let peer = spawn_plain_peer_bytes(response).await;
        let accepted_status = if index == 12 { 204 } else { 200 };
        let source = plain_config(peer.addr.port()).replacen(
            "    expected-status: 204\n    headers:\n",
            &format!(
                "    expected-status: {accepted_status}\n    expected-headers:\n      X-Health: Ready-Binary\n    expected-body-base64: '{expected_b64}'\n    forbidden-headers: [Server]\n    headers:\n"
            ),
            1,
        );
        assert_eq!(source.matches("expected-body-base64:").count(), 1);
        let engine = start_engine(&source, TrustAnchors::Webpki).await;
        let before = engine.health();
        assert_eq!(before.groups["Auto"].completed_rounds, 0, "case {index}");
        assert_eq!(
            before.groups["Auto"].nodes["upstream"].outcome, "NOT_YET_PROBED",
            "case {index}"
        );
        assert!(
            peer.captured.outer.lock().unwrap().is_empty(),
            "case {index}"
        );
        assert!(
            peer.captured.inner.lock().unwrap().is_empty(),
            "case {index}"
        );
        let result = timeout(IO, engine.probe_group_now("Auto"))
            .await
            .unwrap_or_else(|_| panic!("case {index} probe timeout"))
            .unwrap_or_else(|error| panic!("case {index} probe error: {error:?}"));
        assert_eq!(result.completed_rounds, 1, "case {index}");
        let node = &result.nodes["upstream"];
        assert!(!node.alive, "case {index}");
        assert_eq!(node.latency_ms, None, "case {index}");
        assert_eq!(node.outcome, expected_outcome, "case {index}");
        assert_eq!(
            (node.attempts, node.consecutive_failures),
            (1, 1),
            "case {index}"
        );
        let snapshot = engine.health();
        let debug = format!("{snapshot:?}");
        assert_eq!(snapshot.generation, 1, "case {index}");
        for leaked in [
            "expected-body-base64",
            "expected_body_base64",
            "HealthExpectedBodyBase64",
            "expected-body",
            "expected_body",
            "forbidden-headers",
            "forbidden_headers",
            "X-Health",
            "Server",
            "Ready-Binary",
            "ready-binary",
            "Zm9v",
            "QWJD",
            "AAECf4D+",
            encoded,
            "synthetic-forbidden",
            "application/octet-stream",
            "synthetic-plain-header-secret",
            "alpha  beta",
            "h.example/health",
        ] {
            assert!(
                !debug.contains(leaked),
                "case {index} snapshot exposed {leaked}"
            );
        }
        let outer = peer.captured.outer.lock().unwrap().clone();
        let inner = peer.captured.inner.lock().unwrap().clone();
        assert_eq!((outer.len(), inner.len()), (1, 1), "case {index}");
        assert_eq!(
            String::from_utf8(outer[0].clone()).unwrap(),
            "CONNECT h.example:80 HTTP/1.1\r\nHost: h.example:80\r\n\r\n",
            "case {index}"
        );
        assert_eq!(
            inner[0],
            b"GET /health?probe=wire HTTP/1.1\r\nHost: h.example\r\nUser-Agent: yone-health/1\r\nAccept: */*\r\nConnection: close\r\nAuthorization: Bearer  synthetic-plain-header-secret\r\nX-Trace: alpha  beta\r\n\r\n".to_vec(),
            "case {index}"
        );
        peer.captured.assert_clean();
        stop_engine(&engine).await;
        peer.close();
        let _ = peer.handle.await;
    }

    let tls = spawn_tls_peer_bytes(
        b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\nbar".to_vec(),
    )
    .await;
    let secure_source = secure_config(tls.addr.port()).replacen(
        "    method: HEAD\n",
        "    method: GET\n    expected-body-base64: 'Zm9v'\n",
        1,
    );
    assert_eq!(secure_source.matches("expected-body-base64:").count(), 1);
    assert!(secure_source.contains("method: GET"));
    let engine = start_engine(&secure_source, TrustAnchors::Custom(vec![TEST_CA.to_vec()])).await;
    let before = engine.health();
    assert_eq!(before.groups["Auto"].completed_rounds, 0);
    assert_eq!(
        before.groups["Auto"].nodes["upstream"].outcome,
        "NOT_YET_PROBED"
    );
    assert!(tls.captured.outer.lock().unwrap().is_empty());
    assert!(tls.captured.inner.lock().unwrap().is_empty());
    let result = timeout(IO, engine.probe_group_now("Auto"))
        .await
        .expect("on-demand trusted TLS mismatched binary probe timeout")
        .expect("on-demand trusted TLS mismatched binary probe");
    assert_eq!(result.kind, "fallback");
    assert_eq!(result.completed_rounds, 1);
    let node = &result.nodes["upstream"];
    assert!(!node.alive);
    assert_eq!(node.latency_ms, None);
    assert_eq!(node.outcome, "HEALTH_HTTP_UNEXPECTED_BODY");
    assert_eq!((node.attempts, node.consecutive_failures), (1, 1));
    let snapshot = engine.health();
    assert_eq!(snapshot.generation, 1);
    let debug = format!("{snapshot:?}");
    for leaked in [
        "expected-body-base64",
        "expected_body_base64",
        "HealthExpectedBodyBase64",
        "expected-body",
        "expected_body",
        "Zm9v",
        "bar",
        "synthetic-tls-header-secret",
        "tls-wire",
        "localhost/secure/check",
        "X-Api-Key",
        "X-Trace",
        "Authorization",
        "Content-Length",
    ] {
        assert!(!debug.contains(leaked), "TLS snapshot exposed {leaked}");
    }
    let outer = tls.captured.outer.lock().unwrap().clone();
    let inner = tls.captured.inner.lock().unwrap().clone();
    assert_eq!((outer.len(), inner.len()), (1, 1));
    assert_eq!(
        String::from_utf8(outer[0].clone()).unwrap(),
        "CONNECT localhost:443 HTTP/1.1\r\nHost: localhost:443\r\n\r\n"
    );
    assert_eq!(
        inner[0],
        b"GET /secure/check?wire=1 HTTP/1.1\r\nHost: localhost\r\nUser-Agent: yone-health/1\r\nAccept: */*\r\nConnection: close\r\nX-Api-Key: synthetic-tls-header-secret\r\nX-Trace: tls-wire\r\n\r\n".to_vec()
    );
    tls.captured.assert_clean();
    stop_engine(&engine).await;
    tls.close();
    let _ = tls.handle.await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn configured_base64_expected_prefixes_match_binary_plain_and_trusted_tls_without_waiting_for_the_rest_or_changing_wire(
) {
    let raw_plain: &[u8] = &[0, 1, 2, 127, 128, 254, 255, 13, 10, 65, 66, 67, 0, 255];
    let encoded_plain = "AAECf4D+/w0KQUJDAP8=";
    let mut plain_response = b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nX-Health: Ready-Prefix\r\nContent-Length: 65536\r\nConnection: close\r\n\r\n".to_vec();
    plain_response.extend_from_slice(raw_plain);
    plain_response.extend_from_slice(b"trailing-unread");
    let plain = spawn_held_plain_peer_bytes(plain_response).await;
    let plain_source = plain_config(plain.addr.port()).replacen(
        "    expected-status: 204\n    headers:\n",
        &format!(
            "    expected-status: 200\n    expected-headers:\n      X-Health: Ready-Prefix\n      Content-Type: application/octet-stream\n    expected-body-base64-prefix: '{encoded_plain}'\n    headers:\n"
        ),
        1,
    );
    assert_eq!(
        plain_source.matches("expected-body-base64-prefix:").count(),
        1
    );
    assert!(plain_source.contains("expected-body-base64-prefix: 'AAECf4D+/w0KQUJDAP8='"));
    let engine = start_engine(&plain_source, TrustAnchors::Webpki).await;
    let before = engine.health();
    assert_eq!(before.groups["Auto"].completed_rounds, 0);
    assert_eq!(
        before.groups["Auto"].nodes["upstream"].outcome,
        "NOT_YET_PROBED"
    );
    assert!(plain.captured.outer.lock().unwrap().is_empty());
    assert!(plain.captured.inner.lock().unwrap().is_empty());
    let result = timeout(IO, engine.probe_group_now("Auto"))
        .await
        .expect("on-demand plain binary prefix probe timeout")
        .expect("on-demand plain binary prefix probe");
    assert_eq!(result.kind, "url-test");
    assert_eq!(result.completed_rounds, 1);
    let node = &result.nodes["upstream"];
    assert!(node.alive && node.latency_ms.is_some());
    assert_eq!(node.outcome, "HEALTH_OK");
    assert_eq!((node.attempts, node.consecutive_failures), (1, 0));
    let snapshot = engine.health();
    assert_eq!(snapshot.generation, 1);
    assert_sanitized(
        &snapshot,
        &[
            "synthetic-plain-header-secret",
            "alpha  beta",
            "h.example/health",
            encoded_plain,
            "AAECf4D+",
            "Ready-Prefix",
            "ready-prefix",
            "application/octet-stream",
            "trailing-unread",
        ],
    );
    let outer = plain.captured.outer.lock().unwrap().clone();
    let inner = plain.captured.inner.lock().unwrap().clone();
    assert_eq!((outer.len(), inner.len()), (1, 1));
    assert_eq!(
        String::from_utf8(outer[0].clone()).unwrap(),
        "CONNECT h.example:80 HTTP/1.1\r\nHost: h.example:80\r\n\r\n"
    );
    assert_eq!(
        inner[0],
        b"GET /health?probe=wire HTTP/1.1\r\nHost: h.example\r\nUser-Agent: yone-health/1\r\nAccept: */*\r\nConnection: close\r\nAuthorization: Bearer  synthetic-plain-header-secret\r\nX-Trace: alpha  beta\r\n\r\n".to_vec()
    );
    assert!(!inner[0]
        .windows(encoded_plain.len())
        .any(|window| window == encoded_plain.as_bytes()));
    plain.captured.assert_clean();
    stop_engine(&engine).await;
    plain.close();
    let _ = plain.handle.await;

    let raw_tls: &[u8] = &[0xde, 0xad, 0xbe, 0xef, 0x00, 0xff];
    let encoded_tls = "3q2+7wD/";
    let mut tls_response = b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nX-Health: Tls-Binary-Prefix\r\nContent-Length: 60000\r\nConnection: close\r\n\r\n".to_vec();
    tls_response.extend_from_slice(raw_tls);
    tls_response.extend_from_slice(b"unread-TLS-tail-AbC");
    let tls = spawn_held_tls_peer_bytes(tls_response).await;
    let secure_source = secure_config(tls.addr.port()).replacen(
        "    method: HEAD\n",
        &format!(
            "    method: GET\n    expected-headers:\n      X-Health: Tls-Binary-Prefix\n      Content-Type: application/octet-stream\n    expected-body-base64-prefix: '{encoded_tls}'\n"
        ),
        1,
    );
    assert_eq!(
        secure_source
            .matches("expected-body-base64-prefix:")
            .count(),
        1
    );
    assert!(secure_source.contains("method: GET"));
    let engine = start_engine(&secure_source, TrustAnchors::Custom(vec![TEST_CA.to_vec()])).await;
    let before = engine.health();
    assert_eq!(before.groups["Auto"].completed_rounds, 0);
    assert_eq!(
        before.groups["Auto"].nodes["upstream"].outcome,
        "NOT_YET_PROBED"
    );
    assert!(tls.captured.outer.lock().unwrap().is_empty());
    assert!(tls.captured.inner.lock().unwrap().is_empty());
    let result = timeout(IO, engine.probe_group_now("Auto"))
        .await
        .expect("on-demand trusted TLS binary prefix probe timeout")
        .expect("on-demand trusted TLS binary prefix probe");
    assert_eq!(result.kind, "fallback");
    assert_eq!(result.completed_rounds, 1);
    let node = &result.nodes["upstream"];
    assert!(node.alive && node.latency_ms.is_some());
    assert_eq!(node.outcome, "HEALTH_OK");
    assert_eq!((node.attempts, node.consecutive_failures), (1, 0));
    let snapshot = engine.health();
    assert_eq!(snapshot.generation, 1);
    assert_sanitized(
        &snapshot,
        &[
            "synthetic-tls-header-secret",
            "tls-wire",
            "localhost/secure/check",
            encoded_tls,
            "3q2+7w",
            "Tls-Binary-Prefix",
            "tls-binary-prefix",
            "application/octet-stream",
            "unread-TLS-tail-AbC",
        ],
    );
    let outer = tls.captured.outer.lock().unwrap().clone();
    let inner = tls.captured.inner.lock().unwrap().clone();
    assert_eq!((outer.len(), inner.len()), (1, 1));
    assert_eq!(
        String::from_utf8(outer[0].clone()).unwrap(),
        "CONNECT localhost:443 HTTP/1.1\r\nHost: localhost:443\r\n\r\n"
    );
    assert_eq!(
        inner[0],
        b"GET /secure/check?wire=1 HTTP/1.1\r\nHost: localhost\r\nUser-Agent: yone-health/1\r\nAccept: */*\r\nConnection: close\r\nX-Api-Key: synthetic-tls-header-secret\r\nX-Trace: tls-wire\r\n\r\n".to_vec()
    );
    assert!(!inner[0]
        .windows(encoded_tls.len())
        .any(|window| window == encoded_tls.as_bytes()));
    tls.captured.assert_clean();
    stop_engine(&engine).await;
    tls.close();
    let _ = tls.handle.await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn base64_expected_prefix_mismatches_framing_failures_and_precedence_fail_closed_without_leaks(
) {
    let raw: &[u8] = &[0, 1, 2, 127, 128, 254, 255, 13, 10, 65, 66, 67, 0, 255];
    let encoded = "AAECf4D+/w0KQUJDAP8=";
    let wire = |status: &str, headers: &str, body: &[u8]| -> Vec<u8> {
        let mut response =
            format!("HTTP/1.1 {status}\r\n{headers}Connection: close\r\n\r\n").into_bytes();
        response.extend_from_slice(body);
        response
    };
    let mut wrong_binary = raw.to_vec();
    wrong_binary[1] ^= 1;
    let cases: Vec<(&'static str, Vec<u8>, &'static str, &'static str)> = vec![
        (
            "status before framing and body",
            wire(
                "201 Created",
                "X-Health: Ready-Prefix\r\nTransfer-Encoding: chunked\r\n",
                b"3\r\nfoo\r\n0\r\n\r\n",
            ),
            "Zm9v",
            "HEALTH_HTTP_UNEXPECTED_STATUS",
        ),
        (
            "header value exact before framing and body",
            wire(
                "200 OK",
                "X-Health: ready-prefix\r\nTransfer-Encoding: chunked\r\n",
                b"3\r\nfoo\r\n0\r\n\r\n",
            ),
            "Zm9v",
            "HEALTH_HTTP_UNEXPECTED_HEADER",
        ),
        (
            "forbidden header before body",
            wire(
                "200 OK",
                "X-Health: Ready-Prefix\r\nServer: synthetic-forbidden\r\nContent-Length: 3\r\n",
                b"bar",
            ),
            "Zm9v",
            "HEALTH_HTTP_FORBIDDEN_HEADER",
        ),
        (
            "ASCII case differs without folding",
            wire(
                "200 OK",
                "X-Health: Ready-Prefix\r\nContent-Length: 3\r\n",
                b"abc",
            ),
            "QWJD",
            "HEALTH_HTTP_UNEXPECTED_BODY",
        ),
        (
            "binary prefix mismatch with huge declared length",
            wire(
                "200 OK",
                "X-Health: Ready-Prefix\r\nContent-Length: 65536\r\n",
                &wrong_binary,
            ),
            encoded,
            "HEALTH_HTTP_UNEXPECTED_BODY",
        ),
        (
            "declared length shorter than decoded prefix",
            wire(
                "200 OK",
                "X-Health: Ready-Prefix\r\nContent-Length: 13\r\n",
                &raw[..13],
            ),
            encoded,
            "HEALTH_HTTP_UNEXPECTED_BODY",
        ),
        (
            "chunked body not enabled for raw Base64 prefix",
            wire(
                "200 OK",
                "X-Health: Ready-Prefix\r\nTransfer-Encoding: chunked\r\n",
                b"3\r\nfoo\r\n0\r\n\r\n",
            ),
            "Zm9v",
            "HEALTH_RESPONSE_UNSUPPORTED_FRAMING",
        ),
        (
            "missing content length",
            wire("200 OK", "X-Health: Ready-Prefix\r\n", b"foo"),
            "Zm9v",
            "HEALTH_RESPONSE_UNSUPPORTED_FRAMING",
        ),
        (
            "duplicate content length",
            wire(
                "200 OK",
                "X-Health: Ready-Prefix\r\nContent-Length: 3\r\nContent-Length: 3\r\n",
                b"foo",
            ),
            "Zm9v",
            "HEALTH_INVALID_RESPONSE",
        ),
        (
            "invalid content length",
            wire(
                "200 OK",
                "X-Health: Ready-Prefix\r\nContent-Length: 3x\r\n",
                b"foo",
            ),
            "Zm9v",
            "HEALTH_INVALID_RESPONSE",
        ),
        (
            "declared huge prefix truncated before decoded length",
            wire(
                "200 OK",
                "X-Health: Ready-Prefix\r\nContent-Length: 65536\r\n",
                &raw[..5],
            ),
            encoded,
            "HEALTH_INCOMPLETE_BODY",
        ),
        (
            "declared equal to prefix but truncated",
            wire(
                "200 OK",
                "X-Health: Ready-Prefix\r\nContent-Length: 14\r\n",
                &raw[..13],
            ),
            encoded,
            "HEALTH_INCOMPLETE_BODY",
        ),
        (
            "bodyless status rejects nonempty prefix without framing",
            wire("204 No Content", "X-Health: Ready-Prefix\r\n", b""),
            "Zm9v",
            "HEALTH_HTTP_UNEXPECTED_BODY",
        ),
        (
            "identity transfer encoding rejected with content length",
            wire(
                "200 OK",
                "X-Health: Ready-Prefix\r\nTransfer-Encoding: identity\r\nContent-Length: 14\r\n",
                raw,
            ),
            encoded,
            "HEALTH_RESPONSE_UNSUPPORTED_FRAMING",
        ),
    ];
    for (index, (label, response, expected_b64, expected_outcome)) in cases.into_iter().enumerate()
    {
        let peer = spawn_plain_peer_bytes(response).await;
        let accepted_status = if index == 12 { 204 } else { 200 };
        let source = plain_config(peer.addr.port()).replacen(
            "    expected-status: 204\n    headers:\n",
            &format!(
                "    expected-status: {accepted_status}\n    expected-headers:\n      X-Health: Ready-Prefix\n    expected-body-base64-prefix: '{expected_b64}'\n    forbidden-headers: [Server]\n    headers:\n"
            ),
            1,
        );
        assert_eq!(
            source.matches("expected-body-base64-prefix:").count(),
            1,
            "case {index} {label}"
        );
        let engine = start_engine(&source, TrustAnchors::Webpki).await;
        let before = engine.health();
        assert_eq!(
            before.groups["Auto"].completed_rounds, 0,
            "case {index} {label}"
        );
        assert_eq!(
            before.groups["Auto"].nodes["upstream"].outcome, "NOT_YET_PROBED",
            "case {index} {label}"
        );
        assert!(
            peer.captured.outer.lock().unwrap().is_empty(),
            "case {index} {label}"
        );
        assert!(
            peer.captured.inner.lock().unwrap().is_empty(),
            "case {index} {label}"
        );
        let result = timeout(IO, engine.probe_group_now("Auto"))
            .await
            .unwrap_or_else(|_| panic!("case {index} {label} probe timeout"))
            .unwrap_or_else(|error| panic!("case {index} {label} probe error: {error:?}"));
        assert_eq!(result.completed_rounds, 1, "case {index} {label}");
        let node = &result.nodes["upstream"];
        assert!(!node.alive, "case {index} {label}");
        assert_eq!(node.latency_ms, None, "case {index} {label}");
        assert_eq!(node.outcome, expected_outcome, "case {index} {label}");
        assert_eq!(
            (node.attempts, node.consecutive_failures),
            (1, 1),
            "case {index} {label}"
        );
        let snapshot = engine.health();
        let debug = format!("{snapshot:?}");
        assert_eq!(snapshot.generation, 1, "case {index} {label}");
        for leaked in [
            "expected-body-base64-prefix",
            "expected_body_base64_prefix",
            "HealthExpectedBodyBase64Prefix",
            "expected-body-base64",
            "expected_body_base64",
            "HealthExpectedBodyBase64",
            "expected-body",
            "expected_body",
            "forbidden-headers",
            "forbidden_headers",
            "X-Health",
            "Server",
            "Ready-Prefix",
            "ready-prefix",
            "Zm9v",
            "QWJD",
            "AAECf4D+",
            encoded,
            "synthetic-forbidden",
            "synthetic-plain-header-secret",
            "alpha  beta",
            "h.example/health",
        ] {
            assert!(
                !debug.contains(leaked),
                "case {index} {label} snapshot exposed {leaked}"
            );
        }
        let outer = peer.captured.outer.lock().unwrap().clone();
        let inner = peer.captured.inner.lock().unwrap().clone();
        assert_eq!((outer.len(), inner.len()), (1, 1), "case {index} {label}");
        assert_eq!(
            String::from_utf8(outer[0].clone()).unwrap(),
            "CONNECT h.example:80 HTTP/1.1\r\nHost: h.example:80\r\n\r\n",
            "case {index} {label}"
        );
        assert_eq!(
            inner[0],
            b"GET /health?probe=wire HTTP/1.1\r\nHost: h.example\r\nUser-Agent: yone-health/1\r\nAccept: */*\r\nConnection: close\r\nAuthorization: Bearer  synthetic-plain-header-secret\r\nX-Trace: alpha  beta\r\n\r\n".to_vec(),
            "case {index} {label}"
        );
        peer.captured.assert_clean();
        stop_engine(&engine).await;
        peer.close();
        let _ = peer.handle.await;
    }

    let tls = spawn_tls_peer_bytes(
        b"HTTP/1.1 200 OK\r\nContent-Length: 60000\r\nConnection: close\r\n\r\n\xde\xad\xbe\xef\x00".to_vec(),
    )
    .await;
    let secure_source = secure_config(tls.addr.port()).replacen(
        "    method: HEAD\n",
        "    method: GET\n    expected-body-base64-prefix: '3q2+7wD/'\n",
        1,
    );
    assert_eq!(
        secure_source
            .matches("expected-body-base64-prefix:")
            .count(),
        1
    );
    assert!(secure_source.contains("method: GET"));
    let engine = start_engine(&secure_source, TrustAnchors::Custom(vec![TEST_CA.to_vec()])).await;
    let before = engine.health();
    assert_eq!(before.groups["Auto"].completed_rounds, 0);
    assert_eq!(
        before.groups["Auto"].nodes["upstream"].outcome,
        "NOT_YET_PROBED"
    );
    assert!(tls.captured.outer.lock().unwrap().is_empty());
    assert!(tls.captured.inner.lock().unwrap().is_empty());
    let result = timeout(IO, engine.probe_group_now("Auto"))
        .await
        .expect("on-demand trusted TLS truncated binary prefix probe timeout")
        .expect("on-demand trusted TLS truncated binary prefix probe");
    assert_eq!(result.kind, "fallback");
    assert_eq!(result.completed_rounds, 1);
    let node = &result.nodes["upstream"];
    assert!(!node.alive);
    assert_eq!(node.latency_ms, None);
    assert_eq!(node.outcome, "HEALTH_INCOMPLETE_BODY");
    assert_eq!((node.attempts, node.consecutive_failures), (1, 1));
    let snapshot = engine.health();
    assert_eq!(snapshot.generation, 1);
    let debug = format!("{snapshot:?}");
    for leaked in [
        "expected-body-base64-prefix",
        "expected_body_base64_prefix",
        "HealthExpectedBodyBase64Prefix",
        "expected-body-base64",
        "expected_body_base64",
        "HealthExpectedBodyBase64",
        "expected-body",
        "expected_body",
        "3q2+7wD/",
        "3q2+7w",
        "synthetic-tls-header-secret",
        "tls-wire",
        "localhost/secure/check",
        "X-Api-Key",
        "X-Trace",
        "Authorization",
        "Content-Length",
    ] {
        assert!(!debug.contains(leaked), "TLS snapshot exposed {leaked}");
    }
    let outer = tls.captured.outer.lock().unwrap().clone();
    let inner = tls.captured.inner.lock().unwrap().clone();
    assert_eq!((outer.len(), inner.len()), (1, 1));
    assert_eq!(
        String::from_utf8(outer[0].clone()).unwrap(),
        "CONNECT localhost:443 HTTP/1.1\r\nHost: localhost:443\r\n\r\n"
    );
    assert_eq!(
        inner[0],
        b"GET /secure/check?wire=1 HTTP/1.1\r\nHost: localhost\r\nUser-Agent: yone-health/1\r\nAccept: */*\r\nConnection: close\r\nX-Api-Key: synthetic-tls-header-secret\r\nX-Trace: tls-wire\r\n\r\n".to_vec()
    );
    tls.captured.assert_clean();
    stop_engine(&engine).await;
    tls.close();
    let _ = tls.handle.await;
}
