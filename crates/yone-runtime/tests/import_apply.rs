use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use tokio::time::timeout;
use yone_core::parse_config;
use yone_runtime::{
    FullEngine, ImportApplyReceipt, ImportCollisionPolicy, ImportOptions, RuntimeError,
};

const IO: Duration = Duration::from_secs(5);
const SAFETY: Duration = Duration::from_secs(15);
const OLD_PASSWORD: &str = "s3cr3t-synthetic";
const OLD_TOKEN: &str = "YWxpY2U6czNjcjN0LXN5bnRoZXRpYw==";
const NEW_PASSWORD: &str = "p@per-route-secret";
const NEW_TOKEN: &str = "Ym9iOnBAcGVyLXJvdXRlLXNlY3JldA==";

async fn read_exact_timed(stream: &mut TcpStream, bytes: &mut [u8]) {
    timeout(IO, stream.read_exact(bytes))
        .await
        .expect("read timeout")
        .expect("unexpected EOF");
}

async fn read_head(stream: &mut TcpStream) -> Vec<u8> {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        assert!(head.len() < 32 * 1024, "oversized response head");
        let mut one = [0u8; 1];
        read_exact_timed(stream, &mut one).await;
        head.push(one[0]);
    }
    head
}

fn baseline_yaml(old_port: u16) -> String {
    format!(
        "yone-profile: full-v2\n\
         mode: rule\n\
         mixed-port: 0\n\
         bind-address: 127.0.0.1\n\
         allow-lan: false\n\
         log-level: info\n\
         proxies:\n\
         \x20 - name: old-http\n\
         \x20   type: http\n\
         \x20   server: 127.0.0.1\n\
         \x20   port: {old_port}\n\
         \x20   username: alice\n\
         \x20   password: {OLD_PASSWORD}\n\
         proxy-groups:\n\
         \x20 - name: manual\n\
         \x20   type: select\n\
         \x20   proxies: [old-http]\n\
         rules:\n\
         \x20 - MATCH,manual\n"
    )
}

async fn started(source: &str) -> (FullEngine, SocketAddr) {
    let config = parse_config(source)
        .unwrap_or_else(|error| panic!("fixture rejected {}: {}", error.code, error.message));
    let engine = FullEngine::new(config);
    let status = timeout(IO, engine.start())
        .await
        .expect("start timeout")
        .expect("start failed");
    assert_eq!(status.state, "running");
    let addr: SocketAddr = status
        .mixed_address
        .expect("mixed address")
        .parse()
        .unwrap();
    assert!(addr.ip().is_loopback());
    (engine, addr)
}

struct AuthEchoProxy {
    addr: SocketAddr,
    seen: Arc<Mutex<Vec<Vec<u8>>>>,
    handle: JoinHandle<()>,
}

impl AuthEchoProxy {
    async fn spawn(expected_token: &'static str) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let task_seen = seen.clone();
        let handle = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let seen = task_seen.clone();
                tokio::spawn(async move {
                    let head = read_head(&mut stream).await;
                    seen.lock().unwrap().push(head.clone());
                    let text = String::from_utf8_lossy(&head);
                    let expected = format!("Proxy-Authorization: Basic {expected_token}\r\n");
                    if !text.starts_with("CONNECT ") || !text.contains(&expected) {
                        let _ = stream
                            .write_all(
                                b"HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                            )
                            .await;
                        let _ = stream.shutdown().await;
                        return;
                    }
                    if stream
                        .write_all(
                            b"HTTP/1.1 200 Connection Established\r\nX-Fake-Upstream: auth-echo\r\n\r\n",
                        )
                        .await
                        .is_err()
                    {
                        return;
                    }
                    let mut buf = [0u8; 4096];
                    loop {
                        let Ok(Ok(n)) = timeout(SAFETY, stream.read(&mut buf)).await else {
                            break;
                        };
                        if n == 0 || stream.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                    let _ = stream.shutdown().await;
                });
            }
        });
        Self { addr, seen, handle }
    }

    fn count(&self) -> usize {
        self.seen.lock().unwrap().len()
    }

    fn heads_text(&self) -> String {
        self.seen
            .lock()
            .unwrap()
            .iter()
            .map(|head| String::from_utf8_lossy(head).into_owned())
            .collect::<Vec<_>>()
            .join("\n")
    }

    fn close(self) {
        self.handle.abort();
    }
}

async fn open_tunnel(mixed: SocketAddr, authority: &str) -> TcpStream {
    let mut stream = timeout(IO, TcpStream::connect(mixed))
        .await
        .unwrap()
        .unwrap();
    let request = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n");
    timeout(IO, stream.write_all(request.as_bytes()))
        .await
        .unwrap()
        .unwrap();
    let head = read_head(&mut stream).await;
    assert!(
        head.starts_with(b"HTTP/1.1 200 "),
        "CONNECT failed: {}",
        String::from_utf8_lossy(&head)
    );
    stream
}

async fn roundtrip(stream: &mut TcpStream, payload: &[u8]) {
    timeout(IO, stream.write_all(payload))
        .await
        .unwrap()
        .unwrap();
    let mut echoed = vec![0u8; payload.len()];
    read_exact_timed(stream, &mut echoed).await;
    assert_eq!(echoed, payload);
}

async fn open_tunnel_with_optional_authorization(
    mixed: SocketAddr,
    authority: &str,
    authorization: Option<&str>,
) -> (TcpStream, Vec<u8>) {
    let mut stream = timeout(IO, TcpStream::connect(mixed))
        .await
        .unwrap()
        .unwrap();
    let header = authorization
        .map(|value| format!("Proxy-Authorization: {value}\r\n"))
        .unwrap_or_default();
    let request = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n{header}\r\n");
    timeout(IO, stream.write_all(request.as_bytes()))
        .await
        .unwrap()
        .unwrap();
    let head = read_head(&mut stream).await;
    (stream, head)
}

async fn assert_proxy_auth_required_without_upstream_contact(
    mixed: SocketAddr,
    authority: &str,
    authorization: Option<&str>,
    peer: &AuthEchoProxy,
    secrets: &[&str],
) {
    let before = peer.count();
    let (mut denied, head) =
        open_tunnel_with_optional_authorization(mixed, authority, authorization).await;
    assert!(
        head.starts_with(b"HTTP/1.1 407 Proxy Authentication Required\r\n"),
        "unexpected rejected response: {}",
        String::from_utf8_lossy(&head)
    );
    let text = String::from_utf8_lossy(&head);
    assert!(text.contains("Proxy-Authenticate: Basic realm=\"Yone\""));
    assert_secret_free(&text, secrets);
    let mut body = Vec::new();
    timeout(IO, denied.read_to_end(&mut body))
        .await
        .unwrap()
        .unwrap();
    let body_text = String::from_utf8_lossy(&body);
    assert_eq!(body_text, "Yone: proxy authentication required\n");
    assert_secret_free(&body_text, secrets);
    assert_eq!(peer.count(), before, "rejected request reached upstream");
}

fn assert_secret_free(text: &str, secrets: &[&str]) {
    for secret in secrets {
        assert!(!text.contains(secret), "secret material leaked into output");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn baseline_authentication_drift_is_rejected_and_applied_import_keeps_inbound_credentials() {
    let old = AuthEchoProxy::spawn(OLD_TOKEN).await;
    let new = AuthEchoProxy::spawn(NEW_TOKEN).await;
    let baseline = baseline_yaml(old.addr.port()).replace(
        "proxies:\n",
        "authentication:\n  - alice:s3cr3t-synthetic\nproxies:\n",
    );
    let (engine, mixed) = started(&baseline).await;
    engine.set_group_selection("manual", "old-http").unwrap();
    let drifted_baseline = baseline.replace("alice:s3cr3t-synthetic", "alice:changed-synthetic");
    assert_ne!(drifted_baseline, baseline);
    let input = format!(
        "http://bob:p%40per-route-secret@127.0.0.1:{}#old-http\n",
        new.addr.port()
    );
    let secrets = [
        "alice",
        OLD_PASSWORD,
        OLD_TOKEN,
        "changed-synthetic",
        "bob",
        NEW_PASSWORD,
        NEW_TOKEN,
        "carol-secret",
    ];

    // Both an absent header and a wrong password are rejected before routing.
    assert_proxy_auth_required_without_upstream_contact(
        mixed,
        "missing-credentials.invalid:443",
        None,
        &old,
        &secrets,
    )
    .await;
    let wrong_password = format!("Basic {}", "YWxpY2U6d3Jvbmctc3ludGhldGljLXBhc3N3b3Jk");
    assert_proxy_auth_required_without_upstream_contact(
        mixed,
        "wrong-password.invalid:443",
        Some(&wrong_password),
        &old,
        &secrets,
    )
    .await;

    let authorization = format!("Basic {OLD_TOKEN}");
    let (mut pinned, head) = open_tunnel_with_optional_authorization(
        mixed,
        "before-drift.invalid:443",
        Some(&authorization),
    )
    .await;
    assert!(head.starts_with(b"HTTP/1.1 200 "));
    roundtrip(&mut pinned, b"before-drift").await;
    assert_eq!(old.count(), 1);
    assert_eq!(new.count(), 0);

    // Changing only the published baseline's authentication is still drift.
    let drift = engine
        .apply_import(
            &drifted_baseline,
            input.as_bytes(),
            ImportOptions::strict(),
            ImportCollisionPolicy::Replace,
        )
        .await
        .unwrap_err();
    assert_eq!(drift.code, "IMPORT_BASELINE_DRIFT");
    assert_secret_free(&format!("{drift} {drift:?}"), &secrets);
    assert_eq!(engine.config_generation(), 1);
    assert_eq!(engine.status().state, "running");
    assert_eq!(old.count(), 1);
    assert_eq!(new.count(), 0);
    assert_eq!(
        engine.group_selection("manual").as_deref(),
        Some("old-http")
    );

    // Applying against the real baseline publishes new outbound credentials
    // without dropping the separate inbound authentication policy.
    let receipt = engine
        .apply_import(
            &baseline,
            input.as_bytes(),
            ImportOptions::strict(),
            ImportCollisionPolicy::Replace,
        )
        .await
        .expect("baseline and inbound authentication are unchanged");
    assert_eq!(receipt.previous_generation, 1);
    assert_eq!(receipt.generation, 2);
    assert_eq!(receipt.replaced_nodes, 1);
    assert_eq!(receipt.rejected_items, 0);
    assert_secret_free(&format!("{receipt:?}"), &secrets);
    assert_eq!(engine.config_generation(), 2);
    assert_eq!(old.count(), 1);
    assert_eq!(new.count(), 0);

    assert_proxy_auth_required_without_upstream_contact(
        mixed,
        "still-backed-by-new.invalid:443",
        None,
        &new,
        &secrets,
    )
    .await;
    let (mut fresh, head) = open_tunnel_with_optional_authorization(
        mixed,
        "after-drift.invalid:443",
        Some(&authorization),
    )
    .await;
    assert!(head.starts_with(b"HTTP/1.1 200 "));
    roundtrip(&mut fresh, b"after-drift").await;
    assert_eq!(old.count(), 1);
    assert_eq!(new.count(), 1);
    let new_heads = new.heads_text();
    assert!(new_heads.contains(NEW_TOKEN));
    assert!(!new_heads.contains(OLD_TOKEN));
    assert!(!new_heads.contains("alice"));
    // Whether the runtime reuses the established upstream connection or
    // dials another one, the stale session never reaches the new proxy.
    roundtrip(&mut pinned, b"pinned-still-old").await;
    assert_eq!(new.count(), 1);
    assert!(old.count() >= 1);
    let old_heads = old.heads_text();
    assert!(old_heads.contains(OLD_TOKEN));
    assert!(!old_heads.contains(NEW_TOKEN));

    drop(fresh);
    drop(pinned);
    let stopped = timeout(SAFETY, engine.stop()).await.unwrap();
    assert_eq!(stopped.state, "stopped");
    old.close();
    new.close();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn explicit_replace_routes_new_sessions_with_new_credentials_and_keeps_pinned_old_session() {
    let old = AuthEchoProxy::spawn(OLD_TOKEN).await;
    let new = AuthEchoProxy::spawn(NEW_TOKEN).await;
    let baseline = baseline_yaml(old.addr.port());
    let (engine, mixed) = started(&baseline).await;
    assert_eq!(engine.config_generation(), 1);

    let selection = engine.set_group_selection("manual", "old-http").unwrap();
    assert_eq!(selection.generation, 1);

    // One already-established session pinned to generation 1 / old-http.
    let mut pinned = open_tunnel(mixed, "before-apply.invalid:443").await;
    roundtrip(&mut pinned, b"before-apply").await;
    assert_eq!(old.count(), 1);
    assert_eq!(new.count(), 0);
    assert!(old.heads_text().contains(OLD_TOKEN));

    let input = format!(
        "http://bob:p%40per-route-secret@127.0.0.1:{}#old-http\n",
        new.addr.port()
    );
    let secrets = [
        "alice",
        OLD_PASSWORD,
        OLD_TOKEN,
        "bob",
        NEW_PASSWORD,
        NEW_TOKEN,
        "old-http",
        "127.0.0.1",
    ];

    // Default policy rejects a same-name collision without touching routing.
    let rejected = engine
        .apply_import(
            &baseline,
            input.as_bytes(),
            ImportOptions::strict(),
            ImportCollisionPolicy::Reject,
        )
        .await
        .unwrap_err();
    assert_eq!(rejected.code, "IMPORT_NAME_COLLISION");
    assert_secret_free(&format!("{rejected} {rejected:?}"), &secrets);
    assert_eq!(engine.config_generation(), 1);
    assert_eq!(engine.status().state, "running");
    assert_eq!(
        engine.group_selection("manual").as_deref(),
        Some("old-http")
    );
    assert_eq!(old.count(), 1);
    assert_eq!(new.count(), 0);

    // The unpinned/new connection after the failed attempt still takes the
    // untouched old route and old credentials.
    let mut still_old = open_tunnel(mixed, "still-old.invalid:443").await;
    roundtrip(&mut still_old, b"still-old").await;
    assert_eq!(old.count(), 2);
    assert_eq!(new.count(), 0);
    drop(still_old);

    // Even explicit Replace can never replace a group outbound. This runs while
    // the original generation-1 baseline is still current.
    let group_collision = format!(
        "http://bob:p%40per-route-secret@127.0.0.1:{}#manual\n",
        new.addr.port()
    );
    let error: RuntimeError = engine
        .apply_import(
            &baseline,
            group_collision.as_bytes(),
            ImportOptions::strict(),
            ImportCollisionPolicy::Replace,
        )
        .await
        .unwrap_err();
    assert_eq!(error.code, "IMPORT_NAME_COLLISION");
    assert_secret_free(&format!("{error} {error:?}"), &secrets);
    assert_eq!(engine.config_generation(), 1);
    assert_eq!(
        engine.group_selection("manual").as_deref(),
        Some("old-http")
    );
    assert_eq!(new.count(), 0);
    assert_eq!(old.count(), 2);

    // Explicit replacement is the only path that permits the collision.
    let receipt: ImportApplyReceipt = engine
        .apply_import(
            &baseline,
            input.as_bytes(),
            ImportOptions::strict(),
            ImportCollisionPolicy::Replace,
        )
        .await
        .expect("explicit replacement");
    assert_eq!(receipt.previous_generation, 1);
    assert_eq!(receipt.generation, 2);
    assert_eq!(receipt.format, "single-uri");
    assert_eq!(receipt.base64_layers, 0);
    assert_eq!(receipt.inner_format, None);
    assert_eq!(receipt.imported_nodes, 1);
    assert_eq!(receipt.added_nodes, 0);
    assert_eq!(receipt.replaced_nodes, 1);
    assert_eq!(receipt.rejected_items, 0);
    assert_eq!(receipt.preserved_selections, 1);
    let receipt_text = format!("{receipt:?} {}", serde_json::to_string(&receipt).unwrap());
    assert_secret_free(&receipt_text, &secrets);
    assert_eq!(engine.config_generation(), 2);
    assert_eq!(
        engine.group_selection("manual").as_deref(),
        Some("old-http")
    );
    assert_eq!(old.count(), 2);
    assert_eq!(new.count(), 0);

    // The held session is still pinned to the pre-import snapshot/upstream.
    roundtrip(&mut pinned, b"after-apply-pinned").await;
    assert_eq!(old.count(), 2);
    assert_eq!(new.count(), 0);
    assert!(!old.heads_text().contains(NEW_TOKEN));

    // A new session uses generation 2: it reaches the new loopback peer and
    // authenticates with the newly imported (percent-decoded) credentials.
    let mut fresh = open_tunnel(mixed, "after-apply.invalid:443").await;
    roundtrip(&mut fresh, b"after-apply-new").await;
    assert_eq!(new.count(), 1);
    assert_eq!(old.count(), 2);
    let new_heads = new.heads_text();
    assert!(new_heads.contains(NEW_TOKEN));
    assert!(!new_heads.contains(OLD_TOKEN));
    assert!(!new_heads.contains("alice"));
    assert!(new_heads.contains("CONNECT after-apply.invalid:443 HTTP/1.1"));

    // The baseline used to reach generation 2 is now stale. Reusing it must
    // fail before importing or publishing anything.
    let stale = engine
        .apply_import(
            &baseline,
            input.as_bytes(),
            ImportOptions::strict(),
            ImportCollisionPolicy::Replace,
        )
        .await
        .unwrap_err();
    assert_eq!(stale.code, "IMPORT_BASELINE_DRIFT");
    assert_secret_free(&format!("{stale} {stale:?}"), &secrets);
    assert_eq!(engine.config_generation(), 2);
    assert_eq!(new.count(), 1);
    assert_eq!(old.count(), 2);

    drop(fresh);
    drop(pinned);
    let stopped = timeout(SAFETY, engine.stop()).await.unwrap();
    assert_eq!(stopped.state, "stopped");
    old.close();
    new.close();
}

async fn assert_unchanged_failure(
    engine: &FullEngine,
    baseline: &str,
    input: &[u8],
    policy: ImportCollisionPolicy,
    expected_code: &str,
    secrets: &[&str],
) -> RuntimeError {
    let before_generation = engine.config_generation();
    let error = engine
        .apply_import(baseline, input, ImportOptions::strict(), policy)
        .await
        .unwrap_err();
    assert_eq!(error.code, expected_code);
    let text = format!(
        "{error} {error:?} {}",
        serde_json::to_string(&error).unwrap()
    );
    assert_secret_free(&text, secrets);
    assert_eq!(engine.config_generation(), before_generation);
    assert_eq!(engine.status().state, "running");
    error
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn drift_invalid_legacy_baselines_bounds_and_model_only_protocols_are_atomic() {
    let old = AuthEchoProxy::spawn(OLD_TOKEN).await;
    let other = AuthEchoProxy::spawn(NEW_TOKEN).await;
    let baseline = baseline_yaml(old.addr.port());
    let (engine, mixed) = started(&baseline).await;
    engine.set_group_selection("manual", "old-http").unwrap();
    let mut pinned = open_tunnel(mixed, "baseline.invalid:443").await;
    roundtrip(&mut pinned, b"baseline").await;
    assert_eq!(old.count(), 1);

    let other_port = other.addr.port();
    let valid_add = format!("http://carol:carol-secret@127.0.0.1:{other_port}#would-add\n");
    let secrets = [
        "carol-secret",
        OLD_PASSWORD,
        OLD_TOKEN,
        "s3cr3t-synthetic",
        "hy2-secret",
        "vmess-secret",
    ];

    // Valid full-v2 YAML that is not the exact currently published baseline.
    let drifted = baseline.replace("log-level: info", "log-level: debug");
    assert_ne!(drifted, baseline);
    assert_unchanged_failure(
        &engine,
        &drifted,
        valid_add.as_bytes(),
        ImportCollisionPolicy::Replace,
        "IMPORT_BASELINE_DRIFT",
        &secrets,
    )
    .await;
    assert_eq!(other.count(), 0);

    // Invalid baseline with secret-like raw text must not be reflected.
    let malformed_baseline = "yone-profile: full-v2\npassword: raw-baseline-secret\n  bad: [\n";
    assert_unchanged_failure(
        &engine,
        malformed_baseline,
        valid_add.as_bytes(),
        ImportCollisionPolicy::Replace,
        "IMPORT_BASELINE_INVALID",
        &["raw-baseline-secret", "carol-secret"],
    )
    .await;

    // A valid legacy config is never upgraded implicitly.
    let legacy = "mode: direct\nmixed-port: 0\n";
    assert_unchanged_failure(
        &engine,
        legacy,
        valid_add.as_bytes(),
        ImportCollisionPolicy::Replace,
        "IMPORT_BASELINE_REQUIRES_FULL_V2",
        &secrets,
    )
    .await;

    // The importer owns input bounds; failures propagate without publishing.
    let oversized = vec![b'a'; yone_import::MAX_INPUT_BYTES + 1];
    assert_unchanged_failure(
        &engine,
        &baseline,
        &oversized,
        ImportCollisionPolicy::Replace,
        "INPUT_TOO_LARGE",
        &secrets,
    )
    .await;
    assert_unchanged_failure(
        &engine,
        &baseline,
        b"http://carol:carol-secret@127.0.0.1:443#\xff\n",
        ImportCollisionPolicy::Replace,
        "INVALID_UTF8",
        &secrets,
    )
    .await;

    // A batch containing one valid executable node and one otherwise valid
    // model-only protocol is rejected in its entirety.
    let mixed_protocols = format!(
        "{valid_add}hysteria2://hy2-secret@127.0.0.1:8443?sni=hy.example.com#would-add-hy2\n"
    );
    assert_unchanged_failure(
        &engine,
        &baseline,
        mixed_protocols.as_bytes(),
        ImportCollisionPolicy::Replace,
        "IMPORT_PROTOCOL_UNSUPPORTED",
        &secrets,
    )
    .await;
    assert_eq!(other.count(), 0);
    assert_eq!(
        engine.group_selection("manual").as_deref(),
        Some("old-http")
    );

    // The untouched old route still works for new and pinned sessions.
    let mut still_old = open_tunnel(mixed, "after-rejections.invalid:443").await;
    roundtrip(&mut still_old, b"unchanged").await;
    roundtrip(&mut pinned, b"pinned-unchanged").await;
    assert_eq!(old.count(), 2);
    assert_eq!(other.count(), 0);
    drop(still_old);
    drop(pinned);
    let stopped = timeout(SAFETY, engine.stop()).await.unwrap();
    assert_eq!(stopped.state, "stopped");
    old.close();
    other.close();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn executable_with_unsupported_options_rejects_whole_batch_without_partial_apply() {
    let old = AuthEchoProxy::spawn(OLD_TOKEN).await;
    let other = AuthEchoProxy::spawn(NEW_TOKEN).await;
    let baseline = baseline_yaml(old.addr.port());
    let (engine, mixed) = started(&baseline).await;
    engine.set_group_selection("manual", "old-http").unwrap();

    let other_port = other.addr.port();
    let valid_http = format!("http://carol:carol-secret@127.0.0.1:{other_port}#would-add-http\n");
    let uuid = "11111111-1111-4111-8111-111111111111";
    let secrets = [
        "carol-secret",
        "plugin-secret",
        "xtls-rprx-vision",
        OLD_TOKEN,
    ];

    // Shadowsocks v2ray-plugin is parsed by the importer but is not an
    // executable full-v2 option: core strict reparse must reject the batch.
    let userinfo = "YWVzLTEyOC1nY206cGx1Z2luLXNlY3JldA=="; // aes-128-gcm:plugin-secret
    let plugin = format!(
        "ss://{userinfo}@127.0.0.1:8443/?plugin=v2ray-plugin%3Bmode%3Dwebsocket%3Bhost%3Dws.example%3Bpath%3D%2Fws%3Btls%3Bmux%3D0#would-add-ss\n"
    );
    let batch = format!("{valid_http}{plugin}");
    let error = assert_unchanged_failure(
        &engine,
        &baseline,
        batch.as_bytes(),
        ImportCollisionPolicy::Replace,
        "IMPORT_OPTION_UNSUPPORTED",
        &secrets,
    )
    .await;
    assert!(
        error.message.contains("UNSUPPORTED_PROXY_FIELD"),
        "unexpected safe classification: {}",
        error.message
    );

    // VLESS with a flow is accepted by the core model but not executable by
    // this runtime; preflight must reject it before any snapshot publication.
    let vless = format!(
        "vless://{uuid}@127.0.0.1:443?encryption=none&security=tls&sni=edge.example.com&type=tcp&flow=xtls-rprx-vision#would-add-vless\n"
    );
    let batch = format!("{valid_http}{vless}");
    let error = assert_unchanged_failure(
        &engine,
        &baseline,
        batch.as_bytes(),
        ImportCollisionPolicy::Replace,
        "IMPORT_OPTION_UNSUPPORTED",
        &secrets,
    )
    .await;
    assert!(
        error.message.contains("VLESS_FLOW_UNSUPPORTED"),
        "unexpected safe classification: {}",
        error.message
    );

    // Neither the supported HTTP row nor either executable-protocol row was
    // partially inserted, and the existing selection still routes old-http.
    assert_eq!(engine.config_generation(), 1);
    assert_eq!(
        engine.group_selection("manual").as_deref(),
        Some("old-http")
    );
    let mut tunnel = open_tunnel(mixed, "still-old.invalid:443").await;
    roundtrip(&mut tunnel, b"not-partial").await;
    assert_eq!(old.count(), 1);
    assert_eq!(other.count(), 0);
    drop(tunnel);
    let _ = timeout(SAFETY, engine.stop()).await.unwrap();
    old.close();
    other.close();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn collect_policy_is_explicit_and_reports_only_redacted_counts() {
    let old = AuthEchoProxy::spawn(OLD_TOKEN).await;
    let other = AuthEchoProxy::spawn(NEW_TOKEN).await;
    let baseline = baseline_yaml(old.addr.port());
    let (engine, _mixed) = started(&baseline).await;

    let input = format!(
        "http://carol:carol-secret@127.0.0.1:{}#added-http\nhttp://bad:bad-secret@127.0.0.1:99999#bad-port\n",
        other.addr.port()
    );
    let before = engine.config_generation();
    let receipt = engine
        .apply_import(
            &baseline,
            input.as_bytes(),
            ImportOptions::collect(),
            ImportCollisionPolicy::Reject,
        )
        .await
        .expect("collect import");
    assert_eq!(receipt.previous_generation, before);
    assert_eq!(receipt.generation, before + 1);
    assert_eq!(receipt.format, "plain-uri-list");
    assert_eq!(receipt.imported_nodes, 1);
    assert_eq!(receipt.added_nodes, 1);
    assert_eq!(receipt.replaced_nodes, 0);
    assert_eq!(receipt.rejected_items, 1);
    assert_eq!(receipt.preserved_selections, 0);
    let receipt_text = format!("{receipt:?} {}", serde_json::to_string(&receipt).unwrap());
    assert_secret_free(
        &receipt_text,
        &["carol-secret", "bad-secret", "added-http", "bad-port"],
    );

    let _ = timeout(SAFETY, engine.stop()).await.unwrap();
    old.close();
    other.close();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stopped_engine_rejects_before_import_or_publication() {
    let old = AuthEchoProxy::spawn(OLD_TOKEN).await;
    let baseline = baseline_yaml(old.addr.port());
    let config = parse_config(&baseline).unwrap();
    let engine = FullEngine::new(config);
    let error = engine
        .apply_import(
            &baseline,
            b"http://carol:carol-secret@127.0.0.1:443#would-add\n",
            ImportOptions::strict(),
            ImportCollisionPolicy::Replace,
        )
        .await
        .unwrap_err();
    assert_eq!(error.code, "IMPORT_NOT_RUNNING");
    assert_secret_free(&format!("{error} {error:?}"), &["carol-secret"]);
    assert_eq!(engine.config_generation(), 1);
    assert_eq!(engine.status().state, "stopped");
    old.close();
}
