use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine as _;
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use tokio::time::timeout;
use yone_core::parse_config;
use yone_runtime::{
    compatibility_matrix, review_config, review_import, review_input, FullEngine,
    ImportCollisionPolicy, ImportOptions, ReviewDisposition, TrustAnchors,
    COMPATIBILITY_MATRIX_SCHEMA, IMPORT_REVIEW_SCHEMA,
};

const IO: Duration = Duration::from_secs(5);
const SAFETY: Duration = Duration::from_secs(15);
const OLD_PASSWORD: &str = "s3cr3t-synthetic";
const OLD_TOKEN: &str = "YWxpY2U6czNjcjN0LXN5bnRoZXRpYw==";
const NEW_TOKEN: &str = "Ym9iOnBAcGVyLXJvdXRlLXNlY3JldA==";
const THIRD_TOKEN: &str = "Y2Fyb2w6Y2Fyb2wtc2VjcmV0";
const SECRETS: &[&str] = &[
    "SYNTH_",
    "YWVzLTEyOC1nY206U1lOVEhfU1NfUEFTU1dPUkQ=",
    "11111111-1111-4111-8111-111111111111",
    "22222222-2222-4222-8222-222222222222",
    "33333333-3333-4333-8333-333333333333",
    "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
    "alice",
    "bob",
    "synthetic-user",
    "s3cr3t-synthetic",
    "p@per-route-secret",
    "carol-secret",
    "YWxpY2U6czNjcjN0LXN5bnRoZXRpYw==",
    "Ym9iOnBAcGVyLXJvdXRlLXNlY3JldA==",
    "Y2Fyb2w6Y2Fyb2wtc2VjcmV0",
];

fn fixtures_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/import_review")
}

fn fixture(name: &str) -> String {
    std::fs::read_to_string(fixtures_dir().join(name)).expect("fixture readable")
}

fn assert_secret_free(text: &str) {
    for secret in SECRETS {
        assert!(
            !text.contains(secret),
            "synthetic credential material leaked into review output"
        );
    }
}

fn actual_or_null<'a>(value: &'a Value, key: &str) -> &'a Value {
    value.get(key).unwrap_or(&Value::Null)
}

fn project_expected_shape(actual: &Value, expected: &Value) -> Value {
    match expected {
        Value::Object(map) => Value::Object(
            map.iter()
                .map(|(key, expected_member)| {
                    let projected = match actual.get(key) {
                        Some(actual_member) => {
                            project_expected_shape(actual_member, expected_member)
                        }
                        None => Value::Null,
                    };
                    (key.clone(), projected)
                })
                .collect(),
        ),
        Value::Array(items) => match actual {
            Value::Array(actual_items) if actual_items.len() == items.len() => Value::Array(
                items
                    .iter()
                    .zip(actual_items)
                    .map(|(e, a)| project_expected_shape(a, e))
                    .collect(),
            ),
            other => other.clone(),
        },
        other => other.clone(),
    }
}

#[test]
fn synthetic_corpus_matches_recorded_offline_review_matrix_without_leaking_credentials() {
    let manifest: Value =
        serde_json::from_str(&fixture("manifest.json")).expect("manifest is valid JSON");
    assert_eq!(manifest["schema"], "yone.review-corpus.v1");
    let cases = manifest["cases"].as_array().expect("cases array");
    assert!(
        cases.len() >= 24,
        "corpus must retain at least 24 independent synthetic cases"
    );
    let actual_fixture_count = std::fs::read_dir(fixtures_dir())
        .unwrap()
        .filter_map(Result::ok)
        .filter(|entry| entry.file_name() != "manifest.json")
        .count();
    assert!(actual_fixture_count >= 24);
    assert_eq!(
        manifest["fixtures"].as_u64().unwrap() as usize,
        actual_fixture_count
    );

    let fields = [
        "source_kind",
        "detected_format",
        "profile",
        "format",
        "base64_layers",
        "inner_format",
        "item_policy",
        "raw_bytes",
        "parseable",
        "executable",
        "executable_in_current_mode",
        "requires_host",
        "rejected",
        "partial",
        "applicable_for_apply",
        "would_apply",
        "disposition",
        "default_action",
        "counts",
        "nodes",
        "findings",
        "features",
        "diff",
    ];
    let mut executable_in_current_mode = 0usize;
    let mut requires_host = 0usize;
    let mut parseable_only = 0usize;
    let mut rejected = 0usize;
    let mut with_diff = 0usize;
    for case in cases {
        let id = case["id"].as_str().unwrap();
        let file = case["file"].as_str().unwrap();
        let args: Vec<&str> = case["args"]
            .as_array()
            .unwrap()
            .iter()
            .map(|value| value.as_str().unwrap())
            .collect();
        let mut collect = false;
        let mut replace = false;
        let mut baseline: Option<String> = None;
        let mut index = 0usize;
        while index < args.len() {
            match args[index] {
                "--collect" => collect = true,
                "--replace" => replace = true,
                "--baseline" => {
                    index += 1;
                    baseline = Some(fixture(args[index]));
                }
                other => panic!("unsupported manifest option {other}"),
            }
            index += 1;
        }
        let bytes = std::fs::read(fixtures_dir().join(file)).expect("fixture bytes");
        let options = if collect {
            ImportOptions::collect()
        } else {
            ImportOptions::strict()
        };
        let collision = if replace {
            ImportCollisionPolicy::Replace
        } else {
            ImportCollisionPolicy::Reject
        };
        let report = review_input(
            &bytes,
            baseline.as_deref(),
            options,
            collision,
            &TrustAnchors::Webpki,
        )
        .unwrap_or_else(|error| panic!("case {id} failed: {}", error.code));
        assert_eq!(report.schema, IMPORT_REVIEW_SCHEMA, "{id}");
        assert!(report.offline_only, "{id}");
        assert!(!report.applied, "offline review must never apply: {id}");
        assert!(!report.live_applicability_checked, "{id}");
        assert_eq!(report.raw_bytes, bytes.len(), "{id}");
        let actual = serde_json::to_value(&report).expect("report serializes");
        let expected = &case["expect"];
        for field in fields {
            let expected_member = actual_or_null(expected, field);
            let actual_member = actual_or_null(&actual, field);
            assert_eq!(
                project_expected_shape(actual_member, expected_member),
                *expected_member,
                "case {id} field {field} diverged from recorded expectation"
            );
        }
        let compact = serde_json::to_string(&report).unwrap();
        let debug = format!("{report:?}");
        assert_secret_free(&compact);
        assert_secret_free(&debug);
        assert!(!compact.contains("http://") && !compact.contains("https://"));
        for finding in &report.findings {
            assert!(!finding.message.is_empty());
            assert!(finding.message.len() <= 200);
            assert!(finding.field == "root" || !finding.field.is_empty());
        }
        for feature in &report.features {
            assert!(!feature.detail.is_empty());
        }
        if report.applicable_for_apply {
            assert_eq!(report.disposition, ReviewDisposition::Executable, "{id}");
            assert!(
                report.executable && !report.rejected && !report.requires_host && !report.partial
            );
            assert!(report.would_apply);
        } else {
            assert!(!report.would_apply, "{id}");
        }
        if report.requires_host {
            requires_host += 1;
        }
        if report.disposition == ReviewDisposition::ParseableOnly {
            parseable_only += 1;
        }
        if report.rejected {
            rejected += 1;
        }
        if report.executable_in_current_mode {
            executable_in_current_mode += 1;
        }
        if report.diff.is_some() {
            with_diff += 1;
        }
    }
    assert!(
        executable_in_current_mode >= 6,
        "positive executable coverage"
    );
    assert!(requires_host >= 2, "host-delegated coverage");
    assert!(parseable_only >= 7, "parseable-only coverage");
    assert!(rejected >= 15, "rejected coverage");
    assert!(with_diff >= 3, "configuration diff coverage");
}

#[test]
fn offline_review_keeps_diagnostics_and_does_not_dial_a_loopback_sentinel() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let port = listener.local_addr().unwrap().port();
    let config = format!(
        "yone-profile: full-v2\nmode: rule\nmixed-port: 0\nbind-address: 127.0.0.1\nallow-lan: false\nlog-level: info\nproxies:\n  - name: node-sentinel\n    type: http\n    server: 127.0.0.1\n    port: {port}\n    username: sentinel-user\n    password: SYNTH_SENTINEL_PASSWORD\nrules:\n  - DOMAIN,example.invalid,node-sentinel\n  - MATCH,node-sentinel\n"
    );
    let report = review_config(&config, None, &TrustAnchors::Webpki).expect("valid offline review");
    assert!(
        report.executable && !report.applicable_for_apply && !report.would_apply && !report.applied
    );
    assert_eq!(report.counts.rules, 2);
    assert_eq!(report.default_action, Some("NAMED_PROXY"));
    assert_secret_free(&serde_json::to_string(&report).unwrap());
    std::thread::sleep(Duration::from_millis(120));
    match listener.accept() {
        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
        other => panic!("offline review contacted a sentinel listener: {other:?}"),
    }

    let cipher = fixture("reject-ss-cipher.yaml");
    let report = review_config(&cipher, None, &TrustAnchors::Webpki).unwrap();
    assert_eq!(report.nodes[0].code, Some("SHADOWSOCKS_CIPHER_UNSUPPORTED"));
    let finding = report
        .findings
        .iter()
        .find(|f| f.code == "NODE_OPTION_UNSUPPORTED")
        .unwrap();
    assert_eq!(finding.field, "proxies[0]");
    assert_eq!(finding.index, Some(0));
    assert!(!finding.message.is_empty());

    let invalid_port = fixture("reject-invalid-port.yaml");
    let report = review_config(&invalid_port, None, &TrustAnchors::Webpki).unwrap();
    assert!(report.rejected && !report.parseable);
    assert!(report
        .findings
        .iter()
        .any(|f| f.code == "INVALID_PORT" && f.field == "root"));
    assert_secret_free(&format!(
        "{} {report:?}",
        serde_json::to_string(&report).unwrap()
    ));

    let legacy = fixture("legacy-direct.yaml");
    let report = review_config(&legacy, None, &TrustAnchors::Webpki).unwrap();
    assert_eq!(report.profile, Some("legacy"));
    assert!(!report.applicable_for_apply && !report.applied);
    assert!(report.executable_in_current_mode);

    let bad_baseline = review_config(
        &fixture("full-http.yaml"),
        Some(&legacy),
        &TrustAnchors::Webpki,
    )
    .unwrap_err();
    assert_eq!(bad_baseline.code, "REVIEW_BASELINE_REQUIRES_FULL_V2");
}

fn proxies_yaml(count: usize) -> String {
    let mut text = String::from("proxies:\n");
    for index in 0..count {
        text.push_str(&format!(
            "  - name: bulk-{index}\n    type: http\n    server: 127.0.0.1\n    port: {}\n",
            20000 + index
        ));
    }
    text
}

fn full_config_with_nodes(count: usize) -> String {
    format!(
        "yone-profile: full-v2\nmode: rule\nmixed-port: 0\nbind-address: 127.0.0.1\nallow-lan: false\nlog-level: info\n{}rules:\n  - MATCH,bulk-0\n",
        proxies_yaml(count)
    )
}

fn uri_list(count: usize) -> Vec<u8> {
    let mut text = String::new();
    for index in 0..count {
        text.push_str(&format!(
            "http://bulk-user:SYNTH_BULK_PASSWORD@127.0.0.1:{}#bulk-{index}\n",
            21000 + index
        ));
    }
    text.into_bytes()
}

#[test]
fn capacity_boundaries_are_reported_before_any_application() {
    let trust = TrustAnchors::Webpki;
    for count in [1usize, 24, 96, yone_core::MAX_PROXIES] {
        let source = full_config_with_nodes(count);
        let report = review_config(&source, None, &trust).unwrap();
        assert!(
            report.parseable
                && report.executable
                && !report.applicable_for_apply
                && !report.would_apply
        );
        assert_eq!(report.counts.nodes, count);
        assert_eq!(report.counts.executable_nodes, count);
        assert!(report.findings.is_empty());
        assert!(!report.applied);
        let text = serde_json::to_string(&report).unwrap();
        assert_secret_free(&text);
        assert!(!text.contains("bulk-user"));
    }
    let over = review_config(
        &full_config_with_nodes(yone_core::MAX_PROXIES + 1),
        None,
        &trust,
    )
    .unwrap();
    assert!(!over.parseable && over.rejected && !over.applicable_for_apply);
    assert!(over
        .findings
        .iter()
        .any(|f| f.code == "TOO_MANY_PROXIES" && f.field == "root"));

    for count in [1usize, 24, 96, yone_core::MAX_PROXIES] {
        let input = uri_list(count);
        let report = review_import(
            &input,
            None,
            ImportOptions::strict(),
            ImportCollisionPolicy::Reject,
            &trust,
        )
        .unwrap();
        assert!(report.parseable && report.executable && !report.applicable_for_apply);
        assert_eq!(report.counts.nodes, count);
        assert_eq!(report.counts.executable_nodes, count);
        assert!(report.findings.is_empty());
        assert_secret_free(&serde_json::to_string(&report).unwrap());
    }
    let baseline = fixture("shared-rule-order.yaml");
    for additions in [
        1usize,
        24,
        96,
        yone_core::MAX_PROXIES - 2,
        yone_core::MAX_PROXIES - 1,
    ] {
        let input = uri_list(additions);
        let report = review_import(
            &input,
            Some(&baseline),
            ImportOptions::strict(),
            ImportCollisionPolicy::Reject,
            &trust,
        )
        .unwrap();
        assert!(
            report.parseable && report.executable && report.applicable_for_apply,
            "{additions}"
        );
        assert_eq!(report.counts.nodes, additions);
        let diff = report.diff.as_ref().unwrap();
        assert_eq!(diff.nodes_added.len(), additions);
        assert_eq!(diff.nodes_unchanged, 1);
        assert!(!report.applied);
        let text = serde_json::to_string(&report).unwrap();
        assert_secret_free(&text);
        assert!(!text.contains("SYNTH_BULK_PASSWORD"));
    }
    let full_baseline = uri_list(yone_core::MAX_PROXIES);
    let rejected = review_import(
        &full_baseline,
        Some(&baseline),
        ImportOptions::strict(),
        ImportCollisionPolicy::Reject,
        &trust,
    )
    .unwrap();
    assert!(rejected.rejected && !rejected.applicable_for_apply && !rejected.executable);
    assert_eq!(rejected.disposition, ReviewDisposition::Rejected);
    assert!(rejected
        .findings
        .iter()
        .any(|f| f.code == "REVIEW_CANDIDATE_INVALID" && f.field == "proxies"));
    assert!(rejected.diff.is_none());
    let no_baseline_257 = uri_list(yone_core::MAX_PROXIES + 1);
    let rejected = review_import(
        &no_baseline_257,
        None,
        ImportOptions::strict(),
        ImportCollisionPolicy::Reject,
        &trust,
    )
    .unwrap();
    assert!(rejected.rejected && !rejected.applicable_for_apply);
    assert_eq!(rejected.counts.rejected_nodes, yone_core::MAX_PROXIES + 1);
    assert!(rejected
        .findings
        .iter()
        .any(|f| f.code == "TOO_MANY_PROXIES"));
    assert_secret_free(&serde_json::to_string(&rejected).unwrap());

    assert_eq!(yone_import::MAX_NODES, 4096);
    let oversized = vec![b'a'; yone_import::MAX_INPUT_BYTES + 1];
    let rejected = review_import(
        &oversized,
        None,
        ImportOptions::strict(),
        ImportCollisionPolicy::Reject,
        &trust,
    )
    .unwrap();
    assert!(rejected.rejected && !rejected.parseable && !rejected.applicable_for_apply);
    assert_eq!(rejected.raw_bytes, yone_import::MAX_INPUT_BYTES + 1);
    assert!(rejected
        .findings
        .iter()
        .any(|f| f.code == "INPUT_TOO_LARGE" && f.field == "input"));
    let oversized_baseline = format!("{}#", fixture("full-http.yaml"));
    let mut oversized_baseline = oversized_baseline;
    while oversized_baseline.len() <= yone_core::MAX_CONFIG_BYTES {
        oversized_baseline.push('\n');
    }
    let too_big_baseline = review_import(
        b"http://u:p@127.0.0.1:1#bulk-x\n",
        Some(&oversized_baseline),
        ImportOptions::strict(),
        ImportCollisionPolicy::Reject,
        &trust,
    )
    .unwrap_err();
    assert_eq!(too_big_baseline.code, "CONFIG_TOO_LARGE");
}

#[test]
fn compatibility_matrix_is_machine_readable_and_bounded() {
    let matrix = compatibility_matrix();
    assert_eq!(matrix.schema, COMPATIBILITY_MATRIX_SCHEMA);
    assert_eq!(
        matrix.evaluation,
        "static-capability-declaration-not-live-io"
    );
    let names: Vec<&str> = matrix.protocols.iter().map(|p| p.protocol).collect();
    assert_eq!(
        names,
        [
            "http",
            "socks5",
            "ss",
            "trojan",
            "vless",
            "vmess",
            "wireguard",
            "hysteria2",
            "tuic",
            "anytls"
        ]
    );
    for protocol in &matrix.protocols {
        assert_eq!(protocol.parse, "supported");
        assert!(!protocol.note.is_empty());
        if matches!(
            protocol.protocol,
            "http" | "socks5" | "ss" | "trojan" | "vless"
        ) {
            assert!(
                !protocol.runtime_transports.is_empty(),
                "{}",
                protocol.protocol
            );
            assert!(!protocol.supported_variants.is_empty());
        } else {
            assert!(protocol.runtime_transports.is_empty());
            assert!(protocol.supported_variants.is_empty());
            assert!(protocol.unsupported_variants.contains(&"runtime-execution"));
        }
        for supported in protocol.supported_variants {
            assert!(
                !protocol.unsupported_variants.contains(supported),
                "{}",
                protocol.protocol
            );
        }
    }
    let features: Vec<&str> = matrix.config_features.iter().map(|f| f.feature).collect();
    assert_eq!(
        features,
        [
            "external_controller",
            "redir_port",
            "tun",
            "allow_lan",
            "providers",
            "authentication",
            "dns",
            "rule_order",
            "default_action",
            "listeners",
        ]
    );
    let limits: Vec<(&str, usize, &str)> = matrix
        .limits
        .iter()
        .map(|l| (l.item, l.value, l.unit))
        .collect();
    assert_eq!(
        limits,
        [
            ("config_bytes", yone_core::MAX_CONFIG_BYTES, "bytes"),
            ("proxy_nodes", yone_core::MAX_PROXIES, "nodes"),
            ("import_nodes", yone_import::MAX_NODES, "nodes"),
            ("import_input_bytes", yone_import::MAX_INPUT_BYTES, "bytes"),
        ]
    );
    for limit in &matrix.limits {
        assert!(!limit.note.is_empty());
    }
    assert!(matrix
        .unchanged
        .iter()
        .any(|item| item.contains("never performs DNS resolution")));
    let value = serde_json::to_value(&matrix).unwrap();
    assert_eq!(value["schema"], COMPATIBILITY_MATRIX_SCHEMA);
    assert_eq!(value["protocols"].as_array().unwrap().len(), 10);
    assert_eq!(value["limits"].as_array().unwrap().len(), 4);
    let text = serde_json::to_string(&matrix).unwrap();
    assert_eq!(text, serde_json::to_string(&matrix).unwrap());
    assert_secret_free(&text);
}

async fn read_head(stream: &mut TcpStream) -> Vec<u8> {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        assert!(head.len() < 32 * 1024, "oversized response head");
        let mut one = [0u8; 1];
        timeout(IO, stream.read_exact(&mut one))
            .await
            .expect("read timeout")
            .expect("unexpected EOF");
        head.push(one[0]);
    }
    head
}

fn baseline_yaml(old_port: u16) -> String {
    format!(
        "yone-profile: full-v2\nmode: rule\nmixed-port: 0\nbind-address: 127.0.0.1\nallow-lan: false\nlog-level: info\nproxies:\n  - name: old-http\n    type: http\n    server: 127.0.0.1\n    port: {old_port}\n    username: alice\n    password: {OLD_PASSWORD}\nproxy-groups:\n  - name: manual\n    type: select\n    proxies: [old-http]\nrules:\n  - MATCH,manual\n"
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
                        let _ = stream.write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
                        let _ = stream.shutdown().await;
                        return;
                    }
                    if stream
                        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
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
    timeout(IO, stream.read_exact(&mut echoed))
        .await
        .expect("echo timeout")
        .expect("echo EOF");
    assert_eq!(echoed, payload);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn review_then_explicit_apply_updates_actual_loopback_route_and_failed_followup_keeps_generation(
) {
    let old = AuthEchoProxy::spawn(OLD_TOKEN).await;
    let new = AuthEchoProxy::spawn(NEW_TOKEN).await;
    let third = AuthEchoProxy::spawn(THIRD_TOKEN).await;
    let baseline = baseline_yaml(old.addr.port());
    let trust = TrustAnchors::Webpki;
    let first = review_config(&baseline, None, &trust).unwrap();
    assert!(
        first.executable && !first.applicable_for_apply && !first.would_apply && !first.applied
    );

    let (engine, mixed) = started(&baseline).await;
    assert_eq!(engine.config_generation(), 1);
    let mut pinned = open_tunnel(mixed, "before-apply.invalid:443").await;
    roundtrip(&mut pinned, b"before-apply").await;
    assert_eq!(old.count(), 1);
    assert_eq!(new.count(), 0);

    let input = format!(
        "http://bob:p%40per-route-secret@127.0.0.1:{}#old-http\n",
        new.addr.port()
    );
    let rejected = review_import(
        input.as_bytes(),
        Some(&baseline),
        ImportOptions::strict(),
        ImportCollisionPolicy::Reject,
        &trust,
    )
    .unwrap();
    assert!(rejected.rejected && !rejected.applicable_for_apply && !rejected.would_apply);
    assert!(rejected
        .findings
        .iter()
        .any(|f| f.code == "IMPORT_NAME_COLLISION"));
    assert_eq!(engine.config_generation(), 1);
    assert_eq!(new.count(), 0);
    assert_eq!(third.count(), 0);

    let preview = review_import(
        input.as_bytes(),
        Some(&baseline),
        ImportOptions::strict(),
        ImportCollisionPolicy::Replace,
        &trust,
    )
    .unwrap();
    assert!(preview.executable && preview.applicable_for_apply && preview.would_apply);
    assert_eq!(preview.diff.as_ref().unwrap().nodes_replaced, ["old-http"]);
    assert!(!preview.diff.as_ref().unwrap().rules_changed);
    assert_eq!(preview.diff.as_ref().unwrap().rules_before, 1);
    assert_eq!(
        preview.diff.as_ref().unwrap().generation_effect,
        "increments_generation"
    );
    assert_eq!(
        engine.config_generation(),
        1,
        "preview alone must not publish"
    );
    assert_eq!(new.count(), 0);
    assert_eq!(old.count(), 1);
    let preview_json = serde_json::to_string(&preview).unwrap();
    assert_secret_free(&preview_json);
    assert_secret_free(&format!("{preview:?}"));

    let receipt = timeout(
        IO,
        engine.apply_import(
            &baseline,
            input.as_bytes(),
            ImportOptions::strict(),
            ImportCollisionPolicy::Replace,
        ),
    )
    .await
    .expect("apply timeout")
    .expect("reviewed import applies");
    assert_eq!(receipt.previous_generation, 1);
    assert_eq!(receipt.generation, 2);
    assert_eq!(receipt.replaced_nodes, 1);
    assert_eq!(receipt.added_nodes, 0);
    assert_eq!(engine.config_generation(), 2);
    assert_secret_free(&format!(
        "{} {receipt:?}",
        serde_json::to_string(&receipt).unwrap()
    ));
    assert_eq!(old.count(), 1);
    assert_eq!(new.count(), 0);

    let mut updated = open_tunnel(mixed, "after-apply.invalid:443").await;
    roundtrip(&mut updated, b"after-apply").await;
    assert_eq!(new.count(), 1);
    assert_eq!(old.count(), 1);
    let heads = new.heads_text();
    assert!(heads.contains(NEW_TOKEN));
    assert!(!heads.contains(OLD_TOKEN));
    assert!(!heads.contains("alice"));
    roundtrip(&mut pinned, b"pinned-before-apply").await;
    assert_eq!(new.count(), 1);
    assert_eq!(old.count(), 1);

    let next_input = format!(
        "http://carol:carol-secret@127.0.0.1:{}#old-http\n",
        third.addr.port()
    );
    let drift = timeout(
        IO,
        engine.apply_import(
            &baseline,
            next_input.as_bytes(),
            ImportOptions::strict(),
            ImportCollisionPolicy::Replace,
        ),
    )
    .await
    .expect("failed apply settles")
    .unwrap_err();
    assert_eq!(drift.code, "IMPORT_BASELINE_DRIFT");
    assert_secret_free(&format!("{drift} {drift:?}"));
    assert_eq!(engine.config_generation(), 2);
    assert_eq!(engine.status().state, "running");
    assert_eq!(third.count(), 0);

    let malformed = b"http://bob:synthetic-other-secret@127.0.0.1:99999#old-http\nnot-a-uri\n";
    let failed_preview = review_import(
        malformed,
        None,
        ImportOptions::strict(),
        ImportCollisionPolicy::Replace,
        &trust,
    )
    .unwrap();
    assert!(
        failed_preview.rejected
            && !failed_preview.applicable_for_apply
            && !failed_preview.would_apply
    );
    assert_secret_free(&serde_json::to_string(&failed_preview).unwrap());
    assert_eq!(engine.config_generation(), 2);
    roundtrip(&mut updated, b"still-generation-two").await;
    assert_eq!(
        new.count(),
        1,
        "existing updated session remains on the peer selected at generation two"
    );
    assert_eq!(old.count(), 1);
    let mut fresh_after_failure = open_tunnel(mixed, "after-failure.invalid:443").await;
    roundtrip(&mut fresh_after_failure, b"fresh-after-failure").await;
    assert_eq!(
        new.count(),
        2,
        "new sessions keep routing to the surviving generation"
    );
    assert_eq!(old.count(), 1);
    assert_eq!(third.count(), 0);
    assert!(!new.heads_text().contains(THIRD_TOKEN));

    drop(fresh_after_failure);
    drop(updated);
    drop(pinned);
    let stopped = timeout(SAFETY, engine.stop()).await.expect("stop timeout");
    assert_eq!(stopped.state, "stopped");
    old.close();
    new.close();
    third.close();
}

#[test]
fn review_config_is_diagnostic_and_semantic_diff_is_categorized() {
    let trust = TrustAnchors::Webpki;
    let base = baseline_yaml(18081);
    let plain = review_config(&base, None, &trust).unwrap();
    assert!(plain.executable && !plain.applicable_for_apply && !plain.would_apply);
    assert!(!plain.applied);

    let commented = format!("# equivalent source with comments\n---\n{base}\n");
    let same = review_config(&commented, Some(&base), &trust).unwrap();
    let diff = same.diff.unwrap();
    assert!(
        !diff.changed,
        "formatting and comments are not semantic changes"
    );
    assert!(diff.change_categories.is_empty());
    assert_eq!(diff.generation_effect, "unchanged");
    assert_eq!(diff.comparison_scope, "parsed-configuration-semantics");
    assert_eq!(
        diff.unknown_scope,
        ["unparsed-source-formatting-and-comments"]
    );

    let quoted = base.replace("mode: rule", "\"mode\": \"rule\"");
    let equivalent = review_config(&quoted, Some(&base), &trust).unwrap();
    assert!(!equivalent.diff.unwrap().changed);

    let with_two = base
        .replace(
            "proxy-groups:",
            "  - name: second-http\n    type: http\n    server: 127.0.0.1\n    port: 18082\nproxy-groups:",
        )
        .replace("proxies: [old-http]", "proxies: [old-http, second-http]");
    let reordered = with_two.replace(
        "proxies: [old-http, second-http]",
        "proxies: [second-http, old-http]",
    );
    let order = review_config(&reordered, Some(&with_two), &trust).unwrap();
    let order_diff = order.diff.unwrap();
    assert!(order_diff.changed);
    assert!(order_diff.change_categories.contains(&"groups"));
    assert!(!order_diff.change_categories.contains(&"rules"));
    assert_eq!(order_diff.generation_effect, "not_applied_by_review");

    let auth = review_config(
        &format!("{base}authentication: [\"local:fake\"]\n"),
        Some(&base),
        &trust,
    )
    .unwrap();
    let auth_diff = auth.diff.unwrap();
    assert!(auth_diff.change_categories.contains(&"authentication"));
    assert_eq!(auth_diff.generation_effect, "not_applied_by_review");

    let dns = review_config(
        &format!("{base}dns:\n  enable: true\n  nameserver: [127.0.0.1]\n"),
        Some(&base),
        &trust,
    )
    .unwrap();
    assert!(dns.diff.unwrap().change_categories.contains(&"dns"));

    let port = base.replace("mixed-port: 0", "mixed-port: 12001");
    let binding = review_config(&port, Some(&base), &trust).unwrap();
    let binding_diff = binding.diff.unwrap();
    assert!(binding_diff.change_categories.contains(&"binding"));
    assert_eq!(binding_diff.generation_effect, "not_applied_by_review");

    let rules = base.replace("MATCH,manual", "MATCH,REJECT");
    let rules_report = review_config(&rules, Some(&base), &trust).unwrap();
    let rules_diff = rules_report.diff.unwrap();
    assert!(rules_diff.rules_changed);
    assert!(rules_diff.change_categories.contains(&"rules"));
    assert!(rules_report.executable);
    assert!(!rules_report.applicable_for_apply && !rules_report.would_apply);
    assert_eq!(rules_diff.generation_effect, "not_applied_by_review");
}

#[test]
fn review_import_qualification_and_explicit_replace_effect_are_strict() {
    let trust = TrustAnchors::Webpki;
    let base = baseline_yaml(18081);
    let addition = b"http://127.0.0.1:18082#new-http\n";
    let add = review_import(
        addition,
        Some(&base),
        ImportOptions::strict(),
        ImportCollisionPolicy::Reject,
        &trust,
    )
    .unwrap();
    assert!(add.executable && add.applicable_for_apply && add.would_apply);
    assert!(!add.partial && !add.requires_host);
    let add_diff = add.diff.unwrap();
    assert!(add_diff.changed && add_diff.change_categories.contains(&"nodes"));
    assert_eq!(add_diff.generation_effect, "increments_generation");

    let same = format!("http://alice:{OLD_PASSWORD}@127.0.0.1:18081#old-http\n");
    let replace = review_import(
        same.as_bytes(),
        Some(&base),
        ImportOptions::strict(),
        ImportCollisionPolicy::Replace,
        &trust,
    )
    .unwrap();
    assert!(replace.applicable_for_apply && replace.would_apply);
    let replace_diff = replace.diff.unwrap();
    assert!(!replace_diff.changed);
    assert_eq!(
        replace_diff.generation_effect, "increments_generation",
        "an explicit Replace still publishes a new generation"
    );

    let collision = review_import(
        same.as_bytes(),
        Some(&base),
        ImportOptions::strict(),
        ImportCollisionPolicy::Reject,
        &trust,
    )
    .unwrap();
    assert!(collision.rejected && !collision.applicable_for_apply && !collision.would_apply);
    assert!(collision.diff.is_none());

    let partial = review_import(
        b"http://127.0.0.1:18082#first\nnot-a-uri\nhttp://127.0.0.1:18083#second\n",
        Some(&base),
        ImportOptions::collect(),
        ImportCollisionPolicy::Replace,
        &trust,
    )
    .unwrap();
    assert!(partial.partial && partial.rejected);
    assert!(!partial.applicable_for_apply && !partial.would_apply);
    let partial_diff = partial.diff.unwrap();
    assert_ne!(partial_diff.generation_effect, "increments_generation");
    assert_eq!(
        partial
            .nodes
            .iter()
            .map(|n| (n.index, n.source_index))
            .collect::<Vec<_>>(),
        [(0, 0), (1, 2)]
    );
    assert!(partial
        .findings
        .iter()
        .any(|f| { f.code == "INVALID_URI" && f.index == Some(1) && f.field == "items[1]" }));

    let process_base = base.replace(
        "rules:\n  - MATCH,manual",
        "rules:\n  - PROCESS-NAME,probe,old-http\n  - MATCH,manual",
    );
    let process = review_import(
        addition,
        Some(&process_base),
        ImportOptions::strict(),
        ImportCollisionPolicy::Reject,
        &trust,
    )
    .unwrap();
    assert!(process.requires_host && !process.rejected);
    assert!(!process.applicable_for_apply && !process.would_apply);
    assert!(process.findings.iter().any(|f| {
        f.code == "ROUTE_CONTEXT_UNAVAILABLE"
            && f.field == "rules[1].process_name"
            && f.index == Some(1)
    }));
    let process_diff = process.diff.unwrap();
    assert_ne!(process_diff.generation_effect, "increments_generation");

    let no_baseline = review_import(
        addition,
        None,
        ImportOptions::strict(),
        ImportCollisionPolicy::Reject,
        &trust,
    )
    .unwrap();
    assert!(!no_baseline.applicable_for_apply && !no_baseline.would_apply);
}

#[test]
fn dangerous_names_are_redacted_but_normal_names_survive() {
    let trust = TrustAnchors::Webpki;
    let base = baseline_yaml(18081);
    let marker = "EMBEDDED_R5_MARKER_741";
    let encoded = format!("http%3A%2F%2Falice%3A{marker}%40edge");
    let ordinary = review_config(&base, None, &trust).unwrap();
    assert_eq!(ordinary.nodes[0].name, "old-http");
    assert!(!ordinary.nodes[0].name_redacted);

    let uri = format!("http://127.0.0.1:18082#{encoded}\n");
    let incoming = review_import(
        uri.as_bytes(),
        Some(&base),
        ImportOptions::strict(),
        ImportCollisionPolicy::Reject,
        &trust,
    )
    .unwrap();
    assert!(incoming.nodes[0].name_redacted);
    assert_eq!(incoming.nodes[0].name, "[redacted node 0]");
    for rendered in [
        serde_json::to_string(&incoming).unwrap(),
        format!("{incoming:?}"),
        serde_json::to_string_pretty(&incoming).unwrap(),
    ] {
        assert!(!rendered.contains(marker));
        assert!(!rendered.contains(&encoded));
    }

    let dangerous_group = base.replace("manual", &encoded);
    let group = review_config(&dangerous_group, Some(&base), &trust).unwrap();
    let diff = group.diff.as_ref().unwrap();
    assert!(diff.changed && diff.change_categories.contains(&"groups"));
    assert_eq!(diff.groups_added, ["[redacted group 0]"]);
    for rendered in [
        serde_json::to_string(&group).unwrap(),
        format!("{group:?}"),
        serde_json::to_string_pretty(&group).unwrap(),
    ] {
        assert!(!rendered.contains(marker));
        assert!(!rendered.contains(&encoded));
    }
    let reverse = review_config(&base, Some(&dangerous_group), &trust).unwrap();
    let reverse_diff = reverse.diff.unwrap();
    assert_eq!(reverse_diff.groups_removed, ["[redacted group 0]"]);
}

#[test]
fn review_input_detects_equivalent_config_payloads_and_rule_context() {
    let trust = TrustAnchors::Webpki;
    let base = baseline_yaml(18081);
    let alt = base.replace("MATCH,manual", "MATCH,REJECT");
    let encoded = base64::engine::general_purpose::STANDARD.encode(alt.as_bytes());
    let report = review_input(
        encoded.as_bytes(),
        Some(&base),
        ImportOptions::strict(),
        ImportCollisionPolicy::Reject,
        &trust,
    )
    .unwrap();
    assert_eq!(report.source_kind, "config");
    assert_eq!(report.profile, Some("full-v2"));
    assert_eq!(report.base64_layers, 1);
    assert!(report.executable);
    assert!(!report.applicable_for_apply && !report.would_apply);
    let diff = report.diff.unwrap();
    assert!(diff.changed && diff.change_categories.contains(&"rules"));
    assert_eq!(diff.generation_effect, "not_applied_by_review");

    let quoted = format!(" # leading comment\n{alt}\n");
    let wrapped = review_input(
        quoted.as_bytes(),
        Some(&base),
        ImportOptions::strict(),
        ImportCollisionPolicy::Reject,
        &trust,
    )
    .unwrap();
    assert_eq!(wrapped.profile, Some("full-v2"));
    assert!(wrapped.diff.unwrap().changed);
    let equivalent = review_input(
        base.as_bytes(),
        Some(&base),
        ImportOptions::strict(),
        ImportCollisionPolicy::Reject,
        &trust,
    )
    .unwrap();
    assert!(!equivalent.diff.unwrap().changed);

    for tun in [
        "tun:\n  enable: true",
        "\"tun\":\n  enable: true",
        "tun: {enable: true}",
    ] {
        let report = review_config(&format!("mode: direct\n{tun}\n"), None, &trust).unwrap();
        assert!(report.requires_host || report.rejected, "variant: {tun}");
        assert!(!report.executable_in_current_mode, "variant: {tun}");
        assert!(!report.applicable_for_apply);
    }

    let named = "mode: rule\nmixed-port: 0\nbind-address: 127.0.0.1\ns5-outbound: named-tcp-v1\nproxies:\n  - name: loopback\n    type: http\n    server: 127.0.0.1\n    port: 18081\nrules:\n  - DOMAIN,example.test,loopback\n  - MATCH,DIRECT\n";
    let named_report = review_config(named, None, &trust).unwrap();
    assert!(named_report.executable && named_report.executable_in_current_mode);
    assert_eq!(named_report.disposition, ReviewDisposition::Executable);
    assert_eq!(named_report.default_action, Some("DIRECT"));
    assert!(!named_report.rejected && !named_report.applicable_for_apply);
}

fn percent_encode_label(input: &str) -> String {
    let mut out = String::new();
    for byte in input.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

#[test]
fn dangerous_names_are_redacted_at_any_offset_and_with_mixed_escapes() {
    let trust = TrustAnchors::Webpki;
    let base = baseline_yaml(18081);
    let marker = "R2M952";
    let raw_inner = format!("http://u:{marker}@h");
    let encoded_inner = percent_encode_label(&raw_inner);
    let mixed_after_import = format!("safe-{}-http%3A%2F%2Fu%3A{marker}%40h", raw_inner);
    let double_after_import = format!("safe-prefix-http%253A%252F%252Fu%253A{marker}%2540h");
    let labels = [
        ("none", encoded_inner.clone()),
        ("offset16", format!("abcdefghijklmno_{encoded_inner}")),
        ("offset17", format!("abcdefghijklmnop_{encoded_inner}")),
        ("digits", format!("01-{encoded_inner}")),
        (
            "mixed-after-import",
            percent_encode_label(&mixed_after_import),
        ),
        (
            "double-encoded-after-import",
            percent_encode_label(&double_after_import),
        ),
        (
            "literal-percent-mix",
            percent_encode_label(&format!("safe-{raw_inner}-http%3A%2F%2Fu%3A{marker}%40h")),
        ),
    ];
    for (tag, label) in labels {
        let input = format!("http://127.0.0.1:18082#{label}\n");
        let report = review_import(
            input.as_bytes(),
            Some(&base),
            ImportOptions::strict(),
            ImportCollisionPolicy::Reject,
            &trust,
        )
        .unwrap();
        assert!(report.would_apply && report.executable, "{tag}");
        assert!(report.nodes[0].name_redacted, "{tag}");
        let redacted_name = report.nodes[0].name.clone();
        assert!(redacted_name.starts_with("[redacted node "), "{tag}");
        let diff = report.diff.as_ref().unwrap();
        assert_eq!(diff.nodes_added.len(), 1, "{tag}");
        assert!(diff.nodes_added[0].starts_with("[redacted node "), "{tag}");
        for rendered in [
            serde_json::to_string(&report).unwrap(),
            format!("{report:?}"),
            serde_json::to_string_pretty(&report).unwrap(),
        ] {
            assert!(!rendered.contains(marker), "{tag}");
        }
    }

    // Multibyte labels are not accepted by the strict outbound-name grammar,
    // but the rejected node's diagnostic must still replace the whole label.
    let multibyte = format!("节点前缀-{encoded_inner}");
    let input = format!("http://127.0.0.1:18082#{multibyte}\n");
    let rejected = review_import(
        input.as_bytes(),
        None,
        ImportOptions::strict(),
        ImportCollisionPolicy::Reject,
        &trust,
    )
    .unwrap();
    for rendered in [
        serde_json::to_string(&rejected).unwrap(),
        format!("{rejected:?}"),
        serde_json::to_string_pretty(&rejected).unwrap(),
    ] {
        assert!(!rendered.contains(marker));
        assert!(!rendered.contains("节点前缀-"));
    }
    assert!(rejected.nodes.iter().all(|node| node.name_redacted));

    for normal in ["normal-name", "provider@backup", "edge.example.invalid"] {
        let input = format!("http://127.0.0.1:18082#{normal}\n");
        let report = review_import(
            input.as_bytes(),
            Some(&base),
            ImportOptions::strict(),
            ImportCollisionPolicy::Reject,
            &trust,
        )
        .unwrap();
        assert!(!report.nodes[0].name_redacted, "{normal}");
        assert_eq!(report.nodes[0].name, normal, "{normal}");
    }

    // Dangerous names are also hidden when they are part of a standing
    // configuration, are replaced, or are discarded in collect/reject paths.
    let dangerous_name = format!("prefix-{encoded_inner}");
    let dangerous_group = format!("group-{dangerous_name}");
    let dangerous_base = format!(
        "yone-profile: full-v2\nmode: rule\nmixed-port: 0\nbind-address: 127.0.0.1\nallow-lan: false\nlog-level: info\nproxies:\n  - name: {dangerous_name}\n    type: http\n    server: 127.0.0.1\n    port: 18081\n    username: demo\n    password: {marker}\nproxy-groups:\n  - name: {dangerous_group}\n    type: select\n    proxies: [{dangerous_name}]\nrules:\n  - MATCH,{dangerous_group}\n"
    );
    for report in [
        review_config(&dangerous_base, None, &trust).unwrap(),
        review_config(
            &dangerous_base.replace("18081", "18083"),
            Some(&dangerous_base),
            &trust,
        )
        .unwrap(),
    ] {
        assert!(report.nodes.iter().all(|node| node.name_redacted));
        for rendered in [
            serde_json::to_string(&report).unwrap(),
            format!("{report:?}"),
            serde_json::to_string_pretty(&report).unwrap(),
        ] {
            assert!(!rendered.contains(marker));
            assert!(!rendered.contains(&dangerous_name));
            assert!(!rendered.contains(&dangerous_group));
        }
    }

    let collision = review_import(
        format!(
            "http://127.0.0.1:18082#{}\n",
            percent_encode_label(&dangerous_name)
        )
        .as_bytes(),
        Some(&dangerous_base),
        ImportOptions::strict(),
        ImportCollisionPolicy::Reject,
        &trust,
    )
    .unwrap();
    assert!(collision.rejected);
    let collect = review_import(
        format!(
            "http://127.0.0.1:18082#{}\nnot-a-uri\n",
            percent_encode_label(&dangerous_name)
        )
        .as_bytes(),
        Some(&base),
        ImportOptions::collect(),
        ImportCollisionPolicy::Reject,
        &trust,
    )
    .unwrap();
    assert!(collect.partial && !collect.would_apply);
    for rendered in [
        serde_json::to_string(&collision).unwrap(),
        format!("{collision:?}"),
        serde_json::to_string_pretty(&collision).unwrap(),
        serde_json::to_string(&collect).unwrap(),
        format!("{collect:?}"),
    ] {
        assert!(!rendered.contains(marker));
        assert!(!rendered.contains(&dangerous_name));
        assert!(!rendered.contains(&dangerous_group));
    }
}

#[test]
fn review_import_classifies_full_configurations_as_diagnostics_only() {
    let trust = TrustAnchors::Webpki;
    let base = baseline_yaml(18081);
    let full = base
        .replace("name: old-http", "name: new-http")
        .replace("proxies: [old-http]", "proxies: [new-http]")
        .replace("MATCH,manual", "MATCH,REJECT");
    let encoded = base64::engine::general_purpose::STANDARD.encode(full.as_bytes());
    for (label, bytes, layers) in [
        ("raw", full.as_bytes(), 0u8),
        ("base64", encoded.as_bytes(), 1u8),
    ] {
        let direct = review_import(
            bytes,
            Some(&base),
            ImportOptions::strict(),
            ImportCollisionPolicy::Replace,
            &trust,
        )
        .unwrap();
        let dispatcher = review_input(
            bytes,
            Some(&base),
            ImportOptions::strict(),
            ImportCollisionPolicy::Replace,
            &trust,
        )
        .unwrap();
        assert_eq!(direct, dispatcher, "{label}");
        assert_eq!(direct.source_kind, "config", "{label}");
        assert_eq!(direct.profile, Some("full-v2"), "{label}");
        assert_eq!(direct.default_action, Some("REJECT"), "{label}");
        assert_eq!(direct.base64_layers, layers, "{label}");
        assert!(
            !direct.applicable_for_apply && !direct.would_apply,
            "{label}"
        );
        let diff = direct.diff.as_ref().unwrap();
        assert_eq!(diff.generation_effect, "not_applied_by_review", "{label}");
    }

    // Subscription-only payloads remain eligible node increments.
    let subscription = b"http://127.0.0.1:18082#new-http\n";
    let eligible = review_import(
        subscription,
        Some(&base),
        ImportOptions::strict(),
        ImportCollisionPolicy::Reject,
        &trust,
    )
    .unwrap();
    assert_eq!(eligible.source_kind, "subscription");
    assert!(eligible.applicable_for_apply && eligible.would_apply);
}

#[test]
fn review_reports_inbound_route_context_gaps_in_rules_and_baselines() {
    let trust = TrustAnchors::Webpki;
    let base = baseline_yaml(18081);
    let gap_rules = "IN-TYPE,HTTP,DIRECT\n  - MATCH,REJECT";
    let gap_yaml = base.replace("MATCH,manual", gap_rules);
    let gap = review_config(&gap_yaml, Some(&base), &trust).unwrap();
    assert!(gap.requires_host && !gap.executable_in_current_mode);
    let finding = gap
        .findings
        .iter()
        .find(|f| f.code == "ROUTE_CONTEXT_UNAVAILABLE" && f.field == "rules[1].inbound")
        .expect("inbound finding");
    assert_eq!(finding.index, Some(1));
    assert_eq!(finding.class, ReviewDisposition::RequiresHost);
    assert!(finding.message.contains("IN-TYPE"));
    let gap_diff = gap.diff.unwrap();
    assert_eq!(gap_diff.generation_effect, "not_applied_by_review");

    let socks_gap = base.replace("MATCH,manual", "IN-TYPE,SOCKS5,DIRECT\n  - MATCH,REJECT");
    let socks = review_config(&socks_gap, None, &trust).unwrap();
    assert!(socks.requires_host);
    assert!(socks
        .findings
        .iter()
        .any(|f| { f.code == "ROUTE_CONTEXT_UNAVAILABLE" && f.field == "rules[1].inbound" }));

    let consistent_rules = "IN-TYPE,HTTP/SOCKS5,DIRECT\n  - MATCH,REJECT";
    let consistent_yaml = base.replace("MATCH,manual", consistent_rules);
    let consistent = review_config(&consistent_yaml, None, &trust).unwrap();
    assert!(!consistent.requires_host && consistent.executable_in_current_mode);
    assert!(!consistent
        .findings
        .iter()
        .any(|f| f.field.contains("inbound")));

    // Logical nesting only reports an inbound gap when the HTTP and SOCKS5
    // candidate truths can differ. A disjunction covering both is invariant.
    let nested_rules = "OR,((IN-TYPE,HTTP),(IN-TYPE,SOCKS5)),DIRECT\n  - MATCH,REJECT";
    let nested_yaml = base.replace("MATCH,manual", nested_rules);
    let nested = review_config(&nested_yaml, None, &trust).unwrap();
    assert!(!nested.requires_host && nested.executable_in_current_mode);

    let nested_gap_rules = "AND,((IN-TYPE,HTTP),(DOMAIN,example.invalid)),REJECT\n  - MATCH,DIRECT";
    let nested_gap_yaml = base.replace("MATCH,manual", nested_gap_rules);
    let nested_gap = review_config(&nested_gap_yaml, None, &trust).unwrap();
    assert!(nested_gap.requires_host);
    assert!(nested_gap.findings.iter().any(|f| {
        f.code == "ROUTE_CONTEXT_UNAVAILABLE" && f.field == "rules[1].inbound" && f.index == Some(1)
    }));

    let addition = b"http://127.0.0.1:18082#new-http\n";
    let blocked = review_import(
        addition,
        Some(&gap_yaml),
        ImportOptions::strict(),
        ImportCollisionPolicy::Reject,
        &trust,
    )
    .unwrap();
    assert!(blocked.requires_host && !blocked.applicable_for_apply && !blocked.would_apply);
    assert!(blocked.findings.iter().any(|f| {
        f.code == "ROUTE_CONTEXT_UNAVAILABLE" && f.field == "rules[1].inbound" && f.index == Some(1)
    }));
    assert_ne!(
        blocked.diff.as_ref().unwrap().generation_effect,
        "increments_generation"
    );

    let allowed = review_import(
        addition,
        Some(&consistent_yaml),
        ImportOptions::strict(),
        ImportCollisionPolicy::Reject,
        &trust,
    )
    .unwrap();
    assert!(!allowed.requires_host && allowed.applicable_for_apply && allowed.would_apply);
    assert_eq!(
        allowed.diff.as_ref().unwrap().generation_effect,
        "increments_generation"
    );
}

#[test]
fn mixed_escape_and_over_budget_names_are_conservatively_redacted() {
    let trust = TrustAnchors::Webpki;
    let base = baseline_yaml(18081);
    let marker = "R3MIX731";
    let mut variants = Vec::new();
    for (scheme_index, scheme) in ["https://", "https%3A//", "https%3A%2F%2F"]
        .iter()
        .enumerate()
    {
        for (escape_index, escape) in ["%20", "%2F", "%3F", "%23"].iter().enumerate() {
            for (separator_index, separator) in ["@", "%40"].iter().enumerate() {
                let inner = format!("{scheme}team{escape}user:{marker}{separator}edge");
                variants.push((
                    format!("scheme{scheme_index}-escape{escape_index}-separator{separator_index}"),
                    percent_encode_label(&inner),
                ));
            }
        }
    }
    for depth in [1usize, 2, 8, 9] {
        let inner = format!("https://demo:{marker}%{}40edge", "25".repeat(depth - 1));
        variants.push((format!("depth{depth}"), percent_encode_label(&inner)));
    }
    for (tag, label) in &variants {
        let input = format!("http://127.0.0.1:18082#{label}\n");
        for (scope, baseline) in [("none", None), ("base", Some(base.as_str()))] {
            let report = review_import(
                input.as_bytes(),
                baseline,
                ImportOptions::strict(),
                ImportCollisionPolicy::Reject,
                &trust,
            )
            .unwrap();
            assert_eq!(report.would_apply, baseline.is_some(), "{tag}/{scope}");
            assert_eq!(report.nodes.len(), 1, "{tag}/{scope}");
            assert!(report.nodes[0].name_redacted, "{tag}/{scope}");
            assert!(
                report.nodes[0].name.starts_with("[redacted node "),
                "{tag}/{scope}"
            );
            if baseline.is_some() {
                let diff = report.diff.as_ref().unwrap();
                assert_eq!(diff.nodes_added.len(), 1, "{tag}/{scope}");
                assert!(
                    diff.nodes_added[0].starts_with("[redacted node "),
                    "{tag}/{scope}"
                );
            }
            for rendered in [
                serde_json::to_string(&report).unwrap(),
                format!("{report:?}"),
                serde_json::to_string_pretty(&report).unwrap(),
            ] {
                assert!(!rendered.contains(marker), "{tag}/{scope}");
            }
        }
    }

    for normal in ["normal-name", "provider@backup", "edge.example.invalid"] {
        let input = format!("http://127.0.0.1:18082#{normal}\n");
        let report = review_import(
            input.as_bytes(),
            Some(&base),
            ImportOptions::strict(),
            ImportCollisionPolicy::Reject,
            &trust,
        )
        .unwrap();
        assert!(report.would_apply, "{normal}");
        assert!(!report.nodes[0].name_redacted, "{normal}");
        assert_eq!(report.nodes[0].name, normal, "{normal}");
    }

    // Standing old node/group names, replacement, removal, collision and
    // partial collection all share the conservative display policy.
    let mixed_name = format!("https%3A//team%20user:{marker}%40edge");
    let mixed_group = format!("group-{mixed_name}");
    let dangerous_base = format!(
        "yone-profile: full-v2\nmode: rule\nmixed-port: 0\nbind-address: 127.0.0.1\nallow-lan: false\nlog-level: info\nproxies:\n  - name: {mixed_name}\n    type: http\n    server: 127.0.0.1\n    port: 18081\n    username: demo\n    password: {marker}\nproxy-groups:\n  - name: {mixed_group}\n    type: select\n    proxies: [{mixed_name}]\nrules:\n  - MATCH,{mixed_group}\n"
    );
    let modified = dangerous_base.replace("port: 18081", "port: 18083");
    let removed_candidate = dangerous_base
        .replace(&mixed_name, "safe-node")
        .replace(&mixed_group, "safe-group")
        .replace("port: 18081", "port: 18083");
    let replaced = review_config(&modified, Some(&dangerous_base), &trust).unwrap();
    assert_eq!(replaced.diff.as_ref().unwrap().nodes_replaced.len(), 1);
    let removed = review_config(&removed_candidate, Some(&dangerous_base), &trust).unwrap();
    let removed_diff = removed.diff.as_ref().unwrap();
    assert_eq!(removed_diff.nodes_removed.len(), 1);
    assert!(removed_diff.nodes_removed[0].starts_with("[redacted node "));
    assert_eq!(removed_diff.groups_removed.len(), 1);
    assert!(removed_diff.groups_removed[0].starts_with("[redacted group "));
    let collision = review_import(
        format!(
            "http://127.0.0.1:18082#{}\n",
            percent_encode_label(&mixed_name)
        )
        .as_bytes(),
        Some(&dangerous_base),
        ImportOptions::strict(),
        ImportCollisionPolicy::Reject,
        &trust,
    )
    .unwrap();
    assert!(collision.rejected);
    let collect = review_import(
        format!(
            "http://127.0.0.1:18082#{}\nnot-a-uri\n",
            percent_encode_label(&mixed_name)
        )
        .as_bytes(),
        Some(&base),
        ImportOptions::collect(),
        ImportCollisionPolicy::Reject,
        &trust,
    )
    .unwrap();
    assert!(collect.partial && !collect.would_apply);
    for report in [
        &review_config(&dangerous_base, None, &trust).unwrap(),
        &review_config(&modified, None, &trust).unwrap(),
        &review_config(&modified, Some(&dangerous_base), &trust).unwrap(),
        &collision,
        &collect,
    ] {
        assert!(report.nodes.iter().all(|node| node.name_redacted));
    }
    let standalone_removed = review_config(&removed_candidate, None, &trust).unwrap();
    assert!(!standalone_removed.nodes[0].name_redacted);
    assert_eq!(standalone_removed.nodes[0].name, "safe-node");
    for report in [
        review_config(&dangerous_base, None, &trust).unwrap(),
        review_config(&modified, None, &trust).unwrap(),
        review_config(&modified, Some(&dangerous_base), &trust).unwrap(),
        removed,
        standalone_removed,
        collision,
        collect,
    ] {
        for rendered in [
            serde_json::to_string(&report).unwrap(),
            format!("{report:?}"),
            serde_json::to_string_pretty(&report).unwrap(),
        ] {
            assert!(!rendered.contains(marker));
            assert!(!rendered.contains(&mixed_name));
            assert!(!rendered.contains(&mixed_group));
        }
    }
}

#[test]
fn bounded_inbound_residual_simplification_distinguishes_nested_in_type_paths() {
    let trust = TrustAnchors::Webpki;
    let base = baseline_yaml(18081);
    let cases = [
        ("simple", "IN-TYPE,HTTP", true),
        ("union", "OR,((IN-TYPE,HTTP),(IN-TYPE,SOCKS5))", false),
        (
            "conditional",
            "OR,((AND,((IN-TYPE,HTTP),(DOMAIN,example.test))),(DOMAIN,other.test))",
            true,
        ),
        (
            "symmetric",
            "OR,((AND,((IN-TYPE,HTTP),(DOMAIN,example.test))),(AND,((IN-TYPE,SOCKS5),(DOMAIN,example.test))))",
            false,
        ),
        ("tcp", "OR,((IN-TYPE,HTTP),(NETWORK,TCP))", false),
        (
            "regex-different-equal-length",
            "OR,((AND,((IN-TYPE,HTTP),(DOMAIN-REGEX,^alpha))),(AND,((IN-TYPE,SOCKS5),(DOMAIN-REGEX,^bravo))))",
            true,
        ),
        (
            "regex-reverse",
            "OR,((AND,((IN-TYPE,HTTP),(DOMAIN-REGEX,^bravo))),(AND,((IN-TYPE,SOCKS5),(DOMAIN-REGEX,^alpha))))",
            true,
        ),
        (
            "regex-identical",
            "OR,((AND,((IN-TYPE,HTTP),(DOMAIN-REGEX,^alpha))),(AND,((IN-TYPE,SOCKS5),(DOMAIN-REGEX,^alpha))))",
            false,
        ),
        (
            "regex-different-length",
            "OR,((AND,((IN-TYPE,HTTP),(DOMAIN-REGEX,^alpha))),(AND,((IN-TYPE,SOCKS5),(DOMAIN-REGEX,^other1))))",
            true,
        ),
        ("negated-tcp", "NOT,((NETWORK,TCP))", false),
        (
            "de-morgan",
            "NOT,((OR,((IN-TYPE,HTTP),(DOMAIN,example.test)))),DIRECT",
            true,
        ),
        (
            "and-or",
            "AND,((OR,((IN-TYPE,HTTP),(NETWORK,TCP))),(IN-TYPE,HTTP))",
            true,
        ),
    ];
    for (tag, condition, expected_gap) in cases {
        let condition = condition.trim_end_matches(",DIRECT");
        let yaml = base.replace(
            "MATCH,manual",
            &format!("{condition},DIRECT\n  - MATCH,REJECT"),
        );
        for (scope, report) in [
            ("standalone", review_config(&yaml, None, &trust).unwrap()),
            (
                "baseline",
                review_config(&yaml, Some(&base), &trust).unwrap(),
            ),
        ] {
            let finding = report.findings.iter().find(|finding| {
                finding.code == "ROUTE_CONTEXT_UNAVAILABLE"
                    && finding.field == "rules[1].inbound"
                    && finding.index == Some(1)
            });
            assert_eq!(finding.is_some(), expected_gap, "{tag}/{scope}");
            assert_eq!(report.requires_host, expected_gap, "{tag}/{scope}");
            assert_eq!(
                report.executable_in_current_mode, !expected_gap,
                "{tag}/{scope}"
            );
            if let Some(finding) = finding {
                assert_eq!(
                    finding.class,
                    ReviewDisposition::RequiresHost,
                    "{tag}/{scope}"
                );
                assert!(finding.message.contains("IN-TYPE"), "{tag}/{scope}");
            }
            let patch = review_import(
                b"http://127.0.0.1:18082#new-node\n",
                Some(&yaml),
                ImportOptions::strict(),
                ImportCollisionPolicy::Reject,
                &trust,
            )
            .unwrap();
            assert_eq!(patch.would_apply, !expected_gap, "{tag}/{scope}");
            assert_eq!(patch.applicable_for_apply, !expected_gap, "{tag}/{scope}");
            assert_eq!(patch.requires_host, expected_gap, "{tag}/{scope}");
            assert_eq!(
                patch.findings.iter().any(|finding| {
                    finding.code == "ROUTE_CONTEXT_UNAVAILABLE"
                        && finding.field == "rules[1].inbound"
                        && finding.index == Some(1)
                }),
                expected_gap,
                "{tag}/{scope}"
            );
            let effect = patch.diff.as_ref().unwrap().generation_effect;
            if expected_gap {
                assert_ne!(effect, "increments_generation", "{tag}/{scope}");
            } else {
                assert_eq!(effect, "increments_generation", "{tag}/{scope}");
            }
        }
    }
}
