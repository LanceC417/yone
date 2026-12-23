//! Candidate-only ADR-0030 atomic reload regressions over real loopback.
//! Every peer, credential and payload here is synthetic and bounded to this
//! process. Timers are deadlock guards only, not synchronization.

use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio::time::timeout;
use yone_core::{parse_config, Action};
use yone_runtime::{Engine, RuntimeError};

const IO: Duration = Duration::from_secs(10);
const ESTABLISHED: &[u8] = b"HTTP/1.1 200 Connection Established\r\nProxy-Agent: Yone\r\n\r\n";
const OLD_BASIC: &str = "cGlubmVkLW9sZC11c2VyOnBpbm5lZC1vbGQtcGFzcw==";
const NEW_BASIC: &str = "cGlubmVkLW5ldy11c2VyOnBpbm5lZC1uZXctcGFzcw==";
const CREDS: [&str; 6] = [
    "pinned-old-user",
    "pinned-old-pass",
    "pinned-new-user",
    "pinned-new-pass",
    OLD_BASIC,
    NEW_BASIC,
];

fn named_reload_yaml(port: u16, user: &str, pass: &str, extra_rule: bool) -> String {
    let extra = if extra_rule {
        "  - DOMAIN,extra.reload.invalid,REJECT\n"
    } else {
        ""
    };
    format!(
        "mode: rule\nmixed-port: 0\nbind-address: 127.0.0.1\nlog-level: info\ns5-outbound: named-tcp-v1\nproxies:\n  - name: reload-node\n    type: http\n    server: 127.0.0.1\n    port: {port}\n    username: {user}\n    password: {pass}\nrules:\n{extra}  - DOMAIN,pinned.reload.invalid,reload-node\n  - MATCH,DIRECT\n"
    )
}

async fn read_head(stream: &mut TcpStream) -> Vec<u8> {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        let byte = timeout(IO, stream.read_u8())
            .await
            .expect("scripted head safety")
            .expect("scripted head byte");
        head.push(byte);
        assert!(head.len() <= 16 * 1024);
    }
    head
}

async fn wait_idle_sessions(engine: &Engine, accepted: u64) {
    let deadline = tokio::time::Instant::now() + IO;
    loop {
        let stats = engine.status().stats;
        if stats.accepted == accepted && stats.active == 0 {
            let resources = engine.resources();
            if resources.active == 0 && resources.acquired_total == resources.released_total {
                return;
            }
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "idle session safety: {:?}",
            engine.status()
        );
        tokio::task::yield_now().await;
    }
}

fn assert_no_credentials(surface: &str, text: &str) {
    for secret in CREDS {
        assert!(
            !text.contains(secret),
            "credential material leaked through {surface}"
        );
    }
}

fn assert_error(err: &RuntimeError, expected: &str) {
    assert_eq!(err.code, expected, "unexpected error code: {:?}", err);
    assert_no_credentials("RuntimeError Debug", &format!("{err:?}"));
    assert_no_credentials("RuntimeError message", &err.message);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn new_connection_uses_new_endpoint_and_credentials_while_old_handler_stays_pinned() {
    let old_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("old upstream bind");
    let old_port = old_listener.local_addr().unwrap().port();
    let new_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("new upstream bind");
    let new_port = new_listener.local_addr().unwrap().port();
    let old_source = named_reload_yaml(old_port, "pinned-old-user", "pinned-old-pass", false);
    let new_source = named_reload_yaml(new_port, "pinned-new-user", "pinned-new-pass", true);
    let engine = Engine::new(parse_config(&old_source).unwrap());
    let started = engine.start().await.expect("start");
    let addr: std::net::SocketAddr = started.mixed_address.unwrap().parse().unwrap();
    assert_eq!(engine.config_generation(), 1);
    assert_eq!(engine.summary().rule_count, 2);
    assert_eq!(
        engine.explain("extra.reload.invalid", 443).unwrap().action,
        Action::Direct
    );

    let (seen_tx, seen_rx) = oneshot::channel();
    let (release_tx, release_rx) = oneshot::channel();
    let old_task = tokio::spawn(async move {
        let (mut upstream, _) = timeout(IO, old_listener.accept())
            .await
            .expect("old accept safety")
            .expect("old accepted");
        let head = read_head(&mut upstream).await;
        seen_tx.send(head.clone()).expect("report old head");
        timeout(IO, release_rx)
            .await
            .expect("release safety")
            .expect("release old");
        timeout(
            IO,
            upstream.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\nPINNED-OLD-GEN-REPLY"),
        )
        .await
        .expect("old reply write safety")
        .expect("old reply write");
        timeout(IO, upstream.shutdown())
            .await
            .expect("old shutdown safety")
            .expect("old shutdown");
        let mut drained = Vec::new();
        timeout(IO, upstream.read_to_end(&mut drained))
            .await
            .expect("old drain safety")
            .expect("old drain");
        assert!(
            drained.is_empty(),
            "old upstream received no new-generation bytes"
        );
    });
    let new_task = tokio::spawn(async move {
        let (mut upstream, _) = timeout(IO, new_listener.accept())
            .await
            .expect("new accept safety")
            .expect("new accepted");
        let head = read_head(&mut upstream).await;
        let observed = String::from_utf8(head).expect("ASCII outer head");
        assert!(observed.starts_with("CONNECT pinned.reload.invalid:443 HTTP/1.1\r\n"));
        assert!(observed.contains(&format!("Proxy-Authorization: Basic {NEW_BASIC}\r\n")));
        assert!(
            !observed.contains(OLD_BASIC),
            "old credential must not reach new endpoint"
        );
        timeout(
            IO,
            upstream.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\nNEW-GEN-ONLY-REPLY"),
        )
        .await
        .expect("new reply write safety")
        .expect("new reply write");
        timeout(IO, upstream.shutdown())
            .await
            .expect("new shutdown safety")
            .expect("new shutdown");
        let mut drained = Vec::new();
        timeout(IO, upstream.read_to_end(&mut drained))
            .await
            .expect("new drain safety")
            .expect("new drain");
        assert!(drained.is_empty());
    });

    let mut old_client = TcpStream::connect(addr).await.expect("old client connect");
    timeout(IO, old_client.write_all(b"CONNECT pinned.reload.invalid:443 HTTP/1.1\r\nHost: pinned.reload.invalid:443\r\n\r\n"))
        .await.expect("old client write safety").expect("old CONNECT write");
    let old_head = timeout(IO, seen_rx)
        .await
        .expect("old head safety")
        .expect("old head");
    let observed_old = String::from_utf8(old_head).expect("ASCII old outer head");
    assert!(observed_old.starts_with("CONNECT pinned.reload.invalid:443 HTTP/1.1\r\n"));
    assert!(observed_old.contains(&format!("Proxy-Authorization: Basic {OLD_BASIC}\r\n")));
    assert!(!observed_old.contains(NEW_BASIC));
    // The inbound CONNECT success response is emitted only after the named
    // upstream handshake completes. That upstream is still deliberately held
    // while generation 2 publishes, so the old handler remains pinned here.
    let receipt = engine.reload_config(&new_source).expect("valid reload");
    assert_eq!((receipt.previous_generation, receipt.generation), (1, 2));
    let receipt_json = serde_json::to_value(&receipt).unwrap();
    assert_eq!(
        receipt_json,
        serde_json::json!({"previous_generation": 1, "generation": 2})
    );
    assert_eq!(engine.config_generation(), 2);
    let summary = engine.summary();
    assert_eq!(summary.rule_count, 3);
    assert_eq!(summary.rules[0].target, "REJECT");
    assert_eq!(summary.rules[1].target, "reload-node");
    assert_eq!(summary.rules[1].index, 2);
    let extra = engine.explain("extra.reload.invalid", 443).unwrap();
    assert_eq!(extra.action, Action::Reject);
    assert_eq!(extra.rule_index, Some(1));
    let pinned_decision = engine.explain("pinned.reload.invalid", 443).unwrap();
    assert_eq!(pinned_decision.action, Action::NamedProxy);
    assert_eq!(pinned_decision.rule_index, Some(2));
    let summary_json = serde_json::to_string(&summary).unwrap();
    assert_no_credentials("post-reload summary", &summary_json);
    assert_no_credentials("post-reload Engine Debug", &format!("{engine:?}"));

    let mut new_client = TcpStream::connect(addr).await.expect("new client connect");
    timeout(IO, new_client.write_all(b"CONNECT pinned.reload.invalid:443 HTTP/1.1\r\nHost: pinned.reload.invalid:443\r\n\r\n"))
        .await.expect("new client write safety").expect("new CONNECT write");
    let mut new_received = Vec::new();
    timeout(IO, new_client.read_to_end(&mut new_received))
        .await
        .expect("new response safety")
        .expect("new response");
    let mut expected_new = ESTABLISHED.to_vec();
    expected_new.extend_from_slice(b"NEW-GEN-ONLY-REPLY");
    assert_eq!(
        new_received, expected_new,
        "new client sees only complete new-generation response"
    );
    drop(new_client);
    timeout(IO, new_task)
        .await
        .expect("new task safety")
        .expect("new task clean");

    // The old handler was still waiting while generation 2 committed. Release
    // its original upstream socket and verify it completes unchanged.
    release_tx.send(()).expect("release old handler");
    let mut old_rest = Vec::new();
    timeout(IO, old_client.read_to_end(&mut old_rest))
        .await
        .expect("old response safety")
        .expect("old response");
    let mut expected_old = ESTABLISHED.to_vec();
    expected_old.extend_from_slice(b"PINNED-OLD-GEN-REPLY");
    assert_eq!(
        old_rest, expected_old,
        "old connection completes entirely on generation 1"
    );
    assert!(!old_rest
        .windows(NEW_BASIC.len())
        .any(|w| w == NEW_BASIC.as_bytes()));
    drop(old_client);
    timeout(IO, old_task)
        .await
        .expect("old task safety")
        .expect("old task clean");

    wait_idle_sessions(&engine, 2).await;
    let status = engine.status();
    assert_eq!(status.state, "running");
    assert_eq!(status.stats.accepted, 2);
    assert_eq!(status.stats.active, 0);
    assert_eq!(status.stats.proxied, 2);
    assert_eq!(status.stats.direct, 0);
    assert_eq!(status.stats.failed, 0);
    assert_eq!(status.stats.named_failed, 0);
    assert_eq!(status.stats.cancelled, 0);
    assert_eq!(status.stats.rejected, 0);
    assert!(status.stats.handshake_bytes_up > 0 && status.stats.handshake_bytes_down > 0);
    assert!(status.stats.bytes_down > 0);
    let resources = engine.resources();
    assert_eq!(resources.active, 0);
    assert_eq!(resources.acquired_total, 2);
    assert_eq!(resources.released_total, 2);
    let stopped = engine.stop().await;
    assert_eq!(stopped.state, "stopped");
    assert_eq!(stopped.stats.proxied, 2);
    assert_eq!(engine.config_generation(), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rejected_candidates_are_atomic_sanitized_and_never_consume_a_generation() {
    let old_source = named_reload_yaml(43123, "pinned-old-user", "pinned-old-pass", false);
    let new_source = named_reload_yaml(43124, "pinned-new-user", "pinned-new-pass", true);
    let engine = Engine::new(parse_config(&old_source).unwrap());
    engine.start().await.expect("start");
    let initial_summary = engine.summary();
    let initial_rules = engine.rules();
    let initial_stats = engine.status().stats;
    let bad_utf8_secret = format!(
        "mode: rule\n# pinned-new-pass {}\nbad: [\n",
        "RELOAD-SECRET-CANARY"
    );
    let invalid_yaml = format!(
        "mode: rule\nrules: [pinned-old-user: pinned-old-pass\n# {}\n",
        "RELOAD-SECRET-CANARY"
    );
    let unknown_top = format!(
        "{old_source}\nunknown-top-level: {}\n",
        "RELOAD-SECRET-CANARY"
    );
    let missing_password = old_source.replace("    password: pinned-old-pass\n", "");
    let unknown_target = old_source.replace(
        "pinned.reload.invalid,reload-node",
        "pinned.reload.invalid,missing-reload-node",
    );
    let changed_bind = old_source.replace("bind-address: 127.0.0.1", "bind-address: 127.0.0.2");
    let changed_port = old_source.replace("mixed-port: 0", "mixed-port: 12345");
    let changed_log = old_source.replace("log-level: info", "log-level: debug");
    let rejected = [
        (bad_utf8_secret.as_str(), "RELOAD_INVALID_CONFIG"),
        (invalid_yaml.as_str(), "RELOAD_INVALID_CONFIG"),
        (unknown_top.as_str(), "RELOAD_INVALID_CONFIG"),
        (missing_password.as_str(), "RELOAD_INVALID_CONFIG"),
        (unknown_target.as_str(), "RELOAD_INVALID_CONFIG"),
        (changed_bind.as_str(), "RELOAD_IMMUTABLE_FIELD"),
        (changed_port.as_str(), "RELOAD_IMMUTABLE_FIELD"),
        (changed_log.as_str(), "RELOAD_IMMUTABLE_FIELD"),
    ];
    for (candidate, expected) in rejected {
        let error = engine
            .reload_config(candidate)
            .expect_err("candidate must be rejected");
        assert_error(&error, expected);
        assert!(!format!("{error:?}").contains("RELOAD-SECRET-CANARY"));
        assert_eq!(
            engine.config_generation(),
            1,
            "failed candidate burns no generation"
        );
        assert_eq!(
            engine.summary(),
            initial_summary,
            "failed candidate leaves active policy untouched"
        );
        assert_eq!(engine.rules(), initial_rules);
        assert_eq!(
            engine.status().stats,
            initial_stats,
            "failed candidate leaves stats untouched"
        );
        let decision = engine.explain("pinned.reload.invalid", 443).unwrap();
        assert_eq!(decision.action, Action::NamedProxy);
        assert_eq!(decision.target, "reload-node");
        assert_eq!(decision.rule_index, Some(1));
        assert_eq!(
            engine.resources().acquired_total,
            0,
            "reload creates no session lease"
        );
    }

    // Identical text is an explicit publication, not a hidden no-op.
    let identical = engine
        .reload_config(&old_source)
        .expect("identical reload publishes");
    assert_eq!(
        (identical.previous_generation, identical.generation),
        (1, 2)
    );
    assert_eq!(engine.summary(), initial_summary);
    assert_eq!(engine.status().stats, initial_stats);
    let rotated = engine
        .reload_config(&new_source)
        .expect("rotation publishes");
    assert_eq!((rotated.previous_generation, rotated.generation), (2, 3));
    assert_eq!(engine.config_generation(), 3);
    let active = engine.summary();
    assert_eq!(active.rule_count, 3);
    assert_eq!(
        engine
            .explain("pinned.reload.invalid", 443)
            .unwrap()
            .rule_index,
        Some(2)
    );
    assert_eq!(
        engine.explain("extra.reload.invalid", 443).unwrap().action,
        Action::Reject
    );
    assert_no_credentials(
        "active summary JSON",
        &serde_json::to_string(&active).unwrap(),
    );
    assert_no_credentials("active summary Debug", &format!("{active:?}"));
    assert_no_credentials("active rules Debug", &format!("{:?}", engine.rules()));
    assert_eq!(engine.status().stats, initial_stats);

    // A later failure still consumes nothing and leaves generation 3 active.
    let error = engine.reload_config(&unknown_target).unwrap_err();
    assert_error(&error, "RELOAD_INVALID_CONFIG");
    assert_eq!(engine.config_generation(), 3);
    assert_eq!(engine.summary(), active);
    let stopped = engine.stop().await;
    assert_eq!(stopped.state, "stopped");
    let error = engine
        .reload_config(&old_source)
        .expect_err("stopped engine cannot publish");
    assert_error(&error, "RELOAD_NOT_RUNNING");
    assert_eq!(engine.config_generation(), 3);
    assert_eq!(engine.summary(), active);
    let final_status = engine.status();
    assert_eq!(final_status.state, "stopped");
    assert!(final_status.mixed_address.is_none());
    assert_eq!(final_status.stats, initial_stats);
    assert_eq!(final_status.stats.accepted, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reload_is_only_available_during_one_running_lifecycle() {
    let old_source = named_reload_yaml(43123, "pinned-old-user", "pinned-old-pass", false);
    let new_source = named_reload_yaml(43124, "pinned-new-user", "pinned-new-pass", true);
    let engine = Engine::new(parse_config(&old_source).unwrap());
    assert_eq!(engine.config_generation(), 1);
    let error = engine.reload_config(&new_source).expect_err("not started");
    assert_error(&error, "RELOAD_NOT_RUNNING");
    assert_eq!(engine.config_generation(), 1);
    let running = engine.start().await.expect("start");
    assert_eq!(running.state, "running");
    assert!(running.mixed_address.is_some());
    let receipt = engine.reload_config(&new_source).expect("running reload");
    assert_eq!(receipt.generation, 2);
    let new_summary = engine.summary();
    assert_eq!(new_summary.rule_count, 3);
    let stopped = engine.stop().await;
    assert_eq!(stopped.state, "stopped");
    assert!(stopped.mixed_address.is_none());
    assert_eq!(stopped.stats.accepted, 0);
    let error = engine
        .reload_config(&old_source)
        .expect_err("stopped remains terminal for reload");
    assert_error(&error, "RELOAD_NOT_RUNNING");
    assert_eq!(engine.config_generation(), 2);
    assert_eq!(engine.summary(), new_summary);
    let status = engine.status();
    assert_eq!(status.state, "stopped");
    assert!(status.mixed_address.is_none());
    assert_eq!(status.stats.accepted, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reload_and_stop_join_resolves_both_observable_orders_without_resurrection() {
    let old_source = named_reload_yaml(43123, "pinned-old-user", "pinned-old-pass", false);
    let new_source = named_reload_yaml(43124, "pinned-new-user", "pinned-new-pass", true);

    // Commit wins: reload is polled first and publishes generation 2; stop
    // then retires the same engine and leaves no new work behind.
    let commit_first = Engine::new(parse_config(&old_source).unwrap());
    commit_first.start().await.expect("commit-first start");
    let (reload, stopped) = tokio::join!(
        async { commit_first.reload_config(&new_source) },
        commit_first.stop()
    );
    let receipt = reload.expect("commit-first publication");
    assert_eq!((receipt.previous_generation, receipt.generation), (1, 2));
    assert_eq!(stopped.state, "stopped");
    assert!(stopped.mixed_address.is_none());
    assert_eq!(commit_first.config_generation(), 2);
    assert_eq!(commit_first.summary().rule_count, 3);
    assert_error(
        &commit_first.reload_config(&old_source).unwrap_err(),
        "RELOAD_NOT_RUNNING",
    );
    assert_eq!(commit_first.status().state, "stopped");

    // Stop wins: stop is polled first and owns retirement before reload runs;
    // reload must not publish, resurrect a listener or consume generation 2.
    let stop_first = Engine::new(parse_config(&old_source).unwrap());
    stop_first.start().await.expect("stop-first start");
    let original = stop_first.summary();
    let (stopped, reload) = tokio::join!(stop_first.stop(), async {
        stop_first.reload_config(&new_source)
    });
    assert_eq!(stopped.state, "stopped");
    assert!(stopped.mixed_address.is_none());
    let error = reload.expect_err("stop-winning reload must fail");
    assert!(
        error.code == "RELOAD_STOPPING" || error.code == "RELOAD_NOT_RUNNING",
        "unexpected stop-race error: {:?}",
        error
    );
    assert_no_credentials("stop-race error", &format!("{error:?}"));
    assert_eq!(stop_first.config_generation(), 1);
    assert_eq!(stop_first.summary(), original);
    assert_eq!(stop_first.status().state, "stopped");
    assert!(stop_first.status().mixed_address.is_none());
    assert_eq!(stop_first.status().stats.accepted, 0);
}
