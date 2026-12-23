//! Internal candidate-only checks for ADR-0030 retirement ownership and the
//! generation-overflow fail-closed path. No production probe entry point is
//! added: these tests inspect the private Arc directly inside this crate.

use super::*;
use std::time::{Duration, Instant};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;
use yone_core::{parse_config, Action};

const IO: Duration = Duration::from_secs(10);

fn named_yaml(port: u16, user: &str, pass: &str, extra_rule: bool) -> String {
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
            .expect("head safety")
            .expect("head byte");
        head.push(byte);
        assert!(head.len() <= 16 * 1024);
    }
    head
}

async fn wait_until(what: &str, mut condition: impl FnMut() -> bool) {
    let deadline = Instant::now() + IO;
    loop {
        if condition() {
            return;
        }
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        tokio::task::yield_now().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn retired_snapshot_lives_only_while_the_old_handler_can_use_it_then_is_freed() {
    let old_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("old listener");
    let old_port = old_listener.local_addr().unwrap().port();
    let new_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("new listener");
    let new_port = new_listener.local_addr().unwrap().port();
    let engine = Engine::new(
        parse_config(&named_yaml(
            old_port,
            "weak-old-user",
            "weak-old-pass",
            false,
        ))
        .unwrap(),
    );
    let started = engine.start().await.expect("start");
    let addr: SocketAddr = started.mixed_address.unwrap().parse().unwrap();
    let initial = engine.inner.snapshot();
    let weak = Arc::downgrade(&initial);
    drop(initial);

    let mut client = TcpStream::connect(addr).await.expect("client");
    timeout(IO, client.write_all(b"CONNECT pinned.reload.invalid:443 HTTP/1.1\r\nHost: pinned.reload.invalid:443\r\n\r\n"))
        .await.expect("write safety").expect("CONNECT write");
    let (mut upstream, _) = timeout(IO, old_listener.accept())
        .await
        .expect("old accept safety")
        .expect("old accept");
    let head = read_head(&mut upstream).await;
    let observed = String::from_utf8(head).unwrap();
    assert!(observed.contains("Proxy-Authorization: Basic d2Vhay1vbGQtdXNlcjp3ZWFrLW9sZC1wYXNz"));
    assert!(!observed.contains("weak-new-user") && !observed.contains("weak-new-pass"));

    let receipt = engine
        .reload_config(&named_yaml(
            new_port,
            "weak-new-user",
            "weak-new-pass",
            true,
        ))
        .unwrap();
    assert_eq!((receipt.previous_generation, receipt.generation), (1, 2));
    assert!(
        weak.upgrade().is_some(),
        "old handler must still own generation 1"
    );
    let old_ptr = weak.upgrade().unwrap();
    assert!(!Arc::ptr_eq(&old_ptr, &engine.inner.snapshot()));

    let client_payload = b"RETIRED-GEN-CLIENT-PAYLOAD";
    timeout(IO, client.write_all(client_payload))
        .await
        .expect("client payload safety")
        .expect("client payload");
    let server_reply = b"RETIRED-GEN-ONE-ONLY";
    let mut response = b"HTTP/1.1 200 Connection Established\r\n\r\n".to_vec();
    response.extend_from_slice(server_reply);
    timeout(IO, upstream.write_all(&response))
        .await
        .expect("write safety")
        .expect("upstream response");
    let mut tunneled = vec![0u8; client_payload.len()];
    timeout(IO, upstream.read_exact(&mut tunneled))
        .await
        .expect("upstream payload safety")
        .expect("upstream payload");
    assert_eq!(&tunneled, client_payload);
    timeout(IO, upstream.shutdown())
        .await
        .expect("shutdown safety")
        .expect("upstream shutdown");
    let mut received = Vec::new();
    timeout(IO, client.read_to_end(&mut received))
        .await
        .expect("client response safety")
        .expect("client response");
    assert!(received.ends_with(server_reply));
    drop(client);
    let mut drained = Vec::new();
    timeout(IO, upstream.read_to_end(&mut drained))
        .await
        .expect("upstream drain safety")
        .expect("upstream drain");
    assert!(
        drained.is_empty(),
        "old handler sent no client bytes post-EOF"
    );
    drop(old_ptr);
    wait_until("retired snapshot release after old handler exits", || {
        weak.upgrade().is_none()
    })
    .await;
    wait_until("old handler terminal accounting", || {
        let status = engine.status();
        status.stats.accepted == 1 && status.stats.active == 0
    })
    .await;
    let stats = engine.status().stats;
    assert_eq!(stats.proxied, 1);
    assert_eq!(stats.direct, 0);
    assert_eq!(stats.failed, 0);
    assert_eq!(stats.cancelled, 0);
    assert!(stats.bytes_up > 0 && stats.bytes_down > 0);
    let resources = engine.resources();
    assert_eq!(resources.active, 0);
    assert_eq!(resources.acquired_total, resources.released_total);
    assert_eq!(engine.config_generation(), 2);
    let status = engine.stop().await;
    assert_eq!(status.state, "stopped");
    assert!(status.mixed_address.is_none());
    assert!(weak.upgrade().is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancelled_stalled_handshake_releases_old_lease_and_stop_covers_new_generation() {
    let old_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("old listener");
    let old_port = old_listener.local_addr().unwrap().port();
    let probe = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("probe listener");
    let new_port = probe.local_addr().unwrap().port();
    drop(probe);
    let engine = Engine::new(
        parse_config(&named_yaml(
            old_port,
            "weak-old-user",
            "weak-old-pass",
            false,
        ))
        .unwrap(),
    );
    let started = engine.start().await.expect("start");
    let addr: SocketAddr = started.mixed_address.unwrap().parse().unwrap();
    let initial = engine.inner.snapshot();
    let weak = Arc::downgrade(&initial);
    drop(initial);
    let client = TcpStream::connect(addr).await.expect("client");
    wait_until("stalled handler accepted with old snapshot", || {
        let status = engine.status();
        status.stats.accepted == 1 && status.stats.active == 1
    })
    .await;
    let receipt = engine
        .reload_config(&named_yaml(
            new_port,
            "weak-new-user",
            "weak-new-pass",
            true,
        ))
        .unwrap();
    assert_eq!(receipt.generation, 2);
    assert!(
        weak.upgrade().is_some(),
        "stalled old handler must pin old snapshot"
    );
    let after = engine.stop().await;
    assert_eq!(after.state, "stopped");
    assert!(after.mixed_address.is_none());
    assert_eq!(after.stats.accepted, 1);
    assert_eq!(after.stats.active, 0);
    assert_eq!(after.stats.cancelled, 1);
    assert_eq!(after.stats.failed, 0);
    assert_eq!(after.stats.direct, 0);
    assert!(
        weak.upgrade().is_none(),
        "stop reaped old handler and released its snapshot"
    );
    let ledgers = engine.resources();
    assert_eq!(ledgers.active, 0);
    assert_eq!(ledgers.acquired_total, ledgers.released_total);
    assert_eq!(engine.config_generation(), 2);
    drop(client);
    let err = engine
        .reload_config(&named_yaml(
            new_port,
            "weak-new-user",
            "weak-new-pass",
            false,
        ))
        .unwrap_err();
    assert_eq!(err.code, "RELOAD_NOT_RUNNING");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn failed_old_generation_handler_also_releases_snapshot_while_new_engine_stays_running() {
    let old_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("old listener");
    let old_port = old_listener.local_addr().unwrap().port();
    let new_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("new listener");
    let new_port = new_listener.local_addr().unwrap().port();
    drop(new_listener);
    let engine = Engine::new(
        parse_config(&named_yaml(
            old_port,
            "weak-old-user",
            "weak-old-pass",
            false,
        ))
        .unwrap(),
    );
    let started = engine.start().await.expect("start");
    let addr: SocketAddr = started.mixed_address.unwrap().parse().unwrap();
    let initial = engine.inner.snapshot();
    let weak = Arc::downgrade(&initial);
    drop(initial);
    let mut client = TcpStream::connect(addr).await.expect("client");
    timeout(
        IO,
        client.write_all(b"GET / HTTP/1.1\r\nHost: incomplete.invalid\r\n"),
    )
    .await
    .expect("write safety")
    .expect("incomplete request");
    wait_until("old handler accepted", || {
        engine.status().stats.accepted == 1 && engine.status().stats.active == 1
    })
    .await;
    assert_eq!(
        engine
            .reload_config(&named_yaml(
                new_port,
                "weak-new-user",
                "weak-new-pass",
                true
            ))
            .unwrap()
            .generation,
        2
    );
    assert!(weak.upgrade().is_some());
    drop(client);
    wait_until("failed handler snapshot release", || {
        weak.upgrade().is_none()
    })
    .await;
    wait_until("failed handler terminal accounting", || {
        engine.status().stats.active == 0
    })
    .await;
    let stats = engine.status().stats;
    assert_eq!(stats.accepted, 1);
    assert_eq!(stats.failed, 1);
    assert_eq!(stats.named_failed, 0);
    assert_eq!(stats.cancelled, 0);
    assert_eq!(stats.direct, 0);
    assert_eq!(engine.config_generation(), 2);
    let status = engine.stop().await;
    assert_eq!(status.state, "stopped");
    assert_eq!(status.stats.failed, 1);
    assert!(weak.upgrade().is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn generation_exhaustion_is_fail_closed_and_retains_exact_previous_snapshot() {
    let config = parse_config(
        "mode: rule\nmixed-port: 0\nbind-address: 127.0.0.1\nrules:\n  - MATCH,DIRECT\n",
    )
    .unwrap();
    let engine = Engine::new(config);
    engine.start().await.expect("start");
    let before = engine.inner.snapshot();
    {
        let mut lifecycle = engine.inner.lock();
        lifecycle.config_generation = u64::MAX;
    }
    let candidate =
        "mode: rule\nmixed-port: 0\nbind-address: 127.0.0.1\nrules:\n  - MATCH,REJECT\n";
    let err = engine.reload_config(candidate).unwrap_err();
    assert_eq!(err.code, "RELOAD_GENERATION_EXHAUSTED");
    assert!(!err.message.contains("MATCH") && !err.message.contains("REJECT"));
    assert_eq!(engine.config_generation(), u64::MAX);
    let after = engine.inner.snapshot();
    assert!(
        Arc::ptr_eq(&before, &after),
        "counter exhaustion must not publish or clone-replace the snapshot"
    );
    assert_eq!(
        engine.explain("overflow.invalid", 443).unwrap().action,
        Action::Direct
    );
    assert!(engine.reload_config(candidate).is_err());
    assert!(Arc::ptr_eq(&before, &engine.inner.snapshot()));
    let status = engine.stop().await;
    assert_eq!(status.state, "stopped");
}
