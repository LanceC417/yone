//! Host control snapshot, pagination, selection consistency and bounded
//! connection observation/cancellation. Uses only loopback and synthetic data.

use serde_json::{json, Value};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;
use yone_core::parse_config;
use yone_runtime::{FullEngine, DEFAULT_HOST_PAGE, MAX_CONNECTION_PAGE, MAX_HOST_PAGE};

const SAFETY: Duration = Duration::from_secs(10);

fn config_with_members() -> String {
    let mut text = String::from(
        "yone-profile: full-v2\nmode: rule\nmixed-port: 0\nbind-address: 127.0.0.1\nproxies:\n",
    );
    for index in 0..256 {
        text.push_str(&format!(
            "  - {{name: n{index}, type: http, server: 127.0.0.1, port: {}}}\n",
            20000 + index
        ));
    }
    text.push_str("proxy-groups:\n");
    for (group, count) in [("g24", 24usize), ("g96", 96), ("g256", 256)] {
        let members: Vec<String> = (0..count).map(|i| format!("n{i}")).collect();
        text.push_str(&format!(
            "  - {{name: {group}, type: select, proxies: [{}]}}\n",
            members.join(", ")
        ));
    }
    text.push_str(
        "  - {name: auto-unprobed, type: url-test, url: http://127.0.0.1:9/health, interval: 300, timeout: 5, tolerance: 0, lazy: true, proxies: [n0, n1]}\n",
    );
    text.push_str("rules:\n  - MATCH,g24\n");
    text
}

fn direct_config() -> String {
    "yone-profile: full-v2\nmode: rule\nmixed-port: 0\nbind-address: 127.0.0.1\nproxies:\n  - {name: old, type: http, server: 127.0.0.1, port: 18008}\nproxy-groups:\n  - {name: pick, type: select, proxies: [old]}\nrules:\n  - MATCH,DIRECT\n".to_owned()
}

#[test]
fn host_snapshot_pages_groups_and_members_with_consistent_selection_state() {
    let parsed = parse_config(&config_with_members()).expect("synthetic config");
    let engine = FullEngine::new(parsed);
    let snapshot = engine
        .host_snapshot(0, MAX_HOST_PAGE, 0, DEFAULT_HOST_PAGE)
        .expect("first snapshot");
    assert_eq!(snapshot.profile, "full-v2");
    assert_eq!(snapshot.state, "stopped");
    assert!(!snapshot.ready);
    assert_eq!(snapshot.generation, 1);
    assert_eq!(snapshot.selection_revision, 0);
    assert_eq!(snapshot.business_probe, "not_performed");
    assert_eq!(snapshot.groups.total, 4);
    assert_eq!(snapshot.groups.items.len(), 4);
    assert_eq!(snapshot.groups.next_offset, None);

    let auto = snapshot
        .groups
        .items
        .iter()
        .find(|group| group.name == "auto-unprobed")
        .expect("automatic group");
    assert!(!auto.available);
    assert_eq!(auto.decision, "no_available_node");
    assert_eq!(auto.reason, Some("NO_AVAILABLE_PROXY"));

    for (group_name, total) in [("g24", 24usize), ("g96", 96), ("g256", 256)] {
        let group = snapshot
            .groups
            .items
            .iter()
            .find(|group| group.name == group_name)
            .expect("select group");
        assert_eq!(group.members_total, total);
        assert_eq!(group.members_offset, 0);
        assert_eq!(group.members_limit, DEFAULT_HOST_PAGE);
        let expected_page = total.min(DEFAULT_HOST_PAGE);
        assert_eq!(group.members.len(), expected_page);
        assert_eq!(
            group.members_next_offset,
            (expected_page < total).then_some(expected_page)
        );
        assert_eq!(group.explicit_selection, None);
        assert_eq!(group.default_first_member.as_deref(), Some("n0"));
        assert_eq!(group.effective_member.as_deref(), Some("n0"));
        assert_eq!(group.decision, "default_first_member");
        assert!(group.available);
        let mut collected = group.members.clone();
        let mut cursor = group.members_next_cursor.clone();
        while let Some(token) = cursor {
            let page = engine
                .host_snapshot_page(0, MAX_HOST_PAGE, 0, MAX_HOST_PAGE, None, Some(&token))
                .expect("member page");
            let current = page
                .groups
                .items
                .iter()
                .find(|item| item.name == group_name)
                .unwrap();
            collected.extend(current.members.iter().cloned());
            cursor = current.members_next_cursor.clone();
        }
        let expected: Vec<String> = (0..total).map(|i| format!("n{i}")).collect();
        assert_eq!(collected, expected);
    }

    assert_eq!(
        engine.host_snapshot(0, 0, 0, 1).unwrap_err().code,
        "INVALID_PAGINATION"
    );
    assert_eq!(
        engine
            .host_snapshot(0, MAX_HOST_PAGE + 1, 0, 1)
            .unwrap_err()
            .code,
        "INVALID_PAGINATION"
    );
    assert_eq!(
        engine.host_snapshot(0, 1, 0, 0).unwrap_err().code,
        "INVALID_PAGINATION"
    );
    assert_eq!(
        engine
            .host_snapshot(0, 1, 0, MAX_HOST_PAGE + 1)
            .unwrap_err()
            .code,
        "INVALID_PAGINATION"
    );

    // Group-level pagination uses the same bounded page size.
    let first_groups = engine.host_snapshot(0, 2, 0, 24).expect("group page 1");
    assert_eq!(first_groups.groups.items.len(), 2);
    assert_eq!(first_groups.groups.next_offset, Some(2));
    let second_groups = engine
        .host_snapshot_page(
            0,
            2,
            0,
            24,
            first_groups.groups.next_cursor.as_deref(),
            None,
        )
        .expect("group page 2");
    assert_eq!(second_groups.groups.items.len(), 2);
    assert_eq!(second_groups.groups.next_offset, None);
    let mut names: Vec<String> = first_groups
        .groups
        .items
        .iter()
        .chain(second_groups.groups.items.iter())
        .map(|group| group.name.clone())
        .collect();
    names.sort();
    assert_eq!(names, vec!["auto-unprobed", "g24", "g256", "g96"]);

    // Same-generation selection changes advance only selection_revision.
    let receipt = engine
        .set_group_selection("g24", "n7")
        .expect("valid member");
    assert_eq!(receipt.generation, 1);
    let selected = engine
        .host_snapshot(0, MAX_HOST_PAGE, 0, 8)
        .expect("snapshot");
    assert_eq!(selected.generation, 1);
    assert_eq!(selected.selection_revision, 1);
    let group = selected
        .groups
        .items
        .iter()
        .find(|g| g.name == "g24")
        .unwrap();
    assert_eq!(group.explicit_selection.as_deref(), Some("n7"));
    assert_eq!(group.effective_member.as_deref(), Some("n7"));
    assert_eq!(group.decision, "explicit_selection");
    assert!(engine.set_group_selection("g24", "missing").is_err());
    assert_eq!(engine.selection_revision(), 1);
    assert_eq!(engine.config_generation(), 1);
}

#[test]
fn concurrent_readers_never_observe_a_torn_selection_snapshot() {
    let engine = FullEngine::new(parse_config(&config_with_members()).unwrap());
    let reader = engine.clone();
    let handle = std::thread::spawn(move || {
        for _ in 0..200 {
            let snapshot = reader.host_snapshot(0, MAX_HOST_PAGE, 0, 8).unwrap();
            assert_eq!(snapshot.generation, 1);
            let group = snapshot
                .groups
                .items
                .iter()
                .find(|g| g.name == "g24")
                .unwrap();
            match group.explicit_selection.as_deref() {
                Some(member) => {
                    assert_eq!(group.effective_member.as_deref(), Some(member));
                    assert_eq!(group.decision, "explicit_selection");
                }
                None => {
                    assert_eq!(group.effective_member.as_deref(), Some("n0"));
                    assert_eq!(group.decision, "default_first_member");
                }
            }
        }
    });
    for round in 1..=20u64 {
        let member = if round % 2 == 0 { "n7" } else { "n9" };
        engine.set_group_selection("g24", member).unwrap();
        let snapshot = engine.host_snapshot(0, MAX_HOST_PAGE, 0, 8).unwrap();
        assert_eq!(snapshot.selection_revision, round);
    }
    handle.join().unwrap();
    assert_eq!(engine.selection_revision(), 20);
}

#[tokio::test]
async fn two_instances_isolate_snapshots_selections_and_connection_ids() {
    let first = FullEngine::new(parse_config(&config_with_members()).unwrap());
    let second = FullEngine::new(parse_config(&config_with_members()).unwrap());
    first.set_group_selection("g24", "n7").unwrap();
    let a = first.host_snapshot(0, MAX_HOST_PAGE, 0, 8).unwrap();
    let b = second.host_snapshot(0, MAX_HOST_PAGE, 0, 8).unwrap();
    assert_eq!(a.selection_revision, 1);
    assert_eq!(b.selection_revision, 0);
    assert_eq!(
        b.groups
            .items
            .iter()
            .find(|g| g.name == "g24")
            .unwrap()
            .effective_member
            .as_deref(),
        Some("n0")
    );

    let e1 = FullEngine::new(parse_config(&direct_config()).unwrap());
    let e2 = FullEngine::new(parse_config(&direct_config()).unwrap());
    let s1 = e1.start().await.unwrap();
    let s2 = e2.start().await.unwrap();
    let addr1: std::net::SocketAddr = s1.mixed_address.unwrap().parse().unwrap();
    let addr2: std::net::SocketAddr = s2.mixed_address.unwrap().parse().unwrap();
    let _client1 = TcpStream::connect(addr1).await.unwrap();
    let client2 = TcpStream::connect(addr2).await.unwrap();
    let id1 = timeout(SAFETY, async {
        loop {
            let page = e1.connection_page(0, MAX_CONNECTION_PAGE).unwrap();
            if let Some(entry) = page.items.iter().find(|x| x.state == "active") {
                break entry.connection_id;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    let page2 = timeout(SAFETY, async {
        loop {
            let page = e2.connection_page(0, MAX_CONNECTION_PAGE).unwrap();
            if page.active > 0 {
                break page;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    let id2 = page2
        .items
        .iter()
        .find(|x| x.state == "active")
        .unwrap()
        .connection_id;
    assert_eq!(
        e2.close_connection(id2 + 1000).unwrap_err().code,
        "CONNECTION_NOT_FOUND"
    );
    e1.close_connection(id1).unwrap();
    timeout(SAFETY, async {
        loop {
            if e1.connection_page(0, MAX_CONNECTION_PAGE).unwrap().active == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    // Closing in the first instance must leave the second instance's own
    // connection active, even when their numeric IDs match.
    let page2_after = e2.connection_page(0, MAX_CONNECTION_PAGE).unwrap();
    assert_eq!(page2_after.active, 1);
    assert_eq!(
        page2_after
            .items
            .iter()
            .find(|x| x.state == "active")
            .unwrap()
            .connection_id,
        id2
    );
    drop(client2);
    e1.stop().await;
    e2.stop().await;
}

#[tokio::test]
async fn connection_close_is_stable_and_terminal_records_keep_business_accounting() {
    let engine = FullEngine::new(parse_config(&direct_config()).unwrap());
    let status = engine.start().await.unwrap();
    let addr: std::net::SocketAddr = status.mixed_address.unwrap().parse().unwrap();

    // Active handshake connection: cancel by stable ID.
    let mut idle = TcpStream::connect(addr).await.unwrap();
    let first = timeout(SAFETY, async {
        loop {
            let page = engine.connection_page(0, MAX_CONNECTION_PAGE).unwrap();
            if let Some(entry) = page.items.iter().find(|x| x.state == "active") {
                break entry.clone();
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(first.stage, "handshake");
    assert!(!first.cancel_requested);
    let closed = engine.close_connection(first.connection_id).unwrap();
    assert_eq!(closed.connection_id, first.connection_id);
    assert!(closed.cancel_requested);
    let mut buf = [0u8; 16];
    let outcome = timeout(SAFETY, idle.read(&mut buf))
        .await
        .expect("cancelled socket closes");
    assert!(
        matches!(outcome, Ok(0) | Err(_)),
        "cancelled socket outcome: {outcome:?}"
    );
    let terminal = timeout(SAFETY, async {
        loop {
            let page = engine.connection_page(0, MAX_CONNECTION_PAGE).unwrap();
            if let Some(entry) = page
                .items
                .iter()
                .find(|x| x.connection_id == first.connection_id && x.state != "active")
            {
                break entry.clone();
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(terminal.state, "cancelled");
    assert!(terminal.cancel_requested);
    assert_eq!(terminal.generation, 1);
    assert_eq!(
        engine
            .close_connection(first.connection_id)
            .unwrap_err()
            .code,
        "CONNECTION_NOT_ACTIVE"
    );

    // A new connection receives a distinct ID; closing the old ID cannot hit it.
    let fresh = TcpStream::connect(addr).await.unwrap();
    let second = timeout(SAFETY, async {
        loop {
            let page = engine.connection_page(0, MAX_CONNECTION_PAGE).unwrap();
            if let Some(entry) = page
                .items
                .iter()
                .find(|x| x.state == "active" && x.connection_id != first.connection_id)
            {
                break entry.clone();
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    assert!(second.connection_id > first.connection_id);
    assert_eq!(
        engine
            .close_connection(first.connection_id)
            .unwrap_err()
            .code,
        "CONNECTION_NOT_ACTIVE"
    );
    assert_eq!(
        engine
            .connection_page(0, MAX_CONNECTION_PAGE)
            .unwrap()
            .active,
        1
    );
    drop(fresh);
    engine.stop().await;

    // Completed direct plain HTTP request keeps terminal bytes/accounting.
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = origin.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (mut socket, _) = origin.accept().await.unwrap();
        let mut request = [0u8; 2048];
        let _ = socket.read(&mut request).await.unwrap();
        socket
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK")
            .await
            .unwrap();
        socket.shutdown().await.unwrap();
    });
    let engine2 = FullEngine::new(parse_config(&direct_config()).unwrap());
    let status2 = engine2.start().await.unwrap();
    let proxy_addr: std::net::SocketAddr = status2.mixed_address.unwrap().parse().unwrap();
    let request = format!(
        "GET http://{origin_addr}/ HTTP/1.1\r\nHost: {origin_addr}\r\nConnection: close\r\n\r\n"
    );
    let mut client = TcpStream::connect(proxy_addr).await.unwrap();
    client.write_all(request.as_bytes()).await.unwrap();
    let mut response = Vec::new();
    timeout(SAFETY, client.read_to_end(&mut response))
        .await
        .unwrap()
        .unwrap();
    assert!(String::from_utf8_lossy(&response).contains("OK"));
    server.await.unwrap();
    let completed = timeout(SAFETY, async {
        loop {
            let page = engine2.connection_page(0, MAX_CONNECTION_PAGE).unwrap();
            if let Some(entry) = page.items.iter().find(|x| x.state == "completed") {
                break entry.clone();
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(completed.state, "completed");
    assert!(completed.bytes_up > 0);
    assert!(completed.bytes_down >= 2);
    assert!(completed.handshake_bytes_up > 0);
    assert_eq!(completed.failure_code, None);
    engine2.stop().await;
}

fn risky_config() -> String {
    "yone-profile: full-v2
mode: rule
mixed-port: 0
bind-address: 127.0.0.1
proxies:
  - {name: 'https://demo:SYNTH_PW482@edge', type: http, server: 127.0.0.1, port: 18000}
  - {name: '[redacted-node-g1-0]', type: http, server: 127.0.0.1, port: 18001}
  - {name: '[redacted-node-g1-0]-2', type: http, server: 127.0.0.1, port: 18002}
  - {name: '[redacted-node-g1-0]-3', type: http, server: 127.0.0.1, port: 18003}
  - {name: 'https://tail:SYNTH_PW482@edge4', type: http, server: 127.0.0.1, port: 18004}
  - name: https%3A%2F%2Fdemo%3ASYNTH_PW482%40edge
    type: http
    server: 127.0.0.1
    port: 18005
  - {name: 'https://final:SYNTH_PW482@edge6', type: http, server: 127.0.0.1, port: 18006}
proxy-groups:
  - {name: safe, type: select, proxies: ['https://demo:SYNTH_PW482@edge', '[redacted-node-g1-0]', '[redacted-node-g1-0]-2', '[redacted-node-g1-0]-3', 'https://tail:SYNTH_PW482@edge4', 'https%3A%2F%2Fdemo%3ASYNTH_PW482%40edge', 'https://final:SYNTH_PW482@edge6']}
  - {name: 'https://auto:SYNTH_PW482@group', type: url-test, url: 'http://127.0.0.1:9/health', interval: 300, timeout: 5, tolerance: 0, lazy: true, proxies: ['https://demo:SYNTH_PW482@edge', '[redacted-node-g1-0]']}
  - {name: '[redacted-group-g1-0]', type: select, proxies: ['https://tail:SYNTH_PW482@edge4']}
  - {name: '[redacted-group-g1-0]-2', type: select, proxies: ['https://final:SYNTH_PW482@edge6']}
  - {name: 'https://pick:SYNTH_PW482@group', type: select, proxies: ['https://demo:SYNTH_PW482@edge', '[redacted-node-g1-0]']}
rules:
  - 'DOMAIN,risky.example,https://auto:SYNTH_PW482@group'
  - 'DOMAIN,collision.example,[redacted-group-g1-0]'
  - MATCH,safe
"
    .to_owned()
}

fn assert_no_raw_display(text: &str, context: &str) {
    for needle in [
        "SYNTH_PW482",
        "https://",
        "%25",
        "%3A",
        "%40",
        "127.0.0.1",
        "18000",
        "18001",
        "18002",
        "18003",
        "18004",
        "18005",
        "18006",
    ] {
        assert!(
            !text.contains(needle),
            "{context} leaked raw display fragment {needle}: {text}"
        );
    }
}

fn assert_no_raw_credentials(text: &str, context: &str) {
    for needle in ["SYNTH_PW482", "https://", "%25", "%3A", "%40"] {
        assert!(
            !text.contains(needle),
            "{context} leaked raw credential fragment {needle}: {text}"
        );
    }
}

fn single_node_config(node: &str, group: &str, port: u16) -> String {
    format!(
        "yone-profile: full-v2
mode: rule
mixed-port: 0
bind-address: 127.0.0.1
proxies:
  - {{name: '{node}', type: http, server: 127.0.0.1, port: {port}}}
proxy-groups:
  - {{name: '{group}', type: select, proxies: ['{node}']}}
rules:
  - MATCH,{group}
"
    )
}

async fn plain_proxy_get(proxy_addr: std::net::SocketAddr, origin_addr: std::net::SocketAddr) {
    let request = format!(
        "GET http://{origin_addr}/ HTTP/1.1\r\nHost: {origin_addr}\r\nConnection: close\r\n\r\n"
    );
    let mut client = TcpStream::connect(proxy_addr).await.unwrap();
    client.write_all(request.as_bytes()).await.unwrap();
    let mut response = Vec::new();
    timeout(SAFETY, client.read_to_end(&mut response))
        .await
        .unwrap()
        .unwrap();
    assert!(String::from_utf8_lossy(&response).contains("OK"));
}

#[tokio::test]
async fn safe_display_is_injective_redacted_and_explanation_uses_config_identity() {
    let raw_risky_node = "https://demo:SYNTH_PW482@edge";
    let raw_risky_group = "https://auto:SYNTH_PW482@group";
    let raw_select_group = "https://pick:SYNTH_PW482@group";
    let engine = FullEngine::new(parse_config(&risky_config()).unwrap());
    let snapshot = engine
        .host_snapshot(0, MAX_HOST_PAGE, 0, MAX_HOST_PAGE)
        .unwrap();
    let mut names: Vec<String> = snapshot
        .groups
        .items
        .iter()
        .map(|g| g.name.clone())
        .collect();
    names.sort();
    assert_eq!(
        names,
        vec![
            "[redacted group g1-1]".to_owned(),
            "[redacted group g1-4]".to_owned(),
            "[redacted-group-g1-0]".to_owned(),
            "[redacted-group-g1-0]-2".to_owned(),
            "safe".to_owned(),
        ]
    );
    let group = |name: &str| {
        snapshot
            .groups
            .items
            .iter()
            .find(|g| g.name == name)
            .unwrap_or_else(|| panic!("missing group {name}"))
    };
    assert_eq!(
        group("safe").members,
        vec![
            "[redacted node g1-0]",
            "[redacted-node-g1-0]",
            "[redacted-node-g1-0]-2",
            "[redacted-node-g1-0]-3",
            "[redacted node g1-4]",
            "[redacted node g1-5]",
            "[redacted node g1-6]",
        ]
    );
    assert_eq!(
        group("[redacted group g1-1]").members,
        vec!["[redacted node g1-0]", "[redacted-node-g1-0]"]
    );
    assert_eq!(
        group("[redacted-group-g1-0]-2").members,
        vec!["[redacted node g1-6]"]
    );
    assert_eq!(
        group("[redacted-group-g1-0]").members,
        vec!["[redacted node g1-4]"]
    );
    assert_eq!(
        group("[redacted group g1-4]").members,
        vec!["[redacted node g1-0]", "[redacted-node-g1-0]"]
    );
    let serialized = serde_json::to_string(&snapshot).unwrap();
    assert_no_raw_display(&serialized, "snapshot");

    // Manual selection accepts raw configuration identity, never display labels,
    // and all receipt display surfaces remain secret-free and collision-safe.
    assert_eq!(
        engine
            .set_group_selection(raw_risky_group, raw_risky_node)
            .unwrap_err()
            .code,
        "GROUP_KIND_UNSUPPORTED"
    );
    let err = engine
        .set_group_selection(raw_select_group, "[redacted node g1-0]")
        .unwrap_err();
    assert_eq!(err.code, "UNKNOWN_GROUP_MEMBER");
    assert!(!format!("{err:?}").contains("SYNTH_PW482"));
    let receipt = engine
        .set_group_selection(raw_select_group, raw_risky_node)
        .unwrap();
    assert_eq!(receipt.group, "[redacted group g1-4]");
    assert_eq!(receipt.previous, None);
    assert_eq!(receipt.selected, "[redacted node g1-0]");
    assert_eq!(receipt.generation, 1);
    let receipt_text = serde_json::to_string(&receipt).unwrap();
    assert_no_raw_display(&receipt_text, "selection receipt");
    assert!(!format!("{receipt:?}").contains("SYNTH_PW482"));
    let second = engine
        .set_group_selection(raw_select_group, "[redacted-node-g1-0]")
        .unwrap();
    assert_eq!(second.previous.as_deref(), Some("[redacted node g1-0]"));
    assert_eq!(second.selected, "[redacted-node-g1-0]");
    assert_eq!(engine.selection_revision(), 2);

    // Every distinct risky display label round-trips through explanation safely.
    for (raw, label) in [
        (raw_risky_node, "[redacted node g1-0]"),
        ("[redacted-node-g1-0]", "[redacted-node-g1-0]"),
        ("[redacted-node-g1-0]-2", "[redacted-node-g1-0]-2"),
        ("[redacted-node-g1-0]-3", "[redacted-node-g1-0]-3"),
        ("https://tail:SYNTH_PW482@edge4", "[redacted node g1-4]"),
        (
            "https%3A%2F%2Fdemo%3ASYNTH_PW482%40edge",
            "[redacted node g1-5]",
        ),
        ("https://final:SYNTH_PW482@edge6", "[redacted node g1-6]"),
    ] {
        engine.set_group_selection("safe", raw).unwrap();
        let explanation = engine.explain("safe.example", 443).unwrap();
        assert_eq!(explanation["group"], json!("safe"));
        assert_eq!(explanation["selection"], json!(label));
        assert_eq!(explanation["node"], json!(label));
        assert_eq!(explanation["plan"]["planned_node"], json!(label));
        assert_eq!(explanation["executable"], json!(true));
        assert_no_raw_display(
            &serde_json::to_string(&explanation).unwrap(),
            "select explanation",
        );
    }

    let auto_explanation = engine.explain("risky.example", 443).unwrap();
    assert_eq!(auto_explanation["group"], json!("[redacted group g1-1]"));
    assert_eq!(auto_explanation["target"], json!("[redacted group g1-1]"));
    assert_eq!(auto_explanation["group_kind"], json!("url-test"));
    assert_eq!(auto_explanation["selection"], Value::Null);
    assert_eq!(auto_explanation["executable"], json!(false));
    assert_eq!(auto_explanation["reason"], json!("NO_AVAILABLE_PROXY"));
    assert_eq!(auto_explanation["plan"]["kind"], json!("unavailable"));
    assert_no_raw_display(
        &serde_json::to_string(&auto_explanation).unwrap(),
        "automatic explanation",
    );

    engine
        .set_group_selection("[redacted-group-g1-0]", "https://tail:SYNTH_PW482@edge4")
        .unwrap();
    let collision_group_explanation = engine.explain("collision.example", 443).unwrap();
    assert_eq!(
        collision_group_explanation["group"],
        json!("[redacted-group-g1-0]")
    );
    assert_eq!(
        collision_group_explanation["selection"],
        json!("[redacted node g1-4]")
    );
    assert_eq!(
        collision_group_explanation["node"],
        json!("[redacted node g1-4]")
    );
    assert_no_raw_display(
        &serde_json::to_string(&collision_group_explanation).unwrap(),
        "collision group explanation",
    );

    // Runtime start status and snapshots never reveal raw credentials, and
    // reloading replaces the namespace rather than carrying forward ambiguity.
    let status = engine.start().await.unwrap();
    assert_no_raw_credentials(&format!("{status:?}"), "start status debug");
    assert_no_raw_credentials(
        &serde_json::to_string(&status).unwrap(),
        "start status json",
    );
    let live_snapshot = engine
        .host_snapshot(0, MAX_HOST_PAGE, 0, MAX_HOST_PAGE)
        .unwrap();
    assert_no_raw_credentials(
        &serde_json::to_string(&live_snapshot).unwrap(),
        "live snapshot",
    );
    let reload = engine.reload_config(&config_with_members()).unwrap();
    assert_eq!(reload.previous_generation, 1);
    assert_eq!(reload.generation, 2);
    assert!(engine.group_selections().is_empty());
    assert_eq!(
        engine
            .set_group_selection(raw_risky_group, raw_risky_node)
            .unwrap_err()
            .code,
        "GROUP_NOT_FOUND"
    );
    let clean_snapshot = engine
        .host_snapshot(0, MAX_HOST_PAGE, 0, MAX_HOST_PAGE)
        .unwrap();
    assert_eq!(clean_snapshot.groups.total, 4);
    let mut clean_names: Vec<String> = clean_snapshot
        .groups
        .items
        .iter()
        .map(|g| g.name.clone())
        .collect();
    clean_names.sort();
    assert_eq!(clean_names, vec!["auto-unprobed", "g24", "g256", "g96"]);
    let clean_explain = engine.explain("clean.example", 443).unwrap();
    assert_eq!(clean_explain["group"], json!("g24"));
    assert_no_raw_display(
        &serde_json::to_string(&clean_explain).unwrap(),
        "post-reload explanation",
    );
    engine.stop().await;
}

#[test]
fn group_cursor_resets_member_offset_and_rejects_conflicts() {
    let engine = FullEngine::new(parse_config(&config_with_members()).unwrap());
    let first_cursor = engine
        .host_snapshot_page(0, 1, 0, 2, None, None)
        .unwrap()
        .groups
        .next_cursor
        .expect("more groups");
    // A group cursor carries its member window, but never resumes members at a
    // prior group's offset. Offset zero may omit next_cursor when all fit.
    let cursor_page = engine
        .host_snapshot_page(0, 1, 0, 2, Some(&first_cursor), None)
        .unwrap();
    assert_eq!(cursor_page.groups.offset, 1);
    assert_eq!(cursor_page.groups.limit, 1);
    assert_eq!(cursor_page.groups.items.len(), 1);
    let first_group = &cursor_page.groups.items[0];
    assert_eq!(first_group.members_offset, 0);
    assert_eq!(first_group.members_limit, 2);
    assert_eq!(first_group.members.len(), 2);
    assert_eq!(first_group.members_next_offset, Some(2));

    let second_cursor = cursor_page.groups.next_cursor.clone().expect("next group");
    let more_groups = engine
        .host_snapshot_page(
            0,
            MAX_HOST_PAGE,
            0,
            MAX_HOST_PAGE,
            Some(&second_cursor),
            None,
        )
        .unwrap();
    assert_eq!(more_groups.groups.offset, 2);
    assert_eq!(more_groups.groups.items[0].members_offset, 0);
    assert_eq!(more_groups.groups.items[0].members_limit, 2);
    assert_eq!(more_groups.groups.items[0].members.len(), 2);

    // A member cursor resumes inside its exact group with the original windows.
    let member_cursor = first_group
        .members_next_cursor
        .clone()
        .expect("more members");
    let member_page = engine
        .host_snapshot_page(
            0,
            MAX_HOST_PAGE,
            0,
            MAX_HOST_PAGE,
            None,
            Some(&member_cursor),
        )
        .unwrap();
    assert_eq!(member_page.groups.offset, 1);
    assert_eq!(member_page.groups.limit, 1);
    assert_eq!(member_page.groups.items.len(), 1);
    assert_eq!(member_page.groups.items[0].members_offset, 2);
    assert_eq!(member_page.groups.items[0].members_limit, 2);
    assert_eq!(member_page.groups.items[0].members.len(), 2);
    assert_eq!(member_page.groups.items[0].members_next_offset, Some(4));

    // Both cursor kinds, conflicting raw offsets, malformed tokens, wrong kinds,
    // tampered payloads and oversized continuations are rejected explicitly.
    assert_eq!(
        engine
            .host_snapshot_page(0, 1, 0, 2, Some(&first_cursor), Some(&member_cursor))
            .unwrap_err()
            .code,
        "INVALID_CURSOR"
    );
    assert_eq!(
        engine
            .host_snapshot_page(0, 1, 0, 2, Some(&first_cursor), None)
            .unwrap()
            .groups
            .offset,
        1
    );
    assert_eq!(
        engine
            .host_snapshot_page(2, 1, 0, 2, Some(&first_cursor), None)
            .unwrap_err()
            .code,
        "INVALID_CURSOR"
    );
    assert_eq!(
        engine
            .host_snapshot_page(0, 1, 1, 2, Some(&first_cursor), None)
            .unwrap_err()
            .code,
        "INVALID_CURSOR"
    );
    assert_eq!(
        engine
            .host_snapshot_page(0, 1, 0, 2, Some("bogus"), None)
            .unwrap_err()
            .code,
        "INVALID_CURSOR"
    );
    assert_eq!(
        engine
            .host_snapshot_page(0, 1, 0, 2, None, Some(&first_cursor))
            .unwrap_err()
            .code,
        "INVALID_CURSOR"
    );
    let pinned = engine
        .host_snapshot_page(
            0,
            MAX_HOST_PAGE,
            0,
            MAX_HOST_PAGE,
            Some(&first_cursor),
            None,
        )
        .unwrap();
    assert_eq!(pinned.groups.offset, 1);
    assert_eq!(pinned.groups.limit, 1);
    assert_eq!(pinned.groups.items[0].members_limit, 2);
    assert_eq!(pinned.groups.items[0].members_offset, 0);
    // A non-hex suffix is malformed on every toolchain; appending hex can
    // overflow u64 on one build and silently retarget the view on another.
    let tampered = format!("{first_cursor}z");
    assert_eq!(
        engine
            .host_snapshot_page(0, 1, 0, 2, Some(&tampered), None)
            .unwrap_err()
            .code,
        "INVALID_CURSOR"
    );
    let _ = engine.set_group_selection("g256", "n0").unwrap();
    assert_eq!(
        engine
            .host_snapshot_page(0, 1, 0, 2, Some(&first_cursor), None)
            .unwrap_err()
            .code,
        "STALE_CURSOR"
    );
}

#[tokio::test]
async fn connection_cursor_pins_view_limit_and_detects_state_changes() {
    let engine = FullEngine::new(parse_config(&direct_config()).unwrap());
    let status = engine.start().await.unwrap();
    let addr: std::net::SocketAddr = status.mixed_address.unwrap().parse().unwrap();
    let mut clients = Vec::new();
    for _ in 0..3 {
        clients.push(TcpStream::connect(addr).await.unwrap());
    }
    timeout(SAFETY, async {
        loop {
            let page = engine.connection_page(0, MAX_CONNECTION_PAGE).unwrap();
            if page.active == 3
                && page.items.len() == 3
                && page.items.iter().all(|entry| entry.stage == "handshake")
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    let first = engine.connection_page_cursor(0, 2, None).unwrap();
    assert_eq!(first.total, 3);
    assert_eq!(first.active, 3);
    assert_eq!(first.items.len(), 2);
    assert_eq!(first.next_offset, Some(2));
    let next = first.next_cursor.clone().expect("continuation");
    // Continuation pins the original limit while requiring zero raw offset.
    let second = engine.connection_page_cursor(0, 1, Some(&next)).unwrap();
    assert_eq!(second.offset, 2);
    assert_eq!(second.limit, 2);
    assert_eq!(second.items.len(), 1);
    assert_eq!(second.next_offset, None);
    assert_eq!(second.next_cursor, None);
    let mut ids: Vec<u64> = first
        .items
        .iter()
        .chain(second.items.iter())
        .map(|entry| entry.connection_id)
        .collect();
    ids.sort_unstable();
    ids.dedup();
    assert_eq!(ids.len(), 3);

    assert_eq!(
        engine.connection_page_cursor(1, 2, None).unwrap_err().code,
        "INVALID_CURSOR"
    );
    assert_eq!(
        engine
            .connection_page_cursor(1, 2, Some(&next))
            .unwrap_err()
            .code,
        "INVALID_CURSOR"
    );
    assert_eq!(
        engine
            .connection_page_cursor(0, 2, Some("junk"))
            .unwrap_err()
            .code,
        "INVALID_CURSOR"
    );
    let wrong_kind = next.replacen("v1:c:", "v1:g:", 1);
    assert_ne!(wrong_kind, next);
    assert_eq!(
        engine
            .connection_page_cursor(0, 2, Some(&wrong_kind))
            .unwrap_err()
            .code,
        "INVALID_CURSOR"
    );
    let too_large = engine
        .connection_page_cursor(0, MAX_CONNECTION_PAGE, None)
        .unwrap();
    assert_eq!(too_large.items.len(), 3);

    // Selection state is part of the connection view: an unrelated engine
    // mutation invalidates continuation even when the paged rows are unchanged.
    let view_cursor = first.next_cursor.clone().unwrap();
    engine.set_group_selection("pick", "old").unwrap();
    assert_eq!(
        engine
            .connection_page_cursor(0, 2, Some(&view_cursor))
            .unwrap_err()
            .code,
        "STALE_CURSOR"
    );
    // Closing a connection changes both its cancel flag and view hash.
    let before_close = engine.connection_page_cursor(0, 2, None).unwrap();
    let close_cursor = before_close.next_cursor.clone().unwrap();
    let close_id = before_close.items[0].connection_id;
    engine.close_connection(close_id).unwrap();
    assert_eq!(
        engine
            .connection_page_cursor(0, 2, Some(&close_cursor))
            .unwrap_err()
            .code,
        "STALE_CURSOR"
    );
    timeout(SAFETY, async {
        loop {
            let page = engine
                .connection_page_cursor(0, MAX_CONNECTION_PAGE, None)
                .unwrap();
            if page.active == 2 {
                assert_eq!(page.total, 3);
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    // Reloading the configuration advances generation and invalidates cursors.
    let reload_cursor = engine
        .connection_page_cursor(0, 2, None)
        .unwrap()
        .next_cursor
        .expect("three records");
    let reload = engine.reload_config(&direct_config()).unwrap();
    assert_eq!(reload.generation, 2);
    assert_eq!(
        engine
            .connection_page_cursor(0, 2, Some(&reload_cursor))
            .unwrap_err()
            .code,
        "STALE_CURSOR"
    );
    let fresh = engine.connection_page_cursor(0, 2, None).unwrap();
    assert_eq!(fresh.total, 3);
    assert_eq!(fresh.active, 2);
    assert_eq!(fresh.items[0].generation, 1);
    drop(clients);
    engine.stop().await;
}

async fn read_http_head(socket: &mut TcpStream) -> Vec<u8> {
    // A single read may legally return only part of the request on a stream
    // socket. Consume the complete head before answering so the peer never
    // observes a reset caused by unread request bytes.
    let mut request = Vec::with_capacity(256);
    let mut chunk = [0u8; 512];
    while !request.windows(4).any(|window| window == b"\r\n\r\n") {
        let n = socket.read(&mut chunk).await.unwrap();
        assert!(n > 0, "peer closed before sending a complete HTTP head");
        request.extend_from_slice(&chunk[..n]);
        assert!(request.len() <= 4096, "fixture request head is bounded");
    }
    request
}

async fn serve_two_http_ok(listener: TcpListener) {
    for _ in 0..2 {
        let (mut socket, _) = listener.accept().await.unwrap();
        // The configured upstream is an HTTP proxy node, so the engine opens
        // a CONNECT tunnel before relaying the client's HTTP request. Answer
        // the proxy handshake without a body and keep the tunnel open; then
        // consume the tunneled request head and return a plain HTTP response.
        let connect = read_http_head(&mut socket).await;
        assert!(
            connect.starts_with(b"CONNECT "),
            "expected upstream CONNECT handshake"
        );
        socket
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await
            .unwrap();
        let _tunneled = read_http_head(&mut socket).await;
        socket
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK")
            .await
            .unwrap();
        socket.shutdown().await.unwrap();
    }
}

#[tokio::test]
async fn redaction_keeps_historical_and_colliding_normal_stats_separate() {
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = origin.local_addr().unwrap();
    let port = origin_addr.port();
    let server = tokio::spawn(serve_two_http_ok(origin));
    let raw_old_node = "%2568ttps://pw:SYNTH_PW482@encoded";
    let old_config = single_node_config(raw_old_node, "g", port);
    let new_config = single_node_config("[redacted-node-g2-unknown-0]", "g2", port);
    let engine = FullEngine::new(parse_config(&old_config).unwrap());
    let status = engine.start().await.unwrap();
    let proxy_addr: std::net::SocketAddr = status.mixed_address.unwrap().parse().unwrap();
    plain_proxy_get(proxy_addr, origin_addr).await;
    // Poll with a bounded deadline and retain the last observed stats so a
    // real accounting regression reports its actual counters instead of a
    // bare timeout.
    let deadline = tokio::time::Instant::now() + SAFETY;
    let mut stats1 = engine.stats();
    while !(stats1.legacy.accepted == 1 && stats1.legacy.proxied == 1 && stats1.legacy.active == 0)
    {
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for named DIRECT accounting: {stats1:?}"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
        stats1 = engine.stats();
    }
    assert!(stats1.is_conserved());
    assert_eq!(stats1.legacy.proxied, 1);
    assert_eq!(stats1.by_node.len(), 1);
    let old_entry = stats1
        .by_node
        .get("[redacted node g1-0]")
        .expect("historical label");
    assert_eq!(old_entry.sessions, 1);
    assert_eq!(old_entry.succeeded, 1);
    assert!(old_entry.bytes_up > 0);
    assert!(old_entry.bytes_down >= 2);
    assert_eq!(
        stats1.by_group.get("g").map(|entry| entry.sessions),
        Some(1)
    );

    let reload = engine.reload_config(&new_config).unwrap();
    assert_eq!(reload.previous_generation, 1);
    assert_eq!(reload.generation, 2);
    let stats_reloaded = engine.stats();
    assert!(stats_reloaded.is_conserved());
    assert_eq!(
        stats_reloaded
            .by_node
            .get("[redacted node g2-unknown-0]")
            .map(|entry| entry.sessions),
        Some(1),
        "historical redacted key must survive the reload with its own sessions"
    );
    assert!(!stats_reloaded
        .by_node
        .contains_key("[redacted-node-g2-unknown-0]"));

    // Send a second request through the new normal node whose raw name is now
    // display-identical to the generated base redaction label.
    let before_bytes = stats_reloaded.by_node["[redacted node g2-unknown-0]"].bytes_up;
    plain_proxy_get(proxy_addr, origin_addr).await;
    let stats2 = timeout(SAFETY, async {
        loop {
            let stats = engine.stats();
            if stats.legacy.accepted == 2 && stats.legacy.proxied == 2 && stats.legacy.active == 0 {
                break stats;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    assert!(stats2.is_conserved());
    assert_eq!(stats2.legacy.proxied, 2);
    assert_eq!(stats2.by_node.len(), 2);
    let historical = stats2
        .by_node
        .get("[redacted node g2-unknown-0]")
        .expect("old history");
    let normal = stats2
        .by_node
        .get("[redacted-node-g2-unknown-0]")
        .expect("new normal node");
    assert_eq!(historical.sessions, 1);
    assert_eq!(normal.sessions, 1);
    assert_eq!(normal.succeeded, 1);
    assert_eq!(historical.bytes_up, before_bytes);
    assert!(normal.bytes_up > 0);
    assert!(normal.bytes_down >= 2);
    let stats_text = serde_json::to_string(&stats2).unwrap();
    assert!(!stats_text.contains("SYNTH_PW482"));
    assert!(!stats_text.contains("%25"));
    assert!(!stats_text.contains("https://"));
    let status_text = serde_json::to_string(&engine.status()).unwrap();
    assert!(!status_text.contains("SYNTH_PW482"));
    assert!(!status_text.contains("%25"));
    assert!(!status_text.contains("https://"));
    assert!(!format!("{:?}", engine.status()).contains("SYNTH_PW482"));
    server.await.unwrap();
    engine.stop().await;
}

#[tokio::test]
async fn health_and_snapshot_redaction_never_overwrites_normal_colliding_keys() {
    let config = "yone-profile: full-v2
mode: rule
mixed-port: 0
bind-address: 127.0.0.1
proxies:
  - {name: 'https://demo:SYNTH_PW482@edge', type: http, server: 127.0.0.1, port: 18001}
  - {name: '[redacted-node-g1-0]', type: http, server: 127.0.0.1, port: 18002}
  - {name: tail, type: http, server: 127.0.0.1, port: 18003}
proxy-groups:
  - {name: 'https://auto:SYNTH_PW482@group', type: url-test, url: 'http://127.0.0.1:9/health', interval: 300, timeout: 5, tolerance: 0, lazy: true, proxies: ['https://demo:SYNTH_PW482@edge', '[redacted-node-g1-0]']}
  - {name: '[redacted-group-g1-0]', type: select, proxies: [tail]}
rules:
  - 'MATCH,[redacted-group-g1-0]'
";
    let engine = FullEngine::new(parse_config(config).unwrap());
    let snapshot = engine
        .host_snapshot(0, MAX_HOST_PAGE, 0, MAX_HOST_PAGE)
        .unwrap();
    let auto_group = snapshot
        .groups
        .items
        .iter()
        .find(|group| group.name == "[redacted group g1-0]")
        .expect("auto group uses its spaced display name");
    assert_eq!(
        auto_group.members,
        vec!["[redacted node g1-0]", "[redacted-node-g1-0]"]
    );
    let normal_group = snapshot
        .groups
        .items
        .iter()
        .find(|group| group.name == "[redacted-group-g1-0]")
        .expect("normal group keeps raw name");
    assert_eq!(normal_group.members, vec!["tail"]);

    let _status = engine.start().await.unwrap();
    let health = engine.health();
    let health_auto = health
        .groups
        .get("[redacted group g1-0]")
        .expect("auto health group key");
    assert_eq!(health.groups.len(), 1);
    assert_eq!(health_auto.nodes.len(), 2);
    assert!(health_auto.nodes.contains_key("[redacted node g1-0]"));
    assert!(health_auto.nodes.contains_key("[redacted-node-g1-0]"));
    let health_text = serde_json::to_string(&health).unwrap();
    assert_no_raw_display(&health_text, "health");
    assert!(!format!("{health:?}").contains("SYNTH_PW482"));

    let live_snapshot = engine
        .host_snapshot(0, MAX_HOST_PAGE, 0, MAX_HOST_PAGE)
        .unwrap();
    assert_no_raw_credentials(
        &serde_json::to_string(&live_snapshot).unwrap(),
        "status snapshot",
    );
    assert_no_raw_credentials(
        &serde_json::to_string(&engine.status()).unwrap(),
        "status json",
    );
    assert_no_raw_credentials(&format!("{:?}", engine.status()), "status debug");
    engine.stop().await;
}
