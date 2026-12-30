//! Public C ABI host-control tests: snapshot, pagination, selection revision,
//! connection observation/cancellation and instance isolation.

use serde_json::{json, Value};
use std::ffi::{CStr, CString};
use std::net::TcpStream;
use std::time::{Duration, Instant};
use yone_ffi::{yone_abi_version, yone_invoke_json, yone_string_free};

fn call(method: &str, params: Value) -> Value {
    let request = json!({"method": method, "params": params}).to_string();
    let encoded = CString::new(request).unwrap();
    let pointer = unsafe { yone_invoke_json(encoded.as_ptr()) };
    assert!(!pointer.is_null());
    let text = unsafe { CStr::from_ptr(pointer) }
        .to_str()
        .unwrap()
        .to_owned();
    unsafe { yone_string_free(pointer) };
    serde_json::from_str(&text).unwrap()
}
fn ok(reply: Value) -> Value {
    assert_eq!(reply["ok"], json!(true), "{reply}");
    reply["data"].clone()
}
fn err(reply: Value, expected: &str) -> Value {
    assert_eq!(reply["ok"], json!(false), "{reply}");
    assert_eq!(reply["error"]["code"], json!(expected), "{reply}");
    reply["error"].clone()
}
fn full_config(members: usize, rule: &str) -> String {
    let mut text = String::from(
        "yone-profile: full-v2\nmode: rule\nmixed-port: 0\nbind-address: 127.0.0.1\nproxies:\n",
    );
    for i in 0..members {
        text.push_str(&format!(
            "  - {{name: n{i}, type: http, server: 127.0.0.1, port: {}}}\n",
            21000 + i
        ));
    }
    let names: Vec<String> = (0..members).map(|i| format!("n{i}")).collect();
    text.push_str(&format!(
        "proxy-groups:\n  - {{name: g, type: select, proxies: [{}]}}\n",
        names.join(", ")
    ));
    text.push_str(&format!("rules:\n  - {rule}\n"));
    text
}

#[test]
fn runtime_snapshot_paging_selection_and_privacy_contract() {
    assert_eq!(yone_abi_version(), 1);
    let cfg = full_config(96, "MATCH,g");
    let created = ok(call("runtime.create", json!({"config": cfg})));
    let id = created["runtime"].as_u64().unwrap();
    let snapshot = ok(call("runtime.snapshot", json!({"runtime": id})));
    assert_eq!(snapshot["schema"], json!("yone.host-snapshot.v1"));
    assert_eq!(snapshot["snapshot_version"], json!(1));
    assert_eq!(snapshot["generation"], json!(1));
    assert_eq!(snapshot["selection_revision"], json!(0));
    assert_eq!(snapshot["state"], json!("stopped"));
    assert_eq!(snapshot["ready"], json!(false));
    assert_eq!(snapshot["config_enabled"], json!(true));
    assert_eq!(snapshot["business_probe"], json!("not_performed"));
    let group = &snapshot["groups"]["items"][0];
    assert_eq!(group["name"], json!("g"));
    assert_eq!(group["kind"], json!("select"));
    assert_eq!(group["members_total"], json!(96));
    assert_eq!(group["members"].as_array().unwrap().len(), 32);
    assert_eq!(group["members_next_offset"], json!(32));
    let mut collected: Vec<Value> = group["members"].as_array().unwrap().clone();
    let mut cursor = group["members_next_cursor"].clone();
    while !cursor.is_null() {
        let page = ok(call(
            "runtime.snapshot",
            json!({"runtime": id, "member_cursor": cursor}),
        ));
        let more = &page["groups"]["items"][0];
        collected.extend(more["members"].as_array().unwrap().iter().cloned());
        cursor = more["members_next_cursor"].clone();
    }
    assert_eq!(collected.len(), 96);
    assert_eq!(collected[32], json!("n32"));
    assert_eq!(collected[64], json!("n64"));
    assert_eq!(group["explicit_selection"], Value::Null);
    assert_eq!(group["default_first_member"], json!("n0"));
    assert_eq!(group["effective_member"], json!("n0"));
    assert_eq!(group["decision"], json!("default_first_member"));
    // No target, request, URL or credential-shaped field is exposed.
    let text = snapshot.to_string();
    assert!(!text.contains("username"));
    assert!(!text.contains("password"));
    assert!(!text.contains("127.0.0.1:21000"));

    let started = ok(call("runtime.start", json!({"runtime": id})));
    assert!(started["mixed_address"].is_string());
    let running = ok(call(
        "runtime.snapshot",
        json!({"runtime": id, "group_limit": 1, "member_limit": 64}),
    ));
    assert_eq!(running["ready"], json!(true));
    assert_eq!(running["state"], json!("running"));
    let group = &running["groups"]["items"][0];
    assert_eq!(group["members"].as_array().unwrap().len(), 64);
    assert_eq!(group["members"][0], json!("n0"));
    assert_eq!(group["members_next_offset"], json!(64));
    assert_eq!(running["stats"]["active"], json!(0));

    let selected = ok(call(
        "runtime.select_group",
        json!({"runtime": id, "group": "g", "member": "n40"}),
    ));
    assert_eq!(selected["generation"], json!(1));
    let after = ok(call("runtime.snapshot", json!({"runtime": id})));
    assert_eq!(after["generation"], json!(1));
    assert_eq!(after["selection_revision"], json!(1));
    assert_eq!(
        after["groups"]["items"][0]["explicit_selection"],
        json!("n40")
    );
    assert_eq!(
        after["groups"]["items"][0]["effective_member"],
        json!("n40")
    );
    assert_eq!(
        after["groups"]["items"][0]["decision"],
        json!("explicit_selection")
    );
    let _ = err(
        call(
            "runtime.select_group",
            json!({"runtime": id, "group": "g", "member": "missing"}),
        ),
        "UNKNOWN_GROUP_MEMBER",
    );
    assert_eq!(
        ok(call("runtime.snapshot", json!({"runtime": id})))["selection_revision"],
        json!(1)
    );

    let _ = err(
        call("runtime.snapshot", json!({"runtime": id, "group_limit": 0})),
        "INVALID_PAGINATION",
    );
    let _ = err(
        call(
            "runtime.snapshot",
            json!({"runtime": id, "group_limit": 65}),
        ),
        "INVALID_PAGINATION",
    );
    let _ = err(
        call(
            "runtime.snapshot",
            json!({"runtime": id, "member_limit": 0}),
        ),
        "INVALID_PAGINATION",
    );
    let _ = err(
        call(
            "runtime.snapshot",
            json!({"runtime": id, "member_limit": 65}),
        ),
        "INVALID_PAGINATION",
    );
    let _ = err(
        call("runtime.snapshot", json!({"runtime": id, "bogus": 1})),
        "INVALID_PARAMS",
    );
    let _ = err(
        call("runtime.connections", json!({"runtime": id, "limit": 0})),
        "INVALID_PAGINATION",
    );
    let _ = err(
        call("runtime.connections", json!({"runtime": id, "limit": 65})),
        "INVALID_PAGINATION",
    );

    // Repeated reads remain stable and never mutate selection or generation.
    for _ in 0..64 {
        let repeated = ok(call("runtime.snapshot", json!({"runtime": id})));
        assert_eq!(repeated["selection_revision"], json!(1));
        assert_eq!(repeated["generation"], json!(1));
    }
    ok(call("runtime.destroy", json!({"runtime": id})));

    // Legacy keeps the frozen profile and rejects only the additive methods.
    let legacy = ok(call(
        "runtime.create",
        json!({"config": "mixed-port: 0\nrules:\n  - MATCH,DIRECT\n"}),
    ));
    let legacy_id = legacy["runtime"].as_u64().unwrap();
    let _ = err(
        call("runtime.snapshot", json!({"runtime": legacy_id})),
        "UNSUPPORTED_PROFILE_FEATURE",
    );
    ok(call("runtime.destroy", json!({"runtime": legacy_id})));
}

#[test]
fn connection_paging_cancel_and_destroy_race_are_instance_scoped() {
    let cfg = full_config(4, "MATCH,DIRECT");
    let id = ok(call("runtime.create", json!({"config": cfg})))["runtime"]
        .as_u64()
        .unwrap();
    let id2 = ok(call(
        "runtime.create",
        json!({"config": full_config(4, "MATCH,DIRECT")}),
    ))["runtime"]
        .as_u64()
        .unwrap();
    let status = ok(call("runtime.start", json!({"runtime": id})));
    let addr: std::net::SocketAddr = status["mixed_address"].as_str().unwrap().parse().unwrap();
    ok(call("runtime.start", json!({"runtime": id2})));
    let first_client = TcpStream::connect(addr).unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    let page = loop {
        let page = ok(call("runtime.connections", json!({"runtime": id})));
        if page["active"] == json!(1) {
            break page;
        }
        assert!(Instant::now() < deadline, "connection not observed: {page}");
        std::thread::sleep(Duration::from_millis(5));
    };
    assert!(matches!(
        page["items"][0]["stage"].as_str(),
        Some("handshake") | Some("admitted")
    ));
    assert_eq!(page["items"][0]["state"], json!("active"));
    assert_eq!(page["items"][0]["generation"], json!(1));
    let connection_id = page["items"][0]["connection_id"].as_u64().unwrap();
    assert!(page.to_string().find("127.0.0.1").is_none());
    // Second instance owns no such connection and stays untouched.
    let _ = err(
        call(
            "runtime.close_connection",
            json!({"runtime": id2, "connection_id": connection_id}),
        ),
        "CONNECTION_NOT_FOUND",
    );
    ok(call("runtime.destroy", json!({"runtime": id2})));

    let closed = ok(call(
        "runtime.close_connection",
        json!({"runtime": id, "connection_id": connection_id}),
    ));
    assert_eq!(closed["connection_id"], json!(connection_id));
    assert_eq!(closed["cancel_requested"], json!(true));
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let page = ok(call("runtime.connections", json!({"runtime": id})));
        if let Some(entry) = page["items"].as_array().unwrap().iter().find(|entry| {
            entry["connection_id"] == json!(connection_id) && entry["state"] != json!("active")
        }) {
            assert_eq!(entry["state"], json!("cancelled"));
            assert_eq!(entry["cancel_requested"], json!(true));
            break;
        }
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(5));
    }
    drop(first_client);
    let _ = err(
        call(
            "runtime.close_connection",
            json!({"runtime": id, "connection_id": connection_id}),
        ),
        "CONNECTION_NOT_ACTIVE",
    );

    // A close racing destroy is resolved by the per-handle lifecycle gate;
    // the active idle connection is reclaimed and handle calls then reject.
    let _second_client = TcpStream::connect(addr).unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if ok(call("runtime.connections", json!({"runtime": id})))["active"] == json!(1) {
            break;
        }
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(5));
    }
    ok(call("runtime.destroy", json!({"runtime": id})));
    let _ = err(
        call("runtime.connections", json!({"runtime": id})),
        "RUNTIME_NOT_FOUND",
    );
}

fn risky_ffi_config() -> String {
    "yone-profile: full-v2
mode: rule
mixed-port: 0
bind-address: 127.0.0.1
proxies:
  - {name: 'https://demo:SYNTH_PW482@edge', type: http, server: 127.0.0.1, port: 18010}
  - {name: '[redacted-node-g1-0]', type: http, server: 127.0.0.1, port: 18011}
  - {name: 'https://tail:SYNTH_PW482@edge2', type: http, server: 127.0.0.1, port: 18012}
proxy-groups:
  - {name: safe, type: select, proxies: ['https://demo:SYNTH_PW482@edge', '[redacted-node-g1-0]', 'https://tail:SYNTH_PW482@edge2']}
  - {name: 'https://auto:SYNTH_PW482@group', type: url-test, url: 'http://127.0.0.1:9/health', interval: 300, timeout: 5, tolerance: 0, lazy: true, proxies: ['https://demo:SYNTH_PW482@edge', '[redacted-node-g1-0]']}
  - {name: '[redacted-group-g1-0]', type: select, proxies: ['https://tail:SYNTH_PW482@edge2']}
rules:
  - 'DOMAIN,risky.example,https://auto:SYNTH_PW482@group'
  - MATCH,safe
"
    .to_owned()
}

#[test]
fn host_control_redacts_display_and_binds_absolute_continuations() {
    let created = ok(call(
        "runtime.create",
        json!({"config": risky_ffi_config()}),
    ));
    let created_text = created.to_string();
    for fragment in ["SYNTH_PW482", "https://", "%3A"] {
        assert!(
            !created_text.contains(fragment),
            "runtime.create leaked {fragment}: {created}"
        );
    }
    // This legacy output keeps its frozen field names and types; only display
    // values are replaced, using the same generation namespace as snapshots.
    assert_eq!(created["summary"]["rule_count"], json!(2));
    assert_eq!(created["summary"]["rules"], json!([]));
    assert_eq!(
        created["summary"]["declared_outbounds"],
        json!([
            {"name": "[redacted node g1-0]", "kind": "http", "group": false},
            {"name": "[redacted-node-g1-0]", "kind": "http", "group": false},
            {"name": "[redacted node g1-2]", "kind": "http", "group": false},
            {"name": "safe", "kind": "select", "group": true},
            {"name": "[redacted group g1-1]", "kind": "url-test", "group": true},
            {"name": "[redacted-group-g1-0]", "kind": "select", "group": true}
        ])
    );
    let id = created["runtime"].as_u64().unwrap();
    let full = ok(call(
        "runtime.snapshot",
        json!({"runtime": id, "group_limit": 64, "member_limit": 64}),
    ));
    let full_text = full.to_string();
    for fragment in ["SYNTH_PW482", "https://", "%3A", "18010", "18011", "18012"] {
        assert!(
            !full_text.contains(fragment),
            "FFI snapshot leaked {fragment}: {full_text}"
        );
    }
    let groups = full["groups"]["items"].as_array().unwrap();
    assert_eq!(groups.len(), 3);
    assert_eq!(groups[0]["name"], json!("safe"));
    assert_eq!(
        groups[0]["members"],
        json!([
            "[redacted node g1-0]",
            "[redacted-node-g1-0]",
            "[redacted node g1-2]"
        ])
    );
    assert_eq!(groups[1]["name"], json!("[redacted group g1-1]"));
    assert_eq!(groups[1]["kind"], json!("url-test"));
    assert_eq!(
        groups[1]["members"],
        json!(["[redacted node g1-0]", "[redacted-node-g1-0]"])
    );
    assert_eq!(groups[2]["name"], json!("[redacted-group-g1-0]"));
    assert_eq!(groups[2]["members"], json!(["[redacted node g1-2]"]));

    let safe_explanation = ok(call(
        "runtime.explain",
        json!({"runtime": id, "host": "safe.example", "port": 443}),
    ));
    assert_eq!(safe_explanation["group"], json!("safe"));
    assert_eq!(safe_explanation["selection"], json!("[redacted node g1-0]"));
    assert_eq!(safe_explanation["node"], json!("[redacted node g1-0]"));
    assert_eq!(safe_explanation["executable"], json!(true));
    for fragment in ["SYNTH_PW482", "https://", "%3A", "18010", "18011", "18012"] {
        assert!(!safe_explanation.to_string().contains(fragment));
    }
    // Display labels are output-only; selection accepts only raw config identity.
    let rejected = err(
        call(
            "runtime.select_group",
            json!({"runtime": id, "group": "safe", "member": "[redacted node g1-0]"}),
        ),
        "UNKNOWN_GROUP_MEMBER",
    );
    assert!(!rejected.to_string().contains("SYNTH_PW482"));
    let receipt = ok(call(
        "runtime.select_group",
        json!({"runtime": id, "group": "safe", "member": "https://demo:SYNTH_PW482@edge"}),
    ));
    assert_eq!(receipt["group"], json!("safe"));
    assert_eq!(receipt["selected"], json!("[redacted node g1-0]"));
    assert_eq!(receipt["previous"], Value::Null);
    assert!(!receipt.to_string().contains("SYNTH_PW482"));
    let groups = ok(call("runtime.groups", json!({"runtime": id})));
    assert_eq!(groups["generation"], json!(1));
    assert_eq!(
        groups["selections"],
        json!({"safe": "[redacted node g1-0]"})
    );
    assert!(!groups.to_string().contains("SYNTH_PW482"));
    let status = ok(call("runtime.status", json!({"runtime": id})));
    assert_eq!(status["state"], json!("stopped"));
    assert_eq!(status["generation"], json!(1));
    assert!(!status.to_string().contains("SYNTH_PW482"));
    let health = ok(call("runtime.health", json!({"runtime": id})));
    assert_eq!(health["generation"], json!(1));
    assert!(health["groups"].as_object().unwrap().is_empty());
    assert!(!health.to_string().contains("SYNTH_PW482"));
    let auto_explanation = ok(call(
        "runtime.explain",
        json!({"runtime": id, "host": "risky.example", "port": 443}),
    ));
    assert_eq!(auto_explanation["group"], json!("[redacted group g1-1]"));
    assert_eq!(auto_explanation["group_kind"], json!("url-test"));
    assert_eq!(auto_explanation["plan"]["kind"], json!("unavailable"));
    assert_eq!(auto_explanation["plan"]["group"], Value::Null);
    assert_eq!(auto_explanation["plan"]["dial_upstream"], json!(false));
    assert_eq!(auto_explanation["selection"], Value::Null);
    assert_eq!(auto_explanation["plan"]["nodes"], Value::Null);
    for fragment in ["SYNTH_PW482", "https://", "%3A"] {
        assert!(!auto_explanation.to_string().contains(fragment));
    }

    // Cursor continuations pin original windows and require zero raw offsets.
    let first = ok(call(
        "runtime.snapshot",
        json!({"runtime": id, "group_limit": 1, "member_limit": 1}),
    ));
    assert_eq!(first["groups"]["offset"], json!(0));
    assert_eq!(first["groups"]["limit"], json!(1));
    assert_eq!(first["groups"]["total"], json!(3));
    assert_eq!(first["groups"]["items"].as_array().unwrap().len(), 1);
    assert_eq!(first["groups"]["items"][0]["name"], json!("safe"));
    assert_eq!(first["groups"]["items"][0]["members_offset"], json!(0));
    assert_eq!(first["groups"]["items"][0]["members_limit"], json!(1));
    assert_eq!(
        first["groups"]["items"][0]["members"],
        json!(["[redacted node g1-0]"])
    );
    assert_eq!(first["groups"]["items"][0]["members_next_offset"], json!(1));
    let group_cursor = first["groups"]["next_cursor"].as_str().unwrap().to_owned();
    let member_cursor = first["groups"]["items"][0]["members_next_cursor"]
        .as_str()
        .unwrap()
        .to_owned();
    let _ = err(
        call(
            "runtime.snapshot",
            json!({"runtime": id, "group_offset": 1, "group_cursor": group_cursor}),
        ),
        "INVALID_CURSOR",
    );
    let second = ok(call(
        "runtime.snapshot",
        json!({"runtime": id, "group_limit": 64, "member_limit": 64, "group_cursor": group_cursor}),
    ));
    assert_eq!(second["groups"]["offset"], json!(1));
    assert_eq!(second["groups"]["limit"], json!(1));
    assert_eq!(second["groups"]["items"].as_array().unwrap().len(), 1);
    assert_eq!(
        second["groups"]["items"][0]["name"],
        json!("[redacted group g1-1]")
    );
    assert_eq!(second["groups"]["items"][0]["members_offset"], json!(0));
    assert_eq!(second["groups"]["items"][0]["members_limit"], json!(1));
    assert_eq!(
        second["groups"]["items"][0]["members"],
        json!(["[redacted node g1-0]"])
    );
    let member_page = ok(call(
        "runtime.snapshot",
        json!({"runtime": id, "member_limit": 64, "member_cursor": member_cursor}),
    ));
    assert_eq!(member_page["groups"]["offset"], json!(0));
    assert_eq!(member_page["groups"]["limit"], json!(1));
    assert_eq!(member_page["groups"]["items"][0]["name"], json!("safe"));
    assert_eq!(
        member_page["groups"]["items"][0]["members_offset"],
        json!(1)
    );
    assert_eq!(member_page["groups"]["items"][0]["members_limit"], json!(1));
    assert_eq!(
        member_page["groups"]["items"][0]["members"],
        json!(["[redacted-node-g1-0]"])
    );
    let _ = err(
        call(
            "runtime.snapshot",
            json!({"runtime": id, "group_cursor": group_cursor, "member_cursor": member_cursor}),
        ),
        "INVALID_CURSOR",
    );
    let _ = err(
        call(
            "runtime.snapshot",
            json!({"runtime": id, "group_cursor": "bogus"}),
        ),
        "INVALID_CURSOR",
    );
    let selected_again = ok(call(
        "runtime.select_group",
        json!({"runtime": id, "group": "safe", "member": "[redacted-node-g1-0]"}),
    ));
    assert_eq!(selected_again["selected"], json!("[redacted-node-g1-0]"));
    assert_eq!(selected_again["previous"], json!("[redacted node g1-0]"));
    let _ = err(
        call(
            "runtime.snapshot",
            json!({"runtime": id, "group_cursor": group_cursor}),
        ),
        "STALE_CURSOR",
    );

    // Connection continuations share the pinned/whole-view contract over FFI.
    let started = ok(call("runtime.start", json!({"runtime": id})));
    let addr: std::net::SocketAddr = started["mixed_address"].as_str().unwrap().parse().unwrap();
    let mut clients = Vec::new();
    for _ in 0..3 {
        clients.push(TcpStream::connect(addr).unwrap());
    }
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let page = ok(call("runtime.connections", json!({"runtime": id})));
        if page["active"] == json!(3)
            && page["items"].as_array().unwrap().len() == 3
            && page["items"]
                .as_array()
                .unwrap()
                .iter()
                .all(|entry| entry["stage"] == json!("handshake"))
        {
            break;
        }
        assert!(Instant::now() < deadline, "connections not ready: {page}");
        std::thread::sleep(Duration::from_millis(5));
    }
    let conn_first = ok(call(
        "runtime.connections",
        json!({"runtime": id, "limit": 2}),
    ));
    assert_eq!(conn_first["total"], json!(3));
    assert_eq!(conn_first["active"], json!(3));
    assert_eq!(conn_first["offset"], json!(0));
    assert_eq!(conn_first["limit"], json!(2));
    assert_eq!(conn_first["items"].as_array().unwrap().len(), 2);
    assert_eq!(conn_first["next_offset"], json!(2));
    let conn_cursor = conn_first["next_cursor"].as_str().unwrap().to_owned();
    let conn_second = ok(call(
        "runtime.connections",
        json!({"runtime": id, "limit": 1, "cursor": conn_cursor}),
    ));
    assert_eq!(conn_second["offset"], json!(2));
    assert_eq!(conn_second["limit"], json!(2));
    assert_eq!(conn_second["items"].as_array().unwrap().len(), 1);
    assert_eq!(conn_second["next_offset"], Value::Null);
    assert_eq!(conn_second["next_cursor"], Value::Null);
    let _ = err(
        call(
            "runtime.connections",
            json!({"runtime": id, "offset": 1, "cursor": conn_cursor}),
        ),
        "INVALID_CURSOR",
    );
    let _ = err(
        call(
            "runtime.connections",
            json!({"runtime": id, "cursor": "bogus"}),
        ),
        "INVALID_CURSOR",
    );
    let first_connection = conn_first["items"][0]["connection_id"].as_u64().unwrap();
    let closed = ok(call(
        "runtime.close_connection",
        json!({"runtime": id, "connection_id": first_connection}),
    ));
    assert_eq!(closed["cancel_requested"], json!(true));
    let _ = err(
        call(
            "runtime.connections",
            json!({"runtime": id, "cursor": conn_cursor}),
        ),
        "STALE_CURSOR",
    );
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let page = ok(call("runtime.connections", json!({"runtime": id})));
        if page["items"].as_array().unwrap().iter().any(|entry| {
            entry["connection_id"] == json!(first_connection)
                && entry["state"] == json!("cancelled")
        }) {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "connection not cancelled: {page}"
        );
        std::thread::sleep(Duration::from_millis(5));
    }

    // Reload replaces generation and namespace and invalidates older cursors.
    let reload = ok(call(
        "runtime.reload",
        json!({"runtime": id, "config": full_config(2, "MATCH,g")}),
    ));
    assert_eq!(reload["previous_generation"], json!(1));
    assert_eq!(reload["generation"], json!(2));
    let _ = err(
        call(
            "runtime.snapshot",
            json!({"runtime": id, "group_cursor": group_cursor}),
        ),
        "STALE_CURSOR",
    );
    let _ = err(
        call(
            "runtime.connections",
            json!({"runtime": id, "cursor": conn_cursor}),
        ),
        "STALE_CURSOR",
    );
    let clean = ok(call("runtime.snapshot", json!({"runtime": id})));
    assert_eq!(clean["generation"], json!(2));
    assert_eq!(clean["groups"]["items"][0]["name"], json!("g"));
    assert_eq!(clean["groups"]["items"][0]["members"], json!(["n0", "n1"]));
    assert!(!clean.to_string().contains("[redacted-"));
    drop(clients);
    ok(call("runtime.destroy", json!({"runtime": id})));
}

#[test]
fn legacy_create_summary_redacts_named_displays_but_keeps_builtins_and_shape() {
    let config = "mixed-port: 0
log-level: info
proxies:
  - {name: 'https://legacy:SYNTH_PW482@edge', type: http, server: 127.0.0.1, port: 18020}
  - {name: plain, type: http, server: 127.0.0.1, port: 18021}
proxy-groups:
  - {name: 'https://pool:SYNTH_PW482@group', type: select, proxies: ['https://legacy:SYNTH_PW482@edge', plain]}
rules:
  - 'DOMAIN,legacy.example,https://pool:SYNTH_PW482@group'
  - DOMAIN,plain.example,plain
  - MATCH,DIRECT
";
    let created = ok(call("runtime.create", json!({"config": config})));
    let text = created.to_string();
    for fragment in ["SYNTH_PW482", "https://", "%3A"] {
        assert!(
            !text.contains(fragment),
            "legacy create leaked {fragment}: {created}"
        );
    }
    let summary = &created["summary"];
    for key in [
        "mode",
        "mixed_port",
        "bind_address",
        "log_level",
        "rule_count",
        "rules",
        "declared_outbounds",
        "ignored_sections",
        "warnings",
    ] {
        assert!(
            summary.get(key).is_some(),
            "legacy summary key {key} missing: {summary}"
        );
    }
    assert_eq!(summary["rule_count"], json!(3));
    assert_eq!(
        summary["declared_outbounds"],
        json!([
            {"name": "[redacted node g1-0]", "kind": "http", "group": false},
            {"name": "plain", "kind": "http", "group": false},
            {"name": "[redacted group g1-0]", "kind": "select", "group": true}
        ])
    );
    let rules = summary["rules"].as_array().unwrap();
    assert_eq!(rules.len(), 3);
    assert_eq!(rules[0]["target"], json!("[redacted group g1-0]"));
    assert_eq!(rules[1]["target"], json!("plain"));
    assert_eq!(rules[2]["target"], json!("DIRECT"));
    let id = created["runtime"].as_u64().unwrap();
    let explained = ok(call(
        "runtime.explain",
        json!({"runtime": id, "host": "legacy.example", "port": 443}),
    ));
    assert_eq!(explained["target"], json!("[redacted group g1-0]"));
    assert!(!explained.to_string().contains("SYNTH_PW482"));
    ok(call("runtime.destroy", json!({"runtime": id})));
}
