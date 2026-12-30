//! Cross-generation display-label identity for host selection (card 04, H1, R4).
//!
//! Generated display labels contain internal ASCII spaces, while the strict
//! configuration name grammar rejects such raw names. A label minted for one
//! node or group therefore cannot be declared as another ordinary identity in
//! a later generation or another instance. Legacy label-shaped names without
//! spaces remain legal raw names and stay selectable. Rejections never change
//! a selection or its revision. Two real loopback peers prove routing.
//!
//! Every experiment is offline and confined to ephemeral 127.0.0.1 peers.
//! Synthetic credential markers are never asserted into logs.

use serde_json::{json, Value};
use std::ffi::{CStr, CString};
use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread;
use std::time::Duration;
use yone_ffi::{yone_invoke_json, yone_string_free};

static FFI_SERIAL: Mutex<()> = Mutex::new(());

fn serial() -> MutexGuard<'static, ()> {
    FFI_SERIAL
        .lock()
        .unwrap_or_else(|poison| poison.into_inner())
}

fn call(method: &str, params: Value) -> Value {
    let request = CString::new(json!({"method": method, "params": params}).to_string())
        .expect("request must not contain NUL");
    unsafe {
        let pointer = yone_invoke_json(request.as_ptr());
        assert!(!pointer.is_null(), "C ABI v1 must return a non-null reply");
        let reply =
            serde_json::from_slice(CStr::from_ptr(pointer).to_bytes()).expect("reply must be JSON");
        yone_string_free(pointer);
        reply
    }
}

fn ok(reply: Value) -> Value {
    assert_eq!(reply["ok"], json!(true), "unexpected error: {reply}");
    reply["data"].clone()
}

fn error_code(reply: &Value) -> String {
    assert_eq!(reply["ok"], json!(false), "expected a rejection: {reply}");
    reply["error"]["code"]
        .as_str()
        .expect("error code must be a string")
        .to_owned()
}

struct HeadReader {
    stream: TcpStream,
    buffer: Vec<u8>,
}

impl HeadReader {
    fn new(stream: TcpStream) -> Self {
        Self {
            stream,
            buffer: Vec::new(),
        }
    }

    fn read_head(&mut self) -> Vec<u8> {
        let mut scratch = [0u8; 1024];
        loop {
            if let Some(index) = self
                .buffer
                .windows(4)
                .position(|window| window == b"\r\n\r\n")
            {
                let head = self.buffer[..index + 4].to_vec();
                self.buffer.drain(..index + 4);
                return head;
            }
            assert!(
                self.buffer.len() <= 65_536,
                "HTTP header exceeded fixture bound"
            );
            let read = self
                .stream
                .read(&mut scratch)
                .expect("peer reads header bytes");
            assert!(read != 0, "peer closed before the HTTP header terminator");
            self.buffer.extend_from_slice(&scratch[..read]);
        }
    }
}

struct Peer {
    port: u16,
    served: Arc<AtomicUsize>,
}

fn spawn_peer(marker: &'static str) -> Peer {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback peer");
    let port = listener.local_addr().expect("peer address").port();
    let served = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&served);
    thread::spawn(move || {
        while let Ok((mut stream, _)) = listener.accept() {
            stream
                .set_read_timeout(Some(Duration::from_secs(8)))
                .unwrap();
            stream
                .set_write_timeout(Some(Duration::from_secs(8)))
                .unwrap();
            let mut reader = HeadReader::new(stream.try_clone().expect("peer clones stream"));
            let connect = reader.read_head();
            let connect_text = String::from_utf8_lossy(&connect).to_string();
            assert!(
                connect_text.starts_with("CONNECT "),
                "peer expects HTTP CONNECT"
            );
            stream
                .write_all(
                    b"HTTP/1.1 200 Connection Established\r\nProxy-Agent: yone-h1-loopback\r\n\r\n",
                )
                .expect("peer writes CONNECT success");
            stream.flush().expect("peer flushes CONNECT success");
            let _forwarded = reader.read_head();
            counter.fetch_add(1, Ordering::SeqCst);
            let body = format!("peer-marker: {marker}\n");
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            stream
                .write_all(response.as_bytes())
                .expect("peer writes response");
            stream.flush().expect("peer flushes response");
            let _ = stream.shutdown(Shutdown::Both);
        }
    });
    Peer { port, served }
}

impl Peer {
    fn served(&self) -> usize {
        self.served.load(Ordering::SeqCst)
    }
}

const DEST: &str = "h1-dest.yone.invalid";
const RISKY: &str = "https://demo:SYNTH_PW482@edge";

fn node(name: &str, port: u16) -> String {
    format!("  - {{name: '{name}', type: http, server: 127.0.0.1, port: {port}}}")
}

fn select_group(name: &str, members: &[&str]) -> String {
    let quoted: Vec<String> = members.iter().map(|member| format!("'{member}'")).collect();
    format!(
        "  - {{name: '{name}', type: select, proxies: [{}]}}",
        quoted.join(", ")
    )
}

fn config(nodes: &[String], groups: &[String], rule_target: &str) -> String {
    format!(
        "yone-profile: full-v2\nmode: rule\nmixed-port: 0\nbind-address: 127.0.0.1\nproxies:\n{}\nproxy-groups:\n{}\nrules:\n  - 'MATCH,{rule_target}'\n",
        nodes.join("\n"),
        groups.join("\n")
    )
}

fn create(config: &str) -> u64 {
    ok(call("runtime.create", json!({"config": config})))["runtime"]
        .as_u64()
        .expect("runtime handle")
}

fn start(id: u64) -> String {
    ok(call("runtime.start", json!({"runtime": id})));
    ok(call("runtime.status", json!({"runtime": id})))["mixed_address"]
        .as_str()
        .expect("running runtime exposes its mixed address")
        .to_owned()
}

fn snapshot(id: u64) -> Value {
    ok(call("runtime.snapshot", json!({"runtime": id})))
}

fn members(id: u64) -> Vec<String> {
    snapshot(id)["groups"]["items"]
        .as_array()
        .expect("group items")
        .iter()
        .flat_map(|group| {
            group["members"]
                .as_array()
                .cloned()
                .unwrap_or_default()
                .into_iter()
        })
        .filter_map(|member| member.as_str().map(str::to_owned))
        .collect()
}

fn group_names(id: u64) -> Vec<String> {
    snapshot(id)["groups"]["items"]
        .as_array()
        .expect("group items")
        .iter()
        .filter_map(|group| group["name"].as_str().map(str::to_owned))
        .collect()
}

fn selections(id: u64) -> Value {
    ok(call("runtime.groups", json!({"runtime": id})))["selections"].clone()
}

fn revision(id: u64) -> u64 {
    snapshot(id)["selection_revision"]
        .as_u64()
        .expect("selection revision")
}

fn generation(id: u64) -> u64 {
    snapshot(id)["generation"].as_u64().expect("generation")
}

fn fetch(mixed_address: &str) -> String {
    let mut client = TcpStream::connect(mixed_address).expect("connect mixed loopback listener");
    client
        .set_read_timeout(Some(Duration::from_secs(8)))
        .unwrap();
    client
        .set_write_timeout(Some(Duration::from_secs(8)))
        .unwrap();
    let request =
        format!("GET http://{DEST}/h1 HTTP/1.1\r\nHost: {DEST}\r\nConnection: close\r\n\r\n");
    client
        .write_all(request.as_bytes())
        .expect("client writes request");
    client.flush().expect("client flushes request");
    let mut reply = Vec::new();
    client
        .read_to_end(&mut reply)
        .expect("client reads the response");
    String::from_utf8_lossy(&reply).to_string()
}

fn destroy(id: u64) {
    ok(call("runtime.destroy", json!({"runtime": id})));
}

fn assert_rejected_without_state_change(
    id: u64,
    method: &str,
    params: Value,
    expected: &str,
) -> Value {
    let before_revision = revision(id);
    let before_selections = selections(id);
    let before_generation = generation(id);
    let reply = call(method, params);
    assert_eq!(
        error_code(&reply),
        expected,
        "unexpected rejection: {reply}"
    );
    assert_eq!(
        revision(id),
        before_revision,
        "rejection must not bump revision"
    );
    assert_eq!(
        selections(id),
        before_selections,
        "rejection must not move selection"
    );
    assert_eq!(
        generation(id),
        before_generation,
        "rejection must not change generation"
    );
    reply
}

#[test]
fn generated_node_and_group_labels_cannot_be_declared_and_stale_labels_do_not_select() {
    let _guard = serial();
    let first = spawn_peer("first");
    let second = spawn_peer("second");
    let stable = spawn_peer("stable");
    let risky_group = "https://group:SYNTH_PW482@auto";
    let generation_one = config(
        &[
            node(RISKY, first.port),
            node("second", second.port),
            node("stable", stable.port),
        ],
        &[
            select_group("pick", &[RISKY, "second", "stable"]),
            select_group(risky_group, &[RISKY, "second"]),
        ],
        "pick",
    );
    let id = create(&generation_one);
    let address = start(id);
    assert_eq!(generation(id), 1);
    let listed = members(id);
    assert!(
        listed.contains(&"[redacted node g1-0]".to_owned()),
        "listed: {listed:?}"
    );
    assert!(!listed.iter().any(|name| name.contains("SYNTH_PW482")));
    let groups = group_names(id);
    assert!(
        groups.contains(&"[redacted group g1-1]".to_owned()),
        "groups: {groups:?}"
    );
    assert!(!groups.iter().any(|name| name.contains("SYNTH_PW482")));
    let receipt = ok(call(
        "runtime.select_group",
        json!({"runtime": id, "group": "pick", "member": "stable"}),
    ));
    assert_eq!(receipt["selected"], json!("stable"));

    // A raw name containing the internal ASCII space of a generated label is
    // not a valid configuration identity: both node and group attempts fail
    // without touching the published state.
    let invalid_node_generation = config(
        &[
            node("[redacted node g1-0]", second.port),
            node("stable", stable.port),
        ],
        &[select_group("pick", &["[redacted node g1-0]", "stable"])],
        "pick",
    );
    let invalid_node = call(
        "runtime.reload",
        json!({"runtime": id, "config": invalid_node_generation}),
    );
    let node_code = error_code(&invalid_node);
    assert!(
        node_code.contains("CONFIG"),
        "invalid raw node name rejection: {invalid_node}"
    );
    assert_eq!(generation(id), 1);
    assert_eq!(selections(id), json!({"pick": "stable"}));
    let invalid_group_generation = config(
        &[node("stable", stable.port)],
        &[
            select_group("[redacted group g1-1]", &["stable"]),
            select_group("pick", &["stable"]),
        ],
        "pick",
    );
    let invalid_group = call(
        "runtime.reload",
        json!({"runtime": id, "config": invalid_group_generation}),
    );
    let group_code = error_code(&invalid_group);
    assert!(
        group_code.contains("CONFIG"),
        "invalid raw group name rejection: {invalid_group}"
    );
    assert_eq!(generation(id), 1);
    assert_eq!(selections(id), json!({"pick": "stable"}));
    let body = fetch(&address);
    assert!(
        body.contains("peer-marker: stable"),
        "traffic stays pinned: {body}"
    );
    assert_eq!(
        (first.served(), second.served(), stable.served()),
        (0, 0, 1)
    );

    // A valid replacement generation publishes ordinary raw identities only.
    let generation_two = config(
        &[
            node("ordinary", first.port),
            node("second", second.port),
            node("stable", stable.port),
        ],
        &[
            select_group("pick", &["ordinary", "second", "stable"]),
            select_group("plain", &["second", "stable"]),
        ],
        "pick",
    );
    ok(call(
        "runtime.reload",
        json!({"runtime": id, "config": generation_two}),
    ));
    assert_eq!(generation(id), 2);
    assert_rejected_without_state_change(
        id,
        "runtime.select_group",
        json!({"runtime": id, "group": "pick", "member": "[redacted node g1-0]"}),
        "UNKNOWN_GROUP_MEMBER",
    );
    assert_rejected_without_state_change(
        id,
        "runtime.select_group",
        json!({"runtime": id, "group": "[redacted group g1-1]", "member": "second"}),
        "GROUP_NOT_FOUND",
    );
    let body = fetch(&address);
    assert!(
        body.contains("peer-marker: stable"),
        "traffic stayed on stable: {body}"
    );
    assert_eq!(
        (first.served(), second.served(), stable.served()),
        (0, 0, 2)
    );
    destroy(id);
}

#[test]
fn legacy_label_shaped_raw_names_stay_selectable_and_route_to_two_real_peers() {
    let _guard = serial();
    let first = spawn_peer("first");
    let second = spawn_peer("second");
    let third = spawn_peer("third");
    let old_node = "[redacted-node-g1-0]";
    let old_group = "[redacted-group-g1-0]";
    let generation_one = config(
        &[
            node(RISKY, first.port),
            node(old_node, second.port),
            node("tail", third.port),
        ],
        &[
            select_group(old_group, &["tail", old_node]),
            select_group("pick", &[RISKY, old_node, "tail"]),
        ],
        old_group,
    );
    let id = create(&generation_one);
    let address = start(id);
    let listed = members(id);
    assert!(listed.contains(&old_node.to_owned()));
    assert!(listed.contains(&"[redacted node g1-0]".to_owned()));
    // The legacy label-shaped group is a legal raw group name and routes
    // through the real loopback peer selected as its member.
    ok(call(
        "runtime.select_group",
        json!({"runtime": id, "group": old_group, "member": "tail"}),
    ));
    let body = fetch(&address);
    assert!(
        body.contains("peer-marker: third"),
        "old raw group routes to third: {body}"
    );
    assert_eq!(third.served(), 1);
    assert_eq!(first.served(), 0);
    // A legal reload keeps the legacy label-shaped raw node selectable and
    // routes to a second distinct real loopback endpoint.
    ok(call(
        "runtime.reload",
        json!({"runtime": id, "config": config(
            &[node(RISKY, first.port), node(old_node, second.port), node("tail", third.port)],
            &[select_group(old_group, &["tail", old_node]), select_group("pick", &[RISKY, old_node, "tail"])],
            "pick",
        )}),
    ));
    assert_eq!(generation(id), 2);
    ok(call(
        "runtime.select_group",
        json!({"runtime": id, "group": "pick", "member": old_node}),
    ));
    let body = fetch(&address);
    assert!(
        body.contains("peer-marker: second"),
        "old raw node routes to second: {body}"
    );
    assert_eq!(second.served(), 1);
    assert_eq!(third.served(), 1);
    assert_eq!(first.served(), 0);
    // The generated spaced label is still output-only and not a raw identity.
    assert_rejected_without_state_change(
        id,
        "runtime.select_group",
        json!({"runtime": id, "group": "pick", "member": "[redacted node g1-0]"}),
        "UNKNOWN_GROUP_MEMBER",
    );
    destroy(id);
}

#[test]
fn stale_generated_group_label_cannot_address_a_new_group() {
    let _guard = serial();
    let first = spawn_peer("first");
    let second = spawn_peer("second");
    let risky_group = "https://auto:SYNTH_PW482@group";
    let id = create(&config(
        &[node(RISKY, first.port), node("second", second.port)],
        &[select_group(risky_group, &[RISKY, "second"])],
        risky_group,
    ));
    start(id);
    let label = snapshot(id)["groups"]["items"][0]["name"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(label, "[redacted group g1-0]");
    let invalid = call(
        "runtime.reload",
        json!({"runtime": id, "config": config(
            &[node(RISKY, first.port), node("second", second.port)],
            &[select_group(&label, &[RISKY, "second"]), select_group("pick", &[RISKY, "second"])],
            "pick",
        )}),
    );
    assert!(error_code(&invalid).contains("CONFIG"));
    assert_eq!(generation(id), 1);
    ok(call(
        "runtime.reload",
        json!({"runtime": id, "config": config(
            &[node(RISKY, first.port), node("second", second.port)],
            &[select_group("plain", &[RISKY, "second"]), select_group("pick", &[RISKY, "second"])],
            "pick",
        )}),
    ));
    assert_eq!(generation(id), 2);
    assert_rejected_without_state_change(
        id,
        "runtime.select_group",
        json!({"runtime": id, "group": label, "member": "second"}),
        "GROUP_NOT_FOUND",
    );
    let accepted = ok(call(
        "runtime.select_group",
        json!({"runtime": id, "group": "pick", "member": "second"}),
    ));
    assert_eq!(accepted["generation"], json!(2));
    destroy(id);
}

#[test]
fn cross_instance_generated_labels_are_invalid_raw_names_and_instances_stay_isolated() {
    let _guard = serial();
    let first = spawn_peer("first");
    let second = spawn_peer("second");
    let third = spawn_peer("third");
    let emitter = create(&config(
        &[node(RISKY, first.port), node("plain", second.port)],
        &[select_group("pick", &[RISKY, "plain"])],
        "pick",
    ));
    let emitted = members(emitter)[0].clone();
    assert_eq!(emitted, "[redacted node g1-0]");
    let target = create(&config(
        &[node("mine", third.port), node("other", second.port)],
        &[select_group("pick", &["mine", "other"])],
        "pick",
    ));
    let target_address = start(target);
    let emitter_address = start(emitter);
    // Rejected reload keeps the target's original generation and selection.
    let invalid = call(
        "runtime.reload",
        json!({"runtime": target, "config": config(
            &[node(&emitted, third.port), node("other", second.port)],
            &[select_group("pick", &[&emitted, "other"])],
            "pick",
        )}),
    );
    assert!(error_code(&invalid).contains("CONFIG"));
    assert_eq!(generation(target), 1);
    assert_rejected_without_state_change(
        target,
        "runtime.select_group",
        json!({"runtime": target, "group": "pick", "member": emitted}),
        "UNKNOWN_GROUP_MEMBER",
    );
    ok(call(
        "runtime.select_group",
        json!({"runtime": target, "group": "pick", "member": "mine"}),
    ));
    let body = fetch(&target_address);
    assert!(
        body.contains("peer-marker: third"),
        "target routes to its own peer: {body}"
    );
    let body = fetch(&emitter_address);
    assert!(
        body.contains("peer-marker: first"),
        "emitter routes to its own first peer: {body}"
    );
    assert_eq!((first.served(), third.served()), (1, 1));
    destroy(emitter);
    destroy(target);
}

#[test]
fn explain_stays_redacted_and_dual_c_instances_keep_independent_selections() {
    let _guard = serial();
    let first = spawn_peer("first");
    let second = spawn_peer("second");
    let other = spawn_peer("other");
    let alpha = create(&config(
        &[node(RISKY, first.port), node("second", second.port)],
        &[select_group("pick", &[RISKY, "second"])],
        "pick",
    ));
    let beta = create(&config(
        &[node("other", other.port), node("second", second.port)],
        &[select_group("pick", &["other", "second"])],
        "pick",
    ));
    let alpha_address = start(alpha);
    let beta_address = start(beta);
    let explained = ok(call(
        "runtime.explain",
        json!({"runtime": alpha, "host": DEST, "port": 80}),
    ));
    let text = explained.to_string();
    assert!(
        !text.contains("SYNTH_PW482"),
        "explain must stay redacted: {text}"
    );
    assert_eq!(explained["group"], json!("pick"));
    assert_eq!(explained["selection"], json!("[redacted node g1-0]"));
    ok(call(
        "runtime.select_group",
        json!({"runtime": beta, "group": "pick", "member": "other"}),
    ));
    let beta_body = fetch(&beta_address);
    assert!(
        beta_body.contains("peer-marker: other"),
        "beta routes to other: {beta_body}"
    );
    let alpha_body = fetch(&alpha_address);
    assert!(
        alpha_body.contains("peer-marker: first"),
        "alpha stays on first: {alpha_body}"
    );
    assert_eq!(selections(alpha), json!({}));
    assert_eq!(selections(beta), json!({"pick": "other"}));
    assert_eq!((first.served(), other.served()), (1, 1));
    destroy(alpha);
    destroy(beta);
}
