//! Public facade coverage for offline, plan-aware full-v2 explanations.
//!
//! The automatic-group test uses only synthetic loopback peers and proves
//! explain neither probes health nor consumes a load-balance turn. No test
//! reaches an external network or opens a real outbound connection.

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use tokio::time::{sleep, timeout};
use yone_core::parse_config;
use yone_runtime::{RuntimeEngine, RuntimeStatus};

const IO: Duration = Duration::from_secs(5);
const WAIT: Duration = Duration::from_secs(15);

fn facade(source: &str) -> RuntimeEngine {
    RuntimeEngine::from_config(parse_config(source).expect("test configuration parses"))
}

fn full_yaml(proxies: &str, groups: &str, rules: &str) -> String {
    format!(
        "yone-profile: full-v2\nmode: rule\nmixed-port: 0\nbind-address: 127.0.0.1\nlog-level: info\nproxies:\n{proxies}proxy-groups:\n{groups}rules:\n{rules}"
    )
}

fn http_node(name: &str, port: u16, extra: &str) -> String {
    format!("  - {{name: {name}, type: http, server: 127.0.0.1, port: {port}{extra}}}\n")
}

fn common(host: &str, port: u16) -> Value {
    json!({
        "generation": 1,
        "host": host,
        "port": port,
        "network": "tcp",
        "inbound": "http|socks5",
        "inbound_candidates": ["http", "socks5"],
    })
}

fn terminal(action: &str, rule_index: u32, plan: Value) -> Value {
    let mut out = common("direct-or-reject.example", 443);
    let fields = out.as_object_mut().unwrap();
    fields.insert("action".into(), json!(action));
    fields.insert("target".into(), json!(action));
    fields.insert("rule_index".into(), json!(rule_index));
    fields.insert("passed_rules".into(), json!([]));
    fields.insert("executable".into(), json!(true));
    fields.insert("reason".into(), Value::Null);
    fields.insert("message".into(), Value::Null);
    fields.insert("plan".into(), plan);
    fields.insert("group".into(), Value::Null);
    fields.insert("group_kind".into(), Value::Null);
    fields.insert("selection".into(), Value::Null);
    fields.insert("node".into(), Value::Null);
    fields.insert("protocol".into(), Value::Null);
    out
}

#[test]
fn legacy_explain_facade_keeps_frozen_decision_shape() {
    let engine = facade(
        "mixed-port: 0\nmode: rule\nrules:\n  - DOMAIN-SUFFIX,blocked.invalid,REJECT\n  - MATCH,DIRECT\n",
    );
    assert!(!engine.is_full());
    assert_eq!(
        engine.explain("a.blocked.invalid", 443).unwrap(),
        json!({
            "action": "REJECT",
            "target": "REJECT",
            "rule": "DOMAIN-SUFFIX,blocked.invalid,REJECT",
            "rule_index": 1,
            "host": "a.blocked.invalid",
            "port": 443,
        })
    );
    assert_eq!(
        engine.explain("allowed.invalid", 80).unwrap(),
        json!({
            "action": "DIRECT",
            "target": "DIRECT",
            "rule": "MATCH,DIRECT",
            "rule_index": 2,
            "host": "allowed.invalid",
            "port": 80,
        })
    );
}

#[test]
fn full_explain_facade_reports_terminal_and_named_node_plans() {
    let source = full_yaml(
        &format!(
            "{}  - {{name: beta, type: socks5, server: 127.0.0.1, port: 1080}}\n{}",
            http_node(
                "alpha",
                8080,
                ", username: facade-user, password: facade-secret-sentinel"
            ),
            "",
        ),
        "",
        "  - DOMAIN,direct-or-reject.example,DIRECT\n  - DOMAIN,reject.example,REJECT\n  - DOMAIN,reject-drop.example,REJECT-DROP\n  - DOMAIN,alpha.example,alpha\n  - DOMAIN,beta.example,beta\n  - MATCH,REJECT\n",
    );
    let engine = facade(&source);
    assert!(engine.is_full());

    assert_eq!(
        engine.explain("direct-or-reject.example", 443).unwrap(),
        terminal(
            "DIRECT",
            1,
            json!({"kind": "direct", "dial_upstream": true})
        )
    );
    let mut rejected = common("reject.example", 80);
    {
        let fields = rejected.as_object_mut().unwrap();
        fields.insert("action".into(), json!("REJECT"));
        fields.insert("target".into(), json!("REJECT"));
        fields.insert("rule_index".into(), json!(2));
        fields.insert("passed_rules".into(), json!([]));
        fields.insert("executable".into(), json!(true));
        fields.insert("reason".into(), Value::Null);
        fields.insert("message".into(), Value::Null);
        fields.insert(
            "plan".into(),
            json!({"kind": "reject", "drops": false, "dial_upstream": false}),
        );
        for key in ["group", "group_kind", "selection", "node", "protocol"] {
            fields.insert(key.into(), Value::Null);
        }
    }
    assert_eq!(engine.explain("reject.example", 80).unwrap(), rejected);
    let dropped = engine.explain("reject-drop.example", 8443).unwrap();
    assert_eq!(dropped["action"], "REJECT-DROP");
    assert_eq!(dropped["target"], "REJECT-DROP");
    assert_eq!(dropped["rule_index"], 3);
    assert_eq!(dropped["executable"], true);
    assert_eq!(
        dropped["plan"],
        json!({"kind": "reject_drop", "drops": true, "dial_upstream": false})
    );

    let alpha = engine.explain("alpha.example", 443).unwrap();
    assert_eq!(alpha["action"], "NAMED_PROXY");
    assert_eq!(alpha["target"], "alpha");
    assert_eq!(alpha["rule_index"], 4);
    assert_eq!(alpha["passed_rules"], json!([]));
    assert_eq!(alpha["executable"], true);
    assert_eq!(alpha["reason"], Value::Null);
    assert_eq!(alpha["message"], Value::Null);
    assert!(alpha["group"].is_null());
    assert!(alpha["group_kind"].is_null());
    assert!(alpha["selection"].is_null());
    assert_eq!(alpha["node"], "alpha");
    assert_eq!(alpha["protocol"], "http");
    assert_eq!(
        alpha["plan"],
        json!({"kind": "named_proxy", "node": "alpha", "protocol": "http", "dial_upstream": true})
    );
    let alpha_text = alpha.to_string();
    assert!(!alpha_text.contains("facade-secret-sentinel"));
    assert!(!alpha_text.contains("facade-user"));

    let beta = engine.explain("beta.example", 443).unwrap();
    assert_eq!(beta["action"], "NAMED_PROXY");
    assert_eq!(beta["target"], "beta");
    assert_eq!(beta["rule_index"], 5);
    assert_eq!(beta["executable"], true);
    assert_eq!(beta["reason"], Value::Null);
    assert_eq!(beta["message"], Value::Null);
    assert!(beta["group"].is_null());
    assert!(beta["group_kind"].is_null());
    assert!(beta["selection"].is_null());
    assert_eq!(beta["node"], "beta");
    assert_eq!(beta["protocol"], "socks5");
    assert_eq!(
        beta["plan"],
        json!({"kind": "named_proxy", "node": "beta", "protocol": "socks5", "dial_upstream": true})
    );
}

#[test]
fn full_explain_facade_preserves_destination_errors_without_echo() {
    let engine = facade(&full_yaml(
        &http_node(
            "alpha",
            8080,
            ", username: facade-user, password: facade-secret-sentinel",
        ),
        "",
        "  - MATCH,alpha\n",
    ));
    assert!(engine.is_full());
    for host in [
        "bad!host.secret-route-marker.example",
        "secret-route-marker..example",
    ] {
        let error = engine.explain(host, 443).unwrap_err();
        assert_eq!(error.code, "INVALID_HOST");
        assert_eq!(
            error.message,
            "destination domain contains unsupported characters or empty labels"
        );
        let rendered = format!("{error:?} {error}");
        assert!(!rendered.contains("secret-route-marker"));
        assert!(!rendered.contains("facade-secret-sentinel"));
        assert!(!rendered.contains("facade-user"));
    }
    let error = engine.explain("valid.example", 0).unwrap_err();
    assert_eq!(error.code, "INVALID_PORT");
    assert_eq!(
        error.message,
        "destination port must be between 1 and 65535"
    );
    assert_eq!(engine.config_generation(), 1);
}

#[test]
fn full_explain_facade_reports_group_plans_and_manual_selection_without_side_effects() {
    let proxies = format!(
        "{}{}{}",
        http_node(
            "alpha",
            8080,
            ", username: facade-user, password: facade-secret-sentinel"
        ),
        "  - {name: beta, type: socks5, server: 127.0.0.1, port: 1080}\n",
        "  - {name: gamma, type: http, server: 127.0.0.1, port: 8082}\n",
    );
    let groups = "  - {name: manual, type: select, proxies: [alpha, beta, gamma]}\n  - {name: inner, type: select, proxies: [beta, gamma]}\n  - {name: outer, type: select, proxies: [inner, alpha]}\n  - {name: relay, type: relay, proxies: [alpha, beta]}\n";
    let rules = "  - DOMAIN,manual.example,manual\n  - DOMAIN,relay.example,relay\n  - DOMAIN,outer.example,outer\n  - MATCH,REJECT\n";
    let engine = facade(&full_yaml(&proxies, groups, rules));
    assert!(engine.is_full());
    let before_status = serde_json::to_value(engine.status()).unwrap();
    let before_selections = engine.group_selections().unwrap();
    assert!(before_selections.is_empty());

    let expected_manual = json!({
        "generation": 1,
        "host": "manual.example",
        "port": 443,
        "network": "tcp",
        "inbound": "http|socks5",
        "inbound_candidates": ["http", "socks5"],
        "action": "NAMED_PROXY",
        "target": "manual",
        "rule_index": 1,
        "passed_rules": [],
        "executable": true,
        "reason": null,
        "message": null,
        "plan": {
            "kind": "group",
            "group": "manual",
            "group_kind": "select",
            "nodes": ["alpha"],
            "planned_node": "alpha",
            "dial_upstream": true
        },
        "group": "manual",
        "group_kind": "select",
        "selection": "alpha",
        "node": "alpha",
        "protocol": "http"
    });
    let manual = engine.explain("manual.example", 443).unwrap();
    assert_eq!(manual, expected_manual);
    assert!(!manual.to_string().contains("facade-secret-sentinel"));
    assert!(!manual.to_string().contains("facade-user"));

    let relay = engine.explain("relay.example", 443).unwrap();
    assert_eq!(
        relay,
        json!({
            "generation": 1,
            "host": "relay.example",
            "port": 443,
            "network": "tcp",
            "inbound": "http|socks5",
            "inbound_candidates": ["http", "socks5"],
            "action": "NAMED_PROXY",
            "target": "relay",
            "rule_index": 2,
            "passed_rules": [],
            "executable": false,
            "reason": "GROUP_KIND_UNSUPPORTED",
            "message": "only select and flat health-tested automatic groups are executable; relay and chained plans are refused",
            // Relay is refused before the core resolves any member plan, so
            // the withheld member plan carries no nodes or planned node.
            "plan": {
                "kind": "group",
                "group": "relay",
                "group_kind": "relay",
                "dial_upstream": false
            },
            "group": "relay",
            "group_kind": "relay",
            "selection": null,
            "node": null,
            "protocol": null
        })
    );

    let nested = engine.explain("outer.example", 443).unwrap();
    assert_eq!(
        nested,
        json!({
            "generation": 1,
            "host": "outer.example",
            "port": 443,
            "network": "tcp",
            "inbound": "http|socks5",
            "inbound_candidates": ["http", "socks5"],
            "action": "NAMED_PROXY",
            "target": "outer",
            "rule_index": 3,
            "passed_rules": [],
            "executable": false,
            "reason": "GROUP_NESTING_UNSUPPORTED",
            "message": "nested group selection is not executable by this runtime",
            // The core resolves the selected inner group to beta, but the
            // runtime refuses to dial through a nested selection.
            "plan": {
                "kind": "group",
                "group": "outer",
                "group_kind": "select",
                "nodes": ["beta"],
                "planned_node": "beta",
                "dial_upstream": false
            },
            "group": "outer",
            "group_kind": "select",
            "selection": "inner",
            "node": null,
            "protocol": null
        })
    );

    // Repeated reads, including an unsupported relay result, leave published
    // routing, manual choices, generation, listeners and counters untouched.
    for _ in 0..4 {
        assert_eq!(
            engine.explain("manual.example", 443).unwrap(),
            expected_manual
        );
        assert_eq!(engine.explain("relay.example", 443).unwrap(), relay);
        assert_eq!(engine.explain("outer.example", 443).unwrap(), nested);
    }
    assert_eq!(engine.config_generation(), 1);
    assert_eq!(engine.group_selections().unwrap(), before_selections);
    assert_eq!(
        serde_json::to_value(engine.status()).unwrap(),
        before_status
    );

    let refused = engine.set_group_selection("outer", "inner").unwrap_err();
    assert_eq!(refused.code, "GROUP_NESTING_UNSUPPORTED");
    assert_eq!(
        refused.message,
        "nested groups are not executable by this runtime; select a direct node"
    );
    assert_eq!(engine.config_generation(), 1);
    assert!(engine.group_selections().unwrap().is_empty());

    let receipt = engine.set_group_selection("outer", "alpha").unwrap();
    assert_eq!(receipt.group, "outer");
    assert_eq!(receipt.previous, None);
    assert_eq!(receipt.selected, "alpha");
    assert_eq!(receipt.generation, 1);
    let selected = engine.explain("outer.example", 443).unwrap();
    assert_eq!(
        selected,
        json!({
            "generation": 1,
            "host": "outer.example",
            "port": 443,
            "network": "tcp",
            "inbound": "http|socks5",
            "inbound_candidates": ["http", "socks5"],
            "action": "NAMED_PROXY",
            "target": "outer",
            "rule_index": 3,
            "passed_rules": [],
            "executable": true,
            "reason": null,
            "message": null,
            "plan": {
                "kind": "group",
                "group": "outer",
                "group_kind": "select",
                "nodes": ["alpha"],
                "planned_node": "alpha",
                "dial_upstream": true
            },
            "group": "outer",
            "group_kind": "select",
            "selection": "alpha",
            "node": "alpha",
            "protocol": "http"
        })
    );
    assert_eq!(engine.config_generation(), 1);
    assert_eq!(
        engine
            .group_selections()
            .unwrap()
            .get("outer")
            .map(String::as_str),
        Some("alpha")
    );
    assert_eq!(
        serde_json::to_value(engine.status()).unwrap()["state"],
        "stopped"
    );
}

#[test]
fn full_explain_facade_reports_unsupported_protocols_tls_and_missing_context() {
    let proxies = format!(
        "  - {{name: vmess-node, type: vmess, server: 127.0.0.1, port: 8080, uuid: 11111111-1111-4111-8111-111111111111, alterId: 0, cipher: auto}}\n  - {{name: tls-h2, type: http, server: 127.0.0.1, port: 8443, tls: true, alpn: [h2]}}\n{}",
        http_node("alpha", 8082, "")
    );
    let groups = "  - {name: vmess-group, type: select, proxies: [vmess-node]}\n";
    let rules = "  - DOMAIN,vmess.example,vmess-node\n  - DOMAIN,vmess-group.example,vmess-group\n  - DOMAIN,h2.example,tls-h2\n  - MATCH,alpha\n";
    let engine = facade(&full_yaml(&proxies, groups, rules));
    assert!(engine.is_full());

    let vmess = engine.explain("vmess.example", 443).unwrap();
    assert_eq!(vmess["generation"], 1);
    assert_eq!(vmess["action"], "NAMED_PROXY");
    assert_eq!(vmess["target"], "vmess-node");
    assert_eq!(vmess["rule_index"], 1);
    assert_eq!(vmess["executable"], false);
    assert_eq!(vmess["reason"], "UNSUPPORTED_OUTBOUND_TYPE");
    assert_eq!(
        vmess["message"],
        "the selected proxy type has a configuration model but no executable plan in this core"
    );
    assert_eq!(
        vmess["plan"],
        json!({"kind": "unavailable", "dial_upstream": false})
    );
    for key in ["group", "group_kind", "selection", "node", "protocol"] {
        assert!(
            vmess[key].is_null(),
            "{key} should be null for an unresolved plan"
        );
    }
    let vmess_text = vmess.to_string();
    assert!(!vmess_text.contains("11111111-1111-4111-8111-111111111111"));
    assert!(!vmess_text.contains("uuid"));

    let grouped = engine.explain("vmess-group.example", 443).unwrap();
    assert_eq!(grouped["action"], "NAMED_PROXY");
    assert_eq!(grouped["target"], "vmess-group");
    assert_eq!(grouped["rule_index"], 2);
    assert_eq!(grouped["executable"], false);
    assert_eq!(grouped["reason"], "UNSUPPORTED_OUTBOUND_TYPE");
    assert_eq!(grouped["group"], "vmess-group");
    assert_eq!(grouped["group_kind"], "select");
    assert!(grouped["selection"].is_null());
    assert!(grouped["node"].is_null());
    assert!(grouped["protocol"].is_null());
    assert_eq!(
        grouped["plan"],
        json!({"kind": "unavailable", "dial_upstream": false})
    );

    let tls = engine.explain("h2.example", 443).unwrap();
    assert_eq!(tls["action"], "NAMED_PROXY");
    assert_eq!(tls["target"], "tls-h2");
    assert_eq!(tls["rule_index"], 3);
    assert_eq!(tls["executable"], false);
    assert_eq!(tls["reason"], "TLS_ALPN_UNSUPPORTED");
    assert_eq!(tls["node"], "tls-h2");
    assert_eq!(tls["protocol"], "http");
    assert_eq!(
        tls["plan"],
        json!({"kind": "named_proxy", "node": "tls-h2", "protocol": "http", "dial_upstream": true})
    );
    assert_eq!(
        tls["message"],
        "the resolved named outbound is not executable by this runtime"
    );

    let missing_port = facade(&full_yaml(
        &http_node("alpha", 8082, ""),
        "",
        "  - SRC-PORT,1-65535,DIRECT\n  - MATCH,REJECT\n",
    ));
    assert_eq!(
        missing_port.explain("context.example", 80).unwrap(),
        json!({
            "generation": 1,
            "host": "context.example",
            "port": 80,
            "network": "tcp",
            "inbound": "http|socks5",
            "inbound_candidates": ["http", "socks5"],
            "action": "REJECT",
            "target": "REJECT",
            "rule_index": 2,
            "passed_rules": [],
            "executable": false,
            "reason": "ROUTE_CONTEXT_UNAVAILABLE",
            "message": "rule 1 depends on unavailable route context: source_port",
            "plan": null,
            "group": null,
            "group_kind": null,
            "selection": null,
            "node": null,
            "protocol": null,
            "context_rule_index": 1,
            "unavailable_fields": ["source_port"]
        })
    );

    let inbound_gap = facade(&full_yaml(
        &http_node("alpha", 8082, ""),
        "",
        "  - IN-TYPE,HTTP,DIRECT\n  - MATCH,REJECT\n",
    ));
    assert_eq!(
        inbound_gap.explain("context.example", 80).unwrap(),
        json!({
            "generation": 1,
            "host": "context.example",
            "port": 80,
            "network": "tcp",
            "inbound": "http|socks5",
            "inbound_candidates": ["http", "socks5"],
            "action": null,
            "target": null,
            "rule_index": null,
            "passed_rules": null,
            "executable": false,
            "reason": "ROUTE_CONTEXT_UNAVAILABLE",
            "message": "the HTTP and SOCKS5 mixed-listener contexts produce different route decisions; IN-TYPE facts are not available to this two-argument explanation",
            "plan": null,
            "group": null,
            "group_kind": null,
            "selection": null,
            "node": null,
            "protocol": null,
            "unavailable_fields": ["inbound"]
        })
    );
}

#[test]
fn full_explain_facade_reports_http_method_as_unavailable_without_guessing() {
    // The offline two-argument facade has no actual HTTP request method. It
    // must not invent GET for the HTTP candidate, guess from shadows, or fall
    // through an unavailable condition to the later MATCH rule.
    let engine = facade(&full_yaml(
        &http_node("alpha", 8082, ""),
        "",
        "  - HTTP-METHOD,GET,DIRECT\n  - MATCH,REJECT\n",
    ));
    assert_eq!(
        engine.explain("method-context.example", 80).unwrap(),
        json!({
            "generation": 1,
            "host": "method-context.example",
            "port": 80,
            "network": "tcp",
            "inbound": "http|socks5",
            "inbound_candidates": ["http", "socks5"],
            "action": "REJECT",
            "target": "REJECT",
            "rule_index": 2,
            "passed_rules": [],
            "executable": false,
            "reason": "ROUTE_CONTEXT_UNAVAILABLE",
            "message": "rule 1 depends on unavailable route context: http_method",
            "plan": null,
            "group": null,
            "group_kind": null,
            "selection": null,
            "node": null,
            "protocol": null,
            "context_rule_index": 1,
            "unavailable_fields": ["http_method"]
        })
    );

    // A definitely false sibling in an AND still short-circuits before the
    // next rule's NOT predicate needs the absent method and remains unknown.
    let gap = facade(&full_yaml(
        &http_node("alpha", 8082, ""),
        "",
        "  - AND,((HTTP-METHOD,POST),(DOMAIN,never-matches.invalid)),DIRECT\n  - NOT,((HTTP-METHOD,CONNECT)),REJECT\n  - MATCH,DIRECT\n",
    ));
    let explanation = gap.explain("method-context.example", 80).unwrap();
    assert_eq!(explanation["reason"], "ROUTE_CONTEXT_UNAVAILABLE");
    assert_eq!(explanation["executable"], false);
    assert_eq!(explanation["context_rule_index"], 2);
    assert_eq!(explanation["unavailable_fields"], json!(["http_method"]));
    assert_eq!(
        explanation["message"],
        "rule 2 depends on unavailable route context: http_method"
    );

    // An OR with a definitely true domain sibling is decidable without the
    // method: explain reports the proven DIRECT rule, not an invented method.
    let decided = facade(&full_yaml(
        &http_node("alpha", 8082, ""),
        "",
        "  - OR,((DOMAIN,method-context.example),(HTTP-METHOD,GET)),DIRECT\n  - MATCH,REJECT\n",
    ));
    let explanation = decided.explain("method-context.example", 80).unwrap();
    assert_eq!(explanation["reason"], Value::Null);
    assert_eq!(explanation["executable"], true);
    assert_eq!(explanation["passed_rules"], json!([]));

    // No accepted wire method may be guessed by offline explain: a negation
    // over POST, PUT, PATCH or DELETE stays unknown and never chooses DIRECT.
    for method in ["POST", "PUT", "PATCH", "DELETE"] {
        let rules = format!("  - NOT,((HTTP-METHOD,{method})),DIRECT\n  - MATCH,REJECT\n");
        let negated = facade(&full_yaml(&http_node("alpha", 8082, ""), "", &rules));
        let explanation = negated.explain("method-context.example", 80).unwrap();
        assert_eq!(explanation["reason"], "ROUTE_CONTEXT_UNAVAILABLE");
        assert_eq!(explanation["executable"], false);
        assert_eq!(explanation["context_rule_index"], 1);
        assert_eq!(explanation["rule_index"], 2);
        assert_eq!(explanation["action"], "REJECT");
        assert_eq!(explanation["plan"], Value::Null);
        assert_eq!(explanation["unavailable_fields"], json!(["http_method"]));
        assert_eq!(
            explanation["message"],
            format!("rule 1 depends on unavailable route context: http_method")
        );
    }
}

struct Fixture {
    addr: SocketAddr,
    hits: Arc<AtomicUsize>,
    task: JoinHandle<()>,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn spawn_health_target() -> Fixture {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let task_hits = Arc::clone(&hits);
    let task = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let hits = Arc::clone(&task_hits);
            tokio::spawn(async move {
                let mut request = Vec::new();
                let mut chunk = [0u8; 512];
                while !request.windows(4).any(|w| w == b"\r\n\r\n") && request.len() <= 16 * 1024 {
                    match timeout(IO, stream.read(&mut chunk)).await {
                        Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
                        Ok(Ok(read)) => request.extend_from_slice(&chunk[..read]),
                    }
                }
                if request.starts_with(b"GET /health?token=SYNTHETIC_URL_MARKER HTTP/1.1") {
                    hits.fetch_add(1, Ordering::SeqCst);
                }
                let response =
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
                let _ = timeout(IO, stream.write_all(response)).await;
                let _ = timeout(IO, stream.shutdown()).await;
            });
        }
    });
    Fixture { addr, hits, task }
}

async fn spawn_http_proxy() -> Fixture {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let task_hits = Arc::clone(&hits);
    let task = tokio::spawn(async move {
        while let Ok((mut client, _)) = listener.accept().await {
            let hits = Arc::clone(&task_hits);
            tokio::spawn(async move {
                let mut request = Vec::new();
                let mut chunk = [0u8; 512];
                while !request.windows(4).any(|w| w == b"\r\n\r\n") && request.len() <= 16 * 1024 {
                    match timeout(IO, client.read(&mut chunk)).await {
                        Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
                        Ok(Ok(read)) => request.extend_from_slice(&chunk[..read]),
                    }
                }
                hits.fetch_add(1, Ordering::SeqCst);
                let text = String::from_utf8_lossy(&request);
                let Some(authority) = text
                    .lines()
                    .next()
                    .and_then(|line| line.split_whitespace().nth(1))
                else {
                    return;
                };
                let Ok(Ok(mut upstream)) = timeout(IO, TcpStream::connect(authority)).await else {
                    return;
                };
                let established = b"HTTP/1.1 200 Connection Established\r\n\r\n";
                if timeout(IO, client.write_all(established)).await.is_err() {
                    return;
                }
                let _ = timeout(
                    Duration::from_secs(30),
                    tokio::io::copy_bidirectional(&mut client, &mut upstream),
                )
                .await;
            });
        }
    });
    Fixture { addr, hits, task }
}

async fn spawn_echo() -> Fixture {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let task_hits = Arc::clone(&hits);
    let task = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let hits = Arc::clone(&task_hits);
            tokio::spawn(async move {
                hits.fetch_add(1, Ordering::SeqCst);
                let mut chunk = [0u8; 1024];
                loop {
                    match timeout(IO, stream.read(&mut chunk)).await {
                        Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
                        Ok(Ok(read)) => {
                            if timeout(IO, stream.write_all(&chunk[..read])).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });
    Fixture { addr, hits, task }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn full_explain_facade_observes_automatic_group_health_without_side_effects() {
    let health = spawn_health_target().await;
    let alpha = spawn_http_proxy().await;
    let beta = spawn_http_proxy().await;
    let echo = spawn_echo().await;
    let health_url = format!(
        "http://127.0.0.1:{}/health?token=SYNTHETIC_URL_MARKER",
        health.addr.port()
    );
    let proxies = format!(
        "{}{}",
        http_node(
            "alpha",
            alpha.addr.port(),
            ", username: alice, password: synthetic-auto-secret-A1"
        ),
        http_node("beta", beta.addr.port(), ""),
    );
    let groups = format!(
        "  - {{name: auto, type: load-balance, proxies: [alpha, beta], url: \"{health_url}\", interval: 300, timeout: 5, tolerance: 0, lazy: false}}\n"
    );
    let rules = "  - DOMAIN,named.example,beta\n  - MATCH,auto\n";
    let engine = facade(&full_yaml(&proxies, &groups, rules));
    assert!(engine.is_full());
    let secrets = [
        "SYNTHETIC_URL_MARKER",
        "synthetic-auto-secret-A1",
        "alice",
        "/health",
    ];

    // Before start there are no observations. Explain must report the absent
    // health context without probing either proxy or the health endpoint.
    let unprobed = engine.explain("example.test", 443).unwrap();
    assert_eq!(unprobed["generation"], 1);
    assert_eq!(unprobed["action"], "NAMED_PROXY");
    assert_eq!(unprobed["target"], "auto");
    assert_eq!(unprobed["rule_index"], 2);
    assert_eq!(unprobed["executable"], false);
    assert_eq!(unprobed["reason"], "NO_AVAILABLE_PROXY");
    assert_eq!(
        unprobed["plan"],
        json!({"kind": "unavailable", "dial_upstream": false})
    );
    assert_eq!(unprobed["group"], "auto");
    assert_eq!(unprobed["group_kind"], "load-balance");
    assert!(unprobed["selection"].is_null());
    assert!(unprobed["node"].is_null());
    assert!(unprobed["protocol"].is_null());
    assert!(unprobed["message"]
        .as_str()
        .is_some_and(|message| !message.is_empty()));
    let unprobed_text = unprobed.to_string();
    for secret in secrets {
        assert!(!unprobed_text.contains(secret), "explain leaked {secret}");
    }
    for _ in 0..3 {
        assert_eq!(engine.explain("example.test", 443).unwrap(), unprobed);
    }
    assert_eq!(alpha.hits.load(Ordering::SeqCst), 0);
    assert_eq!(beta.hits.load(Ordering::SeqCst), 0);
    assert_eq!(health.hits.load(Ordering::SeqCst), 0);
    assert_eq!(
        serde_json::to_value(engine.status()).unwrap()["state"],
        "stopped"
    );
    assert_eq!(engine.config_generation(), 1);

    let started = timeout(IO, engine.start())
        .await
        .expect("start timeout")
        .expect("full engine starts");
    let RuntimeStatus::Full(status) = started else {
        panic!("full engine must report full status");
    };
    assert_eq!(status.state, "running");
    assert_eq!(status.generation, 1);
    let mixed: SocketAddr = status.mixed_address.unwrap().parse().unwrap();
    assert!(mixed.ip().is_loopback());

    // Wait for the engine's own probes to commit healthy observations, then
    // assert the exact facade projection. Explain is the only health reader.
    let deadline = tokio::time::Instant::now() + WAIT;
    let healthy = loop {
        let explanation = engine.explain("example.test", 443).unwrap();
        if explanation["executable"] == true {
            break explanation;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "automatic group never became healthy: {explanation}"
        );
        sleep(Duration::from_millis(5)).await;
    };
    assert_eq!(
        healthy,
        json!({
            "generation": 1,
            "host": "example.test",
            "port": 443,
            "network": "tcp",
            "inbound": "http|socks5",
            "inbound_candidates": ["http", "socks5"],
            "action": "NAMED_PROXY",
            "target": "auto",
            "rule_index": 2,
            "passed_rules": [],
            "executable": true,
            "reason": null,
            "message": null,
            "plan": {
                "kind": "group",
                "group": "auto",
                "group_kind": "load-balance",
                "nodes": ["alpha", "beta"],
                "planned_node": null,
                "dial_upstream": true
            },
            "group": "auto",
            "group_kind": "load-balance",
            "selection": null,
            "node": null,
            "protocol": null
        })
    );
    let named = engine.explain("named.example", 443).unwrap();
    assert_eq!(named["action"], "NAMED_PROXY");
    assert_eq!(named["target"], "beta");
    assert_eq!(named["rule_index"], 1);
    assert_eq!(named["executable"], true);
    assert_eq!(named["node"], "beta");
    // This fixture supplies both health-probe members as HTTP proxies.
    assert_eq!(named["protocol"], "http");
    assert_eq!(
        named["plan"],
        json!({"kind": "named_proxy", "node": "beta", "protocol": "http", "dial_upstream": true})
    );

    let before_status = serde_json::to_value(engine.status()).unwrap();
    let before_selections = engine.group_selections().unwrap();
    assert!(before_selections.is_empty());
    for _ in 0..4 {
        let explained = engine.explain("example.test", 443).unwrap();
        assert_eq!(explained, healthy);
        let rendered = explained.to_string();
        for secret in secrets {
            assert!(!rendered.contains(secret), "explain leaked {secret}");
        }
    }
    let status_text = serde_json::to_string(&engine.status()).unwrap();
    for secret in secrets {
        assert!(!status_text.contains(secret), "status leaked {secret}");
    }
    assert_eq!(engine.config_generation(), 1);
    assert_eq!(engine.group_selections().unwrap(), before_selections);
    assert_eq!(
        serde_json::to_value(engine.status()).unwrap(),
        before_status
    );
    let alpha_before_session = alpha.hits.load(Ordering::SeqCst);
    let beta_before_session = beta.hits.load(Ordering::SeqCst);
    assert_eq!(
        health.hits.load(Ordering::SeqCst),
        2,
        "one initial probe per member"
    );

    // One real local CONNECT session is the control proving the next
    // load-balance turn is still alpha after all those explanations.
    let mut client = timeout(IO, TcpStream::connect(mixed))
        .await
        .unwrap()
        .unwrap();
    let authority = format!("127.0.0.1:{}", echo.addr.port());
    let connect = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n");
    timeout(IO, client.write_all(connect.as_bytes()))
        .await
        .unwrap()
        .unwrap();
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        let mut byte = [0u8; 1];
        timeout(IO, client.read_exact(&mut byte))
            .await
            .unwrap()
            .unwrap();
        head.push(byte[0]);
        assert!(head.len() < 8192, "oversized CONNECT response head");
    }
    assert!(
        head.starts_with(b"HTTP/1.1 200 "),
        "unexpected CONNECT response: {}",
        String::from_utf8_lossy(&head)
    );
    let payload = b"facade-explain-consumed-no-round-robin-turn";
    timeout(IO, client.write_all(payload))
        .await
        .unwrap()
        .unwrap();
    let mut echoed = vec![0u8; payload.len()];
    timeout(IO, client.read_exact(&mut echoed))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(echoed, payload);
    drop(client);

    let stats_deadline = tokio::time::Instant::now() + WAIT;
    let stats = loop {
        let RuntimeStatus::Full(status) = engine.status() else {
            panic!("full engine must report full status");
        };
        if status.stats.legacy.proxied == 1 && status.stats.legacy.active == 0 {
            break status.stats;
        }
        assert!(
            tokio::time::Instant::now() < stats_deadline,
            "session did not settle: {status:?}"
        );
        sleep(Duration::from_millis(5)).await;
    };
    assert_eq!(stats.by_node["alpha"].sessions, 1);
    assert!(!stats.by_node.contains_key("beta"));
    assert_eq!(alpha.hits.load(Ordering::SeqCst), alpha_before_session + 1);
    assert_eq!(beta.hits.load(Ordering::SeqCst), beta_before_session);
    assert_eq!(health.hits.load(Ordering::SeqCst), 2);
    assert_eq!(echo.hits.load(Ordering::SeqCst), 1);
    assert_eq!(engine.config_generation(), 1);
    assert!(engine.group_selections().unwrap().is_empty());

    let stopped = timeout(IO, engine.stop()).await.expect("stop timeout");
    let status = serde_json::to_value(stopped).unwrap();
    assert_eq!(status["state"], "stopped");
    assert!(status["mixed_address"].is_null());
    assert_eq!(status["generation"], 1);
}
