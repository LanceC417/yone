//! Host FFI dispatch contract for the opt-in full-v2 runtime facade.
//!
//! All requests cross the exported C ABI (`yone_invoke_json`) and all
//! returned replies are released with `yone_string_free`. Bindings use only
//! ephemeral or unused loopback ports and never dial an upstream.

use serde_json::{json, Value};
use std::ffi::{CStr, CString};
use std::net::{SocketAddr, TcpListener};
use std::time::{Duration, Instant};
use yone_ffi::{yone_abi_version, yone_invoke_json, yone_string_free};

const FROZEN_CORE_INFO: &str = r#"{"data":{"abi_version":1,"built_in_outbounds":["DIRECT","REJECT"],"capabilities":{"config_formats":["yaml"],"dns_resolution_by_core":false,"inbounds":["mixed"],"named_outbound_execution":false,"rule_matchers":["DOMAIN","DOMAIN-SUFFIX","DOMAIN-KEYWORD","IP-CIDR","IP-CIDR6","MATCH"],"transports":["http_connect","http_forward_get_head","socks5_connect"],"udp":false},"name":"yone","version":"0.1.0"},"ok":true}"#;
const INVALID_PARAMS_SCHEMA: &str = "params do not match the method schema";
const LEGACY_CONFIG: &str =
    "mixed-port: 0\nrules:\n  - DOMAIN-SUFFIX,blocked.invalid,REJECT\n  - MATCH,DIRECT\n";

fn invoke(request: &str) -> (String, Value) {
    let encoded = CString::new(request).expect("request must not contain NUL");
    let pointer = unsafe { yone_invoke_json(encoded.as_ptr()) };
    assert!(!pointer.is_null(), "C ABI v1 must return a non-null reply");
    let text = unsafe { CStr::from_ptr(pointer) }
        .to_str()
        .expect("reply must be UTF-8")
        .to_owned();
    unsafe { yone_string_free(pointer) };
    let value = serde_json::from_str(&text)
        .unwrap_or_else(|error| panic!("reply is not JSON ({error}): {text}"));
    (text, value)
}

fn invoke_value(request: Value) -> Value {
    invoke(&request.to_string()).1
}

fn call(method: &str, params: Value) -> Value {
    invoke_value(json!({"method": method, "params": params}))
}

fn expect_ok(reply: &Value) -> &Value {
    let object = reply
        .as_object()
        .unwrap_or_else(|| panic!("not an object: {reply}"));
    assert_eq!(object.len(), 2, "success envelope shape: {reply}");
    assert_eq!(object.get("ok"), Some(&json!(true)), "{reply}");
    assert!(!object.contains_key("error"), "{reply}");
    object
        .get("data")
        .unwrap_or_else(|| panic!("missing data: {reply}"))
}

fn expect_error(reply: &Value, code: &str, message: &str) {
    let object = reply
        .as_object()
        .unwrap_or_else(|| panic!("not an object: {reply}"));
    assert_eq!(object.len(), 2, "error envelope shape: {reply}");
    assert_eq!(object.get("ok"), Some(&json!(false)), "{reply}");
    assert!(!object.contains_key("data"), "{reply}");
    let error = object
        .get("error")
        .and_then(Value::as_object)
        .unwrap_or_else(|| panic!("missing error object: {reply}"));
    assert_eq!(
        error.len(),
        2,
        "unexpected or missing error fields: {reply}"
    );
    assert_eq!(
        error.get("code").and_then(Value::as_str),
        Some(code),
        "{reply}"
    );
    assert_eq!(
        error.get("message").and_then(Value::as_str),
        Some(message),
        "{reply}"
    );
}

fn expect_invalid_params(reply: &Value) {
    expect_error(reply, "INVALID_PARAMS", INVALID_PARAMS_SCHEMA);
}

fn full_config(manual_members: &str) -> String {
    format!(
        concat!(
            "yone-profile: full-v2\n",
            "mode: rule\n",
            "mixed-port: 0\n",
            "bind-address: 127.0.0.1\n",
            "log-level: info\n",
            "proxies:\n",
            "  - {{name: node-http, type: http, server: 127.0.0.2, port: 18080}}\n",
            "  - {{name: node-socks, type: socks5, server: 127.0.0.2, port: 18081}}\n",
            "  - {{name: node-colon, type: http, server: 127.0.0.2, port: 18082, username: 'colon:synthetic-user', password: 'synthetic-old-secret-marker'}}\n",
            "  - {{name: node-vmess, type: vmess, server: vmess.invalid, port: 443, uuid: 12345678-1234-4abc-8abc-1234567890ab}}\n",
            "  - {{name: node-wg, type: wireguard, server: wg.invalid, port: 51820, private-key: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA='}}\n",
            "proxy-groups:\n",
            "  - {{name: Manual, type: select, proxies: [{manual}]}}\n",
            "  - {{name: Outer, type: select, proxies: [Manual, node-http]}}\n",
            "  - {{name: Auto, type: url-test, url: http://probe.invalid/, interval: 300, timeout: 5, tolerance: 0, lazy: false, proxies: [node-http, node-socks]}}\n",
            "rules:\n",
            "  - MATCH,DIRECT\n",
        ),
        manual = manual_members
    )
}

const ALL_MANUAL_MEMBERS: &str = "node-http, node-socks, node-colon, node-vmess, node-wg";

fn assert_zero_full_stats(stats: &Value) {
    let object = stats
        .as_object()
        .unwrap_or_else(|| panic!("stats must be object: {stats}"));
    assert_eq!(object.len(), 13, "full-v2 zero stats fields: {stats}");
    for field in [
        "accepted",
        "active",
        "bytes_down",
        "bytes_up",
        "cancelled",
        "direct",
        "failed",
        "rejected",
        "unsupported",
        "reject_drop",
    ] {
        assert_eq!(object.get(field), Some(&json!(0)), "{field}: {stats}");
    }
    for field in ["by_node", "by_protocol", "by_group"] {
        assert_eq!(object.get(field), Some(&json!({})), "{field}: {stats}");
    }
    for omitted in [
        "proxied",
        "named_failed",
        "handshake_bytes_up",
        "handshake_bytes_down",
    ] {
        assert!(
            !object.contains_key(omitted),
            "zero field {omitted} must be omitted: {stats}"
        );
    }
}

#[test]
fn capabilities_advertise_full_v2_additively_and_keep_frozen_core_info() {
    assert_eq!(yone_abi_version(), 1);

    let (info_text, info) = invoke(r#"{"method":"core.info"}"#);
    assert_eq!(
        info_text, FROZEN_CORE_INFO,
        "core.info is the frozen v1 baseline"
    );
    assert_eq!(
        info["data"]["capabilities"]["named_outbound_execution"],
        json!(false)
    );
    expect_error(
        &invoke(r#"{"method":"core.info","params":{}}"#).1,
        "INVALID_PARAMS",
        "core.info takes no params",
    );

    let (caps_omitted, capabilities) = invoke(r#"{"method":"core.capabilities"}"#);
    let (caps_null, capabilities_null) = invoke(r#"{"method":"core.capabilities","params":null}"#);
    assert_eq!(caps_omitted, caps_null);
    assert_eq!(capabilities, capabilities_null);
    let data = expect_ok(&capabilities);
    let keys: Vec<&str> = data
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(
        keys,
        vec![
            "abi_version",
            "accepted",
            "activation",
            "candidate",
            "full_v2",
            "name",
            "named_outbound_execution",
            "outbound_protocols",
            "profile",
            "stats",
            "version",
        ]
    );
    // Existing named-tcp-v1 discovery fields stay intact.
    assert_eq!(data["abi_version"], json!(1));
    assert_eq!(data["name"], json!("yone"));
    assert_eq!(data["version"], json!(yone_core::VERSION));
    assert_eq!(data["named_outbound_execution"], json!(true));
    assert_eq!(data["profile"], json!("named-tcp-v1"));
    assert_eq!(data["outbound_protocols"], json!(["http", "socks5"]));
    assert_eq!(data["candidate"], json!(true));
    assert_eq!(data["accepted"], json!(false));
    assert_eq!(
        data["activation"],
        json!({
            "config_key": "s5-outbound",
            "value": "named-tcp-v1",
            "requires_explicit_opt_in": true,
            "default_enabled": false
        })
    );
    assert_eq!(
        data["stats"],
        json!({
            "extended_fields": ["proxied", "named_failed", "handshake_bytes_up", "handshake_bytes_down"],
            "zero_values_omitted": true
        })
    );
    // Additive full-v2 names the wired protocols, manual selection and the
    // conditional DNS / automatic-group implementations. The nested records
    // state activation requirements; UDP and TUN remain unsupported.
    let expected_status = json!({
                    "optional": true,
                    "default_range": {"min": 200, "max": 299},
                    "explicit_integer_range": {"min": 200, "max": 599},
                    "explicit_wildcard": "*",
                    "explicit_expression": {
                        "max_chars": 127,
                        "code_range": {"min": 200, "max": 599},
                        "separators": ["/", "-"],
                        "ranges": "ascending inclusive"
                    }
    });
    let probe_headers = json!({
      "config_key": "headers",
      "optional": true,
      "null_uses_empty": true,
      "default": {},
      "max_entries": 16,
      "name": {
        "encoding": "ASCII",
        "syntax": "HTTP token",
        "min_bytes": 1,
        "max_bytes": 64,
        "unique_ignoring_ascii_case": true
      },
      "value": {
        "type": "string",
        "ascii_only": true,
        "min_bytes": 1,
        "max_bytes": 1024,
        "allowed_bytes": "0x20-0x7E or internal HTAB 0x09; first and last bytes 0x21-0x7E"
      },
      "combined_name_value_max_bytes": 8192,
      "reserved_names_case_insensitive": [
        "host", "user-agent", "accept", "connection", "content-length", "transfer-encoding",
        "proxy-authorization", "proxy-connection", "keep-alive", "te", "trailer", "upgrade"
      ],
      "wire": "appended_after_fixed_probe_headers_on_each_probe",
      "health_snapshots_exclude_headers": true
    });
    let max_failed_times = json!({
        "config_key": "max-failed-times",
        "optional": true,
        "default": 1,
        "integer_range": {"min": 1, "max": 255},
        "scope": "consecutive_failed_probe_rounds_per_member_within_generation"
    });
    let probe_method = json!({
        "config_key": "method",
        "optional": true,
        "default": "GET",
        "allowed_values": ["GET", "HEAD", "OPTIONS", "POST"],
        "scope": "http_request_method_for_each_health_probe_within_generation"
    });
    let http_method_rules = json!({
        "rule_condition": "HTTP-METHOD",
        "allowed_values": ["CONNECT", "GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        "exact_uppercase_only": true,
        "fact_source": "parsed_outer_inbound_http_request_method",
        "http_inbound": true,
        "socks5_fact": "unavailable_fail_closed",
        "http_explain_fact": "unavailable_fail_closed",
        "short_circuit_three_valued": true,
        "override_headers": false,
        "tunnel_payload_inspection": false
    });
    let bounded_write_body = json!({
            "framing": "exactly_one_content_length",
            "max_body_bytes": 65536,
            "opaque_body": true,
            "fully_buffered_before_routing_or_upstream_dial": true,
            "transfer_encoding": false,
            "expect_continue": false,
            "streaming": false
    });
    let plain_http_forwarding = json!({
        "methods": ["GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"],
                "bodyless_forward_methods": ["GET", "HEAD", "OPTIONS"],
        "bounded_write_methods": ["POST", "PUT", "PATCH", "DELETE"],
        "bounded_write_body": bounded_write_body.clone(),
        "post": bounded_write_body
    });
    let inbound_authentication = json!({
    "conditional": true,
    "activation": {
    "config_key": "authentication",
    "default_enabled": false,
    "omitted_or_null": "open_unauthenticated"
    },
    "mechanisms": ["http_basic", "socks5_rfc1929"],
    "protocols": ["http_connect", "http_forward_get_head", "http_forward_options", "http_forward_bounded_post", "http_forward_bounded_put", "http_forward_bounded_patch", "http_forward_bounded_delete", "socks5_connect"],
    "tls_inbound": false,
    "credential_count": {"min": 1, "max": 64},
    "component_bytes": {"min": 1, "max": 255},
    "printable_ascii": {"min": 33, "max": 126},
    "identity": {"unique": true, "forbids_colon": true},
                "route_identity": {
                    "source": "verified_inbound_credential",
                    "rule_condition": "IN-USER",
                    "scope": "own_authenticated_session_only",
                    "unauthenticated": "unavailable_fail_closed"
                },
    "http_basic": {
    "scheme_case_insensitive": true,
    "canonical_base64": true,
    "token_max_bytes": 684
    },
    "socks5": {
    "subnegotiation_version": 1,
    "method": 2
    }
    });
    let cache_policy = json!({
        "optional": true,
        "default_enabled": true,
        "boolean_or_mapping": true,
        "null_uses_defaults": true,
        "disabled_retains_bounds": true,
        "fields": {
            "enabled": {"type": "boolean", "default": true},
            "max-entries": {"type": "integer", "min": 1, "max": 4096, "default": 1024},
            "min-ttl": {"type": "integer", "unit": "seconds", "min": 0, "max": 86400, "default": 0},
            "max-ttl": {"type": "integer", "unit": "seconds", "min": 1, "max": 86400, "default": 86400},
            "negative-ttl": {"type": "integer", "unit": "seconds", "min": 1, "max": 86400, "default": 60}
        },
        "constraints": ["min-ttl <= max-ttl"]
    });
    let dot_server_name = json!({
        "config_form": "tls://IP[:port]?server_name=<ASCII DNS hostname>",
        "optional_query": true,
        "default_port": 853,
        "endpoint_requirement": "numeric IP literal; no bootstrap or system lookup",
        "explicit_identity": {
            "ascii_ldh_hostname": true,
            "lowercased": true,
            "max_bytes": 253,
            "label_min_bytes": 1,
            "label_max_bytes": 63,
            "allowed_label_bytes": "ASCII alphanumeric or hyphen; no leading or trailing hyphen",
            "final_label_requires_ascii_letter": true,
            "trailing_dot_allowed": false,
            "ip_literal_allowed": false
        },
        "query_parameters_allowed": ["server_name"],
        "duplicate_or_additional_query_parameters": false,
        "omitted_query_uses_ip_identity": true,
        "verification": "existing strict rustls certificate and DNS server-name verification against the unchanged numeric peer"
    });
    let doh_bootstrap_hosts = json!({
    "config_key": "dns.bootstrap-hosts",
    "optional": true,
    "null_uses_empty": true,
    "default": {},
    "max_hosts": 32,
    "addresses_per_host": {"min": 1, "max": 8},
    "hostname": {"syntax": "bounded ASCII DNS hostname", "canonicalization": "ASCII lowercase", "trailing_dot": false, "wildcards": false, "ip_literals": false, "ports": false, "unique_ignoring_ascii_case": true},
    "addresses": {"ip_literals_only": true, "ports_allowed": false, "unique_per_host_after_canonicalization": true},
    "scope": "DoH nameserver URLs and named tls:// DoT endpoints in dns.nameserver, dns.fallback and dns.nameserver-policy",
    "effective_port": "DoH: one per hostname across all DoH lists, default 443; named DoT: each endpoint URI port, default 853",
    "identity": "DoH: URL hostname remains TLS certificate identity and HTTP Host; named DoT: URI hostname or explicit server_name is TLS identity and SNI; mappings supply socket peers only",
    "implicit_or_system_dns_bootstrap": false,
    "unused_mappings_passed_to_resolver": false,
    "scope_note": "DoH hostnames use all mapped addresses; named DoT URI hostnames require exactly one mapped IP address; numeric DoT peers are unchanged and ignore mappings keyed by server_name"
    });
    let resolver_limits = json!({
        "optional": true,
        "null_uses_defaults": true,
        "fields": {
            "request-timeout-ms": {
                "type": "integer", "unit": "milliseconds", "min": 100, "max": 30000, "default": 5000,
                "scope": "per_transport_exchange_not_end_to_end_lookup"
            },
            "max-cname-depth": {
                "type": "integer", "min": 1, "max": 32, "default": 8,
                "scope": "cname_links_followed_inside_one_upstream_answer_not_across_queries"
            }
        }
    });
    assert_eq!(
        data["full_v2"],
        json!({
            "atomic_reload": true,
            "automatic_group_selection": true,
            "automatic_groups": {
                "conditional": true,
                "kinds": ["url-test", "fallback", "load-balance"],
                "requires": {
                    "flat_direct_executable_members": true,
                    "health_url": true,
                    "lazy": {
                        "config_key": "lazy",
                        "optional": true,
                        "null_uses_default": true,
                        "default": true,
                        "modes": {
                            "false": "eager_startup_and_interval_rounds",
                            "true": "explicit_on_demand_only_no_automatic_rounds_or_timers"
                        },
                        "retains_committed_observations_until_explicit_refresh": true
                    },
                    "tolerance": 0,
                    "tolerance_ranges": {
                        "url-test": {"min": 0, "max": 255},
                        "fallback": {"min": 0, "max": 0},
                        "load-balance": {"min": 0, "max": 0}
                    },
                    "expected_status": expected_status,
                    "max_failed_times": max_failed_times,
                    "method": probe_method,
                    "headers": probe_headers,
                }
            },
            "dns": {
                "activation": {
                    "config_key": "dns.enable",
                    "default_enabled": false,
                    "requires_explicit_nameserver": true
                },
                "conditional": true,
                "executable_transports": ["udp", "tcp", "tls", "https"],
                "cache_policy": cache_policy,
                    "dot_server_name": dot_server_name,
        "resolver_limits": resolver_limits,
        "doh_bootstrap_hosts": doh_bootstrap_hosts,
                "fallback_policy": {
                    "config_key": "dns.fallback-on",
                    "default_triggers": ["transport-error", "server-failure"],
                    "explicit_triggers": ["transport-error", "server-failure", "nxdomain", "empty"],
                    "requires_explicit_fallback": true,
                    "replaces_defaults": true
                },
                "restrictions": [
                    "normal enhanced-mode only",
                    "numeric nameserver endpoints, except DoH hostnames and named tls:// DoT hostnames explicitly mapped by dns.bootstrap-hosts (DoT requires exactly one mapped IP)",
                    "plain ASCII nameserver-policy exact names, '+.' suffixes or trailing '*' literal prefixes only",
                    "dns.hosts exact names or leading '*.' suffix wildcards only",
                    "explicit fallback nameservers only; dns.fallback-on selects a non-empty distinct list of transport-error/server-failure/nxdomain/empty triggers, requires those fallback nameservers and replaces the defaults; no legacy fallback-filter or implicit negative-answer fallback; no implicit bootstrap, default-nameserver bootstrap or respect-rules routing"
                ]
            },
            "dns_enabled": true,
            "group_selection_methods": ["runtime.groups", "runtime.select_group"],
            "host_snapshot_version": 1,
            "host_snapshot_methods": ["runtime.snapshot"],
            "connection_observation_methods": ["runtime.connections"],
            "connection_close_methods": ["runtime.close_connection"],
            "health_observation_methods": ["runtime.health"],
            "health_probe_methods": ["runtime.probe_group_now"],
                "dns_cache_observation_methods": ["runtime.dns_cache_stats"],
                "dns_cache_control_methods": ["runtime.clear_dns_cache"],
                "dns_cache_expiry_methods": ["runtime.purge_expired_dns_cache"],
                "dns_cache_selective_invalidation_methods": ["runtime.invalidate_dns_host"],
                "dns_cache_subtree_invalidation_methods": ["runtime.invalidate_dns_subtree"],
                "dns_cache_type_invalidation_methods": ["runtime.invalidate_dns_host_type"],
            "inbounds": ["mixed"],
            "inbound_authentication": inbound_authentication,
            "plain_http_forwarding": plain_http_forwarding,
            "http_method_rules": http_method_rules,
            "manual_group_selection": true,
            "named_outbound_execution": true,
            "opt_in": true,
            "outbound_protocols": ["http", "socks5", "shadowsocks", "trojan", "vless"],
            "profile": "full-v2",
            "profile_key": "yone-profile",
            "tun": false,
            "udp": false
        })
    );
    assert!(!caps_omitted.contains("password") && !caps_omitted.contains("username"));
    for params in [
        r#"{}"#,
        r#"{"full_v2":true}"#,
        r#"[]"#,
        r#"1"#,
        r#"true"#,
        r#""x""#,
    ] {
        let (_, reply) = invoke(&format!(
            r#"{{"method":"core.capabilities","params":{params}}}"#
        ));
        expect_error(
            &reply,
            "INVALID_PARAMS",
            "core.capabilities takes no params",
        );
    }
}

#[test]
fn full_v2_lifecycle_reload_and_manual_selection_through_c_abi() {
    let config = full_config(ALL_MANUAL_MEMBERS);
    let created = call("runtime.create", json!({"config": config}));
    let created_data = expect_ok(&created);
    let id = created_data["runtime"]
        .as_u64()
        .expect("runtime.create returns an integer id");
    assert_eq!(created_data["summary"]["rule_count"], json!(1));

    let stopped = call("runtime.status", json!({"runtime": id}));
    let stopped_data = expect_ok(&stopped);
    assert_eq!(stopped_data["state"], json!("stopped"));
    assert!(stopped_data["mixed_address"].is_null());
    assert_eq!(stopped_data["generation"], json!(1));
    assert_zero_full_stats(&stopped_data["stats"]);
    assert_eq!(
        call("runtime.groups", json!({"runtime": id})).pointer("/data"),
        Some(&json!({"selections": {}, "generation": 1}))
    );
    // A stopped runtime already has a generation, but no published health
    // state: reading it must not start probes for the configured Auto group.
    assert_eq!(
        call("runtime.health", json!({"runtime": id})).pointer("/data"),
        Some(&json!({"generation": 1, "groups": {}}))
    );

    let started = call("runtime.start", json!({"runtime": id}));
    let started_data = expect_ok(&started);
    assert_eq!(started_data["state"], json!("running"));
    let address = started_data["mixed_address"]
        .as_str()
        .expect("running master status has a bound address")
        .to_owned();
    assert!(
        address.starts_with("127.0.0.1:"),
        "unexpected address {address}"
    );
    let bound: SocketAddr = address.parse().expect("bound address is a socket address");
    assert!(bound.ip().is_loopback());
    assert_eq!(started_data["generation"], json!(1));
    assert_zero_full_stats(&started_data["stats"]);

    // Starting while running is idempotent and keeps the same listener and
    // published generation. Status is the same full-v2 projection.
    let restarted = call("runtime.start", json!({"runtime": id}));
    assert_eq!(expect_ok(&restarted), started_data);
    let status = call("runtime.status", json!({"runtime": id}));
    assert_eq!(expect_ok(&status), started_data);
    assert_eq!(
        call("runtime.groups", json!({"runtime": id})).pointer("/data"),
        Some(&json!({"selections": {}, "generation": 1}))
    );
    // The started full-v2 snapshot exposes only automatic-group observations.
    // Names and bounded outcome fields are public; health URLs, credentials and
    // client statistics are not part of this read-only projection.
    let health_request = json!({"method": "runtime.health", "params": {"runtime": id}});
    let (health_text, health_reply) = invoke(&health_request.to_string());
    let health = expect_ok(&health_reply);
    assert_eq!(health.as_object().unwrap().len(), 2);
    assert_eq!(health["generation"], json!(1));
    let groups = health["groups"].as_object().expect("health groups object");
    assert_eq!(
        groups.keys().map(String::as_str).collect::<Vec<_>>(),
        ["Auto"]
    );
    let auto = groups["Auto"]
        .as_object()
        .expect("automatic group snapshot");
    assert_eq!(auto.len(), 3);
    assert_eq!(auto["kind"], json!("url-test"));
    assert!(auto["completed_rounds"].is_u64());
    let nodes = auto["nodes"].as_object().expect("node health observations");
    assert_eq!(
        nodes.keys().map(String::as_str).collect::<Vec<_>>(),
        ["node-http", "node-socks"]
    );
    for node in nodes.values() {
        let fields = node.as_object().expect("node health object");
        assert_eq!(fields.len(), 5);
        assert!(fields["alive"].is_boolean());
        assert!(fields["latency_ms"].is_null() || fields["latency_ms"].is_u64());
        assert!(fields["outcome"].is_string());
        assert!(fields["attempts"].is_u64());
        assert!(fields["consecutive_failures"].is_u64());
    }
    for omitted in [
        "probe.invalid",
        "synthetic-old-secret-marker",
        "colon:synthetic-user",
        "password",
        "username",
        "latency_ms_total",
        "by_node",
    ] {
        assert!(
            !health_text.contains(omitted),
            "unexpected health field or secret: {omitted}"
        );
    }

    // First manual selection has no previous value and does not advance the
    // configuration generation.
    let first = call(
        "runtime.select_group",
        json!({"runtime": id, "group": "Manual", "member": "node-socks"}),
    );
    assert_eq!(
        expect_ok(&first),
        &json!({"group": "Manual", "previous": null, "selected": "node-socks", "generation": 1})
    );
    let after_first = call("runtime.groups", json!({"runtime": id}));
    assert_eq!(
        expect_ok(&after_first),
        &json!({"selections": {"Manual": "node-socks"}, "generation": 1})
    );
    let status_after_first = call("runtime.status", json!({"runtime": id}));
    assert_eq!(expect_ok(&status_after_first), started_data);

    // Switching updates previous, is visible in groups, and is serialized
    // without changing the listener address or generation.
    let second = call(
        "runtime.select_group",
        json!({"runtime": id, "group": "Manual", "member": "node-http"}),
    );
    assert_eq!(
        expect_ok(&second),
        &json!({"group": "Manual", "previous": "node-socks", "selected": "node-http", "generation": 1})
    );
    let third = call(
        "runtime.select_group",
        json!({"runtime": id, "group": "Manual", "member": "node-socks"}),
    );
    assert_eq!(
        expect_ok(&third),
        &json!({"group": "Manual", "previous": "node-http", "selected": "node-socks", "generation": 1})
    );
    let after_third = call("runtime.groups", json!({"runtime": id}));
    assert_eq!(
        expect_ok(&after_third),
        &json!({"selections": {"Manual": "node-socks"}, "generation": 1})
    );

    // Validation failures are stable, sanitized, and leave selections and
    // generation untouched. None of these members is dialed or executed.
    expect_error(
        &call(
            "runtime.select_group",
            json!({"runtime": id, "group": "Missing", "member": "node-http"}),
        ),
        "GROUP_NOT_FOUND",
        "proxy group is not configured",
    );
    expect_error(
        &call(
            "runtime.select_group",
            json!({"runtime": id, "group": "Auto", "member": "node-http"}),
        ),
        "GROUP_KIND_UNSUPPORTED",
        "only select groups support manual runtime selection",
    );
    expect_error(
        &call(
            "runtime.select_group",
            json!({"runtime": id, "group": "Manual", "member": "node-absent"}),
        ),
        "UNKNOWN_GROUP_MEMBER",
        "selected member is not declared by this select group",
    );
    expect_error(
        &call(
            "runtime.select_group",
            json!({"runtime": id, "group": "Outer", "member": "Manual"}),
        ),
        "GROUP_NESTING_UNSUPPORTED",
        "nested groups are not executable by this runtime; select a direct node",
    );
    expect_error(
        &call(
            "runtime.select_group",
            json!({"runtime": id, "group": "Manual", "member": "node-wg"}),
        ),
        "UNSUPPORTED_OUTBOUND_TYPE",
        "selected node protocol is not executable by this runtime",
    );
    // VMess is configuration-only in core and not executable by this runtime;
    // it must be rejected before transport preflight or any fallback dial.
    expect_error(
        &call(
            "runtime.select_group",
            json!({"runtime": id, "group": "Manual", "member": "node-vmess"}),
        ),
        "UNSUPPORTED_OUTBOUND_TYPE",
        "selected node protocol is not executable by this runtime",
    );
    // A colon in the HTTP Basic username fails preflight; neither the
    // synthetic username nor the configured password marker is echoed.
    let credential_failure = call(
        "runtime.select_group",
        json!({"runtime": id, "group": "Manual", "member": "node-colon"}),
    );
    expect_error(
        &credential_failure,
        "UPSTREAM_INVALID_CREDENTIAL",
        "selected node transport or credentials are not executable by this runtime",
    );
    let rendered = credential_failure.to_string();
    for secret in [
        "colon:synthetic-user",
        "synthetic-old-secret-marker",
        "password",
    ] {
        assert!(!rendered.contains(secret), "credential leaked: {rendered}");
    }
    assert_eq!(
        call("runtime.groups", json!({"runtime": id})).pointer("/data"),
        Some(&json!({"selections": {"Manual": "node-socks"}, "generation": 1}))
    );
    assert_eq!(
        expect_ok(&call("runtime.status", json!({"runtime": id}))),
        started_data
    );

    // Strict parameter shapes reject unknown and duplicate fields before
    // touching the live runtime.
    for request in [
        json!({"method": "runtime.groups", "params": {"runtime": id, "extra": true}}).to_string(),
        json!({"method": "runtime.select_group", "params": {"runtime": id, "group": "Manual", "member": "node-http", "extra": true}}).to_string(),
    ] {
        expect_invalid_params(&invoke(&request).1);
    }
    let duplicate_group = format!(
        r#"{{"method":"runtime.select_group","params":{{"runtime":{id},"group":"Manual","group":"Manual","member":"node-http"}}}}"#
    );
    expect_invalid_params(&invoke(&duplicate_group).1);
    assert_eq!(
        call("runtime.groups", json!({"runtime": id})).pointer("/data"),
        Some(&json!({"selections": {"Manual": "node-socks"}, "generation": 1}))
    );

    // Reload validation failures are ordered and atomic. The malformed
    // candidate's marker never appears in the sanitized error.
    let malformed = "yone-profile: full-v2\nmode: rule\nmixed-port: 0\nbind-address: 127.0.0.1\nrules: [unterminated-secret-reload-marker\n";
    let malformed_reply = call(
        "runtime.reload",
        json!({"runtime": id, "config": malformed}),
    );
    assert_eq!(malformed_reply["ok"], json!(false));
    let malformed_error = malformed_reply["error"].as_object().expect("error object");
    assert_eq!(malformed_error.len(), 2);
    assert_eq!(malformed_error["code"], json!("RELOAD_INVALID_CONFIG"));
    let malformed_message = malformed_error["message"].as_str().unwrap();
    assert!(
        malformed_message.starts_with("candidate configuration rejected: "),
        "unexpected message {malformed_message}"
    );
    assert!(!malformed_reply
        .to_string()
        .contains("unterminated-secret-reload-marker"));
    assert_eq!(
        expect_ok(&call("runtime.status", json!({"runtime": id}))),
        started_data
    );
    expect_error(
        &call(
            "runtime.reload",
            json!({"runtime": id, "config": LEGACY_CONFIG}),
        ),
        "RELOAD_INVALID_CONFIG",
        "candidate configuration rejected: FULL_PROFILE_REQUIRED",
    );

    let base = full_config(ALL_MANUAL_MEMBERS);
    let immutable_candidates = [
        base.replace("bind-address: 127.0.0.1", "bind-address: 127.0.0.2"),
        base.replace("mixed-port: 0", "mixed-port: 12345"),
        base.replace("log-level: info", "log-level: debug"),
    ];
    for candidate in immutable_candidates {
        assert_ne!(candidate, base);
        expect_error(
            &call(
                "runtime.reload",
                json!({"runtime": id, "config": candidate}),
            ),
            "RELOAD_IMMUTABLE_FIELD",
            "bind-address, mixed-port and log-level cannot change while running",
        );
    }
    let dns_candidate = base.replace("rules:\n", "dns:\n  enable: true\nrules:\n");
    expect_error(
        &call(
            "runtime.reload",
            json!({"runtime": id, "config": dns_candidate}),
        ),
        "RELOAD_INVALID_CONFIG",
        "candidate configuration rejected: UNSUPPORTED_PROFILE_FEATURE",
    );
    assert_eq!(
        expect_ok(&call("runtime.status", json!({"runtime": id}))),
        started_data
    );
    assert_eq!(
        call("runtime.groups", json!({"runtime": id})).pointer("/data"),
        Some(&json!({"selections": {"Manual": "node-socks"}, "generation": 1}))
    );

    // Successful reload advances generation; a selection still valid in the
    // candidate survives.
    let reloaded = call("runtime.reload", json!({"runtime": id, "config": base}));
    assert_eq!(
        expect_ok(&reloaded),
        &json!({"previous_generation": 1, "generation": 2})
    );
    let status_gen2 = call("runtime.status", json!({"runtime": id}));
    assert_eq!(status_gen2["data"]["state"], json!("running"));
    assert_eq!(status_gen2["data"]["mixed_address"], json!(address));
    assert_eq!(status_gen2["data"]["generation"], json!(2));
    assert_zero_full_stats(&status_gen2["data"]["stats"]);
    assert_eq!(
        call("runtime.groups", json!({"runtime": id})).pointer("/data"),
        Some(&json!({"selections": {"Manual": "node-socks"}, "generation": 2}))
    );
    let health_gen2 = call("runtime.health", json!({"runtime": id}));
    assert_eq!(health_gen2.pointer("/data/generation"), Some(&json!(2)));
    assert!(health_gen2
        .pointer("/data/groups/Auto/nodes/node-http")
        .is_some());

    // A successful reload that removes the selected member prunes the stale
    // manual selection while advancing generation exactly once.
    let without_socks = full_config("node-http, node-colon, node-vmess, node-wg");
    let reloaded_again = call(
        "runtime.reload",
        json!({"runtime": id, "config": without_socks}),
    );
    assert_eq!(
        expect_ok(&reloaded_again),
        &json!({"previous_generation": 2, "generation": 3})
    );
    let status_gen3 = call("runtime.status", json!({"runtime": id}));
    assert_eq!(status_gen3["data"]["state"], json!("running"));
    assert_eq!(status_gen3["data"]["generation"], json!(3));
    assert_eq!(
        call("runtime.groups", json!({"runtime": id})).pointer("/data"),
        Some(&json!({"selections": {}, "generation": 3}))
    );

    // Stopping is idempotent, retains generation/stat accounting, and drops
    // the listener. Stop while stopped then matches the prior stopped status.
    let stopped_reply = call("runtime.stop", json!({"runtime": id}));
    let stopped_again = call("runtime.stop", json!({"runtime": id}));
    assert_eq!(stopped_again, stopped_reply);
    let final_stopped = expect_ok(&stopped_reply);
    assert_eq!(final_stopped["state"], json!("stopped"));
    assert!(final_stopped["mixed_address"].is_null());
    assert_eq!(final_stopped["generation"], json!(3));
    assert_zero_full_stats(&final_stopped["stats"]);
    assert_eq!(
        call("runtime.groups", json!({"runtime": id})).pointer("/data"),
        Some(&json!({"selections": {}, "generation": 3}))
    );
    expect_error(
        &call("runtime.reload", json!({"runtime": id, "config": base})),
        "RELOAD_NOT_RUNNING",
        "configuration reload requires a running engine",
    );

    let destroyed = call("runtime.destroy", json!({"runtime": id}));
    let destroyed_data = expect_ok(&destroyed);
    assert_eq!(destroyed_data["runtime"], json!(id));
    assert_eq!(destroyed_data["destroyed"], json!(true));
    assert_eq!(&destroyed_data["final_status"], final_stopped);
    let not_found_message = format!("no runtime with id {id}");
    for method_params in [
        json!({"runtime": id}),
        json!({"runtime": id, "group": "Manual", "member": "node-http"}),
    ] {
        // runtime.status/start/stop/groups take only runtime; select_group
        // takes the extra pair. Only matching shapes reach the lookup.
        let method = if method_params.get("group").is_some() {
            "runtime.select_group"
        } else {
            "runtime.groups"
        };
        expect_error(
            &call(method, method_params),
            "RUNTIME_NOT_FOUND",
            &not_found_message,
        );
    }
    for method in ["runtime.status", "runtime.start", "runtime.stop"] {
        expect_error(
            &call(method, json!({"runtime": id})),
            "RUNTIME_NOT_FOUND",
            &not_found_message,
        );
    }
    expect_error(
        &call("runtime.reload", json!({"runtime": id, "config": base})),
        "RUNTIME_NOT_FOUND",
        &not_found_message,
    );
    expect_error(
        &call("runtime.health", json!({"runtime": id})),
        "RUNTIME_NOT_FOUND",
        &not_found_message,
    );
    // The full listener socket was released by destroy.
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        match TcpListener::bind(bound) {
            Ok(listener) => {
                drop(listener);
                break;
            }
            Err(error) if Instant::now() < deadline => {
                let _ = error;
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(error) => panic!("destroyed runtime kept listener {bound}: {error}"),
        }
    }
}

#[test]
fn legacy_profile_keeps_lifecycle_and_rejects_group_methods_as_unsupported() {
    let created = call("runtime.create", json!({"config": LEGACY_CONFIG}));
    let created_data = expect_ok(&created);
    let id = created_data["runtime"]
        .as_u64()
        .expect("runtime.create returns an integer id");
    assert_eq!(created_data["summary"]["rule_count"], json!(2));

    let legacy_stopped = json!({
        "ok": true,
        "data": {
            "mixed_address": null,
            "state": "stopped",
            "stats": {
                "accepted": 0,
                "active": 0,
                "bytes_down": 0,
                "bytes_up": 0,
                "cancelled": 0,
                "direct": 0,
                "failed": 0,
                "rejected": 0,
                "unsupported": 0
            }
        }
    });
    assert_eq!(
        call("runtime.status", json!({"runtime": id})),
        legacy_stopped
    );

    // Legacy explain and status projections stay on the facade's legacy arm.
    let explained = call(
        "runtime.explain",
        json!({"runtime": id, "host": "blocked.invalid", "port": 443}),
    );
    assert_eq!(explained["data"]["action"], json!("REJECT"));
    assert_eq!(explained["data"]["target"], json!("REJECT"));
    assert_eq!(
        explained["data"]["rule"],
        json!("DOMAIN-SUFFIX,blocked.invalid,REJECT")
    );

    let groups_message = "runtime.groups requires yone-profile: full-v2";
    let health_message = "runtime.health requires yone-profile: full-v2";
    let select_message = "manual group selection requires yone-profile: full-v2";
    expect_error(
        &call("runtime.groups", json!({"runtime": id})),
        "UNSUPPORTED_PROFILE_FEATURE",
        groups_message,
    );
    // Health observations are full-v2 only for both stopped and running handles.
    expect_error(
        &call("runtime.health", json!({"runtime": id})),
        "UNSUPPORTED_PROFILE_FEATURE",
        health_message,
    );
    expect_error(
        &call(
            "runtime.select_group",
            json!({"runtime": id, "group": "Manual", "member": "node-http"}),
        ),
        "UNSUPPORTED_PROFILE_FEATURE",
        select_message,
    );

    let started = call("runtime.start", json!({"runtime": id}));
    let started_data = expect_ok(&started);
    assert_eq!(started_data["state"], json!("running"));
    let address = started_data["mixed_address"]
        .as_str()
        .expect("legacy address");
    assert!(address.starts_with("127.0.0.1:"));
    let running_keys: Vec<&str> = started_data
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(running_keys, vec!["mixed_address", "state", "stats"]);
    let running_stats = started_data["stats"].as_object().unwrap();
    assert_eq!(
        running_stats.len(),
        9,
        "legacy status never gains full fields"
    );
    assert!(!running_stats.contains_key("reject_drop"));
    assert!(!running_stats.contains_key("by_node"));

    // Both additive group methods remain unsupported while running and do
    // not alter legacy status or capture a full-v2 facade arm.
    expect_error(
        &call("runtime.groups", json!({"runtime": id})),
        "UNSUPPORTED_PROFILE_FEATURE",
        groups_message,
    );
    // Health observations are full-v2 only for both stopped and running handles.
    expect_error(
        &call("runtime.health", json!({"runtime": id})),
        "UNSUPPORTED_PROFILE_FEATURE",
        health_message,
    );
    expect_error(
        &call(
            "runtime.select_group",
            json!({"runtime": id, "group": "Manual", "member": "node-http"}),
        ),
        "UNSUPPORTED_PROFILE_FEATURE",
        select_message,
    );
    assert_eq!(
        expect_ok(&call("runtime.status", json!({"runtime": id}))),
        started_data
    );

    let stopped = call("runtime.stop", json!({"runtime": id}));
    assert_eq!(stopped, legacy_stopped);
    let destroyed = call("runtime.destroy", json!({"runtime": id}));
    let destroyed_data = expect_ok(&destroyed);
    assert_eq!(destroyed_data["runtime"], json!(id));
    assert_eq!(destroyed_data["destroyed"], json!(true));
    assert_eq!(&destroyed_data["final_status"], &legacy_stopped["data"]);
    let not_found = format!("no runtime with id {id}");
    for method in ["runtime.status", "runtime.stop"] {
        expect_error(
            &call(method, json!({"runtime": id})),
            "RUNTIME_NOT_FOUND",
            &not_found,
        );
    }
    expect_error(
        &call("runtime.groups", json!({"runtime": id})),
        "RUNTIME_NOT_FOUND",
        &not_found,
    );
    expect_error(
        &call("runtime.health", json!({"runtime": id})),
        "RUNTIME_NOT_FOUND",
        &not_found,
    );
    expect_error(
        &call(
            "runtime.select_group",
            json!({"runtime": id, "group": "Manual", "member": "node-http"}),
        ),
        "RUNTIME_NOT_FOUND",
        &not_found,
    );
}

#[test]
fn group_methods_reject_malformed_params_and_unknown_runtimes() {
    let bad_groups_requests = [
        r#"{"method":"runtime.groups"}"#.to_owned(),
        r#"{"method":"runtime.groups","params":null}"#.to_owned(),
        r#"{"method":"runtime.groups","params":[]}"#.to_owned(),
        r#"{"method":"runtime.groups","params":"text"}"#.to_owned(),
        r#"{"method":"runtime.groups","params":1}"#.to_owned(),
        r#"{"method":"runtime.groups","params":true}"#.to_owned(),
        r#"{"method":"runtime.groups","params":{}}"#.to_owned(),
        r#"{"method":"runtime.groups","params":{"runtime":"1"}}"#.to_owned(),
        r#"{"method":"runtime.groups","params":{"runtime":-1}}"#.to_owned(),
        r#"{"method":"runtime.groups","params":{"runtime":1.5}}"#.to_owned(),
        r#"{"method":"runtime.groups","params":{"runtime":true}}"#.to_owned(),
        r#"{"method":"runtime.groups","params":{"runtime":null}}"#.to_owned(),
        r#"{"method":"runtime.groups","params":{"runtime":1,"extra":true}}"#.to_owned(),
        r#"{"method":"runtime.groups","params":{"runtime":1,"runtime":1}}"#.to_owned(),
        r#"{"method":"runtime.groups","params":{"runtime":1,"run\u0074ime":1}}"#.to_owned(),
        r#"{"method":"runtime.groups","params":[1]}"#.to_owned(),
    ];
    for request in &bad_groups_requests {
        expect_invalid_params(&invoke(request).1);
        // runtime.health uses the identical strict runtime-id parameter shape.
        expect_invalid_params(&invoke(&request.replacen("runtime.groups", "runtime.health", 1)).1);
    }

    let bad_select_requests = [
        r#"{"method":"runtime.select_group"}"#.to_owned(),
        r#"{"method":"runtime.select_group","params":null}"#.to_owned(),
        r#"{"method":"runtime.select_group","params":[]}"#.to_owned(),
        r#"{"method":"runtime.select_group","params":"text"}"#.to_owned(),
        r#"{"method":"runtime.select_group","params":1}"#.to_owned(),
        r#"{"method":"runtime.select_group","params":true}"#.to_owned(),
        r#"{"method":"runtime.select_group","params":{}}"#.to_owned(),
        r#"{"method":"runtime.select_group","params":[1,"Manual","node-http"]}"#.to_owned(),
        r#"{"method":"runtime.select_group","params":{"runtime":1}}"#.to_owned(),
        r#"{"method":"runtime.select_group","params":{"runtime":1,"group":"Manual"}}"#.to_owned(),
        r#"{"method":"runtime.select_group","params":{"group":"Manual","member":"node-http"}}"#.to_owned(),
        r#"{"method":"runtime.select_group","params":{"runtime":1,"group":"Manual","member":"node-http","extra":true}}"#.to_owned(),
        r#"{"method":"runtime.select_group","params":{"runtime":"1","group":"Manual","member":"node-http"}}"#.to_owned(),
        r#"{"method":"runtime.select_group","params":{"runtime":-1,"group":"Manual","member":"node-http"}}"#.to_owned(),
        r#"{"method":"runtime.select_group","params":{"runtime":1.5,"group":"Manual","member":"node-http"}}"#.to_owned(),
        r#"{"method":"runtime.select_group","params":{"runtime":null,"group":"Manual","member":"node-http"}}"#.to_owned(),
        r#"{"method":"runtime.select_group","params":{"runtime":1,"group":null,"member":"node-http"}}"#.to_owned(),
        r#"{"method":"runtime.select_group","params":{"runtime":1,"group":7,"member":"node-http"}}"#.to_owned(),
        r#"{"method":"runtime.select_group","params":{"runtime":1,"group":true,"member":"node-http"}}"#.to_owned(),
        r#"{"method":"runtime.select_group","params":{"runtime":1,"group":["Manual"],"member":"node-http"}}"#.to_owned(),
        r#"{"method":"runtime.select_group","params":{"runtime":1,"group":"Manual","member":null}}"#.to_owned(),
        r#"{"method":"runtime.select_group","params":{"runtime":1,"group":"Manual","member":7}}"#.to_owned(),
        r#"{"method":"runtime.select_group","params":{"runtime":1,"group":"Manual","member":false}}"#.to_owned(),
        r#"{"method":"runtime.select_group","params":{"runtime":1,"group":"Manual","member":["node-http"]}}"#.to_owned(),
        r#"{"method":"runtime.select_group","params":{"runtime":1,"group":"Manual","member":{"name":"node-http"}}}"#.to_owned(),
        r#"{"method":"runtime.select_group","params":{"runtime":1,"runtime":1,"group":"Manual","member":"node-http"}}"#.to_owned(),
        r#"{"method":"runtime.select_group","params":{"runtime":1,"group":"Manual","group":"Manual","member":"node-http"}}"#.to_owned(),
        r#"{"method":"runtime.select_group","params":{"runtime":1,"group":"Manual","member":"node-http","member":"node-socks"}}"#.to_owned(),
        r#"{"method":"runtime.select_group","params":{"runtime":1,"group":"Manual","gr\u006fup":"Manual","member":"node-http"}}"#.to_owned(),
        r#"{"method":"runtime.select_group","params":{"runtime":1,"group":"Manual","member":"node-http","mem\u0062er":"node-socks"}}"#.to_owned(),
    ];
    for request in bad_select_requests {
        expect_invalid_params(&invoke(&request).1);
    }

    // Any malformed request above failed decoding before runtime lookup;
    // valid shapes for nonexistent ids reach only the registry and report
    // the stable not-found error.
    expect_error(
        &call("runtime.groups", json!({"runtime": u64::MAX})),
        "RUNTIME_NOT_FOUND",
        &format!("no runtime with id {}", u64::MAX),
    );
    expect_error(
        &call("runtime.health", json!({"runtime": u64::MAX})),
        "RUNTIME_NOT_FOUND",
        &format!("no runtime with id {}", u64::MAX),
    );
    expect_error(
        &call(
            "runtime.select_group",
            json!({"runtime": u64::MAX, "group": "Manual", "member": "node-http"}),
        ),
        "RUNTIME_NOT_FOUND",
        &format!("no runtime with id {}", u64::MAX),
    );
}
