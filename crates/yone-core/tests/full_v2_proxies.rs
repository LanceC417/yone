use std::net::IpAddr;
use yone_core::*;

const WG_KEY: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
const WG_ZERO_KEY: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

fn parse_with_rules(extra: &str, rules: &[&str]) -> Result<Config, ConfigError> {
    let mut yaml = String::from("yone-profile: full-v2\nmode: rule\n");
    yaml.push_str(extra);
    if !yaml.ends_with('\n') {
        yaml.push('\n');
    }
    yaml.push_str("rules:\n");
    for rule in rules {
        yaml.push_str("  - ");
        yaml.push_str(&serde_json::to_string(rule).unwrap());
        yaml.push('\n');
    }
    parse_config(&yaml)
}

fn parse_extra(extra: &str) -> Result<Config, ConfigError> {
    parse_with_rules(extra, &["MATCH,DIRECT"])
}

fn expect_extra_code(extra: &str, code: &str) -> ConfigError {
    let err = parse_extra(extra).expect_err("config must be rejected");
    assert_eq!(
        err.code, code,
        "unexpected error: {}: {}",
        err.code, err.message
    );
    err
}

#[test]
fn proxy_profiles_expose_strict_options_and_vmess_is_config_only() {
    let extra = r#"
proxies:
  - name: hop-http
    type: http
    server: Proxy.Example
    port: 8080
    username: alice-http
    password: pw-http-1
    tls: true
    sni: edge.example
    alpn: [h2, http/1.1]
  - name: hop-socks
    type: socks5
    server: 2001:db8::1
    port: 1080
  - name: hop-ss
    type: ss
    server: 192.0.2.10
    port: 8388
    cipher: 2022-blake3-aes-128-gcm
    password: pw-ss-3
  - name: hop-vmess
    type: vmess
    server: vmess.example
    port: 443
    uuid: 12345678-1234-ABCD-9ABC-1234567890AB
    alterId: 0
    cipher: aes-128-gcm
    tls: true
    alpn: [h2]
    network: ws
    ws-opts:
      path: /ws-endpoint
      headers:
        Host: cdn.example
        X-Custom: opaque-header-value
  - name: hop-vless
    type: vless
    server: 192.0.2.20
    port: 443
    uuid: 12345678-1234-4abc-8abc-1234567890ab
    flow: xtls-rprx-vision
    tls:
      enabled: true
      sni: vless.example
      alpn: [h2, http/1.1]
    network: tcp
  - name: hop-trojan
    type: trojan
    server: trojan.example
    port: 443
    password: pw-trojan-6
    sni: trojan.example
    network: grpc
    grpc-opts:
      grpc-service-name: grpc-service
  - name: hop-h2
    type: vless
    server: h2.example
    port: 8443
    uuid: 12345678-1234-4abc-8abc-1234567890ab
    tls: {enable: true, sni: h2.example}
    network: h2
    h2-opts:
      host: [h2.example]
      path: /h2-path
"#;
    let rules = [
        "DOMAIN,vmess.example,hop-vmess",
        "DOMAIN,vless.example,hop-vless",
        "MATCH,hop-http",
    ];
    let config =
        parse_with_rules(extra, &rules).unwrap_or_else(|e| panic!("{}: {}", e.code, e.message));
    let nodes = config.proxy_nodes();
    assert_eq!(nodes.len(), 7);
    assert_eq!(
        nodes.iter().map(ProxyNode::name).collect::<Vec<_>>(),
        [
            "hop-http",
            "hop-socks",
            "hop-ss",
            "hop-vmess",
            "hop-vless",
            "hop-trojan",
            "hop-h2"
        ]
    );
    assert_eq!(
        nodes
            .iter()
            .filter(|node| node.is_executable())
            .map(|node| node.name())
            .collect::<Vec<_>>(),
        [
            "hop-http",
            "hop-socks",
            "hop-ss",
            "hop-vless",
            "hop-trojan",
            "hop-h2"
        ]
    );
    let vmess_node = config.proxy_node("hop-vmess").unwrap();
    assert_eq!(vmess_node.kind(), "vmess");
    assert!(!vmess_node.is_executable());
    assert!(!vmess_node.protocol().is_executable());
    assert!(matches!(vmess_node.protocol(), ProtocolProfile::Vmess(_)));
    let node = config.proxy_node("hop-http").unwrap();
    assert_eq!(
        (node.server(), node.port(), node.kind()),
        ("proxy.example", 8080, "http")
    );
    match node.protocol() {
        ProtocolProfile::Http(o) => {
            assert_eq!(o.username.as_ref().unwrap().expose_secret(), "alice-http");
            assert_eq!(o.password.as_ref().unwrap().expose_secret(), "pw-http-1");
            assert!(o.tls.enabled);
            assert_eq!(o.tls.sni.as_deref(), Some("edge.example"));
            assert_eq!(o.tls.alpn, ["h2", "http/1.1"]);
            assert!(!o.tls.skip_cert_verify());
        }
        other => panic!("wrong protocol: {other:?}"),
    }
    match config.proxy_node("hop-socks").unwrap().protocol() {
        ProtocolProfile::Socks5(o) => {
            assert!(o.username.is_none() && o.password.is_none());
            assert!(!o.tls.enabled);
        }
        other => panic!("wrong protocol: {other:?}"),
    }
    match config.proxy_node("hop-ss").unwrap().protocol() {
        ProtocolProfile::Ss(o) => {
            assert_eq!(o.cipher, SsCipher::Aes128Gcm2022);
            assert_eq!(o.cipher.as_str(), "2022-blake3-aes-128-gcm");
            assert_eq!(o.password.expose_secret(), "pw-ss-3");
        }
        other => panic!("wrong protocol: {other:?}"),
    }
    let vmess = config.proxy_node("hop-vmess").unwrap();
    assert_eq!(
        vmess.protocol().uuid(),
        Some("12345678-1234-abcd-9abc-1234567890ab")
    );
    assert_eq!(vmess.protocol().password(), None);
    match vmess.protocol() {
        ProtocolProfile::Vmess(o) => {
            assert_eq!(
                o.uuid.expose_secret(),
                "12345678-1234-abcd-9abc-1234567890ab"
            );
            assert_eq!(o.alter_id, 0);
            assert_eq!(o.security, VmessSecurity::Aes128Gcm);
            assert!(o.tls.enabled);
            assert_eq!(o.tls.alpn, ["h2"]);
            assert_eq!(o.transport, Transport::Ws);
            let ws = o.ws.as_ref().unwrap();
            assert_eq!(ws.path, "/ws-endpoint");
            assert_eq!(
                ws.headers.get("Host").map(String::as_str),
                Some("cdn.example")
            );
            assert!(o.grpc.is_none() && o.h2.is_none());
        }
        other => panic!("wrong protocol: {other:?}"),
    }
    match config.proxy_node("hop-vless").unwrap().protocol() {
        ProtocolProfile::Vless(o) => {
            assert_eq!(o.flow, VlessFlow::XtlsRprxVision);
            assert_eq!(o.transport, Transport::Tcp);
            assert!(o.tls.enabled);
            assert_eq!(o.tls.sni.as_deref(), Some("vless.example"));
            assert_eq!(o.tls.alpn, ["h2", "http/1.1"]);
        }
        other => panic!("wrong protocol: {other:?}"),
    }
    let trojan = config.proxy_node("hop-trojan").unwrap();
    assert_eq!(trojan.protocol().password(), Some("pw-trojan-6"));
    match trojan.protocol() {
        ProtocolProfile::Trojan(o) => {
            assert_eq!(o.password.expose_secret(), "pw-trojan-6");
            assert!(o.tls.enabled);
            assert_eq!(o.tls.sni.as_deref(), Some("trojan.example"));
            assert_eq!(o.transport, Transport::Grpc);
            assert_eq!(o.grpc.as_ref().unwrap().service_name, "grpc-service");
            assert!(o.ws.is_none());
        }
        other => panic!("wrong protocol: {other:?}"),
    }
    match config.proxy_node("hop-h2").unwrap().protocol() {
        ProtocolProfile::Vless(o) => {
            assert_eq!(o.transport, Transport::H2);
            let h2 = o.h2.as_ref().unwrap();
            assert_eq!(h2.host, ["h2.example"]);
            assert_eq!(h2.path, "/h2-path");
            assert!(o.ws.is_none() && o.grpc.is_none());
        }
        other => panic!("wrong protocol: {other:?}"),
    }
    let vless_ctx = RouteContext::new("vless.example", 443);
    let vless_decision = config.decide_context(&vless_ctx).unwrap();
    assert_eq!(vless_decision.target, "hop-vless");
    match config
        .resolve_context_plan(&vless_ctx, &vless_decision, &GroupInput::new())
        .unwrap()
    {
        ProfileRoutePlan::NamedProxy(n) => assert_eq!(n.name(), "hop-vless"),
        other => panic!("expected executable Vless named proxy plan, got {other:?}"),
    }
    let vmess_ctx = RouteContext::new("vmess.example", 443);
    let vmess_decision = config.decide_context(&vmess_ctx).unwrap();
    assert_eq!(vmess_decision.action, ProfileAction::NamedProxy);
    assert_eq!(vmess_decision.target, "hop-vmess");
    match config.resolve_context_plan(&vmess_ctx, &vmess_decision, &GroupInput::new()) {
        Err(err) => assert_eq!(err.code, "UNSUPPORTED_OUTBOUND_TYPE"),
        Ok(plan) => panic!("VMess must never resolve to an executable plan: {plan:?}"),
    }
    match config.route_context_plan(&vmess_ctx, &GroupInput::new()) {
        Err(err) => assert_eq!(err.code, "UNSUPPORTED_OUTBOUND_TYPE"),
        Ok(plan) => panic!("VMess must never route to an executable plan: {plan:?}"),
    }
    let direct_ctx = RouteContext::new("elsewhere.test", 443);
    match config
        .route_context_plan(&direct_ctx, &GroupInput::new())
        .unwrap()
    {
        ProfileRoutePlan::NamedProxy(n) => assert_eq!(n.name(), "hop-http"),
        other => panic!("expected named proxy plan, got {other:?}"),
    }
}

#[test]
fn vmess_never_resolves_to_named_proxy_or_executable_group_plan() {
    let extra = r#"
proxies:
  - name: vmess-hop
    type: vmess
    server: vmess.example
    port: 443
    uuid: 12345678-1234-4abc-8abc-1234567890ab
  - name: fallback-http
    type: http
    server: http.example
    port: 8080
proxy-groups:
  - name: VSelect
    type: select
    proxies: [vmess-hop]
  - name: VAuto
    type: url-test
    proxies: [vmess-hop]
    url: https://probe.example/204
    interval: 300
    timeout: 5
  - name: VRelay
    type: relay
    proxies: [vmess-hop, fallback-http]
"#;
    let rules = [
        "DOMAIN,select.example,VSelect",
        "DOMAIN,auto.example,VAuto",
        "DOMAIN,relay.example,VRelay",
        "MATCH,DIRECT",
    ];
    let config =
        parse_with_rules(extra, &rules).unwrap_or_else(|e| panic!("{}: {}", e.code, e.message));
    let vmess = config.proxy_node("vmess-hop").unwrap();
    assert_eq!(vmess.kind(), "vmess");
    assert!(!vmess.is_executable());
    assert!(!vmess.protocol().is_executable());
    assert_eq!(
        vmess.protocol().uuid(),
        Some("12345678-1234-4abc-8abc-1234567890ab")
    );
    assert!(config.proxy_node("fallback-http").unwrap().is_executable());

    let candidates = config.group_candidates("VSelect").unwrap();
    assert_eq!(candidates.nodes.len(), 1);
    assert_eq!(candidates.nodes[0].name(), "vmess-hop");
    assert!(!candidates.nodes[0].is_executable());

    let input = GroupInput::new().with_health("vmess-hop", true, 5);
    for (group, host, target) in [
        ("VSelect", "select.example", "VSelect"),
        ("VAuto", "auto.example", "VAuto"),
        ("VRelay", "relay.example", "VRelay"),
    ] {
        match config.plan_group(group, &input) {
            Err(err) => assert_eq!(err.code, "UNSUPPORTED_OUTBOUND_TYPE", "group {group}"),
            Ok(plan) => panic!("VMess group {group} must not yield an executable plan: {plan:?}"),
        }
        let ctx = RouteContext::new(host, 443);
        let decision = config.decide_context(&ctx).unwrap();
        assert_eq!(decision.action, ProfileAction::NamedProxy);
        assert_eq!(decision.target, target);
        match config.resolve_context_plan(&ctx, &decision, &input) {
            Err(err) => assert_eq!(err.code, "UNSUPPORTED_OUTBOUND_TYPE", "group {group}"),
            Ok(plan) => panic!("VMess group {group} must not resolve to NamedProxy: {plan:?}"),
        }
        match config.route_context_plan(&ctx, &input) {
            Err(err) => assert_eq!(err.code, "UNSUPPORTED_OUTBOUND_TYPE", "group {group}"),
            Ok(plan) => panic!("VMess group {group} must not route to NamedProxy: {plan:?}"),
        }
    }
}

#[test]
fn config_only_protocols_parse_and_are_refused_by_plans() {
    let extra = r#"
proxies:
  - name: hop-wg
    type: wireguard
    server: 192.0.2.30
    port: 51820
    private-key: AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=
    preshared-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
    ip: 10.0.0.2
    ipv6: fd00::2
    reserved: [1, 2, 255]
    mtu: 1420
    udp: true
  - name: hop-hy
    type: hysteria2
    server: hy.example
    port: 443
    password: pw-hy-2
    sni: hy.example
    alpn: [h3]
    obfs: salamander
    obfs-password: obfs-pw-3
  - name: hop-tu
    type: tuic
    server: tu.example
    port: 443
    uuid: 12345678-1234-4abc-8abc-1234567890ab
    password: pw-tu-4
    sni: tu.example
    alpn: [h3]
    congestion-controller: new_reno
  - name: hop-any
    type: anytls
    server: any.example
    port: 443
    password: pw-any-5
    sni: any.example
"#;
    let rules = [
        "DOMAIN,wg.example,hop-wg",
        "DOMAIN,hy.example,hop-hy",
        "DOMAIN,tu.example,hop-tu",
        "DOMAIN,any.example,hop-any",
        "DOMAIN,direct.example,DIRECT",
        "DOMAIN,reject.example,REJECT",
        "DOMAIN,drop.example,REJECT-DROP",
        "MATCH,hop-wg",
    ];
    let c = parse_with_rules(extra, &rules).unwrap_or_else(|e| panic!("{}: {}", e.code, e.message));
    assert_eq!(c.proxy_nodes().len(), 4);
    assert!(c.proxy_nodes().iter().all(|n| !n.is_executable()));
    assert!(matches!(
        c.proxy_node("hop-wg").unwrap().protocol(),
        ProtocolProfile::Wireguard(_)
    ));
    assert!(matches!(
        c.proxy_node("hop-hy").unwrap().protocol(),
        ProtocolProfile::Hysteria2(_)
    ));
    assert!(matches!(
        c.proxy_node("hop-tu").unwrap().protocol(),
        ProtocolProfile::Tuic(_)
    ));
    assert!(matches!(
        c.proxy_node("hop-any").unwrap().protocol(),
        ProtocolProfile::Anytls(_)
    ));
    match c.proxy_node("hop-wg").unwrap().protocol() {
        ProtocolProfile::Wireguard(o) => {
            assert_eq!(o.private_key.expose_secret(), WG_KEY);
            assert_eq!(
                o.preshared_key.as_ref().unwrap().expose_secret(),
                WG_ZERO_KEY
            );
            assert_eq!(o.local_ip, Some("10.0.0.2".parse::<IpAddr>().unwrap()));
            assert_eq!(o.local_ipv6, Some("fd00::2".parse::<IpAddr>().unwrap()));
            assert_eq!(o.reserved, Some([1, 2, 255]));
            assert_eq!(o.mtu, 1420);
            assert!(o.udp);
            assert!(c.proxy_node("hop-wg").unwrap().protocol().tls().is_none());
        }
        other => panic!("wrong protocol: {other:?}"),
    }
    match c.proxy_node("hop-hy").unwrap().protocol() {
        ProtocolProfile::Hysteria2(o) => {
            assert_eq!(o.password.expose_secret(), "pw-hy-2");
            assert_eq!(o.obfs.as_deref(), Some("salamander"));
            assert_eq!(
                o.obfs_password.as_ref().unwrap().expose_secret(),
                "obfs-pw-3"
            );
            assert!(o.tls.enabled);
            assert_eq!(o.tls.sni.as_deref(), Some("hy.example"));
            assert_eq!(o.tls.alpn, ["h3"]);
        }
        other => panic!("wrong protocol: {other:?}"),
    }
    match c.proxy_node("hop-tu").unwrap().protocol() {
        ProtocolProfile::Tuic(o) => {
            assert_eq!(o.congestion_controller, TuicCongestion::NewReno);
            assert_eq!(
                o.uuid.expose_secret(),
                "12345678-1234-4abc-8abc-1234567890ab"
            );
            assert_eq!(o.password.expose_secret(), "pw-tu-4");
            assert!(o.tls.enabled);
        }
        other => panic!("wrong protocol: {other:?}"),
    }
    match c.proxy_node("hop-any").unwrap().protocol() {
        ProtocolProfile::Anytls(o) => {
            assert_eq!(o.password.expose_secret(), "pw-any-5");
            assert!(o.tls.enabled);
            assert_eq!(o.tls.sni.as_deref(), Some("any.example"));
        }
        other => panic!("wrong protocol: {other:?}"),
    }
    for (host, target) in [
        ("wg.example", "hop-wg"),
        ("hy.example", "hop-hy"),
        ("tu.example", "hop-tu"),
        ("any.example", "hop-any"),
        ("unmatched.example", "hop-wg"),
    ] {
        let ctx = RouteContext::new(host, 443);
        let d = c.decide_context(&ctx).unwrap();
        assert_eq!(
            (d.action, d.target.as_str()),
            (ProfileAction::NamedProxy, target)
        );
        let err = c
            .resolve_context_plan(&ctx, &d, &GroupInput::new())
            .unwrap_err();
        assert_eq!(
            err.code, "UNSUPPORTED_OUTBOUND_TYPE",
            "host {host}: {}",
            err.message
        );
    }
    for (host, expected) in [
        ("direct.example", ProfileRoutePlan::Direct),
        ("reject.example", ProfileRoutePlan::Reject),
        ("drop.example", ProfileRoutePlan::RejectDrop),
    ] {
        let plan = c
            .route_context_plan(&RouteContext::new(host, 443), &GroupInput::new())
            .unwrap();
        assert_eq!(plan, expected);
    }
}

#[test]
fn proxy_debug_and_errors_never_render_secrets() {
    let secrets = [
        "HTTP-PASS-SECRET-71",
        "HTTP-USER-SECRET-72",
        "SS-PASS-SECRET-73",
        "HEADER-VALUE-SECRET-74",
        "TROJAN-PASS-SECRET-75",
        "VMESS-UUID-76",
        "HY-OBFS-SECRET-77",
    ];
    let extra = r#"
proxies:
  - name: red-http
    type: http
    server: red.example
    port: 8080
    username: HTTP-USER-SECRET-72
    password: HTTP-PASS-SECRET-71
    tls: {enable: true, sni: red.example, skip-cert-verify: false}
  - name: red-ss
    type: ss
    server: red.example
    port: 8388
    cipher: aes-256-gcm
    password: SS-PASS-SECRET-73
  - name: red-ws
    type: vmess
    server: red.example
    port: 443
    uuid: 12345678-1234-4abc-8abc-1234567890ab
    alter-id: 4
    tls: true
    network: ws
    ws-opts:
      path: /red
      headers:
        Authorization: HEADER-VALUE-SECRET-74
  - name: red-trojan
    type: trojan
    server: red.example
    port: 443
    password: TROJAN-PASS-SECRET-75
  - name: red-hy
    type: hysteria2
    server: red.example
    port: 443
    password: sec
    obfs: salamander
    obfs-password: HY-OBFS-SECRET-77
"#;
    let c = parse_extra(extra).unwrap_or_else(|e| panic!("{}: {}", e.code, e.message));
    let rendered = format!("{:?}", c);
    assert!(rendered.contains("<redacted>"), "debug must mark redaction");
    for secret in &secrets {
        assert!(!rendered.contains(secret), "Debug leaked {secret}");
    }
    assert!(!rendered.contains("12345678-1234-4abc-8abc-1234567890ab"));
    // The non-secret shape stays observable for runtime integration.
    assert!(rendered.contains("red-http") && rendered.contains("Authorization"));
    assert!(rendered.contains("/red"));
    assert_eq!(
        c.proxy_node("red-ws").unwrap().protocol().uuid(),
        Some("12345678-1234-4abc-8abc-1234567890ab")
    );
    let vm = match c.proxy_node("red-ws").unwrap().protocol() {
        ProtocolProfile::Vmess(o) => o,
        other => panic!("wrong protocol: {other:?}"),
    };
    assert_eq!(vm.alter_id, 4);
    assert_eq!(
        vm.ws
            .as_ref()
            .unwrap()
            .headers
            .get("Authorization")
            .unwrap(),
        "HEADER-VALUE-SECRET-74"
    );
    let mut bad = String::from("prefix-unterminated");
    bad.push_str(&format!("{:?}", c.proxy_node("red-ws").unwrap()));
    assert!(bad.contains("<redacted>") && !bad.contains("HEADER-VALUE-SECRET-74"));

    let bad_configs: [(&str, &str); 8] = [
        (
            "proxies:\n  - {name: A, type: http, server: a.example, port: 80, username: LEAK-USER-81, extra-field: LEAK-FIELD-82}\n",
            "UNSUPPORTED_PROXY_FIELD",
        ),
        (
            "proxies:\n  - {name: A, type: http, server: a.example, port: 80, username: LEAK-USER-83}\n",
            "INVALID_PROXY_CREDENTIAL",
        ),
        (
            "proxies:\n  - {name: A, type: http, server: a.example, port: 80, username: LEAK-USER-84, password: LEAK-PASS-84, skip-cert-verify: true}\n",
            "UNSAFE_TLS_CONFIG",
        ),
        (
            "proxies:\n  - {name: A, type: trojan, server: a.example, port: 443, password: LEAK-PASS-85, tls: false}\n",
            "INVALID_TLS_CONFIG",
        ),
        (
            "proxies:\n  - {name: A, type: ss, server: a.example, port: 443, cipher: LEAK-CIPHER-86, password: ok}\n",
            "INVALID_PROXY_OPTION",
        ),
        (
            "proxies:\n  - {name: A, type: vmess, server: a.example, port: 443, uuid: LEAK-UUID-87}\n",
            "INVALID_PROXY_CREDENTIAL",
        ),
        (
            "proxies:\n  - {name: A, type: http, server: \"LEAK HOST-88\", port: 80}\n",
            "INVALID_OUTBOUND_SERVER",
        ),
        (
            "proxies:\n  - {name: A, type: hysteria2, server: a.example, port: 443, password: ok, skip-cert-verify: true, obfs: LEAK-OBFS-89}\n",
            "UNSAFE_TLS_CONFIG",
        ),
    ];
    for (extra, code) in bad_configs {
        let err = expect_extra_code(extra, code);
        let dump = format!("{} {} {:?}", err.code, err.message, err);
        for tag in [
            "LEAK-",
            "12345678-1234-4abc-8abc-1234567890ab",
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        ] {
            assert!(!dump.contains(tag), "error leaked {tag}: {dump}");
        }
    }
}

#[test]
fn strict_proxy_validation_rejects_bad_fields_with_stable_codes() {
    let cases: &[(&str, &str, &str)] = &[
        ("unknown type", "{name: A, type: h3, server: a.example, port: 443}", "UNSUPPORTED_OUTBOUND_TYPE"),
        ("missing type", "{name: A, server: a.example, port: 443}", "UNSUPPORTED_OUTBOUND_TYPE"),
        ("unknown field", "{name: A, type: http, server: a.example, port: 443, udp: true}", "UNSUPPORTED_PROXY_FIELD"),
        ("reserved name", "{name: reject, type: http, server: a.example, port: 443}", "RESERVED_OUTBOUND_NAME"),
        ("name whitespace", "{name: 'A B', type: http, server: a.example, port: 443}", "INVALID_OUTBOUND_NAME"),
        ("name comma", "{name: 'A,B', type: http, server: a.example, port: 443}", "INVALID_OUTBOUND_NAME"),
        ("name control", "{name: \"A\\u0001B\", type: http, server: a.example, port: 443}", "INVALID_OUTBOUND_NAME"),
        ("server leading hyphen", "{name: A, type: http, server: -bad.example, port: 443}", "INVALID_OUTBOUND_SERVER"),
        ("server whitespace", "{name: A, type: http, server: 'bad host', port: 443}", "INVALID_OUTBOUND_SERVER"),
        ("server numeric hostname", "{name: A, type: http, server: 999.1.1.1, port: 443}", "INVALID_OUTBOUND_SERVER"),
        ("port zero", "{name: A, type: http, server: a.example, port: 0}", "INVALID_PORT"),
        ("port too large", "{name: A, type: http, server: a.example, port: 65536}", "INVALID_PORT"),
        ("port string", "{name: A, type: http, server: a.example, port: '443'}", "INVALID_PORT"),
        ("http username only", "{name: A, type: http, server: a.example, port: 443, username: u}", "INVALID_PROXY_CREDENTIAL"),
        ("http password only", "{name: A, type: http, server: a.example, port: 443, password: p}", "INVALID_PROXY_CREDENTIAL"),
        ("http empty password", "{name: A, type: http, server: a.example, port: 443, username: u, password: ''}", "INVALID_PROXY_CREDENTIAL"),
        ("http control password", "{name: A, type: http, server: a.example, port: 443, username: u, password: \"p\\u0007q\"}", "INVALID_PROXY_CREDENTIAL"),
        ("socks username only", "{name: A, type: socks5, server: a.example, port: 443, username: u}", "INVALID_PROXY_CREDENTIAL"),
        ("ss missing password", "{name: A, type: ss, server: a.example, port: 443, cipher: aes-128-gcm}", "INVALID_PROXY_CREDENTIAL"),
        ("ss unsupported cipher", "{name: A, type: ss, server: a.example, port: 443, cipher: rc4-md5, password: p}", "INVALID_PROXY_OPTION"),
        ("ss unsupported field", "{name: A, type: ss, server: a.example, port: 443, cipher: aes-128-gcm, password: p, udp: true}", "UNSUPPORTED_PROXY_FIELD"),
        ("vmess missing uuid", "{name: A, type: vmess, server: a.example, port: 443}", "INVALID_PROXY_CREDENTIAL"),
        ("vmess bad uuid", "{name: A, type: vmess, server: a.example, port: 443, uuid: 12345678-1234-4abc-8abc-1234567890zz}", "INVALID_PROXY_CREDENTIAL"),
        ("vmess alterId range", "{name: A, type: vmess, server: a.example, port: 443, uuid: 12345678-1234-4abc-8abc-1234567890ab, alterId: 65536}", "INVALID_PROXY_OPTION"),
        ("vmess alterId type", "{name: A, type: vmess, server: a.example, port: 443, uuid: 12345678-1234-4abc-8abc-1234567890ab, alterId: '0'}", "INVALID_PROXY_OPTION"),
        ("vmess alterId alias mismatch", "{name: A, type: vmess, server: a.example, port: 443, uuid: 12345678-1234-4abc-8abc-1234567890ab, alterId: 0, alter-id: 1}", "INVALID_PROXY_OPTION"),
        ("vmess security invalid", "{name: A, type: vmess, server: a.example, port: 443, uuid: 12345678-1234-4abc-8abc-1234567890ab, security: rc4}", "INVALID_PROXY_OPTION"),
        ("vmess security alias mismatch", "{name: A, type: vmess, server: a.example, port: 443, uuid: 12345678-1234-4abc-8abc-1234567890ab, security: auto, cipher: none}", "INVALID_PROXY_OPTION"),
        ("vmess bad network", "{name: A, type: vmess, server: a.example, port: 443, uuid: 12345678-1234-4abc-8abc-1234567890ab, network: quic}", "INVALID_TRANSPORT"),
        ("vmess h2 without tls", "{name: A, type: vmess, server: a.example, port: 443, uuid: 12345678-1234-4abc-8abc-1234567890ab, network: h2, h2-opts: {host: [a.example], path: /}}", "INVALID_TRANSPORT"),
        ("vmess mismatched ws opts", "{name: A, type: vmess, server: a.example, port: 443, uuid: 12345678-1234-4abc-8abc-1234567890ab, network: tcp, ws-opts: {path: /ws}}", "INVALID_TRANSPORT"),
        ("vmess bad header name", "{name: A, type: vmess, server: a.example, port: 443, uuid: 12345678-1234-4abc-8abc-1234567890ab, network: ws, ws-opts: {headers: {'Bad Header': x}}}", "INVALID_TRANSPORT"),
        ("vmess duplicate header case", "{name: A, type: vmess, server: a.example, port: 443, uuid: 12345678-1234-4abc-8abc-1234567890ab, network: ws, ws-opts: {headers: {Host: a, host: b}}}", "INVALID_TRANSPORT"),
        ("vmess mismatched grpc opts", "{name: A, type: vmess, server: a.example, port: 443, uuid: 12345678-1234-4abc-8abc-1234567890ab, grpc-opts: {grpc-service-name: svc}}", "INVALID_TRANSPORT"),
        ("vless missing uuid", "{name: A, type: vless, server: a.example, port: 443}", "INVALID_PROXY_CREDENTIAL"),
        ("vless bad flow", "{name: A, type: vless, server: a.example, port: 443, uuid: 12345678-1234-4abc-8abc-1234567890ab, flow: xtls-rprx-direct}", "INVALID_PROXY_OPTION"),
        ("vless vision without tls", "{name: A, type: vless, server: a.example, port: 443, uuid: 12345678-1234-4abc-8abc-1234567890ab, flow: xtls-rprx-vision}", "INVALID_PROXY_OPTION"),
        ("vless vision over ws", "{name: A, type: vless, server: a.example, port: 443, uuid: 12345678-1234-4abc-8abc-1234567890ab, flow: xtls-rprx-vision, tls: true, network: ws}", "INVALID_PROXY_OPTION"),
        ("trojan missing password", "{name: A, type: trojan, server: a.example, port: 443}", "INVALID_PROXY_CREDENTIAL"),
        ("trojan disabled tls", "{name: A, type: trojan, server: a.example, port: 443, password: p, tls: false}", "INVALID_TLS_CONFIG"),
        ("trojan h2 unsupported", "{name: A, type: trojan, server: a.example, port: 443, password: p, network: h2}", "INVALID_TRANSPORT"),
        ("trojan nested skip verify", "{name: A, type: trojan, server: a.example, port: 443, password: p, tls: {enabled: true, skip-cert-verify: true}}", "UNSAFE_TLS_CONFIG"),
        ("http tls string", "{name: A, type: http, server: a.example, port: 443, tls: 'yes'}", "INVALID_TLS_CONFIG"),
        ("http nested skip verify string", "{name: A, type: http, server: a.example, port: 443, tls: {skip-cert-verify: 'true'}}", "INVALID_TLS_CONFIG"),
        ("http top skip verify string", "{name: A, type: http, server: a.example, port: 443, skip-cert-verify: 'true'}", "INVALID_TLS_CONFIG"),
        ("http sni without tls", "{name: A, type: http, server: a.example, port: 443, tls: false, sni: edge.example}", "INVALID_TLS_CONFIG"),
        ("http invalid sni", "{name: A, type: http, server: a.example, port: 443, tls: true, sni: -bad.example}", "INVALID_TLS_CONFIG"),
        ("http empty alpn", "{name: A, type: http, server: a.example, port: 443, tls: true, alpn: []}", "INVALID_TLS_CONFIG"),
        ("http duplicate alpn", "{name: A, type: http, server: a.example, port: 443, tls: true, alpn: [h2, h2]}", "INVALID_TLS_CONFIG"),
        ("http alpn space", "{name: A, type: http, server: a.example, port: 443, tls: true, alpn: [h2, 'bad proto']}", "INVALID_TLS_CONFIG"),
        ("http sni alias mismatch", "{name: A, type: http, server: a.example, port: 443, tls: true, sni: a.example, servername: b.example}", "INVALID_TLS_CONFIG"),
        ("http top skip verify true", "{name: A, type: http, server: a.example, port: 443, tls: true, skip-cert-verify: true}", "UNSAFE_TLS_CONFIG"),
        ("wireguard missing key", "{name: A, type: wireguard, server: a.example, port: 51820}", "INVALID_PROXY_CREDENTIAL"),
        ("wireguard bad key", "{name: A, type: wireguard, server: a.example, port: 51820, private-key: abc}", "INVALID_PROXY_CREDENTIAL"),
        ("wireguard bad mtu", "{name: A, type: wireguard, server: a.example, port: 51820, private-key: AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=, mtu: 575}", "INVALID_PROXY_OPTION"),
        ("wireguard short reserved", "{name: A, type: wireguard, server: a.example, port: 51820, private-key: AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=, reserved: [1, 2]}", "INVALID_PROXY_OPTION"),
        ("wireguard reserved byte range", "{name: A, type: wireguard, server: a.example, port: 51820, private-key: AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=, reserved: [1, 2, 256]}", "INVALID_PROXY_OPTION"),
        ("wireguard v6 local ip", "{name: A, type: wireguard, server: a.example, port: 51820, private-key: AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=, ip: '2001:db8::1'}", "INVALID_PROXY_OPTION"),
        ("wireguard v4 local ipv6", "{name: A, type: wireguard, server: a.example, port: 51820, private-key: AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=, ipv6: 10.0.0.1}", "INVALID_PROXY_OPTION"),
        ("wireguard udp type", "{name: A, type: wireguard, server: a.example, port: 51820, private-key: AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=, udp: 'yes'}", "INVALID_PROXY_OPTION"),
        ("wireguard bad psk", "{name: A, type: wireguard, server: a.example, port: 51820, private-key: AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=, preshared-key: short}", "INVALID_PROXY_CREDENTIAL"),
        ("hysteria missing password", "{name: A, type: hysteria2, server: a.example, port: 443}", "INVALID_PROXY_CREDENTIAL"),
        ("hysteria bad obfs", "{name: A, type: hysteria2, server: a.example, port: 443, password: p, obfs: other}", "INVALID_PROXY_OPTION"),
        ("hysteria obfs password without obfs", "{name: A, type: hysteria2, server: a.example, port: 443, password: p, obfs-password: q}", "INVALID_PROXY_CREDENTIAL"),
        ("hysteria tls field unsupported", "{name: A, type: hysteria2, server: a.example, port: 443, password: p, tls: false}", "UNSUPPORTED_PROXY_FIELD"),
        ("hysteria skip verify true", "{name: A, type: hysteria2, server: a.example, port: 443, password: p, skip-cert-verify: true}", "UNSAFE_TLS_CONFIG"),
        ("tuic missing uuid", "{name: A, type: tuic, server: a.example, port: 443, password: p}", "INVALID_PROXY_CREDENTIAL"),
        ("tuic missing password", "{name: A, type: tuic, server: a.example, port: 443, uuid: 12345678-1234-4abc-8abc-1234567890ab}", "INVALID_PROXY_CREDENTIAL"),
        ("tuic bad congestion", "{name: A, type: tuic, server: a.example, port: 443, uuid: 12345678-1234-4abc-8abc-1234567890ab, password: p, congestion-controller: reno}", "INVALID_PROXY_OPTION"),
        ("anytls missing password", "{name: A, type: anytls, server: a.example, port: 443}", "INVALID_PROXY_CREDENTIAL"),
        ("anytls skip verify true", "{name: A, type: anytls, server: a.example, port: 443, password: p, skip-cert-verify: true}", "UNSAFE_TLS_CONFIG"),
    ];
    for (label, proxy, code) in cases {
        let extra = format!("proxies: [{proxy}]\n");
        let err: ConfigError = match parse_extra(&extra) {
            Ok(_) => panic!("case {label}: unexpectedly accepted"),
            Err(e) => e,
        };
        assert_eq!(
            err.code, *code,
            "case {label}: {}: {}",
            err.code, err.message
        );
    }
    for (extra, code) in [
        ("proxies: nope\n", "INVALID_CONFIG"),
        ("proxies: [1]\n", "INVALID_PROXY"),
        ("proxies: [{name: A, type: http, server: a.example, port: 1}, {name: A, type: http, server: b.example, port: 2}]\n", "DUPLICATE_OUTBOUND"),
    ] {
        expect_extra_code(extra, code);
    }
}

#[test]
fn proxy_count_bound_is_exact() {
    let build = |count: usize| {
        let mut extra = String::from("proxies:\n");
        for i in 0..count {
            extra.push_str(&format!(
                "  - {{name: n{i}, type: http, server: a.example, port: 8080}}\n"
            ));
        }
        extra
    };
    let ok =
        parse_extra(&build(MAX_PROXIES)).unwrap_or_else(|e| panic!("{}: {}", e.code, e.message));
    assert_eq!(ok.proxy_nodes().len(), MAX_PROXIES);
    let err = expect_extra_code(&build(MAX_PROXIES + 1), "TOO_MANY_PROXIES");
    assert!(!err.message.contains("n257"));
}
