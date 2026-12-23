use serde_json::{json, Value};
use std::collections::BTreeSet;
use yone_import::*;

const UUID: &str = "123e4567-e89b-12d3-a456-426614174000";

fn b64_encode(data: &[u8]) -> String {
    const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let n = ((chunk[0] as u32) << 16)
            | ((chunk.get(1).copied().unwrap_or(0) as u32) << 8)
            | chunk.get(2).copied().unwrap_or(0) as u32;
        out.push(A[((n >> 18) & 63) as usize] as char);
        out.push(A[((n >> 12) & 63) as usize] as char);
        out.push(if chunk.len() > 1 {
            A[((n >> 6) & 63) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            A[(n & 63) as usize] as char
        } else {
            '='
        });
    }
    out
}

fn b64_standard_nopad(data: &[u8]) -> String {
    b64_encode(data).trim_end_matches('=').to_owned()
}

fn b64_urlsafe_nopad(data: &[u8]) -> String {
    b64_standard_nopad(data).replace('+', "-").replace('/', "_")
}

fn err(input: &str) -> ImportError {
    match import_subscription(input.as_bytes()) {
        Ok(report) => panic!("expected error, got {:?}", report.nodes),
        Err(error) => error,
    }
}

fn roundtrip_list() -> Vec<String> {
    let mut uris = Vec::new();
    let ss_ui = b64_urlsafe_nopad(b"aes-256-gcm:ss-secret-fake");
    uris.push(format!(
        "ss://{ss_ui}@[2001:db8::10]:8388/?plugin=obfs-local%3Bobfs%3Dhttp%3Bobfs-host%3Dcdn.example.com#ss-obfs"
    ));
    let ss_v2_ui = b64_urlsafe_nopad(b"aes-128-gcm:ss-v2-secret-fake");
    uris.push(format!(
        "ss://{ss_v2_ui}@ss-v2.example.com:8443/?plugin=v2ray-plugin%3Bmode%3Dwebsocket%3Bhost%3Dws.example%3Bpath%3D%2Fws%3Btls%3Bmux%3D1#ss-v2"
    ));
    let vmess_ws = format!(
        r#"{{"v":"2","ps":"vmess-ws","add":"vmess.example.com","port":"443","id":"{UUID}","aid":"2","scy":"auto","net":"ws","type":"none","host":"cdn.example.com","path":"/vm","tls":"tls","sni":"sni.example.com","alpn":"h2,http/1.1","fp":"chrome"}}"#
    );
    uris.push(format!("vmess://{}", b64_encode(vmess_ws.as_bytes())));
    let vmess_grpc = format!(
        r#"{{"v":"2","ps":"vmess-grpc","add":"vmess-grpc.example.com","port":8443,"id":"{UUID}","aid":0,"scy":"chacha20-poly1305","net":"grpc","path":"svc","tls":true,"sni":"grpc.example.com"}}"#
    );
    uris.push(format!(
        "vmess://{}",
        b64_standard_nopad(vmess_grpc.as_bytes())
    ));
    uris.push(format!(
        "vless://{UUID}@[2001:db8::2]:443?encryption=none&security=reality&sni=www.example.com&fp=chrome&type=grpc&serviceName=grpc-svc&pbk=S4aXpublic-key_1234567890abcdefghijkl&sid=abcd&spx=%2Fspider&flow=xtls-rprx-vision-udp443#vless-reality"
    ));
    uris.push(
        "trojan://p%40ss%3Atrojan-secret-fake@trojan.example.com:443?security=tls&sni=sni.example.com&type=ws&path=%2Ftr&host=cdn.example.com&alpn=h2%2Chttp%2F1.1&fp=chrome#trojan-ws".to_owned(),
    );
    uris.push(
        "hysteria2://user%40hy-secret-fake@hy.example.com:8443?sni=hy.example.com&alpn=h3&obfs=salamander&obfs-password=ob%3Afs-secret%21#hy2-main".to_owned(),
    );
    uris.push("hy2://[2001:db8::3]:443?obfs=none#hy2-open".to_owned());
    uris.push(format!(
        "tuic://{UUID}:p%40ss%3Atuic-secret-fake@tuic.example.com:443?sni=tuic.example.com&alpn=h3&congestion_control=bbr#tuic-uuid"
    ));
    uris.push(
        "tuic://tok%40en%2Ftuic-token-fake@tuic.example.com:8443?congestion=new_reno#tuic-token"
            .to_owned(),
    );
    uris.push(
        "https://user%40name:p%40ss%3Ahttp-secret-fake@proxy.example.com:8443?sni=proxy.example.com&alpn=h2#https-proxy".to_owned(),
    );
    uris.push("http://proxy.example.com:8080#http-open".to_owned());
    uris.push("socks5://user:p%40ss%3Asocks-secret-fake@[2001:db8::4]:1080#socks5-auth".to_owned());
    uris
}

#[test]
fn every_protocol_roundtrips_through_clash_yaml_and_keeps_unique_sorted_export_fields() {
    let input = roundtrip_list().join("\n");
    let report = import_subscription(input.as_bytes()).expect("URI list imports");
    assert_eq!(report.format, ImportFormat::PlainUriList);
    assert_eq!(report.inner_format, None);
    assert_eq!(report.base64_layers, 0);
    assert!(!report.was_base64_wrapped());
    assert!(report.rejected.is_empty());
    let names: Vec<&str> = report.nodes.iter().map(|n| n.name.as_str()).collect();
    assert_eq!(
        names,
        vec![
            "ss-obfs",
            "ss-v2",
            "vmess-ws",
            "vmess-grpc",
            "vless-reality",
            "trojan-ws",
            "hy2-main",
            "hy2-open",
            "tuic-uuid",
            "tuic-token",
            "https-proxy",
            "http-open",
            "socks5-auth",
        ]
    );
    assert_eq!(report.nodes.len(), 13);
    assert_eq!(
        report
            .nodes
            .iter()
            .map(ImportedNode::protocol_name)
            .collect::<Vec<_>>(),
        vec![
            "ss",
            "ss",
            "vmess",
            "vmess",
            "vless",
            "trojan",
            "hysteria2",
            "hysteria2",
            "tuic",
            "tuic",
            "https",
            "http",
            "socks5",
        ]
    );
    let tls_flags: Vec<bool> = report
        .nodes
        .iter()
        .map(|node| match &node.protocol {
            ProxyProtocol::Shadowsocks(_) => false,
            ProxyProtocol::Vmess(cfg) => cfg.tls.enabled,
            ProxyProtocol::Vless(cfg) => cfg.tls.enabled,
            ProxyProtocol::Trojan(cfg) => cfg.tls.enabled,
            ProxyProtocol::Hysteria2(cfg) => cfg.tls.enabled,
            ProxyProtocol::Tuic(cfg) => cfg.tls.enabled,
            ProxyProtocol::Http(cfg) => cfg.tls.enabled,
            ProxyProtocol::Socks5(cfg) => cfg.tls.enabled,
        })
        .collect();
    assert_eq!(
        tls_flags,
        vec![false, false, true, true, true, true, true, true, true, true, true, false, false]
    );

    // Secret-bearing fields use SecretString: Debug hides them, while the
    // explicit Clash export below intentionally reveals the raw values.
    let nodes_debug = format!("{:?}", report.nodes);
    assert!(nodes_debug.contains("redacted"));
    for secret in [
        UUID,
        "ss-secret-fake",
        "ss-v2-secret-fake",
        "p@ss:trojan-secret-fake",
        "user@hy-secret-fake",
        "ob:fs-secret!",
        "user@name",
        "p@ss:http-secret-fake",
        "p@ss:socks-secret-fake",
        "tok@en/tuic-token-fake",
        "tok@en",
    ] {
        assert!(!nodes_debug.contains(secret), "node Debug leaked {secret}");
    }

    let value = |name: &str| -> Value {
        report
            .nodes
            .iter()
            .find(|node| node.name == name)
            .unwrap_or_else(|| panic!("missing node {name}"))
            .to_clash_proxy_value()
    };
    let ss = value("ss-obfs");
    assert_eq!(ss["type"], "ss");
    assert_eq!(ss["server"], "2001:db8::10");
    assert_eq!(ss["port"], 8388);
    assert_eq!(ss["cipher"], "aes-256-gcm");
    assert_eq!(ss["password"], "ss-secret-fake");
    assert_eq!(ss["plugin"], "obfs");
    assert_eq!(ss["plugin-opts"]["mode"], "http");
    assert_eq!(ss["plugin-opts"]["host"], "cdn.example.com");
    let ss_v2 = value("ss-v2");
    assert_eq!(ss_v2["plugin"], "v2ray-plugin");
    assert_eq!(ss_v2["plugin-opts"]["mode"], "websocket");
    assert_eq!(ss_v2["plugin-opts"]["tls"], json!(true));
    assert_eq!(ss_v2["plugin-opts"]["mux"], json!(true));
    assert_eq!(ss_v2["plugin-opts"]["path"], "/ws");
    let vmess = value("vmess-ws");
    assert_eq!(vmess["type"], "vmess");
    assert_eq!(vmess["uuid"], UUID);
    assert_eq!(vmess["alterId"], 2);
    assert_eq!(vmess["cipher"], "auto");
    assert_eq!(vmess["tls"], json!(true));
    assert_eq!(vmess["network"], "ws");
    assert_eq!(vmess["ws-opts"]["path"], "/vm");
    assert_eq!(vmess["ws-opts"]["headers"]["Host"], "cdn.example.com");
    assert_eq!(vmess["servername"], "sni.example.com");
    assert_eq!(vmess["alpn"], json!(["h2", "http/1.1"]));
    assert_eq!(vmess["client-fingerprint"], "chrome");
    assert_eq!(vmess["skip-cert-verify"], json!(false));
    let vmess_grpc = value("vmess-grpc");
    assert_eq!(vmess_grpc["network"], "grpc");
    assert_eq!(vmess_grpc["grpc-opts"]["grpc-service-name"], "svc");
    assert_eq!(vmess_grpc["skip-cert-verify"], json!(false));
    let vless = value("vless-reality");
    assert_eq!(vless["type"], "vless");
    assert_eq!(vless["tls"], json!(true));
    assert_eq!(vless["flow"], "xtls-rprx-vision-udp443");
    assert_eq!(vless["servername"], "www.example.com");
    assert_eq!(vless["client-fingerprint"], "chrome");
    assert_eq!(
        vless["reality-opts"]["public-key"],
        "S4aXpublic-key_1234567890abcdefghijkl"
    );
    assert_eq!(vless["reality-opts"]["short-id"], "abcd");
    assert_eq!(vless["reality-opts"]["spider-x"], "/spider");
    assert_eq!(vless["skip-cert-verify"], json!(false));
    let trojan = value("trojan-ws");
    assert_eq!(trojan["type"], "trojan");
    assert_eq!(trojan["password"], "p@ss:trojan-secret-fake");
    assert_eq!(trojan["network"], "ws");
    assert_eq!(trojan["sni"], "sni.example.com");
    assert_eq!(trojan["alpn"], json!(["h2", "http/1.1"]));
    assert_eq!(trojan["fingerprint"], "chrome");
    assert_eq!(trojan["skip-cert-verify"], json!(false));
    let hy2 = value("hy2-main");
    assert_eq!(hy2["type"], "hysteria2");
    assert_eq!(hy2["password"], "user@hy-secret-fake");
    assert_eq!(hy2["obfs"], "salamander");
    assert_eq!(hy2["obfs-password"], "ob:fs-secret!");
    assert_eq!(hy2["sni"], "hy.example.com");
    assert_eq!(hy2["alpn"], json!(["h3"]));
    assert_eq!(hy2["skip-cert-verify"], json!(false));
    let hy2_open = value("hy2-open");
    assert_eq!(hy2_open["type"], "hysteria2");
    assert!(hy2_open.get("password").is_none());
    assert!(hy2_open.get("obfs").is_none());
    assert_eq!(hy2_open["skip-cert-verify"], json!(false));
    let tuic = value("tuic-uuid");
    assert_eq!(tuic["type"], "tuic");
    assert_eq!(tuic["uuid"], UUID);
    assert_eq!(tuic["password"], "p@ss:tuic-secret-fake");
    assert_eq!(tuic["congestion-controller"], "bbr");
    assert_eq!(tuic["sni"], "tuic.example.com");
    assert_eq!(tuic["alpn"], json!(["h3"]));
    assert_eq!(tuic["skip-cert-verify"], json!(false));
    let tuic_token = value("tuic-token");
    assert_eq!(tuic_token["token"], "tok@en/tuic-token-fake");
    assert!(tuic_token.get("uuid").is_none());
    assert!(tuic_token.get("password").is_none());
    assert_eq!(tuic_token["congestion-controller"], "new_reno");
    assert_eq!(tuic_token["skip-cert-verify"], json!(false));
    let https = value("https-proxy");
    assert_eq!(https["type"], "http");
    assert_eq!(https["username"], "user@name");
    assert_eq!(https["password"], "p@ss:http-secret-fake");
    assert_eq!(https["tls"], json!(true));
    assert_eq!(https["sni"], "proxy.example.com");
    assert_eq!(https["alpn"], json!(["h2"]));
    assert_eq!(https["skip-cert-verify"], json!(false));
    let http_open = value("http-open");
    assert_eq!(http_open["type"], "http");
    assert!(http_open.get("username").is_none());
    assert!(http_open.get("tls").is_none());
    assert_eq!(http_open["skip-cert-verify"], Value::Null);
    let socks = value("socks5-auth");
    assert_eq!(socks["type"], "socks5");
    assert_eq!(socks["server"], "2001:db8::4");
    assert_eq!(socks["username"], "user");
    assert_eq!(socks["password"], "p@ss:socks-secret-fake");
    assert!(socks.get("tls").is_none());
    assert_eq!(socks["skip-cert-verify"], Value::Null);

    let yaml = report.render_proxies_yaml().expect("export YAML");
    assert_eq!(render_proxies_yaml(&report.nodes).unwrap(), yaml);
    assert!(!yaml.contains("skip-cert-verify: true"));
    assert!(yaml.contains("proxies:"));
    let back = import_subscription(yaml.as_bytes()).expect("exported YAML imports");
    assert_eq!(back.format, ImportFormat::ClashYaml);
    assert_eq!(back.base64_layers, 0);
    assert_eq!(back.inner_format, None);
    assert!(back.rejected.is_empty());
    assert_eq!(back.nodes, report.nodes);
    let back_names: BTreeSet<String> = back.nodes.iter().map(|n| n.name.clone()).collect();
    assert_eq!(back_names.len(), 13);
    assert_eq!(back.render_proxies_yaml().unwrap(), yaml);
}

#[test]
fn clash_yaml_native_fields_inert_keys_aliases_and_skip_false_roundtrip() {
    let doc = r#"
mixed-port: 7890
base: &b 1
other: [*b, *b]
secret: &pw yaml%40secret-fake
proxies:
  - name: anchored
    type: ss
    server: 192.0.2.10
    port: 8388
    cipher: aes-256-gcm
    password: *pw
    skip-cert-verify: false
    udp: true
    tfo: false
  - name: anchored
    type: ss
    server: 192.0.2.10
    port: 8388
    cipher: aes-256-gcm
    password: *pw
    skip-cert-verify: false
  - name: yaml-vmess
    type: vmess
    server: yaml.example.com
    port: 443
    uuid: 123e4567-e89b-12d3-a456-426614174000
    alterId: 0
    cipher: auto
    tls: true
    network: ws
    sni: sni.example.com
    alpn: [h2, http/1.1]
    skip-cert-verify: false
    ws-opts:
      path: /ws
      headers:
        Host: cdn.example.com
  - name: yaml-socks-tls
    type: socks5
    server: 192.0.2.30
    port: 1080
    username: user
    password: socks-secret-fake
    tls: true
    sni: socks.example.com
    alpn: h2
    skip-cert-verify: false
"#;
    let report = import_subscription(doc.as_bytes()).expect("Clash YAML imports");
    assert_eq!(report.format, ImportFormat::ClashYaml);
    assert_eq!(report.nodes.len(), 4);
    assert_eq!(report.nodes[0].name, "anchored");
    assert_eq!(report.nodes[1].name, "anchored (2)");
    for node in &report.nodes[..2] {
        let ProxyProtocol::Shadowsocks(cfg) = &node.protocol else {
            panic!("ss")
        };
        assert_eq!(cfg.method, "aes-256-gcm");
        assert_eq!(cfg.password.expose_secret(), "yaml%40secret-fake");
        assert!(cfg.plugin.is_none());
    }
    let ProxyProtocol::Vmess(vmess) = &report.nodes[2].protocol else {
        panic!("vmess")
    };
    assert!(vmess.tls.enabled);
    assert!(!vmess.tls.skip_cert_verify);
    assert_eq!(vmess.tls.sni.as_deref(), Some("sni.example.com"));
    assert_eq!(vmess.tls.alpn, vec!["h2", "http/1.1"]);
    assert_eq!(vmess.transport.name(), "ws");
    let ProxyProtocol::Socks5(socks) = &report.nodes[3].protocol else {
        panic!("socks")
    };
    assert!(socks.tls.enabled);
    assert!(!socks.tls.skip_cert_verify);
    assert_eq!(socks.tls.sni.as_deref(), Some("socks.example.com"));
    assert_eq!(socks.tls.alpn, vec!["h2"]);
    let auth = socks.auth.as_ref().expect("socks auth");
    assert_eq!(auth.username.expose_secret(), "user");
    assert_eq!(auth.password.expose_secret(), "socks-secret-fake");

    let exported = report.render_proxies_yaml().expect("render YAML");
    let back = import_subscription(exported.as_bytes()).expect("exported YAML parses");
    assert_eq!(back.nodes, report.nodes);
    let socks_value = report.nodes[3].to_clash_proxy_value();
    assert_eq!(socks_value["tls"], json!(true));
    assert_eq!(socks_value["sni"], "socks.example.com");
    assert_eq!(socks_value["alpn"], json!(["h2"]));
    assert_eq!(socks_value["skip-cert-verify"], json!(false));
}

#[test]
fn sip008_positive_fields_plugins_remarks_alias_and_base64_wrapping() {
    let sip = r#"{
  "version": 1,
  "servers": [
    {"id":"id-1","remarks":"SIP Obfs","server":"192.0.2.20","server_port":8388,
     "password":"sip-secret-obfs-fake","method":"AES-256-GCM","plugin":"obfs-local",
     "plugin_opts":"obfs=http;obfs-host=cdn.example.com"},
    {"id":"id-2","name":"SIP V2","host":"[2001:db8::5]","port":"8443",
     "password":"sip-secret-v2-fake","method":"chacha20-ietf-poly1305","plugin":"v2ray-plugin",
     "plugin_opts":"mode=websocket;host=ws.example;path=/v2;tls;mux"}
  ]
}"#;
    let report = import_subscription(sip.as_bytes()).expect("SIP008 imports");
    assert_eq!(report.format, ImportFormat::Sip008Json);
    assert_eq!(report.base64_layers, 0);
    assert_eq!(report.inner_format, None);
    assert!(!report.was_base64_wrapped());
    assert!(report.rejected.is_empty());
    assert_eq!(report.nodes.len(), 2);
    assert_eq!(report.nodes[0].name, "SIP Obfs");
    assert_eq!(report.nodes[0].server, "192.0.2.20");
    assert_eq!(report.nodes[0].port, 8388);
    assert_eq!(report.nodes[0].kind(), ProtocolKind::Shadowsocks);
    let ProxyProtocol::Shadowsocks(obfs) = &report.nodes[0].protocol else {
        panic!("ss")
    };
    assert_eq!(obfs.method, "aes-256-gcm");
    assert_eq!(obfs.password.expose_secret(), "sip-secret-obfs-fake");
    let plugin = obfs.plugin.as_ref().expect("obfs plugin");
    assert_eq!(plugin.name, "obfs");
    assert_eq!(plugin.opts.get("mode").map(String::as_str), Some("http"));
    assert_eq!(
        plugin.opts.get("host").map(String::as_str),
        Some("cdn.example.com")
    );
    assert_eq!(report.nodes[1].name, "SIP V2");
    assert_eq!(report.nodes[1].server, "2001:db8::5");
    assert_eq!(report.nodes[1].port, 8443);
    let ProxyProtocol::Shadowsocks(v2) = &report.nodes[1].protocol else {
        panic!("ss")
    };
    assert_eq!(v2.password.expose_secret(), "sip-secret-v2-fake");
    let plugin = v2.plugin.as_ref().expect("v2 plugin");
    assert_eq!(plugin.name, "v2ray-plugin");
    assert_eq!(
        plugin.opts.get("mode").map(String::as_str),
        Some("websocket")
    );
    assert_eq!(
        plugin.opts.get("host").map(String::as_str),
        Some("ws.example")
    );
    assert_eq!(plugin.opts.get("path").map(String::as_str), Some("/v2"));
    assert_eq!(plugin.opts.get("tls").map(String::as_str), Some("true"));
    assert_eq!(plugin.opts.get("mux").map(String::as_str), Some("true"));
    let rendered = report.render_proxies_yaml().unwrap();
    let back = import_subscription(rendered.as_bytes()).expect("SIP nodes export as YAML");
    assert_eq!(back.nodes, report.nodes);

    let wrapped = b64_encode(sip.as_bytes());
    let wrapped_report = import_subscription(wrapped.as_bytes()).expect("base64 SIP008 imports");
    assert_eq!(wrapped_report.format, ImportFormat::Base64Wrapped);
    assert_eq!(wrapped_report.base64_layers, 1);
    assert_eq!(wrapped_report.inner_format, Some(ImportFormat::Sip008Json));
    assert!(wrapped_report.was_base64_wrapped());
    assert_eq!(wrapped_report.nodes, report.nodes);
}

#[test]
fn base64_whole_payload_standard_urlsafe_unpadded_multiline_and_layers() {
    let plain = "# ??? >>>\ntrojan://wrap-secret-fake@[2001:db8::8]:443?sni=wrap.example.com#wrapped-one\nsocks5://user:wrap-socks-fake@example.com:1080#wrapped-two\n";
    let padded = b64_encode(plain.as_bytes());
    assert!(
        padded.contains('+') && padded.contains('/'),
        "fixture must exercise both url-safe substitutions"
    );
    assert!(padded.contains('='), "fixture must have padding");
    let wrapped_input = format!("\n  {padded}\r\n");
    let report = import_subscription(wrapped_input.as_bytes()).expect("standard base64 wrapper");
    assert_eq!(report.format, ImportFormat::Base64Wrapped);
    assert_eq!(report.base64_layers, 1);
    assert_eq!(report.inner_format, Some(ImportFormat::PlainUriList));
    assert!(report.was_base64_wrapped());
    assert_eq!(report.nodes.len(), 2);
    assert_eq!(report.nodes[0].name, "wrapped-one");
    assert_eq!(report.nodes[1].name, "wrapped-two");
    assert_eq!(report.nodes[0].server, "2001:db8::8");
    let ProxyProtocol::Trojan(trojan) = &report.nodes[0].protocol else {
        panic!("trojan")
    };
    assert_eq!(trojan.password.expose_secret(), "wrap-secret-fake");

    let unpadded = padded.trim_end_matches('=');
    let report = import_subscription(unpadded.as_bytes()).expect("unpadded base64 wrapper");
    assert_eq!(report.format, ImportFormat::Base64Wrapped);
    assert_eq!(report.base64_layers, 1);
    assert_eq!(report.inner_format, Some(ImportFormat::PlainUriList));
    assert_eq!(report.nodes.len(), 2);

    let urlsafe = unpadded.replace('+', "-").replace('/', "_");
    assert!(urlsafe.contains('-') && urlsafe.contains('_'));
    let mut multiline = String::new();
    for (i, chunk) in urlsafe.as_bytes().chunks(19).enumerate() {
        if i % 2 == 0 {
            multiline.push_str(" \t");
        }
        multiline.push_str(std::str::from_utf8(chunk).unwrap());
        multiline.push_str(if i % 2 == 0 { "\r\n" } else { "\n" });
    }
    let report =
        import_subscription(multiline.as_bytes()).expect("url-safe unpadded multiline wrapper");
    assert_eq!(report.format, ImportFormat::Base64Wrapped);
    assert_eq!(report.base64_layers, 1);
    assert_eq!(report.inner_format, Some(ImportFormat::PlainUriList));
    assert_eq!(report.nodes.len(), 2);

    let inner = b64_encode(plain.as_bytes());
    let twice = b64_encode(inner.as_bytes());
    let report = import_subscription(twice.as_bytes()).expect("two base64 layers are allowed");
    assert_eq!(report.format, ImportFormat::Base64Wrapped);
    assert_eq!(report.base64_layers, 2);
    assert_eq!(report.inner_format, Some(ImportFormat::PlainUriList));
    assert_eq!(report.nodes.len(), 2);
    let thrice = b64_encode(twice.as_bytes());
    assert_eq!(err(&thrice), ImportError::Base64NestingLimit);

    let single = b64_encode(b"trojan://single-wrap-secret-fake@example.com:443#inner-single");
    let report = import_subscription(single.as_bytes()).unwrap();
    assert_eq!(report.format, ImportFormat::Base64Wrapped);
    assert_eq!(report.inner_format, Some(ImportFormat::SingleUri));
    assert_eq!(report.nodes[0].name, "inner-single");
    let url_single =
        b64_urlsafe_nopad(b"trojan://single-wrap-secret-fake@example.com:443#inner-url");
    let report = import_subscription(url_single.as_bytes()).unwrap();
    assert_eq!(report.inner_format, Some(ImportFormat::SingleUri));
    assert_eq!(report.nodes[0].name, "inner-url");

    let yaml_plain = "proxies:\n  - name: wrapped-yaml\n    type: trojan\n    server: wrapped.example.com\n    port: 443\n    password: wrapped-yaml-secret-fake\n";
    let yaml_wrapped = b64_encode(yaml_plain.as_bytes());
    let report = import_subscription(yaml_wrapped.as_bytes()).unwrap();
    assert_eq!(report.format, ImportFormat::Base64Wrapped);
    assert_eq!(report.base64_layers, 1);
    assert_eq!(report.inner_format, Some(ImportFormat::ClashYaml));
    assert_eq!(report.nodes[0].name, "wrapped-yaml");

    // BOM on the outer payload and inside the decoded payload are both stripped.
    let inner_bom =
        b64_encode("\u{feff}trojan://inner-bom-secret-fake@example.com:443#inner-bom".as_bytes());
    let outer = format!("\u{feff}\n {inner_bom}\r\n");
    let report = import_subscription(outer.as_bytes()).unwrap();
    assert_eq!(report.format, ImportFormat::Base64Wrapped);
    assert_eq!(report.inner_format, Some(ImportFormat::SingleUri));
    assert_eq!(report.nodes[0].name, "inner-bom");
}

#[test]
fn base64_malformed_invalid_decoded_bytes_controls_and_empty_are_classified() {
    assert_eq!(err("AAAAA"), ImportError::Base64Invalid);
    assert_eq!(err("A"), ImportError::Base64Invalid);
    let bad_utf8 = b64_encode(&[0xff, 0xfe, 0xfd, 0x80]);
    assert_eq!(err(&bad_utf8), ImportError::InvalidUtf8);
    let control = b64_encode(b"trojan://pw@example.com:443#ok\x01");
    assert_eq!(err(&control), ImportError::ControlCharacter);
    let empty = b64_encode(b"  \r\n\t");
    assert_eq!(err(&empty), ImportError::EmptyInput);
    // Decoding succeeds, but a comment-only list has no nodes.
    let wrapped_comment_only = b64_encode(b"# only a comment\n");
    assert_eq!(
        import_subscription(wrapped_comment_only.as_bytes()).unwrap_err(),
        ImportError::NoNodes
    );
}

#[test]
fn utf8_bom_empty_whitespace_invalid_utf8_and_mixed_line_endings() {
    let mut bom_uri = Vec::from(b"\xef\xbb\xbf" as &[u8]);
    bom_uri.extend_from_slice(b"trojan://bom-secret-fake@example.com:443#bom-node\r\n");
    let report = import_subscription(&bom_uri).expect("BOM-prefixed URI imports");
    assert_eq!(report.format, ImportFormat::SingleUri);
    assert_eq!(report.nodes[0].name, "bom-node");
    let ProxyProtocol::Trojan(trojan) = &report.nodes[0].protocol else {
        panic!("trojan")
    };
    assert_eq!(trojan.password.expose_secret(), "bom-secret-fake");

    let bom_yaml = "\u{feff}proxies:\r\n  - name: bom-yaml\r\n    type: trojan\r\n    server: example.com\r\n    port: 443\r\n    password: bom-yaml-secret-fake\r\n";
    let report = import_subscription(bom_yaml.as_bytes()).expect("BOM-prefixed YAML imports");
    assert_eq!(report.format, ImportFormat::ClashYaml);
    assert_eq!(report.nodes[0].name, "bom-yaml");

    assert_eq!(
        import_subscription(b"").unwrap_err(),
        ImportError::EmptyInput
    );
    assert_eq!(
        import_subscription(b" \t\r\n\n").unwrap_err(),
        ImportError::EmptyInput
    );
    assert_eq!(
        import_subscription("\u{feff}".as_bytes()).unwrap_err(),
        ImportError::EmptyInput
    );
    assert_eq!(
        import_subscription(&[0xff, 0xfe]).unwrap_err(),
        ImportError::InvalidUtf8
    );
    assert_eq!(
        import_subscription(b"\xef\xbb\xbf\xff").unwrap_err(),
        ImportError::InvalidUtf8
    );
    assert_eq!(
        import_subscription(b"# ??? >>>\ntrojan://pw@example.com:443#a\r\nsocks5://user:pass@example.com:1080#b\r\n").unwrap().nodes.len(),
        2
    );
}

#[test]
fn strict_rejects_first_bad_item_while_collect_keeps_valid_nodes_and_bounded_indices() {
    let mixed = [
        "# mixed list with fake canaries",
        "trojan://trojan-collect-secret-fake@ok1.example:443#ok-one",
        "trojan://bad-port-secret-fake@bad.example:70000#bad-port",
        "trojan://bad-insecure-secret-fake@bad.example:443?allowInsecure=1#bad-insecure",
        "ftp://ftp-secret-fake@bad.example:21",
        "this is not a URI!",
        "socks5://user:ok-socks-secret-fake@[2001:db8::7]:1080#ok-two",
        "vless://not-a-uuid@bad.example:443#bad-uuid",
    ]
    .join("\n");
    let strict = import_subscription(mixed.as_bytes()).expect_err("strict rejects first bad item");
    assert_eq!(strict, ImportError::InvalidPort);
    let strict_text = format!("{strict} | {strict:?}");
    for canary in [
        "trojan-collect-secret-fake",
        "bad-port-secret-fake",
        "bad-insecure-secret-fake",
        "ftp-secret-fake",
        "ok-socks-secret-fake",
    ] {
        assert!(!strict_text.contains(canary));
    }
    assert_eq!(strict.code(), "INVALID_PORT");
    assert_eq!(
        strict.to_string(),
        format!("INVALID_PORT: {}", strict.description())
    );

    let collect = import_subscription_collect(mixed.as_bytes()).expect("collect keeps valid nodes");
    assert_eq!(collect.format, ImportFormat::PlainUriList);
    let names: Vec<&str> = collect.nodes.iter().map(|n| n.name.as_str()).collect();
    assert_eq!(names, vec!["ok-one", "ok-two"]);
    let rejected: Vec<(usize, ImportError)> = collect
        .rejected
        .iter()
        .map(|r| (r.index, r.error))
        .collect();
    assert_eq!(
        rejected,
        vec![
            (1, ImportError::InvalidPort),
            (2, ImportError::InsecureSkipVerify),
            (3, ImportError::UnsupportedScheme),
            (4, ImportError::InvalidUri),
            (6, ImportError::InvalidUuid),
        ]
    );
    let collect_debug = format!("{collect:?}");
    let rejected_debug = format!("{:?}", collect.rejected);
    for canary in [
        "trojan-collect-secret-fake",
        "bad-port-secret-fake",
        "bad-insecure-secret-fake",
        "ftp-secret-fake",
        "ok-socks-secret-fake",
        "ok-one-secret-fake",
    ] {
        assert!(!collect_debug.contains(canary), "Debug leaked {canary}");
        assert!(!rejected_debug.contains(canary), "rejected leaked {canary}");
    }
    let explicit = collect.render_proxies_yaml().expect("explicit export");
    assert!(explicit.contains("trojan-collect-secret-fake"));
    assert!(explicit.contains("ok-socks-secret-fake"));

    let direct =
        import_subscription_with_options(mixed.as_bytes(), ImportOptions::collect()).unwrap();
    assert_eq!(direct, collect);
    let strict_again =
        import_subscription_with_options(mixed.as_bytes(), ImportOptions::strict()).unwrap_err();
    assert_eq!(strict_again, ImportError::InvalidPort);

    // Item errors in collect mode never turn an entirely invalid input into Ok.
    let all_bad = "trojan://nobody-secret-fake@bad.example:70000\ntrojan://also-bad-secret-fake@bad.example:0";
    assert_eq!(
        import_subscription_collect(all_bad.as_bytes()).unwrap_err(),
        ImportError::NoNodes
    );
    let only_bad = err("trojan://nobody-secret-fake@bad.example:70000");
    let only_bad_text = format!("{only_bad} {only_bad:?}");
    assert!(!only_bad_text.contains("nobody-secret-fake"));
    assert_eq!(only_bad, ImportError::InvalidPort);
}

#[test]
fn sip008_strict_collect_and_document_level_errors() {
    let mixed = r#"{
  "version": 1,
  "servers": [
    {"id":"id-ok","name":"sip-ok","server":"192.0.2.20","server_port":8388,"password":"sip-ok-secret-fake","method":"aes-256-gcm"},
    {"name":"bad-port","server":"192.0.2.21","port":70000,"password":"sip-bad-port-secret-fake","method":"aes-256-gcm"},
    {"name":"bad-field","server":"192.0.2.22","port":443,"password":"sip-bad-field-secret-fake","method":"aes-256-gcm","allowInsecure":true},
    {"name":"bad-insecure","server":"192.0.2.23","port":443,"password":"sip-bad-insecure-secret-fake","method":"aes-256-gcm","skip-cert-verify":true},
    {"name":"bad-method","server":"192.0.2.24","port":443,"password":"sip-bad-method-secret-fake","method":"invalid method!"},
    {"name":"no-password","server":"192.0.2.25","port":443,"method":"aes-256-gcm"}
  ]
}"#;
    let strict =
        import_subscription(mixed.as_bytes()).expect_err("strict SIP008 returns first bad item");
    assert_eq!(strict, ImportError::InvalidPort);
    let strict_text = format!("{strict} {strict:?}");
    for canary in [
        "sip-ok-secret-fake",
        "sip-bad-port-secret-fake",
        "sip-bad-field-secret-fake",
    ] {
        assert!(!strict_text.contains(canary));
    }
    let report = import_subscription_collect(mixed.as_bytes()).expect("collect SIP008");
    assert_eq!(report.format, ImportFormat::Sip008Json);
    assert_eq!(report.nodes.len(), 1);
    assert_eq!(report.nodes[0].name, "sip-ok");
    let rejected: Vec<(usize, ImportError)> =
        report.rejected.iter().map(|r| (r.index, r.error)).collect();
    assert_eq!(
        rejected,
        vec![
            (1, ImportError::InvalidPort),
            (2, ImportError::UnsupportedField),
            (3, ImportError::UnsupportedField),
            (4, ImportError::InvalidField),
            (5, ImportError::MissingField),
        ]
    );
    let debug = format!("{report:?}");
    assert!(!debug.contains("sip-ok-secret-fake"));
    assert!(!debug.contains("sip-bad-port-secret-fake"));
    assert!(!debug.contains("sip-bad-field-secret-fake"));
    assert_eq!(
        import_subscription_collect(sip008_all_bad().as_bytes()).unwrap_err(),
        ImportError::NoNodes
    );

    // Document-level shape/version/duplicate-key/encoding errors are always fatal.
    assert_eq!(err("[]"), ImportError::InvalidJson);
    assert_eq!(
        err(r#"{"version":2,"servers":[]}"#),
        ImportError::UnsupportedSip008Version
    );
    assert_eq!(
        err(r#"{"version":1,"servers":{}}"#),
        ImportError::InvalidJson
    );
    assert_eq!(err(r#"{"version":1,"servers":[]}"#), ImportError::NoNodes);
    assert_eq!(err(r#"{"version":1}"#), ImportError::MissingField);
    assert_eq!(err(r#"{"servers":[]}"#), ImportError::MissingField);
    assert_eq!(
        err(r#"{"version":1,"servers":[],"unexpected":true}"#),
        ImportError::UnsupportedField
    );
    assert_eq!(
        err(r#"{"version":1,"version":1,"servers":[]}"#),
        ImportError::DuplicateParameter
    );
    assert_eq!(
        err(r#"{"version":1,"servers":["not-an-object"]}"#),
        ImportError::InvalidJson
    );
    assert_eq!(
        import_subscription_collect(b"{\"version\":1,\"servers\":[").unwrap_err(),
        ImportError::InvalidJson
    );
}

fn sip008_all_bad() -> &'static str {
    r#"{"version":1,"servers":[
      {"name":"bad-one","server":"192.0.2.20","port":0,"password":"sip-all-bad-secret-fake-1","method":"aes-256-gcm","allowInsecure":true},
      {"name":"bad-two","server":"192.0.2.21","port":443,"password":"","method":"aes-256-gcm"}
    ]}"#
}

// --- Resource bounds, structured-input defenses, and secret redaction ---

#[test]
fn secret_debug_display_and_error_redaction() {
    let secret = SecretString::new("secret-canary-fake");
    let debug = format!("{secret:?}");
    let display = format!("{secret}");
    assert!(debug.contains("redacted"));
    assert!(display.contains("redacted"));
    assert!(!debug.contains("secret-canary-fake"));
    assert!(!display.contains("secret-canary-fake"));
    assert_eq!(secret.expose_secret(), "secret-canary-fake");

    let node = import_subscription(b"trojan://p%40ss-secret-fake@example.com:443#visible-name")
        .expect("valid trojan")
        .nodes
        .remove(0);
    let debug = format!("{node:?}");
    assert!(debug.contains("visible-name"));
    assert!(debug.contains("redacted"));
    assert!(!debug.contains("p@ss-secret-fake"));
    let explicit = node.to_clash_proxy_value();
    assert_eq!(explicit["name"], "visible-name");
    assert_eq!(explicit["password"], "p@ss-secret-fake");
    assert_eq!(explicit["skip-cert-verify"], json!(false));

    let insecure =
        import_subscription(b"trojan://error-secret-fake@example.com:443?allowInsecure=true")
            .expect_err("insecure flag");
    assert_eq!(insecure, ImportError::InsecureSkipVerify);
    let text = format!("{insecure} {insecure:?}");
    assert!(!text.contains("error-secret-fake"));
    assert_eq!(insecure.code(), "INSECURE_SKIP_VERIFY");
}

#[test]
fn input_entry_line_and_structured_resource_limits_are_enforced() {
    // Raw input cap and collect-mode cannot bypass document-level limits.
    let oversized = vec![b' '; MAX_INPUT_BYTES + 1];
    assert_eq!(
        import_subscription(&oversized).unwrap_err(),
        ImportError::InputTooLarge
    );
    assert_eq!(
        import_subscription_collect(&oversized).unwrap_err(),
        ImportError::InputTooLarge
    );
    assert_eq!(
        import_subscription(&vec![b' '; MAX_INPUT_BYTES]).unwrap_err(),
        ImportError::EmptyInput
    );

    // Per-line limit applies before comments/blanks are skipped.
    let long_comment = format!("#{}", "a".repeat(MAX_LINE_BYTES));
    assert_eq!(long_comment.len(), MAX_LINE_BYTES + 1);
    let input = format!("trojan://pw@example.com:443#ok\n{long_comment}");
    assert_eq!(err(&input), ImportError::LineTooLong);

    // Exactly MAX_NODES entries are accepted; one more is a fatal limit error.
    let line = "trojan://u@example.com:443#dup";
    let at_limit = vec![line; MAX_NODES].join("\n");
    let report = import_subscription(at_limit.as_bytes()).expect("4096 nodes allowed");
    assert_eq!(report.nodes.len(), MAX_NODES);
    assert_eq!(report.nodes[0].name, "dup");
    assert_eq!(report.nodes[1].name, "dup (2)");
    assert_eq!(report.nodes[MAX_NODES - 1].name, "dup (4096)");
    let over_limit = vec![line; MAX_NODES + 1].join("\n");
    assert_eq!(err(&over_limit), ImportError::TooManyNodes);
    assert_eq!(
        import_subscription_collect(over_limit.as_bytes()).unwrap_err(),
        ImportError::TooManyNodes
    );

    // Structured JSON: node budget and nesting depth are bounded before use.
    let json_nodes = format!(
        "{{\"version\":1,\"servers\":[],\"pad\":[{}]}}",
        vec!["0"; MAX_STRUCTURED_NODES].join(",")
    );
    assert!(json_nodes.len() < MAX_INPUT_BYTES);
    assert_eq!(err(&json_nodes), ImportError::JsonLimitExceeded);
    let json_depth = format!(
        "{{\"version\":1,\"servers\":[],\"pad\":{}0{}}}",
        "[".repeat(MAX_YAML_DEPTH + 2),
        "]".repeat(MAX_YAML_DEPTH + 2)
    );
    assert_eq!(err(&json_depth), ImportError::JsonLimitExceeded);

    // YAML: node budget, nesting depth, alias count, and anchor count.
    let yaml_nodes = format!("pad: [{}]", vec!["0"; MAX_STRUCTURED_NODES].join(","));
    assert!(yaml_nodes.len() < MAX_INPUT_BYTES);
    assert_eq!(err(&yaml_nodes), ImportError::YamlNodeLimit);
    let yaml_depth = format!(
        "a: {}0{}",
        "{a: ".repeat(MAX_YAML_DEPTH + 2),
        "}".repeat(MAX_YAML_DEPTH + 2)
    );
    assert_eq!(err(&yaml_depth), ImportError::YamlDepthLimit);
    let alias_bomb = format!(
        "base: &x 1\nlist: [{}]\n",
        vec!["*x"; MAX_YAML_ALIASES + 1].join(", ")
    );
    assert_eq!(err(&alias_bomb), ImportError::YamlAliasLimit);
    let anchor_bomb = (0..=MAX_YAML_ANCHORS)
        .map(|i| format!("a{i}: &x{i} 1"))
        .collect::<Vec<_>>()
        .join("\n");
    assert_eq!(err(&anchor_bomb), ImportError::YamlAliasLimit);

    // YAML/JSON duplicate keys are rejected, and unsupported tags are not expanded.
    assert_eq!(
        err("proxies:\n  - name: a\n    name: b"),
        ImportError::YamlDuplicateKey
    );
    assert_eq!(err("a: !custom 1"), ImportError::YamlUnsupportedTag);
    assert_eq!(err("mixed-port: 7890\n"), ImportError::YamlMissingProxies);
    assert_eq!(err("proxies:\n  - {\n"), ImportError::InvalidYaml);
}
