use yone_import::*;

fn b64(data: &[u8]) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let n = ((chunk[0] as u32) << 16)
            | ((chunk.get(1).copied().unwrap_or(0) as u32) << 8)
            | chunk.get(2).copied().unwrap_or(0) as u32;
        out.push(ALPHABET[((n >> 18) & 63) as usize] as char);
        out.push(ALPHABET[((n >> 12) & 63) as usize] as char);
        if chunk.len() > 1 {
            out.push(ALPHABET[((n >> 6) & 63) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(ALPHABET[(n & 63) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn b64_unpadded(data: &[u8]) -> String {
    b64(data).trim_end_matches('=').to_owned()
}

fn b64url_unpadded(data: &[u8]) -> String {
    b64_unpadded(data).replace('+', "-").replace('/', "_")
}

fn parse_uri(uri: &str) -> ImportReport {
    let report = import_subscription(uri.as_bytes()).expect("URI should import");
    assert_eq!(report.format, ImportFormat::SingleUri, "uri={uri}");
    assert_eq!(report.base64_layers, 0);
    assert!(report.rejected.is_empty());
    report
}

fn one(uri: &str) -> ImportedNode {
    let mut report = parse_uri(uri);
    assert_eq!(report.nodes.len(), 1, "uri={uri}");
    report.nodes.remove(0)
}

fn err(uri: &str) -> ImportError {
    match import_subscription(uri.as_bytes()) {
        Ok(report) => panic!("expected error for {uri}, got {:?}", report.nodes),
        Err(error) => error,
    }
}

fn ss_sip002(userinfo: &str, hostport: &str, suffix: &str) -> String {
    format!("ss://{userinfo}@{hostport}{suffix}")
}

const UUID: &str = "123e4567-e89b-12d3-a456-426614174000";

#[test]
fn shadowsocks_sip002_with_percent_encoded_padding_and_fragment() {
    let userinfo = b64(b"aes-256-gcm:p@ss:word").replace('=', "%3D");
    let uri = ss_sip002(
        &userinfo,
        "Example.COM:8388/?",
        "plugin=obfs-local%3Bobfs%3Dhttp%3Bobfs-host%3Dcdn.example.com#Tokyo%20%F0%9F%97%BC",
    );
    let node = one(&uri);
    assert_eq!(node.name, "Tokyo 🗼");
    assert_eq!(node.server, "example.com");
    assert_eq!(node.port, 8388);
    assert_eq!(node.kind(), ProtocolKind::Shadowsocks);
    assert_eq!(node.protocol_name(), "ss");
    let ProxyProtocol::Shadowsocks(cfg) = &node.protocol else {
        panic!("ss")
    };
    assert_eq!(cfg.method, "aes-256-gcm");
    assert_eq!(cfg.password.expose_secret(), "p@ss:word");
    let plugin = cfg.plugin.as_ref().expect("plugin");
    assert_eq!(plugin.name, "obfs");
    assert_eq!(plugin.opts.get("mode").map(String::as_str), Some("http"));
    assert_eq!(
        plugin.opts.get("host").map(String::as_str),
        Some("cdn.example.com")
    );
}

#[test]
fn shadowsocks_unpadded_base64url_and_ipv6_default_name() {
    let userinfo = b64url_unpadded(b"chacha20-ietf-poly1305:secret-pw");
    let uri = ss_sip002(&userinfo, "[2001:DB8::1]:443", "");
    let node = one(&uri);
    assert_eq!(node.server, "2001:db8::1");
    assert_eq!(node.port, 443);
    assert_eq!(node.name, "ss-[2001:db8::1]:443");
    let ProxyProtocol::Shadowsocks(cfg) = &node.protocol else {
        panic!("ss")
    };
    assert_eq!(cfg.password.expose_secret(), "secret-pw");
}

#[test]
fn shadowsocks_legacy_whole_base64_and_v2ray_plugin() {
    let legacy = format!(
        "ss://{}#Legacy",
        b64_unpadded(b"chacha20-ietf-poly1305:pw@legacy.example:12345")
    );
    let node = one(&legacy);
    assert_eq!(node.name, "Legacy");
    assert_eq!(node.server, "legacy.example");
    assert_eq!(node.port, 12345);

    let userinfo = b64(b"aes-128-gcm:abc");
    let uri = ss_sip002(
        &userinfo,
        "ss.example:8443",
        "/?plugin=v2ray-plugin%3Bmode%3Dwebsocket%3Bhost%3Dws.example%3Bpath%3D%2Fws%3Btls%3Bmux%3D0#V2Ray",
    );
    let node = one(&uri);
    assert_eq!(node.name, "V2Ray");
    let ProxyProtocol::Shadowsocks(cfg) = &node.protocol else {
        panic!("ss")
    };
    let plugin = cfg.plugin.as_ref().expect("plugin");
    assert_eq!(plugin.name, "v2ray-plugin");
    assert_eq!(
        plugin.opts.get("mode").map(String::as_str),
        Some("websocket")
    );
    assert_eq!(
        plugin.opts.get("host").map(String::as_str),
        Some("ws.example")
    );
    assert_eq!(plugin.opts.get("path").map(String::as_str), Some("/ws"));
    assert_eq!(plugin.opts.get("tls").map(String::as_str), Some("true"));
    assert!(!plugin.opts.contains_key("mux"));
}

#[test]
fn shadowsocks_plugins_reject_unknown_and_bad_options() {
    let ui = b64(b"aes-256-gcm:pw");
    let unknown = ss_sip002(&ui, "example.com:443", "/?plugin=kcptun%3Bmode%3Dfast#x");
    assert_eq!(err(&unknown), ImportError::UnsupportedPlugin);
    let bad_obfs = ss_sip002(&ui, "example.com:443", "/?plugin=obfs-local%3Bobfs%3Dftp#x");
    assert_eq!(err(&bad_obfs), ImportError::InvalidField);
    let bad_v2_opt = ss_sip002(
        &ui,
        "example.com:443",
        "/?plugin=v2ray-plugin%3Bunknown%3D1#x",
    );
    assert_eq!(err(&bad_v2_opt), ImportError::UnsupportedPlugin);
    let missing_mode = ss_sip002(
        &ui,
        "example.com:443",
        "/?plugin=obfs-local%3Bobfs-host%3Dexample.com#x",
    );
    assert_eq!(err(&missing_mode), ImportError::MissingField);
}

#[test]
fn vmess_v2rayn_websocket_tls_full_fields() {
    let payload = format!(
        r#"{{"v":"2","ps":"VMess WS","add":"vm.example.com","port":"443","id":"{UUID}","aid":"0","scy":"auto","net":"ws","type":"none","host":"cdn.example.com","path":"/vmess","tls":"tls","sni":"sni.example.com","alpn":"h2,http/1.1","fp":"chrome"}}"#,
    );
    // Standard base64, unpadded, with whitespace permitted by the decoder.
    let encoded = b64_unpadded(payload.as_bytes());
    let uri = format!("vmess://{}", encoded);
    let node = one(&uri);
    assert_eq!(node.name, "VMess WS");
    assert_eq!(node.server, "vm.example.com");
    assert_eq!(node.port, 443);
    assert_eq!(node.kind(), ProtocolKind::Vmess);
    let ProxyProtocol::Vmess(cfg) = &node.protocol else {
        panic!("vmess")
    };
    assert_eq!(cfg.uuid.expose_secret(), UUID);
    assert_eq!(cfg.alter_id, 0);
    assert_eq!(cfg.security, "auto");
    assert!(
        matches!(&cfg.transport, Transport::WebSocket(ws) if ws.path.as_deref() == Some("/vmess") && ws.host.as_deref() == Some("cdn.example.com"))
    );
    assert!(cfg.tls.enabled);
    assert!(!cfg.tls.skip_cert_verify);
    assert_eq!(cfg.tls.sni.as_deref(), Some("sni.example.com"));
    assert_eq!(cfg.tls.alpn, vec!["h2", "http/1.1"]);
    assert_eq!(cfg.tls.fingerprint.as_deref(), Some("chrome"));
}

#[test]
fn vmess_grpc_numeric_fields_and_no_fragment() {
    let payload = format!(
        r#"{{"v":2,"add":"[2001:db8::9]","port":8443,"id":"{UUID}","aid":4,"scy":"chacha20-poly1305","net":"grpc","type":"none","path":"grpc-svc","tls":true,"sni":"grpc.example.com"}}"#,
    );
    let uri = format!("vmess://{}", b64(payload.as_bytes()));
    let node = one(&uri);
    assert_eq!(node.server, "2001:db8::9");
    assert_eq!(node.port, 8443);
    assert_eq!(node.name, "vmess-[2001:db8::9]:8443");
    let ProxyProtocol::Vmess(cfg) = &node.protocol else {
        panic!("vmess")
    };
    assert_eq!(cfg.alter_id, 4);
    assert_eq!(cfg.security, "chacha20-poly1305");
    assert!(matches!(&cfg.transport, Transport::Grpc(g) if g.service_name == "grpc-svc"));
    assert!(cfg.tls.enabled);
}

#[test]
fn vmess_plaintext_tcp_and_percent_encoded_base64() {
    let payload = format!(
        r#"{{"v":"2","ps":"Plain","add":"tcp.example.com","port":"80","id":"{UUID}","net":"tcp","tls":"none"}}"#,
    );
    let encoded = b64(payload.as_bytes()).replace('=', "%3D");
    let node = one(&format!("vmess://{encoded}"));
    assert_eq!(node.name, "Plain");
    assert_eq!(node.port, 80);
    let ProxyProtocol::Vmess(cfg) = &node.protocol else {
        panic!("vmess")
    };
    assert!(matches!(cfg.transport, Transport::Tcp));
    assert!(!cfg.tls.enabled);
    assert_eq!(cfg.alter_id, 0);
    assert_eq!(cfg.security, "auto");
}

#[test]
fn vless_tls_ws_with_flow_alpn_fingerprint() {
    let uri = format!(
        "vless://{UUID}@VLESS.Example.com:443/?encryption=none&security=tls&sni=sni.example.com&type=ws&path=%2Fws&host=cdn.example.com&flow=xtls-rprx-vision&fp=chrome&alpn=h2%2Chttp%2F1.1#VLESS%20WS"
    );
    let node = one(&uri);
    assert_eq!(node.name, "VLESS WS");
    assert_eq!(node.server, "vless.example.com");
    assert_eq!(node.port, 443);
    assert_eq!(node.kind(), ProtocolKind::Vless);
    let ProxyProtocol::Vless(cfg) = &node.protocol else {
        panic!("vless")
    };
    assert_eq!(cfg.uuid.expose_secret(), UUID);
    assert_eq!(cfg.flow.as_deref(), Some("xtls-rprx-vision"));
    assert!(
        matches!(&cfg.transport, Transport::WebSocket(ws) if ws.path.as_deref() == Some("/ws") && ws.host.as_deref() == Some("cdn.example.com"))
    );
    assert!(cfg.tls.enabled);
    assert!(cfg.tls.reality.is_none());
    assert_eq!(cfg.tls.sni.as_deref(), Some("sni.example.com"));
    assert_eq!(cfg.tls.fingerprint.as_deref(), Some("chrome"));
    assert_eq!(cfg.tls.alpn, vec!["h2", "http/1.1"]);
    assert!(!cfg.tls.skip_cert_verify);
}

#[test]
fn vless_reality_grpc_and_tcp_plaintext() {
    let uri = format!(
        "vless://{UUID}@[2001:db8::2]:443?encryption=none&security=reality&sni=www.example.com&fp=chrome&type=grpc&serviceName=grpc-svc&mode=multi&pbk=S4aXpublic-key_1234567890abcdefghijkl&sid=abcd&spx=%2Fspider&flow=xtls-rprx-vision-udp443#Reality"
    );
    // mode=multi is unknown here and must be rejected explicitly.
    assert_eq!(err(&uri), ImportError::UnsupportedField);
    let uri = format!(
        "vless://{UUID}@[2001:db8::2]:443?encryption=none&security=reality&sni=www.example.com&fp=chrome&type=grpc&serviceName=grpc-svc&pbk=S4aXpublic-key_1234567890abcdefghijkl&sid=abcd&spx=%2Fspider&flow=xtls-rprx-vision-udp443#Reality"
    );
    let node = one(&uri);
    assert_eq!(node.name, "Reality");
    assert_eq!(node.server, "2001:db8::2");
    let ProxyProtocol::Vless(cfg) = &node.protocol else {
        panic!("vless")
    };
    assert!(matches!(&cfg.transport, Transport::Grpc(g) if g.service_name == "grpc-svc"));
    assert!(cfg.tls.enabled);
    let reality = cfg.tls.reality.as_ref().expect("reality");
    assert_eq!(reality.public_key, "S4aXpublic-key_1234567890abcdefghijkl");
    assert_eq!(reality.short_id.as_deref(), Some("abcd"));
    assert_eq!(reality.spider_x.as_deref(), Some("/spider"));
    assert_eq!(cfg.flow.as_deref(), Some("xtls-rprx-vision-udp443"));

    let plain = format!("vless://{UUID}@v6.example.com:80?encryption=none&type=tcp#Plain");
    let node = one(&plain);
    let ProxyProtocol::Vless(cfg) = &node.protocol else {
        panic!("vless")
    };
    assert!(matches!(cfg.transport, Transport::Tcp));
    assert!(!cfg.tls.enabled);
}

#[test]
fn trojan_ws_and_grpc_with_percent_encoded_password() {
    let uri = "trojan://p%40ss%3Aword@trojan.example.com:443?security=tls&sni=sni.example.com&type=ws&path=%2Ftr&host=cdn.example.com&alpn=h2%2Chttp%2F1.1&fp=chrome#Trojan%20WS";
    let node = one(uri);
    assert_eq!(node.name, "Trojan WS");
    assert_eq!(node.kind(), ProtocolKind::Trojan);
    let ProxyProtocol::Trojan(cfg) = &node.protocol else {
        panic!("trojan")
    };
    assert_eq!(cfg.password.expose_secret(), "p@ss:word");
    assert!(cfg.tls.enabled);
    assert!(!cfg.tls.skip_cert_verify);
    assert_eq!(cfg.tls.sni.as_deref(), Some("sni.example.com"));
    assert_eq!(cfg.tls.alpn, vec!["h2", "http/1.1"]);
    assert_eq!(cfg.tls.fingerprint.as_deref(), Some("chrome"));
    assert!(
        matches!(&cfg.transport, Transport::WebSocket(ws) if ws.path.as_deref() == Some("/tr") && ws.host.as_deref() == Some("cdn.example.com"))
    );

    let grpc = "trojan://s3cr3t@trojan.example.com:8443?type=grpc&serviceName=svc#Trojan%20gRPC";
    let node = one(grpc);
    let ProxyProtocol::Trojan(cfg) = &node.protocol else {
        panic!("trojan")
    };
    assert_eq!(cfg.password.expose_secret(), "s3cr3t");
    assert!(matches!(&cfg.transport, Transport::Grpc(g) if g.service_name == "svc"));
    assert_eq!(node.name, "Trojan gRPC");
}

#[test]
fn hysteria2_and_hy2_auth_obfs_ipv6() {
    let uri = "hysteria2://user%40pass@hy.example.com:8443?sni=hy.example.com&alpn=h3&obfs=salamander&obfs-password=ob%3Afs%21#HY2";
    let node = one(uri);
    assert_eq!(node.name, "HY2");
    assert_eq!(node.kind(), ProtocolKind::Hysteria2);
    let ProxyProtocol::Hysteria2(cfg) = &node.protocol else {
        panic!("hy2")
    };
    assert_eq!(
        cfg.auth.as_ref().map(SecretString::expose_secret),
        Some("user@pass")
    );
    assert_eq!(cfg.tls.sni.as_deref(), Some("hy.example.com"));
    assert_eq!(cfg.tls.alpn, vec!["h3"]);
    assert!(cfg.tls.enabled);
    let obfs = cfg.obfs.as_ref().expect("obfs");
    assert_eq!(obfs.kind, "salamander");
    assert_eq!(obfs.password.expose_secret(), "ob:fs!");

    let no_auth = "hy2://[2001:db8::3]:443?obfs=none#HY2%20v6";
    let node = one(no_auth);
    assert_eq!(node.name, "HY2 v6");
    assert_eq!(node.server, "2001:db8::3");
    let ProxyProtocol::Hysteria2(cfg) = &node.protocol else {
        panic!("hy2")
    };
    assert!(cfg.auth.is_none());
    assert!(cfg.obfs.is_none());
}

#[test]
fn tuic_uuid_password_and_token_forms() {
    let uuid_form = format!(
        "tuic://{UUID}:p%40ss%3Aword@tuic.example.com:443?sni=tuic.example.com&alpn=h3&congestion_control=bbr#TUIC"
    );
    let node = one(&uuid_form);
    assert_eq!(node.name, "TUIC");
    assert_eq!(node.kind(), ProtocolKind::Tuic);
    let ProxyProtocol::Tuic(cfg) = &node.protocol else {
        panic!("tuic")
    };
    match &cfg.auth {
        TuicAuth::UuidPassword { uuid, password } => {
            assert_eq!(uuid.expose_secret(), UUID);
            assert_eq!(password.expose_secret(), "p@ss:word");
        }
        other => panic!("unexpected auth {other:?}"),
    }
    assert_eq!(cfg.congestion.as_deref(), Some("bbr"));
    assert_eq!(cfg.tls.sni.as_deref(), Some("tuic.example.com"));
    assert_eq!(cfg.tls.alpn, vec!["h3"]);
    assert!(cfg.tls.enabled);

    let token_uri =
        "tuic://tok%40en%2Fsecret@tuic.example.com:8443?congestion=new_reno#TUIC%20Token";
    let node = one(token_uri);
    assert_eq!(node.name, "TUIC Token");
    let ProxyProtocol::Tuic(cfg) = &node.protocol else {
        panic!("tuic")
    };
    match &cfg.auth {
        TuicAuth::Token(token) => assert_eq!(token.expose_secret(), "tok@en/secret"),
        other => panic!("unexpected auth {other:?}"),
    }
    assert_eq!(cfg.congestion.as_deref(), Some("new_reno"));
}

#[test]
fn http_https_socks_uris_and_plain_proxy() {
    let https = "https://user%40name:p%40ss%3Aword@proxy.example.com:8443?sni=proxy.example.com&alpn=h2#HTTPS";
    let node = one(https);
    assert_eq!(node.name, "HTTPS");
    assert_eq!(node.protocol_name(), "https");
    let ProxyProtocol::Http(cfg) = &node.protocol else {
        panic!("http")
    };
    let auth = cfg.auth.as_ref().expect("auth");
    assert_eq!(auth.username.expose_secret(), "user@name");
    assert_eq!(auth.password.expose_secret(), "p@ss:word");
    assert!(cfg.tls.enabled);
    assert_eq!(cfg.tls.sni.as_deref(), Some("proxy.example.com"));
    assert_eq!(cfg.tls.alpn, vec!["h2"]);

    let node = one("http://proxy.example.com:8080#HTTP");
    assert_eq!(node.protocol_name(), "http");
    let ProxyProtocol::Http(cfg) = &node.protocol else {
        panic!("http")
    };
    assert!(cfg.auth.is_none());
    assert!(!cfg.tls.enabled);

    let socks = "socks5://user:p%40ss@[2001:db8::4]:1080#SOCKS";
    let node = one(socks);
    assert_eq!(node.name, "SOCKS");
    assert_eq!(node.server, "2001:db8::4");
    assert_eq!(node.port, 1080);
    assert_eq!(node.kind(), ProtocolKind::Socks5);
    let ProxyProtocol::Socks5(cfg) = &node.protocol else {
        panic!("socks")
    };
    let auth = cfg.auth.as_ref().expect("auth");
    assert_eq!(auth.username.expose_secret(), "user");
    assert_eq!(auth.password.expose_secret(), "p@ss");
    let socks_alias = one("socks://proxy.example.com:1080");
    assert_eq!(socks_alias.kind(), ProtocolKind::Socks5);
    assert_eq!(socks_alias.server, "proxy.example.com");

    let plain_report = import_subscription(b"user:p%40ss@Plain.Example:8080#Plain%20Proxy")
        .expect("plain proxy imports");
    assert_eq!(plain_report.format, ImportFormat::PlainUriList);
    let plain = plain_report
        .nodes
        .into_iter()
        .next()
        .expect("one plain proxy");
    assert_eq!(plain.name, "Plain Proxy");
    assert_eq!(plain.server, "plain.example");
    assert_eq!(plain.kind(), ProtocolKind::Http);
    assert_eq!(plain.protocol_name(), "http");
    let ProxyProtocol::Http(cfg) = &plain.protocol else {
        panic!("plain http")
    };
    assert!(cfg.auth.is_some());
    assert!(!cfg.tls.enabled);
}
