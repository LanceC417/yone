use yone_import::*;

fn b64(data: &[u8]) -> String {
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

fn err(input: &str) -> ImportError {
    match import_subscription(input.as_bytes()) {
        Ok(report) => panic!("expected error for {input:?}, got {:?}", report.nodes),
        Err(e) => e,
    }
}

fn vmess(json: &str) -> String {
    format!("vmess://{}", b64(json.as_bytes()))
}

const UUID: &str = "123e4567-e89b-12d3-a456-426614174000";

#[test]
fn ports_missing_zero_and_out_of_range_are_rejected() {
    for uri in [
        "trojan://pw@example.com#NoPort",
        "trojan://pw@example.com:0#Zero",
        "trojan://pw@example.com:65536#Big",
        "trojan://pw@example.com:abc#Alpha",
        "trojan://pw@example.com:+443#Sign",
        "https://example.com:99999#Bad",
    ] {
        let error = err(uri);
        assert!(
            matches!(error, ImportError::MissingPort | ImportError::InvalidPort),
            "unexpected {error:?} for {uri}"
        );
    }
    assert_eq!(err("trojan://pw@example.com"), ImportError::MissingPort);
    assert_eq!(err("trojan://pw@example.com:0"), ImportError::InvalidPort);
    assert_eq!(
        err("trojan://pw@example.com:65536"),
        ImportError::InvalidPort
    );
    assert_eq!(err("trojan://pw@example.com:"), ImportError::MissingPort);
    // Boundary ports are valid.
    assert_eq!(
        import_subscription(b"trojan://pw@example.com:1")
            .unwrap()
            .nodes[0]
            .port,
        1
    );
    assert_eq!(
        import_subscription(b"trojan://pw@example.com:65535")
            .unwrap()
            .nodes[0]
            .port,
        65535
    );
}

#[test]
fn invalid_hosts_and_ipv6_forms_are_rejected() {
    for uri in [
        "trojan://pw@bad_host.example:443",
        "trojan://pw@-bad.example:443",
        "trojan://pw@bad-.example:443",
        "trojan://pw@[2001:db8:::1]:443",
        "trojan://pw@[2001:db8::1:443",
        "trojan://pw@2001:db8::1:443",
        "trojan://pw@:443",
        "trojan://pw@[]:443",
    ] {
        assert_eq!(err(uri), ImportError::InvalidHost, "uri={uri}");
    }
    // Bracketed IPv6 with an explicit port is accepted and canonicalized.
    let report = import_subscription(b"trojan://pw@[2001:0db8:0:0:0:0:0:1]:443").unwrap();
    assert_eq!(report.nodes[0].server, "2001:db8::1");
}

#[test]
fn uuid_validation_is_strict() {
    for bad in [
        "not-a-uuid",
        "123e4567-e89b-12d3-a456-42661417400",
        "123e4567-e89b-12d3-a456-4266141740000",
        "123e4567e89b12d3a456426614174000",
        "123e4567-e89b-12d3-a456-42661417400g",
    ] {
        let vless = format!("vless://{bad}@example.com:443#x");
        assert_eq!(err(&vless), ImportError::InvalidUuid, "bad={bad}");
        let tuic = format!("tuic://{bad}:pw@example.com:443#x");
        assert_eq!(err(&tuic), ImportError::InvalidUuid, "bad={bad}");
    }
    // Uppercase UUID is valid and canonicalized to lowercase.
    let upper = "123E4567-E89B-12D3-A456-426614174000";
    let uri = format!("vless://{upper}@example.com:443#Upper");
    let report = import_subscription(uri.as_bytes()).unwrap();
    let ProxyProtocol::Vless(cfg) = &report.nodes[0].protocol else {
        panic!("vless")
    };
    assert_eq!(
        cfg.uuid.expose_secret(),
        "123e4567-e89b-12d3-a456-426614174000"
    );
}

#[test]
fn empty_password_and_empty_auth_are_rejected() {
    let ui = b64(b"aes-256-gcm:");
    assert_eq!(
        err(&format!("ss://{ui}@example.com:8388")),
        ImportError::EmptyCredential
    );
    assert_eq!(
        err("trojan://@example.com:443"),
        ImportError::EmptyCredential
    );
    assert_eq!(
        err("https://:pass@example.com:443"),
        ImportError::EmptyCredential
    );
    assert_eq!(
        err("https://user:@example.com:443"),
        ImportError::EmptyCredential
    );
    assert_eq!(err("user:@example.com:443"), ImportError::EmptyCredential);
    assert_eq!(err("user:pass@example.com"), ImportError::MissingPort);
    assert_eq!(
        err("hysteria2://@example.com:443"),
        ImportError::EmptyCredential
    );
}

#[test]
fn unknown_scheme_and_malformed_uris() {
    assert_eq!(err("ftp://example.com:21"), ImportError::UnsupportedScheme);
    assert_eq!(err("unknown://host:443"), ImportError::UnsupportedScheme);
    assert_eq!(
        err("trojan://pw@example.com:443//"),
        ImportError::InvalidUri
    );
    assert_eq!(
        err("trojan://pw@example.com:443/path"),
        ImportError::InvalidUri
    );
    assert_eq!(err("this is not a URI!"), ImportError::InvalidUri);
    assert_eq!(err("example.com:443"), ImportError::InvalidUri);
    assert_eq!(
        err("trojan://p%ZZ@example.com:443"),
        ImportError::InvalidUri
    );
    assert_eq!(err("trojan://%FF@example.com:443"), ImportError::InvalidUri);
    assert_eq!(
        err("trojan://pw@example.com:443#bad%ZZ"),
        ImportError::InvalidUri
    );
}

#[test]
fn control_characters_are_rejected_everywhere_and_never_echoed() {
    assert_eq!(
        err("trojan://pw@example.com:443\0"),
        ImportError::ControlCharacter
    );
    assert_eq!(
        err("trojan://pw@example.com:443\u{7f}"),
        ImportError::ControlCharacter
    );
    assert_eq!(
        err("trojan://pw@example.com:443\u{85}"),
        ImportError::ControlCharacter
    );
    assert_eq!(
        err("trojan://pw%0d%0aHost%3Aevil@example.com:443"),
        ImportError::ControlCharacter
    );
    assert_eq!(
        err("trojan://pw@example.com:443#bad%0d%0aHost%3Aevil"),
        ImportError::ControlCharacter
    );
    assert_eq!(
        err("trojan://pw@example.com:443?sni=bad%0aevil.com"),
        ImportError::ControlCharacter
    );
}

#[test]
fn insecure_skip_verify_flags_are_always_rejected_and_false_is_kept_safe() {
    for uri in [
        "trojan://pw@example.com:443?allowInsecure=1",
        "trojan://pw@example.com:443?allowInsecure=true",
        "trojan://pw@example.com:443?insecure=1",
        "trojan://pw@example.com:443?skip-cert-verify=true",
        "hysteria2://pw@example.com:443?insecure=true",
        "tuic://token@example.com:443?skip-cert-verify=1",
        "https://example.com:443?allowInsecure=1",
        &vmess(&format!(
            r#"{{"v":"2","add":"example.com","port":443,"id":"{UUID}","net":"tcp","tls":true,"allowInsecure":true}}"#
        )),
    ] {
        assert_eq!(err(uri), ImportError::InsecureSkipVerify, "uri={uri}");
    }
    for uri in [
        "trojan://pw@example.com:443?allowInsecure=0#Safe",
        "hysteria2://pw@example.com:443?insecure=false#Safe",
        "tuic://token@example.com:443?skip-cert-verify=false#Safe",
        "https://example.com:443?allowInsecure=false#Safe",
    ] {
        let report = import_subscription(uri.as_bytes()).expect("insecure=false accepted");
        let node = &report.nodes[0];
        let tls = match &node.protocol {
            ProxyProtocol::Trojan(c) => &c.tls,
            ProxyProtocol::Hysteria2(c) => &c.tls,
            ProxyProtocol::Tuic(c) => &c.tls,
            ProxyProtocol::Http(c) => &c.tls,
            _ => panic!("unexpected protocol"),
        };
        assert!(tls.enabled);
        assert!(
            !tls.skip_cert_verify,
            "import must not enable skip verification"
        );
    }
    // Non-boolean values are rejected, never coerced to truthy/falsey.
    assert_eq!(
        err("trojan://pw@example.com:443?allowInsecure=yes"),
        ImportError::InvalidField
    );
    // Two insecure aliases at once are a duplicate parameter.
    assert_eq!(
        err("trojan://pw@example.com:443?allowInsecure=0&insecure=false"),
        ImportError::DuplicateParameter
    );
}

#[test]
fn unknown_or_conflicting_transport_security_and_query_fields_are_rejected() {
    assert_eq!(
        err("vless://123e4567-e89b-12d3-a456-426614174000@example.com:443?type=kcp"),
        ImportError::UnsupportedTransport
    );
    assert_eq!(
        err("trojan://pw@example.com:443?type=http"),
        ImportError::UnsupportedTransport
    );
    assert_eq!(
        err("trojan://pw@example.com:443?type=ws&path=%2Fws&serviceName=nope"),
        ImportError::InvalidField
    );
    assert_eq!(
        err("vless://123e4567-e89b-12d3-a456-426614174000@example.com:443?security=xtls"),
        ImportError::UnsupportedSecurity
    );
    assert_eq!(
        err("vless://123e4567-e89b-12d3-a456-426614174000@example.com:443?encryption=aes"),
        ImportError::UnsupportedSecurity
    );
    assert_eq!(
        err(&vmess(&format!(
            r#"{{"v":"2","add":"example.com","port":443,"id":"{UUID}","net":"quic"}}"#
        ))),
        ImportError::UnsupportedTransport
    );
    assert_eq!(
        err(&vmess(&format!(
            r#"{{"v":"2","add":"example.com","port":443,"id":"{UUID}","net":"tcp","tls":"xtls"}}"#
        ))),
        ImportError::UnsupportedSecurity
    );
    assert_eq!(
        err("trojan://pw@example.com:443?unknown=1"),
        ImportError::UnsupportedField
    );
    assert_eq!(
        err("http://example.com:8080?sni=example.com"),
        ImportError::InvalidField
    );
    assert_eq!(
        err("socks5://example.com:1080?udp=true"),
        ImportError::UnsupportedField
    );
    assert_eq!(
        err("hysteria2://pw@example.com:443?obfs=salamander"),
        ImportError::MissingField
    );
    assert_eq!(
        err("hysteria2://pw@example.com:443?obfs=salamander&obfs-password="),
        ImportError::EmptyCredential
    );
    assert_eq!(
        err("hysteria2://pw@example.com:443?obfs=gecko"),
        ImportError::InvalidField
    );
    assert_eq!(
        err("hysteria2://pw@example.com:443?obfs-password=x"),
        ImportError::InvalidField
    );
    assert_eq!(
        err("tuic://token@example.com:443?congestion=reno"),
        ImportError::InvalidField
    );
}

#[test]
fn vmess_json_version_fields_and_base64_errors() {
    assert_eq!(
        err(&vmess(&format!(
            r#"{{"v":"3","add":"example.com","port":443,"id":"{UUID}","net":"tcp"}}"#
        ))),
        ImportError::InvalidField
    );
    assert_eq!(
        err(&vmess(&format!(
            r#"{{"add":"example.com","port":443,"id":"{UUID}","net":"tcp"}}"#
        ))),
        ImportError::MissingField
    );
    assert_eq!(
        err(&vmess(&format!(
            r#"{{"v":"2","add":"example.com","port":70000,"id":"{UUID}","net":"tcp"}}"#
        ))),
        ImportError::InvalidPort
    );
    assert_eq!(
        err(&vmess(&format!(
            r#"{{"v":"2","add":"example.com","port":443,"id":"{UUID}","net":"tcp","unexpected":1}}"#
        ))),
        ImportError::UnsupportedField
    );
    assert_eq!(
        err(&vmess(&format!(
            r#"{{"v":"2","add":"example.com","port":443,"id":"{UUID}","net":"tcp","tls":false,"sni":"a.example"}}"#
        ))),
        ImportError::InvalidField
    );
    assert_eq!(err("vmess://not-base64!!"), ImportError::Base64Invalid);
    assert_eq!(
        err(&format!("vmess://{}", b64(b"not json"))),
        ImportError::InvalidJson
    );
    // Wrong JSON root type and duplicate keys.
    assert_eq!(
        err(&format!("vmess://{}", b64(b"[]"))),
        ImportError::InvalidJson
    );
    assert_eq!(
        err(&format!(
            "vmess://{}",
            b64(format!(
                r#"{{"v":"2","v":"2","add":"example.com","port":443,"id":"{UUID}","net":"tcp"}}"#
            )
            .as_bytes())
        )),
        ImportError::DuplicateParameter
    );
}

#[test]
fn query_limits_duplicates_and_bad_percent_encoding() {
    assert_eq!(
        err("trojan://pw@example.com:443?sni=a.example&sni=b.example"),
        ImportError::DuplicateParameter
    );
    let mut many = String::from("trojan://pw@example.com:443?");
    for i in 0..(MAX_QUERY_PARAMS + 1) {
        if i > 0 {
            many.push('&');
        }
        many.push_str(&format!("p{i}=x"));
    }
    assert_eq!(err(&many), ImportError::TooManyQueryParameters);
    let mut huge = String::from("trojan://pw@example.com:443?sni=example.com");
    for i in 0..5 {
        huge.push_str(&format!("&long{i}={}", "a".repeat(2000)));
    }
    assert_eq!(err(&huge), ImportError::QueryTooLong);
    assert_eq!(
        err("trojan://pw@example.com:443?sni=a.example&sni=b.example"),
        ImportError::DuplicateParameter
    );
    assert_eq!(
        err("trojan://pw@example.com:443?sni=one.example&peer=two.example"),
        ImportError::DuplicateParameter
    );
    assert_eq!(
        err("trojan://pw@example.com:443?foo=%ZZ"),
        ImportError::InvalidUri
    );
    assert_eq!(
        err("trojan://pw@example.com:443?foo=1&&bar=2"),
        ImportError::InvalidUri
    );
    assert_eq!(
        err("trojan://pw@example.com:443?=value"),
        ImportError::InvalidUri
    );
    assert_eq!(
        err("trojan://pw@example.com:443?alpn=h2,h2&security=tls"),
        ImportError::DuplicateParameter
    );
}
