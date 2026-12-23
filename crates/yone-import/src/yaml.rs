//! Strict parser for Clash / mihomo YAML `proxies:` lists.

use crate::model::*;
use crate::structured::{map_get, parse_yaml_document, Val};
use crate::uri::{
    build_reality, check_text_field, normalize_host, parse_plugin_spec, parse_plugin_with_name,
    port_from_json_val, validate_alpn, validate_congestion, validate_flow, validate_fp,
    validate_path, validate_service_name, validate_sni, validate_ss_method, validate_uuid,
    validate_vmess_security, validate_ws_host,
};
use crate::{ImportError, MAX_CREDENTIAL_BYTES, MAX_NAME_BYTES, MAX_NODES, MAX_PLUGIN_OPTS_BYTES};
const INERT_KEYS: &[&str] = &[
    "udp",
    "tfo",
    "mptcp",
    "xudp",
    "fast-open",
    "udp-over-tcp",
    "ip-version",
    "interface-name",
    "routing-mark",
];

fn is_inert_key(key: &str) -> bool {
    INERT_KEYS.contains(&key)
}

fn ensure_allowed(entries: &[(String, Val)], allowed: &[&str]) -> Result<(), ImportError> {
    for (key, _) in entries {
        if !allowed.contains(&key.as_str()) && !is_inert_key(key) {
            return Err(ImportError::UnsupportedField);
        }
    }
    Ok(())
}

fn required_str<'a>(entries: &'a [(String, Val)], key: &str) -> Result<&'a str, ImportError> {
    match map_get(entries, key) {
        None | Some(Val::Null) => Err(ImportError::MissingField),
        Some(Val::Str(s)) => Ok(s.as_str()),
        Some(_) => Err(ImportError::InvalidField),
    }
}

fn alias_val<'a>(
    entries: &'a [(String, Val)],
    names: &[&str],
) -> Result<Option<&'a Val>, ImportError> {
    let mut found = None;
    for name in names {
        if let Some(val) = map_get(entries, name) {
            if matches!(val, Val::Null) {
                continue;
            }
            if found.is_some() {
                return Err(ImportError::DuplicateParameter);
            }
            found = Some(val);
        }
    }
    Ok(found)
}

fn opt_alias_str<'a>(
    entries: &'a [(String, Val)],
    names: &[&str],
) -> Result<Option<&'a str>, ImportError> {
    match alias_val(entries, names)? {
        None => Ok(None),
        Some(Val::Str(s)) => Ok(Some(s.as_str())),
        Some(_) => Err(ImportError::InvalidField),
    }
}

fn check_skip_cert_verify(entries: &[(String, Val)]) -> Result<(), ImportError> {
    match map_get(entries, "skip-cert-verify") {
        None | Some(Val::Null) | Some(Val::Bool(false)) => Ok(()),
        Some(Val::Bool(true)) => Err(ImportError::InsecureSkipVerify),
        Some(_) => Err(ImportError::InvalidField),
    }
}

fn opt_tls_bool(entries: &[(String, Val)], default: bool) -> Result<bool, ImportError> {
    match map_get(entries, "tls") {
        None | Some(Val::Null) => Ok(default),
        Some(Val::Bool(b)) => Ok(*b),
        Some(_) => Err(ImportError::InvalidField),
    }
}

fn opt_sni(entries: &[(String, Val)], names: &[&str]) -> Result<Option<String>, ImportError> {
    let Some(raw) = opt_alias_str(entries, names)? else {
        return Ok(None);
    };
    check_text_field(raw, 512)?;
    let trimmed = raw.trim_matches([' ', '\t']);
    if trimmed.is_empty() {
        Ok(None)
    } else {
        Ok(Some(validate_sni(trimmed)?))
    }
}

fn opt_fp(entries: &[(String, Val)], names: &[&str]) -> Result<Option<String>, ImportError> {
    let Some(raw) = opt_alias_str(entries, names)? else {
        return Ok(None);
    };
    let trimmed = raw.trim_matches([' ', '\t']);
    if trimmed.is_empty() {
        return Ok(None);
    }
    Ok(Some(validate_fp(trimmed)?))
}

fn opt_alpn(entries: &[(String, Val)], key: &str) -> Result<Vec<String>, ImportError> {
    match map_get(entries, key) {
        None | Some(Val::Null) => Ok(Vec::new()),
        Some(Val::Str(s)) => validate_alpn(s),
        Some(Val::Seq(items)) => {
            let mut names = Vec::with_capacity(items.len());
            for item in items {
                match item {
                    Val::Str(s) => {
                        check_text_field(s, 64)?;
                        if s.contains(',') || s.contains(' ') || s.contains('\t') {
                            return Err(ImportError::InvalidField);
                        }
                        names.push(s.clone());
                    }
                    _ => return Err(ImportError::InvalidField),
                }
            }
            validate_alpn(&names.join(","))
        }
        Some(_) => Err(ImportError::InvalidField),
    }
}

fn parse_name(entries: &[(String, Val)]) -> Result<Option<String>, ImportError> {
    match map_get(entries, "name") {
        None | Some(Val::Null) => Ok(None),
        Some(Val::Str(s)) => {
            check_text_field(s, MAX_NAME_BYTES)?;
            let trimmed = s.trim_matches(' ');
            if trimmed.is_empty() {
                Ok(None)
            } else {
                Ok(Some(trimmed.to_owned()))
            }
        }
        Some(_) => Err(ImportError::InvalidField),
    }
}

fn parse_server_port(entries: &[(String, Val)]) -> Result<(String, u16), ImportError> {
    let server_raw = required_str(entries, "server")?;
    check_text_field(server_raw, 255)?;
    let server = normalize_host(server_raw.trim_matches([' ', '\t']))?;
    let port_val = map_get(entries, "port").ok_or(ImportError::MissingPort)?;
    let port = port_from_json_val(port_val)?;
    Ok((server, port))
}

fn check_unsupported_transport_opts(entries: &[(String, Val)]) -> Result<(), ImportError> {
    for key in [
        "http-opts",
        "h2-opts",
        "xhttp-opts",
        "kcp-opts",
        "quic-opts",
    ] {
        if map_get(entries, key).is_some() {
            return Err(ImportError::UnsupportedTransport);
        }
    }
    Ok(())
}

fn parse_yaml_transport(entries: &[(String, Val)]) -> Result<Transport, ImportError> {
    check_unsupported_transport_opts(entries)?;
    let network = match map_get(entries, "network") {
        None | Some(Val::Null) => "tcp".to_owned(),
        Some(Val::Str(s)) => {
            check_text_field(s, 64)?;
            s.trim_matches([' ', '\t']).to_ascii_lowercase()
        }
        Some(_) => return Err(ImportError::InvalidField),
    };
    let ws_val = map_get(entries, "ws-opts").filter(|v| !matches!(v, Val::Null));
    let grpc_val = map_get(entries, "grpc-opts").filter(|v| !matches!(v, Val::Null));
    if ws_val.is_some() && grpc_val.is_some() {
        return Err(ImportError::InvalidField);
    }
    match network.as_str() {
        "" | "tcp" => {
            if ws_val.is_some() || grpc_val.is_some() {
                return Err(ImportError::InvalidField);
            }
            Ok(Transport::Tcp)
        }
        "ws" => {
            if grpc_val.is_some() {
                return Err(ImportError::InvalidField);
            }
            let mut path = None;
            let mut host = None;
            if let Some(val) = ws_val {
                let Val::Map(opts) = val else {
                    return Err(ImportError::InvalidField);
                };
                for (key, value) in opts {
                    match key.as_str() {
                        "path" => match value {
                            Val::Str(s) => {
                                check_text_field(s, 2048)?;
                                if s.is_empty() {
                                    path = None;
                                } else {
                                    path = Some(validate_path(s)?);
                                }
                            }
                            Val::Null => path = None,
                            _ => return Err(ImportError::InvalidField),
                        },
                        "headers" => match value {
                            Val::Map(headers) => {
                                let mut host_seen = false;
                                for (hname, hval) in headers {
                                    if !hname.eq_ignore_ascii_case("host") {
                                        return Err(ImportError::UnsupportedField);
                                    }
                                    if host_seen {
                                        return Err(ImportError::DuplicateParameter);
                                    }
                                    host_seen = true;
                                    match hval {
                                        Val::Str(s) => {
                                            check_text_field(s, 512)?;
                                            let trimmed = s.trim_matches([' ', '\t']);
                                            if trimmed.is_empty() {
                                                host = None;
                                            } else {
                                                host = Some(validate_ws_host(trimmed)?);
                                            }
                                        }
                                        Val::Null => host = None,
                                        _ => return Err(ImportError::InvalidField),
                                    }
                                }
                            }
                            Val::Null => {}
                            _ => return Err(ImportError::InvalidField),
                        },
                        _ => return Err(ImportError::UnsupportedField),
                    }
                }
            }
            Ok(Transport::WebSocket(WebSocketConfig { path, host }))
        }
        "grpc" => {
            if ws_val.is_some() {
                return Err(ImportError::InvalidField);
            }
            let mut service_name = String::new();
            if let Some(val) = grpc_val {
                let Val::Map(opts) = val else {
                    return Err(ImportError::InvalidField);
                };
                for (key, value) in opts {
                    match key.as_str() {
                        "grpc-service-name" => match value {
                            Val::Str(s) => {
                                check_text_field(s, 256)?;
                                service_name = validate_service_name(s)?;
                            }
                            Val::Null => service_name = String::new(),
                            _ => return Err(ImportError::InvalidField),
                        },
                        _ => return Err(ImportError::UnsupportedField),
                    }
                }
            }
            Ok(Transport::Grpc(GrpcConfig { service_name }))
        }
        _ => Err(ImportError::UnsupportedTransport),
    }
}

fn yaml_plugin(
    plugin_raw: Option<&str>,
    opts_val: Option<&Val>,
) -> Result<Option<ShadowsocksPlugin>, ImportError> {
    let opts_present = opts_val.is_some_and(|v| !matches!(v, Val::Null));
    let Some(plugin_raw) = plugin_raw else {
        if opts_present {
            return Err(ImportError::InvalidField);
        }
        return Ok(None);
    };
    check_text_field(plugin_raw, MAX_PLUGIN_OPTS_BYTES)?;
    let plugin = plugin_raw.trim_matches([' ', '\t']);
    if plugin.is_empty() {
        if opts_present {
            return Err(ImportError::InvalidField);
        }
        return Ok(None);
    }
    if plugin.contains(';') {
        if opts_present {
            return Err(ImportError::DuplicateParameter);
        }
        return Ok(Some(parse_plugin_spec(plugin)?));
    }
    let mut parts: Vec<String> = Vec::new();
    if let Some(val) = opts_val {
        match val {
            Val::Null => {}
            Val::Map(opts) => {
                for (key, value) in opts {
                    if key.is_empty()
                        || key.len() > 64
                        || !key
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
                    {
                        return Err(ImportError::InvalidField);
                    }
                    let rendered = match value {
                        Val::Str(s) => {
                            check_text_field(s, 512)?;
                            if s.contains(';') {
                                return Err(ImportError::InvalidField);
                            }
                            s.clone()
                        }
                        Val::Bool(b) => b.to_string(),
                        Val::UInt(u) => u.to_string(),
                        Val::Int(i) => i.to_string(),
                        _ => return Err(ImportError::InvalidField),
                    };
                    parts.push(format!("{}={}", key, rendered));
                }
            }
            _ => return Err(ImportError::InvalidField),
        }
    }
    let joined = parts.join(";");
    let opts = if joined.is_empty() {
        None
    } else {
        Some(joined.as_str())
    };
    Ok(Some(parse_plugin_with_name(plugin, opts)?))
}

fn parse_ss_proxy(entries: &[(String, Val)]) -> Result<ImportedNode, ImportError> {
    const KEYS: &[&str] = &[
        "name",
        "type",
        "server",
        "port",
        "cipher",
        "password",
        "plugin",
        "plugin-opts",
        "skip-cert-verify",
    ];
    ensure_allowed(entries, KEYS)?;
    let raw_name = parse_name(entries)?;
    let (server, port) = parse_server_port(entries)?;
    let method = validate_ss_method(required_str(entries, "cipher")?)?;
    let password_raw = required_str(entries, "password")?;
    if password_raw.is_empty() {
        return Err(ImportError::EmptyCredential);
    }
    check_text_field(password_raw, MAX_CREDENTIAL_BYTES)?;
    let plugin = yaml_plugin(
        opt_alias_str(entries, &["plugin"])?,
        map_get(entries, "plugin-opts"),
    )?;
    let protocol = ProxyProtocol::Shadowsocks(ShadowsocksConfig {
        method,
        password: SecretString::new(password_raw.to_owned()),
        plugin,
    });
    Ok(make_node(raw_name, server, port, protocol))
}

fn parse_alter_id(entries: &[(String, Val)]) -> Result<u16, ImportError> {
    let Some(val) = alias_val(entries, &["alterId", "alter-id"])? else {
        return Ok(0);
    };
    match val {
        Val::UInt(v) if *v <= 65535 => Ok(*v as u16),
        Val::Int(v) if (0..=65535).contains(v) => Ok(*v as u16),
        Val::Str(s) => {
            if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
                return Err(ImportError::InvalidField);
            }
            let parsed: u32 = s.parse().map_err(|_| ImportError::InvalidField)?;
            if parsed > 65535 {
                return Err(ImportError::InvalidField);
            }
            Ok(parsed as u16)
        }
        _ => Err(ImportError::InvalidField),
    }
}

fn parse_vmess_proxy(entries: &[(String, Val)]) -> Result<ImportedNode, ImportError> {
    const KEYS: &[&str] = &[
        "name",
        "type",
        "server",
        "port",
        "uuid",
        "alterId",
        "alter-id",
        "cipher",
        "tls",
        "network",
        "ws-opts",
        "grpc-opts",
        "servername",
        "sni",
        "alpn",
        "client-fingerprint",
        "fingerprint",
        "skip-cert-verify",
        "packet-encoding",
    ];
    ensure_allowed(entries, KEYS)?;
    let raw_name = parse_name(entries)?;
    let (server, port) = parse_server_port(entries)?;
    let uuid = validate_uuid(required_str(entries, "uuid")?)?;
    let alter_id = parse_alter_id(entries)?;
    let security = match opt_alias_str(entries, &["cipher"])? {
        None => "auto".to_owned(),
        Some(s) => validate_vmess_security(s)?,
    };
    let tls_enabled = opt_tls_bool(entries, false)?;
    let transport = parse_yaml_transport(entries)?;
    let sni = opt_sni(entries, &["servername", "sni"])?;
    let alpn = opt_alpn(entries, "alpn")?;
    let fp = if tls_enabled {
        opt_fp(entries, &["client-fingerprint", "fingerprint"])?
    } else {
        if opt_alias_str(entries, &["client-fingerprint", "fingerprint"])?.is_some() {
            return Err(ImportError::InvalidField);
        }
        None
    };
    if !tls_enabled && (sni.is_some() || !alpn.is_empty()) {
        return Err(ImportError::InvalidField);
    }
    let protocol = ProxyProtocol::Vmess(VmessConfig {
        uuid: SecretString::new(uuid),
        alter_id,
        security,
        transport,
        tls: TlsConfig {
            enabled: tls_enabled,
            sni,
            alpn,
            fingerprint: fp,
            reality: None,
            skip_cert_verify: false,
        },
    });
    Ok(make_node(raw_name, server, port, protocol))
}

fn yaml_reality_opts(entries: &[(String, Val)]) -> Result<Option<RealityConfig>, ImportError> {
    let Some(val) = map_get(entries, "reality-opts").filter(|v| !matches!(v, Val::Null)) else {
        return Ok(None);
    };
    let Val::Map(opts) = val else {
        return Err(ImportError::InvalidField);
    };
    for (key, _) in opts {
        if !matches!(key.as_str(), "public-key" | "short-id" | "spider-x") {
            return Err(ImportError::UnsupportedField);
        }
    }
    let get_opt = |key: &str| -> Result<Option<String>, ImportError> {
        match map_get(opts, key) {
            None | Some(Val::Null) => Ok(None),
            Some(Val::Str(s)) => {
                check_text_field(s, 512)?;
                Ok(Some(s.clone()))
            }
            Some(_) => Err(ImportError::InvalidField),
        }
    };
    let pbk = get_opt("public-key")?;
    let sid = get_opt("short-id")?;
    let spx = get_opt("spider-x")?;
    Ok(Some(build_reality(pbk, sid, spx)?))
}

fn parse_vless_proxy(entries: &[(String, Val)]) -> Result<ImportedNode, ImportError> {
    const KEYS: &[&str] = &[
        "name",
        "type",
        "server",
        "port",
        "uuid",
        "flow",
        "tls",
        "network",
        "ws-opts",
        "grpc-opts",
        "servername",
        "sni",
        "alpn",
        "client-fingerprint",
        "fingerprint",
        "skip-cert-verify",
        "reality-opts",
        "encryption",
        "packet-encoding",
    ];
    ensure_allowed(entries, KEYS)?;
    let raw_name = parse_name(entries)?;
    let (server, port) = parse_server_port(entries)?;
    let uuid = validate_uuid(required_str(entries, "uuid")?)?;
    if let Some(enc) = opt_alias_str(entries, &["encryption"])? {
        let trimmed = enc.trim_matches([' ', '\t']);
        if !trimmed.is_empty() && !trimmed.eq_ignore_ascii_case("none") {
            return Err(ImportError::UnsupportedSecurity);
        }
    }
    let flow = match opt_alias_str(entries, &["flow"])? {
        None => None,
        Some(s) => {
            let trimmed = s.trim_matches([' ', '\t']);
            if trimmed.is_empty() {
                None
            } else {
                Some(validate_flow(trimmed)?)
            }
        }
    };
    let tls_enabled = opt_tls_bool(entries, false)?;
    let transport = parse_yaml_transport(entries)?;
    let sni = opt_sni(entries, &["servername", "sni"])?;
    let alpn = opt_alpn(entries, "alpn")?;
    let fp = if tls_enabled {
        opt_fp(entries, &["client-fingerprint", "fingerprint"])?
    } else {
        if opt_alias_str(entries, &["client-fingerprint", "fingerprint"])?.is_some() {
            return Err(ImportError::InvalidField);
        }
        None
    };
    let reality = yaml_reality_opts(entries)?;
    if reality.is_some() {
        if !tls_enabled {
            return Err(ImportError::InvalidField);
        }
        if sni.is_none() {
            return Err(ImportError::MissingField);
        }
    }
    if !tls_enabled && (sni.is_some() || !alpn.is_empty() || flow.is_some()) {
        return Err(ImportError::InvalidField);
    }
    let protocol = ProxyProtocol::Vless(VlessConfig {
        uuid: SecretString::new(uuid),
        flow,
        transport,
        tls: TlsConfig {
            enabled: tls_enabled,
            sni,
            alpn,
            fingerprint: fp,
            reality,
            skip_cert_verify: false,
        },
    });
    Ok(make_node(raw_name, server, port, protocol))
}

fn parse_trojan_proxy(entries: &[(String, Val)]) -> Result<ImportedNode, ImportError> {
    const KEYS: &[&str] = &[
        "name",
        "type",
        "server",
        "port",
        "password",
        "tls",
        "network",
        "ws-opts",
        "grpc-opts",
        "sni",
        "servername",
        "peer",
        "alpn",
        "client-fingerprint",
        "fingerprint",
        "skip-cert-verify",
    ];
    ensure_allowed(entries, KEYS)?;
    let raw_name = parse_name(entries)?;
    let (server, port) = parse_server_port(entries)?;
    let password_raw = required_str(entries, "password")?;
    if password_raw.is_empty() {
        return Err(ImportError::EmptyCredential);
    }
    check_text_field(password_raw, MAX_CREDENTIAL_BYTES)?;
    if let Some(Val::Bool(false)) = map_get(entries, "tls") {
        return Err(ImportError::InvalidField);
    }
    let _ = opt_tls_bool(entries, true)?;
    let transport = parse_yaml_transport(entries)?;
    let sni = opt_sni(entries, &["sni", "servername", "peer"])?;
    let alpn = opt_alpn(entries, "alpn")?;
    let fp = opt_fp(entries, &["client-fingerprint", "fingerprint"])?;
    let protocol = ProxyProtocol::Trojan(TrojanConfig {
        password: SecretString::new(password_raw.to_owned()),
        transport,
        tls: TlsConfig {
            enabled: true,
            sni,
            alpn,
            fingerprint: fp,
            reality: None,
            skip_cert_verify: false,
        },
    });
    Ok(make_node(raw_name, server, port, protocol))
}

fn parse_hysteria2_proxy(entries: &[(String, Val)]) -> Result<ImportedNode, ImportError> {
    const KEYS: &[&str] = &[
        "name",
        "type",
        "server",
        "port",
        "password",
        "sni",
        "servername",
        "alpn",
        "skip-cert-verify",
        "obfs",
        "obfs-password",
        "tls",
        "up",
        "down",
    ];
    ensure_allowed(entries, KEYS)?;
    let raw_name = parse_name(entries)?;
    let (server, port) = parse_server_port(entries)?;
    if let Some(Val::Bool(false)) = map_get(entries, "tls") {
        return Err(ImportError::InvalidField);
    }
    let _ = opt_tls_bool(entries, true)?;
    let auth = match map_get(entries, "password") {
        None | Some(Val::Null) => None,
        Some(Val::Str(s)) => {
            if s.is_empty() {
                return Err(ImportError::EmptyCredential);
            }
            check_text_field(s, MAX_CREDENTIAL_BYTES)?;
            Some(SecretString::new(s.clone()))
        }
        Some(_) => return Err(ImportError::InvalidField),
    };
    let sni = opt_sni(entries, &["sni", "servername"])?;
    let alpn = opt_alpn(entries, "alpn")?;
    let obfs_raw = opt_alias_str(entries, &["obfs"])?;
    let obfs_pw = match map_get(entries, "obfs-password") {
        None | Some(Val::Null) => None,
        Some(Val::Str(s)) => {
            check_text_field(s, MAX_CREDENTIAL_BYTES)?;
            Some(s.clone())
        }
        Some(_) => return Err(ImportError::InvalidField),
    };
    let obfs = match obfs_raw.map(|s| s.trim_matches([' ', '\t'])) {
        None => {
            if obfs_pw.is_some() {
                return Err(ImportError::InvalidField);
            }
            None
        }
        Some(s) if s.is_empty() || s.eq_ignore_ascii_case("none") => {
            if obfs_pw.is_some() {
                return Err(ImportError::InvalidField);
            }
            None
        }
        Some(s) if s.eq_ignore_ascii_case("salamander") => {
            let pw = obfs_pw.ok_or(ImportError::MissingField)?;
            if pw.is_empty() {
                return Err(ImportError::EmptyCredential);
            }
            Some(Hysteria2Obfs {
                kind: "salamander".to_owned(),
                password: SecretString::new(pw),
            })
        }
        Some(_) => return Err(ImportError::InvalidField),
    };
    let protocol = ProxyProtocol::Hysteria2(Hysteria2Config {
        auth,
        obfs,
        tls: TlsConfig {
            enabled: true,
            sni,
            alpn,
            fingerprint: None,
            reality: None,
            skip_cert_verify: false,
        },
    });
    Ok(make_node(raw_name, server, port, protocol))
}

fn parse_tuic_proxy(entries: &[(String, Val)]) -> Result<ImportedNode, ImportError> {
    const KEYS: &[&str] = &[
        "name",
        "type",
        "server",
        "port",
        "uuid",
        "password",
        "token",
        "sni",
        "servername",
        "alpn",
        "congestion-controller",
        "congestion_control",
        "congestion",
        "skip-cert-verify",
        "tls",
        "udp-relay-mode",
        "reduce-rtt",
        "disable-sni",
        "heartbeat-interval",
        "request-timeout",
        "max-udp-relay-packet-size",
    ];
    ensure_allowed(entries, KEYS)?;
    let raw_name = parse_name(entries)?;
    let (server, port) = parse_server_port(entries)?;
    if let Some(Val::Bool(false)) = map_get(entries, "tls") {
        return Err(ImportError::InvalidField);
    }
    let _ = opt_tls_bool(entries, true)?;
    let str_opt = |key: &str| -> Result<Option<&str>, ImportError> {
        match map_get(entries, key) {
            None | Some(Val::Null) => Ok(None),
            Some(Val::Str(s)) => Ok(Some(s.as_str())),
            Some(_) => Err(ImportError::InvalidField),
        }
    };
    let token = str_opt("token")?;
    let uuid_raw = str_opt("uuid")?;
    let password_raw = str_opt("password")?;
    let auth = match (token, uuid_raw, password_raw) {
        (Some(_), Some(_), _) | (Some(_), _, Some(_)) => {
            return Err(ImportError::DuplicateParameter)
        }
        (Some(token), None, None) => {
            if token.is_empty() {
                return Err(ImportError::EmptyCredential);
            }
            if token.chars().any(|c| c.is_whitespace()) {
                return Err(ImportError::InvalidField);
            }
            check_text_field(token, MAX_CREDENTIAL_BYTES)?;
            TuicAuth::Token(SecretString::new(token.to_owned()))
        }
        (None, Some(uuid_raw), Some(password_raw)) => {
            if password_raw.is_empty() {
                return Err(ImportError::EmptyCredential);
            }
            let uuid = validate_uuid(uuid_raw)?;
            check_text_field(password_raw, MAX_CREDENTIAL_BYTES)?;
            TuicAuth::UuidPassword {
                uuid: SecretString::new(uuid),
                password: SecretString::new(password_raw.to_owned()),
            }
        }
        (None, Some(_), None) | (None, None, Some(_)) => return Err(ImportError::MissingField),
        (None, None, None) => return Err(ImportError::MissingField),
    };
    let congestion = match alias_val(
        entries,
        &["congestion-controller", "congestion_control", "congestion"],
    )? {
        None => None,
        Some(Val::Str(s)) => {
            check_text_field(s, 64)?;
            let trimmed = s.trim_matches([' ', '\t']);
            if trimmed.is_empty() {
                None
            } else {
                Some(validate_congestion(trimmed)?)
            }
        }
        Some(_) => return Err(ImportError::InvalidField),
    };
    let sni = opt_sni(entries, &["sni", "servername"])?;
    let alpn = opt_alpn(entries, "alpn")?;
    let protocol = ProxyProtocol::Tuic(TuicConfig {
        auth,
        congestion,
        tls: TlsConfig {
            enabled: true,
            sni,
            alpn,
            fingerprint: None,
            reality: None,
            skip_cert_verify: false,
        },
    });
    Ok(make_node(raw_name, server, port, protocol))
}

fn parse_optional_auth(entries: &[(String, Val)]) -> Result<Option<ProxyAuth>, ImportError> {
    let username = match map_get(entries, "username") {
        None | Some(Val::Null) => None,
        Some(Val::Str(s)) => Some(s.as_str()),
        Some(_) => return Err(ImportError::InvalidField),
    };
    let password = match map_get(entries, "password") {
        None | Some(Val::Null) => None,
        Some(Val::Str(s)) => Some(s.as_str()),
        Some(_) => return Err(ImportError::InvalidField),
    };
    match (username, password) {
        (None, None) => Ok(None),
        (Some(u), Some(p)) => {
            if u.is_empty() || p.is_empty() {
                return Err(ImportError::EmptyCredential);
            }
            if u.len() > 1024 {
                return Err(ImportError::FieldTooLong);
            }
            check_text_field(u, 1024)?;
            check_text_field(p, MAX_CREDENTIAL_BYTES)?;
            Ok(Some(ProxyAuth {
                username: SecretString::new(u.to_owned()),
                password: SecretString::new(p.to_owned()),
            }))
        }
        _ => Err(ImportError::MissingField),
    }
}

fn parse_http_proxy(
    entries: &[(String, Val)],
    https_alias: bool,
) -> Result<ImportedNode, ImportError> {
    const KEYS: &[&str] = &[
        "name",
        "type",
        "server",
        "port",
        "username",
        "password",
        "tls",
        "sni",
        "servername",
        "alpn",
        "skip-cert-verify",
    ];
    ensure_allowed(entries, KEYS)?;
    let raw_name = parse_name(entries)?;
    let (server, port) = parse_server_port(entries)?;
    let auth = parse_optional_auth(entries)?;
    let tls_enabled = opt_tls_bool(entries, https_alias)?;
    if https_alias && !tls_enabled {
        return Err(ImportError::InvalidField);
    }
    let sni = opt_sni(entries, &["sni", "servername"])?;
    let alpn = opt_alpn(entries, "alpn")?;
    if !tls_enabled && (sni.is_some() || !alpn.is_empty()) {
        return Err(ImportError::InvalidField);
    }
    let protocol = ProxyProtocol::Http(HttpProxyConfig {
        auth,
        tls: TlsConfig {
            enabled: tls_enabled,
            sni,
            alpn,
            fingerprint: None,
            reality: None,
            skip_cert_verify: false,
        },
    });
    Ok(make_node(raw_name, server, port, protocol))
}

fn parse_socks_proxy(entries: &[(String, Val)]) -> Result<ImportedNode, ImportError> {
    const KEYS: &[&str] = &[
        "name",
        "type",
        "server",
        "port",
        "username",
        "password",
        "tls",
        "sni",
        "servername",
        "alpn",
        "skip-cert-verify",
    ];
    ensure_allowed(entries, KEYS)?;
    let raw_name = parse_name(entries)?;
    let (server, port) = parse_server_port(entries)?;
    let auth = parse_optional_auth(entries)?;
    let tls_enabled = opt_tls_bool(entries, false)?;
    let sni = opt_sni(entries, &["sni", "servername"])?;
    let alpn = opt_alpn(entries, "alpn")?;
    if !tls_enabled && (sni.is_some() || !alpn.is_empty()) {
        return Err(ImportError::InvalidField);
    }
    let protocol = ProxyProtocol::Socks5(Socks5Config {
        auth,
        tls: TlsConfig {
            enabled: tls_enabled,
            sni,
            alpn,
            fingerprint: None,
            reality: None,
            skip_cert_verify: false,
        },
    });
    Ok(make_node(raw_name, server, port, protocol))
}

fn make_node(
    raw_name: Option<String>,
    server: String,
    port: u16,
    protocol: ProxyProtocol,
) -> ImportedNode {
    let name = raw_name.unwrap_or_else(|| crate::uri::default_node_name(&protocol, &server, port));
    ImportedNode {
        name,
        server,
        port,
        protocol,
    }
}

fn parse_clash_proxy(val: &Val) -> Result<ImportedNode, ImportError> {
    let entries = val.as_map().ok_or(ImportError::InvalidYaml)?;
    let type_raw = required_str(entries, "type")?;
    check_text_field(type_raw, 64)?;
    let kind = type_raw.trim_matches([' ', '\t']).to_ascii_lowercase();
    match kind.as_str() {
        "ss" => {
            check_skip_cert_verify(entries)?;
            parse_ss_proxy(entries)
        }
        "vmess" => {
            check_skip_cert_verify(entries)?;
            parse_vmess_proxy(entries)
        }
        "vless" => {
            check_skip_cert_verify(entries)?;
            parse_vless_proxy(entries)
        }
        "trojan" => {
            check_skip_cert_verify(entries)?;
            parse_trojan_proxy(entries)
        }
        "hysteria2" | "hy2" => {
            check_skip_cert_verify(entries)?;
            parse_hysteria2_proxy(entries)
        }
        "tuic" => {
            check_skip_cert_verify(entries)?;
            parse_tuic_proxy(entries)
        }
        "http" => {
            check_skip_cert_verify(entries)?;
            parse_http_proxy(entries, false)
        }
        "https" => {
            check_skip_cert_verify(entries)?;
            parse_http_proxy(entries, true)
        }
        "socks5" | "socks" => {
            check_skip_cert_verify(entries)?;
            parse_socks_proxy(entries)
        }
        _ => Err(ImportError::UnsupportedProtocol),
    }
}

/// Parse a Clash YAML document. Document-level errors are returned as `Err`;
/// errors inside individual `proxies` entries are returned per item so the
/// caller can apply its strict/collect policy.
pub(crate) fn parse_clash_yaml(
    text: &str,
) -> Result<Vec<Result<ImportedNode, ImportError>>, ImportError> {
    let root = parse_yaml_document(text)?;
    let entries = root.as_map().ok_or(ImportError::InvalidYaml)?;
    let proxies = match map_get(entries, "proxies") {
        None | Some(Val::Null) => return Err(ImportError::YamlMissingProxies),
        Some(Val::Seq(items)) => items,
        Some(_) => return Err(ImportError::InvalidYaml),
    };
    if proxies.len() > MAX_NODES {
        return Err(ImportError::TooManyNodes);
    }
    Ok(proxies.iter().map(parse_clash_proxy).collect())
}
