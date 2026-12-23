//! Share-link, proxy-URI, and plain proxy-list line parsing.

use crate::base64::decode_base64;
use crate::model::*;
use crate::structured::{parse_json_document, Val};
use crate::{
    ImportError, MAX_CREDENTIAL_BYTES, MAX_NAME_BYTES, MAX_PATH_BYTES, MAX_PLUGIN_OPTS_BYTES,
    MAX_QUERY_BYTES, MAX_QUERY_PARAMS,
};
use std::collections::BTreeMap;
use std::net::{Ipv4Addr, Ipv6Addr};

const KNOWN_VMESS_FIELDS: &[&str] = &[
    "v",
    "ps",
    "remarks",
    "add",
    "port",
    "id",
    "aid",
    "scy",
    "security",
    "net",
    "type",
    "host",
    "path",
    "tls",
    "sni",
    "alpn",
    "fp",
    "allowInsecure",
    "insecure",
    "skip-cert-verify",
];

pub(crate) struct ParsedNode {
    pub(crate) raw_name: Option<String>,
    pub(crate) server: String,
    pub(crate) port: u16,
    pub(crate) protocol: ProxyProtocol,
}

impl ParsedNode {
    pub(crate) fn into_imported(self) -> ImportedNode {
        let name = self
            .raw_name
            .unwrap_or_else(|| default_node_name(&self.protocol, &self.server, self.port));
        ImportedNode {
            name,
            server: self.server,
            port: self.port,
            protocol: self.protocol,
        }
    }
}

pub(crate) fn protocol_label(protocol: &ProxyProtocol) -> &'static str {
    match protocol {
        ProxyProtocol::Shadowsocks(_) => "ss",
        ProxyProtocol::Vmess(_) => "vmess",
        ProxyProtocol::Vless(_) => "vless",
        ProxyProtocol::Trojan(_) => "trojan",
        ProxyProtocol::Hysteria2(_) => "hysteria2",
        ProxyProtocol::Tuic(_) => "tuic",
        ProxyProtocol::Http(cfg) if cfg.tls.enabled => "https",
        ProxyProtocol::Http(_) => "http",
        ProxyProtocol::Socks5(_) => "socks5",
    }
}

pub(crate) fn format_host_port(host: &str, port: u16) -> String {
    if host.contains(':') {
        format!("[{}]:{}", host, port)
    } else {
        format!("{}:{}", host, port)
    }
}

pub(crate) fn default_node_name(protocol: &ProxyProtocol, server: &str, port: u16) -> String {
    format!(
        "{}-{}",
        protocol_label(protocol),
        format_host_port(server, port)
    )
}

fn check_control(s: &str) -> Result<(), ImportError> {
    if s.chars().any(|c| c.is_control()) {
        Err(ImportError::ControlCharacter)
    } else {
        Ok(())
    }
}

/// Control-character and byte-length check for already-decoded scalar text.
pub(crate) fn check_text_field(s: &str, max: usize) -> Result<(), ImportError> {
    check_control(s)?;
    if s.len() > max {
        return Err(ImportError::FieldTooLong);
    }
    Ok(())
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Percent-decode one URI component. Invalid escapes, non-UTF-8 output, and
/// control characters in the decoded text are rejected.
pub(crate) fn pct_decode(raw: &str) -> Result<String, ImportError> {
    if !raw.contains('%') {
        check_control(raw)?;
        return Ok(raw.to_owned());
    }
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(ImportError::InvalidUri);
            }
            let hi = hex_val(bytes[i + 1]).ok_or(ImportError::InvalidUri)?;
            let lo = hex_val(bytes[i + 2]).ok_or(ImportError::InvalidUri)?;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    let s = String::from_utf8(out).map_err(|_| ImportError::InvalidUri)?;
    check_control(&s)?;
    Ok(s)
}

fn decode_secret(raw: &str, max: usize) -> Result<String, ImportError> {
    let decoded = pct_decode(raw)?;
    if decoded.is_empty() {
        return Err(ImportError::EmptyCredential);
    }
    if decoded.len() > max {
        return Err(ImportError::FieldTooLong);
    }
    Ok(decoded)
}

/// Strict canonical UUID syntax (8-4-4-4-12 hex); normalized to lowercase.
pub(crate) fn validate_uuid(raw: &str) -> Result<String, ImportError> {
    let bytes = raw.as_bytes();
    if bytes.len() != 36 {
        return Err(ImportError::InvalidUuid);
    }
    for (i, &b) in bytes.iter().enumerate() {
        if matches!(i, 8 | 13 | 18 | 23) {
            if b != b'-' {
                return Err(ImportError::InvalidUuid);
            }
        } else if !b.is_ascii_hexdigit() {
            return Err(ImportError::InvalidUuid);
        }
    }
    Ok(raw.to_ascii_lowercase())
}

/// Validate and canonicalize an IP literal or DNS hostname.
pub(crate) fn normalize_host(raw: &str) -> Result<String, ImportError> {
    if raw.is_empty() || raw.len() > 255 {
        return Err(ImportError::InvalidHost);
    }
    if raw
        .chars()
        .any(|c| c.is_ascii_whitespace() || c.is_control())
    {
        return Err(ImportError::InvalidHost);
    }
    if let Some(rest) = raw.strip_prefix('[') {
        let inner = rest.strip_suffix(']').ok_or(ImportError::InvalidHost)?;
        let ip: Ipv6Addr = inner.parse().map_err(|_| ImportError::InvalidHost)?;
        return Ok(ip.to_string());
    }
    if let Ok(ip) = raw.parse::<Ipv4Addr>() {
        return Ok(ip.to_string());
    }
    if raw.contains(':') {
        return raw
            .parse::<Ipv6Addr>()
            .map(|ip| ip.to_string())
            .map_err(|_| ImportError::InvalidHost);
    }
    let mut domain = raw;
    if let Some(stripped) = domain.strip_suffix('.') {
        domain = stripped;
    }
    if domain.is_empty() || domain.len() > 253 || !domain.is_ascii() {
        return Err(ImportError::InvalidHost);
    }
    let lower = domain.to_ascii_lowercase();
    if lower.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
        // Malformed numeric IPv4-like text must not be accepted as a DNS name.
        return Err(ImportError::InvalidHost);
    }
    for label in lower.split('.') {
        let bytes = label.as_bytes();
        if bytes.is_empty() || bytes.len() > 63 {
            return Err(ImportError::InvalidHost);
        }
        if bytes[0] == b'-' || bytes[bytes.len() - 1] == b'-' {
            return Err(ImportError::InvalidHost);
        }
        if !bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
        {
            return Err(ImportError::InvalidHost);
        }
    }
    Ok(lower)
}

/// Strict decimal port: digits only, 1..=65535, no sign or whitespace.
pub(crate) fn parse_port(raw: &str) -> Result<u16, ImportError> {
    if raw.is_empty() {
        return Err(ImportError::MissingPort);
    }
    if !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ImportError::InvalidPort);
    }
    let value: u32 = raw.parse().map_err(|_| ImportError::InvalidPort)?;
    if value == 0 || value > 65535 {
        return Err(ImportError::InvalidPort);
    }
    Ok(value as u16)
}

/// Parse `host:port` or `[ipv6]:port`. Explicit port is always required.
pub(crate) fn parse_host_port(raw: &str) -> Result<(String, u16), ImportError> {
    if raw.is_empty() {
        return Err(ImportError::InvalidHost);
    }
    if let Some(rest) = raw.strip_prefix('[') {
        let close = rest.find(']').ok_or(ImportError::InvalidHost)?;
        let inside = &rest[..close];
        let ip: Ipv6Addr = inside.parse().map_err(|_| ImportError::InvalidHost)?;
        let after = &rest[close + 1..];
        let port_raw = after.strip_prefix(':').ok_or(ImportError::MissingPort)?;
        if port_raw.is_empty() {
            return Err(ImportError::MissingPort);
        }
        let port = parse_port(port_raw)?;
        return Ok((ip.to_string(), port));
    }
    let colons = raw.bytes().filter(|b| *b == b':').count();
    match colons {
        0 => Err(ImportError::MissingPort),
        1 => {
            let (host, port_raw) = raw.split_once(':').expect("one colon");
            if host.is_empty() {
                return Err(ImportError::InvalidHost);
            }
            if port_raw.is_empty() {
                return Err(ImportError::MissingPort);
            }
            let port = parse_port(port_raw)?;
            let host = normalize_host(host)?;
            Ok((host, port))
        }
        _ => Err(ImportError::InvalidHost),
    }
}

fn strip_empty_path(raw: &str) -> Result<&str, ImportError> {
    if let Some(stripped) = raw.strip_suffix('/') {
        if stripped.contains('/') {
            return Err(ImportError::InvalidUri);
        }
        Ok(stripped)
    } else if raw.contains('/') {
        Err(ImportError::InvalidUri)
    } else {
        Ok(raw)
    }
}

fn check_main_no_space(main: &str) -> Result<(), ImportError> {
    for c in main.chars() {
        if c.is_control() {
            return Err(ImportError::ControlCharacter);
        }
        if c.is_whitespace() {
            return Err(ImportError::InvalidUri);
        }
    }
    Ok(())
}

fn clean_name(decoded: String) -> Result<Option<String>, ImportError> {
    let trimmed = decoded.trim_matches(' ');
    if trimmed.is_empty() {
        return Ok(None);
    }
    check_text_field(trimmed, MAX_NAME_BYTES)?;
    Ok(Some(trimmed.to_owned()))
}

fn extract_fragment(rest: &str) -> Result<(&str, Option<String>), ImportError> {
    match rest.split_once('#') {
        Some((main, frag)) => {
            let decoded = pct_decode(frag)?;
            let name = clean_name(decoded)?;
            Ok((main, name))
        }
        None => Ok((rest, None)),
    }
}

fn split_query(main: &str) -> (&str, Option<&str>) {
    match main.split_once('?') {
        Some((head, query)) => (head, Some(query)),
        None => (main, None),
    }
}

fn parse_query(raw: Option<&str>) -> Result<BTreeMap<String, String>, ImportError> {
    let mut params = BTreeMap::new();
    let Some(raw) = raw else {
        return Ok(params);
    };
    if raw.is_empty() {
        return Ok(params);
    }
    if raw.len() > MAX_QUERY_BYTES {
        return Err(ImportError::QueryTooLong);
    }
    let mut count = 0usize;
    for segment in raw.split('&') {
        if segment.is_empty() {
            return Err(ImportError::InvalidUri);
        }
        count += 1;
        if count > MAX_QUERY_PARAMS {
            return Err(ImportError::TooManyQueryParameters);
        }
        let (key_raw, val_raw) = match segment.split_once('=') {
            Some((k, v)) => (k, v),
            None => (segment, ""),
        };
        let key = pct_decode(key_raw)?;
        let value = pct_decode(val_raw)?;
        if key.is_empty() {
            return Err(ImportError::InvalidUri);
        }
        if key.len() > 64 || value.len() > 2048 {
            return Err(ImportError::FieldTooLong);
        }
        let key = key.to_ascii_lowercase();
        if params.insert(key, value).is_some() {
            return Err(ImportError::DuplicateParameter);
        }
    }
    Ok(params)
}

fn take_first(
    params: &mut BTreeMap<String, String>,
    names: &[&str],
) -> Result<Option<String>, ImportError> {
    let mut found = None;
    for name in names {
        if let Some(value) = params.remove(*name) {
            if found.is_some() {
                return Err(ImportError::DuplicateParameter);
            }
            found = Some(value);
        }
    }
    Ok(found)
}

fn ensure_empty(params: &BTreeMap<String, String>) -> Result<(), ImportError> {
    if params.is_empty() {
        Ok(())
    } else {
        Err(ImportError::UnsupportedField)
    }
}

fn reject_insecure_alias(params: &mut BTreeMap<String, String>) -> Result<(), ImportError> {
    if let Some(raw) = take_first(params, &["allowinsecure", "insecure", "skip-cert-verify"])? {
        let truthy = match raw.to_ascii_lowercase().as_str() {
            "1" | "true" => true,
            "0" | "false" => false,
            _ => return Err(ImportError::InvalidField),
        };
        if truthy {
            return Err(ImportError::InsecureSkipVerify);
        }
    }
    Ok(())
}

pub(crate) fn validate_alpn(raw: &str) -> Result<Vec<String>, ImportError> {
    let trimmed = raw.trim_matches([' ', '\t']);
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let mut out: Vec<String> = Vec::new();
    for part in trimmed.split(',') {
        let token = part.trim_matches(' ');
        if token.is_empty()
            || token.len() > 32
            || !token.bytes().all(|b| (0x21..=0x7e).contains(&b))
        {
            return Err(ImportError::InvalidField);
        }
        if out.iter().any(|existing| existing == token) {
            return Err(ImportError::DuplicateParameter);
        }
        out.push(token.to_owned());
    }
    if out.len() > 8 {
        return Err(ImportError::InvalidField);
    }
    Ok(out)
}

pub(crate) fn validate_sni(raw: &str) -> Result<String, ImportError> {
    let raw = raw.trim_matches([' ', '\t']);
    if raw.is_empty() {
        return Err(ImportError::InvalidHost);
    }
    normalize_host(raw)
}

pub(crate) fn validate_fp(raw: &str) -> Result<String, ImportError> {
    let raw = raw.trim_matches([' ', '\t']);
    if raw.is_empty()
        || raw.len() > 64
        || !raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err(ImportError::InvalidField);
    }
    Ok(raw.to_ascii_lowercase())
}

pub(crate) fn validate_flow(raw: &str) -> Result<String, ImportError> {
    let lower = raw.trim_matches([' ', '\t']).to_ascii_lowercase();
    match lower.as_str() {
        "xtls-rprx-vision" | "xtls-rprx-vision-udp443" => Ok(lower),
        _ => Err(ImportError::InvalidField),
    }
}

pub(crate) fn validate_path(raw: &str) -> Result<String, ImportError> {
    if raw.is_empty() || raw.len() > MAX_PATH_BYTES {
        return Err(ImportError::InvalidField);
    }
    if !raw.starts_with('/') || !raw.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
        return Err(ImportError::InvalidField);
    }
    Ok(raw.to_owned())
}

pub(crate) fn validate_service_name(raw: &str) -> Result<String, ImportError> {
    if raw.len() > 256 {
        return Err(ImportError::FieldTooLong);
    }
    if !raw.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
        return Err(ImportError::InvalidField);
    }
    Ok(raw.to_owned())
}

/// Validate a WebSocket Host header value: host, host:port, or [v6]:port.
pub(crate) fn validate_ws_host(raw: &str) -> Result<String, ImportError> {
    let raw = raw.trim_matches([' ', '\t']);
    if raw.is_empty() || raw.len() > 255 {
        return Err(ImportError::InvalidField);
    }
    if raw.starts_with('[') {
        let close = raw.find(']').ok_or(ImportError::InvalidHost)?;
        let host = normalize_host(&raw[..=close])?;
        let rest = &raw[close + 1..];
        if rest.is_empty() {
            return Ok(format_host_port(&host, 0).trim_end_matches(":0").to_owned());
        }
        let port_raw = rest.strip_prefix(':').ok_or(ImportError::InvalidHost)?;
        let port = parse_port(port_raw)?;
        return Ok(format_host_port(&host, port));
    }
    let colons = raw.bytes().filter(|b| *b == b':').count();
    if colons == 0 {
        normalize_host(raw)
    } else if colons == 1 {
        let (host_raw, port_raw) = raw.split_once(':').expect("one colon");
        let host = normalize_host(host_raw)?;
        let port = parse_port(port_raw)?;
        Ok(format!("{}:{}", host, port))
    } else {
        Err(ImportError::InvalidHost)
    }
}

fn validate_reality_token(raw: &str, max: usize) -> Result<String, ImportError> {
    if raw.is_empty() || raw.len() > max {
        return Err(ImportError::InvalidField);
    }
    if !raw.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
        return Err(ImportError::InvalidField);
    }
    Ok(raw.to_owned())
}

pub(crate) fn build_reality(
    pbk: Option<String>,
    sid: Option<String>,
    spx: Option<String>,
) -> Result<RealityConfig, ImportError> {
    let pbk = pbk
        .filter(|s| !s.is_empty())
        .ok_or(ImportError::MissingField)?;
    if !pbk
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'+' | b'/' | b'='))
        || pbk.len() > 128
    {
        return Err(ImportError::InvalidField);
    }
    let short_id = match sid {
        None => None,
        Some(s) if s.is_empty() => None,
        Some(s) => {
            if s.len() > 16 || s.len() % 2 != 0 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(ImportError::InvalidField);
            }
            Some(s.to_ascii_lowercase())
        }
    };
    let spider_x = match spx {
        None => None,
        Some(s) if s.is_empty() => None,
        Some(s) => Some(validate_reality_token(&s, 256)?),
    };
    Ok(RealityConfig {
        public_key: pbk,
        short_id,
        spider_x,
    })
}

fn parse_transport(
    raw_type: &str,
    raw_host: &str,
    raw_path: &str,
    raw_service: &str,
) -> Result<(Transport, Option<String>, Option<String>), ImportError> {
    let kind = raw_type.trim_matches([' ', '\t']).to_ascii_lowercase();
    let host = if raw_host.is_empty() {
        None
    } else {
        Some(validate_ws_host(raw_host)?)
    };
    let path = if raw_path.is_empty() {
        None
    } else {
        Some(validate_path(raw_path)?)
    };
    let service = validate_service_name(raw_service)?;
    let transport = match kind.as_str() {
        "" | "tcp" => {
            if host.is_some() || path.is_some() || !service.is_empty() {
                return Err(ImportError::InvalidField);
            }
            Transport::Tcp
        }
        "ws" => {
            if !service.is_empty() {
                return Err(ImportError::InvalidField);
            }
            Transport::WebSocket(WebSocketConfig {
                path: path.clone(),
                host: host.clone(),
            })
        }
        "grpc" => {
            if host.is_some() || path.is_some() {
                return Err(ImportError::InvalidField);
            }
            Transport::Grpc(GrpcConfig {
                service_name: service.clone(),
            })
        }
        _ => return Err(ImportError::UnsupportedTransport),
    };
    Ok((transport, host, path))
}

pub(crate) fn port_from_json_val(val: &Val) -> Result<u16, ImportError> {
    match val {
        Val::Str(s) => {
            if s.is_empty() {
                return Err(ImportError::MissingPort);
            }
            parse_port(s)
        }
        Val::UInt(u) => {
            if *u == 0 || *u > 65535 {
                Err(ImportError::InvalidPort)
            } else {
                Ok(*u as u16)
            }
        }
        Val::Int(i) => {
            if *i <= 0 || *i > 65535 {
                Err(ImportError::InvalidPort)
            } else {
                Ok(*i as u16)
            }
        }
        _ => Err(ImportError::InvalidPort),
    }
}

pub(crate) fn validate_ss_method(raw: &str) -> Result<String, ImportError> {
    if raw.is_empty() {
        return Err(ImportError::MissingField);
    }
    if raw.len() > 64
        || !raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(ImportError::InvalidField);
    }
    Ok(raw.to_ascii_lowercase())
}

pub(crate) fn canonical_plugin_name(raw: &str) -> Result<&'static str, ImportError> {
    match raw.trim_matches([' ', '\t']).to_ascii_lowercase().as_str() {
        "obfs" | "obfs-local" | "simple-obfs" => Ok("obfs"),
        "v2ray-plugin" => Ok("v2ray-plugin"),
        _ => Err(ImportError::UnsupportedPlugin),
    }
}

fn plugin_flag(value: Option<&str>) -> Result<bool, ImportError> {
    match value.map(|v| v.trim_matches([' ', '\t']).to_ascii_lowercase()) {
        None => Ok(true),
        Some(v) if v == "true" || v == "1" => Ok(true),
        Some(v) if v == "false" || v == "0" => Ok(false),
        _ => Err(ImportError::InvalidField),
    }
}

fn build_plugin(
    canonical: &'static str,
    opts_raw: Vec<(String, Option<String>)>,
) -> Result<ShadowsocksPlugin, ImportError> {
    let mut opts = BTreeMap::new();
    match canonical {
        "obfs" => {
            let mut seen_mode = false;
            let mut seen_host = false;
            let mut mode: Option<String> = None;
            let mut host: Option<String> = None;
            for (key, value) in opts_raw {
                match key.as_str() {
                    "obfs" | "mode" => {
                        if seen_mode {
                            return Err(ImportError::DuplicateParameter);
                        }
                        seen_mode = true;
                        let raw = value.ok_or(ImportError::InvalidField)?;
                        let lower = raw.trim_matches([' ', '\t']).to_ascii_lowercase();
                        if lower != "http" && lower != "tls" {
                            return Err(ImportError::InvalidField);
                        }
                        mode = Some(lower);
                    }
                    "obfs-host" | "host" => {
                        if seen_host {
                            return Err(ImportError::DuplicateParameter);
                        }
                        seen_host = true;
                        let raw = value.ok_or(ImportError::InvalidField)?;
                        host = Some(validate_ws_host(&raw)?);
                    }
                    _ => return Err(ImportError::UnsupportedPlugin),
                }
            }
            opts.insert("mode".to_owned(), mode.ok_or(ImportError::MissingField)?);
            if let Some(host) = host {
                opts.insert("host".to_owned(), host);
            }
        }
        "v2ray-plugin" => {
            let mut seen = BTreeMap::<String, ()>::new();
            opts.insert("mode".to_owned(), "websocket".to_owned());
            for (key, value) in opts_raw {
                if seen.insert(key.clone(), ()).is_some() {
                    return Err(ImportError::DuplicateParameter);
                }
                match key.as_str() {
                    "mode" => {
                        let raw = value.ok_or(ImportError::InvalidField)?;
                        if !raw
                            .trim_matches([' ', '\t'])
                            .eq_ignore_ascii_case("websocket")
                        {
                            return Err(ImportError::InvalidField);
                        }
                    }
                    "host" => {
                        let raw = value.ok_or(ImportError::InvalidField)?;
                        opts.insert("host".to_owned(), validate_ws_host(&raw)?);
                    }
                    "path" => {
                        let raw = value.ok_or(ImportError::InvalidField)?;
                        opts.insert("path".to_owned(), validate_path(&raw)?);
                    }
                    "tls" | "mux" => {
                        if plugin_flag(value.as_deref())? {
                            opts.insert(key, "true".to_owned());
                        }
                    }
                    _ => return Err(ImportError::UnsupportedPlugin),
                }
            }
        }
        _ => return Err(ImportError::UnsupportedPlugin),
    }
    let total: usize = opts.iter().map(|(k, v)| k.len() + v.len() + 2).sum();
    if total > MAX_PLUGIN_OPTS_BYTES {
        return Err(ImportError::FieldTooLong);
    }
    Ok(ShadowsocksPlugin {
        name: canonical.to_owned(),
        opts,
    })
}

/// Parse a SIP002 `plugin=name;key=value;...` parameter value.
pub(crate) fn parse_plugin_spec(spec: &str) -> Result<ShadowsocksPlugin, ImportError> {
    parse_plugin_named_parts(spec.split(';'))
}

/// Parse a Clash/SIP008 separate plugin name plus option string.
pub(crate) fn parse_plugin_with_name(
    name: &str,
    opts: Option<&str>,
) -> Result<ShadowsocksPlugin, ImportError> {
    let canonical = canonical_plugin_name(name)?;
    let mut parts: Vec<&str> = Vec::new();
    if let Some(opts) = opts {
        if !opts.trim().is_empty() {
            parts.extend(opts.split(';').filter(|p| !p.trim().is_empty()));
        }
    }
    parse_plugin_parts(canonical, parts.into_iter())
}

fn parse_plugin_named_parts<'a>(
    mut parts: impl Iterator<Item = &'a str>,
) -> Result<ShadowsocksPlugin, ImportError> {
    let raw_name = parts.next().unwrap_or_default();
    let canonical = canonical_plugin_name(raw_name)?;
    let rest: Vec<&str> = parts.collect();
    if rest.iter().map(|p| p.len()).sum::<usize>() > MAX_PLUGIN_OPTS_BYTES {
        return Err(ImportError::FieldTooLong);
    }
    parse_plugin_parts(canonical, rest.into_iter())
}

fn parse_plugin_parts<'a>(
    canonical: &'static str,
    parts: impl Iterator<Item = &'a str>,
) -> Result<ShadowsocksPlugin, ImportError> {
    let mut opts_raw: Vec<(String, Option<String>)> = Vec::new();
    for part in parts {
        if part.is_empty() {
            continue;
        }
        let (key_raw, value_raw) = match part.split_once('=') {
            Some((k, v)) => (k, Some(v)),
            None => (part, None),
        };
        let key = key_raw.trim_matches([' ', '\t']).to_ascii_lowercase();
        if key.is_empty() {
            return Err(ImportError::InvalidField);
        }
        let value = match value_raw {
            Some(v) => {
                let v = v.trim_matches([' ', '\t']);
                check_text_field(v, 512)?;
                Some(v.to_owned())
            }
            None => None,
        };
        opts_raw.push((key, value));
    }
    build_plugin(canonical, opts_raw)
}

fn split_ss_credentials(ui: &str) -> Result<(String, SecretString), ImportError> {
    let (method_raw, password_raw) = ui.split_once(':').ok_or(ImportError::InvalidUri)?;
    let method = validate_ss_method(method_raw)?;
    if password_raw.is_empty() {
        return Err(ImportError::EmptyCredential);
    }
    check_text_field(password_raw, MAX_CREDENTIAL_BYTES)?;
    Ok((method, SecretString::new(password_raw.to_owned())))
}

fn parse_ss(rest: &str) -> Result<ParsedNode, ImportError> {
    let (without_frag, raw_name) = extract_fragment(rest)?;
    let (main, query_raw) = split_query(without_frag);
    check_main_no_space(main)?;
    let mut params = parse_query(query_raw)?;
    let plugin = match take_first(&mut params, &["plugin"])? {
        Some(spec) if !spec.is_empty() => Some(parse_plugin_spec(&spec)?),
        _ => None,
    };
    ensure_empty(&params)?;
    let (method, password, server, port) = if let Some((userinfo, hostpart)) = main.split_once('@')
    {
        if hostpart.contains('@') {
            return Err(ImportError::InvalidUri);
        }
        if userinfo.is_empty() {
            return Err(ImportError::EmptyCredential);
        }
        let decoded_ui = pct_decode(userinfo)?;
        let ui_bytes = decode_base64(&decoded_ui)?;
        let ui = String::from_utf8(ui_bytes).map_err(|_| ImportError::InvalidUtf8)?;
        check_control(&ui)?;
        let (method, password) = split_ss_credentials(&ui)?;
        let hostport = strip_empty_path(hostpart)?;
        let (server, port) = parse_host_port(hostport)?;
        (method, password, server, port)
    } else {
        if main.is_empty() {
            return Err(ImportError::InvalidUri);
        }
        let decoded_b64 = if main.contains('%') {
            pct_decode(main)?
        } else {
            main.to_owned()
        };
        let bytes = decode_base64(&decoded_b64)?;
        let full = String::from_utf8(bytes).map_err(|_| ImportError::InvalidUtf8)?;
        check_control(&full)?;
        let (ui, hostpart) = full.rsplit_once('@').ok_or(ImportError::InvalidUri)?;
        let (method, password) = split_ss_credentials(ui)?;
        let (server, port) = parse_host_port(hostpart)?;
        (method, password, server, port)
    };
    Ok(ParsedNode {
        raw_name,
        server,
        port,
        protocol: ProxyProtocol::Shadowsocks(ShadowsocksConfig {
            method,
            password,
            plugin,
        }),
    })
}

fn json_str<'a>(entries: &'a [(String, Val)], key: &str) -> Result<Option<&'a str>, ImportError> {
    match crate::structured::map_get(entries, key) {
        None => Ok(None),
        Some(Val::Str(s)) => Ok(Some(s.as_str())),
        Some(_) => Err(ImportError::InvalidField),
    }
}

fn json_bool_flag(val: &Val) -> Result<bool, ImportError> {
    match val {
        Val::Bool(b) => Ok(*b),
        Val::UInt(0) | Val::Int(0) => Ok(false),
        Val::UInt(1) | Val::Int(1) => Ok(true),
        Val::Str(s) => match s.to_ascii_lowercase().as_str() {
            "true" | "1" => Ok(true),
            "false" | "0" => Ok(false),
            _ => Err(ImportError::InvalidField),
        },
        _ => Err(ImportError::InvalidField),
    }
}

pub(crate) fn validate_vmess_security(raw: &str) -> Result<String, ImportError> {
    let lower = raw.trim_matches([' ', '\t']).to_ascii_lowercase();
    match lower.as_str() {
        "" | "auto" => Ok("auto".to_owned()),
        "aes-128-gcm" | "chacha20-poly1305" | "none" | "zero" => Ok(lower),
        _ => Err(ImportError::InvalidField),
    }
}

fn parse_vmess(rest: &str) -> Result<ParsedNode, ImportError> {
    let (main, frag_name) = extract_fragment(rest)?;
    if main.contains('?') {
        return Err(ImportError::InvalidUri);
    }
    check_main_no_space(main)?;
    if main.is_empty() {
        return Err(ImportError::InvalidUri);
    }
    let decoded_b64 = if main.contains('%') {
        pct_decode(main)?
    } else {
        main.to_owned()
    };
    let bytes = decode_base64(&decoded_b64)?;
    let text = String::from_utf8(bytes).map_err(|_| ImportError::InvalidUtf8)?;
    let value = parse_json_document(&text)?;
    let entries = value.as_map().ok_or(ImportError::InvalidJson)?;
    for (key, _) in entries {
        if !KNOWN_VMESS_FIELDS.contains(&key.as_str()) {
            return Err(ImportError::UnsupportedField);
        }
    }
    // Version must be pinned to the v2rayN JSON format version 2.
    let version = crate::structured::map_get(entries, "v").ok_or(ImportError::MissingField)?;
    let version_ok = match version {
        Val::Str(s) => s == "2",
        Val::UInt(2) | Val::Int(2) => true,
        _ => false,
    };
    if !version_ok {
        return Err(ImportError::InvalidField);
    }
    let ps_name = match (
        crate::structured::map_get(entries, "ps"),
        crate::structured::map_get(entries, "remarks"),
    ) {
        (Some(_), Some(_)) => return Err(ImportError::DuplicateParameter),
        (Some(Val::Str(s)), None) | (None, Some(Val::Str(s))) => {
            check_text_field(s, MAX_NAME_BYTES)?;
            let trimmed = s.trim_matches(' ');
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_owned())
            }
        }
        (Some(_), None) | (None, Some(_)) => return Err(ImportError::InvalidField),
        (None, None) => None,
    };
    let raw_name = ps_name.or(frag_name);
    let add = json_str(entries, "add")?.ok_or(ImportError::MissingField)?;
    check_text_field(add, 255)?;
    let server = normalize_host(add)?;
    let port_val = crate::structured::map_get(entries, "port").ok_or(ImportError::MissingPort)?;
    let port = port_from_json_val(port_val)?;
    let id_raw = json_str(entries, "id")?.ok_or(ImportError::MissingField)?;
    let uuid = validate_uuid(id_raw)?;
    let alter_id = match crate::structured::map_get(entries, "aid") {
        None => 0u16,
        Some(Val::UInt(v)) if *v <= 65535 => *v as u16,
        Some(Val::Int(v)) if *v >= 0 && *v <= 65535 => *v as u16,
        Some(Val::Str(s)) => {
            if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
                return Err(ImportError::InvalidField);
            }
            let v: u32 = s.parse().map_err(|_| ImportError::InvalidField)?;
            if v > 65535 {
                return Err(ImportError::InvalidField);
            }
            v as u16
        }
        _ => return Err(ImportError::InvalidField),
    };
    let security = match (
        crate::structured::map_get(entries, "scy"),
        crate::structured::map_get(entries, "security"),
    ) {
        (Some(_), Some(_)) => return Err(ImportError::DuplicateParameter),
        (Some(Val::Str(s)), None) | (None, Some(Val::Str(s))) => validate_vmess_security(s)?,
        (Some(_), None) | (None, Some(_)) => return Err(ImportError::InvalidField),
        (None, None) => "auto".to_owned(),
    };
    let net = json_str(entries, "net")?
        .unwrap_or_default()
        .trim_matches([' ', '\t'])
        .to_ascii_lowercase();
    let typ = json_str(entries, "type")?
        .unwrap_or_default()
        .trim_matches([' ', '\t'])
        .to_ascii_lowercase();
    let chosen = if net.is_empty() {
        if matches!(typ.as_str(), "tcp" | "ws" | "grpc") {
            typ.clone()
        } else {
            "tcp".to_owned()
        }
    } else {
        net.clone()
    };
    let transport_kind = match chosen.as_str() {
        "tcp" => "tcp",
        "ws" => "ws",
        "grpc" => "grpc",
        _ => return Err(ImportError::UnsupportedTransport),
    };
    if !(typ.is_empty() || typ == "none" || typ == transport_kind) {
        return Err(ImportError::UnsupportedTransport);
    }
    let tls = match crate::structured::map_get(entries, "tls") {
        None => false,
        Some(Val::Bool(b)) => *b,
        Some(Val::Str(s)) => match s.trim_matches([' ', '\t']).to_ascii_lowercase().as_str() {
            "tls" | "true" | "1" => true,
            "" | "none" | "false" | "0" => false,
            _ => return Err(ImportError::UnsupportedSecurity),
        },
        Some(_) => return Err(ImportError::InvalidField),
    };
    let sni = match json_str(entries, "sni")? {
        Some(s) if !s.trim_matches([' ', '\t']).is_empty() => Some(validate_sni(s)?),
        Some(s) => {
            check_text_field(s, 255)?;
            None
        }
        None => None,
    };
    let alpn = match json_str(entries, "alpn")? {
        Some(s) => validate_alpn(s)?,
        None => Vec::new(),
    };
    let fp = match json_str(entries, "fp")? {
        Some(s) if !s.trim_matches([' ', '\t']).is_empty() => Some(validate_fp(s)?),
        Some(s) => {
            check_text_field(s, 255)?;
            None
        }
        None => None,
    };
    if !tls && (sni.is_some() || !alpn.is_empty() || fp.is_some()) {
        return Err(ImportError::InvalidField);
    }
    let host_raw = json_str(entries, "host")?.unwrap_or_default();
    let path_raw = json_str(entries, "path")?.unwrap_or_default();
    // In v2rayN vmess JSON, `path` carries the gRPC service name when
    // `net` is grpc; WebSocket uses it as the request path.
    let (transport, _, _) = if transport_kind == "grpc" {
        parse_transport(transport_kind, host_raw, "", path_raw)?
    } else {
        parse_transport(transport_kind, host_raw, path_raw, "")?
    };
    let mut insecure_count = 0usize;
    for key in ["allowInsecure", "insecure", "skip-cert-verify"] {
        if let Some(v) = crate::structured::map_get(entries, key) {
            insecure_count += 1;
            if insecure_count > 1 {
                return Err(ImportError::DuplicateParameter);
            }
            if json_bool_flag(v)? {
                return Err(ImportError::InsecureSkipVerify);
            }
        }
    }
    Ok(ParsedNode {
        raw_name,
        server,
        port,
        protocol: ProxyProtocol::Vmess(VmessConfig {
            uuid: SecretString::new(uuid),
            alter_id,
            security,
            transport,
            tls: TlsConfig {
                enabled: tls,
                sni,
                alpn,
                fingerprint: fp,
                reality: None,
                skip_cert_verify: false,
            },
        }),
    })
}

fn parse_vless(rest: &str) -> Result<ParsedNode, ImportError> {
    let (without_frag, raw_name) = extract_fragment(rest)?;
    let (main, query_raw) = split_query(without_frag);
    check_main_no_space(main)?;
    let mut params = parse_query(query_raw)?;
    let at = main.rfind('@').ok_or(ImportError::InvalidUri)?;
    let raw_ui = &main[..at];
    let hostpart = &main[at + 1..];
    if hostpart.contains('@') {
        return Err(ImportError::InvalidUri);
    }
    let uuid_raw = pct_decode(raw_ui)?;
    if uuid_raw.is_empty() {
        return Err(ImportError::EmptyCredential);
    }
    let uuid = validate_uuid(&uuid_raw)?;
    let hostport = strip_empty_path(hostpart)?;
    let (server, port) = parse_host_port(hostport)?;
    if let Some(enc) = take_first(&mut params, &["encryption"])? {
        if !enc.is_empty() && !enc.eq_ignore_ascii_case("none") {
            return Err(ImportError::UnsupportedSecurity);
        }
    }
    let security = take_first(&mut params, &["security"])?
        .unwrap_or_default()
        .to_ascii_lowercase();
    let type_raw = take_first(&mut params, &["type"])?.unwrap_or_default();
    if let Some(header_type) = take_first(&mut params, &["headertype"])? {
        if !header_type.is_empty() && !header_type.eq_ignore_ascii_case("none") {
            return Err(ImportError::UnsupportedTransport);
        }
    }
    let sni = match take_first(&mut params, &["sni"])? {
        Some(s) if !s.trim_matches([' ', '\t']).is_empty() => Some(validate_sni(&s)?),
        Some(s) => {
            check_text_field(&s, 255)?;
            None
        }
        None => None,
    };
    let alpn = validate_alpn(&take_first(&mut params, &["alpn"])?.unwrap_or_default())?;
    let fp = match take_first(&mut params, &["fp"])?.unwrap_or_default() {
        s if s.trim_matches([' ', '\t']).is_empty() => None,
        s => Some(validate_fp(&s)?),
    };
    let flow = match take_first(&mut params, &["flow"])?.unwrap_or_default() {
        s if s.trim_matches([' ', '\t']).is_empty() => None,
        s => Some(validate_flow(&s)?),
    };
    let path_raw = take_first(&mut params, &["path"])?.unwrap_or_default();
    let host_raw = take_first(&mut params, &["host"])?.unwrap_or_default();
    let service_raw =
        take_first(&mut params, &["servicename", "service_name"])?.unwrap_or_default();
    let pbk = take_first(&mut params, &["pbk"])?;
    let sid = take_first(&mut params, &["sid"])?;
    let spx = take_first(&mut params, &["spx"])?;
    reject_insecure_alias(&mut params)?;
    ensure_empty(&params)?;
    let (transport, _, _) = parse_transport(&type_raw, &host_raw, &path_raw, &service_raw)?;
    let tls = match security.as_str() {
        "" | "none" => {
            if sni.is_some()
                || !alpn.is_empty()
                || fp.is_some()
                || flow.is_some()
                || pbk.is_some()
                || sid.is_some()
                || spx.is_some()
            {
                return Err(ImportError::InvalidField);
            }
            TlsConfig::default()
        }
        "tls" => {
            if pbk.is_some() || sid.is_some() || spx.is_some() {
                return Err(ImportError::InvalidField);
            }
            TlsConfig {
                enabled: true,
                sni,
                alpn,
                fingerprint: fp,
                reality: None,
                skip_cert_verify: false,
            }
        }
        "reality" => {
            let reality = build_reality(pbk, sid, spx)?;
            if sni.is_none() {
                return Err(ImportError::MissingField);
            }
            TlsConfig {
                enabled: true,
                sni,
                alpn,
                fingerprint: fp,
                reality: Some(reality),
                skip_cert_verify: false,
            }
        }
        _ => return Err(ImportError::UnsupportedSecurity),
    };
    Ok(ParsedNode {
        raw_name,
        server,
        port,
        protocol: ProxyProtocol::Vless(VlessConfig {
            uuid: SecretString::new(uuid),
            flow,
            transport,
            tls,
        }),
    })
}

fn parse_trojan(rest: &str) -> Result<ParsedNode, ImportError> {
    let (without_frag, raw_name) = extract_fragment(rest)?;
    let (main, query_raw) = split_query(without_frag);
    check_main_no_space(main)?;
    let mut params = parse_query(query_raw)?;
    let at = main.rfind('@').ok_or(ImportError::InvalidUri)?;
    let raw_pw = &main[..at];
    let hostpart = &main[at + 1..];
    if hostpart.contains('@') {
        return Err(ImportError::InvalidUri);
    }
    let password = decode_secret(raw_pw, MAX_CREDENTIAL_BYTES)?;
    let hostport = strip_empty_path(hostpart)?;
    let (server, port) = parse_host_port(hostport)?;
    if let Some(sec) = take_first(&mut params, &["security"])? {
        if !sec.is_empty() && !sec.eq_ignore_ascii_case("tls") {
            return Err(ImportError::UnsupportedSecurity);
        }
    }
    let sni = match take_first(&mut params, &["sni", "peer"])? {
        Some(s) if !s.trim_matches([' ', '\t']).is_empty() => Some(validate_sni(&s)?),
        Some(s) => {
            check_text_field(&s, 255)?;
            None
        }
        None => None,
    };
    let alpn = validate_alpn(&take_first(&mut params, &["alpn"])?.unwrap_or_default())?;
    let fp = match take_first(&mut params, &["fp"])?.unwrap_or_default() {
        s if s.trim_matches([' ', '\t']).is_empty() => None,
        s => Some(validate_fp(&s)?),
    };
    let type_raw = take_first(&mut params, &["type"])?.unwrap_or_default();
    let path_raw = take_first(&mut params, &["path"])?.unwrap_or_default();
    let host_raw = take_first(&mut params, &["host"])?.unwrap_or_default();
    let service_raw =
        take_first(&mut params, &["servicename", "service_name"])?.unwrap_or_default();
    reject_insecure_alias(&mut params)?;
    ensure_empty(&params)?;
    let (transport, _, _) = parse_transport(&type_raw, &host_raw, &path_raw, &service_raw)?;
    Ok(ParsedNode {
        raw_name,
        server,
        port,
        protocol: ProxyProtocol::Trojan(TrojanConfig {
            password: SecretString::new(password),
            transport,
            tls: TlsConfig {
                enabled: true,
                sni,
                alpn,
                fingerprint: fp,
                reality: None,
                skip_cert_verify: false,
            },
        }),
    })
}

fn parse_hysteria2(rest: &str) -> Result<ParsedNode, ImportError> {
    let (without_frag, raw_name) = extract_fragment(rest)?;
    let (main, query_raw) = split_query(without_frag);
    check_main_no_space(main)?;
    let mut params = parse_query(query_raw)?;
    let (auth_raw, hostpart_raw) = match main.rfind('@') {
        Some(at) => {
            if main[at + 1..].contains('@') {
                return Err(ImportError::InvalidUri);
            }
            (Some(&main[..at]), &main[at + 1..])
        }
        None => (None, main),
    };
    let auth = match auth_raw {
        Some(raw) => Some(SecretString::new(decode_secret(raw, MAX_CREDENTIAL_BYTES)?)),
        None => None,
    };
    let hostport = strip_empty_path(hostpart_raw)?;
    let (server, port) = parse_host_port(hostport)?;
    let sni = match take_first(&mut params, &["sni"])? {
        Some(s) if !s.trim_matches([' ', '\t']).is_empty() => Some(validate_sni(&s)?),
        Some(s) => {
            check_text_field(&s, 255)?;
            None
        }
        None => None,
    };
    let alpn = validate_alpn(&take_first(&mut params, &["alpn"])?.unwrap_or_default())?;
    let obfs_raw = take_first(&mut params, &["obfs"])?;
    let obfs_pw = take_first(&mut params, &["obfs-password"])?;
    reject_insecure_alias(&mut params)?;
    ensure_empty(&params)?;
    let obfs = match obfs_raw.as_deref() {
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
            if pw.len() > MAX_CREDENTIAL_BYTES {
                return Err(ImportError::FieldTooLong);
            }
            Some(Hysteria2Obfs {
                kind: "salamander".to_owned(),
                password: SecretString::new(pw),
            })
        }
        Some(_) => return Err(ImportError::InvalidField),
    };
    Ok(ParsedNode {
        raw_name,
        server,
        port,
        protocol: ProxyProtocol::Hysteria2(Hysteria2Config {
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
        }),
    })
}

pub(crate) fn validate_congestion(raw: &str) -> Result<String, ImportError> {
    let lower = raw.trim_matches([' ', '\t']).to_ascii_lowercase();
    match lower.as_str() {
        "cubic" | "new_reno" | "bbr" => Ok(lower),
        _ => Err(ImportError::InvalidField),
    }
}

fn parse_tuic(rest: &str) -> Result<ParsedNode, ImportError> {
    let (without_frag, raw_name) = extract_fragment(rest)?;
    let (main, query_raw) = split_query(without_frag);
    check_main_no_space(main)?;
    let mut params = parse_query(query_raw)?;
    let at = main.rfind('@').ok_or(ImportError::InvalidUri)?;
    let raw_ui = &main[..at];
    let hostpart = &main[at + 1..];
    if hostpart.contains('@') {
        return Err(ImportError::InvalidUri);
    }
    let ui = pct_decode(raw_ui)?;
    if ui.is_empty() {
        return Err(ImportError::EmptyCredential);
    }
    let auth = if let Some((uuid_raw, password)) = ui.split_once(':') {
        if uuid_raw.is_empty() {
            return Err(ImportError::InvalidUuid);
        }
        let uuid = validate_uuid(uuid_raw)?;
        if password.is_empty() {
            return Err(ImportError::EmptyCredential);
        }
        check_text_field(password, MAX_CREDENTIAL_BYTES)?;
        TuicAuth::UuidPassword {
            uuid: SecretString::new(uuid),
            password: SecretString::new(password.to_owned()),
        }
    } else {
        if ui.chars().any(|c| c.is_whitespace()) {
            return Err(ImportError::InvalidField);
        }
        check_text_field(&ui, MAX_CREDENTIAL_BYTES)?;
        TuicAuth::Token(SecretString::new(ui))
    };
    let hostport = strip_empty_path(hostpart)?;
    let (server, port) = parse_host_port(hostport)?;
    let congestion = match take_first(&mut params, &["congestion_control", "congestion"])? {
        Some(s) if s.trim_matches([' ', '\t']).is_empty() => None,
        Some(s) => Some(validate_congestion(&s)?),
        None => None,
    };
    let sni = match take_first(&mut params, &["sni"])? {
        Some(s) if !s.trim_matches([' ', '\t']).is_empty() => Some(validate_sni(&s)?),
        Some(s) => {
            check_text_field(&s, 255)?;
            None
        }
        None => None,
    };
    let alpn = validate_alpn(&take_first(&mut params, &["alpn"])?.unwrap_or_default())?;
    reject_insecure_alias(&mut params)?;
    ensure_empty(&params)?;
    Ok(ParsedNode {
        raw_name,
        server,
        port,
        protocol: ProxyProtocol::Tuic(TuicConfig {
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
        }),
    })
}

fn decode_proxy_auth(raw_ui: &str) -> Result<ProxyAuth, ImportError> {
    if raw_ui.is_empty() {
        return Err(ImportError::EmptyCredential);
    }
    let ui = pct_decode(raw_ui)?;
    let (username, password) = ui.split_once(':').ok_or(ImportError::EmptyCredential)?;
    if username.is_empty() || password.is_empty() {
        return Err(ImportError::EmptyCredential);
    }
    if username.len() > 1024 || password.len() > MAX_CREDENTIAL_BYTES {
        return Err(ImportError::FieldTooLong);
    }
    Ok(ProxyAuth {
        username: SecretString::new(username.to_owned()),
        password: SecretString::new(password.to_owned()),
    })
}

fn parse_http_like(scheme: &str, rest: &str) -> Result<ParsedNode, ImportError> {
    let (without_frag, raw_name) = extract_fragment(rest)?;
    let (main, query_raw) = split_query(without_frag);
    check_main_no_space(main)?;
    let mut params = parse_query(query_raw)?;
    let (ui_raw, hostpart_raw) = match main.rfind('@') {
        Some(at) => {
            if main[at + 1..].contains('@') {
                return Err(ImportError::InvalidUri);
            }
            (Some(&main[..at]), &main[at + 1..])
        }
        None => (None, main),
    };
    let auth = match ui_raw {
        Some(raw) => Some(decode_proxy_auth(raw)?),
        None => None,
    };
    let hostport = strip_empty_path(hostpart_raw)?;
    let (server, port) = parse_host_port(hostport)?;
    match scheme {
        "http" | "https" => {
            let tls_enabled = scheme == "https";
            let sni = match take_first(&mut params, &["sni"])? {
                Some(s) if !s.trim_matches([' ', '\t']).is_empty() => Some(validate_sni(&s)?),
                Some(s) => {
                    check_text_field(&s, 255)?;
                    None
                }
                None => None,
            };
            let alpn = validate_alpn(&take_first(&mut params, &["alpn"])?.unwrap_or_default())?;
            reject_insecure_alias(&mut params)?;
            ensure_empty(&params)?;
            if !tls_enabled && (sni.is_some() || !alpn.is_empty()) {
                return Err(ImportError::InvalidField);
            }
            Ok(ParsedNode {
                raw_name,
                server,
                port,
                protocol: ProxyProtocol::Http(HttpProxyConfig {
                    auth,
                    tls: TlsConfig {
                        enabled: tls_enabled,
                        sni,
                        alpn,
                        fingerprint: None,
                        reality: None,
                        skip_cert_verify: false,
                    },
                }),
            })
        }
        "socks" | "socks5" => {
            ensure_empty(&params)?;
            Ok(ParsedNode {
                raw_name,
                server,
                port,
                protocol: ProxyProtocol::Socks5(Socks5Config {
                    auth,
                    tls: TlsConfig::default(),
                }),
            })
        }
        _ => Err(ImportError::UnsupportedScheme),
    }
}

fn parse_plain_proxy(line: &str) -> Result<ParsedNode, ImportError> {
    let (without_frag, raw_name) = extract_fragment(line)?;
    if without_frag.contains('?') {
        return Err(ImportError::InvalidUri);
    }
    check_main_no_space(without_frag)?;
    let at = without_frag.rfind('@').ok_or(ImportError::InvalidUri)?;
    let raw_ui = &without_frag[..at];
    let hostport = &without_frag[at + 1..];
    if hostport.contains('@') {
        return Err(ImportError::InvalidUri);
    }
    let auth = Some(decode_proxy_auth(raw_ui)?);
    let (server, port) = parse_host_port(hostport)?;
    Ok(ParsedNode {
        raw_name,
        server,
        port,
        protocol: ProxyProtocol::Http(HttpProxyConfig {
            auth,
            tls: TlsConfig::default(),
        }),
    })
}

/// Parse one non-empty, non-comment URI or plain proxy line.
pub(crate) fn parse_uri_line(line: &str) -> Result<ParsedNode, ImportError> {
    let Some(sep) = line.find("://") else {
        return parse_plain_proxy(line);
    };
    let scheme_raw = &line[..sep];
    let bytes = scheme_raw.as_bytes();
    if bytes.is_empty() || !bytes[0].is_ascii_alphabetic() {
        return Err(ImportError::InvalidUri);
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
    {
        return Err(ImportError::InvalidUri);
    }
    let scheme = scheme_raw.to_ascii_lowercase();
    let rest = &line[sep + 3..];
    match scheme.as_str() {
        "ss" => parse_ss(rest),
        "vmess" => parse_vmess(rest),
        "vless" => parse_vless(rest),
        "trojan" => parse_trojan(rest),
        "hysteria2" | "hy2" => parse_hysteria2(rest),
        "tuic" => parse_tuic(rest),
        "http" | "https" | "socks" | "socks5" => parse_http_like(&scheme, rest),
        _ => Err(ImportError::UnsupportedScheme),
    }
}
