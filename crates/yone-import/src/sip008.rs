//! Strict SIP008 (Shadowsocks subscription JSON) parser.

use crate::model::*;
use crate::structured::{map_get, parse_json_document, Val};
use crate::uri::{
    check_text_field, normalize_host, parse_plugin_with_name, port_from_json_val,
    validate_ss_method,
};
use crate::{ImportError, MAX_CREDENTIAL_BYTES, MAX_NAME_BYTES, MAX_NODES};

fn opt_str<'a>(entries: &'a [(String, Val)], key: &str) -> Result<Option<&'a str>, ImportError> {
    match map_get(entries, key) {
        None | Some(Val::Null) => Ok(None),
        Some(Val::Str(s)) => Ok(Some(s.as_str())),
        Some(_) => Err(ImportError::InvalidField),
    }
}

fn alias_str<'a>(
    entries: &'a [(String, Val)],
    names: &[&str],
) -> Result<Option<&'a str>, ImportError> {
    let mut found = None;
    for name in names {
        if let Some(val) = map_get(entries, name) {
            if matches!(val, Val::Null) {
                continue;
            }
            if found.is_some() {
                return Err(ImportError::DuplicateParameter);
            }
            let Val::Str(s) = val else {
                return Err(ImportError::InvalidField);
            };
            found = Some(s.as_str());
        }
    }
    Ok(found)
}

fn parse_area(entries: &[(String, Val)]) -> Result<Option<String>, ImportError> {
    let Some(raw) = alias_str(entries, &["name", "remarks"])? else {
        return Ok(None);
    };
    check_text_field(raw, MAX_NAME_BYTES)?;
    let trimmed = raw.trim_matches(' ');
    if trimmed.is_empty() {
        Ok(None)
    } else {
        Ok(Some(trimmed.to_owned()))
    }
}

fn parse_sip_server(val: &Val) -> Result<ImportedNode, ImportError> {
    let entries = val.as_map().ok_or(ImportError::InvalidJson)?;
    const ALLOWED: &[&str] = &[
        "id",
        "name",
        "remarks",
        "server",
        "host",
        "port",
        "server_port",
        "password",
        "method",
        "plugin",
        "plugin_opts",
        "pluginOpts",
        "plugin-opts",
    ];
    for (key, _) in entries {
        if !ALLOWED.contains(&key.as_str()) {
            return Err(ImportError::UnsupportedField);
        }
    }
    if let Some(id) = opt_str(entries, "id")? {
        check_text_field(id, 256)?;
    }
    let raw_name = parse_area(entries)?;
    let server_raw = alias_str(entries, &["server", "host"])?.ok_or(ImportError::MissingField)?;
    check_text_field(server_raw, 255)?;
    let server = normalize_host(server_raw.trim_matches([' ', '\t']))?;
    let port_val = match (map_get(entries, "port"), map_get(entries, "server_port")) {
        (Some(_), Some(_)) => return Err(ImportError::DuplicateParameter),
        (Some(v), None) | (None, Some(v)) => v,
        (None, None) => return Err(ImportError::MissingPort),
    };
    let port = port_from_json_val(port_val)?;
    let method_raw = opt_str(entries, "method")?.ok_or(ImportError::MissingField)?;
    let method = validate_ss_method(method_raw)?;
    let password_raw = opt_str(entries, "password")?.ok_or(ImportError::MissingField)?;
    if password_raw.is_empty() {
        return Err(ImportError::EmptyCredential);
    }
    check_text_field(password_raw, MAX_CREDENTIAL_BYTES)?;
    let plugin_raw = alias_str(entries, &["plugin"])?;
    let opts_raw = alias_str(entries, &["plugin_opts", "pluginOpts", "plugin-opts"])?;
    let plugin = match plugin_raw.map(|s| s.trim_matches([' ', '\t'])) {
        None | Some("") => {
            if opts_raw.is_some_and(|s| !s.trim().is_empty()) {
                return Err(ImportError::InvalidField);
            }
            None
        }
        Some(name) => Some(parse_plugin_with_name(name, opts_raw)?),
    };
    let protocol = ProxyProtocol::Shadowsocks(ShadowsocksConfig {
        method,
        password: SecretString::new(password_raw.to_owned()),
        plugin,
    });
    let name = raw_name.unwrap_or_else(|| crate::uri::default_node_name(&protocol, &server, port));
    Ok(ImportedNode {
        name,
        server,
        port,
        protocol,
    })
}

/// Parse a SIP008 document. Version/root/limits are document-level errors;
/// entry errors are returned per item.
pub(crate) fn parse_sip008_json(
    text: &str,
) -> Result<Vec<Result<ImportedNode, ImportError>>, ImportError> {
    let root = parse_json_document(text)?;
    let entries = root.as_map().ok_or(ImportError::InvalidJson)?;
    for (key, _) in entries {
        if !matches!(key.as_str(), "version" | "servers") {
            return Err(ImportError::UnsupportedField);
        }
    }
    let version = map_get(entries, "version").ok_or(ImportError::MissingField)?;
    let version_ok = matches!(version, Val::UInt(1) | Val::Int(1));
    if !version_ok {
        return Err(ImportError::UnsupportedSip008Version);
    }
    let servers = match map_get(entries, "servers") {
        Some(Val::Seq(items)) => items,
        Some(_) => return Err(ImportError::InvalidJson),
        None => return Err(ImportError::MissingField),
    };
    if servers.len() > MAX_NODES {
        return Err(ImportError::TooManyNodes);
    }
    Ok(servers.iter().map(parse_sip_server).collect())
}
