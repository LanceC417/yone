//! Unified node model and explicit Clash-compatible export.

use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use std::fmt;

/// A credential-bearing string whose `Debug` and `Display` output is always
/// redacted. It intentionally does not implement `Serialize`; only the
/// explicit [`ImportedNode::to_clash_proxy_value`] /
/// [`render_proxies_yaml`] export paths reveal the value via
/// [`SecretString::expose_secret`].
#[derive(Clone, PartialEq, Eq)]
pub struct SecretString(String);

impl SecretString {
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    /// Explicitly reveal the secret for configuration export or matching.
    pub fn expose_secret(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

impl fmt::Display for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}
/// Basic proxy credential pair used by HTTP and SOCKS5.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyAuth {
    pub username: SecretString,
    pub password: SecretString,
}

/// VLESS REALITY parameters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RealityConfig {
    pub public_key: String,
    pub short_id: Option<String>,
    pub spider_x: Option<String>,
}

/// TLS fields. `skip_cert_verify` is always `false` for imported nodes:
/// insecure skip-verify declarations are rejected, never normalized to true.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TlsConfig {
    pub enabled: bool,
    pub sni: Option<String>,
    pub alpn: Vec<String>,
    pub fingerprint: Option<String>,
    pub reality: Option<RealityConfig>,
    pub skip_cert_verify: bool,
}

/// WebSocket transport options.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct WebSocketConfig {
    pub path: Option<String>,
    pub host: Option<String>,
}

/// gRPC transport options.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct GrpcConfig {
    pub service_name: String,
}

/// Stream transport carried by a proxy node.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum Transport {
    #[default]
    Tcp,
    WebSocket(WebSocketConfig),
    Grpc(GrpcConfig),
}

impl Transport {
    pub fn name(&self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::WebSocket(_) => "ws",
            Self::Grpc(_) => "grpc",
        }
    }
}

/// Supported Shadowsocks plugins, normalized to Clash option names.
/// `obfs` uses options `mode` and optional `host`; `v2ray-plugin` uses
/// `mode`, optional `host`, optional `path`, and optional `tls`/`mux` flags.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShadowsocksPlugin {
    pub name: String,
    pub opts: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShadowsocksConfig {
    pub method: String,
    pub password: SecretString,
    pub plugin: Option<ShadowsocksPlugin>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VmessConfig {
    pub uuid: SecretString,
    pub alter_id: u16,
    pub security: String,
    pub transport: Transport,
    pub tls: TlsConfig,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VlessConfig {
    pub uuid: SecretString,
    pub flow: Option<String>,
    pub transport: Transport,
    pub tls: TlsConfig,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrojanConfig {
    pub password: SecretString,
    pub transport: Transport,
    pub tls: TlsConfig,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hysteria2Obfs {
    pub kind: String,
    pub password: SecretString,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hysteria2Config {
    pub auth: Option<SecretString>,
    pub obfs: Option<Hysteria2Obfs>,
    pub tls: TlsConfig,
}

/// TUIC authentication: UUID+password (v5) or an opaque token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TuicAuth {
    UuidPassword {
        uuid: SecretString,
        password: SecretString,
    },
    Token(SecretString),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TuicConfig {
    pub auth: TuicAuth,
    pub congestion: Option<String>,
    pub tls: TlsConfig,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpProxyConfig {
    pub auth: Option<ProxyAuth>,
    pub tls: TlsConfig,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Socks5Config {
    pub auth: Option<ProxyAuth>,
    pub tls: TlsConfig,
}

/// Protocol-specific normalized node payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProxyProtocol {
    Shadowsocks(ShadowsocksConfig),
    Vmess(VmessConfig),
    Vless(VlessConfig),
    Trojan(TrojanConfig),
    Hysteria2(Hysteria2Config),
    Tuic(TuicConfig),
    Http(HttpProxyConfig),
    Socks5(Socks5Config),
}

/// Coarse protocol family without credentials.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProtocolKind {
    Shadowsocks,
    Vmess,
    Vless,
    Trojan,
    Hysteria2,
    Tuic,
    Http,
    Socks5,
}

/// One normalized imported proxy node.
///
/// `name` is unique within the report that produced the node. Secret-bearing
/// fields live inside `SecretString` so derived `Debug` never prints them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportedNode {
    pub name: String,
    /// Canonical IP text or lowercase ASCII DNS hostname (no IPv6 brackets).
    pub server: String,
    pub port: u16,
    pub protocol: ProxyProtocol,
}

impl ImportedNode {
    pub fn kind(&self) -> ProtocolKind {
        match self.protocol {
            ProxyProtocol::Shadowsocks(_) => ProtocolKind::Shadowsocks,
            ProxyProtocol::Vmess(_) => ProtocolKind::Vmess,
            ProxyProtocol::Vless(_) => ProtocolKind::Vless,
            ProxyProtocol::Trojan(_) => ProtocolKind::Trojan,
            ProxyProtocol::Hysteria2(_) => ProtocolKind::Hysteria2,
            ProxyProtocol::Tuic(_) => ProtocolKind::Tuic,
            ProxyProtocol::Http(_) => ProtocolKind::Http,
            ProxyProtocol::Socks5(_) => ProtocolKind::Socks5,
        }
    }

    /// Normalized scheme label (`ss`, `vmess`, `vless`, `trojan`,
    /// `hysteria2`, `tuic`, `http`, `https`, or `socks5`).
    pub fn protocol_name(&self) -> &'static str {
        match &self.protocol {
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

    /// Explicit export as one Clash/mihomo-compatible proxy mapping.
    /// Secrets appear here because this is an explicit export operation.
    pub fn to_clash_proxy_value(&self) -> Value {
        let mut map = Map::new();
        map.insert("name".into(), Value::String(self.name.clone()));
        map.insert("server".into(), Value::String(self.server.clone()));
        map.insert("port".into(), Value::from(self.port));
        match &self.protocol {
            ProxyProtocol::Shadowsocks(cfg) => {
                map.insert("type".into(), json!("ss"));
                map.insert("cipher".into(), Value::String(cfg.method.clone()));
                map.insert(
                    "password".into(),
                    Value::String(cfg.password.expose_secret().to_owned()),
                );
                if let Some(plugin) = &cfg.plugin {
                    map.insert("plugin".into(), Value::String(plugin.name.clone()));
                    let mut opts = Map::new();
                    for (k, v) in &plugin.opts {
                        let val = match (plugin.name.as_str(), k.as_str(), v.as_str()) {
                            ("v2ray-plugin", "tls" | "mux", "true") => Value::Bool(true),
                            ("v2ray-plugin", "tls" | "mux", "false") => Value::Bool(false),
                            _ => Value::String(v.clone()),
                        };
                        opts.insert(k.clone(), val);
                    }
                    map.insert("plugin-opts".into(), Value::Object(opts));
                }
            }
            ProxyProtocol::Vmess(cfg) => {
                map.insert("type".into(), json!("vmess"));
                map.insert(
                    "uuid".into(),
                    Value::String(cfg.uuid.expose_secret().to_owned()),
                );
                map.insert("alterId".into(), Value::from(cfg.alter_id));
                map.insert("cipher".into(), Value::String(cfg.security.clone()));
                map.insert("tls".into(), Value::Bool(cfg.tls.enabled));
                insert_transport(&mut map, &cfg.transport);
                insert_tls(&mut map, &cfg.tls, "servername", true);
            }
            ProxyProtocol::Vless(cfg) => {
                map.insert("type".into(), json!("vless"));
                map.insert(
                    "uuid".into(),
                    Value::String(cfg.uuid.expose_secret().to_owned()),
                );
                if let Some(flow) = &cfg.flow {
                    map.insert("flow".into(), Value::String(flow.clone()));
                }
                map.insert("tls".into(), Value::Bool(cfg.tls.enabled));
                insert_transport(&mut map, &cfg.transport);
                insert_tls(&mut map, &cfg.tls, "servername", true);
            }
            ProxyProtocol::Trojan(cfg) => {
                map.insert("type".into(), json!("trojan"));
                map.insert(
                    "password".into(),
                    Value::String(cfg.password.expose_secret().to_owned()),
                );
                insert_transport(&mut map, &cfg.transport);
                insert_tls(&mut map, &cfg.tls, "sni", false);
            }
            ProxyProtocol::Hysteria2(cfg) => {
                map.insert("type".into(), json!("hysteria2"));
                if let Some(auth) = &cfg.auth {
                    map.insert(
                        "password".into(),
                        Value::String(auth.expose_secret().to_owned()),
                    );
                }
                if let Some(obfs) = &cfg.obfs {
                    map.insert("obfs".into(), Value::String(obfs.kind.clone()));
                    map.insert(
                        "obfs-password".into(),
                        Value::String(obfs.password.expose_secret().to_owned()),
                    );
                }
                insert_tls(&mut map, &cfg.tls, "sni", false);
            }
            ProxyProtocol::Tuic(cfg) => {
                map.insert("type".into(), json!("tuic"));
                match &cfg.auth {
                    TuicAuth::UuidPassword { uuid, password } => {
                        map.insert(
                            "uuid".into(),
                            Value::String(uuid.expose_secret().to_owned()),
                        );
                        map.insert(
                            "password".into(),
                            Value::String(password.expose_secret().to_owned()),
                        );
                    }
                    TuicAuth::Token(token) => {
                        map.insert(
                            "token".into(),
                            Value::String(token.expose_secret().to_owned()),
                        );
                    }
                }
                if let Some(congestion) = &cfg.congestion {
                    map.insert(
                        "congestion-controller".into(),
                        Value::String(congestion.clone()),
                    );
                }
                insert_tls(&mut map, &cfg.tls, "sni", false);
            }
            ProxyProtocol::Http(cfg) => {
                map.insert("type".into(), json!("http"));
                if let Some(auth) = &cfg.auth {
                    map.insert(
                        "username".into(),
                        Value::String(auth.username.expose_secret().to_owned()),
                    );
                    map.insert(
                        "password".into(),
                        Value::String(auth.password.expose_secret().to_owned()),
                    );
                }
                if cfg.tls.enabled {
                    map.insert("tls".into(), Value::Bool(true));
                }
                insert_tls(&mut map, &cfg.tls, "sni", false);
            }
            ProxyProtocol::Socks5(cfg) => {
                map.insert("type".into(), json!("socks5"));
                if let Some(auth) = &cfg.auth {
                    map.insert(
                        "username".into(),
                        Value::String(auth.username.expose_secret().to_owned()),
                    );
                    map.insert(
                        "password".into(),
                        Value::String(auth.password.expose_secret().to_owned()),
                    );
                }
                if cfg.tls.enabled {
                    map.insert("tls".into(), Value::Bool(true));
                }
                insert_tls(&mut map, &cfg.tls, "sni", false);
            }
        }
        Value::Object(map)
    }
}

fn insert_transport(map: &mut Map<String, Value>, transport: &Transport) {
    map.insert("network".into(), Value::String(transport.name().to_owned()));
    match transport {
        Transport::Tcp => {}
        Transport::WebSocket(ws) => {
            let mut opts = Map::new();
            if let Some(path) = &ws.path {
                opts.insert("path".into(), Value::String(path.clone()));
            }
            if let Some(host) = &ws.host {
                let mut headers = Map::new();
                headers.insert("Host".into(), Value::String(host.clone()));
                opts.insert("headers".into(), Value::Object(headers));
            }
            if !opts.is_empty() {
                map.insert("ws-opts".into(), Value::Object(opts));
            }
        }
        Transport::Grpc(grpc) => {
            map.insert(
                "grpc-opts".into(),
                json!({ "grpc-service-name": grpc.service_name }),
            );
        }
    }
}

fn insert_tls(
    map: &mut Map<String, Value>,
    tls: &TlsConfig,
    sni_key: &str,
    use_client_fingerprint: bool,
) {
    if !tls.enabled {
        return;
    }
    if let Some(sni) = &tls.sni {
        map.insert(sni_key.into(), Value::String(sni.clone()));
    }
    if !tls.alpn.is_empty() {
        map.insert(
            "alpn".into(),
            Value::Array(tls.alpn.iter().cloned().map(Value::String).collect()),
        );
    }
    if let Some(fp) = &tls.fingerprint {
        let key = if use_client_fingerprint {
            "client-fingerprint"
        } else {
            "fingerprint"
        };
        map.insert(key.into(), Value::String(fp.clone()));
    }
    if let Some(reality) = &tls.reality {
        let mut opts = Map::new();
        opts.insert(
            "public-key".into(),
            Value::String(reality.public_key.clone()),
        );
        if let Some(short_id) = &reality.short_id {
            opts.insert("short-id".into(), Value::String(short_id.clone()));
        }
        if let Some(spider_x) = &reality.spider_x {
            opts.insert("spider-x".into(), Value::String(spider_x.clone()));
        }
        map.insert("reality-opts".into(), Value::Object(opts));
    }
    // Imported nodes never bypass certificate verification. Always emit an
    // explicit false for TLS-bearing protocols rather than reading a caller-
    // mutated flag that could turn verification off.
    map.insert("skip-cert-verify".into(), Value::Bool(false));
}

/// Render a complete `proxies:` YAML fragment from explicit node exports.
pub fn render_proxies_yaml(nodes: &[ImportedNode]) -> Result<String, crate::ImportError> {
    let proxies: Vec<Value> = nodes
        .iter()
        .map(ImportedNode::to_clash_proxy_value)
        .collect();
    let root = json!({ "proxies": proxies });
    serde_yaml::to_string(&root).map_err(|_| crate::ImportError::Serialization)
}
