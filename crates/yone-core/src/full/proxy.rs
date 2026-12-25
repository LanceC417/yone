//! Strict, dependency-free proxy profile models for the full-v2 profile.
//! Every secret is wrapped in SecretString whose Debug is redacted; none of
//! these types implement Serialize or Display.

use crate::{
    canonical_named_server, get, valid_credential, valid_named_outbound_name, ConfigError, Mapping,
    Value,
};
use std::collections::BTreeMap;
use std::fmt;
use std::net::IpAddr;
use std::str::FromStr;

pub const MAX_PROXIES: usize = 256;
const RESERVED: [&str; 6] = [
    "DIRECT",
    "REJECT",
    "REJECT-DROP",
    "PASS",
    "COMPATIBLE",
    "GLOBAL",
];

/// An opaque credential byte string. Values are never printed, formatted into
/// errors, or serialized; integrate with the runtime through expose_secret().
#[derive(Clone, PartialEq, Eq)]
pub struct SecretString(String);

impl SecretString {
    pub(super) fn from_parser(value: String) -> Self {
        Self(value)
    }

    pub fn expose_secret(&self) -> &str {
        &self.0
    }
}
impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretString(<redacted>)")
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsOptions {
    pub enabled: bool,
    pub sni: Option<String>,
    pub alpn: Vec<String>,
}
impl TlsOptions {
    pub fn skip_cert_verify(&self) -> bool {
        // skip-cert-verify: true is refused at parse time (UNSAFE_TLS_CONFIG).
        false
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpOptions {
    pub tls: TlsOptions,
    pub username: Option<SecretString>,
    pub password: Option<SecretString>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Socks5Options {
    pub tls: TlsOptions,
    pub username: Option<SecretString>,
    pub password: Option<SecretString>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SsCipher {
    Aes128Gcm,
    Aes192Gcm,
    Aes256Gcm,
    Chacha20IetfPoly1305,
    Chacha20Poly1305,
    Aes128Gcm2022,
    Aes256Gcm2022,
    Chacha20Poly1305_2022,
}
impl SsCipher {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Aes128Gcm => "aes-128-gcm",
            Self::Aes192Gcm => "aes-192-gcm",
            Self::Aes256Gcm => "aes-256-gcm",
            Self::Chacha20IetfPoly1305 => "chacha20-ietf-poly1305",
            Self::Chacha20Poly1305 => "chacha20-poly1305",
            Self::Aes128Gcm2022 => "2022-blake3-aes-128-gcm",
            Self::Aes256Gcm2022 => "2022-blake3-aes-256-gcm",
            Self::Chacha20Poly1305_2022 => "2022-blake3-chacha20-poly1305",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SsOptions {
    pub cipher: SsCipher,
    pub password: SecretString,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    Tcp,
    Ws,
    Grpc,
    H2,
}
impl Transport {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Ws => "ws",
            Self::Grpc => "grpc",
            Self::H2 => "h2",
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct WsOptions {
    pub path: String,
    pub headers: BTreeMap<String, String>,
}

impl fmt::Debug for WsOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Header values can carry credentials (Authorization, Cookie, ...).
        // Keep the field shape observable without rendering any value bytes.
        f.debug_struct("WsOptions")
            .field("path", &self.path)
            .field("header_names", &self.headers.keys().collect::<Vec<_>>())
            .field("header_values", &"<redacted>")
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrpcOptions {
    pub service_name: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct H2Options {
    pub host: Vec<String>,
    pub path: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VmessSecurity {
    Auto,
    Aes128Gcm,
    Chacha20Poly1305,
    None,
    Zero,
}
impl VmessSecurity {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Aes128Gcm => "aes-128-gcm",
            Self::Chacha20Poly1305 => "chacha20-poly1305",
            Self::None => "none",
            Self::Zero => "zero",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VmessOptions {
    pub uuid: SecretString,
    pub alter_id: u16,
    pub security: VmessSecurity,
    pub tls: TlsOptions,
    pub transport: Transport,
    pub ws: Option<WsOptions>,
    pub grpc: Option<GrpcOptions>,
    pub h2: Option<H2Options>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VlessFlow {
    None,
    XtlsRprxVision,
}
impl VlessFlow {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::XtlsRprxVision => "xtls-rprx-vision",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VlessOptions {
    pub uuid: SecretString,
    pub flow: VlessFlow,
    pub tls: TlsOptions,
    pub transport: Transport,
    pub ws: Option<WsOptions>,
    pub grpc: Option<GrpcOptions>,
    pub h2: Option<H2Options>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrojanOptions {
    pub password: SecretString,
    pub tls: TlsOptions,
    pub transport: Transport,
    pub ws: Option<WsOptions>,
    pub grpc: Option<GrpcOptions>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireguardOptions {
    pub private_key: SecretString,
    pub preshared_key: Option<SecretString>,
    pub local_ip: Option<IpAddr>,
    pub local_ipv6: Option<IpAddr>,
    pub reserved: Option<[u8; 3]>,
    pub mtu: u16,
    pub udp: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hysteria2Options {
    pub password: SecretString,
    pub tls: TlsOptions,
    pub obfs: Option<String>,
    pub obfs_password: Option<SecretString>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TuicCongestion {
    Bbr,
    Cubic,
    NewReno,
}
impl TuicCongestion {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Bbr => "bbr",
            Self::Cubic => "cubic",
            Self::NewReno => "new_reno",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TuicOptions {
    pub uuid: SecretString,
    pub password: SecretString,
    pub tls: TlsOptions,
    pub congestion_controller: TuicCongestion,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnytlsOptions {
    pub password: SecretString,
    pub tls: TlsOptions,
}

/// Protocol configuration. Http, Socks5, Ss, Vless and Trojan are executable
/// by the full-v2 runtime. Vmess is configuration-only: core keeps strict
/// parsing, accessors and secret redaction, but neither a direct node plan nor
/// a group plan can select it. Wireguard, Hysteria2, Tuic and Anytls are also
/// configuration-only. Every configuration-only protocol makes resolution
/// return UNSUPPORTED_OUTBOUND_TYPE.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProtocolProfile {
    Http(HttpOptions),
    Socks5(Socks5Options),
    Ss(SsOptions),
    Vmess(VmessOptions),
    Vless(VlessOptions),
    Trojan(TrojanOptions),
    Wireguard(WireguardOptions),
    Hysteria2(Hysteria2Options),
    Tuic(TuicOptions),
    Anytls(AnytlsOptions),
}

impl ProtocolProfile {
    pub fn kind_name(&self) -> &'static str {
        match self {
            Self::Http(_) => "http",
            Self::Socks5(_) => "socks5",
            Self::Ss(_) => "ss",
            Self::Vmess(_) => "vmess",
            Self::Vless(_) => "vless",
            Self::Trojan(_) => "trojan",
            Self::Wireguard(_) => "wireguard",
            Self::Hysteria2(_) => "hysteria2",
            Self::Tuic(_) => "tuic",
            Self::Anytls(_) => "anytls",
        }
    }
    /// Reports whether a route plan may select this protocol. A false result
    /// is a capability statement, not a parsing failure: configuration-only
    /// protocols (including Vmess) remain readable but return
    /// UNSUPPORTED_OUTBOUND_TYPE when resolving a named node or group plan.
    pub fn is_executable(&self) -> bool {
        matches!(
            self,
            Self::Http(_) | Self::Socks5(_) | Self::Ss(_) | Self::Vless(_) | Self::Trojan(_)
        )
    }
    pub fn tls(&self) -> Option<&TlsOptions> {
        match self {
            Self::Http(o) => Some(&o.tls),
            Self::Socks5(o) => Some(&o.tls),
            Self::Vmess(o) => Some(&o.tls),
            Self::Vless(o) => Some(&o.tls),
            Self::Trojan(o) => Some(&o.tls),
            Self::Hysteria2(o) => Some(&o.tls),
            Self::Tuic(o) => Some(&o.tls),
            Self::Anytls(o) => Some(&o.tls),
            Self::Ss(_) | Self::Wireguard(_) => None,
        }
    }
    pub fn password(&self) -> Option<&str> {
        match self {
            Self::Http(o) => o.password.as_ref().map(SecretString::expose_secret),
            Self::Socks5(o) => o.password.as_ref().map(SecretString::expose_secret),
            Self::Ss(o) => Some(o.password.expose_secret()),
            Self::Trojan(o) => Some(o.password.expose_secret()),
            Self::Hysteria2(o) => Some(o.password.expose_secret()),
            Self::Tuic(o) => Some(o.password.expose_secret()),
            Self::Anytls(o) => Some(o.password.expose_secret()),
            Self::Vmess(_) | Self::Vless(_) | Self::Wireguard(_) => None,
        }
    }
    pub fn uuid(&self) -> Option<&str> {
        match self {
            Self::Vmess(o) => Some(o.uuid.expose_secret()),
            Self::Vless(o) => Some(o.uuid.expose_secret()),
            Self::Tuic(o) => Some(o.uuid.expose_secret()),
            _ => None,
        }
    }
}

/// One strictly validated proxy node. Debug never renders secrets beyond the
/// redacted wrapper. Accessors return canonical server names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyNode {
    name: String,
    server: String,
    port: u16,
    protocol: ProtocolProfile,
}

impl ProxyNode {
    pub fn name(&self) -> &str {
        &self.name
    }
    pub fn kind(&self) -> &'static str {
        self.protocol.kind_name()
    }
    pub fn server(&self) -> &str {
        &self.server
    }
    pub fn port(&self) -> u16 {
        self.port
    }
    pub fn protocol(&self) -> &ProtocolProfile {
        &self.protocol
    }
    pub fn is_executable(&self) -> bool {
        self.protocol.is_executable()
    }
}

pub(super) fn parse_proxies(map: &Mapping) -> Result<Vec<ProxyNode>, ConfigError> {
    let Some(value) = get(map, "proxies") else {
        return Ok(Vec::new());
    };
    if value.is_null() {
        return Ok(Vec::new());
    }
    let items = value.as_sequence().ok_or_else(|| {
        ConfigError::new(
            "INVALID_CONFIG",
            "proxies must be a sequence in the full-v2 profile",
        )
    })?;
    if items.len() > MAX_PROXIES {
        return Err(ConfigError::new(
            "TOO_MANY_PROXIES",
            format!("proxies declares more than {MAX_PROXIES} proxy nodes"),
        ));
    }
    let mut out: Vec<ProxyNode> = Vec::with_capacity(items.len());
    for (index, item) in items.iter().enumerate() {
        let node = parse_proxy(index, item)?;
        if out.iter().any(|earlier| earlier.name == node.name) {
            return Err(ConfigError::new(
                "DUPLICATE_OUTBOUND",
                format!("proxies[{index}] duplicates an earlier named outbound"),
            ));
        }
        out.push(node);
    }
    Ok(out)
}

fn err(code: &str, message: String) -> ConfigError {
    ConfigError::new(code, message)
}

fn parse_proxy(index: usize, item: &Value) -> Result<ProxyNode, ConfigError> {
    let m = item.as_mapping().ok_or_else(|| {
        err(
            "INVALID_PROXY",
            format!("proxies[{index}] must be a mapping"),
        )
    })?;
    let name = get(m, "name").and_then(Value::as_str).ok_or_else(|| {
        err(
            "INVALID_OUTBOUND_NAME",
            format!("proxies[{index}] name must be a string"),
        )
    })?;
    if !valid_named_outbound_name(name) {
        return Err(err(
            "INVALID_OUTBOUND_NAME",
            format!("proxies[{index}] name must be 1 to 64 ASCII graphic characters without whitespace, comma or control characters"),
        ));
    }
    if RESERVED.contains(&name.to_ascii_uppercase().as_str()) {
        return Err(err(
            "RESERVED_OUTBOUND_NAME",
            format!("proxies[{index}] name is reserved"),
        ));
    }
    let kind = get(m, "type").and_then(Value::as_str).ok_or_else(|| {
        err(
            "UNSUPPORTED_OUTBOUND_TYPE",
            format!("proxies[{index}] type must be a supported protocol name"),
        )
    })?;
    let allowed: &[&str] = match kind {
        "http" | "socks5" => &[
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
        ],
        "ss" => &["name", "type", "server", "port", "cipher", "password"],
        "vmess" => &[
            "name",
            "type",
            "server",
            "port",
            "uuid",
            "alterId",
            "alter-id",
            "cipher",
            "security",
            "tls",
            "sni",
            "servername",
            "alpn",
            "skip-cert-verify",
            "network",
            "ws-opts",
            "grpc-opts",
            "h2-opts",
        ],
        "vless" => &[
            "name",
            "type",
            "server",
            "port",
            "uuid",
            "flow",
            "tls",
            "sni",
            "servername",
            "alpn",
            "skip-cert-verify",
            "network",
            "ws-opts",
            "grpc-opts",
            "h2-opts",
        ],
        "trojan" => &[
            "name",
            "type",
            "server",
            "port",
            "password",
            "tls",
            "sni",
            "servername",
            "alpn",
            "skip-cert-verify",
            "network",
            "ws-opts",
            "grpc-opts",
        ],
        "wireguard" => &[
            "name",
            "type",
            "server",
            "port",
            "private-key",
            "preshared-key",
            "ip",
            "ipv6",
            "reserved",
            "mtu",
            "udp",
        ],
        "hysteria2" => &[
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
        ],
        "tuic" => &[
            "name",
            "type",
            "server",
            "port",
            "uuid",
            "password",
            "sni",
            "servername",
            "alpn",
            "skip-cert-verify",
            "congestion-controller",
        ],
        "anytls" => &[
            "name",
            "type",
            "server",
            "port",
            "password",
            "tls",
            "sni",
            "servername",
            "alpn",
            "skip-cert-verify",
        ],
        _ => {
            return Err(err(
                "UNSUPPORTED_OUTBOUND_TYPE",
                format!("proxies[{index}] type is not a supported proxy protocol"),
            ))
        }
    };
    for key in m.keys() {
        if !key.as_str().is_some_and(|field| allowed.contains(&field)) {
            return Err(err(
                "UNSUPPORTED_PROXY_FIELD",
                format!("proxies[{index}] contains a field not supported for this proxy type"),
            ));
        }
    }
    let server = get(m, "server")
        .and_then(Value::as_str)
        .and_then(canonical_named_server)
        .ok_or_else(|| {
            err(
                "INVALID_OUTBOUND_SERVER",
                format!(
                    "proxies[{index}] server must be an IP literal or valid ASCII DNS hostname"
                ),
            )
        })?;
    let port = get(m, "port")
        .and_then(Value::as_u64)
        .filter(|port| (1..=65535).contains(port))
        .and_then(|port| u16::try_from(port).ok())
        .ok_or_else(|| {
            err(
                "INVALID_PORT",
                format!("proxies[{index}] port must be a YAML integer from 1 to 65535"),
            )
        })?;
    let context = ProxyCtx { index, m };
    let protocol = if kind == "http" {
        let (username, password) = parse_user_pass(&context)?;
        ProtocolProfile::Http(HttpOptions {
            tls: parse_tls(&context, false, false)?,
            username,
            password,
        })
    } else {
        parse_other_protocol(&context, kind)?
    };
    Ok(ProxyNode {
        name: name.to_owned(),
        server,
        port,
        protocol,
    })
}

struct ProxyCtx<'a> {
    index: usize,
    m: &'a Mapping,
}

fn parse_other_protocol(c: &ProxyCtx<'_>, kind: &str) -> Result<ProtocolProfile, ConfigError> {
    match kind {
        "socks5" => {
            let (username, password) = parse_user_pass(c)?;
            Ok(ProtocolProfile::Socks5(Socks5Options {
                tls: parse_tls(c, false, false)?,
                username,
                password,
            }))
        }
        "ss" => {
            let cipher = match get(c.m, "cipher").and_then(Value::as_str) {
                Some("aes-128-gcm") => SsCipher::Aes128Gcm,
                Some("aes-192-gcm") => SsCipher::Aes192Gcm,
                Some("aes-256-gcm") => SsCipher::Aes256Gcm,
                Some("chacha20-ietf-poly1305") => SsCipher::Chacha20IetfPoly1305,
                Some("chacha20-poly1305") => SsCipher::Chacha20Poly1305,
                Some("2022-blake3-aes-128-gcm") => SsCipher::Aes128Gcm2022,
                Some("2022-blake3-aes-256-gcm") => SsCipher::Aes256Gcm2022,
                Some("2022-blake3-chacha20-poly1305") => SsCipher::Chacha20Poly1305_2022,
                _ => {
                    return Err(err(
                        "INVALID_PROXY_OPTION",
                        format!(
                            "proxies[{}] cipher must be a supported Shadowsocks cipher",
                            c.index
                        ),
                    ))
                }
            };
            Ok(ProtocolProfile::Ss(SsOptions {
                cipher,
                password: required_secret(c, "password")?,
            }))
        }
        "vmess" => {
            let uuid = parse_uuid(c)?;
            let alter_id = parse_alter_id(c)?;
            let security = match (get(c.m, "security"), get(c.m, "cipher")) {
                (Some(a), Some(b)) if a.as_str() != b.as_str() => {
                    return Err(err(
                        "INVALID_PROXY_OPTION",
                        format!("proxies[{}] security and cipher disagree", c.index),
                    ))
                }
                (Some(v), _) | (None, Some(v)) => parse_vmess_security(v).ok_or_else(|| {
                    err(
                        "INVALID_PROXY_OPTION",
                        format!("proxies[{}] security must be auto, aes-128-gcm, chacha20-poly1305, none or zero", c.index),
                    )
                })?,
                (None, None) => VmessSecurity::Auto,
            };
            let tls = parse_tls(c, false, false)?;
            let t = parse_transport(c, true)?;
            if t.0 == Transport::H2 && !tls.enabled {
                return Err(err(
                    "INVALID_TRANSPORT",
                    format!(
                        "proxies[{}] h2 transport requires TLS to be enabled",
                        c.index
                    ),
                ));
            }
            Ok(ProtocolProfile::Vmess(VmessOptions {
                uuid,
                alter_id,
                security,
                tls,
                transport: t.0,
                ws: t.1,
                grpc: t.2,
                h2: t.3,
            }))
        }
        "vless" => {
            let uuid = parse_uuid(c)?;
            let flow = match get(c.m, "flow") {
                None | Some(Value::Null) => VlessFlow::None,
                Some(Value::String(s)) if s == "none" || s.is_empty() => VlessFlow::None,
                Some(Value::String(s)) if s == "xtls-rprx-vision" => VlessFlow::XtlsRprxVision,
                Some(_) => {
                    return Err(err(
                        "INVALID_PROXY_OPTION",
                        format!("proxies[{}] flow must be none or xtls-rprx-vision", c.index),
                    ))
                }
            };
            let tls = parse_tls(c, false, false)?;
            let t = parse_transport(c, true)?;
            if t.0 == Transport::H2 && !tls.enabled {
                return Err(err(
                    "INVALID_TRANSPORT",
                    format!(
                        "proxies[{}] h2 transport requires TLS to be enabled",
                        c.index
                    ),
                ));
            }
            if flow == VlessFlow::XtlsRprxVision && (!tls.enabled || t.0 != Transport::Tcp) {
                return Err(err(
                    "INVALID_PROXY_OPTION",
                    format!(
                        "proxies[{}] flow xtls-rprx-vision requires TLS on tcp transport",
                        c.index
                    ),
                ));
            }
            Ok(ProtocolProfile::Vless(VlessOptions {
                uuid,
                flow,
                tls,
                transport: t.0,
                ws: t.1,
                grpc: t.2,
                h2: t.3,
            }))
        }
        "trojan" => {
            let password = required_secret(c, "password")?;
            let tls = parse_tls(c, true, true)?;
            let t = parse_transport(c, false)?;
            Ok(ProtocolProfile::Trojan(TrojanOptions {
                password,
                tls,
                transport: t.0,
                ws: t.1,
                grpc: t.2,
            }))
        }
        "wireguard" => {
            let private_key = required_secret(c, "private-key")?;
            if !valid_wireguard_key(private_key.expose_secret()) {
                return Err(err(
                    "INVALID_PROXY_CREDENTIAL",
                    format!(
                        "proxies[{}] private-key must be 44-character base64 encoding 32 bytes",
                        c.index
                    ),
                ));
            }
            let preshared_key = match get(c.m, "preshared-key") {
                None | Some(Value::Null) => None,
                Some(Value::String(s)) if valid_wireguard_key(s) && valid_credential(s) => {
                    Some(SecretString(s.clone()))
                }
                Some(_) => {
                    return Err(err(
                        "INVALID_PROXY_CREDENTIAL",
                        format!(
                        "proxies[{}] preshared-key must be 44-character base64 encoding 32 bytes",
                        c.index
                    ),
                    ))
                }
            };
            let local_ip = optional_ip(c, "ip", false)?;
            let local_ipv6 = optional_ip(c, "ipv6", true)?;
            let reserved = match get(c.m, "reserved") {
                None | Some(Value::Null) => None,
                Some(Value::Sequence(items)) if items.len() == 3 => {
                    let mut out = [0u8; 3];
                    for (slot, v) in out.iter_mut().zip(items) {
                        *slot = v
                            .as_u64()
                            .filter(|n| *n <= 255)
                            .map(|n| n as u8)
                            .ok_or_else(|| {
                                err(
                                    "INVALID_PROXY_OPTION",
                                    format!(
                                        "proxies[{}] reserved must contain three integers 0 to 255",
                                        c.index
                                    ),
                                )
                            })?;
                    }
                    Some(out)
                }
                Some(_) => {
                    return Err(err(
                        "INVALID_PROXY_OPTION",
                        format!(
                            "proxies[{}] reserved must contain three integers 0 to 255",
                            c.index
                        ),
                    ))
                }
            };
            let mtu = match get(c.m, "mtu") {
                None | Some(Value::Null) => 1280,
                Some(v) => v
                    .as_u64()
                    .filter(|n| (576..=65535).contains(n))
                    .and_then(|n| u16::try_from(n).ok())
                    .ok_or_else(|| {
                        err(
                            "INVALID_PROXY_OPTION",
                            format!(
                                "proxies[{}] mtu must be an integer from 576 to 65535",
                                c.index
                            ),
                        )
                    })?,
            };
            let udp = optional_bool(c, "udp", false)?;
            Ok(ProtocolProfile::Wireguard(WireguardOptions {
                private_key,
                preshared_key,
                local_ip,
                local_ipv6,
                reserved,
                mtu,
                udp,
            }))
        }
        "hysteria2" => {
            let password = required_secret(c, "password")?;
            let tls = parse_tls(c, true, true)?;
            let obfs = match get(c.m, "obfs") {
                None | Some(Value::Null) => None,
                Some(Value::String(s)) if s == "salamander" => Some("salamander".to_owned()),
                Some(_) => {
                    return Err(err(
                        "INVALID_PROXY_OPTION",
                        format!("proxies[{}] obfs must be salamander", c.index),
                    ))
                }
            };
            let obfs_password = match get(c.m, "obfs-password") {
                None | Some(Value::Null) => None,
                Some(Value::String(s)) if obfs.is_some() && valid_credential(s) => {
                    Some(SecretString(s.clone()))
                }
                Some(_) => {
                    return Err(err(
                        "INVALID_PROXY_CREDENTIAL",
                        format!("proxies[{}] obfs-password requires obfs: salamander and 1 to 255 bytes without controls", c.index),
                    ))
                }
            };
            Ok(ProtocolProfile::Hysteria2(Hysteria2Options {
                password,
                tls,
                obfs,
                obfs_password,
            }))
        }
        "tuic" => {
            let uuid = parse_uuid(c)?;
            let password = required_secret(c, "password")?;
            let tls = parse_tls(c, true, true)?;
            let congestion_controller = match get(c.m, "congestion-controller") {
                None | Some(Value::Null) => TuicCongestion::Bbr,
                Some(Value::String(s)) if s == "bbr" => TuicCongestion::Bbr,
                Some(Value::String(s)) if s == "cubic" => TuicCongestion::Cubic,
                Some(Value::String(s)) if s == "new_reno" => TuicCongestion::NewReno,
                Some(_) => {
                    return Err(err(
                        "INVALID_PROXY_OPTION",
                        format!(
                            "proxies[{}] congestion-controller must be bbr, cubic or new_reno",
                            c.index
                        ),
                    ))
                }
            };
            Ok(ProtocolProfile::Tuic(TuicOptions {
                uuid,
                password,
                tls,
                congestion_controller,
            }))
        }
        "anytls" => {
            let password = required_secret(c, "password")?;
            let tls = parse_tls(c, true, true)?;
            Ok(ProtocolProfile::Anytls(AnytlsOptions { password, tls }))
        }
        _ => Err(err(
            "UNSUPPORTED_OUTBOUND_TYPE",
            "unsupported proxy type".into(),
        )),
    }
}

fn required_secret(c: &ProxyCtx<'_>, field: &str) -> Result<SecretString, ConfigError> {
    match get(c.m, field) {
        Some(Value::String(s)) if valid_credential(s) => Ok(SecretString(s.clone())),
        _ => Err(err(
            "INVALID_PROXY_CREDENTIAL",
            format!("proxies[{}] {field} must be a non-empty string of at most 255 bytes without ASCII controls", c.index),
        )),
    }
}

fn parse_user_pass(
    c: &ProxyCtx<'_>,
) -> Result<(Option<SecretString>, Option<SecretString>), ConfigError> {
    let user = get(c.m, "username");
    let pass = get(c.m, "password");
    let bad = || {
        err(
            "INVALID_PROXY_CREDENTIAL",
            format!("proxies[{}] username and password must both be absent or both be non-empty strings of at most 255 bytes without ASCII control characters", c.index),
        )
    };
    match (user, pass) {
        (None, None) => Ok((None, None)),
        (Some(u), Some(p)) => {
            let u = u.as_str().ok_or_else(&bad)?;
            let p = p.as_str().ok_or_else(&bad)?;
            if !valid_credential(u) || !valid_credential(p) {
                return Err(bad());
            }
            Ok((
                Some(SecretString(u.to_owned())),
                Some(SecretString(p.to_owned())),
            ))
        }
        _ => Err(bad()),
    }
}

fn parse_uuid(c: &ProxyCtx<'_>) -> Result<SecretString, ConfigError> {
    let raw = get(c.m, "uuid").and_then(Value::as_str).ok_or_else(|| {
        err(
            "INVALID_PROXY_CREDENTIAL",
            format!(
                "proxies[{}] uuid must be a canonical 8-4-4-4-12 hexadecimal UUID",
                c.index
            ),
        )
    })?;
    let valid = raw.len() == 36
        && raw.bytes().enumerate().all(|(i, b)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                b == b'-'
            } else {
                b.is_ascii_hexdigit()
            }
        });
    if !valid {
        return Err(err(
            "INVALID_PROXY_CREDENTIAL",
            format!(
                "proxies[{}] uuid must be a canonical 8-4-4-4-12 hexadecimal UUID",
                c.index
            ),
        ));
    }
    Ok(SecretString(raw.to_ascii_lowercase()))
}

fn parse_alter_id(c: &ProxyCtx<'_>) -> Result<u16, ConfigError> {
    let a = get(c.m, "alterId");
    let b = get(c.m, "alter-id");
    let chosen = match (a, b) {
        (Some(x), Some(y)) if x.as_u64() != y.as_u64() => {
            return Err(err(
                "INVALID_PROXY_OPTION",
                format!("proxies[{}] alterId and alter-id disagree", c.index),
            ))
        }
        (Some(v), _) | (None, Some(v)) => v,
        (None, None) => return Ok(0),
    };
    chosen
        .as_u64()
        .filter(|n| *n <= 65535)
        .map(|n| n as u16)
        .ok_or_else(|| {
            err(
                "INVALID_PROXY_OPTION",
                format!(
                    "proxies[{}] alterId must be an integer from 0 to 65535",
                    c.index
                ),
            )
        })
}

fn parse_vmess_security(v: &Value) -> Option<VmessSecurity> {
    match v.as_str()? {
        "auto" => Some(VmessSecurity::Auto),
        "aes-128-gcm" => Some(VmessSecurity::Aes128Gcm),
        "chacha20-poly1305" => Some(VmessSecurity::Chacha20Poly1305),
        "none" => Some(VmessSecurity::None),
        "zero" => Some(VmessSecurity::Zero),
        _ => None,
    }
}

fn optional_bool(c: &ProxyCtx<'_>, field: &str, default: bool) -> Result<bool, ConfigError> {
    match get(c.m, field) {
        None | Some(Value::Null) => Ok(default),
        Some(Value::Bool(b)) => Ok(*b),
        Some(_) => Err(err(
            "INVALID_PROXY_OPTION",
            format!("proxies[{}] {field} must be a boolean", c.index),
        )),
    }
}

fn optional_ip(
    c: &ProxyCtx<'_>,
    field: &str,
    want_v6: bool,
) -> Result<Option<IpAddr>, ConfigError> {
    match get(c.m, field) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => {
            let ip = IpAddr::from_str(s).map_err(|_| {
                err(
                    "INVALID_PROXY_OPTION",
                    format!("proxies[{}] {field} must be an IP literal", c.index),
                )
            })?;
            if ip.is_ipv6() != want_v6 {
                return Err(err(
                    "INVALID_PROXY_OPTION",
                    format!("proxies[{}] {field} has the wrong IP family", c.index),
                ));
            }
            Ok(Some(ip))
        }
        Some(_) => Err(err(
            "INVALID_PROXY_OPTION",
            format!("proxies[{}] {field} must be an IP literal", c.index),
        )),
    }
}

fn valid_wireguard_key(s: &str) -> bool {
    if s.len() != 44 || !s.ends_with('=') {
        return false;
    }
    let b = s.as_bytes();
    if !b[..43]
        .iter()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'/'))
    {
        return false;
    }
    // 43 base64 chars carry 258 bits; the final char of the 32-byte key must
    // have its low two padding bits clear ("=" padding canonical form).
    let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let last = alphabet.iter().position(|c| *c == b[42]);
    last.is_some_and(|idx| idx % 4 == 0)
}

/// Parse TLS settings from the tls field and top-level sni/servername/alpn/
/// skip-cert-verify aliases. Returns the effective TLS options.
fn parse_tls(
    c: &ProxyCtx<'_>,
    default_enabled: bool,
    mandatory: bool,
) -> Result<TlsOptions, ConfigError> {
    let bad = |msg: &str| err("INVALID_TLS_CONFIG", format!("proxies[{}] {msg}", c.index));
    let mut enabled = default_enabled;
    let mut inner_sni: Option<String> = None;
    let mut inner_alpn: Option<Vec<String>> = None;
    let mut inner_skip: Option<bool> = None;
    match get(c.m, "tls") {
        None | Some(Value::Null) => {}
        Some(Value::Bool(b)) => enabled = *b,
        Some(Value::Mapping(tm)) => {
            enabled = true;
            let mut enable_field: Option<bool> = None;
            for key in tm.keys() {
                let Some(name) = key.as_str() else {
                    return Err(bad("tls mapping keys must be strings"));
                };
                if ![
                    "enable",
                    "enabled",
                    "sni",
                    "servername",
                    "alpn",
                    "skip-cert-verify",
                ]
                .contains(&name)
                {
                    return Err(err(
                        "UNSUPPORTED_PROXY_FIELD",
                        format!("proxies[{}] tls contains an unsupported field", c.index),
                    ));
                }
            }
            for flag in ["enable", "enabled"] {
                if let Some(v) = get(tm, flag) {
                    let b = v
                        .as_bool()
                        .ok_or_else(|| bad("tls.enable must be a boolean"))?;
                    if let Some(prev) = enable_field {
                        if prev != b {
                            return Err(bad("tls enable/enabled disagree"));
                        }
                    }
                    enable_field = Some(b);
                }
            }
            if let Some(b) = enable_field {
                enabled = b;
            }
            inner_sni = match (get(tm, "sni"), get(tm, "servername")) {
                (Some(a), Some(b)) if a.as_str() != b.as_str() => {
                    return Err(bad("tls sni and servername disagree"))
                }
                (Some(v), _) | (None, Some(v)) => Some(parse_sni(v, c, "tls.sni")?),
                (None, None) => None,
            };
            if let Some(v) = get(tm, "alpn") {
                inner_alpn = Some(parse_alpn(v, c)?);
            }
            if let Some(v) = get(tm, "skip-cert-verify") {
                inner_skip = Some(
                    v.as_bool()
                        .ok_or_else(|| bad("tls.skip-cert-verify must be a boolean"))?,
                );
            }
        }
        Some(_) => return Err(bad("tls must be a boolean or mapping")),
    }
    if mandatory && !enabled {
        return Err(bad("TLS cannot be disabled for this proxy type"));
    }
    let top_sni = match (get(c.m, "sni"), get(c.m, "servername")) {
        (Some(a), Some(b)) if a.as_str() != b.as_str() => {
            return Err(bad("sni and servername disagree"))
        }
        (Some(v), _) | (None, Some(v)) => Some(parse_sni(v, c, "sni")?),
        (None, None) => None,
    };
    let top_alpn = match get(c.m, "alpn") {
        None | Some(Value::Null) => None,
        Some(v) => Some(parse_alpn(v, c)?),
    };
    let top_skip = match get(c.m, "skip-cert-verify") {
        None | Some(Value::Null) => None,
        Some(v) => Some(
            v.as_bool()
                .ok_or_else(|| bad("skip-cert-verify must be a boolean"))?,
        ),
    };
    if inner_skip == Some(true) || top_skip == Some(true) {
        return Err(err(
            "UNSAFE_TLS_CONFIG",
            format!("proxies[{}] skip-cert-verify: true is refused; certificate verification must stay enabled", c.index),
        ));
    }
    let sni = match (inner_sni, top_sni) {
        (Some(a), Some(b)) if a != b => return Err(bad("tls sni and top-level sni disagree")),
        (Some(a), _) | (None, Some(a)) => Some(a),
        (None, None) => None,
    };
    let alpn = match (inner_alpn, top_alpn) {
        (Some(a), Some(b)) if a != b => return Err(bad("tls alpn and top-level alpn disagree")),
        (Some(a), _) | (None, Some(a)) => a,
        (None, None) => Vec::new(),
    };
    if !enabled && (sni.is_some() || !alpn.is_empty()) {
        return Err(bad("sni and alpn require TLS to be enabled"));
    }
    Ok(TlsOptions { enabled, sni, alpn })
}

fn parse_sni(v: &Value, c: &ProxyCtx<'_>, field: &str) -> Result<String, ConfigError> {
    let raw = v.as_str().ok_or_else(|| {
        err(
            "INVALID_TLS_CONFIG",
            format!("proxies[{}] {field} must be a hostname string", c.index),
        )
    })?;
    canonical_named_server(raw).ok_or_else(|| {
        err(
            "INVALID_TLS_CONFIG",
            format!(
                "proxies[{}] {field} must be a valid canonical hostname",
                c.index
            ),
        )
    })
}

fn parse_alpn(v: &Value, c: &ProxyCtx<'_>) -> Result<Vec<String>, ConfigError> {
    let bad = || {
        err(
            "INVALID_TLS_CONFIG",
            format!("proxies[{}] alpn must be 1 to 8 unique printable ASCII protocol names of 1 to 64 bytes", c.index),
        )
    };
    let items = v.as_sequence().ok_or_else(bad)?;
    if items.is_empty() || items.len() > 8 {
        return Err(bad());
    }
    let mut out: Vec<String> = Vec::with_capacity(items.len());
    for item in items {
        let s = item.as_str().ok_or_else(bad)?;
        if s.is_empty()
            || s.len() > 64
            || !s.bytes().all(|b| (0x21..=0x7e).contains(&b))
            || out.iter().any(|prev| prev == s)
        {
            return Err(bad());
        }
        out.push(s.to_owned());
    }
    Ok(out)
}

type ParsedTransport = (
    Transport,
    Option<WsOptions>,
    Option<GrpcOptions>,
    Option<H2Options>,
);

fn parse_transport(c: &ProxyCtx<'_>, allow_h2: bool) -> Result<ParsedTransport, ConfigError> {
    let invalid = |msg: &str| err("INVALID_TRANSPORT", format!("proxies[{}] {msg}", c.index));
    let transport = match get(c.m, "network") {
        None | Some(Value::Null) => Transport::Tcp,
        Some(Value::String(s)) => match s.as_str() {
            "tcp" => Transport::Tcp,
            "ws" => Transport::Ws,
            "grpc" => Transport::Grpc,
            "h2" if allow_h2 => Transport::H2,
            _ => {
                return Err(invalid(
                    "network must be tcp, ws, grpc or h2 for this proxy type",
                ))
            }
        },
        Some(_) => return Err(invalid("network must be a string")),
    };
    let ws_present = get(c.m, "ws-opts").filter(|v| !v.is_null());
    let grpc_present = get(c.m, "grpc-opts").filter(|v| !v.is_null());
    let h2_present = get(c.m, "h2-opts").filter(|v| !v.is_null());
    if (transport != Transport::Ws && ws_present.is_some())
        || (transport != Transport::Grpc && grpc_present.is_some())
        || (transport != Transport::H2 && h2_present.is_some())
    {
        return Err(invalid("transport options do not match network"));
    }
    let ws = if transport == Transport::Ws {
        let mut path = "/".to_owned();
        let mut headers = BTreeMap::new();
        if let Some(v) = ws_present {
            let m = v
                .as_mapping()
                .ok_or_else(|| invalid("ws-opts must be a mapping"))?;
            for key in m.keys() {
                if !key
                    .as_str()
                    .is_some_and(|name| ["path", "headers"].contains(&name))
                {
                    return Err(err(
                        "UNSUPPORTED_PROXY_FIELD",
                        format!("proxies[{}] ws-opts contains an unsupported field", c.index),
                    ));
                }
            }
            if let Some(p) = get(m, "path") {
                path = validate_ws_path(p, c)?;
            }
            if let Some(h) = get(m, "headers") {
                let hm = h
                    .as_mapping()
                    .ok_or_else(|| invalid("ws-opts.headers must be a mapping"))?;
                if hm.len() > 16 {
                    return Err(invalid("ws-opts.headers accepts at most 16 entries"));
                }
                for (k, val) in hm {
                    let name = k
                        .as_str()
                        .ok_or_else(|| invalid("ws-opts.headers keys must be strings"))?;
                    let value = val
                        .as_str()
                        .ok_or_else(|| invalid("ws-opts.headers values must be strings"))?;
                    let valid_name = !name.is_empty()
                        && name.len() <= 64
                        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-');
                    if !valid_name
                        || value.len() > 256
                        || value.bytes().any(|b| b.is_ascii_control())
                        || headers
                            .keys()
                            .any(|prev: &String| prev.eq_ignore_ascii_case(name))
                    {
                        return Err(invalid(
                            "ws-opts.headers contains an invalid or duplicate header",
                        ));
                    }
                    headers.insert(name.to_owned(), value.to_owned());
                }
            }
        }
        Some(WsOptions { path, headers })
    } else {
        None
    };
    let grpc = if transport == Transport::Grpc {
        let v = grpc_present.ok_or_else(|| invalid("grpc network requires grpc-opts"))?;
        let m = v
            .as_mapping()
            .ok_or_else(|| invalid("grpc-opts must be a mapping"))?;
        for key in m.keys() {
            if key.as_str().is_none_or(|name| name != "grpc-service-name") {
                return Err(err(
                    "UNSUPPORTED_PROXY_FIELD",
                    format!(
                        "proxies[{}] grpc-opts contains an unsupported field",
                        c.index
                    ),
                ));
            }
        }
        let service = get(m, "grpc-service-name")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                invalid("grpc-opts.grpc-service-name is required and must be a string")
            })?;
        if service.is_empty()
            || service.len() > 128
            || !service
                .bytes()
                .all(|b| (0x21..=0x7e).contains(&b) && b != b',')
        {
            return Err(invalid(
                "grpc-opts.grpc-service-name must be 1 to 128 ASCII graphic characters",
            ));
        }
        Some(GrpcOptions {
            service_name: service.to_owned(),
        })
    } else {
        None
    };
    let h2 = if transport == Transport::H2 {
        let mut hosts = Vec::new();
        let mut path = "/".to_owned();
        if let Some(v) = h2_present {
            let m = v
                .as_mapping()
                .ok_or_else(|| invalid("h2-opts must be a mapping"))?;
            for key in m.keys() {
                if !key
                    .as_str()
                    .is_some_and(|name| ["host", "path"].contains(&name))
                {
                    return Err(err(
                        "UNSUPPORTED_PROXY_FIELD",
                        format!("proxies[{}] h2-opts contains an unsupported field", c.index),
                    ));
                }
            }
            if let Some(h) = get(m, "host") {
                let raw_hosts: Vec<&Value> = match h {
                    Value::String(_) => vec![h],
                    Value::Sequence(items) => {
                        if items.is_empty() || items.len() > 8 {
                            return Err(invalid("h2-opts.host accepts 1 to 8 hostnames"));
                        }
                        items.iter().collect()
                    }
                    _ => {
                        return Err(invalid(
                            "h2-opts.host must be a string or sequence of hostnames",
                        ))
                    }
                };
                for item in raw_hosts {
                    let host = item
                        .as_str()
                        .and_then(canonical_named_server)
                        .ok_or_else(|| invalid("h2-opts.host contains an invalid hostname"))?;
                    if hosts.iter().any(|prev| prev == &host) {
                        return Err(invalid("h2-opts.host contains a duplicate hostname"));
                    }
                    hosts.push(host);
                }
            }
            if let Some(p) = get(m, "path") {
                path = validate_ws_path(p, c)?;
            }
        }
        Some(H2Options { host: hosts, path })
    } else {
        None
    };
    Ok((transport, ws, grpc, h2))
}

fn validate_ws_path(v: &Value, c: &ProxyCtx<'_>) -> Result<String, ConfigError> {
    let s = v.as_str().ok_or_else(|| {
        err(
            "INVALID_TRANSPORT",
            format!("proxies[{}] transport path must be a string", c.index),
        )
    })?;
    if s.is_empty()
        || s.len() > 256
        || !s.starts_with('/')
        || !s.bytes().all(|b| (0x21..=0x7e).contains(&b))
    {
        return Err(err(
            "INVALID_TRANSPORT",
            format!("proxies[{}] transport path must start with / and be 1 to 256 printable ASCII characters", c.index),
        ));
    }
    Ok(s.to_owned())
}
