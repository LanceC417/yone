//! Stable, deliberately small C ABI for embedding Yone in a host process.
//!
//! The host exchanges UTF-8 JSON through yone_invoke_json. Every returned
//! string must be released with yone_string_free. No Rust type, Tokio handle
//! or unwinding panic crosses the ABI boundary.

use serde::de::{self, MapAccess, SeqAccess, Visitor};
use serde::Deserialize;
use serde_json::error::Category;
use serde_json::{json, Map, Value};
use std::collections::{hash_map::Entry, HashMap};
use std::ffi::{CStr, CString};
use std::fmt;
use std::os::raw::c_char;
use std::panic::{catch_unwind, resume_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use yone_core::{ConfigError, RouteError};
use yone_runtime::{RuntimeEngine, RuntimeError, RuntimeStatus};

const MAX_REQUEST_BYTES: usize = 2 * 1024 * 1024;

struct Envelope {
    method: String,
    params: Params,
}

// Keep the shape of "params" instead of collapsing it into a Value. JSON
// objects are the only parameter shape accepted by any method; `core.info`
// additionally accepts an omitted params field or an explicit null. Runtime
// methods need to distinguish omitted/null/non-object/duplicate from {} so
// they can reject those shapes before typed decoding.
enum Params {
    Missing,
    Null,
    Object(Map<String, Value>),
    InvalidShape,
    DuplicateKey,
}

impl<'de> Deserialize<'de> for Params {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct ParamsVisitor;
        impl<'de> Visitor<'de> for ParamsVisitor {
            type Value = Params;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a JSON object")
            }

            fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(Params::Null)
            }

            fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(Params::Null)
            }

            fn visit_some<D: serde::Deserializer<'de>>(
                self,
                deserializer: D,
            ) -> Result<Self::Value, D::Error> {
                Params::deserialize(deserializer)
            }

            fn visit_bool<E: de::Error>(self, _: bool) -> Result<Self::Value, E> {
                Ok(Params::InvalidShape)
            }

            fn visit_i64<E: de::Error>(self, _: i64) -> Result<Self::Value, E> {
                Ok(Params::InvalidShape)
            }

            fn visit_u64<E: de::Error>(self, _: u64) -> Result<Self::Value, E> {
                Ok(Params::InvalidShape)
            }

            fn visit_f64<E: de::Error>(self, _: f64) -> Result<Self::Value, E> {
                Ok(Params::InvalidShape)
            }

            fn visit_str<E: de::Error>(self, _: &str) -> Result<Self::Value, E> {
                Ok(Params::InvalidShape)
            }

            fn visit_bytes<E: de::Error>(self, _: &[u8]) -> Result<Self::Value, E> {
                Ok(Params::InvalidShape)
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                // Consume a positional value completely so JSON syntax errors
                // inside it are still reported as INVALID_REQUEST, while a
                // well-formed array is rejected as a parameter shape error.
                while seq.next_element::<Value>()?.is_some() {}
                Ok(Params::InvalidShape)
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut fields: Map<String, Value> = Map::new();
                let mut duplicate = false;
                while let Some(key) = map.next_key::<String>()? {
                    let value = map.next_value::<Value>()?;
                    if fields.contains_key(&key) {
                        duplicate = true;
                    }
                    fields.insert(key, value);
                }
                if duplicate {
                    Ok(Params::DuplicateKey)
                } else {
                    Ok(Params::Object(fields))
                }
            }
        }
        deserializer.deserialize_any(ParamsVisitor)
    }
}

impl<'de> Deserialize<'de> for Envelope {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct EnvelopeVisitor;
        impl<'de> Visitor<'de> for EnvelopeVisitor {
            type Value = Envelope;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a JSON object with a string method and optional params")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut method: Option<String> = None;
                let mut params: Option<Params> = None;
                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "method" => {
                            if method.is_some() {
                                return Err(de::Error::duplicate_field("method"));
                            }
                            method = Some(map.next_value::<String>()?);
                        }
                        "params" => {
                            if params.is_some() {
                                return Err(de::Error::duplicate_field("params"));
                            }
                            params = Some(map.next_value::<Params>()?);
                        }
                        _ => return Err(de::Error::custom("unknown request field")),
                    }
                }
                let method = method.ok_or_else(|| de::Error::missing_field("method"))?;
                Ok(Envelope {
                    method,
                    params: params.unwrap_or(Params::Missing),
                })
            }
        }
        deserializer.deserialize_map(EnvelopeVisitor)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateParams {
    config: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PreviewConfigParams {
    config: String,
    #[serde(default)]
    baseline: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ImportPreviewParams {
    input: String,
    #[serde(default)]
    collect: bool,
}

/// Metadata-only projection of an offline import. Secrets and raw payload
/// bytes stay inside the library and never cross the C ABI.
fn redacted_import_preview(report: &yone_import::ImportReport) -> Value {
    json!({
        "format": report.format.as_str(),
        "base64_layers": report.base64_layers,
        "inner_format": report.inner_format.map(|format| format.as_str()),
        "nodes": report.nodes.iter().map(|node| json!({
            "name": node.name,
            "server": node.server,
            "port": node.port,
            "protocol": node.protocol_name(),
        })).collect::<Vec<_>>(),
        "rejected": report.rejected.iter().map(|item| json!({
            "index": item.index,
            "code": item.error.code(),
            "message": item.error.description(),
        })).collect::<Vec<_>>(),
    })
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RuntimeParams {
    runtime: u64,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReloadParams {
    runtime: u64,
    config: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExplainParams {
    runtime: u64,
    host: String,
    port: u16,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SelectGroupParams {
    runtime: u64,
    group: String,
    member: String,
}

#[derive(Debug)]
struct ApiError {
    code: String,
    message: String,
    rule_index: Option<usize>,
}
impl ApiError {
    fn new(code: &str, message: impl Into<String>) -> Self {
        Self {
            code: code.to_owned(),
            message: message.into(),
            rule_index: None,
        }
    }
    fn response(self) -> String {
        let mut error = json!({ "code": self.code, "message": self.message });
        if let (Some(index), Some(object)) = (self.rule_index, error.as_object_mut()) {
            object.insert("rule_index".to_owned(), json!(index));
        }
        json!({ "ok": false, "error": error }).to_string()
    }
}
impl From<ConfigError> for ApiError {
    fn from(error: ConfigError) -> Self {
        Self {
            code: error.code,
            message: error.message,
            rule_index: error.rule_index,
        }
    }
}
impl From<RuntimeError> for ApiError {
    fn from(error: RuntimeError) -> Self {
        Self {
            code: error.code,
            message: error.message,
            rule_index: None,
        }
    }
}
impl From<RouteError> for ApiError {
    fn from(error: RouteError) -> Self {
        Self {
            code: error.code,
            message: error.message,
            rule_index: None,
        }
    }
}

struct RuntimeHandle {
    id: u64,
    engine: Arc<RuntimeEngine>,
    // Serializes start, stop, and destroy for this handle. A destroy retires
    // the handle under the registry lock; checks after taking this gate keep
    // a previously looked-up handle from starting after it was retired.
    lifecycle: tokio::sync::Mutex<()>,
    available: AtomicBool,
}

impl RuntimeHandle {
    fn new(id: u64, engine: Arc<RuntimeEngine>) -> Arc<Self> {
        Arc::new(Self {
            id,
            engine,
            lifecycle: tokio::sync::Mutex::new(()),
            available: AtomicBool::new(true),
        })
    }

    fn not_found(&self) -> ApiError {
        ApiError::new(
            "RUNTIME_NOT_FOUND",
            format!("no runtime with id {}", self.id),
        )
    }

    fn ensure_available(&self) -> Result<(), ApiError> {
        if self.available.load(Ordering::Acquire) {
            Ok(())
        } else {
            Err(self.not_found())
        }
    }

    fn retire(&self) {
        self.available.store(false, Ordering::Release);
    }

    fn restore(&self) {
        self.available.store(true, Ordering::Release);
    }

    async fn start(&self) -> Result<RuntimeStatus, ApiError> {
        let _lifecycle = self.lifecycle.lock().await;
        self.ensure_available()?;
        self.engine.start().await.map_err(ApiError::from)
    }

    async fn stop(&self) -> Result<RuntimeStatus, ApiError> {
        let _lifecycle = self.lifecycle.lock().await;
        self.ensure_available()?;
        Ok(self.engine.stop().await)
    }

    async fn stop_for_destroy(&self) -> RuntimeStatus {
        let _lifecycle = self.lifecycle.lock().await;
        self.engine.stop().await
    }

    async fn reload(&self, source: &str) -> Result<yone_runtime::ReloadReceipt, ApiError> {
        let _lifecycle = self.lifecycle.lock().await;
        self.ensure_available()?;
        self.engine.reload_config(source).map_err(ApiError::from)
    }

    // Manual group reads and selections share the lifecycle gate with
    // start/stop/reload/destroy. A destroy that wins retires the handle while
    // holding the registry lock, so a queued call rejects after taking the gate.
    async fn groups(&self) -> Result<Value, ApiError> {
        let _lifecycle = self.lifecycle.lock().await;
        self.ensure_available()?;
        let Some(selections) = self.engine.group_selections() else {
            return Err(ApiError::new(
                "UNSUPPORTED_PROFILE_FEATURE",
                "runtime.groups requires yone-profile: full-v2",
            ));
        };
        Ok(json!({
            "selections": selections,
            "generation": self.engine.config_generation(),
        }))
    }

    async fn select_group(
        &self,
        group: &str,
        member: &str,
    ) -> Result<yone_runtime::GroupSelectionReceipt, ApiError> {
        let _lifecycle = self.lifecycle.lock().await;
        self.ensure_available()?;
        self.engine
            .set_group_selection(group, member)
            .map_err(ApiError::from)
    }
}

struct Registry {
    runtimes: HashMap<u64, Arc<RuntimeHandle>>,
    next_id: u64,
}
static REGISTRY: OnceLock<Mutex<Registry>> = OnceLock::new();
fn registry() -> MutexGuard<'static, Registry> {
    REGISTRY
        .get_or_init(|| {
            Mutex::new(Registry {
                runtimes: HashMap::new(),
                next_id: 1,
            })
        })
        .lock()
        .unwrap_or_else(|e| e.into_inner())
}
fn handle(id: u64) -> Result<Arc<RuntimeHandle>, ApiError> {
    registry()
        .runtimes
        .get(&id)
        .cloned()
        .ok_or_else(|| ApiError::new("RUNTIME_NOT_FOUND", format!("no runtime with id {id}")))
}

static HOST_RUNTIME: OnceLock<Result<tokio::runtime::Runtime, String>> = OnceLock::new();
fn tokio_runtime() -> Result<&'static tokio::runtime::Runtime, ApiError> {
    HOST_RUNTIME
        .get_or_init(|| {
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .thread_name("yone-io")
                .enable_all()
                .build()
                .map_err(|e| format!("unable to start Yone I/O threads: {e}"))
        })
        .as_ref()
        .map_err(|message| ApiError::new("RUNTIME_UNAVAILABLE", message.clone()))
}

fn params<T: for<'de> Deserialize<'de>>(value: Params) -> Result<T, ApiError> {
    // Serde diagnostics can quote field names or string values from the request.
    // Keep the stable code and a useful shape message without echoing caller data.
    let Params::Object(fields) = value else {
        return Err(ApiError::new(
            "INVALID_PARAMS",
            "params do not match the method schema",
        ));
    };
    serde_json::from_value(Value::Object(fields))
        .map_err(|_| ApiError::new("INVALID_PARAMS", "params do not match the method schema"))
}

fn dispatch(input: &str) -> Result<Value, ApiError> {
    if input.len() > MAX_REQUEST_BYTES {
        return Err(ApiError::new(
            "REQUEST_TOO_LARGE",
            format!("request exceeds {MAX_REQUEST_BYTES} bytes"),
        ));
    }
    let envelope: Envelope = serde_json::from_str(input).map_err(|error| {
        let message = match error.classify() {
            Category::Data => {
                "request must be a JSON object with a string method and optional params"
            }
            Category::Syntax | Category::Eof | Category::Io => "request is not valid JSON",
        };
        ApiError::new("INVALID_REQUEST", message)
    })?;
    match envelope.method.as_str() {
        "core.info" => {
            if !matches!(envelope.params, Params::Missing | Params::Null) {
                return Err(ApiError::new("INVALID_PARAMS", "core.info takes no params"));
            }
            Ok(json!({
                "name": yone_core::NAME,
                // Retain the released ABI v1 baseline reply across package releases.
                "version": yone_core::CORE_INFO_VERSION,
                "abi_version": yone_core::ABI_VERSION,
                "built_in_outbounds": yone_core::BUILTIN_OUTBOUNDS,
                "capabilities": {
                    "config_formats": ["yaml"],
                    "inbounds": ["mixed"],
                    "transports": ["http_connect", "http_forward_get_head", "socks5_connect"],
                    "rule_matchers": ["DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "IP-CIDR", "IP-CIDR6", "MATCH"],
                    "named_outbound_execution": false,
                    "udp": false,
                    "dns_resolution_by_core": false
                }
            }))
        }
        // Additive capability discovery. `core.info` above is the frozen ABI v1
        // baseline projection and must stay byte-for-byte unchanged. The
        // existing named-tcp-v1 fields are preserved verbatim; `full_v2` is an
        // additive scope describing only capabilities wired by the full-v2
        // runtime. Unsupported features stay explicitly false. This method is
        // read-only and takes the same strict params shape as `core.info`:
        // omitted or null only.
        "core.capabilities" => {
            if !matches!(envelope.params, Params::Missing | Params::Null) {
                return Err(ApiError::new(
                    "INVALID_PARAMS",
                    "core.capabilities takes no params",
                ));
            }
            Ok(json!({
                "name": yone_core::NAME,
                "version": yone_core::VERSION,
                "abi_version": yone_core::ABI_VERSION,
                "named_outbound_execution": true,
                "profile": yone_core::NAMED_TCP_V1_PROFILE,
                "outbound_protocols": ["http", "socks5"],
                "stats": {
                    "extended_fields": [
                        "proxied",
                        "named_failed",
                        "handshake_bytes_up",
                        "handshake_bytes_down"
                    ],
                    "zero_values_omitted": true
                },
                "activation": {
                    "config_key": "s5-outbound",
                    "value": yone_core::NAMED_TCP_V1_PROFILE,
                    "requires_explicit_opt_in": true,
                    "default_enabled": false
                },
                "candidate": true,
                "accepted": false,
                "full_v2": {
                    "opt_in": true,
                    "profile_key": "yone-profile",
                    "profile": "full-v2",
                    "named_outbound_execution": true,
                    "outbound_protocols": [
                        "http",
                        "socks5",
                        "shadowsocks",
                        "trojan",
                        "vless"
                    ],
                    "manual_group_selection": true,
                    "group_selection_methods": ["runtime.groups", "runtime.select_group"],
                    "atomic_reload": true,
                    "inbounds": ["mixed"],
                    // These booleans mean the full-v2 runtime has a wired
                    // implementation, not that every configuration enables
                    // it. The nested objects state the actual conditions.
                    "dns_enabled": true,
                    "dns": {
                        "conditional": true,
                        "activation": {
                            "config_key": "dns.enable",
                            "default_enabled": false,
                            "requires_explicit_nameserver": true
                        },
                        "executable_transports": ["udp", "tcp", "tls", "https"],
                        "restrictions": [
                            "normal enhanced-mode only",
                            "numeric nameserver endpoints only",
                            "exact ASCII nameserver-policy hosts only",
                            "no fallback, bootstrap or respect-rules routing"
                        ]
                    },
                    "automatic_group_selection": true,
                    "automatic_groups": {
                        "conditional": true,
                        "kinds": ["url-test", "fallback", "load-balance"],
                        "requires": {
                            "health_url": true,
                            "lazy": false,
                            "tolerance": 0,
                            "flat_direct_executable_members": true
                        }
                    },
                    "udp": false,
                    "tun": false
                }
            }))
        }
        // Additive offline diagnostics: bounded inputs only, no network,
        // no file access and no runtime state mutation.
        "core.preview_config" => {
            let request: PreviewConfigParams = params(envelope.params)?;
            if request.config.len() > yone_core::MAX_CONFIG_BYTES
                || request
                    .baseline
                    .as_ref()
                    .is_some_and(|baseline| baseline.len() > yone_core::MAX_CONFIG_BYTES)
            {
                return Err(ApiError::new(
                    "CONFIG_TOO_LARGE",
                    format!(
                        "configuration exceeds {} bytes",
                        yone_core::MAX_CONFIG_BYTES
                    ),
                ));
            }
            Ok(json!(yone_core::preview_config_bytes(
                request.config.as_bytes(),
                request.baseline.as_deref().map(str::as_bytes),
            )))
        }
        "core.import_preview" => {
            let request: ImportPreviewParams = params(envelope.params)?;
            if request.input.len() > yone_import::MAX_INPUT_BYTES {
                return Err(ApiError::new(
                    "INPUT_TOO_LARGE",
                    format!("input exceeds {} bytes", yone_import::MAX_INPUT_BYTES),
                ));
            }
            let options = if request.collect {
                yone_import::ImportOptions::collect()
            } else {
                yone_import::ImportOptions::strict()
            };
            let report =
                yone_import::import_subscription_with_options(request.input.as_bytes(), options)
                    .map_err(|error| ApiError::new(error.code(), error.description()))?;
            Ok(redacted_import_preview(&report))
        }
        "runtime.create" => {
            let request: CreateParams = params(envelope.params)?;
            if request.config.len() > yone_core::MAX_CONFIG_BYTES {
                return Err(ApiError::new(
                    "CONFIG_TOO_LARGE",
                    format!(
                        "configuration exceeds {} bytes",
                        yone_core::MAX_CONFIG_BYTES
                    ),
                ));
            }
            let config = yone_core::parse_config(&request.config).map_err(ApiError::from)?;
            let summary = config.summary();
            let engine = RuntimeEngine::from_config(config);
            let mut registry = registry();
            let id = registry.next_id;
            registry.next_id = registry
                .next_id
                .checked_add(1)
                .ok_or_else(|| ApiError::new("RUNTIME_LIMIT", "runtime id space exhausted"))?;
            registry
                .runtimes
                .insert(id, RuntimeHandle::new(id, Arc::new(engine)));
            Ok(json!({ "runtime": id, "summary": summary }))
        }
        "runtime.explain" => {
            let request: ExplainParams = params(envelope.params)?;
            let handle = handle(request.runtime)?;
            handle.ensure_available()?;
            let decision = handle
                .engine
                .explain(&request.host, request.port)
                .map_err(ApiError::from)?;
            Ok(json!(decision))
        }
        "runtime.reload" => {
            let request: ReloadParams = params(envelope.params)?;
            if request.config.len() > yone_core::MAX_CONFIG_BYTES {
                return Err(ApiError::new(
                    "CONFIG_TOO_LARGE",
                    format!(
                        "configuration exceeds {} bytes",
                        yone_core::MAX_CONFIG_BYTES
                    ),
                ));
            }
            let handle = handle(request.runtime)?;
            let rt = tokio_runtime()?;
            let receipt = rt.block_on(handle.reload(&request.config))?;
            Ok(json!(receipt))
        }
        "runtime.start" => {
            let request: RuntimeParams = params(envelope.params)?;
            let handle = handle(request.runtime)?;
            let rt = tokio_runtime()?;
            let status = rt.block_on(handle.start())?;
            Ok(json!(status))
        }
        "runtime.stop" => {
            let request: RuntimeParams = params(envelope.params)?;
            let handle = handle(request.runtime)?;
            let rt = tokio_runtime()?;
            let status = rt.block_on(handle.stop())?;
            Ok(json!(status))
        }
        "runtime.groups" => {
            let request: RuntimeParams = params(envelope.params)?;
            let handle = handle(request.runtime)?;
            let rt = tokio_runtime()?;
            let groups = rt.block_on(handle.groups())?;
            Ok(groups)
        }
        "runtime.select_group" => {
            let request: SelectGroupParams = params(envelope.params)?;
            let handle = handle(request.runtime)?;
            let rt = tokio_runtime()?;
            let receipt = rt.block_on(handle.select_group(&request.group, &request.member))?;
            Ok(json!(receipt))
        }
        "runtime.status" => {
            let request: RuntimeParams = params(envelope.params)?;
            let handle = handle(request.runtime)?;
            handle.ensure_available()?;
            Ok(json!(handle.engine.status()))
        }
        "runtime.destroy" => {
            let request: RuntimeParams = params(envelope.params)?;
            let rt = tokio_runtime()?;
            let handle = {
                let mut registry = registry();
                let handle = registry.runtimes.remove(&request.runtime).ok_or_else(|| {
                    ApiError::new(
                        "RUNTIME_NOT_FOUND",
                        format!("no runtime with id {}", request.runtime),
                    )
                })?;
                handle.retire();
                handle
            };
            // Retirement rejects later starts and lets an already-running
            // lifecycle call finish before stop. If entering the host runtime
            // unwinds (for example from a nested Tokio context), restore the
            // handle before the outer C ABI fence turns that panic into
            // INTERNAL_ERROR; the caller can inspect or retry.
            match catch_unwind(AssertUnwindSafe(|| rt.block_on(handle.stop_for_destroy()))) {
                Ok(status) => Ok(json!({
                    "runtime": request.runtime,
                    "destroyed": true,
                    "final_status": status
                })),
                Err(payload) => {
                    let mut registry = registry();
                    match registry.runtimes.entry(request.runtime) {
                        Entry::Vacant(entry) => {
                            handle.restore();
                            entry.insert(handle);
                        }
                        Entry::Occupied(_) => {}
                    }
                    drop(registry);
                    resume_unwind(payload);
                }
            }
        }
        _ => Err(ApiError::new(
            "UNKNOWN_METHOD",
            "method is not a recognized Yone operation",
        )),
    }
}

/// Invoke one JSON request and return an owned JSON response.
///
/// The returned pointer is non-NULL and must be released exactly once with
/// [`yone_string_free`] in the same linked library instance.
///
/// # Safety
///
/// - `request` may be NULL; a NULL request is not dereferenced and returns
///   `INVALID_REQUEST`.
/// - A non-NULL `request` must be readable through its first NUL byte and
///   remain alive, valid, and unmodified for the entire call. The bytes before
///   the terminator, including the terminator itself, must stay readable until
///   this function returns. A missing terminator, dangling pointer, or concurrent
///   mutation/free is undefined behavior; the C ABI cannot diagnose it.
/// - The 2 MiB limit is checked only after the complete C string has been read
///   and validated as UTF-8. It does not bound the terminator scan or make an
///   oversized, unterminated, or invalid buffer safe. Hosts should preflight the
///   encoded UTF-8 byte length before copying or constructing the C string.
/// - The caller must not unwind or throw across this C ABI boundary. Ordinary
///   Rust panics inside the request fence are caught and reported as
///   `INTERNAL_ERROR`; non-unwinding aborts and foreign unwinds are outside that
///   fence. The ABI/build must match a supported yone-ffi C ABI v1 library, and
///   the caller must not tear down its Rust runtime while reply ownership is
///   outstanding.
#[no_mangle]
pub unsafe extern "C" fn yone_invoke_json(request: *const c_char) -> *mut c_char {
    let response = catch_unwind(AssertUnwindSafe(|| {
        if request.is_null() {
            return ApiError::new("INVALID_REQUEST", "request pointer is null").response();
        }
        let input = match unsafe { CStr::from_ptr(request) }.to_str() {
            Ok(text) => text,
            Err(_) => {
                return ApiError::new("INVALID_REQUEST", "request is not valid UTF-8").response()
            }
        };
        match dispatch(input) {
            Ok(data) => json!({ "ok": true, "data": data }).to_string(),
            Err(error) => error.response(),
        }
    }))
    .unwrap_or_else(|_| {
        ApiError::new(
            "INTERNAL_ERROR",
            "a Rust panic was contained at the FFI boundary",
        )
        .response()
    });
    CString::new(response).unwrap_or_else(|_| CString::new("{\"ok\":false,\"error\":{\"code\":\"INTERNAL_ERROR\",\"message\":\"response encoding failed\"}}").expect("static response is valid")).into_raw()
}

/// Release a response allocated by [`yone_invoke_json`].
///
/// # Safety
///
/// - `pointer` may be NULL; NULL is a no-op and is not dereferenced.
/// - A non-NULL `pointer` must be the original pointer returned by
///   `yone_invoke_json` from the same loaded yone-ffi library, build, and Rust
///   runtime that allocated it. It must not have been freed or passed to this
///   function before; ownership returns to the library on this call.
/// - Do not pass a copied, offset, interior, stack-allocated, static, or foreign
///   pointer. After this call the pointer is dangling and every alias into the
///   allocation is invalid; freeing twice or reading after free is undefined
///   behavior.
/// - The caller must not unwind across this C ABI boundary, and must not unload
///   the library or tear down the allocating Rust runtime while replies are
///   still owned by the host. The build/runtime must match the allocator that
///   produced the reply.
#[no_mangle]
pub unsafe extern "C" fn yone_string_free(pointer: *mut c_char) {
    if !pointer.is_null() {
        unsafe {
            drop(CString::from_raw(pointer));
        }
    }
}

/// ABI revision understood by this library. See yone-ffi/include/yone.h.
#[no_mangle]
pub extern "C" fn yone_abi_version() -> u32 {
    yone_core::ABI_VERSION
}

#[cfg(test)]
mod tests {
    use super::*;
    fn call(request: Value) -> Value {
        match dispatch(&request.to_string()) {
            Ok(data) => json!({ "ok": true, "data": data }),
            Err(error) => serde_json::from_str(&error.response()).expect("valid error JSON"),
        }
    }
    #[test]
    fn error_envelope_and_info() {
        assert_eq!(
            call(json!({"method": "core.info"}))
                .pointer("/data/name")
                .and_then(Value::as_str),
            Some("yone")
        );
        assert_eq!(
            call(json!({"method": "nope"}))
                .pointer("/error/code")
                .and_then(Value::as_str),
            Some("UNKNOWN_METHOD")
        );
        assert_eq!(
            call(json!("bad"))
                .pointer("/error/code")
                .and_then(Value::as_str),
            Some("INVALID_REQUEST")
        );
    }
    #[test]
    fn c_abi_returns_owned_json_and_handles_lifecycle() {
        let request = CString::new(r#"{"method":"core.info"}"#).unwrap();
        let raw = unsafe { yone_invoke_json(request.as_ptr()) };
        assert!(!raw.is_null());
        let text = unsafe { CStr::from_ptr(raw) }.to_str().unwrap().to_owned();
        unsafe { yone_string_free(raw) };
        let reply: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(
            reply.pointer("/data/name").and_then(Value::as_str),
            Some("yone")
        );
        assert_eq!(yone_abi_version(), 1);
        // Null and freed-NULL paths must stay inside the ABI error contract.
        let raw = unsafe { yone_invoke_json(std::ptr::null()) };
        assert!(!raw.is_null());
        let text = unsafe { CStr::from_ptr(raw) }.to_str().unwrap().to_owned();
        unsafe { yone_string_free(raw) };
        assert_eq!(
            serde_json::from_str::<Value>(&text)
                .unwrap()
                .pointer("/error/code")
                .and_then(Value::as_str),
            Some("INVALID_REQUEST")
        );
        unsafe { yone_string_free(std::ptr::null_mut()) };
    }
    #[test]
    fn core_info_is_the_frozen_abi_v1_baseline_and_capabilities_is_additive() {
        // Byte-for-byte copy of the ABI v1 baseline projection. Candidate named
        // execution must never be advertised through `core.info`.
        let baseline = "{\"data\":{\"abi_version\":1,\"built_in_outbounds\":[\"DIRECT\",\"REJECT\"],\"capabilities\":{\"config_formats\":[\"yaml\"],\"dns_resolution_by_core\":false,\"inbounds\":[\"mixed\"],\"named_outbound_execution\":false,\"rule_matchers\":[\"DOMAIN\",\"DOMAIN-SUFFIX\",\"DOMAIN-KEYWORD\",\"IP-CIDR\",\"IP-CIDR6\",\"MATCH\"],\"transports\":[\"http_connect\",\"http_forward_get_head\",\"socks5_connect\"],\"udp\":false},\"name\":\"yone\",\"version\":\"0.1.0\"},\"ok\":true}";
        for request in [
            r#"{"method":"core.info"}"#.to_owned(),
            r#"{"method":"core.info","params":null}"#.to_owned(),
        ] {
            let data = dispatch(&request).expect("core.info succeeds");
            assert_eq!(json!({"ok": true, "data": data}).to_string(), baseline);
        }
        for params in [
            r#"{}"#,
            r#"{"verbose":true}"#,
            r#"[]"#,
            "1",
            "true",
            r#""x""#,
        ] {
            let reply = call(
                json!({"method": "core.info", "params": serde_json::from_str::<Value>(params).unwrap()}),
            );
            assert_eq!(
                reply.pointer("/error/code").and_then(Value::as_str),
                Some("INVALID_PARAMS")
            );
            assert_eq!(
                reply.pointer("/error/message").and_then(Value::as_str),
                Some("core.info takes no params")
            );
        }

        let capabilities = dispatch(r#"{"method":"core.capabilities"}"#).expect("omitted params");
        let null =
            dispatch(r#"{"method":"core.capabilities","params":null}"#).expect("null params");
        assert_eq!(capabilities, null);
        let data = &capabilities;
        assert_eq!(
            data.as_object()
                .unwrap()
                .keys()
                .map(String::as_str)
                .collect::<Vec<_>>(),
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
        assert_eq!(data["abi_version"], 1);
        assert_eq!(data["name"], "yone");
        assert_eq!(data["version"], yone_core::VERSION);
        assert_eq!(data["named_outbound_execution"], true);
        assert_eq!(data["profile"], "named-tcp-v1");
        assert_eq!(data["outbound_protocols"], json!(["http", "socks5"]));
        assert_eq!(
            data["stats"],
            json!({
                "extended_fields": ["proxied", "named_failed", "handshake_bytes_up", "handshake_bytes_down"],
                "zero_values_omitted": true
            })
        );
        assert_eq!(
            data["activation"],
            json!({
                "config_key": "s5-outbound",
                "value": "named-tcp-v1",
                "requires_explicit_opt_in": true,
                "default_enabled": false
            })
        );
        assert_eq!(data["candidate"], true);
        assert_eq!(data["accepted"], false);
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
                        "lazy": false,
                        "tolerance": 0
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
                    "restrictions": [
                        "normal enhanced-mode only",
                        "numeric nameserver endpoints only",
                        "exact ASCII nameserver-policy hosts only",
                        "no fallback, bootstrap or respect-rules routing"
                    ]
                },
                "dns_enabled": true,
                "group_selection_methods": ["runtime.groups", "runtime.select_group"],
                "inbounds": ["mixed"],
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
        // The additive response must not contain any credential-looking fields;
        // the profile is strictly opt-in and the legacy projection stays frozen.
        let full = json!({"ok": true, "data": data}).to_string();
        assert!(!full.contains("password"));
        assert!(!full.contains("username"));
        let raw_invoke = |request: &str| -> String {
            let encoded = CString::new(request).unwrap();
            let raw = unsafe { yone_invoke_json(encoded.as_ptr()) };
            assert!(!raw.is_null());
            let reply = unsafe { CStr::from_ptr(raw) }.to_str().unwrap().to_owned();
            unsafe { yone_string_free(raw) };
            reply
        };
        // Raw ABI: both accepted forms are byte-identical to the additive projection.
        assert_eq!(raw_invoke(r#"{"method":"core.capabilities"}"#), full);
        assert_eq!(
            raw_invoke(r#"{"method":"core.capabilities","params":null}"#),
            full
        );
        for params in [
            r#"{}"#,
            r#"{"profile":"named-tcp-v1"}"#,
            r#"[]"#,
            "1",
            "true",
            r#""x""#,
        ] {
            let reply = call(
                json!({"method": "core.capabilities", "params": serde_json::from_str::<Value>(params).unwrap()}),
            );
            assert_eq!(
                reply,
                json!({"ok": false, "error": {"code": "INVALID_PARAMS", "message": "core.capabilities takes no params"}})
            );
        }
    }
    #[test]
    fn c_abi_creates_explains_starts_stops_and_destroys_runtime() {
        let call = |request: Value| -> Value {
            let encoded = CString::new(request.to_string()).unwrap();
            let raw = unsafe { yone_invoke_json(encoded.as_ptr()) };
            assert!(!raw.is_null());
            let reply = unsafe { CStr::from_ptr(raw) }.to_str().unwrap().to_owned();
            unsafe { yone_string_free(raw) };
            serde_json::from_str(&reply).unwrap()
        };
        let created = call(
            json!({"method":"runtime.create","params":{"config":"mixed-port: 0\nrules:\n  - DOMAIN-SUFFIX,blocked.invalid,REJECT\n  - MATCH,DIRECT\n"}}),
        );
        let id = created
            .pointer("/data/runtime")
            .and_then(Value::as_u64)
            .expect("runtime id");
        assert_eq!(
            created
                .pointer("/data/summary/rule_count")
                .and_then(Value::as_u64),
            Some(2)
        );
        let decision = call(
            json!({"method":"runtime.explain","params":{"runtime":id,"host":"a.blocked.invalid","port":443}}),
        );
        assert_eq!(
            decision.pointer("/data/action").and_then(Value::as_str),
            Some("REJECT")
        );
        let started = call(json!({"method":"runtime.start","params":{"runtime":id}}));
        assert_eq!(
            started.pointer("/data/state").and_then(Value::as_str),
            Some("running")
        );
        let addr = started
            .pointer("/data/mixed_address")
            .and_then(Value::as_str)
            .expect("loopback address");
        assert!(addr.starts_with("127.0.0.1:"));
        assert_eq!(
            call(json!({"method":"runtime.start","params":{"runtime":id}}))
                .pointer("/data/mixed_address")
                .and_then(Value::as_str),
            Some(addr)
        );
        assert_eq!(
            call(json!({"method":"runtime.stop","params":{"runtime":id}}))
                .pointer("/data/state")
                .and_then(Value::as_str),
            Some("stopped")
        );
        let destroyed = call(json!({"method":"runtime.destroy","params":{"runtime":id}}));
        assert_eq!(
            destroyed
                .pointer("/data/destroyed")
                .and_then(Value::as_bool),
            Some(true)
        );
        assert_eq!(
            call(json!({"method":"runtime.status","params":{"runtime":id}}))
                .pointer("/error/code")
                .and_then(Value::as_str),
            Some("RUNTIME_NOT_FOUND")
        );
    }

    #[test]
    fn c_abi_reload_is_running_only_atomic_and_sanitized() {
        let created = call(
            json!({"method":"runtime.create","params":{"config":"mixed-port: 0\nrules:\n  - DOMAIN-SUFFIX,old.invalid,REJECT\n  - MATCH,DIRECT\n"}}),
        );
        let id = created
            .pointer("/data/runtime")
            .and_then(Value::as_u64)
            .expect("runtime id");
        let stopped = call(
            json!({"method":"runtime.reload","params":{"runtime":id,"config":"mixed-port: 0\nrules:\n  - MATCH,DIRECT\n"}}),
        );
        assert_eq!(
            stopped.pointer("/error/code").and_then(Value::as_str),
            Some("RELOAD_NOT_RUNNING")
        );
        let started = call(json!({"method":"runtime.start","params":{"runtime":id}}));
        assert_eq!(
            started.pointer("/data/state").and_then(Value::as_str),
            Some("running")
        );
        let secret_marker = "sensitive-marker-must-not-echo";
        let invalid = call(
            json!({"method":"runtime.reload","params":{"runtime":id,"config":format!("mixed-port: 0\nrules:\n  - DOMAIN-REGEX,{secret_marker},DIRECT\n  - MATCH,DIRECT\n")}}),
        );
        assert_eq!(
            invalid.pointer("/error/code").and_then(Value::as_str),
            Some("RELOAD_INVALID_CONFIG")
        );
        assert!(!invalid.to_string().contains(secret_marker));
        let still_old = call(
            json!({"method":"runtime.explain","params":{"runtime":id,"host":"x.old.invalid","port":443}}),
        );
        assert_eq!(
            still_old.pointer("/data/action").and_then(Value::as_str),
            Some("REJECT")
        );
        let reloaded = call(
            json!({"method":"runtime.reload","params":{"runtime":id,"config":"mixed-port: 0\nrules:\n  - DOMAIN-SUFFIX,new.invalid,REJECT\n  - MATCH,DIRECT\n"}}),
        );
        assert_eq!(
            reloaded,
            json!({"ok":true,"data":{"previous_generation":1,"generation":2}})
        );
        let now_allowed = call(
            json!({"method":"runtime.explain","params":{"runtime":id,"host":"x.old.invalid","port":443}}),
        );
        assert_eq!(
            now_allowed.pointer("/data/action").and_then(Value::as_str),
            Some("DIRECT")
        );
        let now_blocked = call(
            json!({"method":"runtime.explain","params":{"runtime":id,"host":"x.new.invalid","port":443}}),
        );
        assert_eq!(
            now_blocked.pointer("/data/action").and_then(Value::as_str),
            Some("REJECT")
        );
        let destroyed = call(json!({"method":"runtime.destroy","params":{"runtime":id}}));
        assert_eq!(
            destroyed
                .pointer("/data/destroyed")
                .and_then(Value::as_bool),
            Some(true)
        );
    }

    #[test]
    fn config_error_retains_rule_index() {
        let reply = call(
            json!({"method": "runtime.create", "params": {"config": "mixed-port: 0\nrules:\n  - GEOIP,CN,DIRECT\n"}}),
        );
        assert_eq!(
            reply.pointer("/error/code").and_then(Value::as_str),
            Some("UNSUPPORTED_RULE")
        );
        assert_eq!(
            reply.pointer("/error/rule_index").and_then(Value::as_u64),
            Some(1)
        );
    }
    #[test]
    fn offline_preview_and_import_are_additive_redacted_and_bounded() {
        let config = "mixed-port: 0\nrules:\n  - MATCH,DIRECT\n";
        let preview = call(json!({
            "method": "core.preview_config",
            "params": {"config": config}
        }));
        assert_eq!(preview["ok"], true);
        assert_eq!(preview["data"]["candidate"]["status"], "valid");
        assert_eq!(preview["data"]["schema"], "yone.import-preview.draft-v1");
        assert_eq!(preview["data"]["offline_only"], true);

        let oversized = call(json!({
            "method": "core.preview_config",
            "params": {"config": "x".repeat(yone_core::MAX_CONFIG_BYTES + 1)}
        }));
        assert_eq!(oversized["error"]["code"], "CONFIG_TOO_LARGE");

        let imported = call(json!({
            "method": "core.import_preview",
            "params": {
                "input": "ss://YWVzLTEyOC1nY206c3VwZXItc2VjcmV0@proxy.example:8388#Node"
            }
        }));
        assert_eq!(imported["ok"], true);
        assert_eq!(imported["data"]["nodes"][0]["name"], "Node");
        assert_eq!(imported["data"]["nodes"][0]["protocol"], "ss");
        let rendered = imported.to_string();
        assert!(!rendered.contains("super-secret"));
        assert!(!rendered.contains("YWVz"));

        let rejected = call(json!({
            "method": "core.import_preview",
            "params": {"input": "not-a-subscription", "collect": true}
        }));
        let rendered = rejected.to_string();
        assert!(!rendered.contains("not-a-subscription"));
        if rejected["ok"] == true {
            let code = rejected["data"]["rejected"][0]["code"]
                .as_str()
                .unwrap_or_default()
                .to_owned();
            assert!(!code.is_empty());
        } else {
            assert!(rejected["error"]["code"].as_str().is_some());
        }
    }

    #[test]
    fn retired_handle_rejects_queued_start_and_restore_makes_it_usable() {
        use std::future::Future;
        use std::task::Poll;

        let config = yone_core::parse_config("mixed-port: 0\nrules:\n  - MATCH,DIRECT\n")
            .expect("test config");
        let handle = RuntimeHandle::new(u64::MAX, Arc::new(RuntimeEngine::from_config(config)));
        let rt = tokio_runtime().expect("host runtime");
        rt.block_on(async {
            let gate = handle.lifecycle.lock().await;
            handle.retire();
            let mut queued = Box::pin(handle.start());
            let pending = std::future::poll_fn(|cx| {
                Poll::Ready(matches!(queued.as_mut().poll(cx), Poll::Pending))
            })
            .await;
            assert!(pending, "start must wait behind the held lifecycle gate");
            assert_eq!(
                serde_json::to_value(handle.engine.status()).unwrap()["state"],
                "stopped"
            );
            drop(gate);
            let error = queued
                .await
                .expect_err("a queued start must recheck retirement after acquiring the gate");
            assert_eq!(error.code, "RUNTIME_NOT_FOUND");
            assert_eq!(
                serde_json::to_value(handle.engine.status()).unwrap()["state"],
                "stopped",
                "the rejected start must not start the engine"
            );
            handle.restore();
            let started = handle.start().await.expect("restored handle starts");
            assert_eq!(serde_json::to_value(&started).unwrap()["state"], "running");
            let stopped = handle.stop_for_destroy().await;
            let stopped = serde_json::to_value(&stopped).unwrap();
            assert_eq!(stopped["state"], "stopped");
            assert!(stopped["mixed_address"].is_null());
        });
    }

    #[test]
    fn retired_handle_rejects_queued_group_calls_and_restore_makes_them_usable() {
        use std::future::Future;
        use std::task::Poll;

        let full_config = yone_core::parse_config(
            "yone-profile: full-v2\nmode: rule\nmixed-port: 0\nbind-address: 127.0.0.1\nproxies:\n  - {name: node-a, type: http, server: 127.0.0.1, port: 8080}\nproxy-groups:\n  - {name: Manual, type: select, proxies: [node-a]}\nrules:\n  - MATCH,DIRECT\n",
        )
        .expect("full-v2 config");
        let full = RuntimeHandle::new(1, Arc::new(RuntimeEngine::from_config(full_config)));
        let legacy_config = yone_core::parse_config("mixed-port: 0\nrules:\n  - MATCH,DIRECT\n")
            .expect("legacy config");
        let legacy = RuntimeHandle::new(2, Arc::new(RuntimeEngine::from_config(legacy_config)));
        let rt = tokio_runtime().expect("host runtime");
        rt.block_on(async {
            for handle in [&full, &legacy] {
                let gate = handle.lifecycle.lock().await;
                handle.retire();
                let mut queued_groups = Box::pin(handle.groups());
                let mut queued_select = Box::pin(handle.select_group("Manual", "node-a"));
                let pending = std::future::poll_fn(|cx| {
                    Poll::Ready(
                        matches!(queued_groups.as_mut().poll(cx), Poll::Pending)
                            && matches!(queued_select.as_mut().poll(cx), Poll::Pending),
                    )
                })
                .await;
                assert!(
                    pending,
                    "group calls must wait behind the held lifecycle gate"
                );
                drop(gate);
                let groups_error = queued_groups.await.expect_err("queued groups must reject");
                assert_eq!(groups_error.code, "RUNTIME_NOT_FOUND");
                let select_error = queued_select.await.expect_err("queued select must reject");
                assert_eq!(select_error.code, "RUNTIME_NOT_FOUND");
                assert_eq!(
                    serde_json::to_value(handle.engine.status()).unwrap()["state"],
                    "stopped",
                    "a rejected selection must not start or mutate the engine"
                );
                handle.restore();
            }

            let selection = full
                .select_group("Manual", "node-a")
                .await
                .expect("restored full handle selects a declared member");
            assert_eq!(selection.group, "Manual");
            assert_eq!(selection.previous, None);
            assert_eq!(selection.selected, "node-a");
            assert_eq!(selection.generation, 1);
            assert_eq!(
                full.groups().await.expect("restored full handle groups"),
                json!({"selections": {"Manual": "node-a"}, "generation": 1})
            );

            let groups_error = legacy.groups().await.expect_err("legacy groups rejected");
            assert_eq!(groups_error.code, "UNSUPPORTED_PROFILE_FEATURE");
            assert_eq!(
                groups_error.message,
                "runtime.groups requires yone-profile: full-v2"
            );
            let select_error = legacy
                .select_group("Manual", "node-a")
                .await
                .expect_err("legacy selection rejected");
            assert_eq!(select_error.code, "UNSUPPORTED_PROFILE_FEATURE");
            assert_eq!(
                select_error.message,
                "manual group selection requires yone-profile: full-v2"
            );
        });
    }
}
