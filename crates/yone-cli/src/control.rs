//! Loopback-only local control HTTP API.
//!
//! Scope: status, read-only route explanation, atomic configuration reload,
//! atomic manual select-group operations and explicit on-demand automatic-group
//! health probes for the full-v2 runtime.
//! It also exposes explicit aggregate and selective DNS-cache maintenance for
//! that runtime; these actions never add a cache, DNS lookup or routing step.
//! Every request requires a bearer token, bodies are bounded, only one HTTP
//! request is served per connection, and responses never include config text,
//! credentials or parser diagnostics.

use std::fmt;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use serde::Deserialize;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::task::{JoinHandle, JoinSet};
use yone_runtime::{RuntimeEngine, RuntimeError};

const MAX_HEAD_BYTES: usize = 16 * 1024;
const MAX_HEADERS: usize = 64;
const MAX_CONNECTIONS: usize = 32;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
/// Manual group selection and on-demand probe requests accept only tiny
/// fixed-shape JSON objects.
const MAX_ACTION_BODY_BYTES: usize = 4 * 1024;
/// Group, member and proxy names are bounded UTF-8 identifiers.
const MAX_CONTROL_IDENTIFIER_BYTES: usize = 64;
/// Bounded best-effort drain so an early 413 can be read cleanly by clients
/// that already sent an oversized body, without waiting on huge claims.
const OVERSIZED_DRAIN_LIMIT: usize = 1024 * 1024;
const OVERSIZED_DRAIN_TIMEOUT: Duration = Duration::from_millis(100);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ControlStartError {
    NonLoopbackBind,
    EmptyToken,
    BindFailed,
}

impl fmt::Display for ControlStartError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NonLoopbackBind => "control plane must bind a loopback address",
            Self::EmptyToken => "control plane requires a non-empty bearer token",
            Self::BindFailed => "control plane listener could not bind",
        })
    }
}

impl std::error::Error for ControlStartError {}

#[derive(Debug)]
struct Request {
    method: String,
    target: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Request {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    }
}

#[derive(Debug)]
struct HttpError {
    status: u16,
    code: &'static str,
    message: &'static str,
    allow: Option<&'static str>,
}

impl HttpError {
    fn new(status: u16, code: &'static str, message: &'static str) -> Self {
        Self {
            status,
            code,
            message,
            allow: None,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReloadJson {
    config: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SelectJson {
    group: String,
    member: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProbeGroupJson {
    group: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InvalidateDnsHostJson {
    host: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InvalidateDnsSubtreeJson {
    apex: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InvalidateDnsHostTypeJson {
    host: String,
    record_type: String,
}

/// Owns one running loopback control listener. Dropping it requests shutdown.
pub struct ControlServer {
    addr: SocketAddr,
    shutdown: watch::Sender<bool>,
    join: Option<JoinHandle<()>>,
}

impl ControlServer {
    /// Bind a loopback HTTP listener and spawn its bounded serving loop.
    pub async fn start(
        engine: RuntimeEngine,
        bind: SocketAddr,
        token: String,
    ) -> Result<Self, ControlStartError> {
        if !bind.ip().is_loopback() {
            return Err(ControlStartError::NonLoopbackBind);
        }
        if token.is_empty() {
            return Err(ControlStartError::EmptyToken);
        }
        let listener = TcpListener::bind(bind)
            .await
            .map_err(|_| ControlStartError::BindFailed)?;
        let addr = listener
            .local_addr()
            .map_err(|_| ControlStartError::BindFailed)?;
        let (shutdown, rx) = watch::channel(false);
        let state = Arc::new(ServerState { engine, token });
        let join = tokio::spawn(serve(listener, state, rx));
        Ok(Self {
            addr,
            shutdown,
            join: Some(join),
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.addr
    }

    /// Stop accepting, cancel in-flight control connections and wait for cleanup.
    pub async fn shutdown(mut self) {
        let _ = self.shutdown.send(true);
        if let Some(join) = self.join.take() {
            let _ = join.await;
        }
    }
}

impl Drop for ControlServer {
    fn drop(&mut self) {
        let _ = self.shutdown.send(true);
    }
}

struct ServerState {
    engine: RuntimeEngine,
    token: String,
}

async fn serve(
    listener: TcpListener,
    state: Arc<ServerState>,
    mut shutdown: watch::Receiver<bool>,
) {
    let mut tasks: JoinSet<()> = JoinSet::new();
    loop {
        tokio::select! {
            biased;
            _ = shutdown.changed() => {
                if *shutdown.borrow() { break; }
            }
            completed = tasks.join_next(), if !tasks.is_empty() => {
                let _ = completed;
            }
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, _peer)) => {
                        if tasks.len() >= MAX_CONNECTIONS {
                            drop(stream);
                        } else {
                            let state = Arc::clone(&state);
                            tasks.spawn(async move {
                                handle_socket(stream, state).await;
                            });
                        }
                    }
                    Err(_) => {
                        // Transient accept errors are retried without spinning:
                        // yielding lets shutdown or completed tasks make progress.
                        tokio::task::yield_now().await;
                    }
                }
            }
        }
    }
    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
}

async fn handle_socket(mut stream: TcpStream, state: Arc<ServerState>) {
    let exchange = tokio::time::timeout(REQUEST_TIMEOUT, async {
        let request = read_request(&mut stream).await?;
        let response = route(&state, &request).await?;
        Ok::<_, HttpError>(response)
    })
    .await;
    let (status, allow, body) = match exchange {
        Ok(Ok(response)) => response,
        Ok(Err(error)) => error_response(error),
        Err(_) => error_response(HttpError::new(408, "REQUEST_TIMEOUT", "request timed out")),
    };
    let _ = write_response(&mut stream, status, allow, &body).await;
    let _ = stream.shutdown().await;
}

type HttpResponse = (u16, Option<&'static str>, String);

fn ok_response(data: Value) -> HttpResponse {
    (200, None, json!({"ok": true, "data": data}).to_string())
}

fn error_response(error: HttpError) -> HttpResponse {
    (
        error.status,
        error.allow,
        json!({"ok": false, "error": {"code": error.code, "message": error.message}}).to_string(),
    )
}

fn runtime_error_response(error: RuntimeError) -> HttpError {
    match error.code.as_str() {
        "RELOAD_INVALID_CONFIG" => HttpError::new(
            422,
            "RELOAD_INVALID_CONFIG",
            "candidate configuration rejected",
        ),
        "RELOAD_NOT_RUNNING" => HttpError::new(409, "RELOAD_NOT_RUNNING", "engine is not running"),
        "RELOAD_STOPPING" => HttpError::new(
            409,
            "RELOAD_STOPPING",
            "engine is stopping; reload was not published",
        ),
        "RELOAD_IMMUTABLE_FIELD" => HttpError::new(
            409,
            "RELOAD_IMMUTABLE_FIELD",
            "a field that cannot change while running was modified",
        ),
        "RELOAD_GENERATION_EXHAUSTED" => HttpError::new(
            409,
            "RELOAD_GENERATION_EXHAUSTED",
            "configuration generation cannot advance",
        ),
        _ => HttpError::new(500, "INTERNAL_ERROR", "runtime operation failed"),
    }
}

/// Map manual select-group failures to stable, sanitized HTTP errors. Runtime
/// diagnostics are never forwarded: only known codes get a fixed projection.
fn group_error_response(error: RuntimeError) -> HttpError {
    match error.code.as_str() {
        "GROUP_NOT_FOUND" => {
            HttpError::new(404, "GROUP_NOT_FOUND", "proxy group is not configured")
        }
        "UNKNOWN_GROUP_MEMBER" => HttpError::new(
            404,
            "UNKNOWN_GROUP_MEMBER",
            "selected member is not declared by this select group",
        ),
        "GROUP_KIND_UNSUPPORTED" => HttpError::new(
            409,
            "GROUP_KIND_UNSUPPORTED",
            "only select groups support manual runtime selection",
        ),
        "GROUP_NESTING_UNSUPPORTED" => HttpError::new(
            409,
            "GROUP_NESTING_UNSUPPORTED",
            "nested groups are not executable by this runtime; select a direct node",
        ),
        "UNSUPPORTED_OUTBOUND_TYPE" => HttpError::new(
            409,
            "UNSUPPORTED_OUTBOUND_TYPE",
            "selected node protocol is not executable by this runtime",
        ),
        "UNSUPPORTED_PROFILE_FEATURE" => HttpError::new(
            409,
            "UNSUPPORTED_PROFILE_FEATURE",
            "manual group selection requires yone-profile: full-v2",
        ),
        code if code.starts_with("UNSUPPORTED_") || code.ends_with("_UNSUPPORTED") => {
            HttpError::new(
                409,
                "UNSUPPORTED_GROUP_MEMBER",
                "selected group member is not executable by this runtime",
            )
        }
        "HTTP_TLS_OPTIONS_WITHOUT_TLS"
        | "SOCKS5_TLS_OPTIONS_WITHOUT_TLS"
        | "PROTOCOL_TRANSPORT_UNSUPPORTED"
        | "WEBSOCKET_HEADERS_UNSUPPORTED"
        | "UPSTREAM_INVALID_CONFIG"
        | "UPSTREAM_INVALID_CREDENTIAL" => HttpError::new(
            409,
            "UNSUPPORTED_GROUP_MEMBER",
            "selected group member is not executable by this runtime",
        ),
        _ => HttpError::new(
            409,
            "UNSUPPORTED_GROUP_MEMBER",
            "selected group member is not executable by this runtime",
        ),
    }
}

/// Map an on-demand probe failure to a fixed, sanitized HTTP error. Only the
/// four documented runtime codes have a projection; unknown diagnostics stay
/// behind a generic 500 response.
fn probe_error_response(error: RuntimeError) -> HttpError {
    match error.code.as_str() {
        "UNSUPPORTED_PROFILE_FEATURE" => HttpError::new(
            409,
            "UNSUPPORTED_PROFILE_FEATURE",
            "on-demand health probing requires yone-profile: full-v2",
        ),
        "GROUP_NOT_FOUND" => HttpError::new(
            404,
            "GROUP_NOT_FOUND",
            "no automatic group with this name is configured in this generation",
        ),
        "GROUP_HEALTH_UNAVAILABLE" => HttpError::new(
            409,
            "GROUP_HEALTH_UNAVAILABLE",
            "no active automatic-group probe runtime is available for this generation",
        ),
        "GROUP_HEALTH_BUSY" => HttpError::new(
            429,
            "GROUP_HEALTH_BUSY",
            "the on-demand probe queue for this group is full; retry after an in-flight round completes",
        ),
        _ => HttpError::new(500, "INTERNAL_ERROR", "runtime operation failed"),
    }
}

/// Keep selective invalidation diagnostics fixed and sanitized. The runtime
/// validates the host before checking the backend, so an invalid host is a
/// bad request even on a legacy engine; only a valid legacy request reports
/// the unsupported profile feature. Unknown runtime errors never reflect input.
fn invalidate_dns_host_error_response(error: RuntimeError) -> HttpError {
    match error.code.as_str() {
        "INVALID_DNS_HOST" => HttpError::new(
            400,
            "INVALID_DNS_HOST",
            "DNS cache invalidation requires a valid non-root ASCII lookup host without wildcard labels",
        ),
        "UNSUPPORTED_PROFILE_FEATURE" => HttpError::new(
            409,
            "UNSUPPORTED_PROFILE_FEATURE",
            "selective DNS cache invalidation requires yone-profile: full-v2",
        ),
        _ => HttpError::new(500, "INTERNAL_ERROR", "runtime operation failed"),
    }
}

/// Subtree invalidation uses the same sanitized-host and profile diagnostics,
/// while its legacy-profile message names the separate subtree operation.
fn invalidate_dns_subtree_error_response(error: RuntimeError) -> HttpError {
    match error.code.as_str() {
        "INVALID_DNS_HOST" => HttpError::new(
            400,
            "INVALID_DNS_HOST",
            "DNS cache invalidation requires a valid non-root ASCII lookup host without wildcard labels",
        ),
        "UNSUPPORTED_PROFILE_FEATURE" => HttpError::new(
            409,
            "UNSUPPORTED_PROFILE_FEATURE",
            "DNS cache subtree invalidation requires yone-profile: full-v2",
        ),
        _ => HttpError::new(500, "INTERNAL_ERROR", "runtime operation failed"),
    }
}

/// Keep type-selective invalidation diagnostics fixed and sanitized. The
/// runtime checks the exact selector before the host and before the profile,
/// so malformed selectors never become an unsupported-profile response.
fn invalidate_dns_host_type_error_response(error: RuntimeError) -> HttpError {
    match error.code.as_str() {
        "INVALID_DNS_RECORD_TYPE" => HttpError::new(
            400,
            "INVALID_DNS_RECORD_TYPE",
            "DNS cache invalidation record_type must be exactly A or AAAA",
        ),
        "INVALID_DNS_HOST" => HttpError::new(
            400,
            "INVALID_DNS_HOST",
            "DNS cache invalidation requires a valid non-root ASCII lookup host without wildcard labels",
        ),
        "UNSUPPORTED_PROFILE_FEATURE" => HttpError::new(
            409,
            "UNSUPPORTED_PROFILE_FEATURE",
            "typed DNS cache invalidation requires yone-profile: full-v2",
        ),
        _ => HttpError::new(500, "INTERNAL_ERROR", "runtime operation failed"),
    }
}

fn request_path(target: &str) -> &str {
    target.split_once('?').map_or(target, |(path, _)| path)
}

fn valid_control_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_CONTROL_IDENTIFIER_BYTES
        && !value.chars().any(char::is_control)
}

async fn route(state: &ServerState, request: &Request) -> Result<HttpResponse, HttpError> {
    authorize(request, &state.token)?;
    let (path, query) = match request.target.split_once('?') {
        Some((path, query)) => (path, Some(query)),
        None => (request.target.as_str(), None),
    };
    match path {
        "/v1/status" => {
            require_method(request, "GET")?;
            if query.is_some() || !request.body.is_empty() {
                return Err(HttpError::new(
                    400,
                    "INVALID_REQUEST",
                    "status takes no query or body",
                ));
            }
            Ok(ok_response(json!({
                "status": state.engine.status(),
                "config_generation": state.engine.config_generation(),
            })))
        }
        "/v1/reload" => {
            require_method(request, "POST")?;
            if query.is_some() {
                return Err(HttpError::new(
                    400,
                    "INVALID_REQUEST",
                    "reload takes no query",
                ));
            }
            let content_type = request.header("content-type").ok_or_else(|| {
                HttpError::new(415, "UNSUPPORTED_MEDIA_TYPE", "a content type is required")
            })?;
            let (media, _parameters) = content_type.split_once(';').unwrap_or((content_type, ""));
            let media = media.trim().to_ascii_lowercase();
            let configuration =
                match media.as_str() {
                    "application/json" => {
                        let parsed: ReloadJson =
                            serde_json::from_slice(&request.body).map_err(|_| {
                                HttpError::new(
                                    400,
                                    "INVALID_REQUEST",
                                    "reload JSON must contain only a string config field",
                                )
                            })?;
                        parsed.config
                    }
                    "application/yaml" | "text/yaml" | "application/x-yaml" => {
                        String::from_utf8(request.body.clone()).map_err(|_| {
                            HttpError::new(400, "INVALID_REQUEST", "configuration must be UTF-8")
                        })?
                    }
                    _ => return Err(HttpError::new(
                        415,
                        "UNSUPPORTED_MEDIA_TYPE",
                        "supported reload media types are application/json and application/yaml",
                    )),
                };
            if configuration.len() > yone_core::MAX_CONFIG_BYTES {
                return Err(HttpError::new(
                    413,
                    "CONFIG_TOO_LARGE",
                    "candidate configuration exceeds the byte limit",
                ));
            }
            let receipt = state
                .engine
                .reload_config(&configuration)
                .map_err(runtime_error_response)?;
            Ok(ok_response(json!(receipt)))
        }
        "/v1/explain" => {
            require_method(request, "GET")?;
            if !request.body.is_empty() {
                return Err(HttpError::new(
                    400,
                    "INVALID_REQUEST",
                    "explain takes no body",
                ));
            }
            let query = query.ok_or_else(|| {
                HttpError::new(
                    400,
                    "INVALID_REQUEST",
                    "host and port query parameters are required",
                )
            })?;
            let (host, port) = parse_explain_query(query)?;
            let decision = state
                .engine
                .explain(&host, port)
                .map_err(|_error| HttpError::new(422, "ROUTE_ERROR", "route explanation failed"))?;
            Ok(ok_response(decision))
        }
        "/v1/groups" => {
            require_method(request, "GET")?;
            if query.is_some() || !request.body.is_empty() {
                return Err(HttpError::new(
                    400,
                    "INVALID_REQUEST",
                    "groups takes no query or body",
                ));
            }
            let selections = state.engine.group_selections().ok_or_else(|| {
                HttpError::new(
                    409,
                    "UNSUPPORTED_PROFILE_FEATURE",
                    "group selections require yone-profile: full-v2",
                )
            })?;
            Ok(ok_response(json!({
                "selections": selections,
                "generation": state.engine.config_generation(),
            })))
        }
        "/v1/health" => {
            require_method(request, "GET")?;
            if query.is_some() || !request.body.is_empty() {
                return Err(HttpError::new(
                    400,
                    "INVALID_REQUEST",
                    "health takes no query or body",
                ));
            }
            let health = state.engine.health().ok_or_else(|| {
                HttpError::new(
                    409,
                    "UNSUPPORTED_PROFILE_FEATURE",
                    "health observations require yone-profile: full-v2",
                )
            })?;
            Ok(ok_response(json!(health)))
        }
        "/v1/dns-cache" => {
            require_method(request, "GET")?;
            if query.is_some() || !request.body.is_empty() {
                return Err(HttpError::new(
                    400,
                    "INVALID_REQUEST",
                    "dns-cache takes no query or body",
                ));
            }
            if !state.engine.is_full() {
                return Err(HttpError::new(
                    409,
                    "UNSUPPORTED_PROFILE_FEATURE",
                    "DNS cache observations require yone-profile: full-v2",
                ));
            }
            Ok(ok_response(json!(state.engine.dns_cache_stats())))
        }
        "/v1/dns-cache/clear" => {
            require_method(request, "POST")?;
            if query.is_some() || !request.body.is_empty() {
                return Err(HttpError::new(
                    400,
                    "INVALID_REQUEST",
                    "dns-cache clear takes no query or body",
                ));
            }
            if !state.engine.is_full() {
                return Err(HttpError::new(
                    409,
                    "UNSUPPORTED_PROFILE_FEATURE",
                    "DNS cache invalidation requires yone-profile: full-v2",
                ));
            }
            Ok(ok_response(
                json!({ "cleared": state.engine.clear_dns_cache() }),
            ))
        }
        "/v1/dns-cache/purge-expired" => {
            require_method(request, "POST")?;
            if query.is_some() || !request.body.is_empty() {
                return Err(HttpError::new(
                    400,
                    "INVALID_REQUEST",
                    "dns-cache purge-expired takes no query or body",
                ));
            }
            if !state.engine.is_full() {
                return Err(HttpError::new(
                    409,
                    "UNSUPPORTED_PROFILE_FEATURE",
                    "DNS cache expiration purge requires yone-profile: full-v2",
                ));
            }
            Ok(ok_response(json!({
                "removed": state.engine.purge_expired_dns_cache()
            })))
        }
        "/v1/dns-cache/invalidate" => {
            require_method(request, "POST")?;
            if query.is_some() {
                return Err(HttpError::new(
                    400,
                    "INVALID_REQUEST",
                    "dns-cache invalidate takes no query",
                ));
            }
            let content_type = request.header("content-type").ok_or_else(|| {
                HttpError::new(415, "UNSUPPORTED_MEDIA_TYPE", "a content type is required")
            })?;
            let (media, _parameters) = content_type.split_once(';').unwrap_or((content_type, ""));
            if !media.trim().eq_ignore_ascii_case("application/json") {
                return Err(HttpError::new(
                    415,
                    "UNSUPPORTED_MEDIA_TYPE",
                    "dns-cache invalidate requires application/json",
                ));
            }
            if request.body.len() > MAX_ACTION_BODY_BYTES {
                return Err(HttpError::new(
                    413,
                    "PAYLOAD_TOO_LARGE",
                    "request body exceeds the byte limit",
                ));
            }
            let bad_shape = || {
                HttpError::new(
                    400,
                    "INVALID_REQUEST",
                    "dns-cache invalidate JSON must contain only a string host field",
                )
            };
            // As with probes, derived serde structs would also accept a
            // positional array. Require a named JSON object before decoding;
            // serde still rejects unknown, duplicate and trailing members.
            if request
                .body
                .iter()
                .copied()
                .find(|byte| !byte.is_ascii_whitespace())
                != Some(b'{')
            {
                return Err(bad_shape());
            }
            let target: InvalidateDnsHostJson =
                serde_json::from_slice(&request.body).map_err(|_| bad_shape())?;
            let invalidated = state
                .engine
                .invalidate_dns_host(&target.host)
                .map_err(invalidate_dns_host_error_response)?;
            Ok(ok_response(json!({ "invalidated": invalidated })))
        }
        "/v1/dns-cache/invalidate-type" => {
            require_method(request, "POST")?;
            if query.is_some() {
                return Err(HttpError::new(
                    400,
                    "INVALID_REQUEST",
                    "dns-cache invalidate-type takes no query",
                ));
            }
            let content_type = request.header("content-type").ok_or_else(|| {
                HttpError::new(415, "UNSUPPORTED_MEDIA_TYPE", "a content type is required")
            })?;
            let (media, _parameters) = content_type.split_once(';').unwrap_or((content_type, ""));
            if !media.trim().eq_ignore_ascii_case("application/json") {
                return Err(HttpError::new(
                    415,
                    "UNSUPPORTED_MEDIA_TYPE",
                    "dns-cache invalidate-type requires application/json",
                ));
            }
            if request.body.len() > MAX_ACTION_BODY_BYTES {
                return Err(HttpError::new(
                    413,
                    "PAYLOAD_TOO_LARGE",
                    "request body exceeds the byte limit",
                ));
            }
            let bad_shape = || {
                HttpError::new(
                    400,
                    "INVALID_REQUEST",
                    "dns-cache invalidate-type JSON must contain only string host and record_type fields",
                )
            };
            // Require a named JSON object explicitly so serde cannot decode a
            // positional array into the two string fields.
            if request
                .body
                .iter()
                .copied()
                .find(|byte| !byte.is_ascii_whitespace())
                != Some(b'{')
            {
                return Err(bad_shape());
            }
            let target: InvalidateDnsHostTypeJson =
                serde_json::from_slice(&request.body).map_err(|_| bad_shape())?;
            let invalidated = state
                .engine
                .invalidate_dns_host_type(&target.host, &target.record_type)
                .map_err(invalidate_dns_host_type_error_response)?;
            Ok(ok_response(json!({ "invalidated": invalidated })))
        }
        "/v1/dns-cache/invalidate-subtree" => {
            require_method(request, "POST")?;
            if query.is_some() {
                return Err(HttpError::new(
                    400,
                    "INVALID_REQUEST",
                    "dns-cache invalidate-subtree takes no query",
                ));
            }
            let content_type = request.header("content-type").ok_or_else(|| {
                HttpError::new(415, "UNSUPPORTED_MEDIA_TYPE", "a content type is required")
            })?;
            let (media, _parameters) = content_type.split_once(';').unwrap_or((content_type, ""));
            if !media.trim().eq_ignore_ascii_case("application/json") {
                return Err(HttpError::new(
                    415,
                    "UNSUPPORTED_MEDIA_TYPE",
                    "dns-cache invalidate-subtree requires application/json",
                ));
            }
            if request.body.len() > MAX_ACTION_BODY_BYTES {
                return Err(HttpError::new(
                    413,
                    "PAYLOAD_TOO_LARGE",
                    "request body exceeds the byte limit",
                ));
            }
            let bad_shape = || {
                HttpError::new(
                    400,
                    "INVALID_REQUEST",
                    "dns-cache invalidate-subtree JSON must contain only a string apex field",
                )
            };
            // Like the host action, require a named JSON object so serde's
            // positional-array decoding cannot accept an array as this schema.
            if request
                .body
                .iter()
                .copied()
                .find(|byte| !byte.is_ascii_whitespace())
                != Some(b'{')
            {
                return Err(bad_shape());
            }
            let target: InvalidateDnsSubtreeJson =
                serde_json::from_slice(&request.body).map_err(|_| bad_shape())?;
            let invalidated = state
                .engine
                .invalidate_dns_subtree(&target.apex)
                .map_err(invalidate_dns_subtree_error_response)?;
            Ok(ok_response(json!({ "invalidated": invalidated })))
        }
        "/v1/groups/probe" => {
            require_method(request, "POST")?;
            if query.is_some() {
                return Err(HttpError::new(
                    400,
                    "INVALID_REQUEST",
                    "probe takes no query",
                ));
            }
            let content_type = request.header("content-type").ok_or_else(|| {
                HttpError::new(415, "UNSUPPORTED_MEDIA_TYPE", "a content type is required")
            })?;
            let (media, _parameters) = content_type.split_once(';').unwrap_or((content_type, ""));
            if !media.trim().eq_ignore_ascii_case("application/json") {
                return Err(HttpError::new(
                    415,
                    "UNSUPPORTED_MEDIA_TYPE",
                    "probe requires application/json",
                ));
            }
            if request.body.len() > MAX_ACTION_BODY_BYTES {
                return Err(HttpError::new(
                    413,
                    "PAYLOAD_TOO_LARGE",
                    "request body exceeds the byte limit",
                ));
            }
            let bad_shape = || {
                HttpError::new(
                    400,
                    "INVALID_REQUEST",
                    "probe JSON must contain only a string group field",
                )
            };
            // Derived serde structs also accept positional JSON arrays. Require
            // an object before typed decoding so only the named-field shape is
            // accepted; typed decoding still rejects duplicate or unknown keys.
            if request
                .body
                .iter()
                .copied()
                .find(|byte| !byte.is_ascii_whitespace())
                != Some(b'{')
            {
                return Err(bad_shape());
            }
            let target: ProbeGroupJson =
                serde_json::from_slice(&request.body).map_err(|_| bad_shape())?;
            if !valid_control_identifier(&target.group) {
                return Err(HttpError::new(
                    400,
                    "INVALID_REQUEST",
                    "group must be 1 to 64 UTF-8 bytes without control characters",
                ));
            }
            let snapshot = state
                .engine
                .probe_group_now(&target.group)
                .await
                .map_err(probe_error_response)?;
            Ok(ok_response(json!(snapshot)))
        }
        "/v1/select" => {
            require_method(request, "POST")?;
            if query.is_some() {
                return Err(HttpError::new(
                    400,
                    "INVALID_REQUEST",
                    "select takes no query",
                ));
            }
            let content_type = request.header("content-type").ok_or_else(|| {
                HttpError::new(415, "UNSUPPORTED_MEDIA_TYPE", "a content type is required")
            })?;
            let (media, _parameters) = content_type.split_once(';').unwrap_or((content_type, ""));
            if !media.trim().eq_ignore_ascii_case("application/json") {
                return Err(HttpError::new(
                    415,
                    "UNSUPPORTED_MEDIA_TYPE",
                    "select requires application/json",
                ));
            }
            if request.body.len() > MAX_ACTION_BODY_BYTES {
                return Err(HttpError::new(
                    413,
                    "PAYLOAD_TOO_LARGE",
                    "request body exceeds the byte limit",
                ));
            }
            let selected: SelectJson = serde_json::from_slice(&request.body).map_err(|_| {
                HttpError::new(
                    400,
                    "INVALID_REQUEST",
                    "select JSON must contain only string group and member fields",
                )
            })?;
            if !valid_control_identifier(&selected.group)
                || !valid_control_identifier(&selected.member)
            {
                return Err(HttpError::new(
                    400,
                    "INVALID_REQUEST",
                    "group and member must be 1 to 64 UTF-8 bytes without control characters",
                ));
            }
            let receipt = state
                .engine
                .set_group_selection(&selected.group, &selected.member)
                .map_err(group_error_response)?;
            Ok(ok_response(json!(receipt)))
        }
        _ => Err(HttpError::new(
            404,
            "NOT_FOUND",
            "control endpoint was not found",
        )),
    }
}

fn require_method(request: &Request, expected: &'static str) -> Result<(), HttpError> {
    if request.method == expected {
        Ok(())
    } else {
        let mut error = HttpError::new(
            405,
            "METHOD_NOT_ALLOWED",
            "method is not allowed for this endpoint",
        );
        error.allow = Some(expected);
        Err(error)
    }
}

fn authorize(request: &Request, expected: &str) -> Result<(), HttpError> {
    let Some(value) = request.header("authorization") else {
        return Err(HttpError::new(
            401,
            "UNAUTHORIZED",
            "a bearer token is required",
        ));
    };
    let Some((scheme, token)) = value.split_once(' ') else {
        return Err(HttpError::new(
            401,
            "UNAUTHORIZED",
            "a valid bearer token is required",
        ));
    };
    if !scheme.eq_ignore_ascii_case("Bearer")
        || !constant_time_eq(token.as_bytes(), expected.as_bytes())
    {
        return Err(HttpError::new(
            401,
            "UNAUTHORIZED",
            "a valid bearer token is required",
        ));
    }
    Ok(())
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let max = a.len().max(b.len());
    let mut diff = a.len() ^ b.len();
    for index in 0..max {
        let left = a.get(index).copied().unwrap_or(0);
        let right = b.get(index).copied().unwrap_or(0);
        diff |= usize::from(left ^ right);
    }
    diff == 0
}

fn parse_explain_query(query: &str) -> Result<(String, u16), HttpError> {
    let mut host: Option<String> = None;
    let mut port: Option<u16> = None;
    if query.is_empty() {
        return Err(HttpError::new(
            400,
            "INVALID_REQUEST",
            "host and port query parameters are required",
        ));
    }
    for pair in query.split('&') {
        let (key, raw) = pair
            .split_once('=')
            .ok_or_else(|| HttpError::new(400, "INVALID_REQUEST", "malformed query parameter"))?;
        let value = percent_decode(raw)?;
        match key {
            "host" if host.is_none() && !value.is_empty() => host = Some(value),
            "port" if port.is_none() => {
                if value.is_empty() || value.len() > 5 || !value.bytes().all(|b| b.is_ascii_digit())
                {
                    return Err(HttpError::new(
                        400,
                        "INVALID_REQUEST",
                        "port must be a decimal u16",
                    ));
                }
                let parsed = value.parse::<u16>().map_err(|_| {
                    HttpError::new(400, "INVALID_REQUEST", "port must be a decimal u16")
                })?;
                if parsed == 0 {
                    return Err(HttpError::new(
                        400,
                        "INVALID_REQUEST",
                        "port must be nonzero",
                    ));
                }
                port = Some(parsed);
            }
            _ => {
                return Err(HttpError::new(
                    400,
                    "INVALID_REQUEST",
                    "query accepts only host and port",
                ))
            }
        }
    }
    let host = host.ok_or_else(|| {
        HttpError::new(400, "INVALID_REQUEST", "host query parameter is required")
    })?;
    let port = port.ok_or_else(|| {
        HttpError::new(400, "INVALID_REQUEST", "port query parameter is required")
    })?;
    Ok((host, port))
}

fn percent_decode(raw: &str) -> Result<String, HttpError> {
    let bytes = raw.as_bytes();
    let mut output = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'%' => {
                if index + 2 >= bytes.len() {
                    return Err(HttpError::new(
                        400,
                        "INVALID_REQUEST",
                        "malformed percent encoding",
                    ));
                }
                let high = hex(bytes[index + 1])?;
                let low = hex(bytes[index + 2])?;
                output.push((high << 4) | low);
                index += 3;
            }
            b'+' => {
                output.push(b' ');
                index += 1;
            }
            byte => {
                output.push(byte);
                index += 1;
            }
        }
    }
    String::from_utf8(output)
        .map_err(|_| HttpError::new(400, "INVALID_REQUEST", "query value is not UTF-8"))
}

fn hex(byte: u8) -> Result<u8, HttpError> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err(HttpError::new(
            400,
            "INVALID_REQUEST",
            "malformed percent encoding",
        )),
    }
}

async fn read_request(stream: &mut TcpStream) -> Result<Request, HttpError> {
    let mut buffer = Vec::with_capacity(1024);
    let head_end = loop {
        if let Some(position) = buffer.windows(4).position(|window| window == b"\r\n\r\n") {
            break position + 4;
        }
        if buffer.len() >= MAX_HEAD_BYTES {
            return Err(HttpError::new(
                431,
                "HEAD_TOO_LARGE",
                "request headers exceed the byte limit",
            ));
        }
        let mut chunk = [0u8; 1024];
        let limit = chunk.len().min(MAX_HEAD_BYTES - buffer.len());
        let n = stream
            .read(&mut chunk[..limit])
            .await
            .map_err(|_| HttpError::new(400, "INVALID_REQUEST", "request read failed"))?;
        if n == 0 {
            return Err(HttpError::new(
                400,
                "INVALID_REQUEST",
                "request ended before the headers were complete",
            ));
        }
        buffer.extend_from_slice(&chunk[..n]);
    };
    let head = std::str::from_utf8(&buffer[..head_end]).map_err(|_| {
        HttpError::new(
            400,
            "INVALID_REQUEST",
            "request headers are not valid ASCII/UTF-8",
        )
    })?;
    let mut lines = head[..head.len() - 4].split("\r\n");
    let request_line = lines
        .next()
        .ok_or_else(|| HttpError::new(400, "INVALID_REQUEST", "request line is missing"))?;
    let mut parts = request_line.split(' ');
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");
    let version = parts.next().unwrap_or("");
    if method.is_empty()
        || !method.bytes().all(|b| b.is_ascii_uppercase())
        || target.is_empty()
        || target.bytes().any(|b| b <= 0x20 || b == 0x7f)
        || parts.next().is_some()
        || version != "HTTP/1.1"
    {
        return Err(HttpError::new(
            400,
            "INVALID_REQUEST",
            "request line is malformed",
        ));
    }
    let mut headers: Vec<(String, String)> = Vec::new();
    for line in lines {
        if headers.len() >= MAX_HEADERS {
            return Err(HttpError::new(
                431,
                "HEAD_TOO_LARGE",
                "too many request headers",
            ));
        }
        let (name, value) = line
            .split_once(':')
            .ok_or_else(|| HttpError::new(400, "INVALID_REQUEST", "request header is malformed"))?;
        if name.is_empty()
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
        {
            return Err(HttpError::new(
                400,
                "INVALID_REQUEST",
                "request header name is malformed",
            ));
        }
        if value.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7f) {
            return Err(HttpError::new(
                400,
                "INVALID_REQUEST",
                "request header value is malformed",
            ));
        }
        let name = name.to_ascii_lowercase();
        let value = value.trim_matches([' ', '\t']).to_owned();
        if headers.iter().any(|(existing, _)| *existing == name) {
            return Err(HttpError::new(
                400,
                "INVALID_REQUEST",
                "duplicate request header",
            ));
        }
        headers.push((name, value));
    }
    if headers
        .iter()
        .any(|(name, _)| name == "transfer-encoding" || name == "expect")
    {
        return Err(HttpError::new(
            400,
            "INVALID_REQUEST",
            "transfer-encoding and expect are not supported",
        ));
    }
    if headers
        .iter()
        .any(|(name, value)| name == "content-type" && value.is_empty())
    {
        return Err(HttpError::new(
            415,
            "UNSUPPORTED_MEDIA_TYPE",
            "a content type is required",
        ));
    }
    let content_length = match headers.iter().find(|(name, _)| name == "content-length") {
        Some((_, value)) => {
            if value.is_empty() || value.len() > 9 || !value.bytes().all(|b| b.is_ascii_digit()) {
                return Err(HttpError::new(
                    400,
                    "INVALID_REQUEST",
                    "invalid content-length",
                ));
            }
            value
                .parse::<usize>()
                .map_err(|_| HttpError::new(400, "INVALID_REQUEST", "invalid content-length"))?
        }
        None => 0,
    };
    // Raw YAML can approach MAX_CONFIG_BYTES; JSON wrapping adds escaping up
    // to the JSON string bound. Bound transport bytes independently first.
    // Action bodies have their own much smaller fixed-shape bound; an
    // oversized declaration is rejected with only a
    // bounded best-effort drain.
    let transport_limit = if matches!(
        request_path(target),
        "/v1/select"
            | "/v1/groups/probe"
            | "/v1/dns-cache/invalidate"
            | "/v1/dns-cache/invalidate-type"
            | "/v1/dns-cache/invalidate-subtree"
    ) {
        MAX_ACTION_BODY_BYTES
    } else {
        yone_core::MAX_CONFIG_BYTES
            .saturating_mul(6)
            .saturating_add(4096)
    };
    if content_length > transport_limit {
        drain_rejected_body(stream, &buffer[head_end..], content_length).await;
        return Err(HttpError::new(
            413,
            "PAYLOAD_TOO_LARGE",
            "request body exceeds the byte limit",
        ));
    }
    let mut body = buffer[head_end..].to_vec();
    if body.len() > content_length {
        return Err(HttpError::new(
            400,
            "INVALID_REQUEST",
            "request body exceeds content-length",
        ));
    }
    while body.len() < content_length {
        let remaining = content_length - body.len();
        let mut chunk = [0u8; 8192];
        let want = chunk.len().min(remaining);
        let n = stream
            .read(&mut chunk[..want])
            .await
            .map_err(|_| HttpError::new(400, "INVALID_REQUEST", "request body read failed"))?;
        if n == 0 {
            return Err(HttpError::new(
                400,
                "INVALID_REQUEST",
                "request body ended early",
            ));
        }
        body.extend_from_slice(&chunk[..n]);
    }
    Ok(Request {
        method: method.to_owned(),
        target: target.to_owned(),
        headers,
        body,
    })
}

/// Discard a modest already-declared body before closing an oversized request
/// with 413. Closing a socket with unread bytes makes TCP emit RST, which can
/// hide the error response from well-behaved clients. Huge or absent bodies
/// are not awaited beyond a short bounded window.
async fn drain_rejected_body(stream: &mut TcpStream, buffered: &[u8], content_length: usize) {
    if content_length > OVERSIZED_DRAIN_LIMIT {
        return;
    }
    let mut remaining = content_length.saturating_sub(buffered.len());
    if remaining == 0 {
        return;
    }
    let _ = tokio::time::timeout(OVERSIZED_DRAIN_TIMEOUT, async {
        let mut chunk = [0u8; 8192];
        while remaining > 0 {
            let want = chunk.len().min(remaining);
            match stream.read(&mut chunk[..want]).await {
                Ok(0) | Err(_) => break,
                Ok(n) => remaining -= n,
            }
        }
    })
    .await;
}

async fn write_response(
    stream: &mut TcpStream,
    status: u16,
    allow: Option<&str>,
    body: &str,
) -> std::io::Result<()> {
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        409 => "Conflict",
        413 => "Payload Too Large",
        415 => "Unsupported Media Type",
        422 => "Unprocessable Content",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        _ => "Error",
    };
    let mut head = format!("HTTP/1.1 {status} {reason}\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n", body.len());
    if let Some(allow) = allow {
        head.push_str("Allow: ");
        head.push_str(allow);
        head.push_str("\r\n");
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes()).await?;
    stream.write_all(body.as_bytes()).await?;
    stream.flush().await
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read as _, Write as _};
    use std::net::TcpListener as StdTcpListener;
    use std::sync::atomic::{AtomicBool, AtomicU16, AtomicUsize, Ordering};
    use std::sync::{Arc, Condvar, Mutex};
    use std::thread::{self, JoinHandle};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use yone_runtime::{RuntimeStatus, MAX_ON_DEMAND_PROBES_PER_GROUP};

    const TOKEN: &str = "test-token-0123456789";
    const AUTH: &str = "Authorization: Bearer test-token-0123456789\r\n";
    const AUTH_JSON: &str =
        "Authorization: Bearer test-token-0123456789\r\nContent-Type: application/json\r\n";
    const AUTH_JSON_CHARSET: &str = "Authorization: Bearer test-token-0123456789\r\nContent-Type: application/json; charset=utf-8\r\n";
    const AUTH_YAML: &str =
        "Authorization: Bearer test-token-0123456789\r\nContent-Type: application/yaml\r\n";

    // Full-v2 fixture: loopback bind, DNS disabled by default, one nested and
    // one automatic group so manual-selection rejection paths are exercised.
    // The proxy password is a sentinel that must never reach any HTTP surface.
    const FULL_YAML: &str = concat!(
        "yone-profile: full-v2\n",
        "mode: rule\n",
        "mixed-port: 0\n",
        "bind-address: 127.0.0.1\n",
        "log-level: info\n",
        "proxies:\n",
        "  - {name: alpha, type: http, server: 127.0.0.1, port: 18080, username: synthetic-user, password: full-runtime-secret-sentinel}\n",
        "  - {name: beta, type: socks5, server: 127.0.0.1, port: 18081}\n",
        "  - {name: gamma, type: http, server: 127.0.0.1, port: 18082}\n",
        "proxy-groups:\n",
        "  - {name: nested, type: select, proxies: [alpha, beta]}\n",
        "  - {name: manual, type: select, proxies: [alpha, beta, gamma, nested]}\n",
        "  - {name: auto, type: url-test, url: http://probe.invalid/, interval: 300, timeout: 5, tolerance: 0, lazy: false, proxies: [alpha, beta]}\n",
        "rules:\n",
        "  - DOMAIN,example.com,manual\n",
        "  - MATCH,DIRECT\n",
    );

    async fn exchange(addr: SocketAddr, request: &[u8]) -> Vec<u8> {
        let mut stream = TcpStream::connect(addr).await.unwrap();
        stream.write_all(request).await.unwrap();
        let mut response = Vec::new();
        stream.read_to_end(&mut response).await.unwrap();
        response
    }

    fn body(response: &[u8]) -> Value {
        let text = std::str::from_utf8(response).unwrap();
        let (_, body) = text.split_once("\r\n\r\n").unwrap();
        serde_json::from_str(body).unwrap()
    }

    fn response_text(response: &[u8]) -> &str {
        std::str::from_utf8(response).unwrap()
    }

    fn mixed_addr(status: RuntimeStatus) -> SocketAddr {
        let mixed = match status {
            RuntimeStatus::Legacy(status) => status.mixed_address,
            RuntimeStatus::Full(status) => status.mixed_address,
        };
        mixed.expect("mixed listener address").parse().unwrap()
    }

    async fn send(
        addr: SocketAddr,
        method: &str,
        target: &str,
        headers: &str,
        body: &str,
    ) -> Vec<u8> {
        let request = format!(
            "{method} {target} HTTP/1.1\r\nHost: localhost\r\n{headers}Content-Length: {}\r\n\r\n{body}",
            body.len()
        );
        exchange(addr, request.as_bytes()).await
    }

    async fn harness() -> (ControlServer, RuntimeEngine, SocketAddr) {
        let config = yone_core::parse_config(
            "mixed-port: 0\nbind-address: 127.0.0.1\nmode: rule\nrules:\n  - MATCH,DIRECT\n",
        )
        .unwrap();
        let engine = RuntimeEngine::from_config(config);
        assert!(!engine.is_full());
        let addr = mixed_addr(engine.start().await.unwrap());
        let server = ControlServer::start(
            engine.clone(),
            "127.0.0.1:0".parse().unwrap(),
            TOKEN.to_owned(),
        )
        .await
        .unwrap();
        (server, engine, addr)
    }

    async fn full_harness() -> (ControlServer, RuntimeEngine, SocketAddr) {
        let config = yone_core::parse_config(FULL_YAML).unwrap();
        let engine = RuntimeEngine::from_config(config);
        assert!(engine.is_full());
        let addr = mixed_addr(engine.start().await.unwrap());
        let server = ControlServer::start(
            engine.clone(),
            "127.0.0.1:0".parse().unwrap(),
            TOKEN.to_owned(),
        )
        .await
        .unwrap();
        (server, engine, addr)
    }

    #[tokio::test]
    async fn status_requires_bearer_loopback_token() {
        let (server, _engine, _) = harness().await;
        let addr = server.local_addr();
        let denied = exchange(addr, b"GET /v1/status HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
        assert!(std::str::from_utf8(&denied)
            .unwrap()
            .starts_with("HTTP/1.1 401 Unauthorized"));
        let denied = exchange(addr, b"GET /v1/status HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer wrong-token\r\n\r\n").await;
        assert!(std::str::from_utf8(&denied)
            .unwrap()
            .starts_with("HTTP/1.1 401 Unauthorized"));
        let allowed = exchange(addr, b"GET /v1/status HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer test-token-0123456789\r\n\r\n").await;
        let text = std::str::from_utf8(&allowed).unwrap();
        assert!(text.starts_with("HTTP/1.1 200 OK"), "{text}");
        let json = body(&allowed);
        assert_eq!(json["ok"], true);
        assert_eq!(json["data"]["status"]["state"], "running");
        assert_eq!(json["data"]["config_generation"], 1);
        assert!(!text.contains("test-token"));
        server.shutdown().await;
    }

    #[tokio::test]
    async fn non_loopback_and_empty_token_are_rejected() {
        let config =
            yone_core::parse_config("mixed-port: 0\nmode: rule\nrules:\n  - MATCH,DIRECT\n")
                .unwrap();
        let engine = RuntimeEngine::from_config(config);
        assert!(matches!(
            ControlServer::start(
                engine.clone(),
                "0.0.0.0:0".parse().unwrap(),
                "token".to_owned()
            )
            .await,
            Err(ControlStartError::NonLoopbackBind)
        ));
        assert!(matches!(
            ControlServer::start(engine, "127.0.0.1:0".parse().unwrap(), String::new()).await,
            Err(ControlStartError::EmptyToken)
        ));
    }

    #[tokio::test]
    async fn reload_is_atomic_and_errors_do_not_echo_config() {
        let (server, engine, _) = harness().await;
        let addr = server.local_addr();
        let auth = "Authorization: Bearer test-token-0123456789\r\n";
        let valid = "mixed-port: 0\nbind-address: 127.0.0.1\nmode: rule\nrules:\n  - DOMAIN,example.com,REJECT\n  - MATCH,DIRECT\n";
        let request = format!("POST /v1/reload HTTP/1.1\r\nHost: localhost\r\n{auth}Content-Type: application/yaml\r\nContent-Length: {}\r\n\r\n{valid}", valid.len());
        let response = exchange(addr, request.as_bytes()).await;
        let json = body(&response);
        assert_eq!(json["ok"], true, "{json}");
        assert_eq!(json["data"]["generation"], 2);
        assert_eq!(engine.config_generation(), 2);
        assert_eq!(
            engine.explain("example.com", 443).unwrap()["action"],
            "REJECT"
        );

        let invalid = "mixed-port: 0\nbind-address: 127.0.0.1\nmode: rule\nrules: [MATCH,REJECT]\nsecret: super-secret-value\n";
        let request = format!("POST /v1/reload HTTP/1.1\r\nHost: localhost\r\n{auth}Content-Type: application/yaml\r\nContent-Length: {}\r\n\r\n{invalid}", invalid.len());
        let response = exchange(addr, request.as_bytes()).await;
        let text = std::str::from_utf8(&response).unwrap();
        assert!(text.starts_with("HTTP/1.1 422 Unprocessable Content"));
        assert!(!text.contains("super-secret-value"));
        assert_eq!(engine.config_generation(), 2);

        let immutable = "mixed-port: 0\nbind-address: 127.0.0.1\nlog-level: debug\nmode: rule\nrules:\n  - MATCH,DIRECT\n";
        let request = format!("POST /v1/reload HTTP/1.1\r\nHost: localhost\r\n{auth}Content-Type: application/yaml\r\nContent-Length: {}\r\n\r\n{immutable}", immutable.len());
        let response = exchange(addr, request.as_bytes()).await;
        let immutable_text = std::str::from_utf8(&response).unwrap();
        assert!(
            immutable_text.starts_with("HTTP/1.1 409 Conflict"),
            "{immutable_text}"
        );
        assert_eq!(engine.config_generation(), 2);
        server.shutdown().await;
    }

    #[tokio::test]
    async fn explain_query_percent_decodes_ipv6_and_rejects_bad_shapes() {
        let (server, _engine, _) = harness().await;
        let addr = server.local_addr();
        let auth = "Authorization: Bearer test-token-0123456789\r\n";
        let request = format!(
            "GET /v1/explain?host=%3A%3A1&port=443 HTTP/1.1\r\nHost: localhost\r\n{auth}\r\n"
        );
        let response = exchange(addr, request.as_bytes()).await;
        let text = std::str::from_utf8(&response).unwrap();
        assert!(text.starts_with("HTTP/1.1 200 OK"), "{text}");
        let json = body(&response);
        assert_eq!(json["data"]["host"], "::1");
        let request =
            format!("GET /v1/explain?host=a&port=99999 HTTP/1.1\r\nHost: localhost\r\n{auth}\r\n");
        let response = exchange(addr, request.as_bytes()).await;
        assert!(std::str::from_utf8(&response)
            .unwrap()
            .starts_with("HTTP/1.1 400 Bad Request"));
        server.shutdown().await;
    }

    #[tokio::test]
    async fn post_only_and_body_limits_are_enforced() {
        let (server, _engine, _) = harness().await;
        let addr = server.local_addr();
        let auth = "Authorization: Bearer test-token-0123456789\r\n";
        let request = format!("GET /v1/reload HTTP/1.1\r\nHost: localhost\r\n{auth}\r\n");
        let response = exchange(addr, request.as_bytes()).await;
        let text = std::str::from_utf8(&response).unwrap();
        assert!(text.starts_with("HTTP/1.1 405 Method Not Allowed"));
        assert!(text.contains("Allow: POST\r\n"));
        let request = format!("POST /v1/reload HTTP/1.1\r\nHost: localhost\r\n{auth}Content-Type: application/yaml\r\nContent-Length: 999999999\r\n\r\n");
        let response = exchange(addr, request.as_bytes()).await;
        assert!(std::str::from_utf8(&response)
            .unwrap()
            .starts_with("HTTP/1.1 413 Payload Too Large"));
        server.shutdown().await;
    }

    #[tokio::test]
    async fn legacy_control_keeps_shape_and_reports_groups_unsupported() {
        let (server, engine, _) = harness().await;
        let addr = server.local_addr();

        // Legacy status stays the flat legacy shape: no full-v2 generation or
        // per-node/flattened full stats keys inside the status object.
        let response = send(addr, "GET", "/v1/status", AUTH, "").await;
        let text = response_text(&response);
        assert!(text.starts_with("HTTP/1.1 200 OK"), "{text}");
        let json = body(&response);
        assert_eq!(json["ok"], true);
        assert_eq!(json["data"]["config_generation"], 1);
        assert_eq!(json["data"]["status"]["state"], "running");
        assert!(json["data"]["status"]["mixed_address"].is_string());
        assert!(json["data"]["status"]["stats"].is_object());
        assert!(json["data"]["status"].get("generation").is_none());

        // Legacy explain keeps the frozen flat Decision fields.
        let response = send(
            addr,
            "GET",
            "/v1/explain?host=blocked.invalid&port=443",
            AUTH,
            "",
        )
        .await;
        let text = response_text(&response);
        assert!(text.starts_with("HTTP/1.1 200 OK"), "{text}");
        let json = body(&response);
        let decision = json["data"].as_object().unwrap();
        assert_eq!(decision.len(), 6);
        assert_eq!(decision["action"], "DIRECT");
        assert_eq!(decision["rule"], "MATCH,DIRECT");
        assert_eq!(decision["host"], "blocked.invalid");
        assert_eq!(decision["port"], 443);

        // Group reads and manual selection are full-v2 only, fail stably and
        // leave the legacy engine serving normally.
        let response = send(addr, "GET", "/v1/groups", AUTH, "").await;
        let text = response_text(&response);
        assert!(text.starts_with("HTTP/1.1 409 Conflict"), "{text}");
        let json = body(&response);
        assert_eq!(json["ok"], false);
        assert_eq!(json["error"]["code"], "UNSUPPORTED_PROFILE_FEATURE");
        assert!(!text.contains(TOKEN));

        // Health observations are additive and equally unavailable on legacy.
        let response = send(addr, "GET", "/v1/health", AUTH, "").await;
        let text = response_text(&response);
        assert!(text.starts_with("HTTP/1.1 409 Conflict"), "{text}");
        let json = body(&response);
        assert_eq!(json["ok"], false);
        assert_eq!(json["error"]["code"], "UNSUPPORTED_PROFILE_FEATURE");
        assert_eq!(
            json["error"]["message"],
            "health observations require yone-profile: full-v2"
        );
        assert!(!text.contains(TOKEN));
        assert_eq!(engine.health(), None);

        let response = send(
            addr,
            "POST",
            "/v1/select",
            AUTH_JSON,
            r#"{"group":"manual","member":"beta"}"#,
        )
        .await;
        let text = response_text(&response);
        assert!(text.starts_with("HTTP/1.1 409 Conflict"), "{text}");
        let json = body(&response);
        assert_eq!(json["ok"], false);
        assert_eq!(json["error"]["code"], "UNSUPPORTED_PROFILE_FEATURE");
        assert_eq!(engine.group_selections(), None);
        assert_eq!(engine.config_generation(), 1);

        let response = send(addr, "GET", "/v1/status", AUTH, "").await;
        assert!(response_text(&response).starts_with("HTTP/1.1 200 OK"));
        assert_eq!(body(&response)["data"]["status"]["state"], "running");

        let response = send(addr, "GET", "/v1/unknown", AUTH, "").await;
        let text = response_text(&response);
        assert!(text.starts_with("HTTP/1.1 404 Not Found"), "{text}");
        assert_eq!(body(&response)["error"]["code"], "NOT_FOUND");
        server.shutdown().await;
    }

    #[tokio::test]
    async fn full_status_reload_and_explain_are_served_through_facade() {
        let (server, engine, _) = full_harness().await;
        let addr = server.local_addr();

        // Full status exposes the published generation both inside status and
        // as the legacy-compatible outer config_generation field.
        let response = send(addr, "GET", "/v1/status", AUTH, "").await;
        let text = response_text(&response);
        assert!(text.starts_with("HTTP/1.1 200 OK"), "{text}");
        let json = body(&response);
        assert_eq!(json["ok"], true);
        assert_eq!(json["data"]["status"]["state"], "running");
        assert!(json["data"]["status"]["mixed_address"].is_string());
        assert_eq!(json["data"]["status"]["generation"], 1);
        assert_eq!(json["data"]["config_generation"], 1);
        assert!(json["data"]["status"]["stats"].is_object());
        assert!(!text.contains("full-runtime-secret-sentinel"));
        assert!(!text.contains(TOKEN));

        // Explain is exactly the plan-aware facade projection, including a
        // resolved manual-group plan and the selected executable named node.
        let expected = engine
            .explain("example.com", 443)
            .expect("full-v2 explain exposes the resolved manual plan");
        assert_eq!(
            expected,
            json!({
                "generation": 1,
                "host": "example.com",
                "port": 443,
                "network": "tcp",
                "inbound": "http|socks5",
                "inbound_candidates": ["http", "socks5"],
                "action": "NAMED_PROXY",
                "target": "manual",
                "rule_index": 1,
                "passed_rules": [],
                "executable": true,
                "reason": null,
                "message": null,
                "plan": {
                    "kind": "group",
                    "group": "manual",
                    "group_kind": "select",
                    "nodes": ["alpha"],
                    "planned_node": "alpha",
                    "dial_upstream": true
                },
                "group": "manual",
                "group_kind": "select",
                "selection": "alpha",
                "node": "alpha",
                "protocol": "http"
            })
        );
        let response = send(
            addr,
            "GET",
            "/v1/explain?host=example.com&port=443",
            AUTH,
            "",
        )
        .await;
        let text = response_text(&response);
        assert!(text.starts_with("HTTP/1.1 200 OK"), "{text}");
        let json = body(&response);
        assert_eq!(json["ok"], true);
        assert_eq!(json["data"], expected);
        for secret in ["full-runtime-secret-sentinel", "synthetic-user", TOKEN] {
            assert!(!text.contains(secret), "explain response leaked {secret}");
        }

        // Full-v2 route errors are sanitized at the control boundary and do
        // not leak invalid destination details or change the live engine.
        let response = send(
            addr,
            "GET",
            "/v1/explain?host=invalid%21host.secret-route-marker&port=443",
            AUTH,
            "",
        )
        .await;
        let text = response_text(&response);
        assert!(
            text.starts_with("HTTP/1.1 422 Unprocessable Content"),
            "{text}"
        );
        assert!(!text.contains("secret-route-marker"));
        assert!(!text.contains(TOKEN));
        let json = body(&response);
        assert_eq!(json["ok"], false);
        assert_eq!(json["error"]["code"], "ROUTE_ERROR");
        assert_eq!(json["error"]["message"], "route explanation failed");
        assert_eq!(engine.config_generation(), 1);

        // Valid JSON reload publishes generation 2 and makes the new rule
        // visible through the same facade/control boundary.
        let reloaded = FULL_YAML.replace("DOMAIN,example.com,manual", "DOMAIN,example.com,REJECT");
        let payload = json!({"config": reloaded}).to_string();
        let response = send(addr, "POST", "/v1/reload", AUTH_JSON, &payload).await;
        let text = response_text(&response);
        assert!(text.starts_with("HTTP/1.1 200 OK"), "{text}");
        let json = body(&response);
        assert_eq!(json["ok"], true);
        assert_eq!(json["data"]["previous_generation"], 1);
        assert_eq!(json["data"]["generation"], 2);
        assert_eq!(engine.config_generation(), 2);

        let response = send(addr, "GET", "/v1/status", AUTH, "").await;
        let json = body(&response);
        assert_eq!(json["data"]["status"]["generation"], 2);
        assert_eq!(json["data"]["config_generation"], 2);

        // The reloaded generation explains the new REJECT plan without
        // restarting or falling back to the legacy decision shape.
        let expected = engine
            .explain("example.com", 443)
            .expect("full-v2 explain exposes the reloaded reject plan");
        assert_eq!(expected["generation"], 2);
        assert_eq!(expected["action"], "REJECT");
        assert_eq!(expected["target"], "REJECT");
        assert_eq!(expected["rule_index"], 1);
        assert_eq!(expected["executable"], true);
        assert_eq!(expected["reason"], Value::Null);
        assert_eq!(expected["message"], Value::Null);
        assert_eq!(
            expected["plan"],
            json!({"kind": "reject", "drops": false, "dial_upstream": false})
        );
        for key in ["group", "group_kind", "selection", "node", "protocol"] {
            assert!(expected[key].is_null(), "{key} must be null for REJECT");
        }
        let response = send(
            addr,
            "GET",
            "/v1/explain?host=example.com&port=443",
            AUTH,
            "",
        )
        .await;
        let text = response_text(&response);
        assert!(text.starts_with("HTTP/1.1 200 OK"), "{text}");
        let json = body(&response);
        assert_eq!(json["ok"], true);
        assert_eq!(json["data"], expected);
        for secret in ["full-runtime-secret-sentinel", "synthetic-user", TOKEN] {
            assert!(!text.contains(secret), "explain response leaked {secret}");
        }

        // Invalid full-v2 candidates are rejected atomically without echoing
        // configuration text or consuming a generation.
        let invalid = "yone-profile: full-v2\nmode: rule\nmixed-port: 0\nbind-address: 127.0.0.1\nrules:\n  - DOMAIN,only-two-fields\n  - MATCH,DIRECT\nsecret: full-invalid-secret-sentinel\n";
        let response = send(addr, "POST", "/v1/reload", AUTH_YAML, invalid).await;
        let text = response_text(&response);
        assert!(
            text.starts_with("HTTP/1.1 422 Unprocessable Content"),
            "{text}"
        );
        assert!(!text.contains("full-invalid-secret-sentinel"));
        assert!(!text.contains("only-two-fields"));
        let json = body(&response);
        assert_eq!(json["ok"], false);
        assert_eq!(json["error"]["code"], "RELOAD_INVALID_CONFIG");
        assert_eq!(engine.config_generation(), 2);

        // A non-full candidate cannot silently downgrade a running full engine.
        let legacy =
            "mixed-port: 0\nbind-address: 127.0.0.1\nmode: rule\nrules:\n  - MATCH,DIRECT\n";
        let response = send(addr, "POST", "/v1/reload", AUTH_YAML, legacy).await;
        let text = response_text(&response);
        assert!(
            text.starts_with("HTTP/1.1 422 Unprocessable Content"),
            "{text}"
        );
        assert_eq!(body(&response)["error"]["code"], "RELOAD_INVALID_CONFIG");
        assert_eq!(engine.config_generation(), 2);

        // Immutable log-level changes are rejected with the existing stable
        // status/code and leave generation and listener untouched.
        let immutable = FULL_YAML.replace("log-level: info", "log-level: debug");
        let response = send(addr, "POST", "/v1/reload", AUTH_YAML, &immutable).await;
        let text = response_text(&response);
        assert!(text.starts_with("HTTP/1.1 409 Conflict"), "{text}");
        let json = body(&response);
        assert_eq!(json["ok"], false);
        assert_eq!(json["error"]["code"], "RELOAD_IMMUTABLE_FIELD");
        assert_eq!(engine.config_generation(), 2);

        let response = send(addr, "GET", "/v1/status", AUTH, "").await;
        let json = body(&response);
        assert_eq!(json["data"]["status"]["generation"], 2);
        assert_eq!(json["data"]["config_generation"], 2);
        server.shutdown().await;
    }

    #[tokio::test]
    async fn full_groups_and_select_are_atomic_validated_and_sanitized() {
        let (server, engine, _) = full_harness().await;
        let addr = server.local_addr();
        let valid = r#"{"group":"manual","member":"beta"}"#;

        // Empty initial map and generation 1 from the facade.
        let response = send(addr, "GET", "/v1/groups", AUTH, "").await;
        let text = response_text(&response);
        assert!(text.starts_with("HTTP/1.1 200 OK"), "{text}");
        let json = body(&response);
        assert_eq!(json["ok"], true);
        assert_eq!(json["data"], json!({"selections": {}, "generation": 1}));
        assert!(!text.contains(TOKEN));

        // Missing and wrong bearer tokens are denied before routing on both
        // new endpoints.
        let response = exchange(addr, b"GET /v1/groups HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
        assert!(response_text(&response).starts_with("HTTP/1.1 401 Unauthorized"));
        let response = send(
            addr,
            "POST",
            "/v1/select",
            "Authorization: Bearer wrong-token\r\nContent-Type: application/json\r\n",
            valid,
        )
        .await;
        let text = response_text(&response);
        assert!(text.starts_with("HTTP/1.1 401 Unauthorized"), "{text}");
        assert!(!text.contains("wrong-token"));
        assert_eq!(
            engine.group_selections(),
            Some(std::collections::BTreeMap::new())
        );

        // First selection: no previous pin, generation unchanged.
        let response = send(addr, "POST", "/v1/select", AUTH_JSON, valid).await;
        let text = response_text(&response);
        assert!(text.starts_with("HTTP/1.1 200 OK"), "{text}");
        let json = body(&response);
        assert_eq!(json["ok"], true);
        assert_eq!(
            json["data"],
            json!({"group": "manual", "previous": null, "selected": "beta", "generation": 1})
        );
        assert!(!text.contains("full-runtime-secret-sentinel"));
        assert!(!text.contains(TOKEN));
        assert_eq!(
            engine
                .group_selections()
                .unwrap()
                .get("manual")
                .map(String::as_str),
            Some("beta")
        );
        let response = send(addr, "GET", "/v1/groups", AUTH, "").await;
        let json = body(&response);
        assert_eq!(
            json["data"],
            json!({"selections": {"manual": "beta"}, "generation": 1})
        );

        // Switching reports the previous pin, accepts charset parameters and
        // never advances the configuration generation.
        let response = send(
            addr,
            "POST",
            "/v1/select",
            AUTH_JSON_CHARSET,
            r#"{"group":"manual","member":"gamma"}"#,
        )
        .await;
        let text = response_text(&response);
        assert!(text.starts_with("HTTP/1.1 200 OK"), "{text}");
        let json = body(&response);
        assert_eq!(
            json["data"],
            json!({"group": "manual", "previous": "beta", "selected": "gamma", "generation": 1})
        );
        assert_eq!(engine.config_generation(), 1);
        let response = send(addr, "GET", "/v1/groups", AUTH, "").await;
        let json = body(&response);
        assert_eq!(
            json["data"],
            json!({"selections": {"manual": "gamma"}, "generation": 1})
        );

        // Runtime validation errors map to sanitized stable statuses; every
        // rejection leaves the already published selection untouched.
        let rejected = [
            (
                r#"{"group":"missing","member":"beta"}"#,
                "HTTP/1.1 404 Not Found",
                "GROUP_NOT_FOUND",
            ),
            (
                r#"{"group":"manual","member":"missing"}"#,
                "HTTP/1.1 404 Not Found",
                "UNKNOWN_GROUP_MEMBER",
            ),
            (
                r#"{"group":"auto","member":"alpha"}"#,
                "HTTP/1.1 409 Conflict",
                "GROUP_KIND_UNSUPPORTED",
            ),
            (
                r#"{"group":"manual","member":"nested"}"#,
                "HTTP/1.1 409 Conflict",
                "GROUP_NESTING_UNSUPPORTED",
            ),
        ];
        for (payload, status, code) in rejected {
            let response = send(addr, "POST", "/v1/select", AUTH_JSON, payload).await;
            let text = response_text(&response);
            assert!(text.starts_with(status), "{payload}: {text}");
            let json = body(&response);
            assert_eq!(json["ok"], false);
            assert_eq!(json["error"]["code"], code);
            assert_eq!(json["error"].as_object().unwrap().len(), 2);
            assert!(!text.contains("full-runtime-secret-sentinel"));
            assert!(!text.contains(TOKEN));
            let response = send(addr, "GET", "/v1/groups", AUTH, "").await;
            let json = body(&response);
            assert_eq!(
                json["data"],
                json!({"selections": {"manual": "gamma"}, "generation": 1})
            );
        }

        // Strict small JSON: malformed, missing, extra, duplicate, mistyped,
        // trailing and invalid-identifier bodies are rejected without echo.
        let long_name = "a".repeat(65);
        let long_body = format!(r#"{{"group":"manual","member":"{long_name}"}}"#);
        let malformed = [
            String::new(),
            "{".to_owned(),
            "[]".to_owned(),
            "null".to_owned(),
            r#"{"group":"manual"}"#.to_owned(),
            r#"{"member":"beta"}"#.to_owned(),
            r#"{"group":"manual","member":"beta","extra":true}"#.to_owned(),
            r#"{"group":1,"member":"beta"}"#.to_owned(),
            r#"{"group":"manual","member":"beta"} trailing"#.to_owned(),
            r#"{"group":"manual","group":"manual","member":"beta"}"#.to_owned(),
            r#"{"group":"bad\u0000group","member":"beta"}"#.to_owned(),
            r#"{"group":"manual","member":"bad\nmember"}"#.to_owned(),
            r#"{"group":"","member":"beta"}"#.to_owned(),
            long_body,
        ];
        for payload in malformed {
            let response = send(addr, "POST", "/v1/select", AUTH_JSON, &payload).await;
            let text = response_text(&response);
            assert!(
                text.starts_with("HTTP/1.1 400 Bad Request"),
                "{payload}: {text}"
            );
            let json = body(&response);
            assert_eq!(json["ok"], false);
            assert_eq!(json["error"]["code"], "INVALID_REQUEST");
        }

        // Media type, query and method contracts.
        let response = send(addr, "POST", "/v1/select", AUTH, valid).await;
        let text = response_text(&response);
        assert!(
            text.starts_with("HTTP/1.1 415 Unsupported Media Type"),
            "{text}"
        );
        assert_eq!(body(&response)["error"]["code"], "UNSUPPORTED_MEDIA_TYPE");
        let response = send(
            addr,
            "POST",
            "/v1/select",
            "Authorization: Bearer test-token-0123456789\r\nContent-Type: text/plain\r\n",
            valid,
        )
        .await;
        let text = response_text(&response);
        assert!(
            text.starts_with("HTTP/1.1 415 Unsupported Media Type"),
            "{text}"
        );
        let response = send(addr, "POST", "/v1/select?force=1", AUTH_JSON, valid).await;
        let text = response_text(&response);
        assert!(text.starts_with("HTTP/1.1 400 Bad Request"), "{text}");
        let response = send(addr, "GET", "/v1/select", AUTH, "").await;
        let text = response_text(&response);
        assert!(
            text.starts_with("HTTP/1.1 405 Method Not Allowed"),
            "{text}"
        );
        assert!(text.contains("Allow: POST\r\n"), "{text}");
        let response = send(addr, "POST", "/v1/groups", AUTH, "").await;
        let text = response_text(&response);
        assert!(
            text.starts_with("HTTP/1.1 405 Method Not Allowed"),
            "{text}"
        );
        assert!(text.contains("Allow: GET\r\n"), "{text}");
        let response = send(addr, "GET", "/v1/groups?verbose=1", AUTH, "").await;
        assert!(response_text(&response).starts_with("HTTP/1.1 400 Bad Request"));

        // Oversized bodies are rejected with 413; modest already-sent bodies
        // are drained so the client reads the error instead of a TCP reset.
        // Reload keeps its larger configuration bound.
        let oversized = format!("{valid}{}", " ".repeat(MAX_ACTION_BODY_BYTES));
        let response = send(addr, "POST", "/v1/select", AUTH_JSON, &oversized).await;
        let text = response_text(&response);
        assert!(text.starts_with("HTTP/1.1 413 Payload Too Large"), "{text}");
        assert_eq!(body(&response)["error"]["code"], "PAYLOAD_TOO_LARGE");
        let oversized_head = format!(
            "POST /v1/select HTTP/1.1\r\nHost: localhost\r\n{AUTH_JSON}Content-Length: {}\r\n\r\n",
            MAX_ACTION_BODY_BYTES + 1
        );
        let response = exchange(addr, oversized_head.as_bytes()).await;
        let text = response_text(&response);
        assert!(text.starts_with("HTTP/1.1 413 Payload Too Large"), "{text}");
        let response = exchange(
            addr,
            format!("POST /v1/reload HTTP/1.1\r\nHost: localhost\r\n{AUTH}Content-Type: application/yaml\r\nContent-Length: 999999999\r\n\r\n").as_bytes(),
        )
        .await;
        assert!(response_text(&response).starts_with("HTTP/1.1 413 Payload Too Large"));

        // None of the rejected requests advanced generation or changed pins.
        let response = send(addr, "GET", "/v1/groups", AUTH, "").await;
        let json = body(&response);
        assert_eq!(
            json["data"],
            json!({"selections": {"manual": "gamma"}, "generation": 1})
        );
        assert_eq!(engine.config_generation(), 1);
        server.shutdown().await;
    }

    #[tokio::test]
    async fn full_health_is_read_only_sanitized_and_strict_on_control_surface() {
        let engine = RuntimeEngine::from_config(yone_core::parse_config(FULL_YAML).unwrap());
        assert!(engine.is_full());
        let stopped_expected = json!({"ok": true, "data": {"generation": 1, "groups": {}}});
        let server = ControlServer::start(
            engine.clone(),
            "127.0.0.1:0".parse().unwrap(),
            TOKEN.to_owned(),
        )
        .await
        .unwrap();
        let addr = server.local_addr();

        // A stopped engine publishes an empty observation. Serving and reading
        // it neither starts listeners nor launches background health probes.
        for _ in 0..2 {
            let response = send(addr, "GET", "/v1/health", AUTH, "").await;
            let text = response_text(&response);
            assert!(text.starts_with("HTTP/1.1 200 OK"), "{text}");
            assert!(text.contains("Cache-Control: no-store\r\n"), "{text}");
            assert_eq!(body(&response), stopped_expected);
            assert!(!text.contains(TOKEN));
            assert!(!text.contains("probe.invalid"));
            match engine.status() {
                RuntimeStatus::Full(status) => assert_eq!(status.state, "stopped"),
                RuntimeStatus::Legacy(_) => panic!("full fixture selected legacy engine"),
            }
            let direct = engine.health().expect("full-v2 health observation");
            assert_eq!(direct.generation, 1);
            assert!(direct.groups.is_empty());
        }

        engine.start().await.unwrap();
        let response = send(addr, "GET", "/v1/health", AUTH, "").await;
        let text = response_text(&response);
        assert!(text.starts_with("HTTP/1.1 200 OK"), "{text}");
        let json = body(&response);
        assert_eq!(json["ok"], true);
        let data = json["data"].as_object().unwrap();
        assert_eq!(data.len(), 2);
        assert_eq!(data["generation"], 1);
        let groups = data["groups"].as_object().unwrap();
        assert_eq!(groups.len(), 1);
        let auto = groups["auto"].as_object().unwrap();
        assert_eq!(auto.len(), 3);
        assert_eq!(auto["kind"], "url-test");
        assert!(auto["completed_rounds"].as_u64().is_some());
        let nodes = auto["nodes"].as_object().unwrap();
        assert_eq!(nodes.len(), 2);
        assert!(nodes.contains_key("alpha") && nodes.contains_key("beta"));
        for name in ["alpha", "beta"] {
            let node = nodes[name].as_object().unwrap();
            assert_eq!(node.len(), 5, "unexpected node fields for {name}");
            assert!(node["alive"].is_boolean());
            assert!(node["latency_ms"].is_null() || node["latency_ms"].as_u64().is_some());
            assert!(node["outcome"].is_string());
            assert!(node["attempts"].as_u64().is_some());
            assert!(node["consecutive_failures"].as_u64().is_some());
        }
        for secret in [
            TOKEN,
            "full-runtime-secret-sentinel",
            "synthetic-user",
            "probe.invalid",
            "latency_ms_total",
            "by_node",
            "password",
            "username",
        ] {
            assert!(!text.contains(secret), "health response leaked {secret}");
        }

        // Authentication precedes dispatch; neither missing nor wrong bearer
        // tokens observe a snapshot or alter the running handle.
        for request in [
            b"GET /v1/health HTTP/1.1\r\nHost: localhost\r\n\r\n".as_slice(),
            b"GET /v1/health HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer wrong-token\r\n\r\n".as_slice(),
        ] {
            let response = exchange(addr, request).await;
            let text = response_text(&response);
            assert!(text.starts_with("HTTP/1.1 401 Unauthorized"), "{text}");
            assert!(!text.contains("url-test"));
            assert!(!text.contains("generation"));
        }

        // The read-only endpoint accepts only GET without a query or body.
        let response = send(addr, "POST", "/v1/health", AUTH, "").await;
        let text = response_text(&response);
        assert!(
            text.starts_with("HTTP/1.1 405 Method Not Allowed"),
            "{text}"
        );
        assert!(text.contains("Allow: GET\r\n"), "{text}");
        assert!(!text.contains("url-test"));
        let response = send(addr, "GET", "/v1/health?verbose=1", AUTH, "").await;
        let text = response_text(&response);
        assert!(text.starts_with("HTTP/1.1 400 Bad Request"), "{text}");
        let json = body(&response);
        assert_eq!(json["ok"], false);
        assert_eq!(json["error"]["code"], "INVALID_REQUEST");
        assert_eq!(json["error"]["message"], "health takes no query or body");
        assert!(!text.contains("url-test"));
        let response = send(addr, "GET", "/v1/health", AUTH, "{}").await;
        let text = response_text(&response);
        assert!(text.starts_with("HTTP/1.1 400 Bad Request"), "{text}");
        assert_eq!(body(&response)["error"]["code"], "INVALID_REQUEST");
        assert_eq!(
            body(&response)["error"]["message"],
            "health takes no query or body"
        );
        assert!(!text.contains("url-test"));

        // A successful reload publishes generation 2. Observations report the
        // new generation without exposing reload configuration or credentials.
        let reloaded = FULL_YAML.replace("DOMAIN,example.com,manual", "DOMAIN,example.com,REJECT");
        let payload = json!({"config": reloaded}).to_string();
        let response = send(addr, "POST", "/v1/reload", AUTH_JSON, &payload).await;
        let text = response_text(&response);
        assert!(text.starts_with("HTTP/1.1 200 OK"), "{text}");
        assert_eq!(body(&response)["data"]["generation"], 2);
        assert_eq!(engine.config_generation(), 2);
        let response = send(addr, "GET", "/v1/health", AUTH, "").await;
        let text = response_text(&response);
        assert!(text.starts_with("HTTP/1.1 200 OK"), "{text}");
        let json = body(&response);
        assert_eq!(json["data"]["generation"], 2);
        assert_eq!(json["data"]["groups"]["auto"]["kind"], "url-test");
        assert_eq!(
            json["data"]["groups"]["auto"]["nodes"]
                .as_object()
                .unwrap()
                .len(),
            2
        );
        for secret in [
            TOKEN,
            "full-runtime-secret-sentinel",
            "synthetic-user",
            "REJECT",
        ] {
            assert!(
                !text.contains(secret),
                "reloaded health response leaked {secret}"
            );
        }
        server.shutdown().await;
        engine.stop().await;
    }

    #[tokio::test]
    async fn dns_cache_control_is_authenticated_strict_and_follows_the_published_generation() {
        const CACHE_YAML: &str = concat!(
            "yone-profile: full-v2\n",
            "mode: rule\n",
            "mixed-port: 0\n",
            "bind-address: 127.0.0.1\n",
            "log-level: info\n",
            "proxies:\n",
            "  - {name: alpha, type: http, server: 127.0.0.1, port: 18080, username: synthetic-user, password: dns-control-secret-sentinel}\n",
            "dns:\n",
            "  enable: true\n",
            "  ipv6: false\n",
            "  nameserver:\n",
            "    - udp://127.0.0.1:9\n",
            "  cache:\n",
            "    enabled: true\n",
            "    max-entries: 4\n",
            "    min-ttl: 1\n",
            "    max-ttl: 30\n",
            "    negative-ttl: 10\n",
            "rules:\n",
            "  - MATCH,DIRECT\n",
        );
        fn snapshot(generation: u64) -> Value {
            json!({
                "generation": generation,
                "entries": 0,
                "max_entries": 4,
                "hits": 0,
                "misses": 0,
                "negative_hits": 0,
                "insertions": 0,
                "evictions": 0,
                "expired": 0,
                "invalidations": 0,
                "stale_fills_dropped": 0,
            })
        }
        let engine = RuntimeEngine::from_config(yone_core::parse_config(CACHE_YAML).unwrap());
        assert!(engine.is_full());
        let server = ControlServer::start(
            engine.clone(),
            "127.0.0.1:0".parse().unwrap(),
            TOKEN.to_owned(),
        )
        .await
        .unwrap();
        let addr = server.local_addr();

        // Control server startup is independent from runtime publication.
        // A stopped full-v2 engine reports null / false and remains stopped.
        let response = send(addr, "GET", "/v1/dns-cache", AUTH, "").await;
        let text = response_text(&response);
        assert!(text.starts_with("HTTP/1.1 200 OK"), "{text}");
        assert!(text.contains("Cache-Control: no-store\r\n"), "{text}");
        assert_eq!(body(&response), json!({"ok": true, "data": null}));
        let response = send(addr, "POST", "/v1/dns-cache/clear", AUTH, "").await;
        let text = response_text(&response);
        assert!(text.starts_with("HTTP/1.1 200 OK"), "{text}");
        assert_eq!(
            body(&response),
            json!({"ok": true, "data": {"cleared": false}})
        );
        assert!(!text.contains(TOKEN));
        let response = send(addr, "POST", "/v1/dns-cache/purge-expired", AUTH, "").await;
        let text = response_text(&response);
        assert!(text.starts_with("HTTP/1.1 200 OK"), "{text}");
        assert!(text.contains("Cache-Control: no-store\r\n"), "{text}");
        assert_eq!(
            body(&response),
            json!({"ok": true, "data": {"removed": null}})
        );
        assert!(!text.contains(TOKEN));
        for headers in ["", "Authorization: Bearer wrong-token\r\n"] {
            let response = send(addr, "GET", "/v1/dns-cache", headers, "").await;
            let text = response_text(&response);
            assert!(text.starts_with("HTTP/1.1 401 Unauthorized"), "{text}");
            assert!(text.contains("Cache-Control: no-store\r\n"), "{text}");
            let json = body(&response);
            assert_eq!(json["ok"], false);
            assert_eq!(json["error"]["code"], "UNAUTHORIZED");
            assert!(json.get("data").is_none());
            let response = send(addr, "POST", "/v1/dns-cache/clear", headers, "").await;
            assert!(response_text(&response).starts_with("HTTP/1.1 401 Unauthorized"));
            let response = send(addr, "POST", "/v1/dns-cache/purge-expired", headers, "").await;
            let text = response_text(&response);
            assert!(text.starts_with("HTTP/1.1 401 Unauthorized"), "{text}");
            assert!(text.contains("Cache-Control: no-store\r\n"), "{text}");
            assert!(body(&response).get("data").is_none());
            match engine.status() {
                RuntimeStatus::Full(status) => assert_eq!(status.state, "stopped"),
                RuntimeStatus::Legacy(_) => panic!("full fixture selected legacy engine"),
            }
        }

        engine.start().await.unwrap();
        let response = send(addr, "GET", "/v1/dns-cache", AUTH, "").await;
        let text = response_text(&response);
        assert!(text.starts_with("HTTP/1.1 200 OK"), "{text}");
        assert!(text.contains("Cache-Control: no-store\r\n"), "{text}");
        assert_eq!(body(&response), json!({"ok": true, "data": snapshot(1)}));
        for private in [
            TOKEN,
            "dns-control-secret-sentinel",
            "synthetic-user",
            "127.0.0.1:9",
        ] {
            assert!(!text.contains(private), "observation leaked {private}");
        }

        // Maintenance on a selected resolver is synchronous and does not
        // invalidate anything. This fixture made no lookups, so reclaiming
        // expired entries removes zero and leaves the generation snapshot.
        let response = send(addr, "POST", "/v1/dns-cache/purge-expired", AUTH, "").await;
        let text = response_text(&response);
        assert!(text.starts_with("HTTP/1.1 200 OK"), "{text}");
        assert!(text.contains("Cache-Control: no-store\r\n"), "{text}");
        assert_eq!(body(&response), json!({"ok": true, "data": {"removed": 0}}));
        for private in [
            TOKEN,
            "dns-control-secret-sentinel",
            "synthetic-user",
            "127.0.0.1",
        ] {
            assert!(!text.contains(private), "purge response leaked {private}");
        }
        assert_eq!(
            body(&send(addr, "GET", "/v1/dns-cache", AUTH, "").await),
            json!({"ok": true, "data": snapshot(1)})
        );

        // No content type is needed for an empty clear body. Failed auth above
        // did not invalidate anything; this authorized clear advances once.
        let response = send(addr, "POST", "/v1/dns-cache/clear", AUTH, "").await;
        assert_eq!(
            body(&response),
            json!({"ok": true, "data": {"cleared": true}})
        );
        let observed = body(&send(addr, "GET", "/v1/dns-cache", AUTH, "").await);
        let mut invalidated = snapshot(1);
        invalidated["invalidations"] = json!(1);
        assert_eq!(observed, json!({"ok": true, "data": invalidated}));
        for headers in ["", "Authorization: Bearer wrong-token\r\n"] {
            let response = send(addr, "POST", "/v1/dns-cache/clear", headers, "").await;
            assert!(response_text(&response).starts_with("HTTP/1.1 401 Unauthorized"));
            let response = send(addr, "POST", "/v1/dns-cache/purge-expired", headers, "").await;
            assert!(response_text(&response).starts_with("HTTP/1.1 401 Unauthorized"));
        }
        assert_eq!(
            body(&send(addr, "GET", "/v1/dns-cache", AUTH, "").await)["data"]["invalidations"],
            1
        );

        for (method, target, allow) in [
            ("POST", "/v1/dns-cache", "GET"),
            ("GET", "/v1/dns-cache/clear", "POST"),
            ("GET", "/v1/dns-cache/purge-expired", "POST"),
        ] {
            let response = send(addr, method, target, AUTH, "").await;
            let text = response_text(&response);
            assert!(
                text.starts_with("HTTP/1.1 405 Method Not Allowed"),
                "{text}"
            );
            assert!(text.contains(&format!("Allow: {allow}\r\n")), "{text}");
            let json = body(&response);
            assert_eq!(json["error"]["code"], "METHOD_NOT_ALLOWED");
            assert_eq!(
                json["error"]["message"],
                "method is not allowed for this endpoint"
            );
        }
        for (method, target, message) in [
            (
                "GET",
                "/v1/dns-cache?verbose=1",
                "dns-cache takes no query or body",
            ),
            ("GET", "/v1/dns-cache", "dns-cache takes no query or body"),
            (
                "POST",
                "/v1/dns-cache/clear?force=1",
                "dns-cache clear takes no query or body",
            ),
            (
                "POST",
                "/v1/dns-cache/clear",
                "dns-cache clear takes no query or body",
            ),
            (
                "POST",
                "/v1/dns-cache/purge-expired?force=1",
                "dns-cache purge-expired takes no query or body",
            ),
            (
                "POST",
                "/v1/dns-cache/purge-expired",
                "dns-cache purge-expired takes no query or body",
            ),
        ] {
            let body_text = if target.contains('?') { "" } else { "{}" };
            let response = send(addr, method, target, AUTH, body_text).await;
            let text = response_text(&response);
            assert!(text.starts_with("HTTP/1.1 400 Bad Request"), "{text}");
            let json = body(&response);
            assert_eq!(json["error"]["code"], "INVALID_REQUEST");
            assert_eq!(json["error"]["message"], message);
            assert!(json.get("data").is_none());
        }
        // Rejected requests did not clear or replace the live resolver.
        let mut still_invalidated = snapshot(1);
        still_invalidated["invalidations"] = json!(1);
        assert_eq!(
            body(&send(addr, "GET", "/v1/dns-cache", AUTH, "").await)["data"],
            still_invalidated
        );

        // A successful reload replaces the per-generation counters/bounds.
        let reloaded = CACHE_YAML.replace("max-ttl: 30", "max-ttl: 25");
        assert_eq!(engine.reload_config(&reloaded).unwrap().generation, 2);
        let response = send(addr, "GET", "/v1/dns-cache", AUTH, "").await;
        assert_eq!(body(&response), json!({"ok": true, "data": snapshot(2)}));
        let response = send(addr, "POST", "/v1/dns-cache/purge-expired", AUTH, "").await;
        assert!(response_text(&response).starts_with("HTTP/1.1 200 OK"));
        assert_eq!(body(&response), json!({"ok": true, "data": {"removed": 0}}));
        let response = send(addr, "POST", "/v1/dns-cache/clear", AUTH, "").await;
        assert_eq!(
            body(&response),
            json!({"ok": true, "data": {"cleared": true}})
        );
        let mut second_invalidated = snapshot(2);
        second_invalidated["invalidations"] = json!(1);
        assert_eq!(
            body(&send(addr, "GET", "/v1/dns-cache", AUTH, "").await)["data"],
            second_invalidated
        );
        assert_eq!(
            body(&send(addr, "POST", "/v1/dns-cache/purge-expired", AUTH, "").await),
            json!({"ok": true, "data": {"removed": 0}})
        );
        assert_eq!(
            body(&send(addr, "GET", "/v1/dns-cache", AUTH, "").await)["data"],
            second_invalidated
        );

        engine.stop().await;
        assert_eq!(
            body(&send(addr, "GET", "/v1/dns-cache", AUTH, "").await),
            json!({"ok": true, "data": null})
        );
        assert_eq!(
            body(&send(addr, "POST", "/v1/dns-cache/clear", AUTH, "").await),
            json!({"ok": true, "data": {"cleared": false}})
        );
        assert_eq!(
            body(&send(addr, "POST", "/v1/dns-cache/purge-expired", AUTH, "").await),
            json!({"ok": true, "data": {"removed": null}})
        );
        server.shutdown().await;
    }

    #[tokio::test]
    async fn legacy_control_rejects_dns_cache_surfaces_without_hiding_auth_errors() {
        let (server, engine, _mixed) = harness().await;
        let addr = server.local_addr();
        for headers in ["", "Authorization: Bearer wrong-token\r\n"] {
            let response = send(addr, "GET", "/v1/dns-cache", headers, "").await;
            assert!(response_text(&response).starts_with("HTTP/1.1 401 Unauthorized"));
            let response = send(addr, "POST", "/v1/dns-cache/purge-expired", headers, "").await;
            let text = response_text(&response);
            assert!(text.starts_with("HTTP/1.1 401 Unauthorized"), "{text}");
            assert!(body(&response).get("data").is_none());
        }
        // Query/body validation precedes the legacy backend error, but never
        // precedes bearer authentication (checked above).
        let response = send(
            addr,
            "POST",
            "/v1/dns-cache/purge-expired?force=1",
            AUTH,
            "{}",
        )
        .await;
        let text = response_text(&response);
        assert!(text.starts_with("HTTP/1.1 400 Bad Request"), "{text}");
        let json = body(&response);
        assert_eq!(json["ok"], false);
        assert_eq!(json["error"]["code"], "INVALID_REQUEST");
        assert_eq!(
            json["error"]["message"],
            "dns-cache purge-expired takes no query or body"
        );
        assert!(json.get("data").is_none());
        assert!(!text.contains(TOKEN));
        for (method, target, message, allow) in [
            (
                "GET",
                "/v1/dns-cache",
                "DNS cache observations require yone-profile: full-v2",
                "GET",
            ),
            (
                "POST",
                "/v1/dns-cache/clear",
                "DNS cache invalidation requires yone-profile: full-v2",
                "POST",
            ),
            (
                "POST",
                "/v1/dns-cache/purge-expired",
                "DNS cache expiration purge requires yone-profile: full-v2",
                "POST",
            ),
        ] {
            let response = send(addr, method, target, AUTH, "").await;
            let text = response_text(&response);
            assert!(text.starts_with("HTTP/1.1 409 Conflict"), "{text}");
            let json = body(&response);
            assert_eq!(json["ok"], false);
            assert_eq!(json["error"]["code"], "UNSUPPORTED_PROFILE_FEATURE");
            assert_eq!(json["error"]["message"], message);
            assert!(json.get("data").is_none());
            assert!(text.contains("Cache-Control: no-store\r\n"));
            assert!(!text.contains(TOKEN));
            let wrong_method = if allow == "GET" { "POST" } else { "GET" };
            let response = send(addr, wrong_method, target, AUTH, "").await;
            assert!(response_text(&response).starts_with("HTTP/1.1 405 Method Not Allowed"));
        }
        assert!(!engine.is_full());
        server.shutdown().await;
    }
    const PROBE_PATH: &str = "/probe-secret-marker";
    const PROBE_SENTINEL: &str = "health-url-sentinel";
    const PROBE_BODY: &str = r#"{"group":"Auto"}"#;

    fn probe_control_config(port: u16) -> String {
        format!(
            concat!(
                "yone-profile: full-v2\n",
                "mode: rule\n",
                "mixed-port: 0\n",
                "bind-address: 127.0.0.1\n",
                "log-level: info\n",
                "proxies:\n",
                "  - {{name: loop-node, type: http, server: 127.0.0.1, port: {port}}}\n",
                "proxy-groups:\n",
                "  - {{name: Manual, type: select, proxies: [loop-node]}}\n",
                "  - {{name: Auto, type: url-test, proxies: [loop-node], url: \"http://127.0.0.1:{port}{path}?sentinel={secret}\", interval: {interval}, timeout: 30, tolerance: 0, lazy: false, method: HEAD}}\n",
                "rules:\n",
                "  - MATCH,DIRECT\n"
            ),
            port = port,
            interval = 3600,
            path = PROBE_PATH,
            secret = PROBE_SENTINEL,
        )
    }

    fn read_probe_line(stream: &mut std::net::TcpStream) -> Option<String> {
        stream.set_read_timeout(Some(Duration::from_secs(2))).ok()?;
        let mut buffer = Vec::new();
        let mut chunk = [0_u8; 1024];
        while buffer.len() < 16 * 1024 {
            let count = stream.read(&mut chunk).ok()?;
            if count == 0 {
                return None;
            }
            buffer.extend_from_slice(&chunk[..count]);
            if let Some(position) = buffer.windows(4).position(|window| window == b"\r\n\r\n") {
                let head = std::str::from_utf8(&buffer[..position]).ok()?;
                return head.lines().next().map(str::to_owned);
            }
        }
        None
    }

    fn write_probe_status(stream: &mut std::net::TcpStream, status: u16) -> bool {
        let reason = match status {
            200 => "OK",
            503 => "Service Unavailable",
            _ => "Unknown",
        };
        let response =
            format!("HTTP/1.1 {status} {reason}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        stream.write_all(response.as_bytes()).is_ok() && stream.flush().is_ok()
    }

    fn write_probe_established(stream: &mut std::net::TcpStream) -> bool {
        stream
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .is_ok()
            && stream.flush().is_ok()
    }

    /// Loopback peer that answers both the named HTTP upstream CONNECT and the
    /// subsequent HEAD probe. An optional one-shot gate holds the probe reply so
    /// tests can keep one real round in flight and exercise control waiters.
    struct ProbeHealth {
        addr: SocketAddr,
        status: Arc<AtomicU16>,
        hits: Arc<AtomicUsize>,
        methods: Arc<Mutex<Vec<String>>>,
        gate: Option<Arc<(Mutex<bool>, Condvar)>>,
        stop: Arc<AtomicBool>,
        worker: Option<JoinHandle<()>>,
    }

    impl ProbeHealth {
        fn start(status: u16, gated: bool) -> Self {
            let listener = StdTcpListener::bind("127.0.0.1:0").unwrap();
            listener.set_nonblocking(true).unwrap();
            let addr = listener.local_addr().unwrap();
            let status = Arc::new(AtomicU16::new(status));
            let hits = Arc::new(AtomicUsize::new(0));
            let methods = Arc::new(Mutex::new(Vec::new()));
            let gate = gated.then(|| Arc::new((Mutex::new(false), Condvar::new())));
            let stop = Arc::new(AtomicBool::new(false));
            let observed_status = Arc::clone(&status);
            let observed_hits = Arc::clone(&hits);
            let observed_methods = Arc::clone(&methods);
            let observed_gate = gate.clone();
            let halt = Arc::clone(&stop);
            let worker = thread::spawn(move || {
                while !halt.load(Ordering::Acquire) {
                    match listener.accept() {
                        Ok((mut stream, _)) => {
                            let _ = stream.set_nonblocking(false);
                            let Some(connect) = read_probe_line(&mut stream) else {
                                continue;
                            };
                            if !connect.starts_with("CONNECT ")
                                || !write_probe_established(&mut stream)
                            {
                                continue;
                            }
                            let Some(line) = read_probe_line(&mut stream) else {
                                continue;
                            };
                            observed_hits.fetch_add(1, Ordering::AcqRel);
                            observed_methods.lock().unwrap().push(line);
                            if let Some(gate) = &observed_gate {
                                let (lock, ready) = &**gate;
                                let released = lock.lock().unwrap();
                                let _unused = ready
                                    .wait_while(released, |released| {
                                        !*released && !halt.load(Ordering::Acquire)
                                    })
                                    .unwrap();
                                if halt.load(Ordering::Acquire) {
                                    break;
                                }
                            }
                            let _ = write_probe_status(
                                &mut stream,
                                observed_status.load(Ordering::Acquire),
                            );
                        }
                        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(2));
                        }
                        Err(_) => break,
                    }
                }
            });
            Self {
                addr,
                status,
                hits,
                methods,
                gate,
                stop,
                worker: Some(worker),
            }
        }

        fn set_status(&self, status: u16) {
            self.status.store(status, Ordering::Release);
        }

        fn hits(&self) -> usize {
            self.hits.load(Ordering::Acquire)
        }

        fn method_lines(&self) -> Vec<String> {
            self.methods.lock().unwrap().clone()
        }

        fn release(&self) {
            if let Some(gate) = &self.gate {
                let (lock, ready) = &**gate;
                *lock.lock().unwrap() = true;
                ready.notify_all();
            }
        }
    }

    impl Drop for ProbeHealth {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Release);
            self.release();
            if let Some(worker) = self.worker.take() {
                let _ = worker.join();
            }
        }
    }

    fn assert_control_error(response: &[u8], status_line: &str, code: &str, message: &str) {
        let text = response_text(response);
        assert!(text.starts_with(&format!("{status_line}\r\n")), "{text}");
        assert!(text.contains("Cache-Control: no-store\r\n"), "{text}");
        assert!(
            text.contains("Content-Type: application/json; charset=utf-8\r\n"),
            "{text}"
        );
        let json = body(response);
        assert_eq!(json["ok"], false);
        assert_eq!(json["error"]["code"], code);
        assert_eq!(json["error"]["message"], message);
        assert_eq!(json["error"].as_object().unwrap().len(), 2);
        assert!(json.get("data").is_none());
        assert_eq!(json.as_object().unwrap().len(), 2);
    }

    fn successful_probe_data(response: &[u8]) -> Value {
        let text = response_text(response);
        assert!(text.starts_with("HTTP/1.1 200 OK\r\n"), "{text}");
        assert!(text.contains("Cache-Control: no-store\r\n"), "{text}");
        assert!(
            text.contains("Content-Type: application/json; charset=utf-8\r\n"),
            "{text}"
        );
        for private in [
            TOKEN,
            PROBE_PATH.trim_start_matches('/'),
            PROBE_SENTINEL,
            "127.0.0.1",
            "password",
            "username",
            "intervalSeconds",
        ] {
            assert!(!text.contains(private), "probe response leaked {private}");
        }
        let json = body(response);
        assert_eq!(json["ok"], true);
        assert_eq!(json.as_object().unwrap().len(), 2);
        let data = json["data"].as_object().expect("probe data object").clone();
        assert_eq!(data.len(), 3);
        assert_eq!(data["kind"], "url-test");
        assert!(data["completed_rounds"].as_u64().is_some());
        let nodes = data["nodes"].as_object().unwrap();
        assert_eq!(nodes.len(), 1);
        let node = nodes["loop-node"].as_object().unwrap();
        let keys: std::collections::BTreeSet<&str> = node.keys().map(String::as_str).collect();
        assert_eq!(
            keys.into_iter().collect::<Vec<_>>(),
            vec![
                "alive",
                "attempts",
                "consecutive_failures",
                "latency_ms",
                "outcome",
            ]
        );
        Value::Object(data)
    }

    #[tokio::test]
    async fn probe_control_is_authenticated_strict_and_refreshes_sanitized_health() {
        let peer = ProbeHealth::start(200, false);
        let config = probe_control_config(peer.addr.port());
        let engine = RuntimeEngine::from_config(yone_core::parse_config(&config).unwrap());
        assert!(engine.is_full());
        let server = ControlServer::start(
            engine.clone(),
            "127.0.0.1:0".parse().unwrap(),
            TOKEN.to_owned(),
        )
        .await
        .unwrap();
        let addr = server.local_addr();
        let target = "/v1/groups/probe";

        // Authentication precedes method, media, body and engine dispatch.
        for headers in ["", "Authorization: Bearer wrong-token\r\n"] {
            for method in ["POST", "GET"] {
                let response = send(addr, method, target, headers, PROBE_BODY).await;
                let message = if headers.is_empty() {
                    "a bearer token is required"
                } else {
                    "a valid bearer token is required"
                };
                assert_control_error(
                    &response,
                    "HTTP/1.1 401 Unauthorized",
                    "UNAUTHORIZED",
                    message,
                );
                let text = response_text(&response);
                assert!(!text.contains(TOKEN));
                assert!(!text.contains("probe-secret-marker"));
            }
        }

        // Request-shape errors remain stable even with valid bearer and while
        // the full-v2 engine is stopped. None reaches a probe runtime or peer.
        let response = send(addr, "GET", target, AUTH_JSON, "").await;
        let text = response_text(&response);
        assert!(
            text.starts_with("HTTP/1.1 405 Method Not Allowed"),
            "{text}"
        );
        assert!(text.contains("Allow: POST\r\n"), "{text}");
        assert_control_error(
            &response,
            "HTTP/1.1 405 Method Not Allowed",
            "METHOD_NOT_ALLOWED",
            "method is not allowed for this endpoint",
        );
        let response = send(
            addr,
            "POST",
            "/v1/groups/probe?force=1",
            AUTH_JSON,
            PROBE_BODY,
        )
        .await;
        assert_control_error(
            &response,
            "HTTP/1.1 400 Bad Request",
            "INVALID_REQUEST",
            "probe takes no query",
        );
        let response = send(addr, "POST", target, AUTH, PROBE_BODY).await;
        assert_control_error(
            &response,
            "HTTP/1.1 415 Unsupported Media Type",
            "UNSUPPORTED_MEDIA_TYPE",
            "a content type is required",
        );
        let response = send(addr, "POST", target, AUTH_YAML, PROBE_BODY).await;
        assert_control_error(
            &response,
            "HTTP/1.1 415 Unsupported Media Type",
            "UNSUPPORTED_MEDIA_TYPE",
            "probe requires application/json",
        );

        let mut oversized = PROBE_BODY.to_owned();
        oversized.push_str(&" ".repeat(MAX_ACTION_BODY_BYTES + 1 - oversized.len()));
        assert_eq!(oversized.len(), MAX_ACTION_BODY_BYTES + 1);
        let response = send(addr, "POST", target, AUTH_JSON, &oversized).await;
        let text = response_text(&response);
        assert!(text.starts_with("HTTP/1.1 413 Payload Too Large"), "{text}");
        assert_control_error(
            &response,
            "HTTP/1.1 413 Payload Too Large",
            "PAYLOAD_TOO_LARGE",
            "request body exceeds the byte limit",
        );

        for malformed in [
            String::new(),
            "{}".to_owned(),
            r#"{"group":1}"#.to_owned(),
            r#"{"group":"Auto","extra":"probe-secret-marker"}"#.to_owned(),
            r#"{"group":"Auto","member":"loop-node"}"#.to_owned(),
            r#"{"group":"Auto","group":"Manual"}"#.to_owned(),
            r#"["Auto"]"#.to_owned(),
            r#"{"group":"probe-secret-marker""#.to_owned(),
            r#"{"group":"Auto"} trailing"#.to_owned(),
        ] {
            let response = send(addr, "POST", target, AUTH_JSON, &malformed).await;
            let text = response_text(&response);
            assert!(
                text.starts_with("HTTP/1.1 400 Bad Request"),
                "{malformed:?}: {text}"
            );
            assert!(!text.contains("probe-secret-marker"), "{text}");
            assert_control_error(
                &response,
                "HTTP/1.1 400 Bad Request",
                "INVALID_REQUEST",
                "probe JSON must contain only a string group field",
            );
        }
        for invalid_group in [
            json!({"group": ""}).to_string(),
            json!({"group": "x".repeat(MAX_CONTROL_IDENTIFIER_BYTES + 1)}).to_string(),
            json!({"group": "Auto\n"}).to_string(),
            json!({"group": "Auto\u{7f}"}).to_string(),
        ] {
            let response = send(addr, "POST", target, AUTH_JSON, &invalid_group).await;
            assert_control_error(
                &response,
                "HTTP/1.1 400 Bad Request",
                "INVALID_REQUEST",
                "group must be 1 to 64 UTF-8 bytes without control characters",
            );
        }

        let response = send(addr, "POST", target, AUTH_JSON_CHARSET, PROBE_BODY).await;
        assert_control_error(
            &response,
            "HTTP/1.1 409 Conflict",
            "GROUP_HEALTH_UNAVAILABLE",
            "no active automatic-group probe runtime is available for this generation",
        );
        assert!(!response_text(&response).contains(TOKEN));
        assert_eq!(peer.hits(), 0);

        // Once published, a body of exactly 4096 bytes and the charset media
        // parameter are accepted. The first request either joins the initial
        // scheduled round or starts the next one; no extra probe is fabricated.
        engine.start().await.unwrap();
        let exact = format!(
            "{PROBE_BODY}{}",
            " ".repeat(MAX_ACTION_BODY_BYTES - PROBE_BODY.len())
        );
        assert_eq!(exact.len(), MAX_ACTION_BODY_BYTES);
        let response = send(addr, "POST", target, AUTH_JSON_CHARSET, &exact).await;
        let first = successful_probe_data(&response);
        let first_rounds = first["completed_rounds"].as_u64().unwrap();
        assert!(first_rounds >= 1);
        assert_eq!(peer.hits() as u64, first_rounds);
        assert_eq!(first["nodes"]["loop-node"]["alive"], true);
        assert_eq!(first["nodes"]["loop-node"]["outcome"], "HEALTH_OK");
        assert!(first["nodes"]["loop-node"]["latency_ms"].is_u64());
        assert_eq!(first["nodes"]["loop-node"]["attempts"], first_rounds);
        assert_eq!(first["nodes"]["loop-node"]["consecutive_failures"], 0);
        let lines = peer.method_lines();
        assert_eq!(lines.len() as u64, first_rounds);
        assert!(
            lines.iter().all(|line| line.starts_with("HEAD ")),
            "{lines:?}"
        );
        assert!(lines[0].contains("probe-secret-marker?sentinel=health-url-sentinel"));

        // The long interval is not waited on: an explicit request runs the next
        // round, commits it, and returns the updated sanitized snapshot.
        let response = send(addr, "POST", target, AUTH_JSON, PROBE_BODY).await;
        let second = successful_probe_data(&response);
        let second_rounds = first_rounds + 1;
        assert_eq!(second["completed_rounds"], second_rounds);
        assert_eq!(peer.hits() as u64, second_rounds);
        assert_eq!(second["nodes"]["loop-node"]["alive"], true);
        assert_eq!(second["nodes"]["loop-node"]["outcome"], "HEALTH_OK");
        assert_eq!(second["nodes"]["loop-node"]["attempts"], second_rounds);
        assert_eq!(second["nodes"]["loop-node"]["consecutive_failures"], 0);

        // A committed probe failure is still a successful control call: the
        // caller sees the typed, sanitized snapshot rather than a generic 5xx.
        peer.set_status(503);
        let response = send(addr, "POST", target, AUTH_JSON_CHARSET, PROBE_BODY).await;
        let failed = successful_probe_data(&response);
        let failed_rounds = second_rounds + 1;
        assert_eq!(failed["completed_rounds"], failed_rounds);
        assert_eq!(peer.hits() as u64, failed_rounds);
        assert_eq!(failed["nodes"]["loop-node"]["alive"], false);
        assert!(failed["nodes"]["loop-node"]["latency_ms"].is_null());
        assert_eq!(
            failed["nodes"]["loop-node"]["outcome"],
            "HEALTH_HTTP_UNEXPECTED_STATUS"
        );
        assert_eq!(failed["nodes"]["loop-node"]["attempts"], failed_rounds);
        assert_eq!(failed["nodes"]["loop-node"]["consecutive_failures"], 1);

        peer.set_status(200);
        let response = send(addr, "POST", target, AUTH_JSON, PROBE_BODY).await;
        let recovered = successful_probe_data(&response);
        let recovered_rounds = failed_rounds + 1;
        assert_eq!(recovered["completed_rounds"], recovered_rounds);
        assert_eq!(peer.hits() as u64, recovered_rounds);
        assert_eq!(recovered["nodes"]["loop-node"]["alive"], true);
        assert!(recovered["nodes"]["loop-node"]["latency_ms"].is_u64());
        assert_eq!(recovered["nodes"]["loop-node"]["outcome"], "HEALTH_OK");
        assert_eq!(
            recovered["nodes"]["loop-node"]["attempts"],
            recovered_rounds
        );
        assert_eq!(recovered["nodes"]["loop-node"]["consecutive_failures"], 0);

        // Missing names, manual groups and untrimmed spellings do not trigger
        // a probe; their input is not echoed and only a fixed error is exposed.
        for group in [
            "missing",
            "Manual",
            "loop-node",
            " Auto",
            "legacy-unknown-health-sentinel",
        ] {
            let payload = json!({"group": group}).to_string();
            let response = send(addr, "POST", target, AUTH_JSON, &payload).await;
            let text = response_text(&response);
            assert!(!text.contains("legacy-unknown-health-sentinel"), "{text}");
            assert!(!text.contains(group.trim()), "{text}");
            assert_control_error(
                &response,
                "HTTP/1.1 404 Not Found",
                "GROUP_NOT_FOUND",
                "no automatic group with this name is configured in this generation",
            );
        }
        assert_eq!(peer.hits() as u64, recovered_rounds);

        // Stopping retires the probe runtime without stopping the control
        // listener. Further calls fail closed and cannot reach the old peer.
        engine.stop().await;
        let response = send(addr, "POST", target, AUTH_JSON, PROBE_BODY).await;
        assert_control_error(
            &response,
            "HTTP/1.1 409 Conflict",
            "GROUP_HEALTH_UNAVAILABLE",
            "no active automatic-group probe runtime is available for this generation",
        );
        assert_eq!(peer.hits() as u64, recovered_rounds);
        server.shutdown().await;
    }

    #[tokio::test]
    async fn probe_control_busy_is_sanitized_and_waiters_coalesce_into_one_round() {
        let peer = ProbeHealth::start(200, true);
        let config = probe_control_config(peer.addr.port());
        let engine = RuntimeEngine::from_config(yone_core::parse_config(&config).unwrap());
        let server = ControlServer::start(
            engine.clone(),
            "127.0.0.1:0".parse().unwrap(),
            TOKEN.to_owned(),
        )
        .await
        .unwrap();
        let addr = server.local_addr();
        engine.start().await.unwrap();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(4);
        while peer.hits() == 0 {
            assert!(
                tokio::time::Instant::now() < deadline,
                "initial probe did not reach the gated loopback peer"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(peer.hits(), 1);
        assert_eq!(engine.health().unwrap().groups["Auto"].completed_rounds, 0);

        // The initial scheduled round is held in flight. Sixteen authorized
        // HTTP calls queue behind it; the seventeenth gets a bounded 429.
        let mut tasks = JoinSet::new();
        for _ in 0..=MAX_ON_DEMAND_PROBES_PER_GROUP {
            tasks.spawn(async move {
                send(addr, "POST", "/v1/groups/probe", AUTH_JSON, PROBE_BODY).await
            });
        }
        let busy = tokio::time::timeout(Duration::from_secs(3), tasks.join_next())
            .await
            .expect("one waiter must be rejected promptly")
            .unwrap()
            .unwrap();
        let busy_text = response_text(&busy);
        assert!(
            busy_text.starts_with("HTTP/1.1 429 Too Many Requests\r\n"),
            "{busy_text}"
        );
        assert_control_error(
            &busy,
            "HTTP/1.1 429 Too Many Requests",
            "GROUP_HEALTH_BUSY",
            "the on-demand probe queue for this group is full; retry after an in-flight round completes",
        );
        assert!(!busy_text.contains(TOKEN));
        assert!(!busy_text.contains("probe-secret-marker"));
        assert_eq!(tasks.len(), MAX_ON_DEMAND_PROBES_PER_GROUP);
        assert!(
            tokio::time::timeout(Duration::from_millis(120), tasks.join_next())
                .await
                .is_err(),
            "remaining waiters must stay pending while the peer is gated"
        );
        assert_eq!(peer.hits(), 1);
        assert_eq!(engine.health().unwrap().groups["Auto"].completed_rounds, 0);

        // Releasing one response lets the single in-flight round commit once
        // and answer every queued request with the same sanitized snapshot.
        peer.release();
        let mut responses = Vec::new();
        tokio::time::timeout(Duration::from_secs(5), async {
            while let Some(joined) = tasks.join_next().await {
                responses.push(joined.unwrap());
            }
        })
        .await
        .expect("coalesced waiters must finish after the round commits");
        assert_eq!(responses.len(), MAX_ON_DEMAND_PROBES_PER_GROUP);
        let expected = json!({
            "kind": "url-test",
            "completed_rounds": 1,
            "nodes": {
                "loop-node": {
                    "alive": true,
                    "attempts": 1,
                    "consecutive_failures": 0,
                    "outcome": "HEALTH_OK",
                    "latency_ms": null,
                }
            }
        });
        let mut shared: Option<Value> = None;
        for response in &responses {
            let data = successful_probe_data(response);
            assert!(data["nodes"]["loop-node"]["latency_ms"].is_u64());
            for (key, value) in expected.as_object().unwrap() {
                if key == "nodes" {
                    let observed = data["nodes"]["loop-node"].as_object().unwrap();
                    assert_eq!(observed["alive"], value["loop-node"]["alive"]);
                    assert_eq!(observed["attempts"], value["loop-node"]["attempts"]);
                    assert_eq!(
                        observed["consecutive_failures"],
                        value["loop-node"]["consecutive_failures"]
                    );
                    assert_eq!(observed["outcome"], value["loop-node"]["outcome"]);
                } else {
                    assert_eq!(data[key], *value);
                }
            }
            match &shared {
                Some(previous) => assert_eq!(&data, previous),
                None => shared = Some(data),
            }
        }
        assert_eq!(peer.hits(), 1, "coalesced waiters must share one probe");
        assert_eq!(peer.method_lines().len(), 1);
        assert_eq!(engine.health().unwrap().generation, 1);
        assert_eq!(engine.health().unwrap().groups["Auto"].completed_rounds, 1);
        engine.stop().await;
        server.shutdown().await;
    }

    #[tokio::test]
    async fn probe_control_timeout_releases_the_waiter_without_cancelling_the_round() {
        let peer = ProbeHealth::start(200, true);
        let config = probe_control_config(peer.addr.port());
        let engine = RuntimeEngine::from_config(yone_core::parse_config(&config).unwrap());
        let server = ControlServer::start(
            engine.clone(),
            "127.0.0.1:0".parse().unwrap(),
            TOKEN.to_owned(),
        )
        .await
        .unwrap();
        let addr = server.local_addr();
        engine.start().await.unwrap();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(4);
        while peer.hits() == 0 {
            assert!(
                tokio::time::Instant::now() < deadline,
                "initial probe did not reach the gated loopback peer"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(peer.hits(), 1);
        assert_eq!(engine.health().unwrap().groups["Auto"].completed_rounds, 0);

        // This request joins the scheduled round already held at the peer.
        // Its configured probe timeout is thirty seconds, so the existing
        // ten-second control deadline answers the caller first with a fixed
        // 408. Dropping that waiter must not cancel the probe round.
        let started = tokio::time::Instant::now();
        let response = send(addr, "POST", "/v1/groups/probe", AUTH_JSON, PROBE_BODY).await;
        let elapsed = started.elapsed();
        assert!(
            elapsed >= Duration::from_secs(9) && elapsed < Duration::from_secs(14),
            "unexpected timeout response latency: {elapsed:?}"
        );
        assert_control_error(
            &response,
            "HTTP/1.1 408 Request Timeout",
            "REQUEST_TIMEOUT",
            "request timed out",
        );
        let text = response_text(&response);
        assert!(!text.contains(TOKEN));
        assert!(!text.contains("probe-secret-marker"));
        assert_eq!(peer.hits(), 1, "the timed-out caller must not add a probe");
        assert_eq!(engine.health().unwrap().groups["Auto"].completed_rounds, 0);

        // Releasing the held reply lets the original round commit even though
        // its only waiter is gone. A later explicit request can then wake a new
        // round through the same bounded queue.
        peer.release();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            let health = engine.health().unwrap();
            if health.groups["Auto"].completed_rounds == 1 {
                assert_eq!(health.generation, 1);
                assert_eq!(peer.hits(), 1);
                assert_eq!(health.groups["Auto"].nodes["loop-node"].attempts, 1);
                assert!(health.groups["Auto"].nodes["loop-node"].alive);
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "the timed-out caller cancelled the in-flight probe round"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let response = send(addr, "POST", "/v1/groups/probe", AUTH_JSON, PROBE_BODY).await;
        let data = successful_probe_data(&response);
        assert_eq!(data["completed_rounds"], 2);
        assert_eq!(data["nodes"]["loop-node"]["attempts"], 2);
        assert_eq!(data["nodes"]["loop-node"]["consecutive_failures"], 0);
        assert_eq!(data["nodes"]["loop-node"]["alive"], true);
        assert_eq!(data["nodes"]["loop-node"]["outcome"], "HEALTH_OK");
        assert!(data["nodes"]["loop-node"]["latency_ms"].is_u64());
        assert_eq!(peer.hits(), 2);
        assert_eq!(peer.method_lines().len(), 2);
        engine.stop().await;
        server.shutdown().await;
    }

    #[tokio::test]
    async fn probe_control_legacy_rejects_without_hiding_auth_or_shape_errors() {
        let (server, engine, _mixed) = harness().await;
        let addr = server.local_addr();
        let target = "/v1/groups/probe";
        let payload = r#"{"group":"legacy-unknown-health-sentinel"}"#;

        for headers in ["", "Authorization: Bearer wrong-token\r\n"] {
            let response = send(addr, "POST", target, headers, payload).await;
            let message = if headers.is_empty() {
                "a bearer token is required"
            } else {
                "a valid bearer token is required"
            };
            let text = response_text(&response);
            assert!(!text.contains(TOKEN));
            assert!(!text.contains("legacy-unknown-health-sentinel"));
            assert_control_error(
                &response,
                "HTTP/1.1 401 Unauthorized",
                "UNAUTHORIZED",
                message,
            );
        }
        let response = send(addr, "POST", target, AUTH_JSON, "{}").await;
        assert_control_error(
            &response,
            "HTTP/1.1 400 Bad Request",
            "INVALID_REQUEST",
            "probe JSON must contain only a string group field",
        );
        let response = send(addr, "POST", target, AUTH_YAML, payload).await;
        assert_control_error(
            &response,
            "HTTP/1.1 415 Unsupported Media Type",
            "UNSUPPORTED_MEDIA_TYPE",
            "probe requires application/json",
        );
        let response = send(addr, "GET", target, AUTH_JSON, "").await;
        let text = response_text(&response);
        assert!(
            text.starts_with("HTTP/1.1 405 Method Not Allowed"),
            "{text}"
        );
        assert!(text.contains("Allow: POST\r\n"), "{text}");
        assert_control_error(
            &response,
            "HTTP/1.1 405 Method Not Allowed",
            "METHOD_NOT_ALLOWED",
            "method is not allowed for this endpoint",
        );
        let response = send(addr, "POST", target, AUTH_JSON, payload).await;
        let text = response_text(&response);
        assert!(!text.contains(TOKEN));
        assert!(!text.contains("legacy-unknown-health-sentinel"));
        assert_control_error(
            &response,
            "HTTP/1.1 409 Conflict",
            "UNSUPPORTED_PROFILE_FEATURE",
            "on-demand health probing requires yone-profile: full-v2",
        );
        assert!(!engine.is_full());
        match engine.status() {
            RuntimeStatus::Legacy(status) => assert_eq!(status.state, "running"),
            RuntimeStatus::Full(_) => panic!("legacy fixture selected full engine"),
        }
        engine.stop().await;
        server.shutdown().await;
    }

    #[tokio::test]
    async fn selective_dns_invalidation_control_is_authenticated_strict_and_tracks_published_generations(
    ) {
        const INVALIDATE_YAML: &str = concat!(
            "yone-profile: full-v2\n",
            "mode: rule\n",
            "mixed-port: 0\n",
            "bind-address: 127.0.0.1\n",
            "log-level: info\n",
            "proxies:\n",
            "  - {name: alpha, type: http, server: 127.0.0.1, port: 18080, username: synthetic-user, password: selective-control-secret-sentinel}\n",
            "dns:\n",
            "  enable: true\n",
            "  ipv6: false\n",
            "  nameserver:\n",
            "    - udp://127.0.0.1:9\n",
            "  cache:\n",
            "    enabled: true\n",
            "    max-entries: 4\n",
            "    min-ttl: 1\n",
            "    max-ttl: 30\n",
            "    negative-ttl: 10\n",
            "rules:\n",
            "  - MATCH,DIRECT\n",
        );
        const INVALID: &str = "DNS cache invalidation requires a valid non-root ASCII lookup host without wildcard labels";
        const SHAPE: &str = "dns-cache invalidate JSON must contain only a string host field";
        fn snapshot(generation: u64, invalidations: u64) -> Value {
            json!({
                "generation": generation,
                "entries": 0,
                "max_entries": 4,
                "hits": 0,
                "misses": 0,
                "negative_hits": 0,
                "insertions": 0,
                "evictions": 0,
                "expired": 0,
                "invalidations": invalidations,
                "stale_fills_dropped": 0,
            })
        }
        let engine = RuntimeEngine::from_config(yone_core::parse_config(INVALIDATE_YAML).unwrap());
        assert!(engine.is_full());
        let server = ControlServer::start(
            engine.clone(),
            "127.0.0.1:0".parse().unwrap(),
            TOKEN.to_owned(),
        )
        .await
        .unwrap();
        let addr = server.local_addr();
        let target = "/v1/dns-cache/invalidate";
        let valid = r#"{"host":"alpha.cache.invalid"}"#;

        // Authentication precedes method and body validation. Failed attempts
        // reveal neither the token nor the submitted hostname.
        for (headers, message) in [
            ("", "a bearer token is required"),
            (
                "Authorization: Bearer wrong-token\r\n",
                "a valid bearer token is required",
            ),
        ] {
            for method in ["POST", "GET"] {
                let response = send(addr, method, target, headers, valid).await;
                assert_control_error(
                    &response,
                    "HTTP/1.1 401 Unauthorized",
                    "UNAUTHORIZED",
                    message,
                );
                let text = response_text(&response);
                assert!(!text.contains(TOKEN));
                assert!(!text.contains("alpha.cache.invalid"));
            }
        }

        // A stopped full-v2 engine has no published resolver: a valid host is
        // a successful no-op, while an invalid host is still a bad request.
        let response = send(addr, "POST", target, AUTH_JSON, valid).await;
        let text = response_text(&response);
        assert!(text.starts_with("HTTP/1.1 200 OK"), "{text}");
        assert!(text.contains("Cache-Control: no-store\r\n"), "{text}");
        assert_eq!(
            body(&response),
            json!({"ok": true, "data": {"invalidated": false}})
        );
        let response = send(
            addr,
            "POST",
            target,
            AUTH_JSON,
            r#"{"host":"*.stopped-echo-sentinel.invalid"}"#,
        )
        .await;
        assert_control_error(
            &response,
            "HTTP/1.1 400 Bad Request",
            "INVALID_DNS_HOST",
            INVALID,
        );
        assert!(!response_text(&response).contains("stopped-echo-sentinel"));
        match engine.status() {
            RuntimeStatus::Full(status) => assert_eq!(status.state, "stopped"),
            RuntimeStatus::Legacy(_) => panic!("full fixture selected legacy engine"),
        }

        engine.start().await.unwrap();
        let response = send(addr, "GET", "/v1/dns-cache", AUTH, "").await;
        assert_eq!(body(&response), json!({"ok": true, "data": snapshot(1, 0)}));

        // Canonical spelling is accepted from a padded JSON object with a
        // charset parameter; the sanitized result contains only one boolean.
        let response = send(
            addr,
            "POST",
            target,
            AUTH_JSON_CHARSET,
            r#"  { "host" : "ALPHA.CACHE.INVALID." }  "#,
        )
        .await;
        let text = response_text(&response);
        assert!(text.starts_with("HTTP/1.1 200 OK"), "{text}");
        assert!(text.contains("Cache-Control: no-store\r\n"), "{text}");
        assert_eq!(
            body(&response),
            json!({"ok": true, "data": {"invalidated": true}})
        );
        let lower = text.to_ascii_lowercase();
        for private in [
            TOKEN,
            "selective-control-secret-sentinel",
            "synthetic-user",
            "127.0.0.1:9",
            "alpha.cache.invalid",
        ] {
            assert!(!lower.contains(&private.to_ascii_lowercase()), "{text}");
        }
        let response = send(
            addr,
            "POST",
            target,
            AUTH_JSON,
            r#"{"host":"beta.cache.invalid"}"#,
        )
        .await;
        assert_eq!(
            body(&response),
            json!({"ok": true, "data": {"invalidated": true}})
        );
        let observed = body(&send(addr, "GET", "/v1/dns-cache", AUTH, "").await);
        assert_eq!(
            observed,
            json!({"ok": true, "data": snapshot(1, 2)}),
            "canonical-name and absent-entry invalidations both advance the aggregate counter"
        );

        // Invalid lookup names keep the exact sanitized runtime diagnostic and
        // never advance counters or echo attacker-controlled text.
        for host in [
            "",
            ".",
            "*.invalid-echo-sentinel",
            "alpha.*.invalid-echo-sentinel",
            "alpha..invalid-echo-sentinel",
            "invalid echo sentinel",
            "无效.invalid-echo-sentinel",
        ] {
            let payload = json!({"host": host}).to_string();
            let response = send(addr, "POST", target, AUTH_JSON, &payload).await;
            assert_control_error(
                &response,
                "HTTP/1.1 400 Bad Request",
                "INVALID_DNS_HOST",
                INVALID,
            );
            let text = response_text(&response);
            assert!(!text.contains("invalid-echo-sentinel"), "{text}");
            assert!(!text.contains(TOKEN), "{text}");
        }
        assert_eq!(
            body(&send(addr, "GET", "/v1/dns-cache", AUTH, "").await),
            json!({"ok": true, "data": snapshot(1, 2)})
        );

        for (method, path, allow) in [
            ("GET", target, Some("POST")),
            ("PUT", target, Some("POST")),
            ("POST", "/v1/dns-cache/invalidate?force=1", None),
        ] {
            let response = send(addr, method, path, AUTH_JSON, valid).await;
            if let Some(allow) = allow {
                let text = response_text(&response);
                assert!(
                    text.starts_with("HTTP/1.1 405 Method Not Allowed"),
                    "{text}"
                );
                assert!(text.contains(&format!("Allow: {allow}\r\n")), "{text}");
                assert_control_error(
                    &response,
                    "HTTP/1.1 405 Method Not Allowed",
                    "METHOD_NOT_ALLOWED",
                    "method is not allowed for this endpoint",
                );
            } else {
                assert_control_error(
                    &response,
                    "HTTP/1.1 400 Bad Request",
                    "INVALID_REQUEST",
                    "dns-cache invalidate takes no query",
                );
            }
        }
        for (headers, message) in [
            (AUTH, "a content type is required"),
            (AUTH_YAML, "dns-cache invalidate requires application/json"),
        ] {
            let response = send(addr, "POST", target, headers, valid).await;
            assert_control_error(
                &response,
                "HTTP/1.1 415 Unsupported Media Type",
                "UNSUPPORTED_MEDIA_TYPE",
                message,
            );
        }
        for payload in [
            "",
            "{}",
            r#"{"host":1}"#,
            r#"{"host":null}"#,
            r#"{"host":[]}"#,
            r#"{"host":{"name":"alpha.cache.invalid"}}"#,
            r#"{"host":"alpha.cache.invalid","extra":true}"#,
            r#"{"host":"alpha.cache.invalid","host":"beta.cache.invalid"}"#,
            r#"["alpha.cache.invalid"]"#,
            r#"{"host":"alpha.cache.invalid"} trailing"#,
            r#"{"host":"#,
        ] {
            let response = send(addr, "POST", target, AUTH_JSON, payload).await;
            assert_control_error(
                &response,
                "HTTP/1.1 400 Bad Request",
                "INVALID_REQUEST",
                SHAPE,
            );
            assert!(!response_text(&response).contains("alpha.cache.invalid"));
        }
        assert_eq!(
            body(&send(addr, "GET", "/v1/dns-cache", AUTH, "").await),
            json!({"ok": true, "data": snapshot(1, 2)})
        );

        // The new action shares the 4096-byte transport limit: one byte over
        // is rejected before dispatch; an exact-size valid object succeeds and
        // advances the live counter once.
        let oversized = format!("{valid}{}", " ".repeat(4097 - valid.len()));
        assert_eq!(oversized.len(), 4097);
        let response = send(addr, "POST", target, AUTH_JSON, &oversized).await;
        assert_control_error(
            &response,
            "HTTP/1.1 413 Payload Too Large",
            "PAYLOAD_TOO_LARGE",
            "request body exceeds the byte limit",
        );
        assert_eq!(
            body(&send(addr, "GET", "/v1/dns-cache", AUTH, "").await),
            json!({"ok": true, "data": snapshot(1, 2)})
        );
        let exact = format!("{valid}{}", " ".repeat(4096 - valid.len()));
        assert_eq!(exact.len(), 4096);
        let response = send(addr, "POST", target, AUTH_JSON, &exact).await;
        assert_eq!(
            body(&response),
            json!({"ok": true, "data": {"invalidated": true}})
        );
        assert_eq!(
            body(&send(addr, "GET", "/v1/dns-cache", AUTH, "").await),
            json!({"ok": true, "data": snapshot(1, 3)})
        );

        // Aggregate clear still works independently; selective invalidation
        // advances the same counter afterwards. Reload publishes a separate
        // resolver with fresh counters under generation two.
        let response = send(addr, "POST", "/v1/dns-cache/clear", AUTH, "").await;
        assert_eq!(
            body(&response),
            json!({"ok": true, "data": {"cleared": true}})
        );
        let response = send(addr, "POST", target, AUTH_JSON, valid).await;
        assert_eq!(
            body(&response),
            json!({"ok": true, "data": {"invalidated": true}})
        );
        assert_eq!(
            body(&send(addr, "GET", "/v1/dns-cache", AUTH, "").await),
            json!({"ok": true, "data": snapshot(1, 5)})
        );
        let reloaded = INVALIDATE_YAML.replace("max-ttl: 30", "max-ttl: 25");
        assert_eq!(engine.reload_config(&reloaded).unwrap().generation, 2);
        assert_eq!(
            body(&send(addr, "GET", "/v1/dns-cache", AUTH, "").await),
            json!({"ok": true, "data": snapshot(2, 0)})
        );
        let response = send(addr, "POST", target, AUTH_JSON, valid).await;
        assert_eq!(
            body(&response),
            json!({"ok": true, "data": {"invalidated": true}})
        );
        assert_eq!(
            body(&send(addr, "GET", "/v1/dns-cache", AUTH, "").await),
            json!({"ok": true, "data": snapshot(2, 1)})
        );

        engine.stop().await;
        let response = send(addr, "POST", target, AUTH_JSON, valid).await;
        assert_eq!(
            body(&response),
            json!({"ok": true, "data": {"invalidated": false}})
        );
        let response = send(
            addr,
            "POST",
            target,
            AUTH_JSON,
            r#"{"host":"*.invalid-echo-sentinel"}"#,
        )
        .await;
        assert_control_error(
            &response,
            "HTTP/1.1 400 Bad Request",
            "INVALID_DNS_HOST",
            INVALID,
        );
        assert_eq!(
            body(&send(addr, "GET", "/v1/dns-cache", AUTH, "").await),
            json!({"ok": true, "data": null})
        );
        server.shutdown().await;
    }

    #[tokio::test]
    async fn selective_invalidation_control_legacy_rejects_without_hiding_auth_or_shape_errors() {
        const INVALID: &str = "DNS cache invalidation requires a valid non-root ASCII lookup host without wildcard labels";
        const SHAPE: &str = "dns-cache invalidate JSON must contain only a string host field";
        let (server, engine, _mixed) = harness().await;
        let addr = server.local_addr();
        let target = "/v1/dns-cache/invalidate";
        let valid = r#"{"host":"legacy-unknown-echo-sentinel.invalid"}"#;
        for (headers, message) in [
            ("", "a bearer token is required"),
            (
                "Authorization: Bearer wrong-token\r\n",
                "a valid bearer token is required",
            ),
        ] {
            let response = send(addr, "POST", target, headers, valid).await;
            assert_control_error(
                &response,
                "HTTP/1.1 401 Unauthorized",
                "UNAUTHORIZED",
                message,
            );
            assert!(!response_text(&response).contains(TOKEN));
            assert!(!response_text(&response).contains("legacy-unknown-echo-sentinel"));
        }

        // Shape, media type and method validation do not depend on the backend
        // and never report a legacy profile error instead of a bad request.
        let response = send(addr, "POST", target, AUTH_JSON, "{}").await;
        assert_control_error(
            &response,
            "HTTP/1.1 400 Bad Request",
            "INVALID_REQUEST",
            SHAPE,
        );
        let response = send(addr, "POST", target, AUTH, valid).await;
        assert_control_error(
            &response,
            "HTTP/1.1 415 Unsupported Media Type",
            "UNSUPPORTED_MEDIA_TYPE",
            "a content type is required",
        );
        let response = send(addr, "POST", target, AUTH_YAML, valid).await;
        assert_control_error(
            &response,
            "HTTP/1.1 415 Unsupported Media Type",
            "UNSUPPORTED_MEDIA_TYPE",
            "dns-cache invalidate requires application/json",
        );
        let response = send(addr, "GET", target, AUTH_JSON, valid).await;
        let text = response_text(&response);
        assert!(
            text.starts_with("HTTP/1.1 405 Method Not Allowed"),
            "{text}"
        );
        assert!(text.contains("Allow: POST\r\n"), "{text}");
        assert_control_error(
            &response,
            "HTTP/1.1 405 Method Not Allowed",
            "METHOD_NOT_ALLOWED",
            "method is not allowed for this endpoint",
        );

        // The facade validates the lookup host before rejecting legacy. Both
        // fixed errors are sanitized and never echo the submitted hostname.
        let response = send(
            addr,
            "POST",
            target,
            AUTH_JSON,
            r#"{"host":"*.legacy-invalid-echo-sentinel.invalid"}"#,
        )
        .await;
        assert_control_error(
            &response,
            "HTTP/1.1 400 Bad Request",
            "INVALID_DNS_HOST",
            INVALID,
        );
        let text = response_text(&response);
        assert!(!text.contains("legacy-invalid-echo-sentinel"));
        assert!(!text.contains(TOKEN));
        let response = send(addr, "POST", target, AUTH_JSON, valid).await;
        assert_control_error(
            &response,
            "HTTP/1.1 409 Conflict",
            "UNSUPPORTED_PROFILE_FEATURE",
            "selective DNS cache invalidation requires yone-profile: full-v2",
        );
        let text = response_text(&response);
        assert!(!text.contains("legacy-unknown-echo-sentinel"));
        assert!(!text.contains(TOKEN));
        assert!(!engine.is_full());
        match engine.status() {
            RuntimeStatus::Legacy(status) => assert_eq!(status.state, "running"),
            RuntimeStatus::Full(_) => panic!("legacy fixture selected full engine"),
        }
        engine.stop().await;
        server.shutdown().await;
    }

    #[tokio::test]
    async fn subtree_invalidation_control_is_authenticated_strict_and_tracks_published_generations()
    {
        const SUBTREE_YAML: &str = concat!(
            "yone-profile: full-v2\n",
            "mode: rule\n",
            "mixed-port: 0\n",
            "bind-address: 127.0.0.1\n",
            "log-level: info\n",
            "proxies:\n",
            "  - {name: alpha, type: http, server: 127.0.0.1, port: 18080, username: synthetic-user, password: subtree-control-secret-sentinel}\n",
            "dns:\n",
            "  enable: true\n",
            "  ipv6: false\n",
            "  nameserver:\n",
            "    - udp://127.0.0.1:9\n",
            "  cache:\n",
            "    enabled: true\n",
            "    max-entries: 4\n",
            "    min-ttl: 1\n",
            "    max-ttl: 30\n",
            "    negative-ttl: 10\n",
            "rules:\n",
            "  - MATCH,DIRECT\n",
        );
        const INVALID: &str = "DNS cache invalidation requires a valid non-root ASCII lookup host without wildcard labels";
        const SHAPE: &str =
            "dns-cache invalidate-subtree JSON must contain only a string apex field";
        fn snapshot(generation: u64, invalidations: u64) -> Value {
            json!({
                "generation": generation,
                "entries": 0,
                "max_entries": 4,
                "hits": 0,
                "misses": 0,
                "negative_hits": 0,
                "insertions": 0,
                "evictions": 0,
                "expired": 0,
                "invalidations": invalidations,
                "stale_fills_dropped": 0,
            })
        }
        let engine = RuntimeEngine::from_config(yone_core::parse_config(SUBTREE_YAML).unwrap());
        assert!(engine.is_full());
        let server = ControlServer::start(
            engine.clone(),
            "127.0.0.1:0".parse().unwrap(),
            TOKEN.to_owned(),
        )
        .await
        .unwrap();
        let addr = server.local_addr();
        let target = "/v1/dns-cache/invalidate-subtree";
        let valid = r#"{"apex":"tree.cache.invalid"}"#;

        // Authentication runs before method, query, media, body or runtime
        // dispatch and never reflects the bearer or submitted apex.
        for (headers, message) in [
            ("", "a bearer token is required"),
            (
                "Authorization: Bearer wrong-token\r\n",
                "a valid bearer token is required",
            ),
        ] {
            for method in ["POST", "GET"] {
                let response = send(addr, method, target, headers, valid).await;
                assert_control_error(
                    &response,
                    "HTTP/1.1 401 Unauthorized",
                    "UNAUTHORIZED",
                    message,
                );
                let text = response_text(&response);
                assert!(!text.contains(TOKEN));
                assert!(!text.contains("tree.cache.invalid"));
            }
        }

        // Stopped full-v2 has no published resolver. The valid canonical apex
        // is a successful no-op; invalid syntax remains a sanitized 400.
        let response = send(
            addr,
            "POST",
            target,
            AUTH_JSON,
            r#"{"apex":"TREE.CACHE.INVALID."}"#,
        )
        .await;
        let text = response_text(&response);
        assert!(text.starts_with("HTTP/1.1 200 OK"), "{text}");
        assert!(text.contains("Cache-Control: no-store\r\n"), "{text}");
        assert_eq!(
            body(&response),
            json!({"ok": true, "data": {"invalidated": false}})
        );
        let response = send(
            addr,
            "POST",
            target,
            AUTH_JSON,
            r#"{"apex":"*.stopped-subtree-echo-sentinel.invalid"}"#,
        )
        .await;
        assert_control_error(
            &response,
            "HTTP/1.1 400 Bad Request",
            "INVALID_DNS_HOST",
            INVALID,
        );
        assert!(!response_text(&response).contains("stopped-subtree-echo-sentinel"));
        match engine.status() {
            RuntimeStatus::Full(status) => assert_eq!(status.state, "stopped"),
            RuntimeStatus::Legacy(_) => panic!("full fixture selected legacy engine"),
        }

        engine.start().await.unwrap();
        assert_eq!(
            body(&send(addr, "GET", "/v1/dns-cache", AUTH, "").await),
            json!({"ok": true, "data": snapshot(1, 0)})
        );

        // Canonical spelling from a padded object and a charset parameter are
        // accepted. The response carries only the boolean and no credentials,
        // resolver endpoint, token or requested apex.
        let response = send(
            addr,
            "POST",
            target,
            AUTH_JSON_CHARSET,
            r#"  { "apex" : "TREE.CACHE.INVALID." }  "#,
        )
        .await;
        let text = response_text(&response);
        assert!(text.starts_with("HTTP/1.1 200 OK"), "{text}");
        assert!(text.contains("Cache-Control: no-store\r\n"), "{text}");
        assert_eq!(
            body(&response),
            json!({"ok": true, "data": {"invalidated": true}})
        );
        let lower = text.to_ascii_lowercase();
        for private in [
            TOKEN,
            "subtree-control-secret-sentinel",
            "synthetic-user",
            "127.0.0.1:9",
            "tree.cache.invalid",
        ] {
            assert!(!lower.contains(&private.to_ascii_lowercase()), "{text}");
        }
        let response = send(
            addr,
            "POST",
            target,
            AUTH_JSON,
            r#"{"apex":"leaf.tree.cache.invalid"}"#,
        )
        .await;
        assert_eq!(
            body(&response),
            json!({"ok": true, "data": {"invalidated": true}})
        );
        // This control fixture proves adapter wiring and counter events, not
        // entry eviction: the runtime/FFI loopback suites prove eviction.
        assert_eq!(
            body(&send(addr, "GET", "/v1/dns-cache", AUTH, "").await),
            json!({"ok": true, "data": snapshot(1, 2)})
        );

        // Root, wildcard, malformed and non-ASCII apexes keep the fixed
        // runtime diagnostic and never advance counters or echo the input.
        for apex in [
            "",
            ".",
            "..",
            "*.invalid-subtree-echo-sentinel",
            "tree.*.invalid-subtree-echo-sentinel",
            "tree..cache.invalid",
            "tree.cache.invalid..",
            "invalid apex sentinel",
            "无效.invalid-subtree-echo-sentinel",
            "tree\\invalid-subtree-echo-sentinel",
        ] {
            let payload = json!({"apex": apex}).to_string();
            let response = send(addr, "POST", target, AUTH_JSON, &payload).await;
            assert_control_error(
                &response,
                "HTTP/1.1 400 Bad Request",
                "INVALID_DNS_HOST",
                INVALID,
            );
            let text = response_text(&response);
            assert!(!text.contains("invalid-subtree-echo-sentinel"), "{text}");
            assert!(!text.contains(TOKEN), "{text}");
        }
        assert_eq!(
            body(&send(addr, "GET", "/v1/dns-cache", AUTH, "").await),
            json!({"ok": true, "data": snapshot(1, 2)})
        );

        for (method, path, allow) in [
            ("GET", target, Some("POST")),
            ("PUT", target, Some("POST")),
            ("POST", "/v1/dns-cache/invalidate-subtree?force=1", None),
        ] {
            let response = send(addr, method, path, AUTH_JSON, valid).await;
            if let Some(allow) = allow {
                let text = response_text(&response);
                assert!(
                    text.starts_with("HTTP/1.1 405 Method Not Allowed"),
                    "{text}"
                );
                assert!(text.contains(&format!("Allow: {allow}\r\n")), "{text}");
                assert_control_error(
                    &response,
                    "HTTP/1.1 405 Method Not Allowed",
                    "METHOD_NOT_ALLOWED",
                    "method is not allowed for this endpoint",
                );
            } else {
                assert_control_error(
                    &response,
                    "HTTP/1.1 400 Bad Request",
                    "INVALID_REQUEST",
                    "dns-cache invalidate-subtree takes no query",
                );
            }
        }
        for (headers, message) in [
            (AUTH, "a content type is required"),
            (
                AUTH_YAML,
                "dns-cache invalidate-subtree requires application/json",
            ),
        ] {
            let response = send(addr, "POST", target, headers, valid).await;
            assert_control_error(
                &response,
                "HTTP/1.1 415 Unsupported Media Type",
                "UNSUPPORTED_MEDIA_TYPE",
                message,
            );
        }

        // The key is apex, not the exact invalidation action's host key.
        for payload in [
            "",
            "{}",
            r#"{"apex":1}"#,
            r#"{"apex":null}"#,
            r#"{"apex":[]}"#,
            r#"{"apex":{"name":"tree.cache.invalid"}}"#,
            r#"{"apex":"tree.cache.invalid","extra":true}"#,
            r#"{"apex":"tree.cache.invalid","apex":"leaf.tree.cache.invalid"}"#,
            r#"["tree.cache.invalid"]"#,
            r#"{"host":"tree.cache.invalid"}"#,
            r#"{"apex":"tree.cache.invalid"} trailing"#,
            r#"{"apex":"#,
        ] {
            let response = send(addr, "POST", target, AUTH_JSON, payload).await;
            assert_control_error(
                &response,
                "HTTP/1.1 400 Bad Request",
                "INVALID_REQUEST",
                SHAPE,
            );
            assert!(!response_text(&response).contains("tree.cache.invalid"));
        }
        assert_eq!(
            body(&send(addr, "GET", "/v1/dns-cache", AUTH, "").await),
            json!({"ok": true, "data": snapshot(1, 2)})
        );

        // The subtree action shares the 4096-byte transport limit. One byte
        // over is refused before dispatch; an exact-size valid object advances
        // the live invalidation counter once.
        let oversized = format!("{valid}{}", " ".repeat(4097 - valid.len()));
        assert_eq!(oversized.len(), 4097);
        let response = send(addr, "POST", target, AUTH_JSON, &oversized).await;
        assert_control_error(
            &response,
            "HTTP/1.1 413 Payload Too Large",
            "PAYLOAD_TOO_LARGE",
            "request body exceeds the byte limit",
        );
        assert_eq!(
            body(&send(addr, "GET", "/v1/dns-cache", AUTH, "").await),
            json!({"ok": true, "data": snapshot(1, 2)})
        );
        let exact = format!("{valid}{}", " ".repeat(4096 - valid.len()));
        assert_eq!(exact.len(), 4096);
        let response = send(addr, "POST", target, AUTH_JSON, &exact).await;
        assert_eq!(
            body(&response),
            json!({"ok": true, "data": {"invalidated": true}})
        );
        assert_eq!(
            body(&send(addr, "GET", "/v1/dns-cache", AUTH, "").await),
            json!({"ok": true, "data": snapshot(1, 3)})
        );

        // Aggregate clear and exact invalidation still share the counter and
        // whole-resolver capacity. Reload publishes a fresh generation with
        // reset cache counters while the subtree action remains available.
        let response = send(addr, "POST", "/v1/dns-cache/clear", AUTH, "").await;
        assert_eq!(
            body(&response),
            json!({"ok": true, "data": {"cleared": true}})
        );
        let response = send(
            addr,
            "POST",
            "/v1/dns-cache/invalidate",
            AUTH_JSON,
            r#"{"host":"tree.cache.invalid"}"#,
        )
        .await;
        assert_eq!(
            body(&response),
            json!({"ok": true, "data": {"invalidated": true}})
        );
        let response = send(addr, "POST", target, AUTH_JSON, valid).await;
        assert_eq!(
            body(&response),
            json!({"ok": true, "data": {"invalidated": true}})
        );
        assert_eq!(
            body(&send(addr, "GET", "/v1/dns-cache", AUTH, "").await),
            json!({"ok": true, "data": snapshot(1, 6)})
        );
        let reloaded = SUBTREE_YAML.replace("max-ttl: 30", "max-ttl: 25");
        assert_eq!(engine.reload_config(&reloaded).unwrap().generation, 2);
        assert_eq!(
            body(&send(addr, "GET", "/v1/dns-cache", AUTH, "").await),
            json!({"ok": true, "data": snapshot(2, 0)})
        );
        let response = send(addr, "POST", target, AUTH_JSON, valid).await;
        assert_eq!(
            body(&response),
            json!({"ok": true, "data": {"invalidated": true}})
        );
        assert_eq!(
            body(&send(addr, "GET", "/v1/dns-cache", AUTH, "").await),
            json!({"ok": true, "data": snapshot(2, 1)})
        );

        engine.stop().await;
        let response = send(addr, "POST", target, AUTH_JSON, valid).await;
        assert_eq!(
            body(&response),
            json!({"ok": true, "data": {"invalidated": false}})
        );
        let response = send(
            addr,
            "POST",
            target,
            AUTH_JSON,
            r#"{"apex":"*.invalid-subtree-echo-sentinel"}"#,
        )
        .await;
        assert_control_error(
            &response,
            "HTTP/1.1 400 Bad Request",
            "INVALID_DNS_HOST",
            INVALID,
        );
        assert_eq!(
            body(&send(addr, "GET", "/v1/dns-cache", AUTH, "").await),
            json!({"ok": true, "data": null})
        );
        server.shutdown().await;
    }

    #[tokio::test]
    async fn subtree_invalidation_control_legacy_rejects_without_hiding_auth_or_shape_errors() {
        const INVALID: &str = "DNS cache invalidation requires a valid non-root ASCII lookup host without wildcard labels";
        const SHAPE: &str =
            "dns-cache invalidate-subtree JSON must contain only a string apex field";
        let (server, engine, _mixed) = harness().await;
        let addr = server.local_addr();
        let target = "/v1/dns-cache/invalidate-subtree";
        let valid = r#"{"apex":"legacy-unknown-subtree-echo-sentinel.invalid"}"#;
        for (headers, message) in [
            ("", "a bearer token is required"),
            (
                "Authorization: Bearer wrong-token\r\n",
                "a valid bearer token is required",
            ),
        ] {
            let response = send(addr, "POST", target, headers, valid).await;
            assert_control_error(
                &response,
                "HTTP/1.1 401 Unauthorized",
                "UNAUTHORIZED",
                message,
            );
            let text = response_text(&response);
            assert!(!text.contains(TOKEN));
            assert!(!text.contains("legacy-unknown-subtree-echo-sentinel"));
        }

        // Method, media type and body shape errors take precedence over the
        // legacy profile rejection, just as they do for other control actions.
        let response = send(addr, "POST", target, AUTH_JSON, "{}").await;
        assert_control_error(
            &response,
            "HTTP/1.1 400 Bad Request",
            "INVALID_REQUEST",
            SHAPE,
        );
        let response = send(addr, "POST", target, AUTH, valid).await;
        assert_control_error(
            &response,
            "HTTP/1.1 415 Unsupported Media Type",
            "UNSUPPORTED_MEDIA_TYPE",
            "a content type is required",
        );
        let response = send(addr, "POST", target, AUTH_YAML, valid).await;
        assert_control_error(
            &response,
            "HTTP/1.1 415 Unsupported Media Type",
            "UNSUPPORTED_MEDIA_TYPE",
            "dns-cache invalidate-subtree requires application/json",
        );
        let response = send(addr, "GET", target, AUTH_JSON, valid).await;
        let text = response_text(&response);
        assert!(
            text.starts_with("HTTP/1.1 405 Method Not Allowed"),
            "{text}"
        );
        assert!(text.contains("Allow: POST\r\n"), "{text}");
        assert_control_error(
            &response,
            "HTTP/1.1 405 Method Not Allowed",
            "METHOD_NOT_ALLOWED",
            "method is not allowed for this endpoint",
        );

        // Both backends validate the apex first. Fixed sanitized diagnostics
        // never reflect the submitted apex, the bearer or private config.
        let response = send(
            addr,
            "POST",
            target,
            AUTH_JSON,
            r#"{"apex":"*.legacy-invalid-subtree-echo-sentinel.invalid"}"#,
        )
        .await;
        assert_control_error(
            &response,
            "HTTP/1.1 400 Bad Request",
            "INVALID_DNS_HOST",
            INVALID,
        );
        let text = response_text(&response);
        assert!(!text.contains("legacy-invalid-subtree-echo-sentinel"));
        assert!(!text.contains(TOKEN));
        let response = send(addr, "POST", target, AUTH_JSON, valid).await;
        assert_control_error(
            &response,
            "HTTP/1.1 409 Conflict",
            "UNSUPPORTED_PROFILE_FEATURE",
            "DNS cache subtree invalidation requires yone-profile: full-v2",
        );
        let text = response_text(&response);
        assert!(!text.contains("legacy-unknown-subtree-echo-sentinel"));
        assert!(!text.contains(TOKEN));
        assert!(!engine.is_full());
        match engine.status() {
            RuntimeStatus::Legacy(status) => assert_eq!(status.state, "running"),
            RuntimeStatus::Full(_) => panic!("legacy fixture selected full engine"),
        }
        engine.stop().await;
        server.shutdown().await;
    }

    #[tokio::test]
    async fn typed_dns_invalidation_control_is_authenticated_strict_and_tracks_published_generations(
    ) {
        const TARGET: &str = "/v1/dns-cache/invalidate-type";
        const TYPE_INVALID: &str = "DNS cache invalidation record_type must be exactly A or AAAA";
        const HOST_INVALID: &str = "DNS cache invalidation requires a valid non-root ASCII lookup host without wildcard labels";
        const SHAPE: &str =
            "dns-cache invalidate-type JSON must contain only string host and record_type fields";
        const TYPED_YAML: &str = concat!(
            "yone-profile: full-v2\n",
            "mode: rule\n",
            "mixed-port: 0\n",
            "bind-address: 127.0.0.1\n",
            "log-level: info\n",
            "proxies:\n",
            "  - {name: alpha, type: http, server: 127.0.0.1, port: 18080, username: synthetic-user, password: typed-control-secret-sentinel}\n",
            "dns:\n",
            "  enable: true\n",
            "  ipv6: true\n",
            "  nameserver:\n",
            "    - udp://127.0.0.1:9\n",
            "  cache:\n",
            "    enabled: true\n",
            "    max-entries: 4\n",
            "    min-ttl: 1\n",
            "    max-ttl: 30\n",
            "    negative-ttl: 10\n",
            "rules:\n",
            "  - MATCH,DIRECT\n",
        );
        fn snapshot(generation: u64, invalidations: u64) -> Value {
            json!({
                "generation": generation,
                "entries": 0,
                "max_entries": 4,
                "hits": 0,
                "misses": 0,
                "negative_hits": 0,
                "insertions": 0,
                "evictions": 0,
                "expired": 0,
                "invalidations": invalidations,
                "stale_fills_dropped": 0,
            })
        }
        let engine = RuntimeEngine::from_config(yone_core::parse_config(TYPED_YAML).unwrap());
        assert!(engine.is_full());
        let server = ControlServer::start(
            engine.clone(),
            "127.0.0.1:0".parse().unwrap(),
            TOKEN.to_owned(),
        )
        .await
        .unwrap();
        let addr = server.local_addr();
        let valid = r#"{"host":"alpha.cache.invalid","record_type":"A"}"#;

        // Authentication precedes every other check and errors reveal neither
        // the bearer token nor the submitted hostname or selector.
        for (headers, message) in [
            ("", "a bearer token is required"),
            (
                "Authorization: Bearer wrong-token\r\n",
                "a valid bearer token is required",
            ),
        ] {
            for method in ["POST", "GET"] {
                let response = send(addr, method, TARGET, headers, valid).await;
                assert_control_error(
                    &response,
                    "HTTP/1.1 401 Unauthorized",
                    "UNAUTHORIZED",
                    message,
                );
                let text = response_text(&response);
                assert!(!text.contains(TOKEN));
                assert!(!text.contains("alpha.cache.invalid"));
                assert!(!text.contains("record_type"));
            }
        }

        // A stopped runtime has no published resolver: valid typed requests
        // are successful no-ops, while input validation still applies first.
        let response = send(addr, "POST", TARGET, AUTH_JSON, valid).await;
        let text = response_text(&response);
        assert!(text.starts_with("HTTP/1.1 200 OK"), "{text}");
        assert!(text.contains("Cache-Control: no-store\r\n"), "{text}");
        assert_eq!(
            body(&response),
            json!({"ok": true, "data": {"invalidated": false}})
        );
        let response = send(
            addr,
            "POST",
            TARGET,
            AUTH_JSON,
            r#"{"host":"*.stopped-typed-echo-sentinel.invalid","record_type":"aaaa"}"#,
        )
        .await;
        assert_control_error(
            &response,
            "HTTP/1.1 400 Bad Request",
            "INVALID_DNS_RECORD_TYPE",
            TYPE_INVALID,
        );
        let text = response_text(&response);
        assert!(!text.contains("stopped-typed-echo-sentinel"));
        assert!(!text.contains(TOKEN));
        match engine.status() {
            RuntimeStatus::Full(status) => assert_eq!(status.state, "stopped"),
            RuntimeStatus::Legacy(_) => panic!("full fixture selected legacy engine"),
        }

        engine.start().await.unwrap();
        assert_eq!(
            body(&send(addr, "GET", "/v1/dns-cache", AUTH, "").await),
            json!({"ok": true, "data": snapshot(1, 0)})
        );

        // Canonical name spelling, padded JSON and media-type parameters are
        // accepted; the sanitized reply contains only one boolean.
        let response = send(
            addr,
            "POST",
            TARGET,
            AUTH_JSON_CHARSET,
            r#"  { "record_type" : "A", "host" : "ALPHA.CACHE.INVALID." }  "#,
        )
        .await;
        let text = response_text(&response);
        assert!(text.starts_with("HTTP/1.1 200 OK"), "{text}");
        assert!(text.contains("Cache-Control: no-store\r\n"), "{text}");
        assert_eq!(
            body(&response),
            json!({"ok": true, "data": {"invalidated": true}})
        );
        let lower = text.to_ascii_lowercase();
        for private in [
            TOKEN,
            "typed-control-secret-sentinel",
            "synthetic-user",
            "127.0.0.1:9",
            "alpha.cache.invalid",
            "record_type",
        ] {
            assert!(!lower.contains(&private.to_ascii_lowercase()), "{text}");
        }
        let response = send(
            addr,
            "POST",
            TARGET,
            AUTH_JSON,
            r#"{"host":"beta.cache.invalid","record_type":"AAAA"}"#,
        )
        .await;
        assert_eq!(
            body(&response),
            json!({"ok": true, "data": {"invalidated": true}})
        );
        let expected = json!({"ok": true, "data": snapshot(1, 2)});
        assert_eq!(
            body(&send(addr, "GET", "/v1/dns-cache", AUTH, "").await),
            expected
        );

        // Typed validation precedes the host and the backend check. Lowercase,
        // padded, compound and unknown selectors get one fixed diagnostic;
        // neither input is reflected, and counters do not move.
        for record_type in [
            "",
            "a",
            "aaaa",
            " A",
            "AAAA ",
            "A/AAAA",
            "A,AAAA",
            "AAAAA",
            "CNAME",
            "0",
            "*",
            "AAAA-sentinel",
        ] {
            let payload = json!({"host": "*.typed-invalid-echo-sentinel.invalid", "record_type": record_type}).to_string();
            let response = send(addr, "POST", TARGET, AUTH_JSON, &payload).await;
            assert_control_error(
                &response,
                "HTTP/1.1 400 Bad Request",
                "INVALID_DNS_RECORD_TYPE",
                TYPE_INVALID,
            );
            let text = response_text(&response);
            assert!(!text.contains("AAAA-sentinel"), "{text}");
            assert!(!text.contains("typed-invalid-echo-sentinel"), "{text}");
            assert!(!text.contains(TOKEN), "{text}");
        }
        for host in [
            "",
            ".",
            "*.invalid-typed-host-sentinel",
            "alpha.*.invalid-typed-host-sentinel",
            "alpha..invalid-typed-host-sentinel",
            "invalid typed host sentinel",
            "无效.invalid-typed-host-sentinel",
        ] {
            for record_type in ["A", "AAAA"] {
                let payload = json!({"host": host, "record_type": record_type}).to_string();
                let response = send(addr, "POST", TARGET, AUTH_JSON, &payload).await;
                assert_control_error(
                    &response,
                    "HTTP/1.1 400 Bad Request",
                    "INVALID_DNS_HOST",
                    HOST_INVALID,
                );
                let text = response_text(&response);
                assert!(!text.contains("invalid-typed-host-sentinel"), "{text}");
                assert!(!text.contains(TOKEN), "{text}");
            }
        }
        assert_eq!(
            body(&send(addr, "GET", "/v1/dns-cache", AUTH, "").await),
            expected
        );

        for (method, path, allow) in [
            ("GET", TARGET, Some("POST")),
            ("PUT", TARGET, Some("POST")),
            ("POST", "/v1/dns-cache/invalidate-type?force=1", None),
        ] {
            let response = send(addr, method, path, AUTH_JSON, valid).await;
            if let Some(allow) = allow {
                let text = response_text(&response);
                assert!(
                    text.starts_with("HTTP/1.1 405 Method Not Allowed"),
                    "{text}"
                );
                assert!(text.contains(&format!("Allow: {allow}\r\n")), "{text}");
                assert_control_error(
                    &response,
                    "HTTP/1.1 405 Method Not Allowed",
                    "METHOD_NOT_ALLOWED",
                    "method is not allowed for this endpoint",
                );
            } else {
                assert_control_error(
                    &response,
                    "HTTP/1.1 400 Bad Request",
                    "INVALID_REQUEST",
                    "dns-cache invalidate-type takes no query",
                );
            }
        }
        for (headers, message) in [
            (AUTH, "a content type is required"),
            (
                AUTH_YAML,
                "dns-cache invalidate-type requires application/json",
            ),
        ] {
            let response = send(addr, "POST", TARGET, headers, valid).await;
            assert_control_error(
                &response,
                "HTTP/1.1 415 Unsupported Media Type",
                "UNSUPPORTED_MEDIA_TYPE",
                message,
            );
        }
        for payload in [
            "",
            "{}",
            r#"{"host":"alpha.cache.invalid"}"#,
            r#"{"record_type":"A"}"#,
            r#"{"host":1,"record_type":"A"}"#,
            r#"{"host":null,"record_type":"A"}"#,
            r#"{"host":[],"record_type":"A"}"#,
            r#"{"host":{"name":"alpha.cache.invalid"},"record_type":"A"}"#,
            r#"{"host":"alpha.cache.invalid","record_type":1}"#,
            r#"{"host":"alpha.cache.invalid","record_type":null}"#,
            r#"{"host":"alpha.cache.invalid","record_type":true}"#,
            r#"{"host":"alpha.cache.invalid","record_type":["A"]}"#,
            r#"{"host":"alpha.cache.invalid","record_type":{"name":"A"}}"#,
            r#"{"host":"alpha.cache.invalid","record_type":"A","extra":true}"#,
            r#"{"host":"alpha.cache.invalid","record_type":"A","type":"A"}"#,
            r#"{"host":"alpha.cache.invalid","host":"beta.cache.invalid","record_type":"A"}"#,
            r#"{"host":"alpha.cache.invalid","record_type":"A","record_type":"AAAA"}"#,
            r#"["alpha.cache.invalid","A"]"#,
            r#"{"host":"alpha.cache.invalid","record_type":"A"} trailing"#,
            r#"{"host":"#,
        ] {
            let response = send(addr, "POST", TARGET, AUTH_JSON, payload).await;
            assert_control_error(
                &response,
                "HTTP/1.1 400 Bad Request",
                "INVALID_REQUEST",
                SHAPE,
            );
            let text = response_text(&response);
            assert!(!text.contains("alpha.cache.invalid"), "{text}");
            assert!(!text.contains("beta.cache.invalid"), "{text}");
            assert!(!text.contains("trailing"), "{text}");
        }
        assert_eq!(
            body(&send(addr, "GET", "/v1/dns-cache", AUTH, "").await),
            expected
        );

        // The typed action shares the 4096-byte action transport limit. One
        // byte over is rejected before dispatch; exact size is accepted once.
        let oversized = format!("{valid}{}", " ".repeat(4097 - valid.len()));
        assert_eq!(oversized.len(), 4097);
        let response = send(addr, "POST", TARGET, AUTH_JSON, &oversized).await;
        assert_control_error(
            &response,
            "HTTP/1.1 413 Payload Too Large",
            "PAYLOAD_TOO_LARGE",
            "request body exceeds the byte limit",
        );
        assert_eq!(
            body(&send(addr, "GET", "/v1/dns-cache", AUTH, "").await),
            expected
        );
        let exact = format!("{valid}{}", " ".repeat(4096 - valid.len()));
        assert_eq!(exact.len(), 4096);
        let response = send(addr, "POST", TARGET, AUTH_JSON, &exact).await;
        assert_eq!(
            body(&response),
            json!({"ok": true, "data": {"invalidated": true}})
        );
        assert_eq!(
            body(&send(addr, "GET", "/v1/dns-cache", AUTH, "").await),
            json!({"ok": true, "data": snapshot(1, 3)})
        );

        // Aggregate clear and the other selective actions share the same
        // generation-scoped invalidation counter; typed eviction follows.
        assert_eq!(
            body(&send(addr, "POST", "/v1/dns-cache/clear", AUTH, "").await),
            json!({"ok": true, "data": {"cleared": true}})
        );
        assert_eq!(
            body(&send(addr, "GET", "/v1/dns-cache", AUTH, "").await),
            json!({"ok": true, "data": snapshot(1, 4)})
        );
        let response = send(addr, "POST", TARGET, AUTH_JSON, valid).await;
        assert_eq!(
            body(&response),
            json!({"ok": true, "data": {"invalidated": true}})
        );
        assert_eq!(
            body(&send(addr, "GET", "/v1/dns-cache", AUTH, "").await),
            json!({"ok": true, "data": snapshot(1, 5)})
        );

        // Reload publishes a new resolver with fresh counters and only that
        // generation is affected by the typed action.
        let reloaded = TYPED_YAML.replace("max-ttl: 30", "max-ttl: 25");
        assert_eq!(engine.reload_config(&reloaded).unwrap().generation, 2);
        assert_eq!(
            body(&send(addr, "GET", "/v1/dns-cache", AUTH, "").await),
            json!({"ok": true, "data": snapshot(2, 0)})
        );
        let response = send(addr, "POST", TARGET, AUTH_JSON, valid).await;
        assert_eq!(
            body(&response),
            json!({"ok": true, "data": {"invalidated": true}})
        );
        assert_eq!(
            body(&send(addr, "GET", "/v1/dns-cache", AUTH, "").await),
            json!({"ok": true, "data": snapshot(2, 1)})
        );

        engine.stop().await;
        let response = send(addr, "POST", TARGET, AUTH_JSON, valid).await;
        assert_eq!(
            body(&response),
            json!({"ok": true, "data": {"invalidated": false}})
        );
        let response = send(
            addr,
            "POST",
            TARGET,
            AUTH_JSON,
            r#"{"host":"*.invalid-typed-host-sentinel","record_type":"BOGUS"}"#,
        )
        .await;
        assert_control_error(
            &response,
            "HTTP/1.1 400 Bad Request",
            "INVALID_DNS_RECORD_TYPE",
            TYPE_INVALID,
        );
        assert_eq!(
            body(&send(addr, "GET", "/v1/dns-cache", AUTH, "").await),
            json!({"ok": true, "data": null})
        );
        server.shutdown().await;
    }

    #[tokio::test]
    async fn typed_invalidation_control_legacy_rejects_without_hiding_auth_or_shape_errors() {
        const TARGET: &str = "/v1/dns-cache/invalidate-type";
        const TYPE_INVALID: &str = "DNS cache invalidation record_type must be exactly A or AAAA";
        const HOST_INVALID: &str = "DNS cache invalidation requires a valid non-root ASCII lookup host without wildcard labels";
        const UNSUPPORTED: &str = "typed DNS cache invalidation requires yone-profile: full-v2";
        const SHAPE: &str =
            "dns-cache invalidate-type JSON must contain only string host and record_type fields";
        let (server, engine, _mixed) = harness().await;
        let addr = server.local_addr();
        let valid = r#"{"host":"legacy-unknown-typed-echo-sentinel.invalid","record_type":"A"}"#;
        for (headers, message) in [
            ("", "a bearer token is required"),
            (
                "Authorization: Bearer wrong-token\r\n",
                "a valid bearer token is required",
            ),
        ] {
            let response = send(addr, "POST", TARGET, headers, valid).await;
            assert_control_error(
                &response,
                "HTTP/1.1 401 Unauthorized",
                "UNAUTHORIZED",
                message,
            );
            let text = response_text(&response);
            assert!(!text.contains(TOKEN));
            assert!(!text.contains("legacy-unknown-typed-echo-sentinel"));
        }

        // Shape, media type and method validation do not depend on the backend
        // and never report a legacy profile error instead of a bad request.
        let response = send(addr, "POST", TARGET, AUTH_JSON, "{}").await;
        assert_control_error(
            &response,
            "HTTP/1.1 400 Bad Request",
            "INVALID_REQUEST",
            SHAPE,
        );
        let response = send(addr, "POST", TARGET, AUTH, valid).await;
        assert_control_error(
            &response,
            "HTTP/1.1 415 Unsupported Media Type",
            "UNSUPPORTED_MEDIA_TYPE",
            "a content type is required",
        );
        let response = send(addr, "POST", TARGET, AUTH_YAML, valid).await;
        assert_control_error(
            &response,
            "HTTP/1.1 415 Unsupported Media Type",
            "UNSUPPORTED_MEDIA_TYPE",
            "dns-cache invalidate-type requires application/json",
        );
        let response = send(addr, "GET", TARGET, AUTH_JSON, valid).await;
        let text = response_text(&response);
        assert!(
            text.starts_with("HTTP/1.1 405 Method Not Allowed"),
            "{text}"
        );
        assert!(text.contains("Allow: POST\r\n"), "{text}");
        assert_control_error(
            &response,
            "HTTP/1.1 405 Method Not Allowed",
            "METHOD_NOT_ALLOWED",
            "method is not allowed for this endpoint",
        );

        // Both backends first validate the selector and then the host using
        // fixed diagnostics that never reflect the supplied values, the bearer
        // or private configuration fields.
        let response = send(
            addr,
            "POST",
            TARGET,
            AUTH_JSON,
            r#"{"host":"valid.legacy.invalid","record_type":"AAAA-sentinel"}"#,
        )
        .await;
        assert_control_error(
            &response,
            "HTTP/1.1 400 Bad Request",
            "INVALID_DNS_RECORD_TYPE",
            TYPE_INVALID,
        );
        let text = response_text(&response);
        assert!(!text.contains("AAAA-sentinel"));
        assert!(!text.contains("legacy-control-secret-sentinel"));
        assert!(!text.contains(TOKEN));
        let response = send(
            addr,
            "POST",
            TARGET,
            AUTH_JSON,
            r#"{"host":"*.legacy-invalid-typed-echo-sentinel.invalid","record_type":"AAAA"}"#,
        )
        .await;
        assert_control_error(
            &response,
            "HTTP/1.1 400 Bad Request",
            "INVALID_DNS_HOST",
            HOST_INVALID,
        );
        let text = response_text(&response);
        assert!(!text.contains("legacy-invalid-typed-echo-sentinel"));
        assert!(!text.contains(TOKEN));
        let response = send(addr, "POST", TARGET, AUTH_JSON, valid).await;
        assert_control_error(
            &response,
            "HTTP/1.1 409 Conflict",
            "UNSUPPORTED_PROFILE_FEATURE",
            UNSUPPORTED,
        );
        let text = response_text(&response);
        assert!(!text.contains("legacy-unknown-typed-echo-sentinel"));
        assert!(!text.contains("legacy-control-secret-sentinel"));
        assert!(!text.contains(TOKEN));
        assert!(!engine.is_full());
        match engine.status() {
            RuntimeStatus::Legacy(status) => assert_eq!(status.state, "running"),
            RuntimeStatus::Full(_) => panic!("legacy fixture selected full engine"),
        }
        engine.stop().await;
        server.shutdown().await;
    }
}
