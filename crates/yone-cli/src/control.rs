//! Loopback-only local control HTTP API.
//!
//! Scope: status, read-only route explanation, atomic configuration reload and
//! atomic manual select-group operations for the full-v2 runtime.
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
/// Manual group selection accepts only a tiny fixed-shape JSON object.
const MAX_SELECT_BODY_BYTES: usize = 4 * 1024;
/// Group, member and proxy names are bounded UTF-8 identifiers.
const MAX_SELECT_IDENTIFIER_BYTES: usize = 64;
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

fn request_path(target: &str) -> &str {
    target.split_once('?').map_or(target, |(path, _)| path)
}

fn valid_select_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_SELECT_IDENTIFIER_BYTES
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
            if request.body.len() > MAX_SELECT_BODY_BYTES {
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
            if !valid_select_identifier(&selected.group)
                || !valid_select_identifier(&selected.member)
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
    // Manual group selection has its own much smaller fixed-shape bound; an
    // oversized declaration is rejected with only a bounded best-effort drain.
    let transport_limit = if request_path(target) == "/v1/select" {
        MAX_SELECT_BODY_BYTES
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
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use yone_runtime::RuntimeStatus;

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

        // Explain is exactly the facade projection. Until the runtime full-v2
        // explainer lands the facade returns a sanitized error; once it lands
        // this same boundary test requires the HTTP body to match it verbatim.
        let expected = engine.explain("example.com", 443);
        let response = send(
            addr,
            "GET",
            "/v1/explain?host=example.com&port=443",
            AUTH,
            "",
        )
        .await;
        let text = response_text(&response);
        assert!(!text.contains("full-runtime-secret-sentinel"));
        assert!(!text.contains(TOKEN));
        match expected {
            Ok(value) => {
                assert!(text.starts_with("HTTP/1.1 200 OK"), "{text}");
                let json = body(&response);
                assert_eq!(json["ok"], true);
                assert_eq!(json["data"], value);
            }
            Err(_) => {
                assert!(
                    text.starts_with("HTTP/1.1 422 Unprocessable Content"),
                    "{text}"
                );
                let json = body(&response);
                assert_eq!(json["ok"], false);
                assert_eq!(json["error"]["code"], "ROUTE_ERROR");
                assert_eq!(json["error"]["message"], "route explanation failed");
            }
        }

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

        let expected = engine.explain("example.com", 443);
        let response = send(
            addr,
            "GET",
            "/v1/explain?host=example.com&port=443",
            AUTH,
            "",
        )
        .await;
        let text = response_text(&response);
        match expected {
            Ok(value) => {
                assert!(text.starts_with("HTTP/1.1 200 OK"), "{text}");
                assert_eq!(body(&response)["data"], value);
            }
            Err(_) => assert!(
                text.starts_with("HTTP/1.1 422 Unprocessable Content"),
                "{text}"
            ),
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
        let oversized = format!("{valid}{}", " ".repeat(MAX_SELECT_BODY_BYTES));
        let response = send(addr, "POST", "/v1/select", AUTH_JSON, &oversized).await;
        let text = response_text(&response);
        assert!(text.starts_with("HTTP/1.1 413 Payload Too Large"), "{text}");
        assert_eq!(body(&response)["error"]["code"], "PAYLOAD_TOO_LARGE");
        let oversized_head = format!(
            "POST /v1/select HTTP/1.1\r\nHost: localhost\r\n{AUTH_JSON}Content-Length: {}\r\n\r\n",
            MAX_SELECT_BODY_BYTES + 1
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
}
