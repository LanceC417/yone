//! B3 candidate acceptance tests through the real exported C ABI only.
//!
//! Every experiment is offline and confined to ephemeral 127.0.0.1 listeners.
//! The proxy peers validate the actual wire credentials and relay a real
//! plaintext HTTP request through the named tunnel to a separate loopback
//! origin. Synthetic secrets are never printed by assertions in this file.

use serde_json::{json, Value};
use std::ffi::{CStr, CString};
use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::os::raw::c_char;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use yone_ffi::{yone_abi_version, yone_invoke_json, yone_string_free};

const _: unsafe extern "C" fn(*const c_char) -> *mut c_char = yone_invoke_json;
const _: unsafe extern "C" fn(*mut c_char) = yone_string_free;
const _: extern "C" fn() -> u32 = yone_abi_version;

static FFI_SERIAL: Mutex<()> = Mutex::new(());

type OriginHeads = Arc<Mutex<Vec<Vec<u8>>>>;

const HTTP_USER: &str = "s5-u-http-SENTINEL-7a91";
const HTTP_PASSWORD: &str = "s5-p-http-SECRET-4d2c8e";
const SOCKS_USER: &str = "s5-u-socks-SENTINEL-b83e";
const SOCKS_PASSWORD: &str = "s5-p-socks-SECRET-95fa10";
const WRONG_HTTP_PASSWORD: &str = "s5-p-wrong-DO-NOT-LEAK-63b7";
const WRONG_SOCKS_PASSWORD: &str = "s5-p-socks-wrong-SECRET-c0de1a";

const HTTP_DEST: &str = "http-dest.s5.invalid";
const SOCKS_DEST: &str = "socks-dest.s5.invalid";
const HTTP_CLIENT_REQUEST: &str = "GET http://http-dest.s5.invalid/via-http HTTP/1.1\r\nHost: http-dest.s5.invalid\r\nUser-Agent: s5-named-probe/1.0\r\nAccept: */*\r\nConnection: close\r\n\r\n";
const SOCKS_CLIENT_REQUEST: &str = "GET http://socks-dest.s5.invalid/via-socks5 HTTP/1.1\r\nHost: socks-dest.s5.invalid\r\nUser-Agent: s5-named-probe/1.0\r\nAccept: */*\r\nConnection: close\r\n\r\n";
const HTTP_FORWARDED_HEAD: &str = "GET /via-http HTTP/1.1\r\nhost: http-dest.s5.invalid\r\nuser-agent: s5-named-probe/1.0\r\naccept: */*\r\nConnection: close\r\n\r\n";
const SOCKS_FORWARDED_HEAD: &str = "GET /via-socks5 HTTP/1.1\r\nhost: socks-dest.s5.invalid\r\nuser-agent: s5-named-probe/1.0\r\naccept: */*\r\nConnection: close\r\n\r\n";
const HTTP_ORIGIN_BODY: &[u8] = b"origin-http: named-path-ok\n";
const SOCKS_ORIGIN_BODY: &[u8] = b"origin-socks5: named-path-ok\n";

const HTTP_CONNECT_OK: &[u8] =
    b"HTTP/1.1 200 Connection Established\r\nProxy-Agent: yone-s5-loopback\r\n\r\n";
const HTTP_AUTH_FAILURE_REPLY: &[u8] =
    b"HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n";
const FAILURE_BODY: &[u8] = b"Yone: named upstream handshake failed\n";

const LEGACY_INFO_DATA: &str = r#"{"data":{"abi_version":1,"built_in_outbounds":["DIRECT","REJECT"],"capabilities":{"config_formats":["yaml"],"dns_resolution_by_core":false,"inbounds":["mixed"],"named_outbound_execution":false,"rule_matchers":["DOMAIN","DOMAIN-SUFFIX","DOMAIN-KEYWORD","IP-CIDR","IP-CIDR6","MATCH"],"transports":["http_connect","http_forward_get_head","socks5_connect"],"udp":false},"name":"yone","version":"0.1.0"},"ok":true}"#;
const LEGACY_STOPPED_DATA: &str = r#"{"data":{"mixed_address":null,"state":"stopped","stats":{"accepted":0,"active":0,"bytes_down":0,"bytes_up":0,"cancelled":0,"direct":0,"failed":0,"rejected":0,"unsupported":0}},"ok":true}"#;

fn serial() -> MutexGuard<'static, ()> {
    FFI_SERIAL
        .lock()
        .unwrap_or_else(|poison| poison.into_inner())
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|poison| poison.into_inner())
}

fn base64(input: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = chunk.get(1).copied().unwrap_or(0) as u32;
        let b2 = chunk.get(2).copied().unwrap_or(0) as u32;
        let bits = (b0 << 16) | (b1 << 8) | b2;
        out.push(ALPHABET[((bits >> 18) & 63) as usize] as char);
        out.push(ALPHABET[((bits >> 12) & 63) as usize] as char);
        out.push(if chunk.len() > 1 {
            ALPHABET[((bits >> 6) & 63) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            ALPHABET[(bits & 63) as usize] as char
        } else {
            '='
        });
    }
    out
}

fn basic(user: &str, password: &str) -> String {
    base64(format!("{user}:{password}").as_bytes())
}

fn synthetic_tokens() -> Vec<String> {
    vec![
        HTTP_USER.to_owned(),
        HTTP_PASSWORD.to_owned(),
        SOCKS_USER.to_owned(),
        SOCKS_PASSWORD.to_owned(),
        WRONG_HTTP_PASSWORD.to_owned(),
        WRONG_SOCKS_PASSWORD.to_owned(),
        basic(HTTP_USER, HTTP_PASSWORD),
        basic(HTTP_USER, WRONG_HTTP_PASSWORD),
        basic(SOCKS_USER, SOCKS_PASSWORD),
        basic(SOCKS_USER, WRONG_SOCKS_PASSWORD),
    ]
}

fn assert_no_synthetic_secret(bytes: &[u8], label: &str) {
    let text = String::from_utf8_lossy(bytes);
    for token in synthetic_tokens() {
        assert!(
            !text.contains(&token),
            "{label}: synthetic credential material appeared in public output"
        );
    }
}

/// Owns one non-NULL reply and releases it through the real C ABI exactly once.
struct Reply {
    pointer: *mut c_char,
}

impl Drop for Reply {
    fn drop(&mut self) {
        // SAFETY: pointer came from yone_invoke_json and is released once here.
        unsafe { yone_string_free(self.pointer) };
    }
}

fn invoke_raw(request: &str, label: &str) -> (String, Value) {
    let request = CString::new(request).expect("test request must be representable as a C string");
    // SAFETY: request is NUL-terminated for the duration of the call.
    let pointer = unsafe { yone_invoke_json(request.as_ptr()) };
    assert!(
        !pointer.is_null(),
        "{label}: yone_invoke_json returned a null pointer"
    );
    let reply = Reply { pointer };
    // SAFETY: a non-NULL exported reply is a live NUL-terminated JSON string owned by reply.
    let text = unsafe { CStr::from_ptr(reply.pointer) }
        .to_str()
        .expect("exported reply must be UTF-8")
        .to_owned();
    drop(reply);
    assert_no_synthetic_secret(text.as_bytes(), label);
    let value: Value = serde_json::from_str(&text)
        .unwrap_or_else(|_| panic!("{label}: exported reply was not a JSON document"));
    (text, value)
}

fn invoke(method: &str, params: Option<Value>) -> (String, Value) {
    let request = match params {
        Some(params) => json!({"method": method, "params": params}).to_string(),
        None => json!({"method": method}).to_string(),
    };
    invoke_raw(&request, method)
}

fn expect_ok(reply: (String, Value), label: &str) -> Value {
    let (text, value) = reply;
    assert_no_synthetic_secret(text.as_bytes(), label);
    let object = value.as_object().expect("envelope must be an object");
    assert_eq!(object.len(), 2, "{label}: success envelope keys");
    assert_eq!(
        object.get("ok"),
        Some(&Value::Bool(true)),
        "{label}: ok flag"
    );
    let data = object
        .get("data")
        .unwrap_or_else(|| panic!("{label}: data missing"));
    assert!(
        value.get("error").is_none(),
        "{label}: success carried error"
    );
    data.clone()
}

fn expect_error(reply: (String, Value), label: &str, expected_code: &str) -> Value {
    let (text, value) = reply;
    assert_no_synthetic_secret(text.as_bytes(), label);
    let object = value.as_object().expect("envelope must be an object");
    assert_eq!(object.len(), 2, "{label}: error envelope keys");
    assert_eq!(
        object.get("ok"),
        Some(&Value::Bool(false)),
        "{label}: ok flag"
    );
    let error = object
        .get("error")
        .and_then(Value::as_object)
        .unwrap_or_else(|| panic!("{label}: error object missing"));
    assert!(
        error.get("code").and_then(Value::as_str).is_some(),
        "{label}: error code"
    );
    assert!(
        error.get("message").and_then(Value::as_str).is_some(),
        "{label}: error message"
    );
    assert!(
        error
            .keys()
            .all(|key| key == "code" || key == "message" || key == "rule_index"),
        "{label}: error carries an unexpected member"
    );
    assert_eq!(
        error.get("code"),
        Some(&json!(expected_code)),
        "{label}: error code"
    );
    Value::Object(error.clone())
}

fn named_yaml(
    http_port: u16,
    socks_port: u16,
    http_password: &str,
    socks_password: &str,
) -> String {
    format!(
        "mixed-port: 0\nbind-address: 127.0.0.1\nmode: rule\nlog-level: warning\ns5-outbound: named-tcp-v1\nproxies:\n  - name: named-http\n    type: http\n    server: 127.0.0.1\n    port: {http_port}\n    username: {HTTP_USER}\n    password: {http_password}\n  - name: named-socks5\n    type: socks5\n    server: 127.0.0.1\n    port: {socks_port}\n    username: {SOCKS_USER}\n    password: {socks_password}\nrules:\n  - DOMAIN,{HTTP_DEST},named-http\n  - DOMAIN,{SOCKS_DEST},named-socks5\n  - DOMAIN,blocked.s5.invalid,REJECT\n  - MATCH,DIRECT\n"
    )
}

fn named_failure_reply() -> Vec<u8> {
    let mut reply = format!(
        "HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        FAILURE_BODY.len()
    )
    .into_bytes();
    reply.extend_from_slice(FAILURE_BODY);
    reply
}

fn origin_reply(body: &[u8]) -> Vec<u8> {
    let mut response = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    response.extend_from_slice(body);
    response
}

fn find_header_end(bytes: &[u8]) -> Option<usize> {
    bytes.windows(4).position(|window| window == b"\r\n\r\n")
}

fn read_http_head(stream: &mut TcpStream) -> io::Result<Vec<u8>> {
    let mut head = Vec::new();
    let mut buffer = [0u8; 1024];
    loop {
        let read = stream.read(&mut buffer)?;
        if read == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "peer closed before HTTP header terminator",
            ));
        }
        head.extend_from_slice(&buffer[..read]);
        if let Some(index) = find_header_end(&head) {
            if index + 4 != head.len() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "unexpected bytes after HTTP header",
                ));
            }
            return Ok(head);
        }
        if head.len() > 65_536 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "HTTP header exceeded fixture bound",
            ));
        }
    }
}

fn header_value<'a>(head: &'a [u8], wanted: &str) -> Option<&'a str> {
    let text = std::str::from_utf8(head).ok()?;
    for line in text.split("\r\n").skip(1) {
        if line.is_empty() {
            break;
        }
        let (name, value) = line.split_once(':')?;
        if name.eq_ignore_ascii_case(wanted) {
            return Some(value.trim());
        }
    }
    None
}

fn request_uses_basic(head: &[u8], user: &str, password: &str) -> bool {
    let expected = format!("Basic {}", basic(user, password));
    header_value(head, "Proxy-Authorization") == Some(expected.as_str())
        && std::str::from_utf8(head)
            .ok()
            .is_some_and(|text| text.starts_with("CONNECT "))
}

fn configured_timeouts(stream: &TcpStream) {
    stream
        .set_read_timeout(Some(Duration::from_secs(8)))
        .expect("set fixture read timeout");
    stream
        .set_write_timeout(Some(Duration::from_secs(8)))
        .expect("set fixture write timeout");
}

fn spawn_origin() -> (u16, OriginHeads, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback origin");
    let port = listener.local_addr().expect("origin address").port();
    let heads = Arc::new(Mutex::new(Vec::new()));
    let captured = Arc::clone(&heads);
    let handle = thread::spawn(move || {
        for _ in 0..2 {
            let (mut stream, _) = listener
                .accept()
                .expect("accept proxy-forwarded origin request");
            configured_timeouts(&stream);
            let head = read_http_head(&mut stream).expect("origin receives forwarded HTTP header");
            let response = if head.starts_with(b"GET /via-http ") {
                origin_reply(HTTP_ORIGIN_BODY)
            } else if head.starts_with(b"GET /via-socks5 ") {
                origin_reply(SOCKS_ORIGIN_BODY)
            } else {
                panic!("origin received an unexpected forwarded request");
            };
            lock(&captured).push(head);
            stream.write_all(&response).expect("origin writes response");
            stream.flush().expect("origin flushes response");
            let _ = stream.shutdown(Shutdown::Write);
        }
    });
    (port, heads, handle)
}

struct HttpProxyCapture {
    requests: Mutex<Vec<Vec<u8>>>,
    unauthorized: AtomicUsize,
}

fn spawn_http_proxy(
    origin_port: u16,
    expected_connections: usize,
) -> (u16, Arc<HttpProxyCapture>, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback HTTP CONNECT peer");
    let port = listener.local_addr().expect("HTTP proxy address").port();
    let capture = Arc::new(HttpProxyCapture {
        requests: Mutex::new(Vec::new()),
        unauthorized: AtomicUsize::new(0),
    });
    let state = Arc::clone(&capture);
    let handle = thread::spawn(move || {
        for _ in 0..expected_connections {
            let (mut stream, _) = listener.accept().expect("accept runtime HTTP CONNECT");
            configured_timeouts(&stream);
            let request = read_http_head(&mut stream).expect("HTTP peer receives CONNECT header");
            let authorized = request_uses_basic(&request, HTTP_USER, HTTP_PASSWORD);
            if let Ok(text) = std::str::from_utf8(&request) {
                let mut lines = text.split("\r\n");
                let request_line = lines.next().unwrap_or("");
                let expected_line = format!("CONNECT {HTTP_DEST}:80 HTTP/1.1");
                let expected_host = format!("Host: {HTTP_DEST}:80");
                assert_eq!(request_line, expected_line, "HTTP CONNECT request line");
                assert!(
                    lines.next() == Some(expected_host.as_str()),
                    "HTTP CONNECT Host header"
                );
                assert!(
                    header_value(&request, "Proxy-Authorization").is_some(),
                    "HTTP CONNECT Basic authorization present"
                );
                assert_eq!(
                    text.matches("Proxy-Authorization:").count(),
                    1,
                    "single Proxy-Authorization header"
                );
            } else {
                panic!("HTTP CONNECT request was not ASCII");
            }
            lock(&state.requests).push(request);
            if !authorized {
                state.unauthorized.fetch_add(1, Ordering::SeqCst);
                stream
                    .write_all(HTTP_AUTH_FAILURE_REPLY)
                    .expect("write 407");
                stream.flush().expect("flush 407");
                let _ = stream.shutdown(Shutdown::Both);
                continue;
            }
            stream
                .write_all(HTTP_CONNECT_OK)
                .expect("write 200 Connection Established");
            stream.flush().expect("flush CONNECT success");
            let forwarded =
                read_http_head(&mut stream).expect("HTTP peer receives tunneled forwarded header");
            let mut origin =
                TcpStream::connect(("127.0.0.1", origin_port)).expect("connect loopback origin");
            configured_timeouts(&origin);
            origin
                .write_all(&forwarded)
                .expect("forward tunneled header to origin");
            origin.flush().expect("flush forwarded header");
            io::copy(&mut origin, &mut stream).expect("relay origin reply into CONNECT tunnel");
            stream.flush().expect("flush tunneled reply");
            let _ = stream.shutdown(Shutdown::Both);
        }
    });
    (port, capture, handle)
}

#[derive(Default)]
struct SocksExchange {
    greeting: Vec<u8>,
    auth: Vec<u8>,
    connect: Vec<u8>,
    unauthorized: bool,
}

fn socks_auth_request(user: &str, password: &str) -> Vec<u8> {
    let mut auth = vec![0x01, user.len() as u8];
    auth.extend_from_slice(user.as_bytes());
    auth.push(password.len() as u8);
    auth.extend_from_slice(password.as_bytes());
    auth
}

fn socks_connect_request(host: &str, port: u16) -> Vec<u8> {
    let mut connect = vec![0x05, 0x01, 0x00, 0x03, host.len() as u8];
    connect.extend_from_slice(host.as_bytes());
    connect.extend_from_slice(&port.to_be_bytes());
    connect
}

fn socks_auth_matches(raw: &[u8], user: &str, password: &str) -> bool {
    raw == socks_auth_request(user, password)
}

fn spawn_socks_proxy(
    origin_port: u16,
    expected_connections: usize,
) -> (u16, Arc<Mutex<Vec<SocksExchange>>>, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback SOCKS5 peer");
    let port = listener.local_addr().expect("SOCKS5 proxy address").port();
    let exchanges = Arc::new(Mutex::new(Vec::new()));
    let state = Arc::clone(&exchanges);
    let handle = thread::spawn(move || {
        for _ in 0..expected_connections {
            let (mut stream, _) = listener.accept().expect("accept runtime SOCKS5");
            configured_timeouts(&stream);
            let mut exchange = SocksExchange::default();
            let mut greeting = [0u8; 3];
            stream
                .read_exact(&mut greeting)
                .expect("SOCKS5 peer receives three-byte greeting");
            exchange.greeting = greeting.to_vec();
            assert_eq!(
                greeting,
                [0x05, 0x01, 0x02],
                "SOCKS5 peer offers only username/password"
            );
            stream
                .write_all(&[0x05, 0x02])
                .expect("select username/password");
            stream.flush().expect("flush method selection");
            let mut auth_prefix = [0u8; 2];
            stream
                .read_exact(&mut auth_prefix)
                .expect("read RFC 1929 version and username length");
            assert_eq!(auth_prefix[0], 0x01, "RFC 1929 version");
            exchange.auth.extend_from_slice(&auth_prefix);
            let mut rest = vec![0u8; auth_prefix[1] as usize + 1];
            stream
                .read_exact(&mut rest)
                .expect("read username and password length");
            exchange.auth.extend_from_slice(&rest);
            let password_len = *rest.last().expect("password length byte") as usize;
            let mut password = vec![0u8; password_len];
            stream.read_exact(&mut password).expect("read password");
            exchange.auth.extend_from_slice(&password);
            let authorized = socks_auth_matches(&exchange.auth, SOCKS_USER, SOCKS_PASSWORD);
            if !authorized {
                exchange.unauthorized = true;
                lock(&state).push(exchange);
                stream
                    .write_all(&[0x01, 0x01])
                    .expect("write RFC 1929 failure");
                stream.flush().expect("flush auth failure");
                let _ = stream.shutdown(Shutdown::Both);
                continue;
            }
            stream
                .write_all(&[0x01, 0x00])
                .expect("write RFC 1929 success");
            stream.flush().expect("flush auth success");
            let mut prefix = [0u8; 4];
            stream
                .read_exact(&mut prefix)
                .expect("read SOCKS5 request prefix");
            exchange.connect.extend_from_slice(&prefix);
            assert_eq!(&prefix[..3], &[0x05, 0x01, 0x00], "SOCKS5 CONNECT command");
            match prefix[3] {
                0x03 => {
                    let mut length = [0u8; 1];
                    stream
                        .read_exact(&mut length)
                        .expect("read destination length");
                    exchange.connect.push(length[0]);
                    let mut rest = vec![0u8; length[0] as usize + 2];
                    stream
                        .read_exact(&mut rest)
                        .expect("read destination and port");
                    exchange.connect.extend_from_slice(&rest);
                }
                _ => panic!("test SOCKS5 peer expected a domain destination"),
            }
            let expected_connect = socks_connect_request(SOCKS_DEST, 80);
            assert_eq!(
                exchange.connect, expected_connect,
                "SOCKS5 CONNECT domain and port"
            );
            stream
                .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
                .expect("write SOCKS5 CONNECT success");
            stream.flush().expect("flush SOCKS5 success");
            lock(&state).push(exchange);
            let forwarded = read_http_head(&mut stream)
                .expect("SOCKS5 peer receives tunneled forwarded header");
            let mut origin =
                TcpStream::connect(("127.0.0.1", origin_port)).expect("connect loopback origin");
            configured_timeouts(&origin);
            origin
                .write_all(&forwarded)
                .expect("forward tunneled header to origin");
            origin.flush().expect("flush forwarded header");
            io::copy(&mut origin, &mut stream).expect("relay origin reply into SOCKS5 tunnel");
            stream.flush().expect("flush tunneled reply");
            let _ = stream.shutdown(Shutdown::Both);
        }
    });
    (port, exchanges, handle)
}

fn send_client_request(address: &str, request: &[u8]) -> Vec<u8> {
    let mut client = TcpStream::connect(address).expect("connect mixed loopback listener");
    client
        .set_read_timeout(Some(Duration::from_secs(8)))
        .expect("client read timeout");
    client
        .set_write_timeout(Some(Duration::from_secs(8)))
        .expect("client write timeout");
    client.write_all(request).expect("client writes request");
    client.flush().expect("client flushes request");
    let mut reply = Vec::new();
    client
        .read_to_end(&mut reply)
        .expect("client reads until runtime closes response");
    reply
}

fn wait_for_terminal_stats(runtime: u64, expected: &Value) -> Value {
    let deadline = Instant::now() + Duration::from_secs(8);
    loop {
        let status = expect_ok(
            invoke("runtime.status", Some(json!({"runtime": runtime}))),
            "runtime.status poll",
        );
        if status.get("stats") == Some(expected) {
            assert_eq!(
                status.get("state"),
                Some(&json!("running")),
                "runtime stays running until explicit stop"
            );
            return status;
        }
        if Instant::now() >= deadline {
            let state = status.get("state");
            let observed = status.get("stats").cloned().unwrap_or(Value::Null);
            panic!("named operation did not reach expected terminal stats; state={state:?} observed={observed}");
        }
        thread::sleep(Duration::from_millis(10));
    }
}

fn require_running_address(started: &Value) -> String {
    assert_eq!(started.get("state"), Some(&json!("running")));
    let address = started
        .get("mixed_address")
        .and_then(Value::as_str)
        .expect("running mixed_address");
    let (host, port) = address
        .rsplit_once(':')
        .expect("host:port listener address");
    assert_eq!(host, "127.0.0.1", "runtime binds loopback only");
    assert!(
        port.parse::<u16>().is_ok_and(|value| value != 0),
        "ephemeral listener port"
    );
    address.to_owned()
}

fn stop_destroy_and_check_retired(runtime: u64, terminal_stats: &Value) {
    let stopped = expect_ok(
        invoke("runtime.stop", Some(json!({"runtime": runtime}))),
        "runtime.stop",
    );
    assert_eq!(stopped.get("state"), Some(&json!("stopped")));
    assert_eq!(stopped.get("mixed_address"), Some(&Value::Null));
    assert_eq!(
        stopped.get("stats"),
        Some(terminal_stats),
        "stop preserves final counters"
    );

    let destroyed = expect_ok(
        invoke("runtime.destroy", Some(json!({"runtime": runtime}))),
        "runtime.destroy",
    );
    assert_eq!(destroyed.get("runtime"), Some(&json!(runtime)));
    assert_eq!(destroyed.get("destroyed"), Some(&json!(true)));
    assert_eq!(
        destroyed.get("final_status"),
        Some(&stopped),
        "destroy reports the already stopped status"
    );

    for method in [
        "runtime.status",
        "runtime.start",
        "runtime.stop",
        "runtime.destroy",
    ] {
        let error = expect_error(
            invoke(method, Some(json!({"runtime": runtime}))),
            method,
            "RUNTIME_NOT_FOUND",
        );
        assert!(error.get("rule_index").is_none());
    }
    let error = expect_error(
        invoke(
            "runtime.explain",
            Some(json!({"runtime": runtime, "host": HTTP_DEST, "port": 80})),
        ),
        "runtime.explain retired handle",
        "RUNTIME_NOT_FOUND",
    );
    assert!(error.get("rule_index").is_none());
}

#[test]
fn c_abi_named_http_connect_and_socks5_reach_real_loopback_origins_without_leaking_secrets() {
    let _serial = serial();
    assert_eq!(yone_abi_version(), 1, "ABI version stays frozen at one");

    // The frozen v1 baseline remains byte-for-byte intact on this candidate build.
    let (info_text, info_value) = invoke("core.info", None);
    assert_eq!(
        info_text, LEGACY_INFO_DATA,
        "core.info remains the accepted ABI v1 baseline"
    );
    assert_eq!(
        info_value["data"]["capabilities"]["named_outbound_execution"],
        json!(false)
    );
    let (_, legacy_stopped) = invoke("runtime.stop", Some(json!({"runtime": 0})));
    assert_eq!(legacy_stopped["error"]["code"], json!("RUNTIME_NOT_FOUND"));

    let capabilities = expect_ok(invoke("core.capabilities", None), "core.capabilities");
    assert_eq!(capabilities["named_outbound_execution"], json!(true));
    assert_eq!(capabilities["profile"], json!("named-tcp-v1"));
    assert_eq!(capabilities["candidate"], json!(true));
    assert_eq!(capabilities["accepted"], json!(false));
    assert_eq!(capabilities["activation"]["default_enabled"], json!(false));
    assert_eq!(
        capabilities["activation"]["requires_explicit_opt_in"],
        json!(true)
    );
    assert_eq!(
        capabilities["stats"]["extended_fields"],
        json!([
            "proxied",
            "named_failed",
            "handshake_bytes_up",
            "handshake_bytes_down"
        ])
    );
    assert_eq!(capabilities["stats"]["zero_values_omitted"], json!(true));

    // A legacy runtime still emits exactly the nine accepted fields while running.
    let legacy_yaml = "mixed-port: 0\nbind-address: 127.0.0.1\nmode: rule\nlog-level: warning\nrules:\n  - MATCH,DIRECT\n";
    let legacy_created = expect_ok(
        invoke("runtime.create", Some(json!({"config": legacy_yaml}))),
        "legacy runtime.create",
    );
    let legacy_id = legacy_created["runtime"]
        .as_u64()
        .expect("legacy runtime id");
    let legacy_started = expect_ok(
        invoke("runtime.start", Some(json!({"runtime": legacy_id}))),
        "legacy start",
    );
    let _legacy_address = require_running_address(&legacy_started);
    let legacy_status = expect_ok(
        invoke("runtime.status", Some(json!({"runtime": legacy_id}))),
        "legacy status",
    );
    let legacy_stats = legacy_status["stats"]
        .as_object()
        .expect("legacy stats object");
    assert_eq!(
        legacy_stats.len(),
        9,
        "legacy running status never serializes additive fields"
    );
    assert!(!legacy_stats.contains_key("proxied"));
    assert!(!legacy_stats.contains_key("named_failed"));
    assert!(!legacy_stats.contains_key("handshake_bytes_up"));
    assert!(!legacy_stats.contains_key("handshake_bytes_down"));
    expect_ok(
        invoke("runtime.stop", Some(json!({"runtime": legacy_id}))),
        "legacy stop",
    );
    let (legacy_stopped_text, _) = invoke("runtime.status", Some(json!({"runtime": legacy_id})));
    assert_eq!(
        legacy_stopped_text, LEGACY_STOPPED_DATA,
        "legacy idle status stays byte-for-byte v1 baseline"
    );
    expect_ok(
        invoke("runtime.destroy", Some(json!({"runtime": legacy_id}))),
        "legacy destroy",
    );

    let (origin_port, origin_heads, origin_thread) = spawn_origin();
    let (http_port, http_capture, http_thread) = spawn_http_proxy(origin_port, 1);
    let (socks_port, socks_captures, socks_thread) = spawn_socks_proxy(origin_port, 1);

    let config = named_yaml(http_port, socks_port, HTTP_PASSWORD, SOCKS_PASSWORD);
    let created = expect_ok(
        invoke("runtime.create", Some(json!({"config": config}))),
        "named runtime.create",
    );
    let runtime = created["runtime"].as_u64().expect("named runtime id");
    let summary = &created["summary"];
    assert_eq!(summary["mode"], json!("rule"));
    assert_eq!(summary["bind_address"], json!("127.0.0.1"));
    assert_eq!(summary["log_level"], json!("warning"));
    assert_eq!(summary["rule_count"], json!(4));
    assert_eq!(
        summary["declared_outbounds"],
        json!([
            {"name": "named-http", "kind": "http", "group": false},
            {"name": "named-socks5", "kind": "socks5", "group": false}
        ])
    );
    assert_eq!(summary["warnings"], json!([]));

    let http_decision = expect_ok(
        invoke(
            "runtime.explain",
            Some(json!({"runtime": runtime, "host": HTTP_DEST, "port": 80})),
        ),
        "explain named-http",
    );
    assert_eq!(
        http_decision,
        json!({"action": "NAMED_PROXY", "target": "named-http", "rule": format!("DOMAIN,{HTTP_DEST},named-http"), "rule_index": 1, "host": HTTP_DEST, "port": 80})
    );
    let socks_decision = expect_ok(
        invoke(
            "runtime.explain",
            Some(json!({"runtime": runtime, "host": SOCKS_DEST, "port": 80})),
        ),
        "explain named-socks5",
    );
    assert_eq!(
        socks_decision,
        json!({"action": "NAMED_PROXY", "target": "named-socks5", "rule": format!("DOMAIN,{SOCKS_DEST},named-socks5"), "rule_index": 2, "host": SOCKS_DEST, "port": 80})
    );
    let blocked_decision = expect_ok(
        invoke(
            "runtime.explain",
            Some(json!({"runtime": runtime, "host": "blocked.s5.invalid", "port": 443})),
        ),
        "explain blocked",
    );
    assert_eq!(blocked_decision["action"], json!("REJECT"));
    assert_eq!(blocked_decision["target"], json!("REJECT"));
    assert_eq!(blocked_decision["rule_index"], json!(3));

    let started = expect_ok(
        invoke("runtime.start", Some(json!({"runtime": runtime}))),
        "named runtime.start",
    );
    let address = require_running_address(&started);

    let http_wire = format!(
        "CONNECT {HTTP_DEST}:80 HTTP/1.1\r\nHost: {HTTP_DEST}:80\r\nProxy-Authorization: Basic {}\r\n\r\n",
        basic(HTTP_USER, HTTP_PASSWORD)
    );
    let socks_greeting = vec![0x05, 0x01, 0x02];
    let socks_auth = socks_auth_request(SOCKS_USER, SOCKS_PASSWORD);
    let socks_connect = socks_connect_request(SOCKS_DEST, 80);

    // 1. Plain HTTP through the named HTTP CONNECT peer.
    let http_reply_bytes = send_client_request(&address, HTTP_CLIENT_REQUEST.as_bytes());
    let http_origin_reply = origin_reply(HTTP_ORIGIN_BODY);
    assert_eq!(
        http_reply_bytes, http_origin_reply,
        "client receives the real origin response via HTTP CONNECT"
    );
    assert_no_synthetic_secret(&http_reply_bytes, "HTTP proxy client reply");
    let after_http = json!({
        "accepted": 1, "active": 0, "direct": 0, "proxied": 1, "rejected": 0, "unsupported": 0,
        "failed": 0, "cancelled": 0,
        "bytes_up": HTTP_FORWARDED_HEAD.len(), "bytes_down": http_origin_reply.len(),
        "handshake_bytes_up": HTTP_CLIENT_REQUEST.len() + http_wire.len(),
        "handshake_bytes_down": HTTP_CONNECT_OK.len()
    });
    wait_for_terminal_stats(runtime, &after_http);

    // 2. Plain HTTP through the named SOCKS5 peer.
    let socks_reply_bytes = send_client_request(&address, SOCKS_CLIENT_REQUEST.as_bytes());
    let socks_origin_reply = origin_reply(SOCKS_ORIGIN_BODY);
    assert_eq!(
        socks_reply_bytes, socks_origin_reply,
        "client receives the real origin response via SOCKS5"
    );
    assert_no_synthetic_secret(&socks_reply_bytes, "SOCKS5 proxy client reply");
    let after_socks = json!({
        "accepted": 2, "active": 0, "direct": 0, "proxied": 2, "rejected": 0, "unsupported": 0,
        "failed": 0, "cancelled": 0,
        "bytes_up": HTTP_FORWARDED_HEAD.len() + SOCKS_FORWARDED_HEAD.len(),
        "bytes_down": http_origin_reply.len() + socks_origin_reply.len(),
        "handshake_bytes_up": HTTP_CLIENT_REQUEST.len() + http_wire.len()
            + SOCKS_CLIENT_REQUEST.len() + socks_greeting.len() + socks_auth.len() + socks_connect.len(),
        "handshake_bytes_down": HTTP_CONNECT_OK.len() + 2 + 2 + 10
    });
    wait_for_terminal_stats(runtime, &after_socks);

    // The peers observed the exact credentials and protocol envelopes on their
    // real loopback sockets; no raw request carrying credentials is printed.
    let http_requests = lock(&http_capture.requests);
    assert_eq!(
        http_requests.len(),
        1,
        "one authenticated HTTP CONNECT request"
    );
    assert_eq!(
        http_requests[0],
        http_wire.as_bytes(),
        "exact HTTP CONNECT request with Basic credentials"
    );
    assert_eq!(http_capture.unauthorized.load(Ordering::SeqCst), 0);
    drop(http_requests);
    let socks_exchanges = lock(&socks_captures);
    assert_eq!(socks_exchanges.len(), 1, "one completed SOCKS5 exchange");
    assert_eq!(socks_exchanges[0].greeting, socks_greeting);
    assert_eq!(socks_exchanges[0].auth, socks_auth);
    assert_eq!(socks_exchanges[0].connect, socks_connect);
    assert!(!socks_exchanges[0].unauthorized);
    drop(socks_exchanges);
    let origin_requests = lock(&origin_heads);
    assert_eq!(
        origin_requests.len(),
        2,
        "two requests reached the independent origin"
    );
    assert_eq!(origin_requests[0], HTTP_FORWARDED_HEAD.as_bytes());
    assert_eq!(origin_requests[1], SOCKS_FORWARDED_HEAD.as_bytes());
    drop(origin_requests);

    http_thread.join().expect("HTTP CONNECT peer thread");
    socks_thread.join().expect("SOCKS5 peer thread");
    origin_thread.join().expect("origin thread");

    stop_destroy_and_check_retired(runtime, &after_socks);
}

#[test]
fn c_abi_named_upstream_authentication_failures_are_generic_and_count_named_failed() {
    let _serial = serial();
    let (http_port, http_capture, http_thread) = spawn_http_proxy(0, 1);
    let (socks_port, socks_captures, socks_thread) = spawn_socks_proxy(0, 1);

    let config = named_yaml(
        http_port,
        socks_port,
        WRONG_HTTP_PASSWORD,
        WRONG_SOCKS_PASSWORD,
    );
    let created = expect_ok(
        invoke("runtime.create", Some(json!({"config": config}))),
        "failing named runtime.create",
    );
    let runtime = created["runtime"].as_u64().expect("runtime id");
    let started = expect_ok(
        invoke("runtime.start", Some(json!({"runtime": runtime}))),
        "failing named start",
    );
    let address = require_running_address(&started);

    let expected_generic = named_failure_reply();
    let http_wire = format!(
        "CONNECT {HTTP_DEST}:80 HTTP/1.1\r\nHost: {HTTP_DEST}:80\r\nProxy-Authorization: Basic {}\r\n\r\n",
        basic(HTTP_USER, WRONG_HTTP_PASSWORD)
    );
    let http_reply = send_client_request(&address, HTTP_CLIENT_REQUEST.as_bytes());
    assert_eq!(
        http_reply, expected_generic,
        "HTTP authentication rejection becomes fixed generic 502"
    );
    assert_no_synthetic_secret(&http_reply, "generic HTTP named failure");
    let after_http_failure = json!({
        "accepted": 1, "active": 0, "direct": 0, "rejected": 0, "unsupported": 0,
        "failed": 1, "named_failed": 1, "cancelled": 0, "bytes_up": 0, "bytes_down": 0,
        "handshake_bytes_up": HTTP_CLIENT_REQUEST.len() + http_wire.len(),
        "handshake_bytes_down": HTTP_AUTH_FAILURE_REPLY.len() + expected_generic.len()
    });
    wait_for_terminal_stats(runtime, &after_http_failure);

    let socks_greeting = vec![0x05, 0x01, 0x02];
    let socks_auth = socks_auth_request(SOCKS_USER, WRONG_SOCKS_PASSWORD);
    let socks_reply = send_client_request(&address, SOCKS_CLIENT_REQUEST.as_bytes());
    assert_eq!(
        socks_reply, expected_generic,
        "SOCKS5 authentication rejection becomes fixed generic 502"
    );
    assert_no_synthetic_secret(&socks_reply, "generic SOCKS5 named failure");
    let after_socks_failure = json!({
        "accepted": 2, "active": 0, "direct": 0, "rejected": 0, "unsupported": 0,
        "failed": 2, "named_failed": 2, "cancelled": 0, "bytes_up": 0, "bytes_down": 0,
        "handshake_bytes_up": HTTP_CLIENT_REQUEST.len() + http_wire.len()
            + SOCKS_CLIENT_REQUEST.len() + socks_greeting.len() + socks_auth.len(),
        "handshake_bytes_down": HTTP_AUTH_FAILURE_REPLY.len() + expected_generic.len() + 2 + 2 + expected_generic.len()
    });
    let final_status = wait_for_terminal_stats(runtime, &after_socks_failure);
    assert!(
        !final_status["stats"]
            .as_object()
            .expect("stats object")
            .contains_key("proxied"),
        "failed named attempts never serialize a zero proxied counter"
    );
    assert_eq!(http_capture.unauthorized.load(Ordering::SeqCst), 1);
    assert_eq!(lock(&http_capture.requests).len(), 1);
    assert!(
        lock(&http_capture.requests)
            .first()
            .is_some_and(|head| request_uses_basic(head, HTTP_USER, WRONG_HTTP_PASSWORD)),
        "peer actually received the wrong synthetic HTTP password before returning 407"
    );
    let socks_exchanges = lock(&socks_captures);
    assert_eq!(socks_exchanges.len(), 1);
    assert!(
        socks_exchanges[0].unauthorized,
        "SOCKS5 peer actually rejected the wrong synthetic password"
    );
    assert_eq!(socks_exchanges[0].greeting, socks_greeting);
    assert!(socks_auth_matches(
        &socks_exchanges[0].auth,
        SOCKS_USER,
        WRONG_SOCKS_PASSWORD
    ));
    assert!(
        socks_exchanges[0].connect.is_empty(),
        "CONNECT is never sent after RFC 1929 failure"
    );
    drop(socks_exchanges);

    http_thread.join().expect("HTTP auth failure peer thread");
    socks_thread
        .join()
        .expect("SOCKS5 auth failure peer thread");
    stop_destroy_and_check_retired(runtime, &after_socks_failure);
}

#[test]
fn c_abi_named_configuration_and_schema_errors_never_echo_synthetic_credentials() {
    let _serial = serial();
    let endpoint = "type: http\n    server: 127.0.0.1\n    port: 18080";

    let missing_password = format!(
        "mixed-port: 0\nmode: rule\nlog-level: warning\ns5-outbound: named-tcp-v1\nproxies:\n  - name: missing-secret\n    {endpoint}\n    username: {HTTP_USER}\nrules:\n  - MATCH,DIRECT\n"
    );
    let error = expect_error(
        invoke("runtime.create", Some(json!({"config": missing_password}))),
        "incomplete named credentials",
        "INVALID_NAMED_CREDENTIALS",
    );
    assert_eq!(error["message"], json!("proxies[0] username and password must both be absent or both be non-empty strings of at most 255 bytes without ASCII control characters"));
    assert!(error.get("rule_index").is_none());

    let unsupported_type = format!(
        "mixed-port: 0\nmode: rule\nlog-level: warning\ns5-outbound: named-tcp-v1\nproxies:\n  - name: typed-secret\n    type: {HTTP_PASSWORD}\n    server: 127.0.0.1\n    port: 18080\n    username: {HTTP_USER}\n    password: {SOCKS_PASSWORD}\nrules:\n  - MATCH,DIRECT\n"
    );
    let error = expect_error(
        invoke("runtime.create", Some(json!({"config": unsupported_type}))),
        "unsupported named type containing secret",
        "UNSUPPORTED_OUTBOUND_TYPE",
    );
    assert_eq!(
        error["message"],
        json!("proxies[0] type must be exactly http or socks5")
    );
    assert!(error.get("rule_index").is_none());

    let unsupported_field = format!(
        "mixed-port: 0\nmode: rule\nlog-level: warning\ns5-outbound: named-tcp-v1\nproxies:\n  - name: field-secret\n    {endpoint}\n    username: {HTTP_USER}\n    password: {HTTP_PASSWORD}\n    credential-probe: {SOCKS_PASSWORD}\nrules:\n  - MATCH,DIRECT\n"
    );
    let error = expect_error(
        invoke("runtime.create", Some(json!({"config": unsupported_field}))),
        "unsupported named field containing secret",
        "UNSUPPORTED_OUTBOUND_FIELD",
    );
    assert!(error.get("rule_index").is_none());
    assert!(error["message"]
        .as_str()
        .is_some_and(|message| message.contains("proxies[0]")));
    assert_no_synthetic_secret(
        error.to_string().as_bytes(),
        "unsupported named field error",
    );

    let bad_profile = format!(
        "mixed-port: 0\nmode: rule\nlog-level: warning\ns5-outbound: {HTTP_PASSWORD}\nproxies:\n  - name: profile-secret\n    {endpoint}\n    username: {SOCKS_USER}\n    password: {SOCKS_PASSWORD}\nrules:\n  - MATCH,DIRECT\n"
    );
    let error = expect_error(
        invoke("runtime.create", Some(json!({"config": bad_profile}))),
        "unsupported profile containing secret",
        "UNSUPPORTED_S5_OUTBOUND_PROFILE",
    );
    assert!(error.get("rule_index").is_none());
    assert!(error["message"]
        .as_str()
        .is_some_and(|message| !message.is_empty()));

    let duplicated_name = format!(
        "mixed-port: 0\nmode: rule\nlog-level: warning\ns5-outbound: named-tcp-v1\nproxies:\n  - name: duplicated\n    {endpoint}\n    username: {HTTP_USER}\n    password: {HTTP_PASSWORD}\n  - name: duplicated\n    {endpoint}\n    username: {SOCKS_USER}\n    password: {SOCKS_PASSWORD}\nrules:\n  - MATCH,DIRECT\n"
    );
    let error = expect_error(
        invoke("runtime.create", Some(json!({"config": duplicated_name}))),
        "duplicate named outbound with secrets",
        "DUPLICATE_OUTBOUND",
    );
    assert!(error.get("rule_index").is_none());
    assert_no_synthetic_secret(error.to_string().as_bytes(), "duplicate named error");

    // A malformed params object is still the non-reflecting schema error.
    for params in [json!({}), json!({"runtime": 1}), json!([]), json!("x")] {
        let error = expect_error(
            invoke("core.capabilities", Some(params)),
            "core.capabilities strict params",
            "INVALID_PARAMS",
        );
        assert_eq!(error["message"], json!("core.capabilities takes no params"));
    }
}
