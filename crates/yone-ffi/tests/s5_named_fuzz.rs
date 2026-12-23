//! Fixed-seed strict-object regression for the real exported C ABI.
//!
//! This is an additive S5 candidate test. It calls only `yone_invoke_json`,
//! `yone_abi_version` and `yone_string_free`; it does not exercise or weaken
//! any existing test. Every non-null returned pointer is owned by `Reply` and
//! released exactly once in `Drop`. The accounting at the end proves every
//! reply constructed by this process was released.
//!
//! Boundary of the guarantee: the top-level envelope and the direct `params`
//! member are rejected on duplicate keys. Nested values are opaque JSON here.
//! Nested duplicate keys are deliberately placed only in positions whose
//! typed shape is invalid (or where an explicit `params` value is refused by
//! `core.info` / `core.capabilities`). Those requests fail closed with the
//! exact public error; this test does not claim recursive duplicate detection.

use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::ffi::CStr;
use std::os::raw::c_char;
use std::sync::atomic::{AtomicUsize, Ordering};

use yone_ffi::{yone_abi_version, yone_invoke_json, yone_string_free};

const MAX_REQUEST_BYTES: usize = 2 * 1024 * 1024;
const MAX_CONFIG_BYTES: usize = 1024 * 1024;
const SEED: u64 = 0x5335_B3F0_2026_1223;
const ROUNDS: usize = 64;

const INVALID_REQUEST: &str = "INVALID_REQUEST";
const INVALID_PARAMS: &str = "INVALID_PARAMS";
const UNKNOWN_METHOD: &str = "UNKNOWN_METHOD";
const RUNTIME_NOT_FOUND: &str = "RUNTIME_NOT_FOUND";
const REQUEST_TOO_LARGE: &str = "REQUEST_TOO_LARGE";
const CONFIG_TOO_LARGE: &str = "CONFIG_TOO_LARGE";
const CONFIG_YAML_INVALID: &str = "CONFIG_YAML_INVALID";

const MSG_OBJECT: &str = "request must be a JSON object with a string method and optional params";
const MSG_JSON: &str = "request is not valid JSON";
const MSG_UTF8: &str = "request is not valid UTF-8";
const MSG_SCHEMA: &str = "params do not match the method schema";
const MSG_INFO: &str = "core.info takes no params";
const MSG_CAPABILITIES: &str = "core.capabilities takes no params";
const MSG_UNKNOWN: &str = "method is not a recognized Yone operation";
const MSG_REQUEST_TOO_LARGE: &str = "request exceeds 2097152 bytes";
const MSG_CONFIG_TOO_LARGE: &str = "configuration exceeds 1048576 bytes";

const VALID_CONFIG: &str =
    "mixed-port: 0\nrules:\n  - DOMAIN-SUFFIX,blocked.invalid,REJECT\n  - MATCH,DIRECT\n";
const RUNTIME_METHODS: [&str; 6] = [
    "runtime.create",
    "runtime.start",
    "runtime.status",
    "runtime.stop",
    "runtime.destroy",
    "runtime.explain",
];
const BUSINESS_NAMES: [&str; 5] = [
    "华东-节点_07",
    "naïve-proxy",
    "東京 edge",
    "ελληνικά-κόμβος",
    "ordinary-node-42",
];
const NESTED_KEYS: [&str; 8] = [
    "runtime",
    "config",
    "host",
    "port",
    "probe_extra",
    "probe_nested",
    "password",
    "user",
];

static INVOKED: AtomicUsize = AtomicUsize::new(0);
static RELEASED: AtomicUsize = AtomicUsize::new(0);

/// Owns exactly one non-null response from the real C ABI. No method copies
/// or moves the raw pointer, and `Drop` frees it once.
struct Reply {
    pointer: *mut c_char,
    raw: String,
}

impl Reply {
    fn from_pointer(pointer: *mut c_char) -> Self {
        assert!(
            !pointer.is_null(),
            "the real ABI must return an owned reply"
        );
        // The C contract promises a valid NUL-terminated UTF-8 response.
        let raw = unsafe { CStr::from_ptr(pointer) }
            .to_str()
            .expect("ABI reply must be UTF-8")
            .to_owned();
        INVOKED.fetch_add(1, Ordering::SeqCst);
        Self { pointer, raw }
    }

    fn invoke_bytes(bytes: &[u8]) -> Self {
        assert!(!bytes.contains(&0), "C input cannot carry an interior NUL");
        let mut input = Vec::with_capacity(bytes.len() + 1);
        input.extend_from_slice(bytes);
        input.push(0);
        let pointer = unsafe { yone_invoke_json(input.as_ptr().cast::<c_char>()) };
        drop(input);
        Self::from_pointer(pointer)
    }

    fn invoke_null() -> Self {
        let pointer = unsafe { yone_invoke_json(std::ptr::null()) };
        Self::from_pointer(pointer)
    }

    fn json(&self) -> Value {
        serde_json::from_str(&self.raw)
            .unwrap_or_else(|error| panic!("ABI reply is not JSON ({error}): {}", self.raw))
    }

    fn raw(&self) -> &str {
        &self.raw
    }
}

impl Drop for Reply {
    fn drop(&mut self) {
        unsafe { yone_string_free(self.pointer) };
        RELEASED.fetch_add(1, Ordering::SeqCst);
    }
}

fn invoke_text(request: &str) -> Reply {
    Reply::invoke_bytes(request.as_bytes())
}

fn assert_reply_eq(reply: Reply, expected: Value, label: &str) {
    let actual = reply.json();
    assert_eq!(actual, expected, "{label}: raw reply: {}", reply.raw());
}

fn assert_fixed_error(reply: Reply, code: &str, message: &str, label: &str) {
    assert_reply_eq(
        reply,
        json!({"ok": false, "error": {"code": code, "message": message}}),
        label,
    );
}

fn assert_ok(reply: &Reply, label: &str) -> Value {
    let actual = reply.json();
    let object = actual
        .as_object()
        .unwrap_or_else(|| panic!("{label}: not a response object"));
    assert_eq!(
        object.len(),
        2,
        "{label}: success envelope has exactly two members: {actual}"
    );
    assert_eq!(
        object.get("ok"),
        Some(&Value::Bool(true)),
        "{label}: {actual}"
    );
    object
        .get("data")
        .unwrap_or_else(|| panic!("{label}: success is missing data: {actual}"))
        .clone()
}

/// JSON assembled from an ordered member list, including intentional repeats.
/// `serde_json::Value` cannot represent duplicate object members; the parser
/// under test must receive the raw spelling, never a pre-deduplicated map.
#[derive(Clone, Debug, PartialEq)]
enum RawJson {
    Null,
    Bool(bool),
    Int(i64),
    Text(String),
    Array(Vec<RawJson>),
    Object(Vec<(String, RawJson)>),
    /// Authored JSON scalar with a distinct spelling (for example `1.25`).
    Raw(String),
}

impl RawJson {
    fn text(value: &str) -> Self {
        Self::Text(value.to_owned())
    }

    fn object(entries: impl IntoIterator<Item = (&'static str, RawJson)>) -> Self {
        Self::Object(
            entries
                .into_iter()
                .map(|(key, value)| (key.to_owned(), value))
                .collect(),
        )
    }

    fn render(&self) -> String {
        match self {
            Self::Null => "null".to_owned(),
            Self::Bool(value) => value.to_string(),
            Self::Int(value) => value.to_string(),
            Self::Text(value) => serde_json::to_string(value).expect("string JSON encoding"),
            Self::Array(items) => {
                let parts: Vec<String> = items.iter().map(Self::render).collect();
                format!("[{}]", parts.join(","))
            }
            Self::Object(entries) => {
                let mut out = String::from("{");
                for (index, (key, value)) in entries.iter().enumerate() {
                    if index != 0 {
                        out.push(',');
                    }
                    out.push_str(&serde_json::to_string(key).expect("key JSON encoding"));
                    out.push(':');
                    out.push_str(&value.render());
                }
                out.push('}');
                out
            }
            Self::Raw(raw) => raw.clone(),
        }
    }
}

fn envelope(method: &str, params: RawJson) -> String {
    RawJson::object([("method", RawJson::text(method)), ("params", params)]).render()
}

fn fixed_params(runtime: i64) -> RawJson {
    RawJson::object([("runtime", RawJson::Int(runtime))])
}

fn explain_params(runtime: i64, host: &str, port: i64) -> RawJson {
    RawJson::object([
        ("runtime", RawJson::Int(runtime)),
        ("host", RawJson::text(host)),
        ("port", RawJson::Int(port)),
    ])
}

/// xorshift64*: deterministic across hosts and Rust releases. No OS entropy,
/// clock, thread scheduling or hash-map iteration participates in generation.
struct Prng {
    state: u64,
}

impl Prng {
    fn new(seed: u64) -> Self {
        assert_ne!(seed, 0, "xorshift state must be nonzero");
        Self { state: seed }
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.state;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.state = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn below(&mut self, upper: usize) -> usize {
        assert!(upper > 0);
        (self.next_u64() % upper as u64) as usize
    }

    fn between(&mut self, low: usize, high_inclusive: usize) -> usize {
        assert!(low <= high_inclusive);
        low + self.below(high_inclusive - low + 1)
    }

    fn pick<'a>(&mut self, values: &'a [&'a str]) -> &'a str {
        let index = self.below(values.len());
        values[index]
    }
}

fn primitive(rng: &mut Prng) -> RawJson {
    match rng.below(8) {
        0 => RawJson::Null,
        1 => RawJson::Bool(rng.below(2) == 1),
        2 => RawJson::Int(rng.next_u64() as i64),
        3 => RawJson::text(rng.pick(&BUSINESS_NAMES)),
        4 => RawJson::text("quote-\"-slash-\\-tab-\t-东京"),
        5 => RawJson::Raw("1.25".to_owned()),
        6 => RawJson::Raw("-0.0".to_owned()),
        _ => RawJson::text(""),
    }
}

fn member_value(rng: &mut Prng, parent_depth: usize) -> RawJson {
    if parent_depth > 1 {
        generated_nested(rng, parent_depth - 1)
    } else {
        primitive(rng)
    }
}

/// An object with at least one duplicated key whose two values differ. Both
/// values of a deep member may themselves contain repeated-key objects and
/// arrays of such objects. Returns an object at least at the outer level.
fn duplicate_object(rng: &mut Prng, depth: usize) -> RawJson {
    assert!(depth >= 1);
    let repeated = rng.pick(&NESTED_KEYS).to_owned();
    let first = member_value(rng, depth);
    let mut second = member_value(rng, depth);
    if second == first {
        // Distinct values make last-key-wins observable to the parser.
        second = if first == RawJson::Null {
            RawJson::Bool(false)
        } else {
            RawJson::Null
        };
    }
    let mut entries: Vec<(String, RawJson)> = Vec::new();
    if rng.below(2) == 1 {
        entries.push((rng.pick(&NESTED_KEYS).to_owned(), member_value(rng, depth)));
    }
    entries.push((repeated.clone(), first));
    if rng.below(2) == 1 {
        entries.push((rng.pick(&NESTED_KEYS).to_owned(), member_value(rng, depth)));
    }
    // Insert the last word at any position, so repeats need not be adjacent.
    let position = rng.below(entries.len() + 1);
    entries.insert(position, (repeated, second));
    RawJson::Object(entries)
}

/// Objects always carry repeated members (with nested generated objects);
/// arrays always carry an object element with repeated members, and may mix
/// it with scalars, further objects, nested arrays or equal-length positional
/// forms. The shape is intentionally heterogeneous, never a typed schema.
fn generated_nested(rng: &mut Prng, depth: usize) -> RawJson {
    assert!(depth >= 1);
    if rng.below(2) == 0 {
        let len = rng.between(1, 2);
        let mut items = Vec::with_capacity(len);
        items.push(duplicate_object(rng, depth));
        if len == 2 {
            items.push(member_value(rng, depth));
        }
        RawJson::Array(items)
    } else {
        duplicate_object(rng, depth)
    }
}

/// Returns (objects, arrays, repeated-key surplus members) over the tree.
fn shape_stats(value: &RawJson) -> (usize, usize, usize) {
    match value {
        RawJson::Object(entries) => {
            let mut unique = BTreeSet::new();
            let mut repeated = 0;
            let (mut objects, mut arrays) = (1, 0);
            for (key, child) in entries {
                if !unique.insert(key.as_str()) {
                    repeated += 1;
                }
                let (o, a, d) = shape_stats(child);
                objects += o;
                arrays += a;
                repeated += d;
            }
            (objects, arrays, repeated)
        }
        RawJson::Array(items) => {
            let (mut objects, mut arrays, mut repeated) = (0, 1, 0);
            for child in items {
                let (o, a, d) = shape_stats(child);
                objects += o;
                arrays += a;
                repeated += d;
            }
            (objects, arrays, repeated)
        }
        _ => (0, 0, 0),
    }
}

fn check_encoding_and_limits() {
    assert_eq!(yone_abi_version(), 1, "C ABI version remains v1");

    assert_fixed_error(
        Reply::invoke_null(),
        INVALID_REQUEST,
        "request pointer is null",
        "null request pointer",
    );

    // UTF-8 is checked on the C string before any length or JSON handling.
    let invalid_utf8: [&[u8]; 6] = [
        &[0xff],
        b"\x80",
        b"{\x22method\x22:\x22core.info\x22,\x22params\x22:\x22\xff\x22}",
        b"{\xc0\xaf}",
        b"core.info\xe2\x82",
        b"{\x22method\x22:\x22\xf0\x9f\x92\x22}",
    ];
    for (index, bytes) in invalid_utf8.iter().enumerate() {
        assert_fixed_error(
            Reply::invoke_bytes(bytes),
            INVALID_REQUEST,
            MSG_UTF8,
            &format!("invalid utf8[{index}]"),
        );
    }

    let canonical_info = invoke_text(r#"{"method":"core.info"}"#);
    let canonical_data = assert_ok(&canonical_info, "canonical core.info");
    assert_eq!(
        canonical_data["capabilities"]["named_outbound_execution"],
        json!(false),
        "the frozen core.info projection must not advertise candidate execution"
    );

    // Exactly the cap is accepted; one byte more is rejected before parsing.
    let mut exact = String::from(r#"{"method":"core.info"}"#);
    exact.extend(std::iter::repeat_n(' ', MAX_REQUEST_BYTES - exact.len()));
    assert_eq!(exact.len(), MAX_REQUEST_BYTES);
    let padded = invoke_text(&exact);
    assert_eq!(assert_ok(&padded, "exact request cap"), canonical_data);
    let over = format!("{exact} ");
    assert_eq!(over.len(), MAX_REQUEST_BYTES + 1);
    assert_fixed_error(
        invoke_text(&over),
        REQUEST_TOO_LARGE,
        MSG_REQUEST_TOO_LARGE,
        "valid JSON at request cap + 1",
    );
    drop(over);
    exact.push(' ');
    exact.pop();
    exact.push('{'); // valid UTF-8, syntactically invalid, still exactly the cap
    exact.pop();
    drop(exact);

    // The cap is checked before JSON syntax: whitespace one byte over the cap.
    let all_space_over = vec![b' '; MAX_REQUEST_BYTES + 1];
    assert_fixed_error(
        Reply::invoke_bytes(&all_space_over),
        REQUEST_TOO_LARGE,
        MSG_REQUEST_TOO_LARGE,
        "non-JSON bytes over request cap",
    );
    // C input is read as a C string: its string length is checked in UTF-8
    // first, so an invalid byte at the end is an encoding error, not a size one.
    let mut invalid_over = vec![b' '; MAX_REQUEST_BYTES + 1];
    let base = br#"{"method":"core.info"}"#;
    invalid_over[..base.len()].copy_from_slice(base);
    let last = invalid_over.len() - 1;
    invalid_over[last] = 0xff;
    assert_fixed_error(
        Reply::invoke_bytes(&invalid_over),
        INVALID_REQUEST,
        MSG_UTF8,
        "invalid UTF-8 over request cap",
    );
    let valid_size_invalid_json = vec![b' '; MAX_REQUEST_BYTES];
    assert_fixed_error(
        Reply::invoke_bytes(&valid_size_invalid_json),
        INVALID_REQUEST,
        MSG_JSON,
        "whitespace at exact request cap is not JSON",
    );

    // A request below 2 MiB can still carry a config above its own 1 MiB cap.
    let oversized_config = "x".repeat(MAX_CONFIG_BYTES + 1);
    let config_json = serde_json::to_string(&oversized_config).expect("encode config");
    let create = format!(r#"{{"method":"runtime.create","params":{{"config":{config_json}}}}}"#);
    assert!(create.len() < MAX_REQUEST_BYTES);
    assert_fixed_error(
        invoke_text(&create),
        CONFIG_TOO_LARGE,
        MSG_CONFIG_TOO_LARGE,
        "config cap + 1 through runtime.create",
    );
}

fn check_explicit_shapes() {
    // Generic envelope failures. Every case is macro-authored so the expected
    // spelling and number of duplicate members are visible to a reviewer.
    for (index, request) in [
        "null",
        "true",
        "false",
        "0",
        "-1",
        "1.25",
        r#""core.info""#,
        "\"\"",
        "[]",
        r#"["core.info",null]"#,
        r#"["runtime.status",{"runtime":1}]"#,
        r#"[{"method":"core.info","method":"runtime.status"}]"#,
        r#"[[{"method":"core.info"}]]"#,
        "{}",
        r#"{"params":null}"#,
        r#"{"method":null}"#,
        r#"{"method":1}"#,
        r#"{"method":["core.info"]}"#,
        r#"{"method":"core.info","extra":1}"#,
        r#"{"extra":1,"method":"core.info"}"#,
        r#"{"method":"core.info","extra":{"probe":1,"probe":2}}"#,
        r#"{"method":"core.info","method":"core.info"}"#,
        r#"{"method":"runtime.status","method":"core.info"}"#,
        r#"{"method":"core.info","m\u0065thod":"runtime.status"}"#,
        r#"{"params":null,"params":null,"method":"core.info"}"#,
        r#"{"params":{},"par\u0061ms":{},"method":"core.info"}"#,
        r#"{"method":"core.info","extra":1,"extra":2}"#,
        r#"{"method":"core.info","method":"core.info","extra":1,"extra":2}"#,
    ]
    .iter()
    .enumerate()
    {
        assert_fixed_error(
            invoke_text(request),
            INVALID_REQUEST,
            MSG_OBJECT,
            &format!("envelope shape[{index}] = {request}"),
        );
    }

    // Syntax failures are a separate public category and do not echo input.
    for (index, request) in [
        "",
        " ",
        "{",
        r#"{"method":"core.info""#,
        r#"{"method":"core.info",}"#,
        r#"{"method":"core.info"} {}"#,
    ]
    .iter()
    .enumerate()
    {
        assert_fixed_error(
            invoke_text(request),
            INVALID_REQUEST,
            MSG_JSON,
            &format!("syntax[{index}] = {request:?}"),
        );
    }

    // Direct params maps reject a repeated key before typed deserialization,
    // even for methods where the value would otherwise fail a field type.
    for method in RUNTIME_METHODS {
        for spell in [
            r#"{"probe":1,"probe":2}"#,
            r#"{"probe":1,"pr\u006fbe":2}"#,
            r#"{"probe":1,"extra":2,"probe":3,"extra":4}"#,
            r#"{"runtime":"1","runtime":"2"}"#,
        ] {
            let request = format!(r#"{{"method":"{method}","params":{spell}}}"#);
            assert_fixed_error(
                invoke_text(&request),
                INVALID_PARAMS,
                MSG_SCHEMA,
                &format!("direct duplicate params for {method}: {spell}"),
            );
        }
        // Positional arrays, including arrays whose element objects repeat keys.
        for spell in [
            r#"[]"#,
            r#"[{"runtime":1,"runtime":2}]"#,
            r#"[{"config":"x","config":"y"}]"#,
            r#"[null,[{"probe":1,"pr\u006fbe":2}]]"#,
        ] {
            let request = format!(r#"{{"method":"{method}","params":{spell}}}"#);
            assert_fixed_error(
                invoke_text(&request),
                INVALID_PARAMS,
                MSG_SCHEMA,
                &format!("positional params for {method}: {spell}"),
            );
        }
    }

    // Equal-length positional arrays: these carry exactly the number, order
    // and value types of the named fields, but params must be an object/map.
    // There is no positional calling convention for any runtime method.
    let cfg = serde_json::to_string(VALID_CONFIG).expect("encode valid config");
    for (method, spell) in [
        ("runtime.create", format!("[{cfg}]")),
        ("runtime.start", "[1]".to_owned()),
        ("runtime.status", "[1]".to_owned()),
        ("runtime.stop", "[1]".to_owned()),
        ("runtime.destroy", "[1]".to_owned()),
        ("runtime.explain", r#"[1,"allowed.invalid",80]"#.to_owned()),
        ("runtime.explain", r#"[1,"blocked.invalid",443]"#.to_owned()),
        (
            "runtime.explain",
            r#"[null,"allowed.invalid",80]"#.to_owned(),
        ),
        (
            "runtime.explain",
            r#"[1,"allowed.invalid",null]"#.to_owned(),
        ),
    ] {
        let request = format!(r#"{{"method":"{method}","params":{spell}}}"#);
        assert_fixed_error(
            invoke_text(&request),
            INVALID_PARAMS,
            MSG_SCHEMA,
            &format!("equal-arity positional params for {method}: {spell}"),
        );
    }

    // runtime.create: two individually valid configs still form invalid params
    // when the direct key is repeated. No config is parsed or runtime allocated.
    let cfg = serde_json::to_string(VALID_CONFIG).expect("encode valid config");
    let duplicate_configs = [
        format!(r#"{{"config":{cfg},"config":{cfg}}}"#),
        format!(r#"{{"config":{cfg},"config":"[unterminated"}}"#),
        format!(r#"{{"config":"[unterminated","config":{cfg}}}"#),
        format!(r#"{{"config":{cfg},"c\u006fnfig":{cfg}}}"#),
        format!(r#"{{"extra":1,"extra":2,"config":{cfg}}}"#),
        format!(r#"{{"config":{cfg},"config":{cfg},"extra":true}}"#),
    ];
    for (index, params) in duplicate_configs.iter().enumerate() {
        let request = format!(r#"{{"method":"runtime.create","params":{params}}}"#);
        assert_fixed_error(
            invoke_text(&request),
            INVALID_PARAMS,
            MSG_SCHEMA,
            &format!("runtime.create duplicate configs[{index}]"),
        );
    }

    // Lifecycle fields repeated or exchanged for positional arrays are refused
    // before touching any runtime state or invoking a listener lifecycle call.
    for method in [
        "runtime.start",
        "runtime.status",
        "runtime.stop",
        "runtime.destroy",
    ] {
        for spell in [
            r#"{"runtime":1,"runtime":2}"#,
            r#"{"runtime":1,"runt\u0069me":2}"#,
            r#"{"runtime":1,"runtime":1}"#,
        ] {
            let request = format!(r#"{{"method":"{method}","params":{spell}}}"#);
            assert_fixed_error(
                invoke_text(&request),
                INVALID_PARAMS,
                MSG_SCHEMA,
                &format!("{method} repeated runtime: {spell}"),
            );
        }
    }
    for spell in [
        r#"{"runtime":1,"runtime":2,"host":"allowed.invalid","port":80}"#,
        r#"{"runtime":1,"host":"blocked.invalid","host":"allowed.invalid","port":80}"#,
        r#"{"runtime":1,"host":"allowed.invalid","h\u006fst":"blocked.invalid","port":80}"#,
        r#"{"runtime":1,"host":"allowed.invalid","port":80,"port":443}"#,
        r#"{"runtime":1,"host":"allowed.invalid","port":80,"extra":{"k":1,"k":2}}"#,
    ] {
        let request = format!(r#"{{"method":"runtime.explain","params":{spell}}}"#);
        assert_fixed_error(
            invoke_text(&request),
            INVALID_PARAMS,
            MSG_SCHEMA,
            &format!("runtime.explain repeated field: {spell}"),
        );
    }

    // core.info accepts only an omitted or null params member. Nested repeated
    // keys are exercised here as rejected opaque content; the failing rule is
    // the explicit non-null params shape, not a recursive duplicate-key report.
    for (index, params) in [
        "{}",
        r#"{"x":1}"#,
        r#"{"x":"allowed.invalid","x":"blocked.invalid"}"#,
        r#"{"x":"allowed.invalid","\u0078":"blocked.invalid"}"#,
        r#"{"x":{"probe":1,"probe":2}}"#,
        r#"{"x":{"probe":1,"pr\u006fbe":2}}"#,
        r#"{"x":{"y":{"z":{"k":1,"k":2}}}}"#,
        r#"{"x":[{"k":1,"k":2},{"y":[{"a":"first","a":"last"}]}]}"#,
        r#"[{"probe":1,"probe":2}]"#,
        r#"[null,[]]"#,
        "\"\"",
        "0",
        "true",
        "[]",
    ]
    .iter()
    .enumerate()
    {
        let request = format!(r#"{{"method":"core.info","params":{params}}}"#);
        assert_fixed_error(
            invoke_text(&request),
            INVALID_PARAMS,
            MSG_INFO,
            &format!("core.info explicit params[{index}] = {params}"),
        );
    }
    for (index, request) in [
        r#"{"method":"core.capabilities","params":{}}"#,
        r#"{"method":"core.capabilities","params":{"probe":1,"probe":2}}"#,
        r#"{"method":"core.capabilities","params":[{"probe":1,"probe":2}]}"#,
        r#"{"method":"core.capabilities","params":[]}"#,
        r#"{"method":"core.capabilities","params":false}"#,
    ]
    .iter()
    .enumerate()
    {
        assert_fixed_error(
            invoke_text(request),
            INVALID_PARAMS,
            MSG_CAPABILITIES,
            &format!("core.capabilities explicit params[{index}] = {request}"),
        );
    }

    // Dispatch to an unknown method fails as unknown after envelope parsing;
    // params variants are not typed for an operation that does not exist.
    for (index, request) in [
        r#"{"method":"no.such.method"}"#,
        r#"{"method":"no.such.method","params":{"probe":1,"probe":2}}"#,
        r#"{"method":"no.such.method","params":[{"probe":1,"probe":2}]}"#,
        r#"{"params":null,"method":"no.such.method"}"#,
        r#"{"params":42,"method":"no.such.method"}"#,
        r#"{"method":"core.INFO"}"#,
    ]
    .iter()
    .enumerate()
    {
        assert_fixed_error(
            invoke_text(request),
            UNKNOWN_METHOD,
            MSG_UNKNOWN,
            &format!("unknown method[{index}] = {request}"),
        );
    }
}

fn check_generated_shapes() {
    let mut rng = Prng::new(SEED);
    let (mut objects, mut arrays, mut repeated_members) = (0usize, 0usize, 0usize);
    let (mut object_roots, mut array_roots) = (0usize, 0usize);
    let mut invocations = 0usize;

    for round in 0..ROUNDS {
        let depth = rng.between(1, 3);
        let value = generated_nested(&mut rng, depth);
        match value {
            RawJson::Object(_) => object_roots += 1,
            RawJson::Array(_) => array_roots += 1,
            _ => panic!("generator must return an object or array at depth {depth}"),
        }
        let (o, a, d) = shape_stats(&value);
        assert!(
            o >= 1 && d >= 1,
            "round {round}: every generated tree needs repeated-key objects"
        );
        objects += o;
        arrays += a;
        repeated_members += d;

        // 1. A generated nested value used as the complete top-level request.
        let raw_top = value.render();
        assert_fixed_error(
            invoke_text(&raw_top),
            INVALID_REQUEST,
            MSG_OBJECT,
            &format!("seed={SEED:#x} round={round} depth={depth} raw top-level"),
        );
        invocations += 1;

        // 2. Generated nested values as direct params, including arrays of
        //    repeated-key elements and repeated-key objects at every depth.
        for method in RUNTIME_METHODS {
            let request = envelope(method, value.clone());
            assert_fixed_error(
                invoke_text(&request),
                INVALID_PARAMS,
                MSG_SCHEMA,
                &format!("seed={SEED:#x} round={round} {method} generated direct params"),
            );
            invocations += 1;
        }
        for (method, message) in [
            ("core.info", MSG_INFO),
            ("core.capabilities", MSG_CAPABILITIES),
        ] {
            let direct = envelope(method, value.clone());
            assert_fixed_error(
                invoke_text(&direct),
                INVALID_PARAMS,
                message,
                &format!("seed={SEED:#x} round={round} {method} generated direct params"),
            );
            invocations += 1;

            // Nested beneath an otherwise ordinary params member: arrays and
            // objects at each level are opaque and the non-null shape fails.
            let nested = envelope(method, RawJson::object([("probe_nested", value.clone())]));
            assert_fixed_error(
                invoke_text(&nested),
                INVALID_PARAMS,
                message,
                &format!("seed={SEED:#x} round={round} {method} generated nested value"),
            );
            invocations += 1;
        }

        // 3. Generated values nested inside well-formed typed request objects
        //    but at type-incompatible positions. None can deserialize as the
        //    required string, integer or mapping field.
        let invalid_typed = [
            (
                "runtime.create",
                RawJson::object([("config", value.clone())]),
            ),
            (
                "runtime.explain",
                RawJson::object([
                    ("runtime", value.clone()),
                    ("host", RawJson::text("allowed.invalid")),
                    ("port", RawJson::Int(80)),
                ]),
            ),
            (
                "runtime.explain",
                RawJson::object([
                    ("runtime", RawJson::Int(1)),
                    ("host", value.clone()),
                    ("port", RawJson::Int(80)),
                ]),
            ),
            (
                "runtime.explain",
                RawJson::object([
                    ("runtime", RawJson::Int(1)),
                    ("host", RawJson::text("allowed.invalid")),
                    ("port", value.clone()),
                ]),
            ),
            (
                "runtime.explain",
                explain_params(1, "allowed.invalid", 80).with_extra("probe_extra", value.clone()),
            ),
        ];
        for (index, (method, params)) in invalid_typed.into_iter().enumerate() {
            let request = envelope(method, params);
            assert_fixed_error(
                invoke_text(&request),
                INVALID_PARAMS,
                MSG_SCHEMA,
                &format!("seed={SEED:#x} round={round} typed-invalid[{index}] {method}"),
            );
            invocations += 1;
        }
        for method in [
            "runtime.start",
            "runtime.status",
            "runtime.stop",
            "runtime.destroy",
        ] {
            let request = envelope(method, RawJson::object([("runtime", value.clone())]));
            assert_fixed_error(
                invoke_text(&request),
                INVALID_PARAMS,
                MSG_SCHEMA,
                &format!("seed={SEED:#x} round={round} {method} generated runtime field"),
            );
            invocations += 1;
        }
    }

    assert!(
        object_roots > 0 && array_roots > 0,
        "seed must exercise both root shapes: object={object_roots}, array={array_roots}"
    );
    assert!(
        objects > ROUNDS && arrays > 0,
        "seed must produce nested containers, not only top-level roots"
    );
    assert!(
        repeated_members > ROUNDS,
        "seed must produce duplicates at more than one depth on average"
    );
    eprintln!(
        "strict_object_properties_rust: seed={SEED:#x} rounds={ROUNDS} generated_object_roots={object_roots} generated_array_roots={array_roots} generated_objects={objects} generated_arrays={arrays} repeated_members={repeated_members} generated_shape_invocations={invocations}"
    );
}

#[test]
fn strict_object_shapes_fail_closed_and_valid_reordered_fields_are_accepted() {
    // This file is an isolated integration-test process with one test. Nothing
    // else calls the exported ABI in this process, so the global counters are
    // an exact per-reply accounting across every successful and failed call.
    check_encoding_and_limits();
    check_explicit_shapes();
    check_generated_shapes();

    // Keep every live-reply guard in this lexical block: closing it drops the
    // final Reply locals (including shadowed status guards) before the exact
    // invoked/released comparison below.
    {
        // --- Only now is the first valid create issued. Pure rejections above must
        // not have consumed a runtime id, registered a handle or opened a listener.
        assert_fixed_error(
            invoke_text(r#"{"method":"runtime.status","params":{"runtime":1}}"#),
            RUNTIME_NOT_FOUND,
            "no runtime with id 1",
            "id 1 is not allocated by rejected requests",
        );

        // A schema-valid create with an invalid YAML top-level shape reports the
        // config error and consumes no id. Its message is fixed and does not echo
        // the supplied configuration.
        assert_fixed_error(
            invoke_text(r#"{"method":"runtime.create","params":{"config":"[]"}}"#),
            CONFIG_YAML_INVALID,
            "top-level YAML value must be a mapping",
            "schema-valid invalid configuration",
        );
        assert_fixed_error(
            invoke_text(r#"{"method":"runtime.status","params":{"runtime":1}}"#),
            RUNTIME_NOT_FOUND,
            "no runtime with id 1",
            "invalid configuration allocates no id",
        );

        // Accepted envelope and params field orders, plus Unicode-escaped legal
        // field names that decode to the same keys. core.info remains byte-shape
        // stable in data and never advertises candidate named execution.
        let canonical_info = invoke_text(r#"{"method":"core.info"}"#);
        let info_data = assert_ok(&canonical_info, "core.info canonical");
        assert_eq!(
            info_data["capabilities"]["named_outbound_execution"],
            json!(false)
        );
        for request in [
            r#"{"method":"core.info","params":null}"#,
            r#"{"params":null,"method":"core.info"}"#,
            r#"{"par\u0061ms":null,"m\u0065thod":"core.info"}"#,
        ] {
            let reply = invoke_text(request);
            let data = assert_ok(&reply, request);
            assert_eq!(data, info_data, "legitimate key order/escape for {request}");
        }
        let capabilities = invoke_text(r#"{"params":null,"method":"core.capabilities"}"#);
        let capability_data = assert_ok(&capabilities, "core.capabilities explicit null");
        assert_eq!(capability_data["named_outbound_execution"], json!(true));
        assert_eq!(capability_data["profile"], json!("named-tcp-v1"));
        assert_eq!(capability_data["candidate"], json!(true));
        assert_eq!(capability_data["accepted"], json!(false));

        // --- Valid lifecycle: create -> status -> explain permutations -> destroy
        // -> stale-handle refusals. No listener is started by this test, so it is
        // entirely offline and independent of the named real-loopback fixtures.
        let cfg_json = serde_json::to_string(VALID_CONFIG).expect("encode valid config");
        let create1 = format!(r#"{{"params":{{"config":{cfg_json}}},"method":"runtime.create"}}"#);
        let created1 = invoke_text(&create1);
        let created1_data = assert_ok(&created1, "first valid create with reordered members");
        assert_eq!(
            created1_data["runtime"],
            json!(1),
            "first accepted create is id 1"
        );
        assert_eq!(created1_data["summary"]["rule_count"], json!(2));
        assert_eq!(created1_data["summary"]["declared_outbounds"], json!([]));
        assert!(created1_data["summary"].get("named_outbounds").is_none());

        let legacy_stopped: Value = serde_json::from_str(
        r#"{"mixed_address":null,"state":"stopped","stats":{"accepted":0,"active":0,"bytes_down":0,"bytes_up":0,"cancelled":0,"direct":0,"failed":0,"rejected":0,"unsupported":0}}"#,
    )
    .expect("frozen legacy status fixture");
        let status1 = invoke_text(r#"{"method":"runtime.status","params":{"runtime":1}}"#);
        assert_eq!(assert_ok(&status1, "legacy stopped status"), legacy_stopped);

        let expected_decision = json!({
            "action": "DIRECT",
            "target": "DIRECT",
            "rule": "MATCH,DIRECT",
            "rule_index": 2,
            "host": "allowed.invalid",
            "port": 443
        });
        for params in [
            r#"{"runtime":1,"host":"allowed.invalid","port":443}"#,
            r#"{"runtime":1,"port":443,"host":"allowed.invalid"}"#,
            r#"{"host":"allowed.invalid","runtime":1,"port":443}"#,
            r#"{"host":"allowed.invalid","port":443,"runtime":1}"#,
            r#"{"port":443,"runtime":1,"host":"allowed.invalid"}"#,
            r#"{"port":443,"host":"allowed.invalid","runtime":1}"#,
            r#"{"p\u006frt":443,"host":"allowed.invalid","run\u0074ime":1}"#,
        ] {
            let request = format!(r#"{{"method":"runtime.explain","params":{params}}}"#);
            let reply = invoke_text(&request);
            assert_eq!(
                assert_ok(&reply, &request),
                expected_decision,
                "permuted explain params {params}"
            );
        }

        // Invalid lifecycle and explain shapes against the live stopped id cannot
        // start/stop/destroy it or change its stats, rules or decision result.
        for request in [
            r#"{"method":"runtime.start","params":{"runtime":1,"extra":true}}"#,
            r#"{"method":"runtime.start","params":[{"runtime":1,"runtime":2}]}"#,
            r#"{"method":"runtime.stop","params":{"runtime":1,"extra":"ignored"}}"#,
            r#"{"method":"runtime.stop","params":[]}"#,
            r#"{"method":"runtime.destroy","params":{"runtime":1,"runtime":1}}"#,
            r#"{"method":"runtime.destroy","params":[{"runtime":1}]}"#,
            r#"{"method":"runtime.explain","params":{"runtime":1,"host":"blocked.invalid","port":"not-a-port"}}"#,
            r#"{"method":"runtime.explain","params":{"runtime":1,"host":["blocked.invalid"],"port":80}}"#,
        ] {
            assert_fixed_error(
                invoke_text(request),
                INVALID_PARAMS,
                MSG_SCHEMA,
                &format!("live stopped runtime rejects {request}"),
            );
        }
        let status1 = invoke_text(r#"{"method":"runtime.status","params":{"runtime":1}}"#);
        assert_eq!(
            assert_ok(&status1, "status unchanged after rejected lifecycle"),
            legacy_stopped
        );

        // Rejection of the first create consumed no id: a second accepted create is 2.
        let create2 = format!(r#"{{"method":"runtime.create","params":{{"config":{cfg_json}}}}}"#);
        let created2 = invoke_text(&create2);
        assert_eq!(
            assert_ok(&created2, "second accepted create")["runtime"],
            json!(2)
        );
        let destroy2 = invoke_text(r#"{"method":"runtime.destroy","params":{"runtime":2}}"#);
        let destroyed2 = assert_ok(&destroy2, "destroy second runtime");
        assert_eq!(destroyed2["runtime"], json!(2));
        assert_eq!(destroyed2["destroyed"], json!(true));
        assert_eq!(destroyed2["final_status"], legacy_stopped);

        for (method, params) in [
            ("runtime.status", fixed_params(2)),
            ("runtime.start", fixed_params(2)),
            ("runtime.stop", fixed_params(2)),
            ("runtime.explain", explain_params(2, "allowed.invalid", 80)),
            ("runtime.destroy", fixed_params(2)),
        ] {
            let request = envelope(method, params);
            assert_fixed_error(
                invoke_text(&request),
                RUNTIME_NOT_FOUND,
                "no runtime with id 2",
                &format!("retired id 2 rejects {method}"),
            );
        }
        // Destroying id 2 leaves the older id 1 independent and still stopped.
        let status1 = invoke_text(r#"{"method":"runtime.status","params":{"runtime":1}}"#);
        assert_eq!(
            assert_ok(&status1, "id 1 survives unrelated destroy"),
            legacy_stopped
        );

        // Legitimate Unicode/spaced business names survive config/create/explain
        // round trips. This is a legacy declaration-only config: it never starts a
        // listener, resolves a host or contacts the declared example.invalid node.
        let mut names_config = String::from("mode: rule\nmixed-port: 0\nproxies:\n");
        for name in BUSINESS_NAMES {
            let quoted = serde_json::to_string(name).expect("encode business name");
            names_config.push_str(&format!(
            "  - name: {quoted}\n    type: socks5\n    server: example.invalid\n    port: 1080\n"
        ));
        }
        names_config.push_str("rules:\n  - MATCH,DIRECT\n");
        let names_json = serde_json::to_string(&names_config).expect("encode names config");
        let create3 =
            format!(r#"{{"method":"runtime.create","params":{{"config":{names_json}}}}}"#);
        let created3 = invoke_text(&create3);
        let created3_data = assert_ok(&created3, "business names config accepted");
        assert_eq!(
            created3_data["runtime"],
            json!(3),
            "only accepted creates consume ids"
        );
        assert_eq!(created3_data["summary"]["rule_count"], json!(1));
        let expected_declared: Vec<Value> = BUSINESS_NAMES
            .iter()
            .map(|name| json!({"name": name, "kind": "socks5", "group": false}))
            .collect();
        assert_eq!(
            created3_data["summary"]["declared_outbounds"],
            json!(expected_declared)
        );
        let explain3 = envelope("runtime.explain", explain_params(3, "allowed.invalid", 80));
        let explained3 = invoke_text(&explain3);
        assert_eq!(
            assert_ok(&explained3, "explain runtime with Unicode business names")["action"],
            json!("DIRECT")
        );

        let destroy3 = invoke_text(r#"{"method":"runtime.destroy","params":{"runtime":3}}"#);
        assert_eq!(
            assert_ok(&destroy3, "destroy third runtime")["destroyed"],
            json!(true)
        );
        assert_fixed_error(
            invoke_text(r#"{"method":"runtime.status","params":{"runtime":3}}"#),
            RUNTIME_NOT_FOUND,
            "no runtime with id 3",
            "retired business-names runtime is inaccessible",
        );

        // Final live handle: destroy -> every old-handle operation is rejected.
        let destroy1 = invoke_text(r#"{"method":"runtime.destroy","params":{"runtime":1}}"#);
        let destroyed1 = assert_ok(&destroy1, "destroy first runtime");
        assert_eq!(destroyed1["runtime"], json!(1));
        assert_eq!(destroyed1["destroyed"], json!(true));
        assert_eq!(destroyed1["final_status"], legacy_stopped);
        for (method, params) in [
            ("runtime.status", fixed_params(1)),
            ("runtime.start", fixed_params(1)),
            ("runtime.stop", fixed_params(1)),
            ("runtime.explain", explain_params(1, "allowed.invalid", 80)),
            ("runtime.destroy", fixed_params(1)),
        ] {
            let request = envelope(method, params);
            assert_fixed_error(
                invoke_text(&request),
                RUNTIME_NOT_FOUND,
                "no runtime with id 1",
                &format!("retired id 1 rejects {method}"),
            );
        }
    }

    let invoked = INVOKED.load(Ordering::SeqCst);
    let released = RELEASED.load(Ordering::SeqCst);
    assert!(
        invoked > 1000,
        "property suite must exercise the real ABI at scale: {invoked}"
    );
    assert_eq!(
        invoked, released,
        "every non-null reply from yone_invoke_json is freed exactly once"
    );
    eprintln!("strict_object_properties_rust: replies_invoked={invoked} replies_released={released} leaked=0");
}

impl RawJson {
    fn with_extra(mut self, key: &'static str, value: RawJson) -> Self {
        match &mut self {
            Self::Object(entries) => entries.push((key.to_owned(), value)),
            _ => panic!("with_extra requires an object"),
        }
        self
    }
}
