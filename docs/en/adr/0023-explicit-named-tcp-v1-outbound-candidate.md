English | [简体中文](../../zh-CN/adr/0023-explicit-named-tcp-v1-outbound-candidate.md)

# ADR-0023: Explicit `named-tcp-v1` outbound candidate and execution-plan boundary

- Status: Accepted — limited explicit named-tcp-v1 plaintext-TCP outbound profile (decided 2026-12-23).
- Date: 2026-12-22
- Affected contracts: optional top-level `s5-outbound`; strict candidate parsing of `proxies`, `proxy-groups` and rule targets; `Action::NamedProxy`; `OutboundProtocol`, `OutboundCredentials`, `OutboundEndpoint`, `RoutePlan`, `Config::resolve_plan` and `Config::route_plan` in `yone-core`; diagnostics and redaction. Legacy configs without the opt-in, the C ABI version and existing FFI envelopes are unchanged.

## Current disposition (2026-12-23)

- **Decision:** Accept the explicit `s5-outbound: named-tcp-v1` profile as a limited baseline capability. Without that exact opt-in, legacy declarations, diagnostics and routing remain unchanged. With it, bounded validation admits the specified HTTP CONNECT and SOCKS5 TCP named nodes, credentials and policy targets represented by the documented decision/plan contract.
- **Evidence:** Core configuration/profile and decision tests, including `crates/yone-core/tests/s5_slices.rs`, plus the runtime loopback evidence referenced by ADR-0025, cover parsing, strict rejection, redaction and selected named routes. The acceptance rests on bounded local synthetic evidence, not external proxy interoperability or security certification.
- **Consequences:** Named upstream routing is no longer merely a candidate when explicitly enabled, but this is a plaintext-TCP profile only. Outer TLS to the proxy, target TLS, UDP/QUIC, automatic groups, health checks, fallback to DIRECT and production-readiness guarantees are not accepted by this record. Real credentials traversing plain TCP are visible to an on-path observer; acceptance is not a recommendation to deploy them. ADR-0027 remains proposed for a protected runtime profile.
- **Record history:** The original proposal sections below are retained as the design history and record the pre-acceptance state; this dated disposition supersedes their non-acceptance wording as status.

## Context and constraints

Yone v0.1 deliberately treats existing `proxies` and `proxy-groups` as declarations only. Named rule targets parse into `Action::UnsupportedTarget` and are never executed or turned into `DIRECT`; unknown top-level sections are reported as ignored. That behavior protects existing configs but cannot express an executable outbound node.

Making existing declarations executable by default would silently change old configurations, including typos, grouped proxies and protocols the data plane does not implement. Instead, executable named nodes are confined to one explicit, exact profile value. The opt-in selects a strict candidate parser and a separate execution plan; it does not make named outbound support an accepted feature. Runtime handshakes and their tests are separate integration work, and this record asserts neither remote interoperability nor TLS protection.

## Decision (proposed)

### 1. One explicit opt-in, with legacy behavior as the default

1. The top-level key is `s5-outbound`. In a non-empty mapping root, absence or YAML `null` keeps the legacy declaration-only parser and every legacy decision outcome. The key is recognized so it is not reported as an ignored section, but it enables nothing.
2. Only the exact YAML string `named-tcp-v1` (`NAMED_TCP_V1_PROFILE`) enables the candidate. Every other value, including other strings, different case or surrounding whitespace, numbers, booleans, sequences, mappings and the empty string, fails with `UNSUPPORTED_S5_OUTBOUND_PROFILE`; the rejected raw value is not reflected.
3. With the candidate enabled, the only allowed top-level keys are the nine existing keys (`mixed-port`, `bind-address`, `allow-lan`, `mode`, `log-level`, `ipv6`, `proxies`, `proxy-groups`, `rules`) plus `s5-outbound`. Any other key fails with `UNKNOWN_TOP_LEVEL_SECTION`, and a non-string key with `INVALID_CONFIG`. Unknown sections are never silently ignored in this mode.
4. `mode: direct` still returns `Action::Direct`/`RoutePlan::Direct` before consulting rules or nodes, and does not require a terminal `MATCH`. The profile does not auto-enable routing, change loopback bind restrictions, or change existing mode, port, logging, rule-matcher or rule-order semantics. Rule-mode configs still require a valid terminal `MATCH`.

### 2. Strict candidate node contract

`proxies` is validated only on the candidate path. The legacy declaration collector is not reused for execution. `MAX_NAMED_OUTBOUNDS` is `256`; `NAMED_TCP_V1_PROFILE` is the single profile string above.

| Input | Accepted meaning | Refusal and diagnostic code |
| --- | --- | --- |
| `proxies` | Absent or `null`: empty list. A sequence of at most 256 mappings. | Non-sequence: `INVALID_CONFIG`. More than 256 items: `TOO_MANY_NAMED_OUTBOUNDS`. |
| Node mapping | A mapping whose keys are strings from the exact whitelist. | Non-mapping item: `INVALID_NAMED_OUTBOUND`. Any unknown, differently spelled or non-string field: `UNSUPPORTED_OUTBOUND_FIELD`, listing only the allowed fields. |
| `name` | 1 to 64 bytes of ASCII graphic characters (`0x21..=0x7E`), excluding comma; therefore no whitespace, comma or ASCII control. Stored and matched exactly, with no trimming or case folding. | `INVALID_OUTBOUND_NAME`. Names matching `DIRECT`, `REJECT`, `REJECT-DROP`, `PASS`, `COMPATIBLE` or `GLOBAL` case-insensitively: `RESERVED_OUTBOUND_NAME`. An exact earlier duplicate, case-sensitively: `DUPLICATE_OUTBOUND`. |
| `type` | Exactly `http` → `OutboundProtocol::HttpConnect`, or exactly `socks5` → `OutboundProtocol::Socks5`. | `UNSUPPORTED_OUTBOUND_TYPE` for missing, null, non-string, other case or any other value. |
| `server` | An IP literal parsed by Rust's `IpAddr` (emitted in canonical textual form, including compressed lowercase IPv6), or an ASCII DNS hostname emitted in lowercase: dot-separated labels, each 1–63 alphanumeric/hyphen bytes with no leading or trailing hyphen, total at most 253 bytes, no root dot or empty label, and a final label containing at least one letter. Schemes, host:port, brackets, paths, userinfo, zones, underscores, spaces, non-ASCII and dotted-numeric malformed IPv4 spellings are rejected. | `INVALID_OUTBOUND_SERVER` for missing, null, non-string or invalid text. |
| `port` | An integer that decodes into `u64` and lies in `1..=65535` is accepted and converted to `u16`. A decoded `u64` outside that interval (including `0`, `65536`, `70000`, `4294967295` and `18446744073709551615`) is rejected as `INVALID_PORT`. A numeric scalar beyond the YAML/u64 representable range fails earlier in YAML parsing as `CONFIG_YAML_INVALID`, not `INVALID_PORT`. Negative integers, booleans, strings, floats, null and other non-integers do not yield the required `u64` at field validation and are `INVALID_PORT`. | `INVALID_PORT` for the field-validation failures listed here; only oversized numeric scalars fail earlier with `CONFIG_YAML_INVALID`. |
| `username`, `password` | Either both fields are absent → no authentication, or both are present non-empty strings of at most 255 bytes each with no ASCII control byte (including NUL, tab, newline and DEL). Values are opaque, retained byte-for-byte, and never trimmed or normalized. | One missing, either present as null/non-string, empty, over 255 bytes or containing an ASCII control: `INVALID_NAMED_CREDENTIALS`. |
| `proxy-groups` | Absent, `null` or an empty sequence: accepted as declaring no groups. A non-sequence is invalid config. | Any non-empty sequence: `UNSUPPORTED_PROXY_GROUPS`. Groups are not parsed, selected or offered as targets. |
| Rule targets | Existing rule syntax, matcher validation, ordering and `DIRECT`/`REJECT` case-insensitive behavior. In rule mode a target must be `DIRECT`, `REJECT`, or exactly one validated node name, which yields `Action::NamedProxy`. | Unknown, differently cased or grouped targets: the existing `UNKNOWN_TARGET` error and message. A strict enabled config does not produce a successful `UnsupportedTarget` decision. |

All strict field diagnostics identify only a field or zero-based `proxies[index]`. They do not contain rejected raw values, unknown field names, usernames or passwords. Existing legacy diagnostics keep their established behavior.

### 3. `Decision` stays policy-only; execution detail is a separate plan

1. An enabled config matching a rule for a named node returns `Decision { action: Action::NamedProxy, target: node_name, rule, rule_index, host, port }`. `host` and `port` are the normalized destination request, as before. The serialized `action` is `NAMED_PROXY`; the other fields and JSON shape are unchanged. The decision never contains a node address, upstream port, protocol selection or credential. `Action::UnsupportedTarget` remains for legacy declarations; `ConfigSummary` keeps its existing shape and lists enabled nodes only as `DeclaredOutbound` metadata (`name`, `kind` = `http`/`socks5`, `group: false`).
2. `Config::resolve_plan(&Decision)` re-evaluates `decision.host` and `decision.port` against the same config and requires exact equality with the supplied decision. A forged, stale or altered action, target, matched rule/index, host or port yields `INVALID_DECISION` (or the ordinary input error from re-evaluation). `Config::route_plan(host, port)` is evaluate-then-resolve convenience. Both are pure and perform no DNS lookup, dialing or I/O.
3. The resolved forms are `RoutePlan::Direct`, `RoutePlan::Reject`, or `RoutePlan::NamedProxy(OutboundEndpoint)`. A legacy `UnsupportedTarget` decision resolves to `UNSUPPORTED_TARGET` rather than an endpoint. The endpoint carries the exact node name, selected protocol, canonical proxy host, proxy port and optional credentials. The runtime performs the proxy handshake from this plan without re-parsing YAML or reaching into private config fields.

```rust
pub const MAX_NAMED_OUTBOUNDS: usize = 256;
pub const NAMED_TCP_V1_PROFILE: &str = "named-tcp-v1";

pub enum Action { Direct, Reject, UnsupportedTarget, NamedProxy }
pub enum OutboundProtocol { HttpConnect, Socks5 }

pub struct OutboundCredentials { /* private fields */ }
impl OutboundCredentials {
    pub fn username(&self) -> &str;
    pub fn password(&self) -> &str;
}

pub struct OutboundEndpoint { /* private fields */ }
impl OutboundEndpoint {
    pub fn name(&self) -> &str;
    pub fn protocol(&self) -> OutboundProtocol;
    pub fn host(&self) -> &str;
    pub fn port(&self) -> u16;
    pub fn credentials(&self) -> Option<&OutboundCredentials>;
}

pub enum RoutePlan { Direct, Reject, NamedProxy(OutboundEndpoint) }
impl Config {
    pub fn decide(&self, host: &str, port: u16) -> Result<Decision, RouteError>;
    pub fn resolve_plan(&self, decision: &Decision) -> Result<RoutePlan, RouteError>;
    pub fn route_plan(&self, host: &str, port: u16) -> Result<RoutePlan, RouteError>;
}
```

`OutboundCredentials`, `OutboundEndpoint` and `RoutePlan` deliberately do not implement `Serialize` or `Display`. `OutboundCredentials` has a custom `Debug` that prints only `OutboundCredentials(<redacted>)`; `OutboundEndpoint` and `RoutePlan` derive `Debug` through that redacted form. `Config`'s manual `Debug` matches the old derived representation field-for-field for legacy configs and adds a final `named_outbounds` list only when non-empty; nested credentials remain redacted. Explicit accessors and cloned plan values are the only route for the data plane to read secrets.

### 4. TCP protocol intent, authentication and trust limits

- `HttpConnect` denotes a plain TCP connection to the proxy node followed by HTTP `CONNECT`, with `Basic` credentials when configured and no authentication when absent. `Socks5` denotes plain TCP followed by SOCKS5 TCP `CONNECT`, using no-authentication when credentials are absent or RFC 1929 username/password when present. These are the semantics of the plan variants; `yone-core` itself does not encode or send handshake bytes, resolve either name, or open sockets.
- This profile selects only TCP to the proxy. It provides no TLS-to-proxy, certificate or hostname verification, SNI, obfuscation, UDP or QUIC, BIND, proxy chaining, dialer proxies, load balancing, fallback or group selection. Fields such as `tls`, `sni`, `skip-cert-verify`, `udp`, `flow`, `ws-opts` and `dialer-proxy` are hard errors, not ignored hints. Accepting plaintext credentials or expecting TLS trust while using such fields is therefore surfaced rather than misrepresented. A protected transport needs a separate reviewed design and additional profile.
- Credentials are retained as ordinary immutable process strings exactly as configured, with no encryption at rest, secret-manager integration, zeroization or protection from a compromised process. Redaction prevents accidental rendering through `Debug` or strict errors and keeps secrets out of `Decision`, summaries and plan serialization (which is unavailable); it does not constrain code that calls the accessors. Use synthetic values for loopback tests and treat real credentials as sensitive local input.
- Plain TCP exposes traffic and any Basic or RFC 1929 exchange to an on-path observer unless the path is trusted or loopback-isolated. The upstream proxy also learns the requested destination and carries the destination traffic; this candidate makes no anonymity, endpoint-authentication or remote-interoperability claim. The shipped examples use only synthetic credentials and loopback addresses.

## Alternatives and trade-offs

- Inferring enablement from the presence of `proxies`, from a mode override, or from a node name would convert old declarations and possibly groups into execution. Requiring one exact profile key keeps the legacy decision table and rollback boundary explicit.
- Ignoring unknown top-level keys, unknown node fields or non-empty groups would make TLS/UDP/chaining configuration look honored when the data plane ignores it. Refusing them is stricter than legacy parsing but only inside the opt-in.
- Returning a node endpoint or credentials directly in `Decision`, or serializing `RoutePlan`, would widen observability and FFI/log exposure. A revalidated pure plan keeps serialized policy compact and gives the runtime an explicit credential-bearing object that is redacted and not serializable.
- Accepting arbitrary proxy URLs, bracketed hosts or malformed dotted-numeric IPv4 as DNS names would create ambiguous dial targets. The IP/canonical-DNS split is narrower; matching final labels require a letter to avoid accepting malformed IPv4 as hostnames.
- This proposal is limited to `http` and `socks5` over plain TCP. TLS-to-proxy and non-TCP transports are deferred rather than emulated or silently downgraded.

## Consequences, migration and rollback

Configurations without the opt-in retain declaration-only summaries and decisions, including `UnsupportedTarget` and ignored-section warnings. Adding the new `Action` variant requires runtime and adapter code to handle `NamedProxy` explicitly; it must not coerce it to `DIRECT` or `UnsupportedTarget`. This ADR adds no dependency, Cargo manifest/lock change, exported C symbol, C ABI version bump or FFI envelope change; exposing the new action to FFI needs separate integration review. Enabled configs replace declaration-only proxy warnings with validated `declared_outbounds` metadata.

Rollback removes the candidate parser, strict fields, plan types/methods and `Action::NamedProxy`, and updates downstream matches accordingly. Old configs need no migration. A deployment can first remove `s5-outbound` or set it to `null` to return to legacy declaration semantics, while the runtime integration is rolled back separately; named targets then again resolve to `UnsupportedTarget` rather than `Direct`. No persistent state or wire format is migrated.

## Verification and review

On 2026-12-22 in the isolated B copy, the core crate was tested with a dedicated target directory using `cargo test -p yone-core --locked --offline`: 57 passed, 0 failed (41 pre-existing plus 16 new integration tests in `crates/yone-core/tests/s5_named_outbound.rs`; 0 doc tests). The new tests cover legacy absent/null/`~`/empty equality and declarations, every validation rule and error category above, the 256/257 cap, exact names, duplicate/reserved/unknown references, mode `direct`, B-only loopback example configs, secret-sentinel non-reflection in errors and `Debug`, serialized decisions, executing-plan canonical endpoints and exact credentials, and forged/stale decision rejection. These are pure core tests over synthetic data only; no external network or real credentials were used, and runtime handshake, FFI exposure and real interoperability are not claimed as verified here. Project-owner acceptance and separate runtime security review remain pending.
