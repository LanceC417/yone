English | [简体中文](../../zh-CN/adr/0017-connection-nominated-hop-by-hop-header-stripping.md)

# ADR-0017: Connection-nominated hop-by-hop header stripping in plain HTTP forwarding

- Status: Accepted
- Date: 2026-12-22
- Affected contracts: plain-HTTP proxy request parsing and forwarded hop-by-hop fields before origin dialing; QF-04, QF-08, QF-09, QF-10; ARC-INV-02 and ARC-INV-14.

## Context and constraints

The plain-HTTP proxy parses a client request locally, applies routing policy and dials the upstream before forwarding. Its previous fixed hop-by-hop filter dropped only `proxy-connection`, `proxy-authorization`, `connection` and `keep-alive`. An HTTP/1.1 request may also nominate connection-specific fields in one or more `Connection` headers. Source review confirmed that the old fixed-name filter would forward a custom field nominated by `Connection` unchanged to the upstream origin; this record does not claim per-case execution of the old code. Forwarding such a field lets content intended only for this proxy hop cross the hop boundary.

The correction must strip those nominated fields and explicitly reject invalid options or nominations of fields the forwarder uses for routing or framing, before any upstream dial. It must preserve the existing semantics of accepted requests, including the ADR-0016 authority-consistent Host handling, path and query forwarding, GET/HEAD-only support, byte accounting and the C ABI v1 contract. It remains bounded to the existing plain-HTTP GET/HEAD forwarding path and adds no new dependency, `unsafe` code, C ABI v1 symbol or envelope change, or FFI or configuration semantic change.

## Decision

1. `HttpRequest` in `crates/yone-runtime/src/lib.rs` carries a normalized, deduplicated `connection_options` list. The parser reads every `Connection` header, splits its value on commas, trims spaces and horizontal tabs from each item, converts valid names to ASCII lower case, ignores empty items and keeps each distinct field name once. Every non-empty item must be an RFC HTTP token; invalid tokens, control bytes and non-ASCII characters are rejected. Nominating `Host` or `Content-Length` is rejected case-insensitively.
2. Invalid option tokens and routing or framing field nominations fail during request parsing, so the client receives `400 Bad Request` with `malformed proxy request` and no upstream dial occurs. The same parser stage continues to reject malformed requests before any direct dial, with no forwarded bytes counted.
3. On forwarding, the proxy keeps the existing request semantics but skips its fixed hop-by-hop fields and every field whose lower-case name appears in `connection_options`. This applies across multiple `Connection` headers, regardless of letter case, and covers ordinary custom field names as well as the fixed names. Ordinary end-to-end fields still reach the origin, and the forwarder still appends its own `Connection: close`.

## Alternatives and trade-offs

Keeping only the fixed hop-by-hop removal list is the smallest change, but it lets any custom field nominated by `Connection` cross the hop boundary, which is the defect.

Rejecting every request that contains a `Connection` option would avoid leaking nominated fields but would also reject valid hop-by-hop use and common existing traffic; it is broader than the defect requires.

Silently ignoring invalid options or silently dropping nominated routing and framing fields would conceal a malformed or ambiguous request. Explicit pre-dial `400` rejection keeps policy decisions and forwarding behavior aligned with ARC-INV-02.

Replacing the forwarder with a general HTTP stack or a full RFC 9110/9112 connection-option rewrite would enlarge the protocol surface and might require a dependency. The bounded parser and forwarding filter keep the change auditable without adding dependencies or changing configuration and ABI contracts.

## Consequences, migration and rollback

Accepted well-formed requests now lose `Connection`-nominated custom fields before reaching the origin, while ordinary end-to-end fields are forwarded as before. Invalid options and `Host` or `Content-Length` nominations fail before dialing. Existing C ABI callers, FFI behavior and configuration semantics require no migration because none of those contracts changed. Rolling back would restore the fixed-name filter and knowingly reintroduce forwarding of nominated custom fields; it must be recorded as a reopened defect.

The decision is confined to the plain-HTTP GET/HEAD forwarding path. It does not cover raw bytes inside CONNECT tunnels, SOCKS5 relays, TLS or remote protocols, and it does not claim complete RFC 9110 or RFC 9112 conformance, protection against all HTTP request-smuggling variants, all possible `Connection` semantics, or broad concurrency, mutation or coverage gates. Existing registered tests and full-workspace gate evidence are adjacent to this increment but do not replace its limits.

## Verification and review

`crates/yone-runtime/src/lib.rs` has two pure unit tests: the new Connection-option test checks trimming of spaces and horizontal tabs, ASCII lower-casing, deduplication and empty-list handling, and rejection of space-containing, punctuation, `Host`, `Content-Length` and non-ASCII options; the existing `forwarded_host_value` test covers domain, IPv4 and bracketed IPv6 formatting for default and non-default ports.

Two new real-`TokioEnv` loopback regressions live in `crates/yone-runtime/tests/qf08_runtime_gaps.rs` and use an independent raw origin:

- `plain_http_removes_connection_nominated_fields_before_forwarding` sends custom fields nominated across multiple `Connection` headers in mixed case, plus an ordinary custom field and `Proxy-Authorization`. It asserts the exact raw bytes captured by the origin (only the request line, lower-case `host`, the ordinary `x-keep` field and the proxy's `Connection: close`, followed by the blank line), the exact origin response, one accepted direct session, and exact upstream and downstream byte counts.
- `plain_http_rejects_invalid_or_routing_connection_options_before_dial` sends five rejected cases: a space inside an option, non-token punctuation, `Host`, `Content-Length` and a non-ASCII option. Each must receive the exact `400 Bad Request` `malformed proxy request` response, increment accepted and failed counts while keeping direct sessions at zero, leave the raw origin capture empty, and leave upstream and downstream bytes at zero.

After the fix, the relevant targeted suite passed 30 consecutive runs. The measured full workspace has 162 passing Rust tests (core 35, runtime 17, FFI 32 and development-only testkit 78; the original 18 plus 144 additions), 81 Python standard-library self-tests and 15 passing local gates; the machine-readable report remains `incomplete` with ten unverified items. The latest stable-LLVM coverage records production lines 1,998/2,082 (95.97%), regions 3,068/3,199 (95.90%) and functions 213/227 (93.83%); core 99.20%, runtime 93.63%, FFI 97.02% and development-only testkit 92.23%; branches remain 0/0 unavailable. `reports/q0-coverage.json` SHA-256 is `333eddabebde9765867e6a1d5e76aa1ecf010eb9fde28c13f81ae1d13ecc3de7`.

These are local deterministic and loopback regressions, not proof of remote interoperability, all forwarding variants or complete HTTP semantics. The record still lacks independent remote-protocol peers, sustained fuzzing, runtime logs/tracing, raw panic/stderr and crash-dump redaction, enforced coverage and mutation gates, and clean-host CI. Review is required if plain-HTTP forwarding gains other methods or bodies, additional protocol paths or stronger conformance claims.
