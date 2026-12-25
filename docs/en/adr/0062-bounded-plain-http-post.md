English | [简体中文](../../zh-CN/adr/0062-bounded-plain-http-post.md)

# ADR-0062: Bounded plain HTTP POST request forwarding

**Status:** Accepted (limited)
**Date:** 2026-12-25
**Affected contracts:** explicit `yone-profile: full-v2` plain HTTP forwarding in `crates/yone-runtime/src/full/session.rs`; additive `core.capabilities.full_v2.plain_http_forwarding` and `inbound_authentication.protocols` metadata in `crates/yone-ffi/src/lib.rs`.

**Limited update (2026-12-25):** [ADR-0064](0064-bounded-put-and-patch-forwarding.md) admits exact uppercase PUT and PATCH to the same bounded buffered opaque forwarding policy; POST, GET/HEAD and the original compatibility metadata remain. The historical POST-only limits below describe this increment. [ADR-0065](0065-bounded-delete-forwarding-and-method-fact.md) later adds bounded DELETE and a seventh method fact; this does not change the shared POST policy.

Limited update (2026-12-25): [ADR-0087](0087-bounded-in-port-local-listener-rule.md) adds the independent `IN-PORT` rule condition and optional `RouteContext.in_port` fact over bounded `PortSet` values. Real runtime HTTP CONNECT, plain HTTP forwarding and SOCKS5 sessions now supply the accepted local listener port to routing; offline explain lacks that socket fact and reports `in_port` unavailable. POST request bodies, framing, header rewriting, response handling and wire bytes are unchanged.

Limited update (2026-12-25): [ADR-0088](0088-bounded-in-ip-cidr-local-listener-rules.md) adds the independent `IN-IP-CIDR` and `IN-IP-CIDR6` conditions over bounded IPv4/IPv6 CIDRs and optional `RouteContext.in_ip`. Real HTTP CONNECT, plain HTTP and SOCKS5 sessions supply the accepted local listener address; offline explain reports `in_ip` unavailable and fails closed. Authentication, HTTP methods, forwarding and wire behavior are unchanged.

## Context and constraints

The explicit full-v2 runtime previously forwarded only bodyless plain HTTP GET and HEAD, or tunnels established by CONNECT. That limitation excluded the common bounded form-upload case even though inbound authentication, host routing, upstream selection, DNS policy and accounting already apply to its HTTP CONNECT/GET/HEAD paths. The legacy engine, named-tcp-v1 plain HTTP tests and the frozen `core.info` ABI baseline keep their historical contracts.

This increment adds one buffered plain HTTP POST form. It is not a streaming, general HTTP/1.1 or RFC 9112 conformance claim, and no smuggling or production-throughput guarantee is inferred from fixed framing.

## Decision

- Only the exact uppercase method `POST` enters the new path. Exactly one `Content-Length` header with nonempty ASCII decimal digits is required, and its value must be at most **65536 bytes**. Leading zeroes and surrounding HTTP optional whitespace are accepted; the forwarded header is canonical. Missing length returns 411; a value that is empty or not ASCII decimal digits returns 400; a numeric value that overflows `usize` or exceeds 65536 returns 413; and an ordered header parser rejection stays the existing malformed-request 400.
- Any `Transfer-Encoding` or `Expect` header on POST is rejected before reading a body (501 and 417 respectively). Chunked, compressed transfer codings, trailers, 100-continue, multipart parsing, compression, streaming and continuation uploads are not implemented. GET/HEAD remain bodyless with their existing checks; all other methods stay unsupported with a fixed 501 diagnostic that now names bounded POST as available.
- The complete opaque body is buffered using the request session's existing handshake deadline (10 seconds), including any bytes prefetched with the head. Insufficient bytes or expiry return fixed 400 `incomplete HTTP request body`; bytes beyond the declared length already prefetched return fixed 400 `unexpected request bytes after body`. The body is read only after request-target syntax validation and before route resolution, DNS, named negotiation or origin dial. A rejected or incomplete request therefore never reaches an upstream.
- Ordinary HTTP authentication runs first and its verified username remains the only source for `IN-USER` on POST. Routing and actions are unchanged. The rewritten request retains end-to-end headers, drops hop-by-hop headers and inbound `Proxy-Authorization`, canonicalizes absolute-form `Host` as for GET/HEAD, strips origin-form fragments, and appends `Connection: close` plus the single canonical `Content-Length`. No inbound or upstream credential is forwarded as ordinary application data.
- Exactly one rewritten head followed by the validated opaque body is written to the chosen DIRECT origin or authenticated named HTTP CONNECT/SOCKS5 tunnel. No second copy of client bytes is relayed during the response phase. DIRECT retains its write half-close and response-only transfer. Success uses the established DIRECT `bytes_up` or named `proxied`/node accounting for exactly the rewritten request bytes; failures before successful forwarding add no forwarded bytes. There is no retry of a POST after an ambiguous write failure.
- Additive FFI capability discovery describes `plain_http_forwarding` (GET/HEAD/POST, single Content-Length, 65536 bytes, opaque body buffered before routing/dial, no transfer encoding, Expect or streaming) and lists `http_forward_bounded_post` in authentication protocols. There is no new FFI call, control route, CLI flag, YAML key, dependency, native ABI symbol, background worker or persistent state.

## Alternatives and trade-offs

Streaming chunked or arbitrary-length uploads would require backpressure, mid-upload upstream failure semantics, trailer policy and broader compliance; they remain out of scope. Treating GET/HEAD body-bearing requests as POST would silently change their established contract. Rejecting all bodies was smaller but left the bounded POST use case unserved. Buffering at most 64 KiB per admitted connection simplifies ordering and testability, at the explicit cost of rejecting larger uploads; it is not a resource-isolation claim.

## Consequences, migration and rollback

Existing clients need no migration. Formerly unsupported uppercase POST now succeeds only when it passes the framing and size rules and the routed request succeeds; no legacy rejection is silently relaxed. The change is additive and can be reverted in the runtime and metadata without data migration. No persisted cache, selection or configuration format changes. It does not deliver TLS inbound, transparent proxying, HTTP/2, chunked uploads, arbitrary methods, UDP/TUN, production rate limiting or remote management.

## Verification and review

`crates/yone-runtime/tests/full_plain_post.rs` adds five passing synthetic loopback tests: DIRECT opaque binary body, absolute/origin targets and exact body/header/accounting checks up to 65536 bytes; fragmented buffering, no early dial and incomplete early EOF; authenticated named HTTP CONNECT upstream without inbound credential leakage; fixed malformed/oversize/Expect/TE/duplicate-length errors before dial; and `IN-USER` allow/REJECT using only the verified inbound username. `crates/yone-ffi` capability snapshots mirror the additive metadata. These are local synthetic-peer tests, not real remote interoperability, load, fuzz or exhaustive protocol-security evidence. Historical coverage, mutation and dependency-audit reports are not rerun or rewritten by this increment.
