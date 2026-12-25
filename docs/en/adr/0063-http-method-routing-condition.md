English | [简体中文](../../zh-CN/adr/0063-http-method-routing-condition.md)

# ADR-0063: Bounded HTTP-METHOD rules for the explicit full-v2 inbound

- Status: Accepted (limited)
- Date: 2026-12-25
- Affects: `crates/yone-core/src/full/rule.rs`, `crates/yone-core/src/full/mod.rs`, `crates/yone-runtime/src/full/session.rs`, `crates/yone-runtime/src/full/context.rs`, and the additive `full_v2.http_method_rules` FFI capability metadata.

**Limited update (2026-12-25):** [ADR-0064](0064-bounded-put-and-patch-forwarding.md) extends the exact facts to six values by adding `PUT` and `PATCH`. The three-valued semantics, unknown-fact checks and original four-method scope below are historical. [ADR-0065](0065-bounded-delete-forwarding-and-method-fact.md) adds `DELETE` as a seventh exact fact; the three-valued semantics do not change.

Limited update (2026-12-25): [ADR-0072](0072-bounded-bodyless-options-forwarding.md) adds `OPTIONS` as the eighth exact uppercase rule fact and admits only bodyless plain HTTP forwarding for it. Three-valued evaluation, unavailable facts and all other bounds remain unchanged.

Limited update (2026-12-25): [ADR-0087](0087-bounded-in-port-local-listener-rule.md) adds the independent `IN-PORT` rule condition and optional `RouteContext.in_port` fact over bounded `PortSet` values. Real runtime HTTP CONNECT, plain HTTP forwarding and SOCKS5 sessions now supply the accepted local listener port to routing; offline explain lacks that socket fact and reports `in_port` unavailable. HTTP methods, exact method facts and their three-valued evaluation are unchanged.

- Limited update (2026-12-25): [ADR-0088](0088-bounded-in-ip-cidr-local-listener-rules.md) adds the independent `IN-IP-CIDR` and `IN-IP-CIDR6` conditions over bounded IPv4/IPv6 CIDRs and optional `RouteContext.in_ip`. Real HTTP CONNECT, plain HTTP and SOCKS5 sessions supply the accepted local listener address; offline explain reports `in_ip` unavailable and fails closed. Authentication, HTTP methods, forwarding and wire behavior are unchanged.

## Context and constraints

The explicit `yone-profile: full-v2` listener already accepts HTTP CONNECT, plain GET, plain HEAD and bounded plain POST on one loopback mixed listener (ADR-0062). Rules could match domains, addresses, ports, network, inbound type and verified usernames, but not the outer HTTP request method. Inferring a method from a header or a tunnel payload would be forgeable or inspect a stream the proxy must leave opaque.

This increment adds only a compile-time method condition over the four HTTP methods the runtime already recognizes. It is not an HTTP parser expansion, TLS interception, header classifier, streaming transport, new upstream protocol, or production-readiness claim. No dependency, YAML top-level key, FFI action, control route, CLI subcommand, statistics field or C ABI symbol is added.

## Decision

- Core exports `HttpMethod` with exactly `Connect`, `Get`, `Head` and `Post`. `as_str` returns uppercase `CONNECT`, `GET`, `HEAD` or `POST`. `parse` and the `HTTP-METHOD` rule payload accept only those exact uppercase spellings. Surrounding field whitespace is the existing rule tokenizer behavior; internal whitespace, mixed case, other methods, empty values and extra fields are `INVALID_RULE` without echoing input.
- `RouteContext` gains optional `http_method: Option<HttpMethod>` with `with_http_method`. `RuleCondition::HttpMethod(expected)` evaluates to known true on an equal fact, known false on a different fact, and `Unknown` when no method fact exists. Existing three-valued AND/OR/NOT short-circuiting is unchanged. For example, a known true sibling settles an OR, while NOT over an absent fact remains unknown and cannot fall through to a later rule.
- A real HTTP inbound supplies a fact only after authentication succeeds and only from the parsed outer request method of that own connection. CONNECT supplies `Connect`; the already supported plain GET, HEAD and bounded POST paths supply `Get`, `Head` and `Post` only when routed. Lowercase or unsupported wire methods are rejected before routing and never default to GET. Override headers such as `X-HTTP-Method-Override` are not inputs. SOCKS5 supplies no HTTP method fact; after a successful concrete request its routing context contains the verified username (ADR-0045) but not `http_method`.
- A CONNECT tunnel is routed only by the outer CONNECT. Once established, the relay does not parse an inner method, including an inner POST, for routing or accounting. The new condition does not expose or alter authenticated usernames, credential checks, expected-status health probes, DNS policy or group selection.
- Unknown facts fail closed with the existing route-context guard: at session routing a reached unknown condition yields `ROUTE_CONTEXT_UNAVAILABLE` semantics through the existing failure replies, rather than DIRECT. The offline two-argument `RuntimeEngine::explain(host, port)` has no concrete parsed request method and neither inbound candidate is assigned a speculative method. Explanations that reach an unknown `HTTP-METHOD` leaf report `reason: ROUTE_CONTEXT_UNAVAILABLE`, `executable: false`, and `unavailable_fields: ["http_method"]`. Definite short-circuit or a known-true earlier terminal rule may still yield a proven explanation.
- FFI capabilities gains only the additive descriptive object `full_v2.http_method_rules`: condition `HTTP-METHOD`, allowed values in order `["CONNECT", "GET", "HEAD", "POST"]`, exact-uppercase-only, source `parsed_outer_inbound_http_request_method`, HTTP inbound present, SOCKS5 and two-argument HTTP explain facts unavailable/fail-closed, three-valued short-circuit, no override headers and no tunnel-payload inspection. It does not add or alter an FFI method, ABI layout or legacy capability.

## Alternatives and trade-offs

- Reading override headers or peeking inside tunnels was rejected: headers are client-controlled and tunnel contents are opaque upstream payload.
- Defaulting missing facts to GET or false in a negation was rejected: SOCKS5, unsupported methods and offline explain cannot prove those values. Existing fail-closed context reporting makes uncertainty visible.
- Supporting arbitrary extension methods, WebSocket upgrade routing, CONNECT target ports via method rules or request bodies beyond ADR-0062 was out of scope. Arbitrary token rules would widen the method surface beyond what the runtime can actually forward and test here.

## Consequences, migration and rollback

Configurations without `HTTP-METHOD` retain their prior routing. New configurations can distinguish CONNECT, GET, HEAD and POST using exact uppercase values, including nested combinations with IN-USER and other existing facts. A verified SOCKS5 identity does not acquire an HTTP verb. Rust code that exhaustively matches the additive `RuleCondition` or `HttpMethod` API may need a new arm; this is a source-level API addition, not an ABI change. Rolling back the condition requires removing configurations that use it; they would otherwise fail parsing as unsupported rule syntax. No stored state or data migration is involved. This stays an unreleased, opt-in full-v2 slice; it does not exit Q0 or deliver production HTTP conformance.

## Verification and review

Targeted local synthetic loopback and offline tests passed on this revision:

- `cargo test --offline --locked -p yone-core --test full_v2_rules`: 17 passed, including two new cases for all four exact method facts, absent facts, three-valued combinations, domain precedence and malformed payload diagnostics without input echo.
- `cargo test --offline --locked -p yone-runtime --test full_plain_post`: 7 passed, including two new cases: named CONNECT carries an opaque inner POST while GET reaches the synthetic named gateway and HEAD/POST reach the local origin; spoofing headers and lowercase/unsupported methods never route, with a real GET positive control. The same suite retains the five bounded POST cases.
- `cargo test --offline --locked -p yone-runtime --test full_inbound_authentication`: 7 passed, including a new case where verified SOCKS5 alice settles an OR by username, while bob reaches NOT HTTP-METHOD and receives failure rather than a guessed DIRECT.
- `cargo test --offline --locked -p yone-runtime --test full_explain_facade`: 7 passed, including a new case reporting `http_method` as unavailable for reached predicates and proven DIRECT for a definite OR sibling.
- FFI capability metadata is mirrored in production and two test expectations: the library capability test passed 1, and `host_full_v2` passed 4.

The complete workspace serial offline gate is recorded in the progress report for this increment. Evidence covers synthetic local peers and offline evaluation only: it is not real upstream interoperability, production security review, coverage rerun or mutation/audit evidence. Existing pinned reports are unchanged.
