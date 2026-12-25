English | [简体中文](../../zh-CN/adr/0045-verified-inbound-identity-rule-context.md)

# ADR-0045: Verified inbound identity in the existing IN-USER routing context

- Status: Accepted (limited)
- Date: 2026-12-24
- Amends: [ADR-0041](0041-bounded-inbound-authentication.md) only by supplying one routing fact after successful inbound admission. Admission mechanisms, wire replies, credential parsing and forwarding behavior remain unchanged.
- Affected contracts: unreleased explicit `full-v2` runtime routing for the existing `IN-USER` rule condition and the additive descriptive `full_v2.inbound_authentication.route_identity` object in FFI `core.capabilities`. No new YAML key, rule syntax, core API, C ABI symbol or reply, version, third-party dependency, outbound behavior or CLI/control surface is added.
- Limited update (2026-12-25): [ADR-0087](0087-bounded-in-port-local-listener-rule.md) adds the independent `IN-PORT` rule condition and optional `RouteContext.in_port` fact over bounded `PortSet` values. Real runtime HTTP CONNECT, plain HTTP forwarding and SOCKS5 sessions now supply the accepted local listener port to routing; offline explain lacks that socket fact and reports `in_port` unavailable. Authentication, verified `IN-USER` identity, admission replies and every other routing fact are unchanged.

- Limited update (2026-12-25): [ADR-0088](0088-bounded-in-ip-cidr-local-listener-rules.md) adds the independent `IN-IP-CIDR` and `IN-IP-CIDR6` conditions over bounded IPv4/IPv6 CIDRs and optional `RouteContext.in_ip`. Real HTTP CONNECT, plain HTTP and SOCKS5 sessions supply the accepted local listener address; offline explain reports `in_ip` unavailable and fails closed. Authentication, HTTP methods, forwarding and wire behavior are unchanged.

## Context and constraints

ADR-0041 introduced opt-in HTTP Basic and SOCKS5 RFC 1929 admission on the plaintext loopback mixed listener. That admission proved which configured credential pair a session presented, but route evaluation did not receive the authenticated username. The existing core `IN-USER` condition therefore evaluated as unavailable for those sessions, even though the runtime held a verified identity.

The purpose of this increment is narrow: let a verified inbound username satisfy that existing routing fact for the same session. Authentication proves only possession of a configured pair over the plaintext loopback hop at admission time. It does not identify an operating-system user, a process, a remote client, an outbound credential or a stable person across sessions.

## Decision

Only after an inbound admission check succeeds against a configured pair does the runtime expose that matched credential's username to the route context for that session. The existing `RouteContext` username field is populated via `with_username` with the verified username; no caller, client-supplied header, SOCKS5 request field or unverified token can set it. The existing core rule evaluator is reused unchanged: `IN-USER` performs its exact case-sensitive comparison against the authenticated username.

The fact is supplied for all three HTTP request branches (`CONNECT`, plain `GET` and `HEAD`) and for SOCKS5 `CONNECT`. On the same session, the username remains part of the routing context while the existing rules are evaluated; it is not a mutable selection, a connection counter or a new persistent identity. Sessions that omit credentials in open mode, have no configured list, or fail authentication before reaching routing never receive a verified username. A failed session is still rejected before target parsing or dialing under the existing admission rules.

When the username fact is unavailable, `IN-USER` keeps the existing core three-valued behavior: it evaluates as unavailable rather than false. A terminal `MATCH` does not convert that unavailable fact into a match. Configurations therefore require a terminal `MATCH` rule as before, and an unauthenticated session cannot use an `IN-USER` rule to reach an action that the rule did not prove applicable. Only an authenticated session supplies the fact; rules that do not depend on it keep their existing behavior.

The username is used only as routing input in memory. It is not added to HTTP headers forwarded to an origin, SOCKS5 payloads, upstream protocol messages, logs, statistics labels, errors, health snapshots or capabilities. Inbound `Proxy-Authorization` is still removed by existing hop-by-hop filtering; the new metadata does not expose credential values. Matching for each new session uses that session's verified credential independently, without borrowing another session's identity.

FFI `core.capabilities.full_v2.inbound_authentication.route_identity` is an additive description of this routing fact: source `verified_inbound_credential`, rule condition `IN-USER`, scope `own_authenticated_session_only`, and unauthenticated value `unavailable_fail_closed`. Its presence does not add an FFI setter, an identity query or a new wire exchange.

## Alternatives and trade-offs

- Treat the inbound credential username as an OS user, process owner or trusted remote identity: rejected. It is only a secret-backed local admission fact and cannot establish those properties.
- Accept `IN-USER` from an unsigned header, client-chosen SOCKS5 field, anonymous session or an arbitrary default username: rejected. Those sources are not proof of a configured credential and would weaken the existing fail-closed rule semantics.
- Change rule syntax, add a new identity rule or relax terminal `MATCH` requirements: rejected. Reusing `IN-USER` keeps the grammar and core evaluator stable; only the runtime context becomes populated when authentication succeeded.
- Forward the authenticated name upstream or add it to observability output: rejected. It is not needed for routing and could disclose credential-derived data.

## Consequences, migration and rollback

Existing configurations without `authentication` or without `IN-USER` rules behave as before. With opt-in authentication enabled, clients that prove a configured pair can now match rules using that pair's username; for example a rule may route that username `DIRECT` or `REJECT` while another verified username takes a different declared action. Which actions are safe remains the operator's policy decision and is constrained by existing supported rule actions.

Rules relying on `IN-USER` remain unavailable for anonymous sessions and for sessions that have not supplied a verified username. This is one bounded bridge from admission to routing, not impersonation protection, per-user accounting, quotas, antivirus, identity federation, mutual TLS client authentication, inbound TLS, OS-level authorization, network access control or production hardening. There is no automatic migration, new persistence or cross-generation identity state; the existing session-to-generation pinning is unchanged.

Rolling back to an older runtime removes population of this fact; `IN-USER` becomes unavailable for these authenticated sessions again and existing fail-closed behavior applies. Operators must review rules before rollback rather than assuming the old runtime treats the name as absent-but-false.

## Verification and review

Runtime inline `inbound_auth_tests` now has six passing tests; the added case checks that only a matching HTTP Basic pair yields its identity and that open mode returns none. The six-test `crates/yone-runtime/tests/full_inbound_authentication.rs` integration suite passes, including three new local synthetic cases: verified HTTP identities drive `IN-USER` through `CONNECT`, plain `GET` and `HEAD`; verified SOCKS5 identities drive it without cross-session pinning; and open mode without credentials keeps the fact unavailable so `IN-USER` remains fail-closed. Authorized HTTP assertions inspect forwarded bytes for absence of the credential and username, and rejected requests never reach the synthetic echo peer.

FFI unit and host capability tests pass with the additive `route_identity` object and keep the existing no-credential-looking-fields guard. All traffic evidence uses local synthetic loopback peers and explicitly configured test credentials. This is not an independent security audit, formal side-channel proof, production-ready identity system or real-remote interoperability evidence; coverage, mutation and dependency reports were not regenerated for this increment. Final workspace validation is recorded in the delivery report.
