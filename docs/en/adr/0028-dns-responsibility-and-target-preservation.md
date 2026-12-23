English | [简体中文](../../zh-CN/adr/0028-dns-responsibility-and-target-preservation.md)

# ADR-0028: DNS responsibility and target preservation for named outbounds

- Status: Accepted — DNS responsibility and target-preservation boundary for the limited named-tcp-v1 profile (decided 2026-12-23), preserved as a principle for explicit full-v2; runtime DNS behavior is separately bounded by ADR-0032. No resolver security or TLS claim is added.
- Date: 2026-12-23; disposition updated 2026-12-24
- Affected contracts: the pure meaning of `Decision::host`, `Decision::port`, `OutboundEndpoint::host` and `OutboundEndpoint::port`; DNS resolution responsibility; generic target errors and redaction. No public API, runtime code or Cargo manifest/lockfile change.

## Current disposition (updated 2026-12-24)

- **2026-12-24 update:** The split responsibility remains: pure policy does not perform DNS, and runtime-provided facts do not authorize dialing a policy target directly. ADR-0032 now supplies an explicit, bounded runtime resolver for opt-in `full-v2`; enabled DNS outside its accepted subset is rejected rather than executed. Full-v2 route evaluation still fails closed when a required `resolved_ips` fact is unavailable. The statements below about enabled DNS being unconditionally rejected described the 2026-12-23 implementation and are superseded by ADR-0032.

- **Decision:** Accept this boundary clarification for the explicit legacy `named-tcp-v1` profile and preserve the same DNS-free policy principle in the opt-in `full-v2` runtime routes. Policy evaluation stays DNS-free: `Decision::host`/`port` and target authorities preserve the policy's target; only the selected proxy node's own endpoint is resolved for the control connection. The target hostname is carried to the proxy as authority, not replaced with a locally chosen address.
- **Evidence and limits:** Core plan/decision tests and runtime loopback tests for synthetic HTTP CONNECT and SOCKS5 named routes support the separation. The standalone `yone-dns` crate is not wired into `RuntimeEngine`. In `full-v2`, `dns.enable: true` is rejected at runtime; route evaluation that reaches a rule needing `resolved_ips` fails closed with `ROUTE_CONTEXT_UNAVAILABLE`. This record does not approve a resolver policy in production, guarantee privacy from the upstream proxy, change FakeIP semantics, or add DNS leak prevention or system-DNS safety claims.
- **Consequences:** No target local-resolution fallback is authorized. A proxy still sees the target authority. Legacy plain TCP exposes it to the proxy on path; `full-v2` may select bounded protected upstream paths under ADR-0027, but that is not a guarantee against the proxy or an audit. The original proposal below is historical.


## Context

Two hostnames meet on a named route. The **proxy node hostname** (`server` in a validated `proxies` entry) identifies the next TCP peer. The **target hostname or address** (`host` in `decide(host, port)`) identifies the requested destination carried inside the proxy request. Confusing them would let policy data become an upstream destination, or make core do network I/O.

`yone-core` is deliberately pure: it has no sockets, resolver, cache or clock. On 2026-12-23 a read-only audit of the existing runtime (`crates/yone-runtime/src/outbound.rs` and its authority parsing in `lib.rs`) observed that `dial_endpoint` resolves only the configured endpoint's `server`; the HTTP CONNECT and SOCKS5 request builders carry the separately parsed target host and destination port. Runtime failure paths use fixed sanitized errors, and a named-route failure does not retry DIRECT. That is a static observation of the current plaintext candidate, not a new runtime test, permission or security certification.

## Decision (proposed)

### 1. One responsibility per layer

| Layer | Proxy node hostname | Requested target | Ports |
| --- | --- | --- | --- |
| `yone-core` config and plan | Validates and canonicalizes the configured `server`: parsed IPv4/IPv6 literals use canonical text, and accepted ASCII DNS names are emitted lowercase. Exposes it only as `OutboundEndpoint::host()`. Never resolves it. | Matches rules and reports policy data in `Decision::host`. Never resolves, dials or rewrites the target into the proxy endpoint. | Proxy `port` is a validated YAML integer exposed by `OutboundEndpoint::port()`; destination `port` is the caller's `u16` in `Decision::port`. They are never interchangeable. |
| Runtime (observed current code, outside this ADR's edits) | The only name resolved for a named tunnel is the selected final node's `OutboundEndpoint::host()`, through the runtime's configured resolver; IP literals need no lookup. Resolution failure remains a named failure and does not select another node or DIRECT. | Not resolved locally for the plain HTTP CONNECT/SOCKS5 named route. The parsed target text is put in the HTTP authority or SOCKS5 destination address and the requested destination port accompanies it. | Connects TCP to the proxy endpoint port; sends the separate destination port to the proxy. |
| External resolver and upstream proxy | The host resolver applies local policy (`hosts`, DNS or other OS configuration) to the proxy node name. Results are not stored in core configuration or policy objects. | The upstream proxy receives the requested destination and may itself resolve or restrict it. Yone does not control that lookup for this candidate. | Proxy-side destination handling is outside Yone's control. |

### 2. Policy normalization is not wire-address resolution

1. `Decision.host` is the normalized destination used for rule matching and reporting: for example `Target.Example.TEST.` becomes `target.example.test`, and bracketed IPv6 becomes its canonical address text. It is not a resolution result and is not a raw authority byte-for-byte copy. `Decision.port` is the destination port.
2. The current reviewed runtime uses the separately parsed request target for its HTTP CONNECT authority / SOCKS5 domain or IP field, rather than substituting the proxy's host or resolving the target to a local IP. Core adds no duplicate raw-target field or resolver API. Any future runtime change that starts local target resolution or rewrites that target needs its own review, DNS-leak analysis and bilingual decision; it must not be presented as this profile.
3. `OutboundEndpoint` reveals only the validated proxy node: exact name, `OutboundProtocol`, canonical proxy `host`, proxy `port` and optional credentials. `RoutePlan` contains that endpoint for `NamedProxy` but no requested target. A proxy node configured as `Proxy.Example.TEST:18080` is observed as `proxy.example.test:18080`; resolving a destination request for `Target.Example.TEST` never changes that node host or port.
4. IP targets remain IP literals for policy/transport; DNS targets remain names for the proxy to receive. Core rule evaluation, including literal CIDR checks, performs no lookup. The proxy endpoint may be a configured loopback, private or public address; no locality policy is inferred from DNS, and the synthetic examples bind their own listener policy to loopback.

### 3. Failures, privacy and trust limits

1. Invalid target text fails in core with generic `INVALID_HOST`; destination port zero fails with `INVALID_PORT`; an unknown rule target fails configuration with `UNKNOWN_TARGET`. These diagnostics do not reflect raw invalid hosts, configured proxy endpoints or credentials. Existing legacy DIRECT/REJECT/declaration decisions and their normalization remain unchanged, including `UnsupportedTarget` for old declarations.
2. Because the plain candidate does not resolve the target locally, target-name resolution errors belong to the upstream path, not a local resolver call made by Yone. Proxy-node resolution failure, connection failure, timeout or handshake failure is a failed named attempt; there is no automatic fallback to DIRECT or to unselected nodes. Core errors such as `INVALID_DECISION` likewise never include plan secrets.
3. `Decision` intentionally contains normalized destination policy data and is public/serializable. `OutboundEndpoint`, credentials and plans are redacted in `Debug`; plans are not serializable. Neither redaction nor that decision shape is a confidentiality boundary for the target request sent on the wire.
4. DNS is not security validation. Core does not pin resolver answers, forbid DNS changes (rebinding), enforce encrypted DNS, or verify that the resolved proxy address is public. The system resolver's answers determine where TCP connects; an on-path observer can see plaintext proxy traffic and the proxy sees the requested destination. ADR-0027's TLS/upstream-authentication gate remains untouched: this candidate does not encrypt the link to the proxy, authenticate it, or promise anonymity or remote interoperability.

## Alternatives and trade-offs

- **Resolve the target in core or the local runtime before dialing.** Rejected for this plain proxy candidate: it would change remote-DNS behavior, leak destination lookups locally and make SOCKS5 domain addressing or split-horizon proxy resolution impossible. The existing runtime's separation is the behavior verified here.
- **Return only a resolved proxy IP in the plan.** Rejected: it would bake a transient resolver answer into policy output, obscure the canonical configured identity and add cache/TTL/rebinding questions to pure routing. Runtime re-resolves the configured endpoint through its approved resolver on its own lifecycle.
- **Add another target-normalization or DNS helper to the public core API.** Rejected as redundant: the existing pure plan/decision boundary already separates the two addresses, and the runtime already carries the parsed target. More surface would invite divergent normalization without changing behavior.
- **Treat a DNS name or resolution as proof the proxy is trusted.** Rejected: name resolution, certificate identity and authorization are distinct. Protected outer transport remains a separately reviewed proposal, not delivered by this record.

## Consequences, migration and rollback

Core behavior and public interfaces are unchanged; the existing fresh-config candidate and legacy decision outcomes keep their meanings. No configuration migration is needed. The proposal documents a split rather than introducing a resolver feature. Rollback removes this explanatory record and its pure verification tests without changing production behavior. If an implementation later moves resolution across the boundary, it must be a separately reviewed change with explicit failure and privacy behavior, not a quiet reinterpretation of `Decision::host`.

## Verification

On 2026-12-23, the isolated core target ran `cargo test -p yone-core --locked --offline`: 66 passed, 0 failed, including 2 new DNS-responsibility tests in `crates/yone-core/tests/s5_slices.rs` and the 57 pre-existing tests. The new tests use only synthetic names, loopback/non-public example targets and pure APIs. They verify canonical proxy versus normalized target observations, absence of endpoint/credential fields from decisions, generic non-reflecting invalid-host and port errors, and unchanged legacy decisions. They do not perform DNS, open sockets or prove runtime resolver behavior; the runtime observation above is static and runtime/TLS acceptance remains separate.
