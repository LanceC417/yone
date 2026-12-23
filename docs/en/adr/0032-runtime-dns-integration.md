English | [简体中文](../../zh-CN/adr/0032-runtime-dns-integration.md)

# ADR-0032: Bounded runtime DNS integration for explicit full-v2

- Status: Accepted (limited) — explicit `full-v2` runtime DNS for one documented subset; redesigns the delivery boundary formerly recorded as standalone in ADR-0028 and ADR-0031.
- Date: 2026-12-24
- Affected contracts: opt-in `dns` configuration in `yone-profile: full-v2`, per-generation resolver ownership and routing facts; embedder-only transport injection. The legacy `Engine`, frozen `core.info`, and all configuration without explicit `full-v2` are unchanged.

## Context and constraints

The pure core models DNS configuration but performs no resolution. `yone-dns` supplied bounded wire, cache and stub facilities without participating in runtime policy. Consequently full-v2 routes needing address facts could not be executable. Direct use of ambient system resolution would cross policy and trust boundaries, bypass per-generation cleanup, and make behavior depend on host configuration. DNS is also not a substitute for authenticating an upstream proxy.

## Decision

Accept runtime DNS only in explicit full-v2 and only in the validated executable subset: `dns.enable: true` activates a resolver owned by the published generation. Numeric-IP UDP, TCP and DoT nameservers are supported; DoT `server_name` must equal its IP literal. DoH is accepted only with an IP-literal URL host. Exact ASCII `nameserver-policy` keys and exact `hosts` entries, `dns.cache` through the resolver cache setting, and `ipv6` are supported as documented. Unsupported fields are rejected before start/reload/import publication rather than ignored.

Resolution occurs only when a rule needs `resolved_ips` or for a final `DIRECT` domain. `DIRECT` dials the returned numeric address without a second resolution; named upstreams retain the original destination domain. Missing or failed resolution fails closed without ambient fallback, system DNS retry or DIRECT fallback. DNS configuration is a pure model in core; sockets and caches belong to runtime. Successful reload, restart and applied import publish fresh state, rejection retains the prior generation and cache, cancellation stops old owners, and late results cannot affect a new generation. `FullEngine::with_dns_transport` is an embedder-only seam; YAML, CLI and FFI cannot inject a transport.

The same publication discipline applies to other explicit lifecycle operations, including ADR-0033 import application and ADR-0034 health groups. Local CLI/FFI inspection does not enable a resolver.

## Alternatives and trade-offs

- Use only the system resolver or a global resolver: smaller integration, but hides routing and leak policy, admits environment-dependent outcomes, and lacks generation ownership. Rejected.
- Expose every parsed DNS option immediately: broad apparent compatibility, but fallback, bootstrap, rule-respecting resolver selection, fake-IP and redir-host require additional policy and leak decisions. Rejected for this increment.
- Keep DNS permanently standalone: safe but leaves full-v2 rules needing resolution unusable. Accepting a bounded runtime subset preserves the useful path without claiming comprehensive DNS policy.

## Consequences, migration and rollback

Existing profiles remain unchanged. Operators must opt in explicitly and use only the accepted subset. This is not DoQ, DNSSEC, DNS-over-HTTPS hostname bootstrap, fake-IP or redir-host execution, TUN/transparent proxy interception, a system DNS takeover or a leak-proof guarantee. Public/real DoT/DoH interoperability and production security are not established. Rollback disables the executable DNS subset and rejects enabled full-v2 DNS atomically; it must not silently fall back to the legacy resolver. Generated data, when implemented by an embedder, is outside this decision.

## Verification and review

`crates/yone-runtime/tests/runtime_dns.rs` exercises bounded local synthetic UDP/TCP resolvers, loopback routes, hosts/policy/cache, failures and injection; additional TLS/DNS synthetic vectors belong to `yone-dns`. These are not public-Internet or independent resolver-interoperability evidence. Review on any new transport/protocol, public name bootstrap, fallback rule, system integration, cache persistence or trust change, and after final integrated gates for the source revision being claimed.
