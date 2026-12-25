English | [简体中文](../../zh-CN/adr/0070-bounded-dot-server-name-identity.md)

# ADR-0070: Bounded DoT server-name identity for explicit full-v2 runtime DNS

- Status: Accepted (limited) — an optional explicit DNS hostname certificate identity for numeric DoT endpoints in explicit `full-v2`; amends only the DoT identity limitation in [ADR-0032](0032-runtime-dns-integration.md).
- Date: 2026-12-25
- Affected contracts: `dns.nameserver`, `dns.fallback` and `dns.nameserver-policy` DoT URI strings, core config canonicalization, the existing runtime `yone-dns` DoT TLS transport, and additive descriptive `core.capabilities` metadata. Legacy engines, YAML without explicit `full-v2`, other transports, trust policy and C ABI symbols are unchanged.
- Limited update (2026-12-25): [ADR-0071](0071-bounded-static-doh-bootstrap-hosts.md) separately admits explicit static literal mappings for DoH endpoint hostnames. It does not change DoT `server_name`, which still requires a numeric peer and never consumes the bootstrap table.
- Limited update (2026-12-25): [ADR-0090](0090-bounded-named-dot-static-bootstrap.md) supersedes the numeric-peer-only DoT restriction for named `tls://` endpoints only when the existing `dns.bootstrap-hosts` maps the canonical URI hostname to exactly one static IP; the runtime rewrites that endpoint to a numeric peer with the unchanged DNS `server_name` identity (explicit or URI host). Numeric DoT peers remain unchanged and ignore mappings keyed by `server_name`. DoT still never consults system or implicit DNS bootstrap, and this ADR's original rule remains historical for that bounded decision.

## Context and constraints

`yone-dns` already parses a TLS nameserver URI as a numeric IP endpoint with an optional `server_name`, validates that identity, and uses it for SNI and certificate name verification. The previous runtime subset refused every override from the endpoint IP literal. That prevented an operator from using a certificate issued for a DNS name even when the encrypted resolver was reached at a known numeric address.

A hostname used for certificate verification must not silently become an endpoint to resolve through ambient DNS. The transport boundary therefore keeps two separate facts: the connection peer is a numeric IP literal from the configured URI; the TLS server identity is either that IP literal by default or an explicitly written DNS hostname. There is no bootstrap resolver, system lookup, URL path, alternate SNI source or trust-anchor setting added here.

## Decision

Only for explicit `full-v2`, accept an optional `server_name` query on a TLS nameserver URI of the form `tls://IP[:port]?server_name=<ASCII DNS hostname>`. Apply the same URI contract wherever a TLS nameserver is admitted: primary `nameserver` entries, `fallback` entries and `nameserver-policy` endpoints. The default port for TLS remains `853`; an omitted port is canonicalized with that default, and an explicit port in `1..=65535` is retained. The numeric peer syntax is the existing bounded IPv4 or bracketed IPv6 authority, not a DNS name.

`server_name` is one optional query parameter, not a new YAML key. An empty query, unknown or wrongly cased key, duplicate parameter, extra parameter, second `?`, fragment, path, whitespace, userinfo or malformed endpoint is rejected by core with `INVALID_DNS_SERVER`. An explicit identity must be an ASCII LDH DNS hostname: at most 253 bytes, one or more dot-separated labels of 1 to 63 ASCII letters, digits or hyphens, no leading or trailing hyphen in a label, no trailing dot, at least one ASCII letter in the final label, and no IP literal or wildcard, underscore or percent encoding. Accepted ASCII is lowercased in the canonical URI. Core retains its existing separate, bounded modeling rules for other schemes; the runtime endpoint requirement remains numeric IP.

During runtime nameserver mapping, an omitted query retains the default IP-literal identity. A present query accepts only a bounded ASCII DNS hostname and rejects explicit IP literals, including an IP equal to the peer, as well as other query forms with `UNSUPPORTED_DNS_FEATURE`. Invalid YAML is rejected before start, reload or import publication; an invalid reload or applied import leaves the prior published generation untouched. These checks are consistent across primary, fallback and policy mappings.

The resolved `yone-dns` TLS endpoint still contains the unchanged numeric peer address and the explicit or default server name. Existing strict rustls certificate-chain and DNS-name verification use that name. No TLS verifier, WebPKI trust roots, certificate pins, ALPN, retry policy, proxy fallback or DNS cache rules are changed. The embedder-only `FullEngine::with_dns_transport` seam remains available for controlled evidence; it is not a YAML, CLI, FFI or control setting.

FFI `core.capabilities` adds only the descriptive `full_v2.dns.dot_server_name` object: canonical form, optional query, default port, numeric endpoint requirement, bounded explicit identity rules, the one permitted query parameter and unchanged verification. It adds no FFI method, action, parameter, success shape or ABI symbol. No CLI or local-control action is added. No dependency is added; the standard `yone-dns` transport and existing rustls code perform verification.

## Alternatives and trade-offs

- Keep only IP identities: simplest and unchanged, but cannot validate a certificate issued to a DNS name for a known DoT address.
- Accept a hostname endpoint and resolve it: natural configuration, but introduces a bootstrap/ambient resolution problem, expands DNS policy and creates a second name-resolution path. Rejected.
- Accept arbitrary URI query or IP identity overrides, or relax name validation: broader compatibility would admit ambiguous URI semantics or identities outside the documented ASCII LDH subset. Rejected in favor of one bounded lowercased DNS identity.
- Add a separate YAML object or secret/trust configuration: unnecessary for this increment and would widen schema and management scope. The existing URI parameter is sufficient and preserves numeric dialing.
- Ignore certificate names in favor of encrypted transport alone: rejected because encryption without peer identity verification is not the existing trust contract.

## Consequences, migration and rollback

Existing configs with no `server_name` query, or with the prior default IP behavior, continue to canonicalize to port 853 and retain IP identity. Configs that previously received an unsupported-identity error for a valid DNS hostname can now execute the existing TLS path; no automatic migration or source rewrite occurs. Other unsupported DNS fields, DoH hostname endpoints, non-numeric TLS peers, custom query parameters and legacy profile behavior remain rejected or unchanged.

Choosing a DNS name affects certificate verification and SNI for the configured numeric peer. Operators must ensure the endpoint actually serves that identity with a trusted certificate; this increment does not discover endpoints, authenticate a resolver beyond TLS, pin keys or add DNSSEC. A DNS name in `server_name` is not resolved to choose a peer, so changing it changes only the expected TLS identity for that numeric endpoint. Documentation of the old all-IPs identity restriction in ADR-0032 is qualified by this limited update; its historical decision and every traffic/policy boundary remain.

Rollback is code/documentation reversion to the prior refusal of non-IP identities; no durable state, schema migration or persisted cache is introduced. The existing numeric and encrypted transport primitives are reused rather than replaced.

## Verification and review

`crates/yone-core/tests/full_v2_dns.rs` adds two focused tests (14 tests in the file at this increment) for canonical lowercase names, explicit ports, default port 853, IPv4/IPv6 numeric authorities, primary/fallback/policy mapping, accepted label and length boundaries, and a malformed query/hostname matrix with non-reflective `INVALID_DNS_SERVER` diagnostics. `crates/yone-runtime/src/full/dns.rs` adds an inline mapping test (8 in that filtered suite) for explicit names and rejected explicit-IP or malformed overrides. The existing injected-transport integration in `crates/yone-runtime/tests/runtime_dns.rs` gains a TLS policy case to observe the resolved name and numeric peer without claiming real TLS.

The existing `yone-dns` synthetic encrypted tests are rerun as supporting evidence: an explicitly trusted local test-CA DoT server resolves, caches and handles negative answers under `server_name=localhost`, while untrusted trust anchors and a wrong server name fail closed. They are not public WebPKI interoperability, a public resolver test or new production-security evidence. The targeted FFI capability unit test and `host_full_v2` snapshot tests confirm the additive metadata only. All targeted checks for this increment pass on the local synthetic foundation; full workspace acceptance is recorded in the round report. Frozen coverage, mutation-smoke and dependency-audit reports are not rerun or rewritten. No production readiness, mobile, system DNS interception, DNS-leak-proof guarantee or Q0 exit is claimed.
