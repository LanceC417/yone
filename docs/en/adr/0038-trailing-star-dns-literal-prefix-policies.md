English | [简体中文](../../zh-CN/adr/0038-trailing-star-dns-literal-prefix-policies.md)

# ADR-0038: Bounded trailing-`*` literal prefix policies in runtime DNS

- Status: Accepted (limited)
- Date: 2026-12-24
- Amends: only the `nameserver-policy` pattern language admitted by [ADR-0032](0032-runtime-dns-integration.md) and extended by [ADR-0037](0037-explicit-plus-dot-dns-suffix-policies.md). Exact keys, `+.` suffix semantics, precedence tiers, numeric nameserver endpoints, `hosts`, trust and publication rules are unchanged.
- Affected contracts: explicit `full-v2` `dns.nameserver-policy` parsing and per-generation runtime DNS publication. The additive `full_v2.dns.restrictions` capability text is updated to describe this admitted form; no new YAML field, protocol, dependency, C ABI symbol or field, CLI command or FFI/control setting is added.
- Limited update (2026-12-24): [ADR-0043](0043-bounded-strict-wildcard-dns-hosts.md) separately admits explicit leading-`*.` `dns.hosts` keys as strict-subdomain wildcard tables in `yone-dns`; exact hosts remain distinct and take priority. The `nameserver-policy` grammar and no-general-wildcard limits recorded here are unchanged.

## Context and constraints

ADR-0032 and ADR-0037 admitted only exact ASCII policy names and explicit `+.` suffix keys in this runtime. The existing resolver also models literal-prefix policies and orders exact, suffix and prefix matching. A trailing-`*` key can express a namespace whose names do not align to DNS label boundaries, such as `api.prefix.test*` covering `api.prefix.testing`; silently rewriting it as a suffix would change its meaning. Conversely, accepting arbitrary wildcard positions, regular expressions or rule-set references would require a different validated language or external data.

Policy keys belong to a published configuration. Unsupported or malformed keys must reject the whole candidate before publication rather than be ignored, approximated or allowed to fall back to ambient resolution.

## Decision

For explicit `full-v2` runtime DNS with `dns.enable: true`, `dns.nameserver-policy` additionally admits a plain ASCII hostname ending in exactly one `*`: `API.PREFIX.TEST*` is a literal-prefix policy. The hostname before that star is validated by the same case-insensitive rule as exact and `+.` keys: an optional single trailing dot is removed for validation, labels are nonempty ASCII letters, digits, hyphen or underscore, and do not start or end with a hyphen. The key is canonicalized to lowercase. Its canonical literal prefix is matched against the canonical query name with `starts_with`.

The star is the only wildcard in this runtime form and it must be the final character. A dot immediately before it is preserved as part of the canonical prefix: `www.*` matches `www.prefix.test` and `www.other.test` but not `www2.prefix.test` or `xwww.prefix.test`. Without that dot the literal prefix is not restricted to a DNS label boundary: `api.prefix.test*` matches `api.prefix.test`, `api.prefix.testing` and `api.prefix.test.sub.zone`. A caller wanting only a whole domain and its subdomains uses `+.api.prefix.test` or writes the equivalent dot-ending prefix `api.prefix.test.*`; the no-dot spelling is intentionally not subdomain syntax.

Policy selection has distinct tiers. For a canonical query name the resolver first uses an exact policy, then the longest matching suffix, then the longest matching literal prefix, and otherwise keeps the primary nameserver list. A suffix match therefore takes precedence over a matching prefix even when the prefix text is longer. A selected policy's resolution failure still fails closed; the resolver does not retry another policy tier or fall back to the primary nameserver, system resolver or `DIRECT` for that lookup.

Multiple stars, stars not at the end, empty or malformed hostname parts, and all other runtime forms such as bare leading-dot keys, `*.` keys, regular expressions and `rule-set:` remain unsupported with `UNSUPPORTED_DNS_FEATURE`. `dns.hosts` stays exact-only; nameserver transports, numeric endpoints, DoT/DoH trust and generation publication are unchanged.

## Alternatives and trade-offs

- Treat every trailing-star key as a suffix or subdomain pattern: rejected because it reinterprets a literal prefix. `api.dns.test*` covers adjacent spellings too; users needing label-boundary coverage must write the dot or `+.` form explicitly.
- Admit only dot-ending prefixes: rejected for this increment because the existing generic resolver already supports the literal prefix form without new transport or policy machinery; the non-label-boundary consequence is documented and tested rather than hidden.
- Admit arbitrary globbing, `*.` prefixes from the generic crate, regular expressions or rule-set references: rejected because they broaden validation and matching semantics beyond a deterministic canonical literal prefix and, for rule sets, require external data. The runtime mapping is narrower than every pattern the standalone `yone-dns` parser accepts.

## Consequences, migration and rollback

Existing exact policies, `+.` suffix policies and configurations without a trailing-star key keep their behavior. A previously rejected, well-formed single-trailing-`*` key now executes the documented literal-prefix subset; no schema version or persisted-data migration is needed. Unsupported forms are still rejected atomically at start, reload or applied import. Rollback to a runtime before this decision atomically rejects these keys, so configurations intended to remain portable across that boundary must use exact or `+.` suffix keys.

This remains a bounded configuration feature, not a DNS-inbound interception service, fake-IP execution, a system-DNS takeover or a DNS-leak-prevention guarantee. It establishes no production readiness, SLA or public-network interoperability.

## Verification and review

Runtime unit tests in `crates/yone-runtime/src/full/dns.rs` check exact, `+.` suffix and trailing-`*` mapping, canonical case, dot-boundary preservation and rejection of malformed prefix forms. A local synthetic end-to-end test in `crates/yone-runtime/tests/runtime_dns.rs` uses loopback UDP/TCP DNS authorities and echo peers to cover adjacent-character literal matches, dot-boundary near misses, longest-prefix selection, suffix precedence over a longer matching prefix, canonical uppercase policy keys, and selected-prefix NXDOMAIN failing closed while other authorities hold records. The FFI capability restrictions and their unit and integration expectations were updated together. These are local synthetic peers, not real DoT/DoH, public-network or independent-production interoperability evidence. Coverage, mutation and dependency audits were not rerun for this increment; existing dated reports remain baselines for their recorded revisions.
