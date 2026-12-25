English | [简体中文](../../zh-CN/adr/0043-bounded-strict-wildcard-dns-hosts.md)

# ADR-0043: Bounded strict-subdomain wildcard hosts in runtime DNS

- Status: Accepted (limited)
- Date: 2026-12-24
- Amends: only the `dns.hosts` entry scope rejected by [ADR-0032](0032-runtime-dns-integration.md) and preserved by [ADR-0037](0037-explicit-plus-dot-dns-suffix-policies.md) and [ADR-0038](0038-trailing-star-dns-literal-prefix-policies.md). The `nameserver-policy` grammar, exact-hosts behavior, nameserver endpoints, trust, caching and generation publication rules are unchanged.
- Affected contracts: opt-in explicit `full-v2` runtime DNS with `dns.enable: true`; the additive `yone-dns` `DnsConfig::wildcard_hosts` field, `DnsConfig::hosts_for` lookup behavior and `DnsConfigBuilder::wildcard_hosts_entry`; the descriptive FFI `full_v2.dns.restrictions` entry. No new YAML key, third-party dependency, protocol, C ABI symbol or field, CLI option or FFI/control setting is added.

## Context and constraints

The bounded core DNS model already normalizes a `dns.hosts` key with one leading `*.` into a canonical wildcard-suffix form. The runtime resolver previously rejected such keys even though its supplied `yone-dns` resolver could be extended to select them. Operators could not use a checked alias for a family of subdomains without listing every descendant, while broadening an exact entry would silently change its meaning. Arbitrary wildcard positions, multiple stars, suffix patterns inferred from exact keys and rule-set data would require different validation or external inputs.

Host entries are local policy facts returned before nameserver traffic. Their matching must be deterministic and canonical, must not confuse a suffix with the suffix itself or with a nearby spelling that merely ends in the same characters, and must preserve the existing failure behavior when address-family policy leaves no usable address. This is a narrow admission of already modeled syntax, not general Clash-style hosts compatibility or a production-readiness claim.

## Decision

For explicit `full-v2` with DNS enabled, `dns.hosts` continues to accept exact hostnames and additionally accepts plain ASCII keys with exactly one leading `*.` prefix. The remainder is a non-root hostname validated under the same canonical DNS-name rules as an exact entry, including at most 253 characters, nonempty labels of at most 63 characters and the existing allowed character set. Case is normalized to lowercase and a single trailing dot is removed; `*.` is not itself a valid suffix and internal, repeated or trailing stars remain invalid. A wildcard entry carries the same bounded IP-literal value forms as an exact entry.

`yone-dns` stores these suffixes separately in `DnsConfig::wildcard_hosts`; they never become exact entries in `DnsConfig::hosts`. `DnsConfig::hosts_for(name)` first returns the exact table when present. Otherwise it chooses the matching suffix with the most DNS labels for which the query is a strict subdomain, and returns only that table's addresses. Strict means `*.wild.dns.test` matches `child.wild.dns.test` and `leaf.deep.wild.dns.test`, but not `wild.dns.test` itself, the DNS root or `otherwild.dns.test`. A longer matching suffix such as `*.deep.wild.dns.test` wins over a broader matching suffix, exact entries win over both, and addresses from different matching tables are never combined. The existing optional IPv4/IPv6 address-family filtering still applies to the selected table.

The runtime maps each canonical leading-`*.` key to that resolver wildcard table and keeps exact keys as exact entries. Positive wildcard matches supply local addresses without an upstream query; if policy leaves no usable address, the request fails closed as an existing resolution failure and is not retried through the primary nameserver, the system resolver or `DIRECT`. Unsupported wildcard shapes are rejected atomically before publication, while malformed hostnames remain invalid configuration. Resolver state, matched answers and any cache remain owned by the published generation across reload, restart and applied import. The FFI changes only the additive descriptive restriction text to say that `dns.hosts` admits exact names or leading `*.` suffix wildcards only; the `nameserver-policy` restrictions and all existing capability fields remain intact.

## Alternatives and trade-offs

- Make exact entries automatically cover descendants: rejected because it changes the meaning of existing exact names and their address policy. The separate leading-`*.` spelling makes scope explicit.
- Include the suffix's own name in a wildcard match: rejected for hosts so that an operator can keep an apex mapping distinct from a descendant alias. A caller who wants both writes the exact entry alongside the wildcard, or continues enumerating entries. This deliberately differs from the inclusive `+.` syntax of `nameserver-policy`.
- Merge addresses from every matching suffix, or select by declaration order: rejected because overlapping tables would make order significant and could silently combine unrelated policy facts. Exact, then most-label suffix selection is deterministic and bounded; there is only one such suffix for a given canonical name.
- Reuse the nameserver-policy prefix grammar or add trailing-star, arbitrary glob, regular-expression or rule-set hosts matching: rejected for this increment. Those forms have different matching semantics or require external data, and the supplied resolver needs no new transport, protocol or dependency for this narrow mapping.
- Fetch wildcard addresses from upstream DNS or change address-family filtering: out of scope. Wildcard hosts are static, already-bounded configuration facts; failures after filtering are not converted into lookup fallback.

## Consequences, migration and rollback

Existing exact hosts and all configurations without a leading-`*.` hosts key retain their behavior. A previously rejected, well-formed leading-`*.` hosts entry now provides strict-subdomain aliases using the documented priority; no schema version or persisted-data migration is required. Malformed, unsupported or over-limit input still rejects the whole candidate publication atomically, so a partially active wildcard table cannot be published.

An older runtime that predates this admission may reject such entries; configuration intended to remain portable across that boundary must enumerate exact hosts names or omit the wildcard. There is no automatic rewrite to exact entries. Rollback removes the wildcard entries or restores a runtime that rejects them. This decision adds no dynamic host updates, DNS auto-discovery, unbounded label or address matching, persistence, leak-proof guarantee or production support claim.

## Verification and review

`crates/yone-dns/tests/resolver_mock.rs` now contains seven tests; the added paused-clock mock test verifies strict-subdomain matching, exact priority, longest-suffix selection, label-boundary misses, IPv6-filtered selection and rejection of an invalid suffix. Runtime unit tests in `crates/yone-runtime/src/full/dns.rs` verify that canonicalized mixed-case/trailing-dot keys reach `wildcard_hosts` rather than `hosts`, and that the configured suffix itself is not an exact match. The synthetic loopback end-to-end case in `crates/yone-runtime/tests/runtime_dns.rs`, which now has seventeen tests, checks an apex exact entry, an IPv6-only wildcard filtered under `ipv6: false` with a closed 502 failure and no retry or system fallback, a longer suffix overriding a broader one, and an adjacent-character miss handled by the primary authority. It also checks the exact DNS query sequence and loopback session/echo conservation. FFI capability unit and host integration expectations were updated and run directly.

All positive evidence is from local synthetic peers on `127.0.0.1`, not public resolution, a real recursive service or an independent production implementation. Coverage, mutation and dependency-audit reports were not rerun for this increment; existing dated reports remain baselines for their recorded revisions. Review is required before broadening accepted host pattern syntax, changing priority or address-family consequences, or making any production-readiness or leak-prevention claim.
