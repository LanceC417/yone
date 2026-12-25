English | [简体中文](../../zh-CN/adr/0037-explicit-plus-dot-dns-suffix-policies.md)

# ADR-0037: Explicit `+.` suffix policies in bounded runtime DNS

- Status: Accepted (limited)
- Date: 2026-12-24
- Amends: only the `nameserver-policy` pattern language admitted by [ADR-0032](0032-runtime-dns-integration.md). Exact `hosts`, numeric nameserver endpoints, trust and publication rules are unchanged.
- Affected contracts: explicit `full-v2` `dns.nameserver-policy` parsing and per-generation runtime DNS publication. No new YAML field, protocol, dependency, public C ABI, CLI command or FFI/control setting is added.
- Limited update (2026-12-24): [ADR-0038](0038-trailing-star-dns-literal-prefix-policies.md) additionally admits validated plain ASCII keys ending in one `*` as literal prefixes. Exact keys, `+.` suffix matching and the exact-then-longest-suffix-then-longest-prefix ordering remain; every other limit here remains unchanged.
- Further limited update (2026-12-24): [ADR-0043](0043-bounded-strict-wildcard-dns-hosts.md) separately admits explicit leading-`*.` wildcard entries only in `dns.hosts`, with strict-subdomain scope. The `nameserver-policy` forms and limits recorded here are unchanged.

## Context and constraints

ADR-0032 allowed only exact ASCII nameserver-policy keys. That makes a policy for many subdomains repetitive, while broadening an exact key to cover its child domains would silently change its meaning. The resolver already distinguishes exact and label-boundary suffix policies and orders exact matches before a longest matching suffix. Other familiar proxy-configuration forms, including `*.` prefixes, trailing wildcards, bare leading dots and rule-set references, use different grammars or require data that this runtime does not obtain.

Policy keys belong to a published configuration. A malformed or unsupported key must not be ignored, approximated or allowed to fall back to system resolution. No external dataset, bootstrap query or public-network behavior is needed to decide how a bounded literal hostname suffix matches a destination.

## Decision

For an explicit `full-v2` runtime with `dns.enable: true`, `dns.nameserver-policy` accepts two forms of plain ASCII key. An ordinary hostname is an exact policy. A key prefixed by `+.` is a suffix policy: the remainder is a hostname naming a domain and its descendants. The suffix syntax is a leading plus sign followed by a dot, as in `+.dns.test`; users do not write the resolver's internal wildcard form.

The hostname part is checked case-insensitively with an optional single trailing dot. Its labels are nonempty, contain only ASCII letters, digits, hyphen or underscore, and do not start or end with a hyphen. The core model preserves the YAML key text; the runtime validates and maps an admitted suffix key to the resolver's `*.` suffix pattern. That resolver pattern is an internal mapping, not an additional accepted YAML spelling. Unsupported forms and malformed hostnames reject the whole configuration atomically with `UNSUPPORTED_DNS_FEATURE` before publication.

Suffixes use canonical DNS label boundaries: `+.dns.test` matches `dns.test` and `www.dns.test`, but not `notdns.test`. An exact key matches only that name and does not include its subdomains. For a queried name, the resolver chooses the exact policy if present, otherwise the longest matching suffix policy; if none applies, it keeps the ordinary primary nameserver selection. Case and an optional trailing dot do not create a separate policy.

All other runtime DNS limits remain as in ADR-0032. The policy points to the same explicitly supported numeric UDP/TCP/DoT or IP-literal DoH nameservers, `dns.hosts` accepts only exact non-wildcard entries, and queries still happen only when a rule needs `resolved_ips` or for a final `DIRECT` domain. Resolution errors still fail closed without system-DNS or `DIRECT` fallback. Policies, resolver and cache retain per-generation ownership across reload, restart and applied import.

## Alternatives and trade-offs

- Make an exact key cover its subdomains automatically: rejected because it changes existing exact-policy behavior and obscures the boundary between one name and a suffix.
- Accept a general wildcard, prefix, regular-expression or rule-set language: rejected for this bounded increment because those forms need different validation, matching rules or external data and would overstate compatibility. At the time of this decision, bare `.dns.test`, `*.dns.test`, `www.*` and `rule-set:` were unsupported; [ADR-0038](0038-trailing-star-dns-literal-prefix-policies.md) later admits only the bounded trailing-`*` literal-prefix form, while the other listed forms remain unsupported.
- Require users to enumerate each subdomain: rejected because the resolver can already express a bounded label-boundary suffix with one deterministic policy, without changing probes, transports or trust.

## Consequences, migration and rollback

Existing exact policies and all configurations without such a suffix key keep their behavior. A configuration using a well-formed `+.` suffix key that was previously rejected can now execute this documented subset; no schema version or migration is required. Operators still need one explicit suffix entry per policy domain, and `dns.hosts`, nameserver endpoints and unsupported DNS fields are not broadened.

Rollback to a runtime predating this decision atomically rejects those suffix keys; configurations intended to remain portable across that boundary must use exact keys. There is no persisted policy data to migrate. The policy is configuration, not a DNS-leak-prevention or public-network interoperability guarantee, and this decision establishes no production readiness or SLA.

## Verification and review

Runtime unit tests check exact and `+.` mapping, including retained case and a trailing dot, and rejection of malformed suffixes and other policy forms. A local synthetic end-to-end test in `crates/yone-runtime/tests/runtime_dns.rs` exercises apex and subdomain routing, the label boundary, exact and longest-suffix precedence, an exact key not matching its subdomains, and an NXDOMAIN failure without `DIRECT` fallback. These are local synthetic UDP/TCP DNS peers, not real DoT/DoH, public-network or independent-production interoperability evidence. Coverage, mutation and dependency audits were not rerun for this increment; existing dated reports remain baselines for their recorded revisions.
