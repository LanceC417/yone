English | [简体中文](../../zh-CN/adr/0047-bounded-dns-fallback-trigger-policy.md)

# ADR-0047: Bounded DNS fallback trigger policy

- Status: Accepted (limited)
- Date: 2026-12-24
- Amends: only the default-filter restriction for explicit runtime DNS fallback recorded in [ADR-0044](0044-bounded-explicit-dns-fallback.md). Fallback endpoint admission, primary nameservers, resolver policy classes, `hosts`, policy precedence, caching, IPv6 filtering, trust, generation ownership and the rejection of every explicit non-null `fallback-filter` remain unchanged.
- Affected contracts: the new optional `dns.fallback-on` key for explicit `full-v2` runtime DNS; additive core `DnsFallbackPolicy`, `DnsConfig::fallback_on` and `DnsConfig::fallback_on_explicit`; descriptive FFI `full_v2.dns.fallback_policy` and updated `full_v2.dns.restrictions` wording. No dependency, protocol, C ABI symbol or struct field, CLI option, FFI/control operation or resolver implementation is added.

## Context and constraints

ADR-0044 admitted explicit numeric-IP fallback nameservers only with the supplied resolver's fixed default policy. That policy can try fallback endpoints after primary transport failures and permitted error response codes, but never after `NXDOMAIN` or empty `NODATA`. The supplied resolver already represents these four classes independently, so a bounded declaration over those existing fields does not require a new resolver or GeoIP/CIDR data.

The legacy `fallback-filter` model also contains geography- and network-dependent selection. Silently mapping that model, or treating an explicitly written filter as an inert placeholder, would misstate what the runtime executes. This increment therefore exposes only explicit selection among existing answer-failure classes for explicitly configured fallback endpoints.

## Decision

For an explicit `full-v2` configuration with `dns.enable: true`, the optional `dns.fallback-on` value is either omitted or `null`, or a non-empty list of at most four distinct trigger names. The exact admitted names are `transport-error`, `server-failure`, `nxdomain` and `empty`. Omitting it or using `null` retains the historical policy: `transport-error` and `server-failure` are enabled, `nxdomain` and `empty` are disabled, and `DnsConfig::fallback_on_explicit` is false. A malformed, empty, duplicated, too-long or unknown list fails configuration parsing atomically; diagnostics do not echo arbitrary input. An explicit valid list sets `fallback_on_explicit` true and replaces the defaults completely, independent of order. Listing only `nxdomain` therefore disables the default server-failure trigger rather than adding to it.

`dns.fallback-on` requires at least one explicit numeric-IP `dns.fallback` nameserver. Without one it is invalid configuration (`INVALID_DNS_CONFIG`), not a silently ignored selector. The trigger policy does not change fallback endpoint URI admission or require `fallback-on` when fallback nameservers are absent. The existing `yone-dns` `FallbackFilter` fields are mapped as follows: `transport-error` covers primary timeouts, transport failures, malformed replies and protocol errors; `server-failure` covers DNS error response codes such as `SERVFAIL` or `REFUSED`, not `NXDOMAIN`; `nxdomain` covers primary authoritative `NXDOMAIN`; and `empty` covers primary `NOERROR` responses with no matching records (`NODATA`). Core only records the selected boolean policy and never synthesizes a DNS answer.

The existing resolver uses only the selected classes for attempts against the explicit fallback list. A primary response whose class is not selected does not consult fallback. If selected fallback attempts fail or return a negative answer, the query fails closed; there is no system-resolver, implicit endpoint or `DIRECT` fallback, and no production retry/backoff claim. Resolver, configured trigger policy and cache remain owned by the published generation and rebuilt on successful reload, restart or applied import; rejected publication retains the old snapshot. A non-null `dns.fallback-filter` remains atomically unsupported even when it restates defaults or is empty. `fallback-on` is not an alias for that legacy filter and does not enable GeoIP, CIDR, response editing or fake-IP selection.

The additive FFI capability object `full_v2.dns.fallback_policy` describes `config_key: "dns.fallback-on"`, `default_triggers: ["transport-error", "server-failure"]`, `explicit_triggers: ["transport-error", "server-failure", "nxdomain", "empty"]`, `requires_explicit_fallback: true` and `replaces_defaults: true`. The descriptive restrictions entry is updated to match. This is metadata, not a new FFI action, ABI layout change or operator control surface beyond the explicit configuration file.

## Alternatives and trade-offs

- Execute the legacy GeoIP/CIDR `fallback-filter`: rejected because it requires data and semantics outside this bounded slice, and accepting its syntax without execution would be misleading.
- Union explicit triggers with the defaults: rejected because an operator listing only negative-answer classes would still unexpectedly fall back on server failures. A non-empty explicit list replaces the default set.
- Accept `fallback-on` without configured fallback endpoints: rejected because the selector would have no possible effect. Failing validation makes that mistake visible.
- Make negative-answer fallback unconditional or add automatic retries: rejected. Trigger classes are explicit, and failure or exhaustion remains fail closed rather than becoming broader availability policy.

## Consequences, migration and rollback

Existing configurations omitting `fallback-on` or setting it to `null` retain the default filter behavior. Operators can explicitly opt into fallback on negative answers or opt out of default server-failure fallback, per published generation. Configurations using `fallback-on` require at least one admitted `fallback` endpoint; older runtimes that do not know the key may reject them, so portable configurations can omit it. Rollback removes `dns.fallback-on` or restores the prior runtime. Explicit non-null `fallback-filter` remains rejected until removed or set to `null`; no rewrite is automatic. This is an unreleased bounded addition, not a release, production-readiness or security guarantee.

## Verification and review

`crates/yone-core/tests/full_v2_dns.rs` directly passed ten tests in this increment, including `fallback_on_explicit_lists_replace_defaults_and_are_order_independent` plus malformed-policy rejection checks. `crates/yone-runtime/tests/runtime_dns.rs` directly passed twenty tests with local synthetic `127.0.0.1` DNS and echo peers: the new `explicit_fallback_on_replaces_defaults_in_the_runtime_resolver` uses separately mapped UDP primary and TCP fallback peers, checks that an explicit `[nxdomain, empty]` policy fails over those classes while `SERVFAIL` fails closed without consulting fallback, then checks a fresh generation selecting `[server-failure]` fails over `SERVFAIL` while `NXDOMAIN` and `NODATA` fail closed. Query logs, transport/server identity, counters and echo bytes are checked; the older default-policy test remains. Targeted FFI capability and host tests passed with the updated additive metadata. These are local synthetic checks, not public DNS, a production recursive service or independent interoperability evidence. Coverage, mutation and dependency-audit baselines were not rerun; workspace-wide verification is recorded separately from these targeted results.
