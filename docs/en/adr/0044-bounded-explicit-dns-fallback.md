English | [简体中文](../../zh-CN/adr/0044-bounded-explicit-dns-fallback.md)

# ADR-0044: Bounded explicit DNS fallback with the default filter only

- Status: Accepted (limited)
- Date: 2026-12-24
- Amends: the runtime `dns.fallback` and `dns.fallback-filter` rejection scope recorded in [ADR-0032](0032-runtime-dns-integration.md). Nameserver forms, `hosts`, policy precedence, caching, IPv6 filtering, trust, generation ownership and every other unsupported-field rejection remain unchanged.
- Affected contracts: opt-in explicit `full-v2` runtime DNS with `dns.enable: true`; the core `DnsConfig::fallback_filter_explicit` marker; the descriptive FFI `full_v2.dns.restrictions` entry. No new YAML key, third-party dependency, protocol, C ABI symbol or field, CLI option or FFI/control setting is added.
- Limited update (2026-12-24): [ADR-0047](0047-bounded-dns-fallback-trigger-policy.md) adds explicit `dns.fallback-on` selection for existing trigger classes on these explicit endpoints. ADR-0044's default policy remains the omitted/null behavior; the explicit non-null `fallback-filter` rejection is unchanged.

## Context and constraints

The bounded DNS model already carries `dns.fallback` and `dns.fallback-filter`, and the supplied resolver has an explicit fallback list with a default filter. Runtime admission previously rejected the fallback list together with the filter, so an operator could not declare an alternate numeric-IP nameserver for primary failures even when the configuration relied only on the resolver's existing default policy.

The legacy filter model includes GeoIP and CIDR-dependent selection. Treating an explicitly written filter as inert would accept a declaration whose intended routing is not executed. This increment therefore admits only the fallback endpoint list under the default policy. It adds no fetching of filter data, negative-answer fallback, ambient system DNS, production resolver claim or new network evidence type.

## Decision

For an explicit `full-v2` engine with `dns.enable: true`, `dns.fallback` may supply additional nameserver URIs using the same admitted numeric-IP endpoint forms as the primary list. Each parsed fallback endpoint is mapped through the same URI admission and supplied to the existing `yone-dns` resolver builder for the published generation. No new transport or third-party crate is introduced by this wiring.

Fallback uses only the existing default `FallbackFilter`: primary transport/protocol failures and permitted server-failure error RCODEs such as `SERVFAIL` can try the explicit fallback list. `NXDOMAIN` and empty successful `NODATA` responses are negative answers under the default policy and are not retried against the fallback list. These are the recorded positive and negative cases, not a claim about every DNS error combination. If fallback endpoints fail or are exhausted, resolution fails closed; there is no system-resolver, unconfigured-endpoint or `DIRECT` fallback and no production retry/backoff matrix claim.

The core parser records whether `dns.fallback-filter` was explicitly present as a non-null YAML value. Omitted or `null` keeps the marker false. With DNS enabled, an explicitly present non-null mapping is rejected atomically at start or reload, even when it repeats only defaults or is empty. A non-null filter is therefore never silently ignored as an inert placeholder. When the enabled DNS path is built, this rejection applies whether or not `fallback` is populated; a disabled DNS section builds no resolver and applies no filter. The older `UNSUPPORTED_DNS_FEATURE` classification is retained for these unsupported filter sections; malformed supported syntax retains existing invalid-configuration classification.

Resolver, fallback endpoints and cache remain owned by the published generation, rebuilt on successful reload, restart or applied import and retained with the old snapshot on rejected publication. The additive FFI change only updates the descriptive `full_v2.dns.restrictions` wording. No credential, filter database, provider or telemetry is added.

## Alternatives and trade-offs

- Execute the legacy GeoIP/CIDR filter: rejected because it requires data, semantics and validation outside this bounded slice. Accepting only the filter syntax would give a false impression that its classification is active.
- Ignore every explicit filter, including default-only declarations: rejected because a non-null configuration section would silently have no effect. Requiring omitted or `null` makes the default-only boundary explicit.
- Make negative answers try fallback: rejected because the existing default policy deliberately keeps authoritative negative answers distinct from transport/server failures. Changing that policy requires a separate decision and tests.
- Admit arbitrary plaintext fallback nameservers or a bootstrap chain: rejected; endpoints retain numeric-IP admission and system DNS remains unavailable.

## Consequences, migration and rollback

Configurations that omitted `fallback` and `fallback-filter` retain behavior. A previously rejected fallback URI list using admitted numeric-IP forms can now provide bounded failover on default-eligible failures. Configurations with an explicit non-null `fallback-filter`, including older examples that merely wrote the default values, remain rejected until the section is removed or set to `null`; no automatic rewrite occurs.

An older runtime that rejects `fallback` may not accept a configuration using this addition; portable configurations can omit the list. Rollback removes `dns.fallback` or restores a runtime that rejects it. This is an unreleased bounded addition, not a new release, production readiness, broader DNS compatibility or security guarantee.

## Verification and review

`crates/yone-core/tests/full_v2_dns.rs` directly passes nine tests, including explicit-versus-omitted marker checks and the explicit-null case. `crates/yone-runtime/tests/runtime_dns.rs` directly passed eighteen tests at the time of this increment (the suite later grew with ADR-0046 and ADR-0047): the rejection matrix covers explicit default-only and empty mappings, the injected-transport fixture omits an explicit default filter, and a synthetic loopback test checks primary timeout and `SERVFAIL` failover to a separately mapped fallback endpoint, no fallback on `NXDOMAIN` or empty `NODATA`, and fail-closed fallback failure without `DIRECT`; it also checks DNS query order, counter conservation and echoed bytes. These are local synthetic `127.0.0.1` peers, not public DNS, a production recursive service or an independent implementation. Coverage, mutation and dependency-audit baselines were not rerun for this increment, and workspace-wide verification is recorded separately from these targeted results.
