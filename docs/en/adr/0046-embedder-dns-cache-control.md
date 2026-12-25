English | [简体中文](../../zh-CN/adr/0046-embedder-dns-cache-control.md)

# ADR-0046: Embedder-only cache observation and explicit clearing for bounded runtime DNS

- Status: Accepted (limited)
- Date: 2026-12-24
- Affected contracts: additive `yone-runtime` `FullDnsCacheSnapshot`, `FullEngine::dns_cache_stats`, `FullEngine::clear_dns_cache` and `RuntimeEngine` forwarding; runtime unit and loopback tests. No configuration key, dependency, cache implementation, wire behavior, C ABI symbol, FFI method, CLI command or control endpoint is added.
- Limited update (2026-12-24): [ADR-0048](0048-wired-dns-cache-observation-and-control.md) later exposes these same operations through additive FFI methods and authenticated local-control routes. The Rust-only statement below describes this ADR's original increment; all existing cache semantics and non-goals remain.
- Limited update (2026-12-25): [ADR-0056](0056-selective-dns-cache-invalidation-by-host.md) adds an additive Rust-embedder-only exact-host invalidation method on the same resolver cache. The aggregate counters and whole-resolver clear remain; FFI and local-control exposure is unchanged by that increment.
- Limited update (2026-12-25): [ADR-0058](0058-bounded-dns-cache-subtree-invalidation.md) adds a distinct Rust-only subtree invalidation on the same `yone-dns` cache. Its one `invalidations` event and shared epoch include that new operation; aggregate observation, whole-resolver clear and the existing FFI/control adapters keep their contracts.
- Limited update (2026-12-25): [ADR-0059](0059-subtree-invalidation-adapters.md) exposes the ADR-0058 subtree operation through additive FFI and authenticated local-control adapters. Aggregate observation, whole-resolver clearing and their counters keep their contracts; the new adapters do not add cache semantics.

- Limited update (2026-12-25): [ADR-0060](0060-typed-dns-cache-invalidation-adapters.md) adds a Rust typed-host operation and separate additive FFI/control routes for exact A or AAAA entries only. Its accepted calls increment aggregate `invalidations` once and share the cache epoch; the observation fields and whole-resolver clear keep their contracts.

Limited update (2026-12-25): [ADR-0061](0061-explicit-expired-dns-cache-purge.md) adds explicit expired-entry reclamation through Rust, FFI and the authenticated control surface. It counts reclaimed due entries in expired without incrementing invalidations, advancing the epoch or classifying late fills as stale; aggregate observation and whole clearing keep their contracts.

## Context and constraints

ADR-0042 gave the unreleased explicit `full-v2` runtime DNS path bounded, per-generation cache tuning. Operators using the Rust engine can tune capacity and TTLs, but the published resolver exposes neither its aggregate cache counters nor a way to explicitly discard cached answers without replacing the routing generation. The existing `yone-dns` resolver already owns that cache, maintains statistics and an epoch for rejecting expired-generation fills, and offers `cache_stats` and `clear_cache`. A second cache or a new invalidating DNS query path would add inconsistency and attack surface.

This increment exposes only a small embedder-only view and explicit invalidation of that existing instance. It is not production monitoring, a remote control plane, cache introspection, per-record management or a leak-prevention claim. Counters describe a resolver instance, not identities across the process lifetime.

## Decision

`FullEngine::dns_cache_stats(&self) -> Option<FullDnsCacheSnapshot>` reads the resolver published at the observation point. It returns `None` when no resolver is published: before start, while stopped, when runtime DNS is disabled, and after reload disables it. A configured disabled cache (`cache: false`) still has a published resolver and reports zero activity with its configured `max_entries`. The additive `FullDnsCacheSnapshot` derives `Debug`, `Clone`, `Copy`, `PartialEq`, `Eq` and `Serialize`; it contains only `generation: u64`, `entries: usize`, `max_entries: usize`, and the `u64` counters `hits`, `misses`, `negative_hits`, `insertions`, `evictions`, `expired`, `invalidations` and `stale_fills_dropped`. Cached names, addresses, records, TTLs and policy rules are never included.

The counters are the existing resolver cache statistics, cumulative since that resolver instance was built. Successful reload, restart or applied import that rebuilds the resolver starts fresh counters; a rejected reload leaves the prior resolver and its counters published. The routing `generation` identifies that snapshot, but a later run after stop can reuse a generation number with a fresh resolver and reset counters. Consumers must not treat `(generation, counters)` as a process-global monotonic log. `misses` counts enabled-cache lookups without a live entry, including expired ones; `hits` includes negative hits. `invalidations` counts cache invalidation events (including clears of an already empty cache) and `stale_fills_dropped` reports completions refused on insertion because their observed invalidation epoch is stale. The only runtime invalidation path exposed in this increment is the full clear; underlying name/type invalidation helpers are not exposed by these methods.

Observation delegates to the existing cache statistics operation and sends no DNS traffic, clears no live entry, does not reset counters or advance the routing generation. Like the underlying library observation it may opportunistically remove expired entries and account for them in `expired`. The resolver handle is cloned while holding the runtime lock and observed after releasing it, so the snapshot is coherent for that selected instance; a concurrent reload or stop may replace the published resolver before the call returns.

`FullEngine::clear_dns_cache(&self) -> bool` clones the resolver published at that point and invokes its existing clear operation after releasing the lock. It returns `true` when a published resolver existed and clearing was invoked, including a disabled cache or an already empty cache; otherwise it returns `false` without side effects. Clearing removes cached positive and negative answers, increments `invalidations`, and advances the existing internal cache epoch so completions begun before the clear cannot populate the cache. It does not wait for in-flight lookups, send DNS traffic, advance the routing generation, change configuration, TLS trust, selections or health observations, reset client statistics, or rewrite answers already returned to a session. It is not per-host invalidation, a TTL override, capacity tuning, warming, persistence or a control-plane operation.

`RuntimeEngine::dns_cache_stats` and `RuntimeEngine::clear_dns_cache` forward to explicit full-v2 handles and return `None` and `false` for legacy handles. YAML, CLI, token-authenticated local control, FFI and C ABI surfaces remain unchanged and do not gain cache telemetry, flush or tuning operations. No new dependency is introduced.

## Alternatives and trade-offs

- Expose a remote or FFI cache endpoint: rejected for this increment. Explicit clearing changes live behavior and needs its own authentication, bounded request, compatibility and threat analysis; embedding already has an owned handle.
- Reset the whole engine, reload configuration or increment the routing generation to clear cached answers: rejected. Those operations also replace unrelated selections, health and routing snapshots; cache clearing is deliberately narrower.
- Add per-name eviction, entry enumeration, TTL mutation, adaptive sizing, prefetch, stale serving or warm-up: out of scope. The surface stays aggregate, bounded and read-or-clear only.
- Keep all cache state private: remains a valid conservative choice for servers, but limits embedders that need bounded operational feedback. This optional additive observation uses existing statistics rather than new collection machinery.

## Consequences, migration and rollback

Existing configurations, routing, protocol behavior and non-DNS APIs are unchanged. Rust callers can opt in to reading counters or clearing the current resolver without publishing a new configuration. Clearing a live resolver is an observable side effect, so callers should serialize it with their own desired cache lifecycle; the engine promises no cross-generation reset, cleanup of in-flight network work, durable audit trail or metric naming/SDK compatibility beyond the typed Rust fields.

Removing these additive methods would require their Rust callers to stop using them, but creates no configuration or wire migration. No YAML down-conversion, FFI compatibility shim or persistent state is involved. This remains unreleased, loopback-evidenced early-stage work and does not exit Q0 or establish production readiness.

## Verification and review

Unit coverage in `crates/yone-runtime/src/full/dns_control.rs` maps and serializes every aggregate field, and `crates/yone-runtime/src/host.rs` checks legacy and pre-start full-v2 forwarding return `None`/`false`. The synthetic loopback case `cache_control_reports_counters_and_clears_only_the_published_resolver` in `crates/yone-runtime/tests/runtime_dns.rs` exercises positive and negative hits, explicit clear and refill, eviction, observation-triggered expiry, reload to a fresh generation, stop, restart, cache-disabled and DNS-disabled behavior. The existing `yone-dns` tests cover the underlying epoch and statistics machinery. This increment does not establish concurrent wall-clock race freedom or production operational guarantees, and does not rerun or rewrite the historical coverage, mutation or dependency-audit reports.
