English | [简体中文](../../zh-CN/adr/0034-flat-automatic-health-groups.md)

# ADR-0034: Bounded flat automatic groups with runtime health observation

- Status: Accepted (limited) — flat direct-member `url-test`, `fallback` and `load-balance` health selection for explicit full-v2.
- Date: 2026-12-24
- Affected contracts: core full-v2 automatic group validation; runtime health probing, selection and per-generation observation ownership; additive `FullEngine::health` snapshot and conditional capability description. Legacy manual selection and `core.info` remain unchanged.

Limited update (2026-12-24): [ADR-0036](0036-url-test-latency-hysteresis.md) now accepts nonzero parsed tolerance for flat `url-test` only, retaining a live measured incumbent within the margin. `fallback` and `load-balance` still reject nonzero tolerance. The original decision text below remains the historical initial subset.

Further limited update (2026-12-24): [ADR-0039](0039-expected-status-health-policy.md) amends the original default-only probe admission rule. The runtime still fully parses the bounded HTTP response head, then admits the member only when the configured bounded `expected-status` policy matches the final status. Omitted or null keeps 200..=299; malformed policies fail closed. Probe ownership, trust, redirect non-following and all other limits remain.

Further limited update (2026-12-24): [ADR-0050](0050-bounded-health-failure-threshold.md) adds optional bounded `max-failed-times` for these automatic groups. A raw failed round below the configured threshold retains only a previously effectively alive member and its last successful latency; raw outcomes remain in the snapshot and selection uses the post-threshold effective state. The default remains one failed round, and all other limits remain.

Further limited update (2026-12-25): [ADR-0051](0051-bounded-health-probe-method.md) adds only the optional exact `GET`/`HEAD` choice for the existing probe request line. Omitted or null keeps `GET`; status admission, trust, timeouts, thresholds and the rest of the health contract remain unchanged.

Further limited update (2026-12-25): [ADR-0066](0066-bounded-lazy-health-probing-on-demand-only.md) makes the existing `lazy` Boolean effective in the runtime. `lazy: false` keeps these eager startup-plus-interval probes; omitted, `null`, or `true` selects explicit on-demand-only rounds through the existing actions and schedules no automatic probes or timers. All other automatic-group limits and the historical decision text below remain.

## Context and constraints

Pure full-v2 group models could describe automatic groups, while the runtime previously executed only manual `select`. Concurrent operator expectations for failover, latency choice or rotation must not be met with undocumented DIRECT fallback or by ignoring unsupported options. Groups can reference each other, so general nested scheduling would introduce cycles, per-hop policy and health amplification.

## Decision

Accept only flat automatic groups whose members are directly declared executable named nodes and whose configuration passes the documented validation, including required health-check URL, interval, timeout and `tolerance: 0`, `lazy: false`, with no nested group/member or unsupported feature. `url-test` chooses the lowest measured latency among alive members with declaration order as tie-breaker; `fallback` chooses the first alive member; `load-balance` rotates per-session attempts over alive members. Selection is pinned to the published generation. No alive candidate fails closed with `NO_AVAILABLE_PROXY`, without DIRECT fallback or undisclosed retry.

The runtime, not the pure core, performs bounded probe traffic through the same strict named-upstream/trust path. Only a documented successful 2xx probe outcome makes a member alive; latency measures the whole probe. Probe traffic uses a no-op meter so it is not counted as client request traffic. Health observations belong to their generation: a complete new round atomically affects subsequent routing as documented; old-generation late results cannot commit, successful reload/restart/applied import prepare fresh state and cancel obsolete ownership, failed publication retains the prior valid state, and stop cancels probes. `FullEngine::health` exposes only a read-only redacted snapshot of the published generation. FFI/CLI capabilities describe DNS and automatic-group execution conditionally with their config gates and shape restrictions; they do not claim unconditional support.

## Alternatives and trade-offs

- Automatic DIRECT fallback when all nodes are unhealthy: avoids denied requests, but silently leaks traffic outside policy. Rejected.
- Ignore unsupported options such as nonzero tolerance or lazy probing and run a simplified algorithm: easy adoption, but the configured choice policy would differ. Explicit whole-configuration rejection is safer.
- Arbitrary group graphs and load balancing by observed client throughput: more capable, but needs nested ownership, feedback/security policy and a larger lifecycle design. Deferred until separately reviewed.

## Consequences, migration and rollback

Only explicitly opted-in configurations meeting the narrow shape gain automatic selection; all others remain rejected or manual. This is not a general proxy-group engine: no nested groups, relay/multi-hop, UDP health, adaptive retry/migration, persistent health history, SIGHUP watchers, public-Internet SLA or production-security claim. Health URLs/headers and probe behavior are not exposed as a new CLI/FFI control surface. Rollback rejects automatic groups or returns them to unsupported state, cancels probes and disables health snapshots, without reinterpreting manual selections or falling back to DIRECT.

## Verification and review

Core planning tests and `crates/yone-runtime/tests/full_auto_groups.rs` use local synthetic peers and a repository test CA where HTTPS is exercised; they are not public-WebPKI or independent peer interoperability evidence. Review if health policy, probe accounting, HTTP redirects/status semantics, trust handling, group graph shape or selection state evolves. Final integrated gates, not earlier isolated runs, must support the revision claimed.
