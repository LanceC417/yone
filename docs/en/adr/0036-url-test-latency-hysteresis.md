English | [简体中文](../../zh-CN/adr/0036-url-test-latency-hysteresis.md)

# ADR-0036: Bounded latency hysteresis for `url-test`

- Status: Accepted (limited)
- Date: 2026-12-24
- Amends: only the nonzero-tolerance restriction for flat `url-test` groups in [ADR-0034](0034-flat-automatic-health-groups.md). `fallback` and `load-balance` still require `tolerance: 0`.
- Affected contracts: explicit `full-v2` flat automatic-group planning and per-generation runtime health publication. No new YAML key, protocol, dependency, public C ABI, CLI command or FFI/control setting is added.

## Context and constraints

The explicit `full-v2` automatic-group schema already parses a millisecond `tolerance` in `0..=255`. ADR-0034 deliberately accepts the flat group shapes while rejecting any nonzero tolerance, initially allowing `url-test` to choose only the lowest measured latency. That initial subset was conservative rather than a reason to ignore a user's declared hysteresis value.

Inside a shared upstream, small latency differences between two healthy members can move sessions back and forth for no routing benefit. Measuring more than once or smoothing latency across generations would introduce unstated policy and persistence. Selection must not keep a dead or unmeasured member, let stale probes change the current generation, bypass dial-failure fail-closed behavior or make unsupported group shapes appear valid.

## Decision

For a flat `url-test` group with direct supported named members, the runtime accepts its parsed `tolerance` in `0..=255` milliseconds. With `tolerance: 0`, every complete round chooses the lowest measured latency among alive members; equal latencies keep declaration order. No incumbent hysteresis applies.

With nonzero tolerance, each complete round feeds its fresh alive observations and the generation's previously committed preference to one selection. It first determines the fastest alive member using measured latency with declaration-order ties. A prior preference that is still alive, measured, declared directly in this group and at least as fast as the challenger less the tolerance is retained. Equivalently, a distinct challenger replaces it only when its improvement is strictly greater than `tolerance` (the inclusive boundary retains the incumbent). Arithmetic uses wide unsigned integers so the addition cannot overflow.

A dead, missing or unmeasured prior preference is never retained. If any measured member is alive, the selection falls back to the fastest such member; if none is alive the group has no selectable member and routes fail closed with `NO_AVAILABLE_PROXY`, without DIRECT fallback. Selection is not retried on a later dial failure within that session, and this decision adds no retry or backoff.

The runtime's committed preferred member is owned by that runtime generation. Successful reload, restart or import replacement starts with fresh unobserved health rather than importing a preference; cancellation and generation ownership prevent old probe results from committing. `FullEngine::health()` stays a read-only observation surface and manual group selection is unchanged.

Core planning remains independent of probing and time. `GroupInput::url_test_preferences` maps group names to members; `GroupInput::with_url_test_preference` is its builder. Validation accepts an entry only for a declared `url-test` group with nonzero tolerance and a directly declared member, otherwise returning `INVALID_GROUP_INPUT`. The planner honors a preferred member only while it is alive with a measured latency in the supplied routing state; missing, dead, unmeasured or ineligible preferences are ignored and normal deterministic selection applies. Runtime routing and `FullEngine::explain` obtain the same runtime-provided preference.

## Alternatives and trade-offs

Ignoring nonzero tolerance and always taking the minimum was rejected because silently discarding a declared policy hides behavior from operators. Keeping an incumbent until a fixed number of rounds, a fixed time or a separate absolute switch threshold would require additional policy and state without an observed requirement. Persisting preferences across reloads or smoothing observations across generations was rejected because probes and health are generation-owned and stale results must not influence the replacement.

Extending tolerance to `fallback` or `load-balance` was rejected for this bounded increment because those groups use different primary policies (first alive and per-session rotation). They continue to reject nonzero tolerance atomically with `GROUP_HEALTH_TOLERANCE_UNSUPPORTED`; lazy probing, nested or relay members and other unsupported health/runtime shapes remain rejected. No latency prediction, SLA, promotion of unhealthy probes or automatic fallback to another member on dial failure is introduced.

## Consequences, migration and rollback

Existing `tolerance: 0` configurations retain lowest-latency behavior. A `url-test` configuration with nonzero tolerance that previously failed preparation can now execute this documented bounded subset; no schema migration is needed. A config naming an unsupported shape or putting nonzero tolerance on another automatic group is still rejected as a whole rather than partially accepted.

Rollback to an earlier runtime restores the prior atomic rejection of nonzero `url-test` tolerance; configurations that need to remain portable across that boundary should set `tolerance: 0`. There is no new on-disk format or persisted selection to migrate. The retained preference is one member name per healthy generation and disappears with that generation. This bounded policy is not evidence of production readiness, public-network interoperability, attacker resistance or an SLA.

## Verification and review

Core tests exercise validated preference input, planner retention and ineligible-preference rejection. Runtime unit tests cover zero tolerance, tie order, the inclusive margin boundary, wide-integer arithmetic beyond `u32::MAX`, and dead or unmeasured incumbents. The synthetic loopback suite covers timed HTTP health responses from local synthetic peers retaining a live incumbent within tolerance and switching to a faster challenger beyond it, alongside existing automatic-group generation-isolation, reload and restart scenarios. These are local synthetic-peer tests, not public WebPKI or real-remote interoperability evidence.

The implementation adds no probe, timer or transport path; it reuses the bounded automatic-group probes. The bilingual contracts, roadmap, changelog and test counts are updated together. Coverage, mutation and dependency audits are not rerun by this decision, so their existing dated baselines are unchanged.
