English | [简体中文](../../zh-CN/adr/0006-explicit-cancellation-terminal-accounting.md)

# ADR-0006: Explicit cancellation terminal accounting and observation

- Status: Accepted
- Date: 2026-12-22
- Affected baseline clauses or requirement IDs: ARC-INV-13; QF-05, QF-08, QF-10; `StatsSnapshot`, `RuntimeObservation`, status JSON

## Context and constraints

ARC-INV-13 requires every accepted session to end in exactly one terminal accounting category or remain active, and cancellation must not be disguised as a transport failure. Before this decision `accepted` was incremented when a stream was admitted, but stopping an engine aborted its handlers without incrementing any terminal counter. `accepted` could therefore exceed the sum of terminal categories plus `active`. The bounded observation stream also stayed silent for those sessions. ADR-0003 reserved silence for aborted tasks, leaving cancellation invisible rather than explicitly accounted.

The existing engine seam, lifecycle, bounded admission and observation queue are already accepted. The change must preserve all existing terminal counts, ABI version 1, method names and original tests while making cancellation additive and inspectable. No new dependency, unsafe code or test-only production branch is permitted.

## Decision

1. `StatsSnapshot` and serialized engine status add a `cancelled: u64` field. The existing fields retain their meanings. `accepted` still counts accepted streams; a snapshot now exposes the conservation identity `accepted = direct + rejected + unsupported + failed + cancelled + active` when quiescent. Counters remain relaxed atomic observations rather than transactional snapshots.
2. A private `SessionTerminal` guard is created after admission and before spawning the handler. On normal handler completion the outcome is recorded and the guard is marked finished. If the task is aborted at any phase, including before its first poll, or its future is dropped unfinished, the guard increments `cancelled` exactly once. The attached lease and active guard remain independently responsible for returning the permit and decrementing `active`. A panic unwinding an unfinished handler also follows this drop path; internal faults are not yet assigned a distinct exposed counter.
3. An unfinished guard enqueues `RuntimeObservation::SessionFinished` with `ObservedOutcome::Cancelled`, zero application bytes and the existing per-engine session ordinal. The event passes through the same bounded non-blocking observation hub, so drop and worker-failure accounting still applies. A normally finished session emits its existing outcome only. This extends ADR-0003: cancellation now has an explicit outcome; it is still never reported as success or transport failure.
4. Cancelled sessions report zero bytes in this increment because the current handler publishes transferred totals only for a normally completed DIRECT relay. Payload already forwarded before forced stop is not credited to `bytes_up` or `bytes_down`. Incremental accounting of partial relayed bytes remains separate lifecycle work.

## Alternatives and trade-offs

Leaving cancellation uncounted preserved the old JSON shape but violated the terminal conservation invariant and made forced stop indistinguishable from lost accounting. Counting cancellation as `failed` or `rejected` would misclassify operator action as policy or transport error. Adding only a test assertion without changing production accounting would document the gap, not close it. Incremental byte counters for aborted relays were not mixed into this bounded correction because they need their own stop-race and sampling-boundary evidence.

Adding a JSON field and enum variant is an additive contract change. Rust code constructing `StatsSnapshot` or exhaustively matching `ObservedOutcome` must be updated. C ABI version 1 symbols and request/response envelopes remain unchanged; FFI status responses now carry `stats.cancelled`, and observers can receive `outcome: "cancelled"`. Consumers that deserialize unknown fields already tolerate the extension; strict schema consumers must update explicitly.

## Consequences, migration, and rollback

Engine status, core snapshots and observation events expose forced-stop accounting without changing active sessions, resource leases, admission limits or normal terminal outcomes. Existing baseline tests pass unchanged except for the FFI helper list that now also checks the new idle field. The change is additive for C ABI version 1. Hosts that require bit-for-bit status JSON must accept the new field or pin their expectation to the prior schema.

Rollback removes the field, enum variant, terminal guard and three stop-race tests together with FFI/runtime documentation and the ADR index entry. Removing only the guard would recreate double-entry imbalance; leaving events while removing the counter would break their one-to-one explanation.

## Verification and review

Three shared scenarios run sequentially against both production `TokioEnv` and deterministic `TestEnv`: stop while a testkit operation rule stalls dialing, stop after one byte of a partially read HTTP head is stalled by a stream rule, and stop while a real DIRECT CONNECT tunnel has forwarded payload both ways. Each checks exactly one accepted session becomes `active=0`, `cancelled=1`, all other terminal counters and bytes zero, lease acquired/released once, observation receipt of `RuntimeStarted`, one `SessionFinished{cancelled, zero bytes}` and `RuntimeStopped`, and for `TestEnv` no pending timers. The suite passed 30 consecutive repeat runs; the workspace has 117 Rust tests (99 added) and existing normal traffic tests still report no cancellation.

Review is required if internal panics get their own category, partial-relay byte accounting changes, session events become reliable, or another adapter implements cancellation. The finite evidence covers the three listed stop phases; multi-resource rollback, broad timing/interleaving matrices and incremental bytes on aborted transfers remain unverified.
