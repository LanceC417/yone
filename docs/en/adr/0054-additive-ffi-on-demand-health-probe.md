English | [简体中文](../../zh-CN/adr/0054-additive-ffi-on-demand-health-probe.md)

# ADR-0054: Additive FFI exposure of bounded on-demand automatic-group probing

- Status: Accepted (limited)
- Date: 2026-12-25
- Affected contracts: unreleased `yone-ffi` adds the JSON FFI method `runtime.probe_group_now` with strict parameters `{"runtime": ID, "group": NAME}`, and additive `core.capabilities` field `full_v2.health_probe_methods: ["runtime.probe_group_now"]`. `full_v2.health_observation_methods` remains `["runtime.health"]`. No new C ABI symbol or version, YAML key, configuration schema, CLI command, loopback-control route, probe algorithm, selection or threshold rule, dependency or persistence is added.
- Limited update of [ADR-0053](0053-on-demand-automatic-group-probe.md): the Rust `FullEngine::probe_group_now` and `RuntimeEngine::probe_group_now` operation and its bounds remain unchanged; this decision exposes that same action through the existing FFI dispatch. The read-only boundaries of [ADR-0040](0040-read-only-health-observation-facade.md), [ADR-0051](0051-bounded-health-probe-method.md) and [ADR-0052](0052-observable-health-consecutive-failures.md) continue to describe their own methods and metadata.
- Limited update (2026-12-25): [ADR-0055](0055-authenticated-on-demand-probe-control.md) later exposes the same on-demand action through authenticated loopback control at `POST /v1/groups/probe`. The historical no-control-trigger statements below describe this FFI-only increment; its FFI contract, actions and `core.capabilities` metadata remain unchanged.

Limited update (2026-12-25): [ADR-0066](0066-bounded-lazy-health-probing-on-demand-only.md) makes this unchanged FFI action the only trigger for `health-check.lazy: true` automatic groups, which now schedule no automatic probes. That decision also updates the descriptive `requires.lazy` capability member from Boolean `false` to a mode object; the FFI action, parameters, results and errors here do not change.

## Context and constraints

ADR-0053 added an explicit asynchronous request for an already-running, explicit `full-v2` automatic group to commit a fresh probe round immediately. Its only caller was a Rust embedder holding `FullEngine` or `RuntimeEngine`. Bindings and hosts that already call Yone through its JSON FFI could start, stop, reload and read health, but could not reach this bounded action without a Rust façade.

A new trigger must not create a second probing implementation or a second queue. It must reuse generation ownership, coalescing, backpressure, cancellation, retirement and sanitized snapshots from the runtime. In particular, an FFI call that waited for a probe while holding the handle's lifecycle gate would prevent the stop or reload that is supposed to resolve it. This is an additive adapter for an explicit action, not a background monitor, a timer API, a callback or push stream, a rate-control service or a production-readiness claim.

## Decision

`yone_invoke_json` recognizes `runtime.probe_group_now` and decodes one strict parameter object containing only `runtime` as an unsigned integer handle and `group` as a string. Missing, mistyped, additional or duplicate fields, non-object params and malformed envelopes are rejected with `INVALID_PARAMS` and the existing fixed schema message. An absent, destroyed or unknown handle is `RUNTIME_NOT_FOUND`. The handler calls the existing runtime facade; it does not parse probe configuration, open sockets or implement health checks itself.

The call waits asynchronously for the requested group's next committed round and returns the sanitized `FullGroupHealthSnapshot` directly as `data` on success. Its only fields are `kind`, `completed_rounds` and `nodes`; each node contains only `alive`, `latency_ms`, `outcome`, `attempts` and raw `consecutive_failures`. A committed round in which probes fail is still a successful call with an unsuccessful snapshot, whereas invalid requests, retirement, unavailability and queue exhaustion are typed errors. Probe URLs, response bodies, headers, credentials, configuration secrets and caller identity do not cross this reply.

Profile and availability behavior is inherited without broadening: only explicit `full-v2` is supported. Legacy returns `UNSUPPORTED_PROFILE_FEATURE` with the fixed message `on-demand health probing requires yone-profile: full-v2`; a full-v2 handle that has not started, is stopped or has no active probe runtime returns `GROUP_HEALTH_UNAVAILABLE`; an absent or manual group returns `GROUP_NOT_FOUND`. The existing limit of at most 16 outstanding requests per automatic group includes a caller that has already woken the task. Further callers receive `GROUP_HEALTH_BUSY` without delaying or cancelling the in-flight or scheduled round. Concurrent callers share a committed round; requests arriving after its drain may wake another; a retired generation's late result cannot commit or be returned as current.

The FFI adapter checks handle availability before awaiting and deliberately does not hold the handle's lifecycle gate across that await. It therefore delegates the wait without blocking the existing stop, reload or destroy paths. Stop and reload retire the generation and resolve its pending waiters with `GROUP_HEALTH_UNAVAILABLE`; the new FFI tests gate a real loopback probe and confirm that those lifecycle calls finish while the probe caller is waiting. No separate outcome guarantee is introduced for every possible concurrent destroy or scheduling interleaving. `runtime.health` and `GET /v1/health` remain pure read-only observers.

`core.capabilities.full_v2.health_probe_methods` additively advertises `["runtime.probe_group_now"]` as a wired action. The existing `health_observation_methods` remains `["runtime.health"]`. These are capability declarations, not evidence that an engine is running, that any group exists, or that a probe succeeded. There is still no CLI command, loopback-control trigger, YAML wakeup key, warm-up or historical monitoring operation.

## Alternatives and trade-offs

- Keep the action Rust-only. Rejected for this increment: existing FFI hosts needed an explicit asynchronous way to request the same bounded round without implementing a separate health state machine.
- Hold the lifecycle gate until the round commits. Rejected: stop and reload would wait behind the very caller they must cancel, and destroy could be delayed by an arbitrary probe.
- Add a separate FFI-owned scheduler, cache or worker pool. Rejected: it would duplicate ownership, permits and generation checks and could return stale or unsynchronized data.
- Expose callbacks, streaming events or a configurable timeout for the request. Deferred: they add callback lifetime, buffering or timing contracts beyond one finite request sharing the existing round. The caller waits for commit, cancellation or a typed error.
- Return a busy or unavailable probe as an ordinary unsuccessful snapshot. Rejected: no round was committed in those cases, so a typed error avoids confusing rejected work with measured health.

## Consequences, migration and rollback

FFI hosts can explicitly request fresh committed health observations and must handle the existing typed errors from `ApiError`; ordinary callers that never select this method see no behavior or capability-array change to `runtime.health`. An accepted call can add an earlier probe round and change observed latency, health outcomes, selection and the next periodic wait exactly as described by ADR-0053. Stop, reload and destroy no longer wait for an already-admitted probe merely because it arrived through FFI.

Rolling back removes the dispatch arm and additive `health_probe_methods` field from the unreleased adapter while retaining the Rust action and all read-only surfaces. No configuration or persistence migration is required. This is not a production monitoring, load-testing or security-audit claim, and it establishes no latency, throughput or fairness guarantee.

## Verification and review

The unreleased local synthetic loopback tests in `crates/yone-ffi/tests/full_on_demand_probe.rs` exercise four passing scenarios: malformed, legacy, unknown, unavailable, stopped and retired requests with fixed errors; immediate refresh of a gated idle group's sanitized snapshot through committed failure and recovery without waiting for `interval`; stop and reload completing and cancelling waiters while a probe is held open, with no stale commit and a fresh generation still usable; and bounded outstanding FFI callers sharing an in-flight round, including busy backpressure and release after commit. The capability and host contract tests also assert the additive metadata and unchanged five-field node shape. All peers and probes are local synthetic loopback services. These are adapter and bounded-concurrency checks, not real remote interoperability or proof of all scheduling interleavings. Coverage, mutation and dependency-audit reports were not regenerated or rewritten for this increment; earlier pinned baselines remain historical.
