English | [简体中文](../../zh-CN/adr/0003-bounded-session-admission-and-observation-sink.md)

# ADR-0003: Bounded session admission and non-blocking observation delivery

- Status: Accepted
- Date: 2026-12-22
- Affected baseline clauses or requirement IDs: ARC-INV-06, ARC-INV-11; QF-01, QF-05, QF-08; `RuntimeEnv`, session supervision and structured observations

## Context and constraints

The explicit-environment seam and the first deterministic facilities are accepted in ADR-0002. They do not by themselves bound admitted connections or deliver structured outcomes without coupling the forwarding path to an observer. The architecture requires bounded waits and resource limits, cancellation that returns resources once, and observation that can drop droppable events but never blocks the data plane or changes a decision.

A finite default limit is part of the production path, not a test-only switch. Diagnostics must be structured and must not carry configuration values, credentials, request headers or payloads. Existing C ABI v1 behavior, Rust engine lifecycle, loopback HTTP/SOCKS5 support and the original tests must remain intact.

## Decision

> Cancellation update: ADR-0006 supersedes the sentence below stating that canceled tasks produce no terminal observation. An unfinished handler now emits one explicit `Cancelled` zero-byte session event and increments `cancelled`; it still never fabricates success or transport failure.

### 1. Session admission is an environment capability with a finite default

`RuntimeEnv` exposes `session_limit()` with a default of `DEFAULT_SESSION_LIMIT = 1024`. The production `TokioEnv` and development `TestEnv` each provide `with_session_limit(limit)`, rejecting zero before construction. No configuration key or FFI method is added for this limit. It is engine-wide and applies to the single listener owned by the current loopback engine.

The accept loop reserves capacity through an owned semaphore permit before accepting a stream. Admission does not increment active or acquired counts while waiting. An accepted stream attaches the reservation and becomes one `SessionLease`; attaching increments active, peak and acquired totals, and a slot releases exactly once when the connection task finishes or is aborted. Waiting clients remain in the transport backlog instead of creating one task per queued connection. Stopping the engine cancels a waiting reservation without leasing it, and held permits return when handler tasks are aborted and joined.

`Engine::resources()` returns a point-in-time `ResourceSnapshot` containing the configured limit, guarded active and peak counts, current waiting count, and cumulative acquired and released totals. Its scope is admitted sessions only. Byte buffers, resolver permits, task counts, fair scheduling, rollback of arbitrary startup failures and races during every dial/handshake/relay phase are not claimed by this snapshot.

### 2. Structured observations use a bounded, asynchronous sink

`Engine::observations()` reports a point-in-time `ObservationSnapshot` with queue capacity, delivered, dropped and failed counts. Events are the serializable `RuntimeObservation` variants `RuntimeStarted`, `SessionFinished` and `RuntimeStopped`, using numeric/enumerated fields only. A session outcome distinguishes direct, rejected, unsupported and failed terminal paths and reports bytes only where those bytes were counted at the success boundary. A request that is rejected or malformed reports zero business bytes.

`RuntimeEnv::observation_target()` returns no target by default. `TokioEnv` and `TestEnv` opt in with `with_observer(sink, capacity)`; capacity zero is rejected. An enabled engine owns one observation hub with a bounded standard-library channel and one dedicated OS worker thread named `yone-observer`. The data path uses a non-blocking send: a full or disconnected queue increments dropped and never awaits the sink. Disabled observation has capacity zero and starts no thread.

The worker isolates each `ObservationSink::record` call with `catch_unwind`. A panicked call increments failed and the worker continues with later events. `RuntimeStarted` is enqueued only once when start becomes running, `RuntimeStopped` only when stop actually transitions a running engine, and a normal connection terminal enqueues one `SessionFinished`. Aborted or canceled tasks do not produce a fabricated terminal outcome or success bytes. Reporting is best effort: closing or dropping the engine closes the queue, but does not guarantee draining every event.

## Alternatives and trade-offs

Spawning an unbounded task for each accepted connection hides overload and lets memory follow arrival rate; it was rejected. Enforcing a limit only inside the in-memory adapter would leave production diverging from the shared contract. Exposing the budget or fault controls through the C ABI was rejected because that expands the host contract for test operations.

Calling a sink synchronously on the handler would let a slow observer stall forwarding or alter timing. A Tokio channel and worker would tie observation lifetime to a Tokio runtime and risk blocking an executor thread with a synchronous sink. A bounded standard channel plus a dedicated named thread keeps the recorder UI-agnostic and keeps slow sinks off forwarding tasks at the cost of one thread per enabled engine.

Dropping observations at capacity is an explicit tradeoff: the counters expose data loss, but no lossless delivery, retry, durable logging or tracing pipeline is promised. The worker thread catches panics rather than replacing fatal crash reporting. Joining the worker during engine drop waits for the sink to return; a permanently blocked sink can therefore hold that one worker and block teardown, although it never blocks forwarding while the engine is running. Graceful shutdown of a permanently stuck sink is outside the contract. This risk must remain visible until a time-bounded or detachable teardown contract is accepted.

## Consequences, migration, and rollback

Existing engine construction still defaults to `TokioEnv` with no observer and 1024 session slots. Embedded Rust users that relied on unlimited simultaneous sessions now receive transport-level backpressure beyond the limit and can choose a positive limit explicitly. `FaultEnv` forwards the environment's limit and observation target. The C ABI, configuration grammar, ownership rules and ABI version are unchanged.

The testkit remains development-only. It uses the same budget and observation hub through the environment interface, and a shared test runs the same generic scenarios against both adapters. Rollback requires removing the environment methods, engine budget/hub, testkit forwarding and FFI/runtime documentation together; silently disabling the budget or sink would change the accepted contract.

## Verification and review

Verification must cover valid admission, active/peak/waiting snapshots, queued waiting, release after terminal completion, cancellation of waiters on stop, and absence of permits or tasks after stop on both adapters. Observation tests cover bounded queue saturation and visible drops without stalled forwarding, recovery after sink panic, exact event order and outcome values, and Debug/JSON exclusion of a rejected host and request secret. The resource/observation suite was repeated 30 times locally on 2026-12-22. Coverage and mutation thresholds are still unmeasured.

Review this decision before adding buffer/DNS budgets, lossless or synchronous sinks, hosted observer controls, changing the default limit, exposing limits through configuration or ABI, or promising graceful shutdown with an indefinitely blocking sink.
