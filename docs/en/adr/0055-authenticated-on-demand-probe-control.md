English | [简体中文](../../zh-CN/adr/0055-authenticated-on-demand-probe-control.md)

# ADR-0055: Authenticated loopback control for on-demand automatic-group probes

- Status: Accepted (limited)
- Date: 2026-12-25
- Affected contracts: unreleased `yone-cli` local loopback control adds `POST /v1/groups/probe`, using the existing Bearer authorization and JSON envelope. It accepts an application/json body of at most 4096 bytes containing exactly one JSON object `{"group": NAME}` and delegates to the existing `RuntimeEngine::probe_group_now`. No YAML key, CLI subcommand, FFI method, `core.capabilities` field, C ABI change, probe algorithm, queue, persistence, authentication scheme, remote listener or TLS setting is added.
- Limited update of [ADR-0053](0053-on-demand-automatic-group-probe.md) and [ADR-0054](0054-additive-ffi-on-demand-health-probe.md): those increments had no control-route trigger. This decision exposes the same explicit asynchronous action through the existing authenticated local control listener; it does not change Rust or FFI method semantics, bounds, error codes or snapshot shape. The read-only role of `GET /v1/health`, `runtime.health` and `RuntimeEngine::health` from [ADR-0040](0040-read-only-health-observation-facade.md) is unchanged.

Limited update (2026-12-25): [ADR-0066](0066-bounded-lazy-health-probing-on-demand-only.md) makes this unchanged authenticated route one of the explicit triggers for `health-check.lazy: true` automatic groups, which now schedule no initial or interval probes. `lazy: false` keeps eager probing. Route shape, errors, the ten-second waiter deadline and non-cancellation semantics are unchanged.

## Context and constraints

The local control listener already offers authenticated status, group listing, manual selection, reload and DNS-cache inspection or clearing. Operators and local scripts could observe automatically probed groups or ask for an explicit probe through the Rust façade or JSON FFI, but had no control route for that action. Adding a local entry point must reuse the existing per-generation health state machine, coalescing, bounded outstanding requests, cancellation and sanitized projection rather than introduce another prober or a second queue.

This is a small local action, not remote administration or a monitoring product. It adds no scheduled refresh, push events, persisted history, dynamic health-tuning syntax or new trust boundary. Only explicit full-v2 engines expose it; legacy engines fail closed.

## Decision

The local control listener recognizes `POST /v1/groups/probe`. Its existing Bearer authorization is checked before method, query, media type, body or runtime dispatch, so unauthorized callers learn nothing about request shape or group existence. A non-POST method returns 405 with `Allow: POST`. A query component, including an empty one, returns 400 `INVALID_REQUEST` with the fixed message `probe takes no query`.

Content-Type is required. The media type before any `;` parameters must be `application/json`, compared ASCII case-insensitively; missing or unsupported types return 415 with the existing fixed diagnostics. The body must be at most 4096 raw bytes, otherwise the existing bounded reader returns 413 `PAYLOAD_TOO_LARGE`. These are the same bounded action-body and content-type rules already used for selection.

The body must begin with a JSON object after ASCII whitespace, may contain trailing whitespace within the byte limit, and must decode as exactly one object with only the string field `group`. Missing or additional fields, duplicate fields, other types, empty/truncated/non-object input and positional arrays are rejected with 400 `INVALID_REQUEST` and fixed message `probe JSON must contain only a string group field`. No caller-provided text is reflected. The `group` value must be 1 to 64 UTF-8 bytes with no Unicode control characters; invalid values return 400 `INVALID_REQUEST` with `group must be 1 to 64 UTF-8 bytes without control characters`. It is a group identifier, not caller identity, and is not logged or returned.

After successful shape validation the route awaits the existing `RuntimeEngine::probe_group_now` and returns 200 `{"ok":true,"data":SNAPSHOT}` when a round commits. The snapshot has only `kind`, `completed_rounds` and `nodes`; each node has only `alive`, `latency_ms`, `outcome`, `attempts` and raw `consecutive_failures`. A round in which configured probes fail is still a committed round and returns success with that snapshot. Probe URLs, response data, headers, credentials, tokens, configuration secrets and caller identity do not appear in any reply. Responses retain the local control server's `Cache-Control: no-store` and JSON content type.

Profile and runtime errors are projected to fixed typed responses without forwarding runtime messages or input:

- Legacy engines return 409 `UNSUPPORTED_PROFILE_FEATURE` with `on-demand health probing requires yone-profile: full-v2`.
- An absent or manual-selection group returns 404 `GROUP_NOT_FOUND` with `no automatic group with this name is configured in this generation`.
- A full-v2 engine that is not started, has been stopped or has no active probe runtime returns 409 `GROUP_HEALTH_UNAVAILABLE` with `no active automatic-group probe runtime is available for this generation`.
- More than the existing 16 outstanding requests for one group, including a caller that already woke the task, returns 429 `GROUP_HEALTH_BUSY` with `the on-demand probe queue for this group is full; retry after an in-flight round completes`.
- Any other runtime error returns 500 `INTERNAL_ERROR` with the fixed message `runtime operation failed`.

Success is possible only after a commit by the owning generation. The handler owns no probing loop, queue, timer or health state. It inherits wake/coalesce semantics: a caller may join an already scheduled or in-flight round, several callers may share one committed snapshot, and a later caller may wake an idle group's next round. Requests beyond capacity are rejected without cancelling or delaying admitted work. Reload or stop can retire the generation and resolve waiters as unavailable; a late retired result cannot commit as the new generation.

The existing ten-second control request timeout still wraps reading the request and routing the action. Health probes have their own configured exchange deadline and may commit earlier, possibly with a failed outcome, which returns 200 with that snapshot. If the control deadline expires first, the caller receives 408 `REQUEST_TIMEOUT` with `request timed out` and no snapshot. Dropping the timed-out waiter releases its slot but does not cancel an already scheduled or running probe round. That round can still commit if its generation remains current and thereby affect subsequent health or selection; its late snapshot is not delivered to the timed-out caller. This route is not a cancellation operation and does not add a per-request timeout override or a retry guarantee.

The FFI capability arrays continue to describe FFI methods only. `runtime.probe_group_now` and `full_v2.health_probe_methods` are unchanged, and no control-route list is added to `core.capabilities`. Rust embedders, FFI callers and this local route all reach the one runtime implementation.

## Alternatives and trade-offs

- Rely only on Rust or FFI. Rejected for this increment: local scripts using the authenticated control listener needed the same explicit action without embedding the runtime.
- Add a dedicated CLI subcommand. Rejected: the existing control listener is already the local operational interface, and a second transport would duplicate authentication, limits and error projection.
- Accept any JSON string or positional arrays through generic deserialization. Rejected: the contract is one bounded object with a group name. Accepting positional arrays would turn a malformed action into a runtime lookup.
- Add a route-owned queue or an asynchronous job identifier with polling. Rejected: the runtime already coalesces on the bounded existing round, and a second job lifecycle would duplicate ownership and could expose stale results. A caller waits for commit, typed refusal, retirement or the inherited deadline.
- Remove or extend the generic control timeout for probing. Rejected: a hung network exchange must not pin a loopback handler indefinitely. The trade-off is explicit: a timed-out caller gets no snapshot and cannot infer cancellation, although the round may still finish.
- Return raw runtime or configuration errors. Rejected: fixed projection avoids reflecting input and keeps credentials, endpoints and probe internals out of the local control response.

## Consequences, migration and rollback

The unreleased local control interface gains one additive route. Existing routes and callers that do not use it are unchanged. An accepted request can refresh committed health sooner than `interval`, changing observed latency or outcomes, raw failure counts, automatic selection and subsequent traffic in the same way as the Rust and FFI actions. A 408 means only that the control caller stopped waiting; the scheduled or running round may still finish. This behavior must be considered by local automation.

No configuration or persistence migration is required. Rollback removes the route and its tests while retaining the Rust and FFI actions and all read-only observer routes. This is not remote management, transport encryption for the control listener, a new authentication mechanism, a production monitoring service or a claim of fairness or that every concurrent interleaving is covered.

## Verification and review

Four new tests in `crates/yone-cli/src/control.rs` pass against synthetic loopback peers. They cover authentication before shape checks, strict method/query/media-type/4096-byte/object and identifier validation, no reflection or secret leakage, immediate HEAD refresh with committed failure and recovery, legacy/unknown/manual/unavailable error projection, bounded outstanding callers with 429 backpressure and sharing of one in-flight round, and the control deadline. In the timeout test the peer holds a scheduled round longer than the ten-second control deadline; the caller receives a sanitized 408, the configured probe deadline is longer than that control deadline, and releasing the peer still commits the original round and allows a subsequent explicit round. All peers are local synthetic services. These are bounded adapter and concurrency checks, not proof for every destroy/scheduling interleaving or real remote operation. Coverage, mutation and dependency-audit reports were not regenerated or rewritten for this increment; earlier pinned baselines remain historical.
