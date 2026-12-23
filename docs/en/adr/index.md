English | [简体中文](../../zh-CN/adr/index.md)

# Architecture Decision Records (ADRs)

Yone’s current baselines are the [Architecture Baseline v1.0](../architecture.md), [Testing Engineering Standard v1.0](../testing.md), [Q0 Test Foundation Blueprint v1.0](../test-foundation.md), and [Development Roadmap](../roadmap.md). This document defines how decisions that change those baselines are recorded, so drift does not result from verbal agreements or code landing first.

## When an ADR is required

- A change to architecture invariants, crate or dependency direction, public C ABI, commands, configuration semantics, or the support matrix.
- Introduction or replacement of a protocol, transport, DNS behavior, cryptography, serialization, scheduler, system integration, or high-risk third-party dependency.
- A change to test-foundation injection, determinism or isolation guarantees, coverage or release gates, permitted exceptions, or platform evidence levels.
- Performance or security trade-offs (for example memory for throughput, secure defaults) and refactorings that could invalidate written constraints.

Ordinary bug fixes, internal details without contract changes, and typographical corrections do not need an ADR. When uncertain, ask whether the change alters a promise others, tests, or host applications may rely on.

## Numbering, status, and process

- Files: `docs/en/adr/NNNN-short-title.md` is authoritative and `docs/zh-CN/adr/NNNN-short-title.md` is its official Chinese translation. Use four-digit ascending numbers without reuse. Keep identifiers, protocol names, and code terms unchanged.
- States: Proposed → Accepted or Rejected. A superseded record says `Superseded by ADR-NNNN`. Accepted text is not silently rewritten; a changed decision gets a new ADR. Typographical corrections are allowed with a correction-note history.
- Each ADR states the context and constraints, question, realistic alternatives and costs, decision, consequences and migration, verification evidence, and review triggers. Security, platform, and compatibility trade-offs must explain why alternatives were rejected.
- Merge or save the ADR before changing code and authoritative documents accordingly. Breaking ABI or configuration changes also need migration and deprecation windows. Temporary exploration stays on an isolated branch; an existing prototype does not force acceptance.
- The project owner is the final authority for product priorities and non-negotiable constraints. Lowering a quality gate, changing long-term positioning, or accepting an irreversible cost requires explicit owner confirmation recorded in the ADR. An urgent security fix may use a controlled temporary measure, but the decision and follow-up tests must be completed afterward.

## Template

```markdown
# ADR-NNNN: Short title

- Status: Proposed / Accepted / Rejected / Superseded
- Date: YYYY-MM-DD
- Affected baseline clauses or requirement IDs:

## Context and constraints
Why the current design is insufficient or a new fact exists; non-negotiable invariants and constraints.

## Decision
The decision and boundaries specific enough to implement and verify.

## Alternatives and trade-offs
Realistic alternatives and why each was not selected; do not list one option and praise it.

## Consequences, migration, and rollback
Benefits, costs, compatibility/data/licensing/platform impact, migration steps, and how the decision could be rolled back or removed.

## Verification and review
Required tests, benchmarks, or security evidence; which new facts trigger review.
```

## Baseline index

| ADR | Status | Effect |
| --- | --- | --- |
| [ADR-0001](0001-documentation-language-and-boundaries.md) | Accepted | Establishes English-authoritative bilingual documentation, stable ASCII paths, role-based public voice, and public/private boundaries. |
| [ADR-0002](0002-explicit-runtime-environment-and-test-facilities.md) | Accepted | Introduces the explicit RuntimeEnv boundary, a development-only testkit, and deterministic time, stream, and network facilities without changing the C ABI. |
| [ADR-0003](0003-bounded-session-admission-and-observation-sink.md) | Accepted | Adds a finite environment-provided session limit and a bounded asynchronous observation sink; C ABI and configuration remain unchanged. |
| [ADR-0004](0004-local-source-coverage-baseline.md) | Accepted | Adds local stable-LLVM source-coverage measurement and a regenerable baseline artifact; no enforced thresholds, branch measurement, dependency or ABI change. |
| [ADR-0005](0005-local-independent-seeded-semantic-policy-oracle.md) | Accepted | Adds a development-only probe and standard-library independent seeded semantic-policy oracle with bounded local evidence; no production dependency, ABI or coverage change. |
| [ADR-0006](0006-explicit-cancellation-terminal-accounting.md) | Accepted | Adds explicit cancellation accounting and zero-byte cancellation observations to status and events; C ABI v1 symbols and envelopes remain unchanged. |
| [ADR-0007](0007-c-abi-nested-runtime-containment-and-destroy-rollback.md) | Accepted | Contains nested-Tokio-host panic calls through the real C ABI and restores a failed destroy handle; C ABI v1 symbols and envelopes remain unchanged. |
| [ADR-0008](0008-live-loopback-independent-peer-interoperability-smoke.md) | Accepted | Adds a development-only runtime example, standard-library independent-peer runner and bounded live loopback smoke report; no production dependency, ABI or coverage change. |
| [ADR-0009](0009-redacted-engine-debug-projection.md) | Accepted | Adds a manual Engine Debug projection of lifecycle, resource and observation summaries without configuration or environment internals; C ABI v1 symbols and envelopes remain unchanged. |
| [ADR-0010](0010-development-only-selected-core-mutation-smoke.md) | Accepted | Adds a development-only selected-core mutation smoke with fail-closed classification and a bounded report; no production dependency, ABI or coverage change. |
| [ADR-0011](0011-per-handle-c-abi-lifecycle-serialization-and-retirement.md) | Accepted | Serializes and permanently retires each C ABI runtime handle so concurrent start/stop cannot revive or use a destroyed handle; ABI v1 symbols and envelopes remain unchanged. |
| [ADR-0012](0012-cancellation-safe-engine-lifecycle-completion.md) | Accepted | Makes engine stop cleanup owned by a generation guard so cancelled stops finish joins before restart or later stop completes, with explicit cancelled accounting; no ABI or dependency change. |
| [ADR-0013](0013-non-reflecting-c-abi-request-error-diagnostics.md) | Accepted | Replaces reflected serde and unknown-method details with fixed C ABI request-shape error messages; no code, envelope, ABI or dependency change. |
| [ADR-0014](0014-strict-pre-dial-http-request-validation.md) | Accepted | Rejects malformed, control-bearing or ambiguously framed plain-HTTP requests before dialing while preserving accepted GET/HEAD forwarding; no dependency, ABI or error-code change. |
| [ADR-0015](0015-handshake-timeout-scope-for-established-relays.md) | Accepted | Releases the handshake timeout when an established CONNECT, SOCKS5 or plain-HTTP relay starts; no dependency, ABI or retry-policy change. |
| [ADR-0016](0016-authority-consistent-absolute-form-host-forwarding.md) | Accepted | Replaces or inserts the forwarded Host from the dialed absolute-form authority before origin forwarding; no dependency, ABI or configuration change. |
| [ADR-0017](0017-connection-nominated-hop-by-hop-header-stripping.md) | Accepted | Strips fields nominated by Connection options from plain-HTTP forwarded requests and rejects invalid or routing/framing nominations before dialing; no dependency, ABI or configuration change. |
| [ADR-0018](0018-domain-keyword-validation-and-leading-dot-semantics.md) | Proposed | Would reject leading-dot keywords and bytes outside an explicit ASCII alphabet that retains colon for IPv6 literals; not accepted, no parser, oracle or policy behavior changed. |
| [ADR-0019](0019-explicit-unicode-idna-and-a-label-boundary.md) | Proposed | Would make ASCII-only routing and opaque lowered A-labels an explicit boundary without IDNA mapping or punycode decoding, and reject dead Unicode keywords; not accepted, no IDNA capability or dependency. |
| [ADR-0020](0020-yaml-parser-replacement-compatibility-and-regression.md) | Proposed | Records frozen-baseline compatibility, non-reflecting diagnostics, resource limits, oracle, mutation and negative-review gates for any future YAML parser replacement; no candidate selected and no dependency changed. |
| [ADR-0021](0021-socks5-reply-address-and-failure-mapping.md) | Proposed | Proposes reporting the observed local bound endpoint in successful SOCKS5 CONNECT replies and distinguishing network, host, refusal and malformed-address failures; no reply change is implemented or accepted. |
| [ADR-0022](0022-plain-http-response-only-relay-amendment.md) | Proposed | Would amend ADR-0015 for validated plain HTTP only: forward the rewritten head once and relay only upstream response bytes to the client; CONNECT/SOCKS5 stay bidirectional. The repair implementation is present for owner review; no ABI or configuration change. |
| [ADR-0023](0023-explicit-named-tcp-v1-outbound-candidate.md) | Proposed | Proposes an explicit `s5-outbound: named-tcp-v1` opt-in for strictly validated HTTP/SOCKS5 TCP outbound nodes and separate redacted execution plans; legacy declarations and decisions remain unchanged, with no TLS, FFI or accepted-baseline claim. |
| [ADR-0024](0024-additive-c-abi-capabilities-for-named-tcp-v1.md) | Proposed | Adds candidate-only read-only `core.capabilities` discovery and four additive zero-omitted named counters; ABI v1, its three exported C symbols and frozen `core.info` replies stay unchanged. Not accepted and not authorization for real credentials. |
| [ADR-0025](0025-named-outbound-stats-and-handshake-accounting.md) | Proposed | Defines candidate runtime handling for explicitly opted-in `named-tcp-v1` HTTP CONNECT/SOCKS5 TCP named outbound routes: no fallback, separate handshake deadlines and additive `proxied`, `named_failed`, `handshake_bytes_up` and `handshake_bytes_down` statistics. Plaintext only; not an accepted baseline or release approval. |
| [ADR-0026](0026-non-blocking-observation-teardown-and-retired-worker-accounting.md) | Proposed | Would make observation teardown non-blocking, account for active and retired workers with an explicit `wait_for_retired_observation_workers` host primitive, and add the proposed `NamedProxy` observation outcome; ADR-0003 and the A runtime remain unchanged, and the candidate is not accepted. |
| [ADR-0027](0027-tls-upstream-auth-trust-boundary.md) | Proposed | Proposes the TLS-to-upstream and HTTP CONNECT/SOCKS5 authentication trust boundary for named outbounds, including the limits of plaintext Basic/RFC 1929 credentials; no TLS implementation is accepted and the plaintext candidate is not a complete Y-P01 feature. |
| [ADR-0028](0028-dns-responsibility-and-target-preservation.md) | Proposed | Records the proposed DNS responsibility boundary for the plaintext `named-tcp-v1` candidate: runtime resolves only the configured proxy node host, while the requested target host and port are preserved in the proxy request; no resolver, public API or accepted runtime behavior is added. |
| [ADR-0029](0029-explicit-manual-select-groups-candidate.md) | Proposed | Defines a candidate `s5-select: manual-select-v1` opt-in, accepted only with the exact `named-tcp-v1` profile, for deterministic explicit selection groups that resolve to one validated named endpoint without health probing, automatic fallback or legacy-config changes. |
| [ADR-0030](0030-atomic-config-snapshot-reload.md) | Proposed | Defines generation-scoped atomic configuration snapshots and records a limited, default-off Rust-only experimental candidate: explicit `Engine::reload_config` publishes immutable complete snapshots, rejects candidates atomically with sanitized errors, pins existing connections, lets stop/destroy win and frees retired snapshots after last lease. No FFI/CLI/watcher/signal or production acceptance is added. |
| [ADR-0031](0031-offline-import-preview.md) | Proposed | Defines bounded read-only offline preview with all-or-nothing validation and redacted semantic diff; records a limited pure Rust-only experimental `preview_config_bytes` candidate over caller-supplied bytes and optional explicit baseline. It adds no CLI/FFI, file reader, network, subscription or apply workflow and is not accepted. |
