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
| [ADR-0018](0018-domain-keyword-validation-and-leading-dot-semantics.md) | Rejected | Rejected: the proposed leading-dot and keyword-grammar restrictions were not adopted; legacy parsing and matching remain unchanged.
| [ADR-0019](0019-explicit-unicode-idna-and-a-label-boundary.md) | Rejected | Rejected: the proposed Unicode/IDNA boundary was not adopted; no IDNA capability or mapping is added.
| [ADR-0020](0020-yaml-parser-replacement-compatibility-and-regression.md) | Rejected | Rejected: the requirements-only parser-replacement proposal was not adopted; no replacement parser or dependency is selected.
| [ADR-0021](0021-socks5-reply-address-and-failure-mapping.md) | Rejected | Rejected: the proposed SOCKS5 reply and failure-mapping changes were not adopted; existing replies remain unchanged.
| [ADR-0022](0022-plain-http-response-only-relay-amendment.md) | Accepted | Accepted (limited): Amends ADR-0015 for validated plain HTTP only: forwards the rewritten head once and relays only upstream response bytes to the client; CONNECT/SOCKS5 remain bidirectional. No ABI or configuration change; no broader protocol claim.
| [ADR-0023](0023-explicit-named-tcp-v1-outbound-candidate.md) | Accepted | Accepted (limited): Explicit `s5-outbound: named-tcp-v1` opt-in for strictly validated plaintext HTTP CONNECT/SOCKS5 TCP outbound nodes and separate redacted execution plans. Legacy configurations and decisions remain unchanged; no TLS or production-readiness claim.
| [ADR-0024](0024-additive-c-abi-capabilities-for-named-tcp-v1.md) | Accepted | Accepted (limited): Additive read-only `core.capabilities` discovery and four zero-omitted named counters for explicitly opted-in `named-tcp-v1`; ABI v1, its three exported symbols and frozen `core.info` replies stay unchanged. The compiled FFI discovery marker still reports `candidate: true, accepted: false`; documentation acceptance does not change that marker or authorize real credentials.
| [ADR-0025](0025-named-outbound-stats-and-handshake-accounting.md) | Accepted | Accepted (limited): Runtime handling for explicitly opted-in plaintext `named-tcp-v1` HTTP CONNECT/SOCKS5 TCP named routes: no fallback, separate handshake deadlines, and additive `proxied`, `named_failed`, `handshake_bytes_up` and `handshake_bytes_down` stats. Limited to the documented plaintext profile, not general remote interoperability or production approval.
| [ADR-0026](0026-non-blocking-observation-teardown-and-retired-worker-accounting.md) | Accepted | Accepted (limited): Non-blocking observation teardown accounts for active and retired workers with the `wait_for_retired_observation_workers` host primitive and additive `NamedProxy` outcome. Cooperative Rust callbacks are not killed; other integration limits remain in ADR-0003 and ADR-0026.
| [ADR-0027](0027-tls-upstream-auth-trust-boundary.md) | Accepted | Accepted (limited): Strict TLS and the listed named-upstream protocols for explicitly opted-in `full-v2`; plaintext legacy remains unchanged. No production-security, mobile or real-remote interoperability claim. Runtime DNS and automatic groups are separate bounded decisions in ADR-0032 and ADR-0034. |
| [ADR-0028](0028-dns-responsibility-and-target-preservation.md) | Accepted | Accepted (limited): DNS responsibility boundary for the plaintext `named-tcp-v1` route: runtime resolves only the configured proxy endpoint, while target host and port are preserved unchanged in the proxy request. Core policy remains DNS-free; no resolver security or production interoperability claim.
| [ADR-0029](0029-explicit-manual-select-groups-candidate.md) | Accepted | Accepted (limited): Deterministic explicit `s5-select: manual-select-v1` is accepted only with the exact `named-tcp-v1` profile to select one validated named endpoint. No automatic health probing, load-balancing, failover or legacy-config behavior change.
| [ADR-0030](0030-atomic-config-snapshot-reload.md) | Accepted | Accepted (limited): Bounded in-process atomic snapshot reload: explicit `Engine::reload_config` publishes immutable routing snapshots with `previous_generation`/`generation`, pins existing connections, lets stop/destroy win and rejects invalid candidates without echoing values. Local CLI control routes and the additive `runtime.reload` FFI method expose this capability; bind address/port/log level stay immutable and there is no file watcher, SIGHUP, rebind, session migration, persistence or remote control.
| [ADR-0031](0031-offline-import-preview.md) | Accepted | Accepted (limited): Bounded read-only offline preview with all-or-nothing canonical validation and redacted semantic diff, plus redacted import inspection. Exposed by pure Rust APIs, local CLI `preview`/`import`, and additive FFI `core.preview_config`/`core.import_preview`. No fetch, subscription activation, installation, runtime apply, file writer or stable C ABI schema claim.
| [ADR-0032](0032-runtime-dns-integration.md) | Accepted | Accepted (limited): Opt-in runtime DNS for explicit `full-v2`, owned per generation, with only the documented numeric UDP/TCP/DoT, IP-literal DoH, hosts/policy/cache/ipv6 subset and embedder-only transport injection. Missing facts fail closed; no ambient fallback, DoQ, DNSSEC, fake-IP execution or public resolver interoperability claim. |
| [ADR-0033](0033-explicit-offline-import-application.md) | Accepted | Accepted (limited): Additive Rust `FullEngine::apply_import` applies an already-fetched, bounded batch to a matching published full-v2 baseline, replacing or rejecting only eligible proxies and atomically publishing generation, DNS and health state with a redacted receipt. No fetch, persistence, CLI/FFI application route or additional protocol claim. |
| [ADR-0034](0034-flat-automatic-health-groups.md) | Accepted | Accepted (limited): Runtime health selection for explicit `full-v2` flat direct-member `url-test`, `fallback` and `load-balance` groups with strict shape and probe limits, per-generation isolation and a read-only snapshot. No nested groups, DIRECT fallback, UDP probing, public SLA or production-security claim. |
| [ADR-0035](0035-explicit-legacy-full-v2-migration.md) | Accepted | Accepted (limited): Explicit offline Rust conversion of the exact plaintext `named-tcp-v1` profile intersection into a typed full-v2 configuration or a stopped generation-1 engine retaining selections. Whole-input rejection on unsupported features; no automatic migration, disk writer, CLI/FFI conversion or security upgrade. |
