English | [简体中文](../../zh-CN/adr/0005-local-independent-seeded-semantic-policy-oracle.md)

# ADR-0005: Local independent seeded semantic-policy oracle

- Status: Accepted
- Date: 2026-12-22
- Affected baseline clauses or requirement IDs: TS-02, TS-05, TS-06; QF-06, QF-09

## Context and constraints

The existing Rust rule tables, deterministic policy tests and property checks establish useful independent expectations and fast regression coverage. More evidence is needed for the normalized summary and routing decisions that the core produces from generated, valid configurations with edge-case hosts, ports and rule order. Reusing the production parser or matcher as the expected-value generator would make a defect in either one invisible to that comparison. Checking only recorded implementation output would also violate TS-02.

The additional check must stay offline and deterministic, avoid production backdoors or new dependencies, preserve C ABI v1, not resolve hostnames or reach the network, and keep generated credentials out of diagnostics. A disagreement is a finding. Neither the oracle nor the production logic may be relaxed merely to obtain a passing campaign, and a finite campaign does not establish semantic completeness.

## Decision

### 1. A development-only probe exposes normalized public observations

`crates/yone-core/examples/decision_probe.rs` is a Cargo example built only for development checks. It is not a dependency of a production crate, is not linked into the runtime or FFI library, and adds no C ABI entry point. Its stdin protocol gives each request an unsigned numeric ID, a hex-encoded configuration, a hex-encoded host and a decimal port, with explicit input bounds. For each request it emits one JSON object containing normalized public parse/summary fields and the decision or stable error classification. It never echoes raw configuration, host input, warnings, parser messages or embedded credentials. The boundary catches panics and suppresses the panic payload so a caught panic emits only a numeric ID and panic marker; normal diagnostics do not print generated secrets.

### 2. A standard-library Python model predicts policy independently

`scripts/q0_semantic_fuzz.py` uses only the Python standard library and includes its own SplitMix64 generator. With an explicit unsigned 64-bit seed (default `0x594F4E45`) and a bounded round count (default 64, allowed 1–4096), it generates valid configurations in JSON syntax and independently models normalization, ordered first-match rule selection, matcher boundaries, named-target actions, no-resolve behavior, direct mode and rejected host/port or rule errors. The generated credential URLs, headers and ignored sections carry a per-configuration sentinel. The oracle derives its expected normalized view and decisions in Python rather than calling the Rust policy to obtain them.

Each generated configuration starts a fresh probe process over the bounded line protocol. The runner compares the parsed response structurally with its expected JSON, and checks that the sentinel does not appear in the raw response line or stderr. Raw responses are limited to 2,000,000 bytes and each probe has a timeout in `(0, 60]` seconds, default 10 seconds. Probe-side build and execution failures, excessive or malformed responses and oracle disagreements fail the run closed. A failed probe does not get retried until it passes; the failing seed, round, request, host, port and bounded reason identify the reproducer without printing the configuration or sentinel.

### 3. The recorded campaign is bounded evidence, not an exit claim

`reports/semantic-fuzz.json` records only the aggregate schema `yone.q0.semantic-fuzz.report.v1`, seed, bounds, oracle identity and observed counts or failure classification. Success has status `no-findings-observed`; it does not mean the absence of defects. `scripts/test_q0_semantic_fuzz.py` supplies 10 standard-library self-tests for normalization and validation order, first-match order, matcher boundaries, direct mode, fail-closed parsing, reproducible bounded models, the request protocol, rejection of leaked or malformed responses, bounds and the checked-in report shape. The standard Q0 report treats its self-tests and a fixed-seed 64-configuration smoke as separate local gates.

## Alternatives and trade-offs

Reusing the production parser, matcher or a Rust unit-test helper as the oracle was rejected because a shared defect would agree with itself. Moving the existing property tables into Python would check only their listed cases and would not independently predict generated ordered rule lists. Golden snapshots of probe output were rejected because they merely record current behavior and cannot classify an unexpected difference as a policy disagreement.

An in-process test that also performs hostname resolution or real networking would add nondeterminism and scope beyond pure policy. Instead, this oracle stays on configuration policy and delegated resolution behavior. Syntax-invalid configuration fuzzing remains a separate parser campaign; this one intentionally generates valid configurations so that policy prediction is not conflated with grammar rejection. The finite count and seed are deliberately visible rather than being described as a sustained fuzz service or remote-protocol interoperability.

## Consequences, migration, and rollback

The new files are a development example, a Python runner and its tests, documentation and a small evidence report. Production Rust sources, Cargo dependencies, `Cargo.lock` and C ABI v1 are unchanged, and the probe is not distributed as part of a production library. Existing Rust tests remain in place. The oracle adds maintenance when supported configuration semantics change: a new rule form, normalization boundary or action requires an explicit independent update and review of the affected expectations.

On 2026-12-22 the fixed-seed campaign completed 64 generated configurations and 7,729 probe requests with no disagreement observed. Ten semantic-oracle runner self-tests passed, and repeated generation of the checked-in report produced the same bytes. This is finite seeded evidence for generated valid policy inputs; it does not measure line or branch coverage, mutation detection, malformed-configuration parser behavior, real hostname resolution, remote protocol peers, redaction in every runtime/logging/panic/crash surface, or Q0 exit.

Removing the example, runner, self-tests and report returns only this optional development aid; it changes no production behavior or ABI. If campaign inputs or expectations are changed, or results are used to claim broader semantic, coverage or interoperability assurance, re-review this decision.

## Verification and review

`python3 scripts/test_q0_semantic_fuzz.py -q` runs the 10 standard-library tests. `CARGO_HOME="$PWD/../.cargo-home" python3 scripts/q0_semantic_fuzz.py --output reports/semantic-fuzz.json` builds the probe offline and locked, runs the bounded default campaign and writes the report; its status is `no-findings-observed`, seed `0x594F4E45`, 64 configurations, 7,729 requests and timeout 10 seconds. The report limitations explicitly exclude proof of absence, parser syntax fuzzing, coverage and mutation measurement. The top-level Q0 report remains `incomplete` with unverified gaps retained.

Review this decision before changing the probe protocol or normalization contract, adding production linkage or dependencies, treating generated valid configurations as parser fuzz input, replacing the independent model with production code, or presenting this finite campaign as continuous, cross-environment, coverage or remote-peer evidence.