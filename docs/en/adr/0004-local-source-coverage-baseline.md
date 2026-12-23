English | [简体中文](../../zh-CN/adr/0004-local-source-coverage-baseline.md)

# ADR-0004: Local LLVM source-coverage measurement baseline

- Status: Accepted
- Date: 2026-12-22
- Affected baseline clauses or requirement IDs: TS-06, ARC-INV-14; QF-10; `coverage-line-branch`

## Context and constraints

The Q0 report previously recorded that no line or branch coverage had been measured. That was accurate: the workspace declared no coverage tooling and no counter existed. It left two different questions conflated—whether a usable instrumentation path exists on the development host, and whether enforced critical-path coverage thresholds have been met.

Measurement must not add third-party dependencies, change Cargo.lock, require network access, alter the production runtime, expose test instrumentation through C ABI v1, or turn a target percentage into a reported observation. It must also exclude dependencies, tests and build scripts from production-source totals and must not omit uncovered files.

## Decision

### 1. Stable compiler instrumentation, orchestrated offline with the standard library

`scripts/q0_coverage.py` builds the workspace tests with `RUSTFLAGS="-C instrument-coverage"`, `CARGO_INCREMENTAL=0`, a repository-local temporary target directory and offline Cargo. It runs all workspace tests with one test thread, merges the resulting raw profiles through the installed `llvm-profdata`, and exports JSON through the installed `llvm-cov`. Tool paths may be supplied with `YONE_LLVM_PROFDATA` and `YONE_LLVM_COV`; otherwise executable discovery checks PATH and the standard macOS toolchain locations. The Python runner uses only the standard library. The temporary build directory is removed even after failure.

No coverage settings enter `Cargo.toml`, `Cargo.lock`, production crates or the native header. On the accepted run, rustc 1.95.0 reported LLVM 22.1.2 while Apple LLVM 21.0.0 produced both LLVM tools; merging and export succeeded before any percentage was accepted. Tool versions and the exact command are recorded in the report.

### 2. Report measured scopes, not thresholds or branch fiction

`scripts/q0_coverage.py --output reports/q0-coverage.json` writes schema `yone.q0.coverage-baseline.v1` with status `measured_baseline_only`. It stores covered and count values plus a computed percentage for lines, regions and functions, and explicit coverage status for branches. A zero counter is `available: false` with `percent: null`, never 0% or 100%. Only workspace source under `crates/yone-core/src`, `crates/yone-runtime/src`, `crates/yone-ffi/src` and the development-only `crates/yone-testkit/src` enters named scopes; production totals combine the first three. Tests, dependencies and build scripts are outside those scopes. Duplicate workspace entries and malformed counters fail the run.

The report has no timestamp or temporary path, so two identical measurements can be compared by digest. It is an evidence artifact, not a threshold gate. The standard `scripts/q0_report.py` report adds a `coverage-runner-self-tests` gate for the six stdlib tests of aggregation, failure handling, tool discovery, atomic output and checked-in report consistency. It does not rerun instrumentation; the separate baseline artifact is the measurement.

## Alternatives and trade-offs

Leaving coverage unmeasured avoided toolchain work but kept QF-10 evidence absent; that status is no longer acceptable while a stable instrumentation path is available. Adding `cargo-llvm-cov` or configuring a coverage gate in the workspace would add a dependency or a promise not required to obtain counters, so it was rejected for this baseline. Nightly-only branch options were rejected because the accepted invocation uses stable Rust and emits zero branch counters. Measuring only one core test would be cheaper but would omit runtime and FFI execution, so the script runs the complete workspace test set. Hard-coding percentages would make documentation look current without being reproducible; generated covered/count rows are used instead.

## Consequences, migration, and rollback

After the runtime-boundary, resource-probe, concurrent-ABI, persistent-corpus, Engine-Debug, bind/accept operation-fault, library-wait-cancellation, per-handle C ABI lifecycle-retirement, cancellation-safe engine lifecycle completion, real C ABI request-error redaction, strict pre-dial HTTP request-validation relay handshake-deadline scope, authority-consistent absolute-form Host-forwarding and Connection-nominated hop-by-hop stripping increments (the separate selected development-only mutation smoke changes no measured source), the measured production scope on 2026-12-22 contains 2,082 instrumentable lines, 1,998 covered (95.97%), 3,199 regions with 3,068 covered (95.90%), and 227 functions with 213 covered (93.83%). Breakdown: core 622/627 lines (99.20%) with 846/848 regions (99.76%) and 60/60 functions; runtime 985/1,052 lines (93.63%) with 1,594/1,697 regions (93.93%) and 112/120 functions (93.33%); FFI 391/403 lines (97.02%) with 628/654 regions (96.02%) and 41/47 functions (87.23%). Dev-only testkit measures 1,519/1,647 lines (92.23%), 2,020/2,184 regions (92.49%) and 198/226 functions (87.61%). Branch counters are 0/0 and unavailable. These are local point-in-time observations, not proof that critical paths meet 90%/95% targets or that trajectories are fully covered. A separate development-only selected-core mutation smoke (ADR-0010) killed 17/17 reviewed parser/policy edits once each; it neither changes these counters nor establishes a whole-program mutation score, threshold, broad campaign or CI gate.

Removing the scripts and generated artifacts rolls back only development reporting: production code, ABI, tests and dependencies are unchanged. Once a coverage threshold or exclusion file is introduced, this decision must be revisited in a new ADR rather than silently changing these semantics.

## Verification and review

`python3 scripts/test_q0_coverage.py -v` runs six unit tests. `python3 scripts/q0_coverage.py --output reports/q0-coverage.json` produced the refreshed checked-in report; its SHA-256 is `333eddabebde9765867e6a1d5e76aa1ecf010eb9fde28c13f81ae1d13ecc3de7`. The report records branch counters as unavailable, and the separate Q0 evidence report remains `incomplete` with ten unverified items. Selected-core mutation results are separate evidence recorded in ADR-0010, not an additional coverage metric.

Review this decision before enforcing thresholds, adding exclusions, claiming branch or trajectory coverage, changing the scope rule, replacing the LLVM tools, adding a coverage dependency, or moving measurement into release CI.