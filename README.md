English | [简体中文](README.zh-CN.md)

# Yone

Yone is a standalone, independently developed Rust-native network proxy kernel for all major platforms and device classes. Its long-term ambition is to become a preferred kernel across heterogeneous hardware—from constrained devices to mainstream desktops, phones, and servers—and to outperform mihomo in like-for-like, verifiable performance, speed, security, and compatibility with real nodes and subscriptions. Yone is neither “mihomo in Rust” nor a lightweight-device-only substitute.

The project respects mihomo as a mature open-source implementation and an important baseline. It studies that ecosystem through public specifications, public behavior, test vectors, and design records while retaining an independent product and engineering direction. The long-term goal spans mainstream platforms and all device categories; v0.1 is deliberately a limited first validation slice, not the limit of the architecture.

The repository contains the kernel crates, C ABI header, demonstration configuration, verification scripts, and bilingual documentation. It does not ship a client GUI, CLI, system service, or host-specific native adapter; external host applications integrate Yone as separate projects.

## Current status and v0.1 scope

The first delivered slice, v0.1, is a limited functional loopback kernel. Its implemented and verified scope is:

- Strict parsing of the configuration subset `mode` (`rule`/`direct`), `mixed-port`, loopback `bind-address`, `log-level`, and `rules`; `proxies` and `proxy-groups` preserve only names and types for diagnostics.
- Rules `DOMAIN`, `DOMAIN-SUFFIX`, `DOMAIN-KEYWORD`, `IP-CIDR`, and `IP-CIDR6`; IP rules require `no-resolve` and match IP literals only. In `rule` mode the rule list MUST end with a terminal `MATCH` rule; a missing or early `MATCH` is rejected, and implicit direct fallback is forbidden.
- Executable outbounds `DIRECT` and `REJECT` only. A rule that selects a declared proxy is recorded as `unsupported` and rejected; it never falls back to `DIRECT`.
- A loopback mixed listener for HTTP `CONNECT`, plain HTTP `GET`/`HEAD` forward proxying, and SOCKS5 no-authentication `CONNECT`, with connection counts and visible uplink/downlink byte statistics.
- A synchronous pure-rule core, a Tokio asynchronous data plane, and the C ABI v1 boundary. GUI, CLI, and system-service layers are not implemented.

The original v0.1 verification baseline recorded on 2026-12-21 consisted of 18 passing Rust tests—10 pure-core rule integration tests, 4 tests calling the actual C ABI, and 4 runtime loopback end-to-end tests—plus six passing on-device checks performed by an external temporary HarmonyOS host application on a real device running HarmonyOS API 26 (2026-12-21). Through a device proxy, the probe verified HTTP `CONNECT`, plain HTTP `GET`/`HEAD`, and SOCKS5 no-authentication `CONNECT` against the built-in `REJECT` and `DIRECT` paths. It also verified controlled stop, restart, and statistics refresh within that host integration. The temporary host application, its C++ NAPI adapter, native UI, HAP packaging, and device-proxy validation belong to that separate host integration outside this Rust-only repository and are not shipped here; this repository claims neither a shipped HarmonyOS client nor complete HarmonyOS integration. The checks cover only the limited `DIRECT`/`REJECT` slice and provide functional smoke and regression evidence, not proof of a complete protocol stack, a mature full test system, or performance.

**Current recorded status (2026-12-23 acceptance continuation; fresh local candidate evidence recorded; Q0 incomplete).** The accepted v0.1 baseline and original 18-test evidence remain historical records; earlier dated aggregate totals are not restated here as live statistics. This continuation recorded **306 Rust tests passed (0 failed, 0 ignored)** — core 76, runtime 85, FFI 38, testkit 107 — and **161 Python self-tests passed under each of Python 3.15.3 and 3.9.6**; Q0 remains incomplete and has not exited. [ADR-0028](docs/en/adr/0028-dns-responsibility-and-target-preservation.md) (**C1**, DNS responsibility and target preservation) remains a Proposed boundary clarification and pure-core contract. [ADR-0029](docs/en/adr/0029-explicit-manual-select-groups-candidate.md) (**C2**, explicit manual-select groups) remains a Proposed candidate; the earlier runtime-s5 slice recorded 77 passing tests and the current runtime package records **85 passed, 0 failed, 0 ignored**, including two synthetic-loopback manual-select cases and eight new C3 tests. This is bounded local evidence, not a complete matrix, real remote interoperability, acceptance or production readiness. [ADR-0030](docs/en/adr/0030-atomic-config-snapshot-reload.md) (**C3**, atomic configuration-snapshot reload) and [ADR-0031](docs/en/adr/0031-offline-import-preview.md) (**C4**, offline import preview) remain **Proposed**, but now have bounded, default-off Rust-only experimental candidates: explicit `Engine::reload_config` publishes immutable complete snapshots with per-connection pinning, and pure `preview_config_bytes` returns a sanitized offline semantic preview against an optional explicit baseline. Neither adds FFI, CLI, file watching, signals, automatic apply or production enablement, and neither is accepted. **A4** `scripts/check_toolchain.py` checks the declared MSRV Rust 1.88 against locked dependency metadata and the scoped bilingual policy; an earlier isolated toolchain (**rustc/cargo 1.85.0**, 306 passed) is retained as historical evidence in [reports/msrv-1.85-execution.json](reports/msrv-1.85-execution.json); the raised 1.88 floor is unverified at the exact minimum and the ordinary host toolchain is recorded as 1.98.1. No candidate changes the accepted baseline or authorizes production use.

Not implemented in the accepted baseline: production remote proxy protocols or authentication, UDP, DNS, GEOIP, `RULE-SET`, TUN/VPN, automatic hot reload/file watching/signals, a control REST API, user-facing file/paste/clipboard/share/QR import, share-link parsing, and subscription fetching or refresh. C1 adds no runtime DNS; C2 is an unaccepted explicit manual-select candidate; C3/C4 are unaccepted, default-off, Rust-only experimental candidates, so none turns these into accepted capabilities. The protocol, transport, rule, group, DNS, and import baselines describe planned compatibility scope and acceptance criteria, not accepted features. Q0 remains incomplete: there is no complete Q0 exit. Still missing or unverified include real remote protocols and authentication, dynamic DNS behavior, broad OS/resource probes and rollback matrices, real-clock exact-boundary timing, continuous fuzzing, clean-host CI, release/device revalidation, production-only coverage and enforced thresholds. A **fresh local raw-source coverage baseline** for this continuation is recorded in [reports/q0-coverage.json](reports/q0-coverage.json): exact MSRV Rust/Cargo 1.85.0 with matching rustup LLVM tools 19.1.7 exited 0 with no LLVM diagnostics; raw `crates/*/src` aggregate lines are core 98.78% (1535/1554), runtime 91.97% (3162/3438), FFI 94.85% (645/680), production-scope aggregate 94.18% (5342/5672), dev-only testkit 94.29% (1683/1785). The active host Rust 1.95.0 / LLVM 22.1.2 measurement with matching LLVM 22.1.2 tools was refused because `llvm-cov export` reported `warning: 94 functions have mismatched data` despite exit 0. These raw trees include inline `#[cfg(test)]` modules (`preview.rs`, `outbound.rs` and inline `snapshot_tests.rs` included) and make no production-only subtraction; branch counters are unavailable, thresholds are unverified, and candidate synthetic-loopback tests do not establish real remote interoperability or production readiness.

## S5 candidate records for owner review (Proposed — not accepted)

The S5 candidate code and review records are present in this main working tree through [ADR-0023 to ADR-0031](docs/en/adr/index.md). Those records are Proposed, not accepted baseline decisions. The v0.1 status and evidence above remain the delivered baseline and its historical record; candidates do not rewrite them or authorize production use.

Only the exact top-level opt-in `s5-outbound: named-tcp-v1` enables strictly validated `http` (plain HTTP `CONNECT`, with optional Basic proxy authentication) or `socks5` (no-authentication, or RFC 1929 username/password) upstream nodes over plain TCP. Absence or `null` preserves the legacy declaration-only behavior. Separately, under [ADR-0029](docs/en/adr/0029-explicit-manual-select-groups-candidate.md), a companion exact opt-in `s5-select: manual-select-v1` is recognized only with the exact `named-tcp-v1` profile; it is a Proposed candidate core policy for deterministic explicit manual-select groups resolved to one validated named endpoint, not automatic group selection. The candidates provide no TLS to the upstream proxy, UDP, health probing, automatic selection, proxy-group failover or fallback, or retry; a named-outbound failure never becomes `DIRECT`. Loopback verification uses synthetic credentials only. ADR-0027 records only a proposed future TLS and upstream-authentication trust boundary: it is not an implemented TLS feature or a complete `Y-P01` claim.

The other proposals cover additive C ABI capabilities (ADR-0024), named-outbound statistics and handshake accounting (ADR-0025), non-blocking observation teardown and retired-worker accounting (ADR-0026), the TLS/upstream-authentication boundary (ADR-0027), DNS responsibility and target preservation (ADR-0028, C1), explicit manual-select groups (ADR-0029, C2 candidate), atomic configuration-snapshot reload (ADR-0030, C3 experimental Rust-only candidate), and offline import preview (ADR-0031, C4 experimental Rust-only candidate). The linked records are authoritative for their exact scope, implementation evidence and limitations; all remain Proposed.

Candidate verification was run in this main worktree against the production code paths using synthetic credentials and local loopback peers only; it establishes neither real remote interoperability nor production readiness and does not exit Q0. From the repository root, with dependencies pre-provisioned offline and an isolated target directory, the local candidate checks include:

```bash
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-/tmp/yone-s5-candidate-target}"
bash scripts/check-docs.sh
bash scripts/check.sh
cargo test --workspace --locked --offline  # workspace suite
python3 scripts/q0_report.py --output reports/q0-report.json  # final local Q0 evidence report
bash scripts/s5_named_demo.sh  # macOS: offline loopback C ABI demo; synthetic data only, saves a sanitized transcript
cargo test --locked --offline -p yone-core --test s5_named_outbound
cargo test --locked --offline -p yone-runtime --test s5_named_outbound --test s5_named_plain_http --test s5_observer_exit --test s5_observer_exit_registry
cargo test --locked --offline -p yone-ffi --test s5_named_ffi
cargo build --locked --offline -p yone-ffi --lib
sh crates/yone-ffi/tests/c_host/run_s5_named.sh "$CARGO_TARGET_DIR"  # macOS C host regression
```

If pre-provisioned offline dependencies live outside the default Cargo cache, also export `CARGO_HOME` to that cache. The C host runner currently links only on macOS. Earlier dated local verification snapshots, including bounded smoke results, remain historical records. This continuation recorded 306 Rust tests passed and 161 Python self-tests passed under each of Python 3.15.3 and 3.9.6; Q0 remains incomplete. The freshly generated Q0 report distinguishes gates executed by its invocation from checked-in local evidence: the current coverage gate audits the checked-in fresh raw-src measurement digest, source inventory and recomputed metrics without rerunning coverage, while explicit unverified non-claims remain. A failed integrity gate exits nonzero; an honest `incomplete` result is not a Q0 exit or coverage claim. A clean bounded smoke establishes only that its finite scope observed no listed failure or survivor. Reported candidate results never imply acceptance: those ADRs remain Proposed.

## Repository layout

| Path | Contents |
| --- | --- |
| `crates/yone-core/` | I/O-free and Tokio-free configuration, rule evaluation, and policy decisions. |
| `crates/yone-runtime/` | Connection lifecycle, timed handshakes and dialing, relay, and connection/byte accounting. |
| `crates/yone-ffi/` | C ABI implementation, handle registry, embedded Tokio runtime, and public header `crates/yone-ffi/include/yone.h`. |
| `configs/demo.yaml` | v0.1 loopback demonstration configuration with built-in `DIRECT`/`REJECT` rules only; it contains no real nodes or credentials. |
| `scripts/` | Format and test checks, the documentation gate, the local Q0 evidence-report generator, bounded parser-fuzz runner, selected-core mutation-smoke runner, independent semantic-oracle runner, live independent-peer interoperability runner and local coverage-baseline aggregator with their self-tests, and the optional OHOS cross-compilation wrapper. |
| `docs/en/` | Authoritative English technical documentation. |
| `docs/zh-CN/` | Complete official Simplified Chinese translations. |

## Build and verification

Run these commands from the repository root. Building and testing requires Cargo and Rust 1.88 or later (edition 2021). The declared MSRV is Rust 1.88, read from `Cargo.toml`; the toolchain check requires active rustc/cargo to be at least that version and reports their actual versions, without requiring historical records to name them. For the raised 1.88 floor, exact-minimum execution remains unverified here. Before the DNS/URL dependency uplift, an earlier isolated-toolchain baseline was recorded on 2026-12-23: rustc/cargo 1.85.0 passed `cargo test --workspace --locked --offline` (306 passed, 0 failed, 0 ignored); see [reports/msrv-1.85-execution.json](reports/msrv-1.85-execution.json). The ordinary host verification on 2026-12-22/23 used rustc/cargo 1.95.0 (rustc LLVM 22.1.2); that is recorded evidence, not a requirement on the active toolchain. The standard-library Python tooling requires Python 3.9 or later; compatibility was exercised with Python 3.9.6 and 3.15.3 (161 self-tests each). Optional local coverage measurement additionally needs installed `llvm-profdata` and `llvm-cov` whose LLVM major version matches the active rustc; mismatched tools and successful-tool LLVM warnings fail explicitly without writing a baseline. Matching tool runs are recorded as follows: Rust 1.85.0 + LLVM tools 19.1.7 produced the fresh raw-src baseline; active Rust 1.95.0 + LLVM tools 22.1.2 was refused on `warning: 94 functions have mismatched data`. The optional OHOS cross-compilation requires a HarmonyOS native SDK containing `aarch64-unknown-linux-ohos-clang`; set `OHOS_SDK_NATIVE_ROOT` when the SDK is not in the script default location. Cross-compilation emits only the Rust static archive; a separate host links it into its own native bridge.

```bash
bash scripts/check.sh        # rustfmt, MSRV declaration, strict clippy and all Rust tests
bash scripts/check-docs.sh   # bilingual structure, links, public-context and public C-header path gate
python3 scripts/q0_report.py --output reports/q0-report.json  # local Q0 evidence report
python3 scripts/q0_interop.py --output reports/interop-smoke.json  # bounded live independent-peer loopback smoke
python3 scripts/q0_semantic_fuzz.py --output reports/semantic-fuzz.json  # independent semantic-oracle offline campaign
python3 scripts/q0_coverage.py --output reports/q0-coverage.json  # measured local coverage baseline
python3 scripts/q0_mutation.py --output reports/mutation-smoke.json  # selected core mutation smoke
bash scripts/build-ohos.sh   # optional: cross-compile libyone_ffi.a for AArch64 OHOS
```

The first two commands verify this repository. The report command reruns local rustfmt, Rust tests, documentation structure, the standard-library runner self-tests, and five bounded smokes (parser mutation, semantic policy, live loopback, persistent corpus and selected-workspace mutation). It writes JSON that distinguishes gates executed by its invocation from checked-in evidence and explicit unverified items; the coverage gate audits the checked-in locally measured fresh raw-src baseline digest, self-consistent toolchain, current source inventory and recomputed metrics without rerunning coverage, and never promotes raw-src to production-only. A failed integrity gate exits nonzero; an honest `incomplete` result is not a Q0 exit or coverage claim. A clean bounded smoke only means its finite campaign observed no listed failure or survivor. This continuation recorded 306 Rust tests passed and 161 Python self-tests passed under each of Python 3.15.3 and 3.9.6; Q0 remains incomplete. The coverage command runs workspace tests under Rust LLVM instrumentation with matching installed `llvm-profdata`/`llvm-cov`; strict diagnostics reject toolchain mismatch, malformed evidence and successful-tool warnings such as mismatched data.

## Developer quickstart and local closed loop

A minimal, loopback-only embedding example lives at [crates/yone-runtime/examples/local_gateway.rs](crates/yone-runtime/examples/local_gateway.rs). It is a developer example, not a production daemon or an accepted public control interface. It rejects non-loopback bind addresses, never prints the supplied configuration or credentials, prints the actual mixed listen address after explicit start, and performs explicit graceful stop after one newline or EOF on stdin:

```bash
cargo build --locked --offline -p yone-runtime --example local_gateway
cargo run --locked --offline -p yone-runtime --example local_gateway -- /path/to/synthetic.yaml
```

The one-command real-client check uses the installed `curl` as a traffic client and two independently written Python standard-library upstream processes (authenticated HTTP CONNECT and authenticated SOCKS5). It covers plain HTTP, HTTP CONNECT and SOCKS5 inbound through each named upstream to a self-hosted target, then stops only the HTTP upstream and verifies failed requests reach neither the target nor the alternate upstream while the SOCKS route stays healthy. It uses synthetic credentials and loopback only; these self-authored peer processes are **not third-party interoperability evidence** or production TLS. Its sanitized summary is printed and may be written outside public reports with `--output`:

```bash
python3 -B scripts/yone_local_closed_loop.py --output /tmp/yone-local-closed-loop.json
```

The developer example uses only baseline Rust runtime behavior plus the still-Proposed experimental named-outbound/manual-select candidates; it does not accept any ADR, expose C3/C4, enable TLS, or change ABI v1. A passing local loop does not establish that Q0 has exited or that S5 is ready for production.

## Documentation

English documents are authoritative technical specifications; the Simplified Chinese documents are complete official translations with equivalent structure and normative meaning. Each document starts with a language switch. The [bilingual glossary](docs/en/glossary.md) records term renderings and stable identifiers.

- [Architecture baseline v1.0](docs/en/architecture.md) — system boundaries and dependency rules, invariants, configuration and routing flow, lifecycle, DNS design, FFI, security, resources, and change constraints.
- [Compatibility and protocol support baseline v1.0](docs/en/compatibility.md) — claim conventions, the measured v0.1 slice, `Y-P01`–`Y-P24` compatibility dimensions, planned B1–B4 protocol/transport batches, inbound/rule/group/DNS scope, acceptance, and capability addition or retirement.
- [Testing engineering standard v1.0](docs/en/testing.md) — risk tiers, `T0`–`T9`, case design, determinism, coverage and mutation targets, and release evidence.
- [Q0 test foundation blueprint v1.0](docs/en/test-foundation.md) — planned injection interfaces, testkit modules and in-memory network/clock/fault capabilities, `QF-01`–`QF-10` dependencies, and exit criteria.
- [Development roadmap](docs/en/roadmap.md) — stage order from foundations to the host-application/HarmonyOS probe slice and later planned stages, with exit criteria and change discipline.
- [C ABI v1 and FFI contract](docs/en/ffi.md) — header, JSON invocation and return envelope, methods and data, ownership and limits, and host adapter responsibilities.
- [Configuration import and format compatibility baseline](docs/en/import.md) — planned import channels, YAML/URI/Base64/SIP008 and share-link/subscription formats, local QR processing, preview, atomic save, explicit activation, and staged acceptance.
- [Architecture Decision Records](docs/en/adr/index.md) — ADR process, template, baseline index, and decisions that change architecture, contracts, or gates.
- [Bilingual glossary](docs/en/glossary.md) — normative keywords, stable terms and identifiers, and Chinese renderings.

## License and independence

Workspace metadata provisionally designates the license as `MIT OR Apache-2.0`. This designation is provisional, not a final licensing decision or a substitute for license texts; formal release is contingent on the project owner confirming the license and adding the complete license texts.

The implementation is independently written and contains no source code from mihomo or Clash. Study of mihomo relies on public specifications, public behavior, test vectors, and design records rather than copying GPL source. Interoperability with YAML configuration formats and proxy protocols grants no rights to third-party trademarks. No target-market trademark search has been completed for Yone.
