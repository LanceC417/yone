English | [简体中文](../zh-CN/testing.md)

# Yone Testing Engineering Standard v1.0

| Item | Content |
| --- | --- |
| Status | Quality baseline finalized on 2026-12-21. This 2026-12-23 calibration distinguishes the frozen v0.1.0 tag, unreleased workspace work, and planned or unverified gates; checking in automation or tests does not mean they ran here |
| Purpose | Without large-scale manual review, early real users, or platform samples, constrain behavioral correctness, safety, performance, and compatibility with reproducible evidence, and reduce logic/code defects and claim drift |
| Companions | [Overall architecture baseline](architecture.md), [Q0 test foundation construction blueprint](test-foundation.md), [Roadmap](roadmap.md), [Compatibility matrix](compatibility.md), [Import and format baseline](import.md), [FFI contract](ffi.md) |
| Current facts | **Calibration snapshot (2026-12-23):** only `v0.1.0` is tagged; later work is unreleased, bounded, and opt-in where applicable. ADR-0022–0026 and 0028–0031 are accepted with explicit limits; ADR-0018–0021 and 0027 remain Proposed. The compiled FFI discovery marker still reports `candidate: true, accepted: false` for the limited additions. Standalone `yone-dns`, `yone-import` and `yone-transport` plus the opt-in pure `full-v2` core have local synthetic tests only; they do not establish runtime DNS or encrypted-upstream integration or real remote interoperability. This calibration asserts no fresh aggregate test count or coverage threshold result; older dated reports are historical. Q0 remains incomplete and has not exited; no independent audit, certification, or production-readiness assurance exists. |

The normative terms "MUST" and "MUST NOT" are mandatory standards; they may be deviated from only through an approved ADR or a time-bounded exception with compensating controls. Target thresholds in this document are admission conditions that MUST be met to enter the corresponding gate; untested capabilities MUST NOT be counted toward them, and when a metric is not met, it keeps its planned status and the result MUST NOT be written as passed.

## 1. Testing is part of the product

| ID | Standard |
| --- | --- |
| TS-01 | Requirements/invariants, implementation, tests, and evidence MUST be bidirectionally traceable. Every [ARC-INV](architecture.md#1-invariants-and-non-negotiable-requirements) has at least one positive or adversarial verification strategy; every declared supported capability and every rejection surface has tests. |
| TS-02 | Correct behavior MUST first be defined by independently specifiable expectations or protocol specifications before the implementation is run; it is prohibited to merely record current output as a golden sample, infer assertions backward from the implementation, or use the same erroneous logic reused by the implementation as the judge. |
| TS-03 | Production behavior changes MUST ship with automated tests; a defect MUST first have a minimal reproduction or an equivalent-fidelity fixture (which MUST NOT leak privacy), and the regression MUST be retained after the fix; new protocols MUST have cross-implementation interoperability evidence and MUST NOT be tested only by "connecting to itself". |
| TS-04 | Generic test code, fixtures, and peer services SHOULD be built as a reusable foundation first; huge scenarios MUST NOT be packed into a single end-to-end script, and a single failure SHOULD be localized to a stage and a unique cause as far as possible. |
| TS-05 | Tests MUST be diagnosable: failures give the scenario, expected/actual values, and key boundary conditions; real credentials/user configuration MUST NOT be printed by default. Secrets are replaced with random sentinels. |
| TS-06 | Coverage is a necessary signal, not proof of correctness. Thresholds MUST NOT exempt critical states/rejection paths; sleeping, busy waiting, empty assertions, swallowed errors, and repeated performance-irrelevant assertions MUST NOT count as effective coverage. |

In a one-person or small-team setting, the author, reviewer, and release-verifier roles are carried out by distinct responsibility steps: write the contract and failing test cases first, then implement; before merging, review against the adversarial checklist; critical protocols MUST be re-reviewed after at least some time or in a different context. Users are not an early QA resource, and "let users test more" MUST NOT replace gates.

## 2. Risk layers and evidence strength

| Risk category | Typical locations | Minimum verification requirements |
| --- | --- | --- |
| R0 Policy/security/data integrity | Rule misjudgment/bypass, capability downgrade, secret leakage, TLS verification, DNS leakage, permissions and lifecycle | Independent oracles/negative adversarial tests, boundaries and races; critical branches explicitly enumerated; manual protocol/threat review; marking as sufficient on line coverage alone is NOT allowed |
| R1 Runtime/concurrency/compatibility | Relay half-close, cancellation/backpressure/counting, snapshot switching, state machines, remote protocols/subscriptions, platform data plane | Controlled fault/resource and concurrency tests, real-protocol interoperability, reference-implementation differential testing, support-matrix/platform real-device-specific tests |
| R2 Configuration/control/diagnostics | Configuration compilation diagnostics, group selection, queries, metrics/events, FFI parameters and error mapping | Positive/negative cases and boundaries, contract tests, property/differential tests; verify absence of side effects and redaction |
| R3 Low-risk auxiliary | Presentation formatting, security-neutral sorting/document generation, internal log decoration | Fast unit tests/snapshots/build checks; errors still MUST NOT be hidden or main-path failures made non-explicit |

Evidence strength, from weak to strong, is: code reading/coverage, self-contained example unit tests, property/model tests or strict negative tests, audited standard vectors/independent-reference black-box differential testing, multi-implementation interoperability, and real-platform end-to-end testing. High-risk claims require correspondingly strong evidence; two wrapper layers around the same implementation do not constitute independent differential testing.

## 3. Test levels and scope of application

| Level | Responsibility/isolation scope | Content that MUST be tested and limitations |
| --- | --- | --- |
| T0 Static/build/supply chain | Formatting, lint, dependency/license/architecture direction, and compilation | Format checks; no unexplained unsafe code or dangerous dependencies; production crates MUST NOT depend on test tooling; platform build failures MUST NOT be treated as passing |
| T1 core unit tests | Pure functions/types; no network, wall clock, or randomness | Positive, negative, and boundary cases for parsing/rules/selection/compilation/diagnostics, table-driven and property-based; failures localize semantics only |
| T2 Component contracts | runtime modules through narrow interfaces and an injected environment, simulating links/time/faults | DNS/cache, dialing, pools, admission, observability, state machines; verify interactions rather than empty-shell mocks |
| T3 Engine simulation/loopback | Single-process real core logic + controlled facilities or loopback | Engine lifecycle, cancellation/resources, stream/datagram semantics, hot reload; loopback cannot prove real NIC/OS permissions |
| T4 FFI/platform bridge | Actual C ABI/NAPI/JNI and other boundaries, JSON/encoding/threads/lifecycle | Valid/invalid input, ABI version, fencing/release/panic isolation, host threads; testing only Rust handshake functions and bypassing the boundary is NOT allowed |
| T5 Protocol interoperability | At least one independent implementation as peer, in both directions | Standard vectors + real handshake/transport/half-close/errors/large messages/odd-sized fragments; cover both Yone client → standard server and standard client → Yone server; multi-protocol chains add actions |
| T6 Black-box differential/historical | Same input/same conditions compared against an independent reference (such as a fixed-version Go mihomo) and deterministic expectations | Configuration parsing/rules/observable network behavior; explain differences, and MUST NOT treat reference bugs, unknown versions, or broad result text as contracts; complete differential testing is a long-term goal (gradually available from S5 onward) |
| T7 Package/host integration | Real compiled artifacts in a host or lifecycle environment | Linking/loading, presence of libraries in the package, process exit/re-entry, stop before uninstall, end-user-observable results; without signatures, one can only verify that unsigned artifacts cannot be installed, and MUST NOT claim end-to-end |
| T8 Real-device platform end-to-end | Actual OS, device/network stack, permissions, access, bridge | Real listening/connections/domain names/certificates/system DNS/VPN/TUN/foreground-background/network switching; proves only the tested device and version, and MUST NOT be extrapolated to all models |
| T9 Benchmarks/long-run stability and failure | Same hardware/same configuration/same load/same skill; distributions and resources | Throughput/tail latency/CPU/RSS/energy/rebuild and failure recovery; MUST NOT report only a single average; performance race wins and losses MUST have reviewable records |

T0–T4 are the daily extensible foundation; T5/T8 are thresholds for protocol/platform claims; T6 provides long-term compatibility calibration rather than binding targets to reference behavior; T9 is optimization/release evidence. When lower-cost levels are unavailable, explicitly record which risks are borne by higher-cost evidence and the cost of reproduction.

## 4. Test design and mandatory test surfaces

### 4.1 Generic test-case skeleton

Each behavior MUST consider at least: **normal**, **boundary** (minimum/maximum allowed, empty, zero, exactly at capacity), **one unit out of bounds**, **rejection/unsupported**, **environment failure** (timeout, connection refused, EOF midway, reset, cancellation), **security-negative** (malformed length/encoding/depth, wrong credentials, wrong identity), and **post-cleanup observation** (resources, counters, subsequent requests). Mechanically writing seven copies is not required; cover these with table-driven/property/fault-injection tests, but applicable surfaces MUST NOT be omitted.

### 4.2 Configuration, policy, and diagnostics

- Each configuration-format feature has tests for valid, invalid, boundary, unknown/misspelled, and positional-diagnostic cases; rule order, first match, fallback/miss, DOMAIN versus subdomain differences, IP/CIDR boundaries, trailing MATCH, group loops, and capability mismatches are verified separately.
- Explanation/preflight and real routing share the decision: the existing plan MUST ensure that the explanation API and inbound execution hit the same rule/generation; prove that prohibited egress is not called using actual interception or an injected transport. Comparing returned strings alone is not sufficient proof.
- Each REJECT/unsupported case MUST assert that there is no implicit dialing, DNS resolution, fallback egress, success response, or out-of-order counting; use an observer/transport double with side effects rather than checking only error text.
- Rules SHOULD include system properties: for example, under the same table input the match order is stable; rejection is consistent with the first-match oracle; modifying a previous-generation configuration does not affect sessions already pinned. When a property fails, shrink it to a fixed counterexample.
- Import MUST cover, per the [Import and format baseline](import.md), "channel → bounded decoding → format adaptation → capability check → preview → atomic save → explicit enable": when the same YAML or share link arrives via paste, file, clipboard, share, QR code, or URL, core/capability expectations MUST be identical; unauthorized or permission-denied cases, over-limit/truncation/multi-layer encoding, multi-code ambiguity, bad lines, URLs containing credentials, and cancellation/failure MUST NOT cause implicit networking, saving, enabling, or dialing. YAML, URI, Base64, and SIP008 MUST use independent specification samples or oracles, and MUST NOT use the production encoder as the expectation; partial imports MUST display discarded content item by item and reject dangling references, and subscription refresh MUST NOT overwrite manually edited profiles.

### 4.3 State, concurrency, resources, and faults

- The state machine MUST enumerate reachable legal transitions and all illegal/contending transitions; inject stop/destroy/repeated start/stale reads at suspension points, and confirm that listeners are not resurrected, tasks are not leaked, and stop completion is not falsely reported.
- Cancellation/timeout/backpressure is triggered with controllable time/scheduling barriers before, during, and after critical awaits, not left to luck with sleep. Cover dialing not yet complete, handshake half-read, relay unidirectional stall, DNS in flight, and full queues.
- Resource assertions include maximum in-flight tasks/queues/buffers, fallback after idle reclamation, and no obvious leaks compared with the baseline; after a limit is set, in-boundary cases succeed normally and exactly-over-limit cases are rejected; checking only "it did not crash in the end" is not enough.
- Error classification/counting satisfies terminal-state mutual exclusion and byte boundaries; FIN half-close, successful empty stream, rejection, protocol error, transport failure, internal fault, cancellation, and forced stop are independent determinations, and MUST NOT all be asserted from one error text.

### 4.4 Protocols and datagrams

- Streams: varying sizes (empty, tiny, crossing/equal to buffer boundaries, large streams), arbitrary fragmentation/coalescing, the full byte domain, simultaneous bidirectionality, peer close ordering, reset, and write blocking; forwarded payloads MUST be byte-for-byte equal.
- Datagrams: boundaries, maximum length/over-limit, consecutive same-destination/different-destination cases, semantics of reordering/duplication where applicable, and explicit failure when boundaries cannot be preserved; testing only byte echo is not enough.
- Proxy protocols: cover in stages greetings/authentication negotiation/request address types (IPv4/IPv6/domain name)/replies/error codes/unsupported commands/malformed frames/length attacks/early close; when capabilities such as UDP associate are supported, test both control-connection and data-flow association/closure.
- Interoperability uses known specification vectors and an independent peer, with each side verifying both directions; reusing a production encoder from the same repository as the test oracle and then claiming verification is prohibited. TLS scenarios test valid certificates/wrong hostname/expired/untrusted/required TLS but plaintext or downgrade received; network simulation does not replace real TLS library integration evidence.
- The planned scope and acceptance conditions for protocols, transports, rules/groups/DNS are governed by the [Compatibility baseline](compatibility.md); each claim fixes the protocol version, mode, transport combination, and independent peer version; outbound, inbound, platform, and extension MUST NOT masquerade as evidence for one another.

### 4.5 Performance testing must be fair

- Fix the commit, build options, compiler version, configuration bytes/rules, hardware/kernel/network conditions, measurement entry points, warm-up, concurrency model, and payload/connection lifetime; state explicitly whether the client and kernel are on the same machine, avoiding testing one locally and the other remotely.
- MUST NOT compare speed using the same batch of unverified output; verify correctness first or concurrently, and mismatched results MUST NOT enter performance releases. Report distributions/errors and resource peaks, with at least repeated rounds under identical conditions, and accounting consistent with the hardware.
- Initial memory/steady-state/peak/per-connection footprint, CPU (including background polling/GC/compression), throughput, first-byte and tail latency, broken-link/reconnection, and long-run stability are each measured under the corresponding load; no single item may replace the overall performance judgment.

## 5. Determinism and test isolation

| Aspect | Standard practice | Prohibited/notes |
| --- | --- | --- |
| Time | Core depends on an explicit clock; unit/simulation tests advance a controllable monotonic clock | Using sleep to wait for background completion; production code hiding the current time so it cannot be reproduced |
| Randomness/IDs | Algorithm or scheduling seed is explicit, fixed by path where necessary, and recordable | Asserting exact order relying on uncontrollable wall-clock time/system entropy |
| Network/DNS | Offline by default; explicit loopback/controlled peer or fake DNS; fixed ports, or ports assigned by the OS and then used | Tests accidentally accessing public network nodes/real user proxies/system DNS; public remote endpoints are only additional integration checks and never the sole regression gate |
| Shared state | Tests independently build state/temporary directories/ports/filesystem namespaces; RuntimeEnv injection isolates them | Depending on execution order, modifying the user's real configuration/keys/system proxy; global singletons leaking counters/configuration |
| Platform/engineering files | Fixed toolchain/lockfile; temporary artifacts are cleanable | Concurrent cargo runs during execution modifying the same target and interfering; ignoring results and checking only that a process exists |
| External or real devices | Isolated environment, minimal data, lifecycle reclamation/service stop and port cleanup | Leaking subscription URLs/accounts/screenshots; manipulating devices or overwriting personal apps without consent |

Concurrency tests do not rely on piling up probabilistic repetitions: one deterministic schedule/suspension barrier covers critical interleavings, and random stress is supplementary. When a test fails, first preserve the seed/input/stage/log summary for reproduction; the failure MUST NOT be masked by simply rerunning until green (see §7).

## 6. Independent verification, coverage gates, and release evidence

### 6.1 Current baseline and target thresholds

| Area | Current recorded status and evidence boundaries (2026-12-23 calibration; no fresh aggregate run) | Gate for the next claim or capability expansion (planned implementation) |
| --- | --- | --- |
| Rust automated tests | `scripts/check.sh` is the local gate for formatting, toolchain declaration, strict Clippy with warnings denied, and locked workspace tests. The manifest declares MSRV Rust 1.88 (raised by the locked DNS/URL dependency graph); exact 1.88 execution is not recorded, and `scripts/check_toolchain.py` expects an exact-1.88 execution report that is not checked in. An older checked-in 1.85 run is historical, not current-MSRV evidence. The recorded ordinary host used rustc/cargo 1.95.0; standard-library Python tools require 3.9+. A gate proves only its actual invocation; this calibration does not report a fresh full run. | CI and release evidence record the exact command, toolchain, commit and result; both declared minimum and ordinary host evidence are kept distinct; failures block the claim. |
| Local Q0 evidence report | The checked-in Q0 report is historical, not a fresh aggregate produced by this calibration; earlier counts are not current results. Q0 remains incomplete and has not exited. Failures must return nonzero; skipped or unverified items never count as coverage, interoperability, or device evidence. | Regenerate after changes; preserve explicit unverified items and do not treat planned thresholds as achieved. |
| Coverage (historical raw-source baseline) | The checked-in raw-source measurement under Rust/Cargo 1.85.0 and LLVM 19.1.7 predates the added libraries and is historical. It includes inline test code and is not production-only coverage of the current eight-crate workspace. No fresh coverage measurement or threshold pass is claimed here. | Measure current sources with a recorded matching toolchain, separate production-only metrics where required, and meet thresholds before making coverage-based claims. |
| Mutation/fault injection (planned; bounded sensitivity smoke only) | No enforced mutation baseline or target is claimed. The checked-in v2 mutation smoke records an older baseline of 199 tests and 51 semantic mutants across the then-present core/runtime/FFI production sources; it is historical local sensitivity evidence, not current eight-crate coverage or proof of absence of defects. | Establish stable tests for critical pure policies and error classification, then target key decisions at the threshold in the testing standard; explain equivalent/untestable mutants individually. |
| Interoperability/differential (planned) | Only bounded local synthetic and loopback evidence exists: legacy loopback behavior, explicit plaintext named-outbound/manual-select tests with synthetic credentials and local peers, in-process reload tests, and local tests for the standalone libraries and pure full-v2 policy module. No real remote peer matrix, encrypted runtime integration, or generalized protocol interoperability is established by those tests. | Each new protocol needs an independent standards-compliant peer in both directions; new configuration/rule capabilities need golden or differential samples with disposition of differences; real-node claims require pinned public specifications, independent implementation, and measured versions. |
| Import/format (planned) | Released v0.1.0 exposes only embedded YAML through the legacy FFI runtime. Unreleased `yone-import` parses already-obtained Clash proxy YAML, share-link lists/single links, Base64 wrappers and SIP008 into typed models in pure offline tests; the CLI and additive FFI expose bounded redacted preview/import-inspection only. No subscription fetch, update, save, QR camera, install, apply, or execution of imported nodes occurs. | Per the import baseline, supply public-specification samples, malformed/out-of-bounds/denied cases and same-core evidence per channel/format. Format success is import evidence only, never protocol interoperability, save, or enablement success; verify QR scanning separately on real devices. |
| Platform (limited historical measurement) | Earlier external HarmonyOS host evidence outside this Rust-only repository was not rerun by this calibration. No client GUI, OS VPN/TUN service, native adapter or other platform is shipped here as verified production support. | Each P0 platform claim must pass its acceptance checklist on real devices; cross-OS simulation or packaging success does not make the real proxy usable. |
| Performance/security (planned) | No current fair benchmark matrix, coverage-gated fuzzing, dependency/security audit closure or certification is claimed. Local bounded tests and input/redaction contracts are not an audit. | Reproducible performance reports and same-condition comparisons; continuous malformed-input and negative testing; per-release dependency/license/secret/log evidence; never present proposed license texts as legal review or completed compliance. |

Coverage exclusions MUST be stored in the repository (planned `.coverage-exclusions` or tool configuration) with path/reason/approval; entire complex modules MUST NOT be marked irrelevant. Generated code/third-party wrappers MAY be excluded for cause, but security and protocol glue that touches boundaries MUST NOT be excluded by default.

### 6.2 Repository gates and CI boundaries

`scripts/check.sh` and `scripts/check-docs.sh` are local reproducible checks; `scripts/check_release.py` with its self-tests checks release/version consistency. The repository defines pinned read-only pull-request CI and a manual artifact-only release workflow, but their presence does not prove they executed on GitHub, and this calibration does not claim a fresh full Cargo run. Reports are dated evidence, not a live dashboard or certification. Future layers remain:

1. Fast layer (every commit): formatting/lint/architecture dependencies, T0–T2, T4 boundaries and FFI that can run automatically, critical property/flakiness regression; failures block declaring completion.
2. Integration layer (pre-merge/scheduled): T3/T5/T7 isolated peers, independent references, fuzz seed regression, coverage reports; quick performance checks only guard against significant regressions, and formal numbers are recorded separately.
3. Release layer (every delivery/platform claim): full matrix, signing/in-package symbols, security/secret redaction scans, target-platform T8, and T6/T9 reports when required; environment/reports are archived and traceable to commit/artifact digests.
4. Major platform items MUST NOT be demanded on every PR but MUST NOT be omitted from acceptance; failures/blocked devices/unsigned artifacts MUST NOT be turned into green, and SHOULD be explicitly marked UNVERIFIED/BLOCKED while blocking the related platform claims.

## 7. Failure handling, exceptions, and anti-drift

- **Flaky is a defect**: When a test is unstable, first reproduce and remove wall-clock/shared-state/race/order dependence; if it truly cannot be fixed immediately, isolate it with an issue/risk/deadline/alternative test, and MUST NOT hide it behind permanent retries. A successful rerun MUST NOT erase the earlier failure record.
- **Do not guess at failure attribution**: A test MUST first falsify the test script/reference before confirming a product bug; after fixing the implementation, keep the failure reproduction. When real evidence is contaminated by privacy/notifications, delete it and do not commit it, retest with a clean sample, and do not fabricate results.
- **Exception (waiver)**: Only a documented temporary exemption: ID, scope/affected contract, why necessary, risk and owner, compensating detection, expiry/cleanup conditions. Permanent waivers MUST NOT be granted for secure defaults, unhandled secret leakage, fabricated success, or irreversible data issues; on expiry, the issue MUST be fixed or escalated to an accepted ADR.
- **Defect severity**: Security/policy bypass/data loss/unavailability are high priority; functional errors/compatibility deviations MUST state affected versions and conditions; false tests/documentation are also treated as product defects. Fixes require regression + synchronized updates to affected contracts.
- **Anti-drift**: Baselines and code are updated in the same commit; [ADRs](adr/index.md) govern architecture/threshold changes, the [blueprint](test-foundation.md) governs foundation construction, and the roadmap only links the standard without redefining thresholds. At each stage exit, re-confirm evidence against this table; when inconsistent, first fix the status or lower the claim, then continue.

## 8. Minimum pre-delivery checklist

- [ ] The change is mapped to requirements/invariants and risk layers; normal, boundary, rejection/unsupported, failure, and cleanup cases all have applicable tests.
- [ ] Test expectations come from an independently explainable oracle; no current output is disguised as a golden sample, and golden-sample updates carry per-difference justifications.
- [ ] Reproducible offline with time/randomness/ports/state controlled; no real accounts/user secrets/external network were accessed (required external checks are marked separately).
- [ ] Critical rejections/failures have no implicit side effects; counting/errors/logs/FFI redaction or stable contracts are verified.
- [ ] Target platform claims are not passed off at the wrong level; unverified items are explicitly marked.
- [ ] Import changes verify channel-independent core semantics, atomic save separated from explicit enable, no external connection when unauthorized, and credential redaction; format recognition is not passed off as protocol or real-device support.
- [ ] Actual commands, results/counts/limitations, and uncovered risks are recorded; coverage, compatibility, and performance are not overstated.
