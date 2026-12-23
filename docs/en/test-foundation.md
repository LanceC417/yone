English | [简体中文](../zh-CN/test-foundation.md)

# Yone Q0 test foundation blueprint v1.0

| Item | Content |
| --- | --- |
| Status | Factual calibration 2026-12-23: only `v0.1.0` is the tagged, limited loopback baseline. Unreleased work includes bounded opt-in plaintext named outbounds/manual selection, atomic in-process reload, additive FFI inspection/reload and the CLI. ADR-0022–0026 and 0028–0031 are accepted with explicit limits; ADR-0018–0021 and 0027 remain Proposed. Standalone `yone-dns`, `yone-import`, `yone-transport` and the pure opt-in `full-v2` core have local synthetic tests only, not runtime integration or production claims. No fresh aggregate test totals or coverage pass is asserted; checked-in reports are dated historical evidence. Exact Rust 1.88 minimum-toolchain execution is not recorded. Q0 remains incomplete and has not exited; no independent audit, certification or readiness guarantee is claimed. |
| Goal | Turn "many tests" into a buildable, deterministic test foundation: trustworthy code, independently verified protocols, controllable failures, traceable evidence, and no reliance on users as QA early on |
| Baseline | [Overall architecture](architecture.md), [Testing engineering standard](testing.md), [Roadmap](roadmap.md) |

This document defines how to build the foundation; it does not define a second set of quality gates, and thresholds are in the testing standard. Q0 comes first to give later rapid expansion into remote protocols, DNS, subscriptions, and multiple platforms reliable verification methods, not to make feature work wait until the test framework is refined without limit. First build the minimal seams and fixtures actually needed by existing slices; add facilities for new protocols according to their risk. Host, NAPI, and UI adapter work is outside this Rust-only repository; the references here describe integration peers and evidence boundaries.

## 1. Current real starting point and constraints that must be solved first

- At the original v0.1 baseline recorded on 2026-12-21, 18 Rust tests passed (10 core, 4 runtime loopback, 4 FFI); an external temporary HarmonyOS host integration outside this Rust-only repository provided six checks on physical devices, not rerun here. That starting record and older dated reports are historical; this 2026-12-23 calibration does not restate later aggregate totals or coverage as current evidence. The tagged baseline remains unchanged; unreleased bounded additions, standalone libraries and pure full-v2 policy models are scoped as above. Q0 remains incomplete and has not exited. These finite local results do not establish broad OS faults, real-clock boundaries, real remote protocols, enforced coverage/mutation thresholds, production-only coverage or clean-host/device revalidation.
- Earlier increments added actual-`TokioEnv` malformed-input/bind/observer/cancellation boundary cases, three real C ABI concurrency cases, seven `ProbeEnv` task/timeout-future lifecycle cases and an 18-self-test persistent parser-corpus runner. The FFI concurrency cases cover isolated concurrent distinct configurations, mixed/malformed registry traffic without handle leaks, and concurrent status/explain/repeated stop on a shared started runtime; an exhaustive same-handle lifecycle race matrix is not claimed. `ProbeEnv` observes instrumented futures, not OS threads, descriptors, socket buffers or DNS permits; fault decoration remains development-only. The corpus runner completed 8 fixed-seed batches of 512 generated rounds plus 11 curated recipe replays (4,107 checks) without an observed finding; synthetic failure/minimization/state tests validate tooling only. The existing independent semantic-policy oracle checked 64 generated valid configurations and 7,729 requests without mismatch. Development-only `interop_host` and the standard-library `scripts/q0_interop.py` runner (8 self-tests, ADR-0008) execute four bounded IPv4 loopback cases through production `Engine` with independently implemented Python HTTP/raw-echo peers and ordinary HTTP/raw/SOCKS5 clients: HTTP GET forwarding, HTTP CONNECT echo, no-auth SOCKS5 CONNECT echo and rejected CONNECT with no forwarding. Fresh OS-random credential sentinels stay out of captures, host stdout/stderr and reports while fresh ordinary business identifiers remain observable. Three default-build runs produced the same report. These are finite loopback or generated-input campaigns, not remote protocol implementation, sustained fuzzing, exhaustive oracles, broad/platform interoperability or proof of absence.
- At the baseline, `yone-runtime` reached Tokio globally and production held a process-level FFI host runtime and handle table. The initial increment moved engine clock, timeouts, TCP bind/accept/connect, name resolution and task ownership behind explicit `RuntimeEnv`, with `TokioEnv` as the production default and `Engine::with_env` for an explicit environment. The FFI registry remains only a handle table and its host runtime only drives async operations. Production MAY reuse executors, but engine clock, network, policy generation and budgets MUST come from explicit environment dependencies, never global statics or test switches; production connections MUST NOT be wired to a fake resolver by default for testability.
- Test doubles verify only the contracts they faithfully simulate; fast in-memory streams are not equivalent to real kernel networking or cryptographic libraries. Real loopback, independent peers, and physical-device evidence fill the gaps per T5/T8 in the testing standard.

Calibration record (2026-12-23): earlier bounded verification campaigns—including deterministic and Tokio adapters, manual clocks, admission limits, observations, panic containment, ABI concurrency, corpus replay and development fault injection—remain dated historical evidence for the slices they exercised. They do not establish exhaustive race freedom, complete protocol conformance, real remote interoperability, production-only coverage, or completion of Q0. The released tag remains `v0.1.0`; unreleased additions have local tests for their stated limits only. Current claims must cite the actual command/toolchain/report at their commit; no aggregate totals or coverage thresholds are asserted as freshly achieved by this calibration.

## 2. Injection boundaries and dependency direction (target)

```mermaid
flowchart TB
    HOST["Application/production entry<br/>external host integration outside this repository, future CLI/services"] --> FFI["Thin bridge: C ABI / NAPI, etc."]
    FFI --> RT["yone-runtime<br/>policy calls, sessions, dialing, DNS orchestration"]
    CORE["yone-core<br/>pure configuration/decisions, no I/O"] --> RT
    RT --> ENV["Explicit RuntimeEnv<br/>clock and waiting, transport/resolution capabilities, bounded task resources, observational output"]
    ENV --> PROD["Production adapters<br/>Tokio/OS networking, real DNS, actual timing and OS entropy"]
    TEST["yone-testkit (dev/test dependencies only)<br/>manual clock, in-memory network, scripted servers, faults, probes"] --> RT
    TEST --> ENV
    TEST -->|"optional alternative"| LOOP["Real loopback / independent implementation / thin real-device probe scripts<br/>as upper-layer integration peers"]
```

- `yone-testkit` MUST be a development/test-only crate or isolated module. Production binaries MUST NOT link it by default, MUST NOT have extra control methods such as `runtime.test_fault`, and MUST NOT depend on business behavior that exists only under `cfg(test)`. Production crates MUST NOT depend on testkit.
- Tests change external dependencies, resources, or diagnostics, not the real routing code: the in-memory network runs the same `Engine`, rules, session orchestration, and protocol state machines, replacing only their environment ports. A second simplified test-only engine MUST NOT masquerade as integration verification.
- Injection interfaces are defined inside runtime or in a pure contract crate and follow least privilege; internal planning structures, locks, and buffer layouts MUST NOT be prematurely hardened into a stable public Rust API. FFI-facing enums and JSON MUST NOT expose the test-provider identity.
- Production and test implementations MUST both satisfy the same contract; contract tests MUST run against both implementations (with additional real loopback/platform checks for production) so that in-memory doubles do not become more permissive than real adapters.

## 3. Environment Ports: Fix Semantics Before Building a Framework

| Capability | Target contract / ownership | Prohibitions and verification focus |
| --- | --- | --- |
| Scheduling / task supervision | The host or environment provides the ability to run async tasks; the engine owns the task tree, admission budgets, and cancellation tokens, and MUST NOT spawn work outside that supervision | Abnormal task exit, a host runtime that has already shut down or been destroyed, repeated stops, and tasks dropped without anyone awaiting them MUST all fail explicitly or be diagnosable |
| Clock / waiting | Core pure logic uses the supplied monotonic instant/deadline/remaining duration; async timeouts and retry waits use environment time. Tests can advance to the next deadline and release waiters exactly | The engine core MUST NOT determine timeout/retry semantics through hidden `SystemTime` (certificate validity is verified by the TLS library and kept separate); real loopback timing remains a non-deterministic integration item |
| Transport / dialing | Minimal capabilities: establish a bounded TCP byte connection to an IP/domain, send and receive UDP datagrams, and explicitly close/cancel; addresses, connection results, backpressure, and OS error attribution are observable | In-memory links MUST respect write-full backpressure, half-close direction, reset, and cancellation; they MUST NOT drop data immediately or ignore close. DNS MUST be supplied explicitly by the resolution port; connectors MUST NOT perform implicit system resolution |
| DNS capability | Receive typed queries and context from policy/resolution routing, return records/TTLs/errors, and support cancellation; tests record query intent and actual sends | No implicit system-resolution fallback; track the source and errors of every query; attacker data MUST NOT be treated as environment instructions |
| Resource budgets | Admission permits, bounded queues, and task/network-buffer/resolution concurrency budgets are explicit objects; observations read from the same real budgets | Thresholds MUST include units and scope; cancellation MUST NOT return a permit twice or leave a permit usable after use; any permits or tasks left after a test MUST be locatable as leaks |
| Output / observation | Metric ingestion and policy-filtered event/log sinks; queues are bounded; production and test share redaction types | Whether log files are enabled MUST NOT change decisions or block; dropped events MUST be counted; tests MUST NOT mask production backpressure with unbounded sinks |

**Cryptographic randomness is not a replaceable test toy.** The OS CSPRNG, nonces, and key generation used by TLS/QUIC/authentication are the responsibility of mature libraries; production MUST NOT provide an "inject arbitrary RNG" entry point for testability. Tests use pre-generated test certificates/key pairs, isolated in-memory key objects, and reproducible protocol scripts. If a protocol test needs to control only non-security randomness such as retry jitter, it MAY use a separately named injection point, which MUST NEVER be mixed with the cryptographic random source.

**Timing and mechanism priorities:** First use Tokio's supported controlled runtime and explicit paused advancement to make real async I/O, timeouts, and cancellation deterministic; do not rush to build a custom executor or timer wheel. The requirement is that auto-advance never masks races, every advance and wake is triggered explicitly by tests, and no result relies on a bare `sleep`. If measurements show that some waits cannot be controlled reliably or that integrations cannot be driven, extract a minimal `Sleep`/`Deadline` abstraction and write an ADR; monotonic instant and deadline calculations in core remain pure functions.

**Phasing of transport abstractions:** Q0 fixes only the minimal interfaces and lifecycle for the TCP connections, byte streams, and datagrams already in use; it MUST NOT prematurely define a universal trait for dozens of grouping, multiplexing, multi-destination, or back-to-back protocols. When real remote protocols (stream/TLS/QUIC/mux) arrive, extend capability declarations such as Link/Stream, preserve cancellation, boundary, and connection-isolation contracts, and update tests and ADRs together.

## 4. Minimal testkit modules and ownership

```mermaid
flowchart LR
    SC["Test scenarios/data tables"] --> H["Harness<br/>isolated environment, phase advancement, assertions, cleanup"]
    H --> E["Real Engine / protocol state machines"]
    H -->|"drives and inspects"| ENV["Controlled RuntimeEnv"]
    ENV --> CLK["ManualClock<br/>deadlines, timers, advancement"]
    ENV --> NET["MemoryNetwork<br/>endpoint namespace, virtual streams, datagrams, programmable peers"]
    ENV --> DNS["DnsStub<br/>record table, upstream observation, delay/faults"]
    ENV --> BUD["Resource admission and observation collection"]
    H --> FAULT["FaultPlan<br/>one-shot/repeated injection and exhaustion diagnostics"]
    FAULT --> NET
    FAULT --> DNS
    FAULT --> CLK
```

Names and Rust module boundaries are implementation suggestions, not a published API. Deliver each part when the first Q0 consuming scenario requires it; test helpers for the same capability SHOULD be placed in reusable testkit and MUST NOT be copied into each test case.

### 4.1 Deterministic environment bundle

- Each harness MUST create an independent clock, address space, DNS table, budget, observation collector, and task scope; mutable global state MUST NOT be shared. Two engines or two environments can be created in the same process to prove that connections, DNS, configuration, and statistics do not cross-talk.
- The manual clock MUST at least support reading elapsed monotonic time, registering/cancelling deadlines, finding the nearest deadline, advancing by a fixed amount or to the next deadline, and releasing exactly the waits that are due. Deadlines at the same instant MUST be ordered by an explicit rule (for example, registration sequence number); after one advance, tasks MAY proceed to the next explicit pause point; background triggering via wall clock MUST NOT occur. Deadline boundaries MUST be verified with "one unit before, exactly at, and one unit after".
- Task advancement MUST distinguish between: no ready work remains and only virtual events are awaited; an unexpected busy loop or real blocking wait remains; and active I/O remains. If stuck, it MUST report the awaited object or most recent phase instead of waiting indefinitely until a test timeout.

### 4.2 In-memory network and scripted peers

- An endpoint is identified by a controlled hostname/IP, port, and harness namespace; only after registration can a listener be declared ready and accept connections; connecting to a nonexistent endpoint has rejection semantics. Test scripts can inject programmable TCP servers (read requests, delayed/segmented responses, invalid frames, active FIN/RST) and datagram peers without forcing every test to write its own threaded server.
- Byte-stream simulation MUST model bounded bidirectional buffers, backpressure, blocking when full, FIN half-close, reset, and cancellation; closing the write side MUST NOT discard unread data; after the read side closes, peer writes MUST receive an explicit disconnect; cancellation MUST release both ends and wake waiters. These semantics MUST be verified directly against the double itself by independent contract tests.
- Datagram simulation MUST preserve packet boundaries and the size limit and route datagrams by address to the destination endpoint; it supports configured loss, duplication, reordering, and delay. Enable it only when UDP capability is needed; packet-loss semantics MUST NOT be applied to TCP tunnels.
- The simulation MUST support replacing outbound upstreams (simulated nodes to test Yone dialing/handshaking), as well as inbound clients and direct targets (to test Yone inbound/forwarding). Programmable proxy peers SHOULD derive expectations from protocol specifications and MUST NOT import an oracle from production encoders; when real TLS is needed, first use the production library with test certificates over in-memory transport or loopback, and use an independent peer implementation when necessary.

### 4.3 DNS double and leak observation

- Explicitly configure records such as A/AAAA/CNAME by name/type, along with TTLs and errors (NXDOMAIN/SERVFAIL/timeout/malformed); track the logical call and actual outbound target of every query; support multiple explicit upstreams, each with its own behavior.
- Assertions MUST go beyond returned addresses: REJECT, no-resolve-only rules, and passthrough of remote targets MUST NOT produce prohibited resolution; cache hits and negative-cache invalidation MUST result in exactly zero redundant queries; when resolution is required, only the upstream selected by the prescribed route may be contacted.
- The host `getaddrinfo` MUST NOT be used as an environment double; system/upstream resolution in production adapters is tested separately through an independent network namespace or black-box peer. Leak tests can prove only that controlled paths enforce constraints; they MUST NOT be described as proving absolute zero leakage on arbitrary OSes.

### 4.4 FaultPlan, resource probes, and secret sentinels

- **Point fault injection**: Inject faults at specified locations, such as connection refusal or timeout, immediate disconnect after connect, read/write failure or EOF at the Nth byte, a half-handshake frame, a slow or malformed DNS packet, task cancellation, and timer boundaries; match by rule and count, and record hits and exhaustion. If an expected fault never occurs, the test MUST fail to avoid false coverage.
- **Resource observation**: Read current/peak permits, queued and active sessions/tasks/byte buffers from the real budgets; after stopping and releasing all handles, assert that permits are restored, listeners are released, and no owned tasks remain. Tests only read or control the injected environment and MUST NOT directly tamper with internal counters to fake a pass.
- **Data-safety testability**: Each run generates in-memory-only random sentinels and places them in configured passwords, authentication headers, subscription URL query/path segments, and test-certificate private-key markers; it then collects returned JSON, errors, logs, events, and `Debug`/summary output and searches for the sentinels. Failure output MUST NOT echo sentinels. Tests MUST also include ordinary business strings so that redacting everything cannot cause leak tests to pass falsely. Production release builds MUST NOT include compiled sentinels or test entry points.
- **Consistency and limitations**: Fault doubles cover only modeled failures; real OSes may also produce combinations of partial writes, backpressure, and error codes. Test those separately through shared contract tests and real loopback. In-memory tests MUST NOT be claimed to prove kernel performance, TUN, permissions, or energy behavior.

## 5. Work packages, dependencies, and completion criteria

A work package includes necessary production structure adjustments and verification; it does not mean writing all business logic first and then adding tests. A completed package MUST have runnable test/report evidence outside this document and an updated Timeline; unfinished work stays pending, and a written plan MUST NOT be counted as coverage.

```mermaid
flowchart LR
    Q1["QF-01 Environment seams and baseline"] --> Q2["QF-02 Time and cancellation"]
    Q1 --> Q3["QF-03 Minimal stream/datagram contracts"]
    Q1 --> Q6["QF-06 Pure policy properties and boundaries"]
    Q1 --> Q7["QF-07 FFI/bridge boundaries"]
    Q2 --> Q5["QF-05 Lifecycle/resources/observability"]
    Q3 --> Q4["QF-04 Virtual network/DNS/faults"]
    Q4 --> Q5
    Q1 --> Q8["QF-08 Secret/diagnostic integrity"]
    Q5 --> Q9["QF-09 Fuzzing/interoperability seeds"]
    Q6 --> Q9
    Q2 --> Q10["QF-10 Gates/reports and documentation calibration"]
    Q5 --> Q10
    Q7 --> Q10
    Q8 --> Q10
```

| Work package | Required deliverables | Exit/acceptance criteria |
| --- | --- | --- |
| QF-01 Environment seams and baseline | The engine obtains timing/networking/resolution/budgets/scheduling only through an explicit environment; production adapters connect to real resources; the global FFI table acts only as a handle resource. Record the existing 18 tests and real-device evidence and explicitly preserve them. | Two environments run independently without cross-talk; production paths have no test-only branches or new FFI test commands; existing tests and real-device re-verification do not regress, and the ABI is not broken; gaps are listed explicitly rather than faked through injection. |
| QF-02 Time and cancellation | Pure computation takes monotonic instants/deadlines; async timeouts and retries can be advanced and cancelled under control; verify cancellation boundaries for external library and network waits. | Boundaries cover one unit before, exactly at, and one unit after; multiple timers at the same instant; no firing after cancellation; tasks do not hang because of the sleep strategy; deterministic suites do not use bare `sleep` for synchronization; control-mechanism details have measurement notes or a necessary ADR. |
| QF-03 Minimal stream/datagram contracts | First implement the TCP byte streams/connections currently needed: Reader/Writer boundaries, write-full backpressure, FIN/half-close, reset, cancellation, and error normalization. Before the first datagram feature enters, the datagram contract and adapters MUST be added; testing MUST NOT wait until the feature is complete. | Production adapters and in-memory doubles each pass the same independent contract suite; doubles MUST NOT pass because of lenient early EOF, swallowed cancellation, or unbounded buffering; errors MUST NOT masquerade as success. |
| QF-04 Virtual network and scripted peers | Listener registration and rejection of connections to nonexistent endpoints; programmable HTTP/proxy/raw peers; DNS records/TTLs/errors and query observation; position-based fault plans and exhaustion diagnostics. | The real engine can be driven offline to construct refusal/direct/remote/handshake-failure/slow-peer/leak paths; faults actually hit; no dependency on the public internet, user DNS, or user proxy configuration; doubles themselves pass contract tests. |
| QF-05 Lifecycle, resources, and observability | Start/stop/destroy and task ownership with rollback; permits/queues/buffers/sessions visible; terminal states and byte counts consistent at successful-transfer boundaries; observational backpressure does not block. | All legal/illegal transitions and startup-failure rollback; stop races cover dialing/handshaking/relaying/timers; no leaked listeners/tasks/permits after stop; faults/rejections/cancellations are not double-counted or under-counted; slow observation does not hold back data. |
| QF-06 Pure policy properties and parsing boundaries | Independent rule oracle; configuration table/boundary/location diagnostics; rule order and rejection without side effects; parsing properties and seeded fuzzing for malformed UTF-8, unknown fields, over-limit inputs, and nesting depth. | The oracle MUST NOT reuse the production implementation; property counterexamples can be minimized and saved; boundaries include exact capacity and one unit over capacity; parse failures expose only stable categories/locations and no secrets; coverage of key rules, rejections, and unsupported cases is traceable. |
| QF-07 FFI/native bridge contracts | Real C symbols, calls, and release; versioning and error envelopes; non-UTF-8, invalid JSON, missing parameters, unknown parameters, payloads over 2 MiB, empty input, invalid handles, and double destruction; cross-thread concurrency; panic fencing; documentation of host cancellation and threading constraints. | Tests MUST exercise real boundaries, not internal functions; errors and invalid calls MUST NOT crash or leak handles; error codes and ownership match the [FFI contract](ffi.md); NAPI/platform bridge and host/UI adapter work remains outside this Rust-only repository and is tested separately in its integration environments, and Rust unit tests MUST NOT be used to claim a real-device pass. |
| QF-08 Secrets and diagnostic integrity | Exit-by-exit review and sentinel tests for the redaction types used by real data flows across error chains, summaries, serialization, FFI, logs, and events; non-secret observability MUST NOT be blocked. | Random secret sentinels and private-key markers do not appear in externally visible output, errors, or debug output; ordinary business strings remain available for diagnostics. Crash dumps and OS-level limitations MUST be documented; absolute safety beyond this scope MUST NOT be claimed. |
| QF-09 Fuzz/interoperability seeds (first Q0 batch) | Add bounded, reproducible-seed fuzzing and property regressions for stabilized parsers and protocol entry points; verify existing HTTP/SOCKS5 and similar protocols bidirectionally with independent standards-compliant peers or raw protocol fixtures, recording tested conditions. | Coverage MUST go beyond self-loops; shared production encoders MUST NOT be used as oracles; seeds and minimized failing inputs can be added as regressions; long-running fuzzing and a real-node matrix are continuous goals, not claims of exhaustion. |
| QF-10 Gates, reports, and calibration | Produce reproducible quick/integration check commands and machine-readable reports (test counts/failures/platform tier/coverage/unverified items); measure coverage first and then establish baselines, and MUST NOT report targets as achieved. | Re-runnable in a clean environment; failures, skips, and unverified items are clearly distinguished; documentation claims match command results; at each phase exit, review architecture/standard/roadmap, and unmet items retain gaps/exceptions rather than a false green result. |

**Implementation update (2026-12-23 factual calibration; Q0 incomplete; not an exit declaration):** The only tagged release remains `v0.1.0`, the limited legacy loopback baseline. The accepted ADR status set is 0022–0026 and 0028–0031 with explicit limits; ADR-0018–0021 and 0027 stay Proposed. Unreleased workspace work includes opt-in exact plaintext `named-tcp-v1`/`manual-select-v1`, accounting/observer teardown, in-process atomic `Engine::reload_config`, CLI offline inspection/local serve, additive bounded FFI preview/import/reload, and standalone `yone-dns`/`yone-import`/`yone-transport` plus pure full-v2 models. The compiled FFI discovery marker still reports `candidate: true, accepted: false` for the limited additions. Local synthetic tests are not runtime integration, encrypted production upstreams, automatic failover or real remote interoperability. No fresh aggregate test totals or current coverage threshold pass are claimed; checked-in counts/coverage/mutation artifacts are dated historical evidence, coverage is not production-only, and Q0 remains incomplete. The manifest declares MSRV Rust 1.88; exact 1.88 execution is not recorded, `scripts/check_toolchain.py` expects an exact-1.88 execution report that is not checked in, and the older 1.85 run is historical. No independent audit, external certification or production-readiness assurance exists.

## 6. Invariant-to-construction/verification mapping (targets, not completion claims)

| Architectural invariant | Primary construction packages | Minimum evidence form |
| --- | --- | --- |
| ARC-INV-01 Pure core / dependencies point inward | QF-01, 06, 10 | Dependency checks, core with no environment I/O, and injected-environment tests |
| ARC-INV-02 Explicit rejection / no capability downgrade | QF-04, 05, 06, 09 | Rejection without side effects, positive and negative cases for faults and unsupported paths, independent protocol peers |
| ARC-INV-03 Only complete snapshots take effect | QF-05, 06 | Compilation failure does not trigger a switch; old/new generation boundaries (delivered with hot-reload capability) |
| ARC-INV-04 Sessions pin a generation | QF-05 | Controlled concurrent switching and old-session retention; connection credentials do not cross generations (delivered with the feature) |
| ARC-INV-05 Secrets do not leak | QF-08, 07 | Sentinels across the full write, use, error, log, and FFI paths; controlled diagnostics remain usable |
| ARC-INV-06 Bounded input, waiting, and backpressure | QF-02, 03, 04, 05, 06 | Threshold boundaries, slow-peer backpressure, cancellation/queue/resource peaks and reclamation |
| ARC-INV-07 Lifecycle and task ownership | QF-01, 05, 07 | State machines, stop races, failure rollback, FFI destruction, and no residual listeners/tasks |
| ARC-INV-08 Platform differences live in adapters | QF-01, 10 + platform verification | Semantic tests share one source across platforms, real platform evidence is listed separately, and core/runtime contain no OS-specific branches |
| ARC-INV-09 Real standards-based cryptography and identity verification | QF-03, 09 + security verification | Standard-library integration, wrong-certificate, wrong-host, and downgrade tests, dependency audits; no custom cryptography |
| ARC-INV-10 Do not hide the environment | QF-01, 02, 04 | Two-instance isolation, no public-network DNS or wall-clock dependency, injected waiting and resolution observation |
| ARC-INV-11 Observation does not block the data plane | QF-05, 08 | Forwarding progresses with slow or stopped observation, drops are visible, and lifecycle relies on synchronized state |
| ARC-INV-12 Narrow unsafe/FFI boundaries | QF-07, 10 | unsafe inventory, real symbols, panic fencing, and invalid handles; Miri/targeted checks where native memory is involved (capability permitting) |
| ARC-INV-13 Counting boundaries are verifiable | QF-05 | Independent tests for successful payloads, failures, rejections, cancellations, half-closes, and event drops |
| ARC-INV-14 Changes carry evidence; exceptions have an expiry | QF-09, 10 and the full process | Traceability matrix, continuous regression, independent verification, and documented failures/waivers |

## 7. Explicit non-goals and scope defenses

- Do not rewrite Tokio, TLS/QUIC/cryptography libraries, or a complete TCP/IP stack to "make testing easier"; use maintained implementations and verify them against their real contracts. The simulation layer MUST NOT replace real libraries or the OS.
- Do not start with a complete internet emulator, network-wide protocol model, plugin system, web dashboard, or universal scenario DSL. Start with data-driven test helpers and tables; raise the level of abstraction only when multiple consumers need it and it reduces duplication.
- Do not add debug/fault management RPCs, environment-variable backdoors, or default test-double loading to production builds; after test assets and release assets are isolated, both MUST still exercise the same business code.
- In-memory double results MUST NOT be used to replace real loopback, independent peers, physical devices, TUN, or performance evidence; state each evidence boundary clearly to avoid "all tests are green, so every platform is releasable".
- Do not pursue pseudo-determinism for every external uncertainty: real libraries have nondeterministic internal scheduling, and OS I/O has nondeterministic parts. Reduce them with controlled environment contracts, reproducible seeds, and fault coverage while retaining real-layer verification; when an irreproducible problem is found, first locate whether it is a missing seam or a real characteristic.

## 8. Implementation order and preserving current status

1. **Freeze the baseline**: Retain the current 18 Rust tests, build scripts, and real-device verification evidence; QF-01 first fixes the minimal environment seams and test dependency direction, prioritizing keeping the external C ABI and user commands unchanged while adding no remote features under the guise of refactoring.
2. **Make things observable and controllable first**: QF-02/03/06 can start early and independently in narrow scopes; time and stream contracts MUST be passed by both production adapters and in-memory doubles, not tailored only to the convenience of doubles.
3. **Then build the test foundation for real slices**: QF-04/05 first cover routing for existing HTTP CONNECT/plain HTTP/SOCKS5 and DIRECT/REJECT, stop/restart, and counting/traffic, turning the UI, counting, and stopping issue classes already surfaced by external physical-device host probes into automated regressions where in scope; new protocols MUST then carry comparable injectable faults and independent interoperability cases.
4. **Boundaries and calibration**: QF-07/08 strengthen FFI, redaction, and diagnostics; QF-09/10 establish fuzzing, coverage, and reporting from real entry points; tools not initially available MUST be marked as not built and MUST NOT be counted complete by configuring a fake gate.
5. After each package completes, first run legacy regressions plus new contracts and save the output, then update the baseline/Timeline/roadmap. Architectural boundary changes follow the [ADR](adr/index.md) process; if a standard target is found unrealistic, it MUST go through an explicit decision and MUST NOT be quietly lowered.

## 9. Q0 Exit Gates and Later Reuse

- Every applicable item in QF-01 through QF-10 has re-runnable evidence; an item deferred because the corresponding product capability does not yet exist MUST state a trigger condition (for example, the datagram contract MUST be completed before the first datagram capability), and MUST NOT be replaced by a promise to test it later.
- The fast offline suite can verify side-effect-free rule and rejection behavior, cancellation and lifecycle, stream backpressure/half-close, counting boundaries, FFI invalid input/ownership, and secret non-disclosure in existing slices; production adapters and doubles both pass the contract suites, while independent-peer and physical-device boundaries are recorded per tier.
- Reports distinguish pass, fail, skip, unverified, and known exceptions; coverage is measured from actual runs, with the tool and exclusions recorded; target values MUST NOT be filled in as current values. Baseline documentation, the compatibility matrix, README, and actual commands MUST agree.
- When the next remote proxy protocol, subscription, or DNS capability arrives, it MUST reuse this injection and fault infrastructure and add genuine interoperability/security evidence; a separate "test-only implementation" that cannot also run production adapters MUST NOT be created. After Q0, maintenance continues under the testing standard; the foundation is not a one-off task.
