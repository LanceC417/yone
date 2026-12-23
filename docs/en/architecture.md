English | [简体中文](../zh-CN/architecture.md)

# Yone overall architecture design baseline v1.0

| Item | Content |
| --- | --- |
| Document status | v1.0, finalized on 2026-12-21 as the engineering implementation baseline; detailed goals are design contracts, not evidence that the code already implements them |
| Authoritative scope | System boundaries, dependency direction, component responsibilities, data and control flows, runtime semantics, key interfaces, resource and security models, and change discipline |
| Companion documents | [Testing engineering standard](testing.md), [Q0 test-foundation construction blueprint](test-foundation.md), [Phased roadmap](roadmap.md), [Compatibility matrix](compatibility.md), [FFI contract](ffi.md), [ADR rules](adr/index.md) |
| Normative terminology | "MUST" and "MUST NOT" are mandatory baseline requirements; deviation requires an accepted ADR, a risk scope, and alternative verification. "SHOULD" permits an equivalent implementation when its rationale is stated with evidence. "Planned" indicates not yet implemented. |

This document supersedes the earlier short architecture description. Product positioning is unchanged: a Rust-native network proxy kernel for every device type and category, aiming to become the preferred choice and surpass mihomo through performance and speed verifiable under equal conditions, security, and real-node and subscription compatibility; mihomo is an excellent open-source project and an important reference and competitive baseline, not a codebase to copy. The mainstream P0 platforms are iOS, Android, HarmonyOS, Windows, macOS, and Linux; TVs, set-top boxes, routers, development boards, wearables, and IoT form a long-term adjacent extension line, not a capability ceiling.

## 1. Invariants and Non-Negotiable Requirements

The following IDs are referenced directly by requirements, reviews, and tests. Tests MUST cover the corresponding observable behavior and MUST NOT substitute coverage metrics or verbal assurances for it.

| ID | Engineering invariant | Verification direction |
| --- | --- | --- |
| ARC-INV-01 | `yone-core` is the synchronous, portable policy and configuration layer with no network, timing, randomness, or host side effects; dependencies may only point inward from platform layers to core, and reverse dependencies are forbidden | Compile-time dependency checks, injected controlled environment tests, deterministic verdicts for identical inputs |
| ARC-INV-02 | Configuration, policy, network failures, and platform capability differences MUST be reported explicitly; Yone MUST NOT silently select an unknown egress, downgrade security, or treat an unsupported case as success | Positive and negative cases for every rejection/error path; black-box observation confirms no hidden dialing or direct connection |
| ARC-INV-03 | Only a fully parsed, validated, and frozen configuration snapshot may take effect externally; a failed switch retains the old snapshot, with no half-new, half-old configuration | Compilation-stage tests, failed hot-reload tests, and concurrent observation |
| ARC-INV-04 | A logical session is bound to the configuration generation at creation; a switch MUST NOT make the same session change rules or credentials midway | Concurrency between network and configuration, long-lived connections across switches, and generation-reclamation tests |
| ARC-INV-05 | Node passwords, tokens, secrets in subscription URLs, and authentication plaintext MUST NOT enter digests, errors, logs, events, prompt/cache, or serialized output | Secret markers with unique tags searched across all paths; panic/error tests |
| ARC-INV-06 | Bounded inputs, finite waits, and backpressure: parsing, caches, queues, connections, and buffers MUST NOT grow without bound with untrusted traffic; cancellation covers every wait point | Malformed/oversize/slow-read/stop races, resource-limit, and leak assertions |
| ARC-INV-07 | Lifecycle ownership is explicit: start and stop are idempotent and awaitable; stopping releases listeners, mappings, timers, and tasks; destruction MUST NOT leave dangling handles | All state-machine transitions, repeated calls, dialing/relaying during stop, and process-exit tests |
| ARC-INV-08 | The semantic kernel MUST NOT fork by platform; OS differences such as system permissions, TUN, foreground/background behavior, and sleep/resume may exist only in the platform adaptation layer | Consistency tests for the same scenario across platforms; checks that core/runtime contain no OS conditional-compilation branches |
| ARC-INV-09 | Real protocols and transports MUST use maintained, reviewed cryptographic/protocol libraries to implement required cryptography; peer identity is verified by default, and Yone MUST NOT invent cryptographic algorithms or disable certificate verification by default | Standard vectors; wrong-certificate/hostname/downgrade/truncation/replay tests; dependency audits |
| ARC-INV-10 | Core semantics MUST NOT depend on hidden environment clocks, random numbers, DNS, sockets, or global mutable configuration; tests can inject controlled equivalent implementations | Simulation tests without wall-clock or public-network access, multiple engine instance isolation tests, fixed-seed reproducibility |
| ARC-INV-11 | Observability MUST NOT block or change data-plane verdicts; ready metrics that an explicit policy allows to be dropped MUST be counted; critical lifecycle results are returned by synchronous APIs rather than inferred from logs | Data continues to progress when the observation queue is full, dropped events are visible, and logs contain no secrets |
| ARC-INV-12 | `unsafe` is allowed only in narrow FFI/system boundaries with invariants; production crates use safe Rust by default; panics MUST NOT unwind across a C ABI or platform callback | `unsafe` inventory, Miri/boundary tests, and crash and invalid-handle tests |
| ARC-INV-13 | Counters and byte counts are sampled at clearly defined adapter boundaries, distinguishing handshake/control frames from forwarded application payload; statistics are kernel observations, not carrier billing | Exact bucketing tests; no double counting or omission on half-close, failure, rejection, or cancellation |
| ARC-INV-14 | Every production behavior change MUST include tests for the same change; new protocols require independent interoperability evidence; fixes require a reproducible regression; exceptions are explicit, time-limited, and have a risk owner | Test-standard gates, verification matrix, and defect and exception audits |

## 2. System context and deployment forms

```mermaid
flowchart LR
    User["User"] --> Client["Client or host application"]
    Config["General configuration, subscriptions, node sources"] --> Client
    Client -->|"Versioned bridge / C ABI / NAPI"| Engine["Yone kernel<br/>configuration, policy, sessions, DNS, protocols"]
    OS["Operating system<br/>permissions, VPN/TUN, network notifications"] <-->|"System adaptation interface"| Engine
    Engine -->|"Policy-constrained direct or remote egress"| Net["Target network and remote proxy nodes"]
    LocalOps["Local controlled management plane"] -.->|"Optional independent control interface"| Engine
    Client --> UI["Accounts, UI, subscription management, notifications"]
    Mihomo["Fixed-version mihomo and other references"] -.->|"Test-isolated runs only, black-box differential testing"| Verifier["Test platform"]
    Engine -.->|"Driven black-box by the test platform"| Verifier
```

The deployment forms share the same kernel semantics:

| Form | Host and bridge | Typical boundary | Current status |
| --- | --- | --- | --- |
| Embedded library | Phone, desktop, and HarmonyOS clients load the Rust static or dynamic library in-process via NAPI/JNI/Swift/C ABI and similar bridges | The host owns UI, credential input, background behavior, and system authorization; the kernel data plane does not loop back to depend on UI | The loopback slice has been measured through an external HarmonyOS NAPI host integration outside this Rust-only repository; host, NAPI, and UI work remain outside this repository |
| Standalone process/CLI/service | Managed by a local control plane and a system service; native library or executables | Stronger process isolation; logging, permissions, and upgrades need an independent operations boundary | Planned |
| System network extension/service | OS-designated extension, VPN framework, or daemon; network interfaces and TUN are authorized by the system | Lifecycle is constrained by the system; permanent background execution MUST NOT be assumed; the host owns platform policy, and the kernel does not bypass permissions | Planned, S6 |

Browsers are not hosts for the proxy kernel; control panels and proxy forwarding MUST NOT be coupled within the same trust boundary.

## 3. Overall logical architecture and dependencies

```mermaid
flowchart TB
    subgraph HOST["Host and platform adaptation layer (platform-specific)"]
        UI["Client UI / lifecycle / background policy"]
        BRIDGE["Native bridges: NAPI / JNI / Apple bridge / C ABI client"]
        SYS["OS integration: permissions, TUN/VPN, network changes, wake notifications"]
    end
    subgraph FFI["yone-ffi (narrow boundary, no routing semantics)"]
        API["Versioned commands / handles / input validation / ownership / panic isolation"]
    end
    subgraph RT["yone-runtime (asynchronous, platform-independent implementation)"]
        CTRL["Engine supervision: lifecycle, generations, cancellation, resource budgets"]
        ROUTE["Session and route orchestration: rules, resolution, outbound/group selection"]
        DNS["DNS service: resolution, caching, loop prevention, policy-governed upstreams"]
        IN["Inbound adapters: HTTP/SOCKS, future TUN/transparent packet engine"]
        OUT["Outbounds and proxy groups: DIRECT/REJECT, remote protocol connectors"]
        NET["Transport and connection layer: TCP/TLS/QUIC/WS, etc., multiplexing, and pool"]
        OBS["Observability: bounded events, log redaction, metric snapshots"]
    end
    subgraph CORE["yone-core (synchronous pure logic)"]
        CFG["Format adaptation, parsing, validation, compiled plans"]
        RULE["Rule verdicts, group and capability constraints, explanation traces"]
        SEC["Secret containers and non-secret projections"]
    end
    UI --> BRIDGE
    BRIDGE --> API
    SYS <-->|"Controlled system capabilities and notifications"| RT
    API --> CTRL
    CTRL --> ROUTE
    CTRL --> IN
    CTRL --> OUT
    CTRL --> DNS
    ROUTE --> RULE
    CFG --> CTRL
    DNS --> RULE
    OUT --> NET
    IN --> ROUTE
    DNS --> ROUTE
    CTRL --> OBS
    ROUTE --> OBS
    RULE -.->|"Uses non-secret projections"| SEC
```

Arrows represent calls, control, and data dependencies, not that every package already exists independently. Implementations may merge internal modules, but MUST NOT violate the direction: host → bridge/FFI → runtime → core; platform system capabilities are provided through explicit interfaces by the host/platform adapter, and core and protocol policy code MUST NOT use OS conditional-compilation branches directly. Test tools may depend on production crates; the production tree MUST NOT depend on test tools.

## 4. Code boundaries and evolution

| Unit | MUST own | MUST NOT own | Current status |
| --- | --- | --- | --- |
| `yone-core` | Pure models, parsing and semantic validation, rules/policies, compiled snapshots, diagnostics and redacted types; performs no sockets, DNS queries, waiting, or host calls | Tokio, OS APIs, file/network fetching of subscriptions, UI, logging of secrets | A strict single-file YAML/rule subset exists; full layering is not yet in place |
| `yone-runtime` | `RuntimeEnv` injection, engine supervision, session/connection orchestration, DNS service, protocol/transport/outbound implementations, resource/cancellation, and observability | UI, platform-specific authorization flows, a second policy system that bypasses core | Explicit `RuntimeEnv` with default `TokioEnv` and `Engine::with_env` exists; loopback HTTP/SOCKS5 DIRECT/REJECT support remains, and `TokioEnv` plus `TestEnv` pass the same applicable stream/task/direct-relay contract suite. A finite session-admission budget with counters, explicit cancelled-session accounting and optional bounded non-blocking structured observations exist; buffer/task/DNS-permit probes, full rollback/race evidence and broader fault facilities remain unimplemented |
| `yone-ffi` | Stable C ABI, handle liveness/generations, versioning, serialization validation, error mapping, threading/ownership, and prohibiting unwinding across the boundary | Routing/rules, network policy, exposing Rust internal layout to hosts | C ABI v1, JSON envelope, registry, bounded owned strings, panic containment at the boundary and embedded host-entry runtime exist. The registry is only a handle table and the host runtime only drives async operations; policy and sockets do not consult them. A nested Tokio host reaches the panic fence through exported start, stop and destroy calls without test-only paths; start/stop leave state unchanged and destroy restores its removed handle on unwind. Host native bridge execution remains outside this repository |
| Platform adapters (added as needed) | OS system interfaces, event-loop bridge, permissions/background/TUN/network notifications; kept as thin as possible with contract tests | Duplicating routing/rule/DNS policy, holding another copy of node secret caches | The first NAPI bridge has been validated through an external HarmonyOS host integration outside this repository; other adapters are planned |
| `yone-testkit` (development only) | Controlled clock/resolution/dialing/streams, scripted peers, testkit-only faults, task/timeout probes, and bounded resource/observation accounting | Entering release libraries, exposing production test backdoors, depending on application UI | Latest status (2026-12-22 after runtime boundary, resource-probe, concurrent-ABI, persistent-corpus, Engine-Debug, library-wait-cancellation, same-handle-C-ABI-lifecycle-retirement, cancelled-stop-completion, and authority-consistent absolute-form Host-forwarding and Connection-nominated hop-by-hop stripping verification; supersedes earlier counts and gaps): the runtime keeps the explicit `RuntimeEnv` seam with production `TokioEnv` and async `Engine::with_env`; the development-only crate is not linked into production libraries. It supplies a manual clock, bounded memory streams/networks, a DNS stub, stream/operation-level one-shot fault plans, and bounded scripted raw/HTTP/CONNECT peers. Shared generic checks exercise stream, task/timeout and direct-relay behavior on both adapters; adapter-specific clocks govern expiry. A finite session-admission budget (default 1024) and optional bounded non-blocking structured observations expose active/peak/waiting/acquired/released counts and explicit delivered/dropped/failed events; `cancelled` is a terminal counter/status and emits zero-byte cancellation observations. `ProbeEnv` counts instrumented task and timeout futures, their completions and cancellations; it is not an OS-thread, file-descriptor, socket-buffer or DNS-permit probe. Real C ABI tests now include contract/redaction, concurrency and nested-host panic containment, but do not cover raw panic/stderr payloads, crash dumps, runtime-wrapper logging/tracing or native host bridges. The runtime exposes a manual `Engine` `Debug` projection limited to `state`, `resources` and `observations`; two development-only regression cases use fresh OS-random sentinel material alongside ordinary business identifiers on `TestEnv` and default `TokioEnv`, before and after a real start/stop, and reject configured secrets, identifiers and addresses. An earlier C ABI increment (ADR-0011) fixes a real same-handle `start`/`destroy` race using a per-handle Tokio lifecycle gate across awaits and an availability flag retired by destroy: an already-queued or cloned-handle `start`/`stop` returns `RUNTIME_NOT_FOUND` after retirement, an in-flight start releases the gate before destroy stops the engine, and unwind rollback restores handle/availability. One deterministic unit test and one synchronized real-ABI regression were added; the old implementation left a reachable listener after destroy in 25 of 2,000 recorded rounds, while the fixed regression passed locally in 50 consecutive 2,000-round campaigns. Exported ABI v1 symbols/envelope shapes and dependencies are unchanged; this is bounded regression evidence, not exhaustive race, fairness or stop-latency proof. Four earlier development-only `crates/yone-testkit/tests/qf04_bind_accept_faults.rs` cases run on both adapters: injected bind errors of five kinds produce typed failed starts with no state/listener/session/resource/event leak and clean retry; stalled bind cancellation releases start serialization; injected accept errors of five kinds create no admitted session or accounting; stalled accept stops without admitting or emitting a session. Fault hits and bounded observations are asserted; these are testkit-only operation rules, not production fault injection. Three earlier development-only cases wrap Tokio `Notify`, `Semaphore`, `mpsc`, `oneshot` and `Mutex` waits in explicit `RuntimeEnv` timeouts: a `ManualClock` deadline exactly at ten seconds cancels all five pending waits under `TestEnv`/`ProbeEnv` without consuming readiness, and early library-wait completion or task abort releases timers on both `TokioEnv` and `TestEnv`; production retry/backoff policies and real-clock exact-boundary timing remain untested. Two earlier development-only cases cancel an in-progress `Engine::stop` while cleanup is pending (ADR-0012): two adapters, `TokioEnv` and `TestEnv`, each pass a same-port restart that waits for the prior listener completion and a later stop that waits for cleanup, joins an admitted session and records explicit `cancelled: 1` zero-byte accounting before returning `stopped`; terminal observations are ordered and resources return to zero, with 30 repetitions. Broader stop interleavings and partial-relay byte accounting remain untested. The workspace has 162 passing Rust tests (core 35, runtime 17, FFI 32, dev-only testkit 78). The finite persistent parser-corpus campaign replayed 4,096 generated rounds and 11 curated recipes (4,107 checks) through the development-only probe, without observing a finding; synthetic counterexamples and state tests validate tooling, not a production path or sustained fuzzing. Local stable-LLVM coverage records production lines 95.97% (1,998/2,082), regions 95.90%, functions 93.83%; core lines 99.20%, runtime 93.63%, FFI 97.02%, dev-only testkit 92.23%. Branch counters are unavailable, and no threshold, trajectory coverage, clean-host CI or release evidence exists. Separately, a development-only selected-core mutation campaign copies the workspace, applies each of 17 reviewed parser/policy edits one at a time, and runs existing core tests once per edit without retries: 17 killed, 0 survived, 0 invalid compiles. It is selected-source sensitivity, not a whole-program score, broad runtime/FFI/parser campaign, threshold or continuous gate. An earlier development-only regression (ADR-0013) fixed real C ABI request-shape diagnostics that reflected caller sentinels through serde errors or the unknown-method value. Envelope, typed-parameter and unknown-method rejections now use fixed messages while preserving error codes and ordinary business names; a 24-round real-export sentinel test and a control test passed 30 consecutive full runs. Two earlier development-only runtime regressions harden proxy parsing before any direct dial: eleven malformed or ambiguous plain-HTTP request forms (bare LF/CR, NUL/DEL, non-token header names, duplicate Host or Content-Length, NUL/DEL in the request target and deviating request-line whitespace) return 400 without an origin connection or forwarded bytes; three unsupported body forms still return 501 without dialing, while an ordinary GET with a visible HTAB header value and explicit zero Content-Length forwards once. The old implementation reached the origin on the first bare-LF case. Both cases passed 30 consecutive focused runs; this is bounded framing/control hardening, not a full HTTP parser-conformance or request-smuggling proof (ADR-0014). The preceding three development-only deterministic manual-clock regressions (ADR-0015) cover established HTTP CONNECT, SOCKS5 CONNECT and streaming plain-HTTP relays. Each verifies that the handshake timer is gone once relay begins, a ten-second manual-clock advance releases no waiters, and later payload or response suffix still arrives; before the runtime timeout-ownership fix all three failed with one pending timer, and the narrowed scope passed 30 consecutive focused runs. Stop still cancels active relay tasks, and these TestEnv cases do not prove real-clock deadlines, retry/backoff or broad stop interleavings. The preceding development-only authority-consistent Host-forwarding delta (ADR-0016) adds one pure formatter unit test and one real `TokioEnv` regression with conflicting and missing Host fields: both absolute-form requests dial the target authority and forward its derived Host in place or inserted before other headers, without transmitting the conflicting client Host; before the fix the mismatch reached the independent raw origin. Those cover only IPv4 mismatch/missing-Host behavior plus formatter cases, not complete RFC 9112 compliance, all Connection-nominated headers or external protocols. The newest two runtime regressions (ADR-0017) remove fields nominated by RFC 9110 `Connection` options before plain-HTTP forwarding, including custom fields listed across multiple Connection headers with case-insensitive names; invalid option tokens and nominations of `Host` or `Content-Length` are rejected with 400 before dialing. The old forwarder retained Connection-nominated custom fields and forwarded them to the origin. The two regressions passed 30 consecutive focused runs; this is bounded hop-by-hop stripping, not complete HTTP conformance or request-smuggling coverage. Runtime-wrapper logs/tracing, raw panic/stderr payloads, crash dumps and native-host bridges remain unverified. The local report records fifteen passing gates (including 81 standard-library Python self-tests) and keeps ten items unverified with status `incomplete`; multi-resource rollback, a full stop/interleaving matrix, broader transport errors, production retry/backoff policies, real-clock exact-boundary timing, timing scripts, DNS record/cache/TTL behavior, broader adapter parity, independent remote protocol peers and device revalidation remain incomplete. Permanent-sink delivery is not lossless, and a permanently blocked sink can retain its worker during teardown |
| Independent conformance executor (later) | Cross-language/process scenarios, reference differential testing, recording, and reporting | Deciding production kernel semantics, statically linking reference code into production | Planned as needed from S5 |

Start with three production crates. Within runtime, split modules by responsibilities such as `engine/snapshot/session/policy_glue/inbound/outbound/group/dns/transport/protocol/relay/observe`; names may be adjusted in implementation, but responsibility boundaries MUST NOT blur into a global manager. Split a crate only when empirical need exists, such as independent reuse, a stable public contract, optional-feature isolation, or an unsafe boundary; do not mechanically split packages per protocol or platform. Adding or changing crates, adding or removing cross-layer dependencies, or introducing `unsafe` or platform-incompatible dependencies MUST go through an ADR.

## 5. Configuration, subscriptions, and snapshot compilation

```mermaid
flowchart LR
    SRC["Untrusted bytes<br/>YAML / subscriptions / share links / local control input"] --> DEC["Format adapters<br/>strict decoding, size/depth limits"]
    DEC --> DOC["Raw document + positions/source"]
    DOC --> SEM["Typed model and semantic validation<br/>references, group cycles, capabilities, addresses/ports, rule termination"]
    SEM -->|"Error: with code/position, no secrets emitted"| ERR["Reject the candidate configuration"]
    SEM -->|"Pass"| PLAN["CompiledPlan<br/>immutable, canonical IDs, rule table, capability declarations"]
    PLAN --> SECRET["Secret references bound to controlled containers"]
    PLAN --> SNAP["RuntimeSnapshot(generation N)<br/>non-secret public projection + private execution plan"]
    SNAP --> RUN["Sole input for engine activation/switching"]
```

- **Source adaptation and acquisition are separate**: Format decoding, share-link conversion, and subscription payload parsing are portable configuration capabilities and SHOULD stay in the Rust configuration layer as far as possible; network download is controlled I/O and may be performed by the host or a future kernel download adapter, with clear input boundaries between the two. Download responses MUST have size limits, a redirect policy, timeouts, and error classification; catching exceptions only in the UI is insufficient. Channels, the format catalog, local QR-code processing, import preview, and subscription refresh rules are specified in [Configuration import and format compatibility baseline](import.md).
- **Stages MUST NOT be mixed**: A successful parse does not mean the configuration is usable; any unsupported required capability, group cycle, invalid rule reference, exceeded bound, or combination requiring silent degradation makes the candidate configuration fail. Unknown fields ignored only for forward compatibility MUST produce a visible warning under the established policy; spelling errors MUST NOT be swallowed in a way that changes policy.
- **Stable identity**: Inbounds, outbounds, groups, rules, and resolvers use typed IDs, and duplicate names are rejected; external errors contain stable codes and optional rule/source positions, and MUST NOT treat memory addresses or internal enum layouts as contract.
- **Secrets do not enter public compilation artifacts**: Sensitive parameters are bound through secret references; `Debug`, serialization, digests, FFI returns, and errors use only redacted projections. When configuration fingerprints are used for change detection, they MUST NOT become plaintext digests that allow offline guessing of secrets; production MAY use domain-separated keyed digests or digest only non-secret structure.
- **Snapshots are immutable**: Once activated, definitions, rule tables, and resolution policy MUST NOT be mutated in place. Health state, current selector choices, and caches are per-generation state supervised by the runtime; changes MUST NOT back-pollute the frozen plan.
- **Generation lifecycle**: A switch builds N completely first and then publishes it atomically; failure retains N−1. An old generation is reclaimed after the last session/operation pinned to it releases; forced credential revocation or immediate traffic termination uses an explicit stop/restart policy, and Yone MUST NOT silently wait for old connections to expire.

## 6. Policy, routing, and the main session path

```mermaid
flowchart TD
    IN["Normalized inbound request<br/>source, target Domain/IP, port, network type, required capabilities"] --> PIN["Pin generation and request context"]
    PIN --> EVAL["Pure rule cursor evaluates in order"]
    EVAL -->|"Needs IP facts and rules permit resolution"| RES["Runtime invokes policy-constrained DNS<br/>retrieves addresses, then continues the cursor with the same facts"]
    RES --> EVAL
    EVAL -->|"REJECT"| REJ["Explicit policy rejection"]
    EVAL -->|"DIRECT or a named outbound/group"| SEL["Resolve the proxy group to a concrete outbound<br/>verify the capability matrix and cycles/depth"]
    SEL --> CAP{"Capabilities satisfied?"}
    CAP -->|"No"| UNSUP["Explicit unsupported/configuration or routing error, no fallback"]
    CAP -->|"Yes"| DIAL["Dial/connect to the remote, authenticate, establish tunnel"]
    DIAL --> RELAY["Bidirectional/datagram relay and cancellation"]
    REJ --> OBS["Terminal state and observability"]
    UNSUP --> OBS
    RELAY --> OBS
```

- **Pure policy MUST NOT perform hidden I/O**: Rule functions receive only known facts and return a verdict or a "needs resolution" intent; the runtime handles resolution, retries/continues the cursor, and ensures rule order and hit explanations stay consistent. Semantics such as `no-resolve` MUST NOT be broken by convenience wrappers; without DNS capability, IP rules MUST NOT be treated as domain rules.
- **Preserve domain names toward the remote as far as possible**: When policy does not force local resolution and the outbound supports target pass-through, pass the original Domain to the remote for resolution to reduce leaks and CDN mis-scheduling; resolve locally only when local rule evaluation or a direct connection requires it, and retain the original domain for probing, log redaction, and compatibility semantics.
- **Two-stage selection**: Rules first produce an abstract action (DIRECT, REJECT, or a specified outbound/group); resolving a group to a concrete outbound is performed by the runtime from frozen definitions and controlled state. If a selector's explicit choice is unavailable, Yone MUST NOT secretly switch to another; the candidates, limits, failure conditions, and fallback of an automatic policy are defined by configuration and are observable; DIRECT fallback MUST NOT be the default.
- **Capabilities checked in advance**: Before compilation/connection, check inbound-required stream/UDP/multiplexing/half-close and other capabilities against outbound capabilities; an unsupported feature at the peer MUST be handled explicitly and give the client protocol an explainable failure; errors MUST NOT be disguised as successful EOF.
- **Rule explanations share the source of truth with execution**: The hit rule returned by diagnostic APIs MUST come from the same compiled plan and the same decision algorithm; running one executor and then calling a separate interpreter to guess the reason is forbidden.

## 7. Connections, transports, protocols, and the datagram model

Three objects MUST be distinguished: a **carrier connection (Link)** (a transport to a direct target or proxy server, possibly authenticated, encrypted, multiplexed, or pooled), a **logical stream (Stream)** (a reliable bidirectional byte sequence for one inbound request/outbound target, possibly sharing a Link), and a **datagram session (Flow)** (preserves packet boundaries; may be associated or carried as UDP-over-stream). Different HTTP keep-alive requests and different QUIC multiplexed streams MUST NOT share one routing result or one cancellation domain.

| Interface family | Contract | Forbidden leaks/misuse |
| --- | --- | --- |
| Transport `Transport` | Provides reliable byte streams to a definite endpoint, multiplexed streams, or datagram bearers; declares security properties, ALPN/metadata, cost/multiplexing capabilities, and failure semantics | Forcing UDP into an `AsyncRead/AsyncWrite` byte stream; treating an unauthenticated channel as a secure transport |
| Proxy protocol inbound/outbound | Each side handles client-side or proxy-server-side authentication, address formats, requests/responses, frames, and errors; an outbound connector returns stream/datagram sessions that can forward payload | Duplicating routing rules across protocols, logging secret values, or treating parse failures as empty responses |
| Logical stream | Reliable bidirectional bytes, independent backpressure and cancellation; makes half-close propagation explicit; cancelling one stream MUST NOT harm other streams sharing the connection | Propagating cancellation of the entire Link and causing other healthy streams to fail |
| Datagram | Preserves message boundaries, target-address semantics, size, and fragmentation capabilities; real-time traffic MUST NOT be given incorrect semantics by application-layer ordering/retransmission | Splitting a byte stream into packets without a length rule, causing coalescing or loss of boundaries |
| Relay and counting | Copies at application payload boundaries; FIN/half-close/errors/cancellation have a single owner; counting is sampled at successful transfers | Counting internal retries/handshakes/control frames as customer application bytes without stating so |

- **Protocols and transports compose orthogonally**: The same proxy protocol can run over applicable transports, and the same transport can carry different protocols, but compatible combinations are validated by the declared matrix rather than string concatenation. An unsupported combination fails at planning/creation time.
- **Connection pools are isolated by security domain**: The key MUST include at least egress identity, endpoint, transport/security parameters, authentication identity, and credential generation; different tenants, configurations, or security contexts MUST NOT be mixed. Pools have time, TTL, and idle reclamation plus limits; stale connections are distinguishable, and old authentication MUST NOT be used to probe a new target.
- **Stream multiplexing and cancellation**: A connection-level error affects all dependent streams; a single-stream error ends only that session (unless the protocol requires closing the connection). A connection is reclaimed according to its lifecycle after the last stream is released; on stop, the root cancellation domain covers all child tasks.
- **v0.1 plain HTTP is response-only after one forward**: An admitted, validated bodyless GET/HEAD is rewritten and written upstream once; afterwards only upstream-to-client response bytes are relayed. Bytes prefetched with the request head and bytes arriving later from the client are discarded identically and never reach the origin. Normal upstream EOF completes the response and accounting even if the client write half remains open. CONNECT and SOCKS5 CONNECT remain bidirectional with half-close and initial payload preservation. This is not a general HTTP/1.1 origin or full RFC 9112 conformance claim, and no request-smuggling resistance is claimed.
- **Hop metadata and framing are distinct in that slice**: Header values trim only HTTP SP/HTAB. Fixed and Connection-nominated hop-by-hop fields are stripped, including `TE`, `Trailer`, `Upgrade`, `Proxy-Authorization`, `Proxy-Authenticate` and `Transfer-Encoding`, and Host is rewritten from the validated absolute authority per ADR-0016. `TE` is not framing and does not imply a request body; `Transfer-Encoding` or any noncanonical/nonzero Content-Length keeps its existing 501 refusal before dialing. No trailer forwarding, HTTP Upgrade/101, proxy authentication challenge or body forwarding is implemented. SOCKS5 rejects nonzero RSV before DNS/dial; its success bound-address and failure-code interoperability changes are only a proposed ADR and are not implemented.
- **Secure defaults**: TLS/QUIC and similar transports use maintained libraries and validate certificate chains, validity times, and hostname/SNI/ALPN; Yone MUST NOT implement home-grown cryptography. When a protocol design is inherently insecure, wrapping it in a custom Rust implementation MUST NOT be used to claim security. Keys/authentication data enter only the protocol interfaces that require them.
- **Concrete before abstract**: Q0 establishes only injection points already shown to be necessary; the first real remote protocol and its independent interoperability tests SHOULD drive the final shape of the stream/datagram/capability interfaces; do not write a universal framework for every imagined protocol first.

## 8. DNS service and leak boundaries (planned)

DNS serves two classes of callers: intercepted local/LAN DNS requests, and name resolution needed by policy or direct connections at runtime. Both share explicit policy and cache semantics, but source and purpose are written into the request context.

```mermaid
flowchart LR
    Q["DNS inbound request or internal resolution intent"] --> R["Resolution routing: choose resolver/upstream by source, domain policy, generation"]
    R --> P["Same policy system<br/>constrains upstream egress/loop prevention"]
    P --> C["Bounded cache; coalesce identical in-flight queries"]
    C -->|"Fresh hit"| A["Return result with TTL/source"]
    C -->|"Miss"| U["Explicit upstreams: UDP/TCP/DoT/DoH, etc."]
    U --> C
    P -->|"Policy rejection / no resolver available"| E["Explicit DNS error, no silent use of system DNS"]
```

- **Upstreams MUST be explicit**: The host's system DNS is not used as a fallback by default unless configuration explicitly declares it; resolving the addresses of DoH/DoT/domain-based upstream servers themselves requires an explicit bootstrap scheme that prevents bootstrap loops and policy bypass.
- **Loop prevention and classification**: DNS queries go through policy themselves with a "resolving DNS" context; a loop back to the same resolution need can be detected and made to fail; anomalies/failures MAY be counted in dedicated diagnostics but MUST NOT be retried indefinitely.
- **Caching and privacy**: The cache key includes dimensions that affect the result, such as resolution path/generation, to prevent mixing data across upstreams or egress paths; positive/negative cache TTLs and capacity limits MUST be respected; if ECS is supported, it MUST be explicitly configured and become part of the cache key, and finer client location MUST NOT leak by default.
- **Extensions such as fake IP/sniffing require a separate ADR**: Capabilities that affect session targets, domain restoration, persistent mappings, and the leak surface MUST NOT be casually slipped into the cache; their lifecycle, restart, and compatibility semantics are fixed before implementation.
- **Verification goes beyond resolution success**: Cover hijacking/forged-response protection (according to the selected transport's security properties), TTL/negative caching, bounded in-flight query coalescing, upstream timeouts/partial responses, policy rejection, and negative DNS bypass/leak tests.

## 9. Runtime supervision, concurrency, and resource model

### 9.1 Engine state machine

```mermaid
stateDiagram-v2
    [*] --> Created: create(validated plan)
    Created --> Starting: start
    Starting --> Running: required listeners/resources ready
    Starting --> Failed: failure rolls back partial resources
    Running --> Stopping: stop / fatal internal error
    Starting --> Stopping: stop race
    Stopping --> Stopped: cancel and await owned task completion
    Failed --> Stopped: resource cleanup confirmed
    Stopped --> Stopping: pre-destroy cleanup
    Stopped --> [*]
    Created --> Stopped: destroy/cancel before start
```

- **All-or-nothing startup**: Start in a Tokio context or injected execution environment and acquire resources according to the plan; only when all required inbounds succeed does the engine become externally Running; partial bind failures roll back in reverse order; missing optional capabilities that affect declarations are resolved at compile time, not silently ignored at runtime.
- **Idempotence and observable state**: Repeated start calls while Running return the existing state without rebinding listeners; repeated stop on a stopped engine returns a stable result. Illegal transitions return stable lifecycle errors without panicking or corrupting resources. Destroy accepts only defined states or performs an explicit safe stop first; FFI MUST NOT access a freed engine through a dangling handle.
- **Cancellation rather than leaks**: The engine owns all derived tasks (structured JoinSet/task group); every wait point in dialing, handshakes, resolution, timers, and relaying is cancellable. Stop first blocks new admission, then cancels active sessions and waits for owned tasks to terminate before reporting Stopped; a timeout is an internal anomaly and MUST be returned or marked explicitly, and a clean stop MUST NOT be reported falsely.
- **Live tracked supervision**: While running, the accept loop reaps completed tracked handlers while waiting for admission capacity and while accept is pending, without polling an empty set. The real tracked collection is bounded by actual concurrency, not cumulative sessions: idle tail returns to zero and peak length is at most the session limit. A lease is reserved before accept, attached only on admission and held until the handler finishes or is cancelled; shutdown has priority, stops new admission and aborts/rejoins every tracked handler. Reaping keeps the pending accept future pinned, and injected accept errors keep their per-operation hit/exhaustion accounting. Every accepted session has exactly one normal, failed or cancelled terminal outcome.
- **Submission-to-exit completion and stop visibility**: A lifecycle completion guard is created before the accept task is submitted, so a task released before its first poll still retires exactly its own generation. Public status never reports a stopping or cleanup-pending generation as `running`; the state vocabulary remains `running`/`stopped` (no ABI enum change). `stopped` during pending cleanup means it is not accepting traffic, not that reaping has finished: explicit `await stop()` returns only after cancellation and reaping, and its returned snapshot is taken under lifecycle serialization. Cancelling a `stop()` future transfers cleanup to the owned guard; concurrent `start()` waits for that generation to retire. Dropping the final Rust `Engine` handle requests shutdown without blocking in `Drop` and relies on the executor continuing to poll; it is not a synchronous completion guarantee. See `TokioEnv` documentation for runtime-context and shutdown constraints.
- **Scheduler and environment injection**: `Engine` receives explicit runtime environment capabilities and does not implicitly determine semantics through a global `OnceLock`. Production MAY share an explicitly managed I/O executor across multiple engines to save threads, or the host may supply the execution environment; tests inject a controlled clock, network, and RNG. The handle registry is only a boundary lookup and stores no routing state. The existing FFI global runtime is decoupled in Q0 through an ADR without breaking the C ABI.

### 9.2 Concurrency, backpressure, and budgets

| Resource/path | Constraints and ownership | Must verify |
| --- | --- | --- |
| Admission and new sessions | Admission permits/semaphores are acquired before reading substantial work; at capacity, admission applies backpressure instead of queueing unlimited tasks/channels | Threshold boundaries, full queues during stop, slow clients not starving health checks |
| Stream relay buffers | Bounded per direction; reading resumes only after a successful write; protocols without half-close support have explicit mapping, and tails MUST NOT be buffered without bound | Slow-read backpressure, FIN in both directions, unique terminal state for reset/cancel, peak memory |
| DNS/group probing/UDP mappings | Bound concurrent queries/probes, negative caches, mapping TTL/LRU, and maximum entries; expiry reclamation is cancellable | Query storms, timeouts, no leftover tasks after expiry/closure |
| Configuration size/parsing/headers | Configuration/rules/subscriptions, proxy handshake headers, frame lengths, and decompression expansion all have limits with depth/count bounds; validate length before allocation | Oversize inputs, nesting, compression bombs, malformed UTF-8, partial reads |
| Observability | Bounded or sampleable queues; at capacity, droppable observations are discarded and explicitly counted, and MUST NEVER block forwarding or change routing | Telemetry sink stops/slows down; data-plane progress and drop accounting |

CPU-intensive operations (key derivation, compression, and so on) MUST NOT block async execution threads for long; when necessary, use a controlled blocking pool/budget with equally bounded queues and concurrency. Performance optimizations (batching, buffer reuse, fewer copies/locks) MUST have same-condition comparisons and correctness regressions; security or cancellation properties MUST NOT be worsened for benchmark scores.

## 10. Observability, errors, and the control plane

- **Error model**: Stable machine code + category (configuration/capability/policy/transport/protocol/resource/lifecycle/internal) + readable message + optional location/rule index. Whether an error is retryable is determined explicitly by category and context, not by matching message text. Text shown to users, logs, and FFI is redacted; raw secrets MUST NOT enter error chains. Internal root causes are retained for controlled diagnostics, but credentials are not serialized.
- **Counter layering**: `accepted` records entry into protocol processing; terminal states distinguish `completed`, `policy_rejected`, `unsupported_rejected`, `protocol_failed`, `transport_failed`, and `cancelled` (internal faults are listed separately). Normally, every accepted session ends in exactly one terminal state or remains active; cancellation MUST NOT be disguised as a transport failure. Counter saturation/overflow behavior is defined, and attribution after a reload is explainable by generation.
- **Byte sampling**: Inbound and outbound directions accumulate after successful payload-interface reads/writes; the semantics are bytes observed by the kernel at that boundary, not physical NIC/system billing. Handshakes, authentication, proxy control frames, and frame headers are not counted as application payload; request headers/bodies forwarded by a normal HTTP proxy are application payload; inside a TLS tunnel, the bytes are encrypted payload bytes. Rejection or handshake failure before payload begins SHOULD NOT increase application bytes.
- **Events and logs**: Lifecycle and rejection MUST be determinable from return values/stable state; logs are diagnostic, not the sole source of correctness. Log levels are adjustable, secrets and sensitive targets are logged minimally by default, and enhanced debugging also requires explicit authorization and redaction. When events may be dropped, metrics make this visible; no unbounded reliable queue is promised.
- **Control plane**: Separate from proxy data ports and available only on controlled local interfaces by default; if a network management interface is supported, listening, authentication/authorization, CSRF/DNS rebinding, and similar boundaries MUST be chosen separately with negative security tests, and network exposure MUST NOT be the default for convenience. Command idempotence, version negotiation, and concurrency semantics are explicit. REST compatibility is only a possible adapter, not the internal architecture itself.

## 11. Host bridges, FFI, and system integration

- **Thin, stable bridge**: Platform UI, accounts, notifications, keystores, and subscription interfaces belong to the host; proxy semantics, configuration validation, and the data plane belong to Rust. Clients use the same capabilities instead of each implementing rules, which is what makes cross-platform consistency possible.
- **Asynchrony and threads**: NAPI and similar bridges MUST NOT block the UI thread; heavy operations run as asynchronous work or are driven by the Rust executor with safe callback completion. C ABI versions, JSON envelopes, and release functions have contract tests; callbacks MUST NOT re-enter while holding internal locks or throw exceptions/panics into the host. Before unloading or exiting, the host MUST be able to stop and destroy the engine, and engine tasks MUST NOT reference invalidated bridge objects.
- **System integration adapters**: Provide the runtime with listening/packet send-and-receive, TUN handles and readiness, network-change/sleep-resume notifications, and necessary permission state; OS dialing constraints, source-address binding, and firewall/DNS configuration are performed by the adaptation layer per platform. The kernel MUST NOT assume root or bypass app store/platform permissions.
- **TUN/transparent access is a high-risk independent subsystem**: IP packets are not byte streams; it requires reviewed IP/TCP/UDP and necessary error-packet and session-reconstruction capabilities (a maintained library may be integrated instead of hastily writing a complete TCP/IP stack), bounded by stream/datagram/inbound adapter interfaces. Fragmentation, ICMP, MTU, backpressure, system loops, and DNS leaks all have explicit definitions and tests; unsupported packet types have explicit policy and MUST NOT be swallowed as false success. Real-device evidence is not interchangeable across platforms.

## 12. Security, privacy, and trust boundaries

| Untrusted input | Primary threat | Mandatory controls/verification |
| --- | --- | --- |
| Configuration, subscriptions, share links | Malformed structures, excessive depth, aliases, compression bombs, rule bypass, credential leaks, induced insecure downgrade | Strict limits, semantic validation, secret isolation, fuzz/negative tests, errors are not reflected back |
| Local proxy clients | Malformed protocols, slow reads, half-close, cross-authentication access, resource exhaustion, target injection | Per-protocol state machines, length validation, and quotas; inbound authentication and capability boundaries |
| Remote nodes/transport peers | Man-in-the-middle, wrong certificates, downgrade, truncation/replay/cross-stream confusion, malicious large data | Strong verification by default, capability/security-property matching, connection security-domain isolation, timeout mitigation, standard vectors and adversarial tests |
| DNS environment/upstreams | Forgery, hijacking, leaks, cache poisoning, circular dependencies | Explicit upstreams and resolution paths, secure-transport options, domain isolation, TTL/negative caching, negative leak tests; no absolute anonymity claims without evidence |
| Local logs/diagnostics/bridge callers | Secret or destination metadata leaks, dangling handles, reentrancy, invalid UTF-8 | Redacted types, boundary length/ownership validation, full-path log/error/FFI tests, minimal exposure |

Cryptography uses only reviewed standard library/protocol implementations; in-house work is limited to Yone's protocol state machines, composition, and adaptation and requires standard vectors, negative tests, and interoperability verification. In-memory secrets have the shortest feasible lifetime and are cleared on release; acknowledge that OS swap and crash dumps are outside what pure user space can absolutely guarantee, and pair this with log/crash-report redaction and platform capabilities. `unsafe`, FFI, and platform-native code are subject to dedicated review; dependency version pinning and vulnerability/license/source audits, together with supply-chain updates, are release gates. Until tests prove them, Yone MUST NOT publish absolute security marketing claims such as "anti-censorship", "untraceable", "zero leakage", or "vulnerability-free".

## 13. Performance and resource design principles

Performance is a long-term competitive advantage, but it MUST be proven by same-condition measurement, not inferred from "Rust is faster than Go". The architecture preserves asynchronous I/O, reusable buffers/memory pools, zero unnecessary copies, batching/connection reuse, and the ability to prune optional features per device; every optimization MUST come with benchmarks, memory/CPU/latency/tail-latency and long-term stability data, and MUST NOT break cancellation, boundary validation, or semantics. Compile-time feature pruning may reduce size/memory, but MUST NOT change rule/security defaults without making the semantic change explicit. Each P0 and extension hardware class MUST have measured resource use and a baseline before budgets and default policies are set. Measurement specifications and release evidence are in [Testing standard](testing.md).

## 14. How the baseline prevents drift

1. **Single authority and single source of truth**: This document defines architecture, the testing standard defines quality gates, the construction blueprint defines Q0 implementation, the roadmap defines phase order, and the compatibility matrix defines declared support. Code reviews check against these documents first; the same rule is not written as separate versions in multiple places.
2. **Deviations MUST be explicit**: Changes to invariants, dependency direction, crate boundaries, public ABI/command semantics, configuration compatibility scope, cryptography/storage/trust boundaries, test thresholds, or platform priorities require an ADR first; state, alternatives, trade-offs, consequences, verification, migration, and rollback are written clearly. Temporary experiments stay in test branches/isolated prototypes and MUST NOT quietly become production dependencies.
3. **Documents and code change together**: A behavior/contract change updates documentation, the verification matrix, and tests in the same commit; deferring the update until later is not acceptable. Stale diagrams or claims of unimplemented features written as implemented are defects.
4. **Exceptions are time-limited**: Only temporary waivers with a defined scope are allowed, recording the reason, risk owner, alternative verification, and expiry condition; core security/correctness invariants MUST NOT receive permanent waivers "to make progress". An expired waiver is either fixed or formally elevated to an approved architectural decision.
5. **Periodic review**: At each phase exit, protocol addition, and platform release, implementers review against the testing-standard checklist; when documentation, matrix, code, or measurements disagree, stop the claim and fix it first; updating marketing MUST NOT paper over the facts.
