English | [简体中文](../zh-CN/compatibility.md)

# Yone compatibility and protocol support baseline v1.0

| Item | Content |
| --- | --- |
| Status | v1.0, established 2026-12-21 as scope and acceptance baseline; calibrated on 2026-12-23 with the recorded release/unreleased implementation boundary. It is not a list of delivered features or a fresh verification report |
| Authoritative scope | Compatibility claim rules, protocol/transport catalog, phased scope, configuration/rules/groups/DNS targets, and addition and retirement processes |
| Exclusions | Does not replace the [architecture invariants](architecture.md), [testing gates](testing.md), [Q0 blueprint](test-foundation.md), [import baseline](import.md), or current code and measurement records |
| Naming reference | Fixed version of the [official mihomo meta-docs](https://github.com/MetaCubeX/meta-docs/tree/0ec4dad4496d905b42db3794c49b2ce690a13a5b), used to check for omissions and verify names; not an implementation source, and does not imply behavioral equivalence with any mihomo release |

"MUST/MUST NOT" are project constraints; **B1–B4 define delivery dependency order, not date commitments**. "Planned" in the tables does not mean code already exists. Only `v0.1.0` is tagged; the unreleased workspace contains bounded local evidence described in Section 2, not general support. A capability may be marked "Measured" only with complete measurement evidence, version, scope and limitations; no blanket compatibility is claimed.

## 1. Compatibility claims

Yone accepts Clash/mihomo-style configuration as a long-term migration entry point, but separates compatibility into four independent claims; satisfying one does not satisfy the other three. The channels and formats through which users introduce configuration—paste, files, clipboard, sharing, QR codes, or subscription links—are accepted separately under the [configuration import and format compatibility baseline](import.md). Recognizing text does not imply protocol or policy capability.

| Dimension | Meaning when satisfied | Required evidence | Not implied |
| --- | --- | --- | --- |
| Configuration compatibility | Can read, canonicalize, and validate configuration according to an explicit profile | Positive and negative examples, boundary/malformed inputs, diagnostic locations, and capability checks | Traffic can use that protocol; every referenced field takes effect |
| Policy compatibility | Semantics such as rules, resolution paths, group selection, and reload are consistent within the declared scope | Black-box differential testing against a pinned reference version, deterministic expectations, and handling of differences | Configuration format parsing succeeds; arbitrary scripts or undocumented behavior match |
| Wire-protocol interoperability | The specified protocol mode/transport interoperates between two real network endpoints | Public specifications or standard vectors, at least one independent implementation as the peer, bidirectional payloads, and failure cases | Support for all historical protocol versions, all transport combinations, or equivalent performance |
| Host availability | A given OS/device can integrate through the real system and stop safely | T7/T8 evidence from the corresponding physical device or real system | Compilation success, emulators, or experience on other platforms as a substitute |

- **MUST NOT overgeneralize**: Yone MUST NOT make blanket claims such as "fully compatible with mihomo," "fully equivalent," or "supports a protocol" without specifying mode, direction, and verified versions. Releases, UI, and READMEs MUST use the three labels "verified," "current slice," and "planned"; roadmap batches do not equal existing capability.
- **Identify, validate, then enable**: A configuration being parseable does not mean it is runnable. Before enablement, Yone MUST validate every field that affects routing, resolution, authentication, transport, system takeover, or secure defaults. If any required capability is unsupported, Yone MUST fail explicitly and MUST NOT treat the target as DIRECT, skip rules, or disable validation by default.
- **Compatibility does not mean replicating defects or internal implementations**: Yone does not promise identical log wording, memory layout, internal error details, script runtime, or benchmark scores. Obvious vulnerabilities or insecure defaults in a reference implementation MUST NOT be inherited as product defaults; when an exception is to be allowed, only explicit configuration MAY assume the risk, and Yone MUST NOT silently downgrade.
- **Keep statements about applicable rules within scope**: mihomo rules, groups, DNS, sniffing/fake-IP, platform integration, and control interfaces are each registered by category. The categories listed in this document form the known complete catalog; this does not mean acceptance vectors have been written for every field or combination. New items are added under Section 8, and B3/B4 items already in the catalog do not disappear merely because implementation has not started.

## 2. Current recorded boundary (v0.1.0 tag and unreleased work)

**Recorded boundary as of 2026-12-23.** Only `v0.1.0` is tagged, and its contents are the frozen limited loopback baseline. The workspace after that tag is unreleased; no date, feature promise, or `v0.2.0` publication is implied. This document asserts no fresh aggregate test count, coverage percentage, or real-remote interoperability result; reports checked into the repository are dated historical evidence. Q0 remains incomplete and has not exited. The [ADR index](adr/index.md) is authoritative for decision status: ADR-0022–0026 and 0028–0031 are accepted only with their stated limits, while ADR-0018–0021 and 0027 remain Proposed. No independent security audit, external compliance certification, or production-readiness assurance is claimed.

| Area | Current recorded state (2026-12-23) | Not claimed |
| --- | --- | --- |
| Released tag `v0.1.0` | Annotated signed tag covering four crates: the strict YAML/rule subset and limited loopback forwarding described below. Its tagged contents, including the later governance files not present in that snapshot, are unaffected by this calibration. | No later unreleased work is part of the release, and no production-ready general proxy is claimed. |
| Default runtime after the tag | The legacy engine remains the default. Exact opt-in plaintext `s5-outbound: named-tcp-v1` supports HTTP CONNECT and SOCKS5 TCP upstreams, paired with `s5-select: manual-select-v1` deterministically selecting one validated endpoint. Additive accounting/statistics and observer-worker teardown accompany explicit in-process atomic `Engine::reload_config`. Bind address, port and log level are immutable. The compiled FFI discovery marker for the limited additions remains `candidate: true, accepted: false`. | Not production TLS or an encrypted runtime upstream. No automatic health probing, load balancing, retry, failover or fallback. No watcher/SIGHUP, session migration, persistence or remote management. |
| Offline preview, import inspection and CLI | The unreleased `yone` binary offers version/help, offline `check`/`explain`, bounded `preview`/`import` and local loopback `serve` with optional token-protected control routes. Offline FFI methods `core.preview_config` and `core.import_preview` accept bounded input, do not change the runtime registry or access network/filesystem, and return redacted projections. `runtime.reload` is additive. | No fetch, save, install, apply or configuration activation; no GUI or mihomo REST/WebSocket management API. Redaction is a response contract, not an audit. |
| Standalone `yone-dns` library | DNS wire codec, cache/stub resolver, explicit hosts/fallback policies, TTL/negative/singleflight handling, fake-IP allocator, and built-in UDP/TCP/DoT/DoH client transports, with strict rustls certificate verification for DoT/DoH. An injected `DnsTransport` seam exists; the built-in transport fails closed with `RoutingUnavailable` when `respect_rules` is requested. | Not wired into runtime or session routing, never the system resolver, and not a DNS leak-prevention or TUN interception guarantee. No DNSSEC, DoQ, OS resolver integration or claimed production DNS service. |
| Standalone `yone-import` library | Pure offline bounded parser for already-fetched Clash proxy YAML, plaintext share-URI lists, single links, Base64/Base64url wrappers and SIP008 JSON into typed model data. Default strict whole-input validation or `ItemErrorPolicy::Collect` with rejected entries; always rejects `allowInsecure`/skip-certificate-verify forms. | Parsing or collecting a share link does not execute, dial, validate runtime capabilities or save it. No network/file I/O, subscription download, auto-update, QR camera/generation, install or apply. Explicit Rust export can contain secrets; only redacted inspection crosses CLI/FFI. |
| Standalone `yone-transport` library | Strict TLS (certificate and hostname verification), RFC6455 WebSocket/WSS byte streams, Shadowsocks SIP004 AEAD (AES-128-GCM, AES-256-GCM, ChaCha20-IETF-Poly1305), Trojan handshake over caller TLS, and VLESS v0 raw TCP request/response primitives behind explicit configuration/connector APIs. | No runtime integration or real remote interoperability evidence. Excludes REALITY, Vision/VLESS encryption or flow, UDP, server listeners, HTTP CONNECT, non-TCP/QUIC, legacy Shadowsocks stream ciphers, WebSocket extensions/subprotocols, multiplexing and VMess/mTLS. |
| Opt-in pure `full-v2` core module | Pure policy models, rules, groups, DNS and provider declarations with validation and local tests; no I/O and no production runtime wiring. | Runtime, CLI and FFI neither expose nor execute it. Its presence is not acceptance of a runtime implementation and does not change the default engine boundary. |

**Released tag contents.** The `v0.1.0` baseline is narrower than the unreleased workspace. The following recorded subset is historical release scope, not a claim about all later work:

| Configuration / behavior | Recorded v0.1 state | Boundary |
| --- | --- | --- |
| Configuration subset | Strict single-file YAML: `mode` (`rule`/`direct`), numeric `mixed-port`, loopback `bind-address`, `log-level` and `rules` with documented defaults; `proxies` and `proxy-groups` are declaration diagnostics only. | Malformed, unsafe or unsupported activation fields are rejected rather than silently treated as executable. |
| Rules | `DOMAIN`, `DOMAIN-SUFFIX`, `DOMAIN-KEYWORD`, `IP-CIDR` and `IP-CIDR6`; IP rules require literal `no-resolve`. A `rule` list requires terminal `MATCH`. | Missing or early `MATCH` and implicit `DIRECT` fallback are rejected. This is not full mihomo rule compatibility. |
| Outbound selection | Only `DIRECT` and `REJECT` are executable. | Selecting a declared remote proxy is reported unsupported and rejected, never rerouted to `DIRECT`; no remote proxy, naming group, health check or failover is delivered by this baseline. |
| Inbound | Loopback `mixed` listener: HTTP `CONNECT`, plain HTTP `GET`/`HEAD` with one forward and response-only relay, and SOCKS5 no-authentication `CONNECT`, with connection/byte counters. | No UDP ASSOCIATE, authentication, TUN/transparent capture or non-loopback exposure is claimed. |
| Control and observation | In-process C ABI v1/JSON runtime and development-only testkit used for local evidence. | No shipped GUI, OS service, external control API or host adapter; external historical host checks are not current repository verification. |

**Evidence and implementation limits.** The released table above and later bounded local tests are not fresh aggregate totals or an independent remote-peer matrix. In particular, standalone library tests use local synthetic peers, and accepted limited ADR statuses never promote Proposed candidates. See the [testing standard](testing.md) and [import baseline](import.md) for the evidence still required.

## 3. Remote outbound protocol catalog

The direction frozen first is "outbound client connecting to a node"; inbound server support is listed separately. Type names are recognized by the `type` values of the naming reference. The profile for each type MUST state its versions, modes, address families, authentication, stream/UDP behavior, transport, and security combinations. **A protocol name appearing in the table does not mean arbitrary transports may be combined with it**; combinations not listed in a verified profile MUST be rejected at compile time or during capability checks.

| ID | Protocol / type name | Mainline acceptance scope (address these first; all planned) | Batch |
| --- | --- | --- | --- |
| Y-P01 | HTTP / `http` | Upstream HTTP CONNECT; proxy authentication such as Basic; upstream TLS; target domain-name passthrough; no UDP | B1 |
| Y-P02 | SOCKS5 / `socks5` | Unauthenticated and username/password authentication; CONNECT; UDP ASSOCIATE; IPv4, IPv6, and domain-name targets; remote resolution and error mapping | B1 |
| Y-P03 | Shadowsocks / `ss` | Modern AEAD and the 2022 series; TCP/UDP; SIP002 and the official specification; legacy stream-cipher algorithms are explicit migration items only | B1 |
| Y-P04 | VMess / `vmess` | Modern AEAD identity/payload; TCP and mainstream stream transports; UDP over stream; legacy `alterId`/MD5 migration compatibility is listed separately under B3 and is not a default for new configurations | B1 |
| Y-P05 | VLESS / `vless` | Identity verification; TLS/REALITY; Vision flow control; TCP/UDP over stream and the corresponding supported transports; no self-designed cryptographic algorithms | B1 |
| Y-P06 | Trojan / `trojan` | TLS nodes; authentication; TCP and UDP semantics; TLS-visible transports; default certificate/SNI verification kept separate from explicit overrides | B1 |
| Y-P07 | WireGuard / `wireguard` | Standard handshake, keys, PSK, allowed addresses, dual-stack, and keepalive; forwarding through a policy-constrained network interface; no self-implemented cryptography | B2 |
| Y-P08 | Hysteria2 / `hysteria2` | QUIC authentication; bidirectional streams; UDP forwarding; certificate verification; bandwidth control; Salamander obfuscation; port hopping; extensions such as Realm are listed separately and are not inherited by default | B2 |
| Y-P09 | TUIC / `tuic` | v5 as the baseline: QUIC; Token or UUID+password identity; TCP/UDP relay; stream multiplexing; cancellation and limits; v4 compatibility is listed separately | B2 |
| Y-P10 | AnyTLS / `anytls` | Interoperability for TLS, authentication, TCP/UDP, session reuse, and padding policy; incidental behavior of the reference implementation is not treated as specification | B2 |
| Y-P11 | Hysteria (v1) / `hysteria` | Legacy node migration; authentication, QUIC, proxy/UDP modes, and configuration fields accepted against a pinned specification | B3 |
| Y-P12 | TUIC v4 / `tuic` | Legacy v4 node migration; claimed separately from v5, and v5 success MUST NOT substitute for it | B3 |
| Y-P13 | ShadowsocksR / `ssr` | Explicit migration for legacy nodes; accepts only cipher/protocol combinations with a public specification and active maintenance; weak algorithms are disabled by default with a prominent warning | B3 (conditional) |
| Y-P14 | Snell / `snell` | Interoperability with current nodes; work starts only when a lawful public specification or an authorized independent peer exists; compatibility is not completed by copying or decompiling a GPL implementation | B3 (conditional) |
| Y-P15 | SSH / `ssh` | Standard key/password authentication; target forwarding and limited stream semantics; no advance commitment to UDP | B3 |
| Y-P16 | Mieru / `mieru` | TCP/UDP transport, authentication, and obfuscation parameters for the corresponding version; the profile is fixed only after both a public specification and an independent peer are available | B3 |
| Y-P17 | Sudoku / `sudoku` | Server/authentication, the corresponding TCP/UDP modes, and boundaries; a promoted claim only after the protocol specification and test peer are stable | B3 (conditional) |
| Y-P18 | ShadowQUIC / `shadowquic` | QUIC versions supported by the current public specification; identity authentication; streams and UDP over stream; dependencies such as JLS are verified separately | B3 |
| Y-P19 | TrustTunnel / `trusttunnel` | Identity authentication; the actual supported scope of both TLS and QUIC carriers; TCP/UDP; multiplexing; the baseline is refined after measurement against a pinned version | B3 |
| Y-P20 | MASQUE / `masque` | IETF H2/H3 tunnels; proxy/target modes and IP-stack semantics; a new protocol family with its own profile, not treated as an ordinary byte stream | B3 |
| Y-P21 | OpenVPN / `openvpn` | Controlled TUN semantics; certificate and account authentication; UDP/TCP; data-channel ciphers; multiple modes that require L3; an ADR first, then the support matrix is frozen | B4 |
| Y-P22 | Tailscale / `tailscale` | Identity/state directory; control plane/DERP; routing and exit nodes; requires persistent state and resource budgets | B4 |
| Y-P23 | EasyTier / `easytier` | Virtual-network identity; peer discovery/transport; routing and exit nodes; modeled separately from ordinary outbounds | B4 |
| Y-P24 | ZeroTier / `zerotier` | Network ID; identity state; L2/L3/MTU and underlying transports; packet adaptation is not simplified into a TCP tunnel | B4 |

**Boundary notes**:

- B1–B2 are the ten categories that the first mainline MUST accept item by item. Establish the TCP basics first, then extend to QUIC/UDP/multiplexing, without requiring all deliveries in a single release. B3 covers long-tail and old-to-new transition items. B4 requires system-level integration of control planes, persistent identity, and virtual-network stacks, and MUST NOT be passed off as "one more SOCKS layer."
- Legacy versions, legacy algorithms, proprietary protocols, or experimental features MAY be claimed only with a separately listed profile and measurement evidence. Items that cannot be verified because a lawful specification, maintained library, or independent peer is missing remain conditional. When a secure default is unavailable, Yone MUST reject explicitly and MUST NOT restore obsolete weak cipher suites in the name of compatibility.
- Only public protocol specifications, behavioral observations, standards, and self-built tests are reused. Source code from GPL reference implementations MUST NOT be copied into Yone. License, dependency, and trademark boundaries follow the [architecture baseline](architecture.md) and the project [README](../../README.md).

**Current implementation note (2026-12-23):** The outbound catalog is target scope, not an inventory of available runtime protocols. Runtime execution remains the legacy loopback baseline plus the bounded opt-in plaintext named-TCP profiles in Section 2. `yone-import` can parse many listed model/share-link formats into typed data without executing them; `yone-transport` supplies standalone strict-TLS, WebSocket/WSS, Shadowsocks SIP004 AEAD, Trojan and VLESS v0 TCP client primitives, but none is runtime-integrated or evidence of real remote interoperability. All other catalog entries and proposed ADRs keep their target/Proposed status.

## 4. Inbound listeners and system takeover

| Capability | Target scope | Current state and boundary |
| --- | --- | --- |
| Local proxy inbound | HTTP, SOCKS5, and Mixed; complete authentication, IPv4/IPv6/domain names, TCP/UDP ASSOCIATE, errors, and limits | Released v0.1.0 has only loopback HTTP CONNECT/plain GET/HEAD and SOCKS5 no-auth CONNECT on the mixed listener. Unreleased opt-in profiles add plaintext named-TCP HTTP CONNECT/SOCKS5 upstreams only; no UDP, authentication, non-loopback listener or TUN. Future non-loopback listeners require explicit authorization and authentication policy |
| TUN | Each P0 platform provides virtual network interfaces/system routes through a platform bridge; the kernel runs only the platform-independent data plane; stream/DNS/ICMP/fragmentation/MTU semantics are explicit | Planned; advanced by the S6 and L3 data-plane workstreams. Working Rust protocol support does not make a VPN available and MUST NOT be claimed as such |
| Redirect / TProxy | Hosts that genuinely support it, such as Linux, provide transparent capture, with explicit platform and permission limitations | Planned, adapted per platform; MUST NOT be generalized as cross-platform support |
| Server-side proxy listeners | After the corresponding outbound protocol is verified, provide mihomo-style server listeners for HTTP/SOCKS5/Mixed, Shadowsocks, VMess, VLESS, Trojan, AnyTLS, Snell, Mieru, Sudoku, TrustTunnel, and QUIC-based protocols: Hysteria2 (including Realm), TUIC v4/v5, and ShadowQUIC | Planned and claimed independently; outbound success does not imply server-side support. Each item MUST have independent client-to-Yone peer measurements, authentication/abuse limits, and resource isolation |

Server-side exposure of public ports, TLS termination, certificate loading, user authentication, UDP reflection/amplification, and concurrency admission are independent security review areas. Self-built peers MAY be used in testing and development, but test-only peers MUST NOT be counted as production server capability.

## 5. Protocol-dependent transports and security layers

Transport and security layers are reused as independent profiles instead of being duplicated for each protocol; cryptography is delegated to maintained cryptography, TLS, and QUIC libraries. The acceptance combinations for each protocol are governed by its profile; the following is the planned coverage catalog:

| Catalog item | Target and dependencies | Batch |
| --- | --- | --- |
| TCP and TLS core | TCP streams, TLS 1.2/1.3, SNI/ALPN, certificate-chain/hostname/expiry verification, explicit `skip-cert-verify`/SNI/ALPN parameters and their security-risk boundaries; client fingerprinting capabilities are listed separately by verifiable compatibility surface | B1 |
| TLS extensions | REALITY is prioritized with VLESS; ECH, ShadowTLS, Restls, JLS, TLSMirror, and similar extensions are added one by one based on a public release specification, maintenance status, independent peer, cryptography, and security review, and are not merged with ordinary TLS as one item by default | REALITY: B1; others evaluated individually on evidence (from B3) |
| WebSocket / HTTPUpgrade | RFC6455 framing and masking, path/header/timeout/backpressure, early data, and HTTPUpgrade mode are verified separately, without relying on browser-environment assumptions | B1 |
| HTTP/2 and gRPC | Flow control, multiplexing, cancellation and resource reclamation, host/path/service-name, ALPN, and TLS carriage | B1 |
| XHTTP / mKCP / Mekya | The chunking, upstream/downstream, session/buffering, or fixed transport parameters in the reference documentation; XHTTP in particular changes quickly, so only selected versioned profiles are frozen and updates are not followed automatically | XHTTP evaluated after B2; the others are B3 conditional items |
| QUIC foundation | Standard QUIC/TLS 1.3, flow control, explicit choices for connection migration, timeouts, and 0-RTT, congestion control, and security boundaries; driven by requirements from Hysteria2/TUIC/ShadowQUIC/MASQUE and others | With B2; the foundation is verified with the first QUIC protocol |
| Protocol extensions | The Salamander/port hopping/Realm extensions of Hysteria2, AnyTLS padding/session, gRPC multiplexing, and similar features each have independent switches and acceptance; basic interoperability does not automatically imply support for additional extensions | Per protocol, item by item |

**Current implementation note (2026-12-23):** The transport/security table is the planned coverage catalog. Only `yone-transport` primitives (strict TLS; RFC6455 WebSocket/WSS byte streams; Shadowsocks SIP004 AEAD with AES-128-GCM, AES-256-GCM or ChaCha20-IETF-Poly1305; Trojan over caller TLS; VLESS v0 raw TCP) have local synthetic tests, alongside standalone DNS UDP/TCP/DoT/DoH client transports. They are not runtime-integrated. REALITY, Vision/VLESS encryption or flow, multiplexing, QUIC/UDP, server listeners, legacy ciphers, VMess/mTLS and the remaining listed extensions/protocols are not implemented as accepted runtime capabilities.

## 6. Configuration, rules, groups, DNS, and control-plane targets

### 6.1 Configuration, subscriptions, and providers

| Area | Target | Boundary |
| --- | --- | --- |
| Clash/mihomo-style configuration | Accept `proxies`, `proxy-groups`, `rules`, `sub-rules`, `proxy-providers`, `rule-providers`, `dns`, `tun/listeners`, `tunnels`, `mode`, and regular port/binding/logging/sniffing/performance switches according to the capability each belongs to, or reject them explicitly | The goal is not merely to parse strings; unsupported fields that affect activation MUST NOT be ignored. Non-behavioral metadata (such as icons/display) MAY be ignored with notice, and the classification table is fixed as implementation proceeds |
| Configuration modes | `rule`, `global`, `direct` and the target semantics of the existing strict `rule` mode; switching takes effect atomically, and failure preserves the previous generation | The default runtime remains the legacy `rule`/`direct` subset. Opt-in exact plaintext named outbounds/manual selection are accepted only as limited ADRs 0023/0029; explicit in-process atomic `Engine::reload_config` does not make `global` or a full mode-switching interface available. Pure full-v2 policy models are not runtime execution |
| Proxy / Rule Provider | Local files, HTTP(S) fetching, periodic updates, request headers, ETag/conditional caching, format/size/behavior-type restrictions, rule-set formats, and local fallback policy | Not implemented as runtime acquisition or execution. The unreleased standalone importer parses already-fetched text into typed models only; runtime does not fetch or execute providers. Missing capabilities must be rejected, not run as an empty table |
| Configuration import and subscription acquisition | A unified candidate pipeline: YAML files/paste, protocol share links, plaintext or Base64 URI lists, SIP008, QR codes, and similar inputs; channels, format adaptation, preview, atomic save, explicit enablement, and subscription update rules follow the [import baseline](import.md) | The released tag has legacy FFI embedded-YAML intake only. Unreleased `yone-import`, CLI inspection and additive FFI preview/import parse bounded offline data into typed/redacted models; they do not fetch subscriptions, save/install/apply, enable nodes, accept QR from a camera or imply runtime protocol support. Parsing success is not execution; secrets never appear in redacted diagnostics |
| External control API / UI | Optional mihomo external-control REST/WebSocket compatibility adapters: status, configuration/group/node switching, reload, connection/traffic/log redaction, proxy delay, and similar surfaces provided as subsets pinned to a fixed version; independent authentication defaults to local-only, controlled access | Not implemented as an external adapter or GUI. The unreleased CLI has only local loopback `serve` control routes with an optional token; it is not mihomo REST/WebSocket compatibility, remote management authority, or permission to open an unauthenticated control surface |

### 6.2 Rules and built-in actions

| Rule batch | Planned coverage |
| --- | --- |
| R1 basic routing | Keep exact semantics for the current six rule types; complete explicit fact-based rules such as `DOMAIN-WILDCARD`, `DOMAIN-REGEX`, `DST-PORT`/`SRC-PORT`, `SRC-IP-CIDR`/`SRC-IP-SUFFIX`, `IP-SUFFIX`, and `NETWORK`; `no-resolve`, `src`, and trailing `MATCH` behavior |
| R2 source context | `SRC-PORT`/`IN-PORT`/`IN-TYPE`/`IN-USER`/`IN-NAME`, `DSCP`, `UID`, and `PROCESS-NAME`/`PROCESS-PATH` (including wildcard/regex variants); facts MAY be matched only when the host provides them and authorization is granted, otherwise the corresponding configuration is explicitly unavailable and process identity is not guessed |
| R3 data and composition | `GEOIP`, `GEOSITE`, `SRC-GEOIP`, `IP-ASN`, `SRC-IP-ASN`, `RULE-SET`, `AND`/`OR`/`NOT`, `SUB-RULE`, and `REMATCH-NAME`; accompanying geo data/rule-set versions, updates, licensing, and size are not bundled with the kernel by default. New rule names are implemented only after entering this table |
| Built-in actions/policies | Current `DIRECT`/`REJECT`; target `REJECT-DROP`, `PASS`, `PASS-RULE`, `COMPATIBLE`, `DNS`, and `REMATCH` are defined explicitly against the reference; `PASS`/`REMATCH` affect only the matching flow and MUST NOT bypass policy or authentication. They are not remote encrypted protocols |

Rule evaluation uses the same compiled plan and interpreter; unsupported rules, missing required facts, and cycles/depth/size overflows MUST fail explicitly before enablement or in the corresponding session. Yone MUST NOT skip them to continue matching another outbound or quietly fall back to `DIRECT`.

### 6.3 Policy groups

| Group type/capability | Target semantics | Batch |
| --- | --- | --- |
| `select`, `url-test`, `fallback` | Manual pinning, selection by probe latency, and ordered failover; explicit timeout/interval/tolerance/failure thresholds, lazy background probing, and group nesting | G1 |
| `load-balance`, `relay` | Explicit distribution policy and per-session consistency; `relay` connects hop by hop through supported proxy chains, and any hop failure returns explicitly | G2 |
| Common group features | `proxy-providers` inclusion, `include-all`/`exclude`/`filter`/`exclude-type`, display metadata such as hidden/icon, default selection, group recursion/cycle rejection, and health checks that MAY declare their own egress | G2, following provider/rule progress; display fields are classified separately as not changing routing |

Only groups configured for automatic selection or failover MAY choose the next member according to their rules; when the selected node in a `select` group is unavailable, Yone MUST NOT silently switch nodes or fall back to `DIRECT`. Group state belongs to the current configuration generation; modifications MUST NOT affect sessions pinned to an older generation. Pausing or stopping reclaims probe tasks and connections.

### 6.4 DNS

| Batch | Target scope and boundary |
| --- | --- |
| D1 basic resolution | Explicit upstreams over UDP, TCP, DoT, DoH, and DoQ; independent upstream lifecycle/timeouts/concurrent coalescing/negative caching/TTL/cache keys; `nameserver-policy` and similar features selecting upstreams by domain or source; classification of direct versus proxied resolution; `respect-rules` loop prevention; system DNS MUST NOT be used as a silent fallback by default |
| D2 advanced policies | `hosts`, fallback/fallback-filter, resolution policy for the hostnames of proxy nodes themselves, DoH connection reuse/HTTP3 preference, explicit ECS configuration and its effect on cache keys; `fake-ip`/response handling involves session mapping, leak surfaces, and persistence, and MUST first pass an ADR and negative tests |
| D3 integrated resolvers | `system`, `dhcp`, `tailscale`, and `easytier` are enabled only after the corresponding platform or network adapter is implemented and measured; sources the platform cannot provide MUST report an explicit error and MUST NOT be falsely claimed as available |

DNS is part of observable policy: resolver requests MUST follow the declared egress/routing, and split-domain resolution and proxy-server hostname bootstrap MUST be loop-safe. Certificate verification, transaction ID/endianness, truncation fallback, and anti-spoofing are verified according to each transport capability. Caching and `fake-ip` are compatibility targets, and leak boundaries or unbounded growth MUST NOT be traded for field completeness.

**Current implementation note (2026-12-23):** `yone-dns` is a standalone bounded library with a DNS wire codec, caching stub resolver, hosts/fallback policies, a fake-IP allocator and built-in UDP/TCP/DoT/DoH client transports (strict TLS for DoT/DoH) tested locally. It is not connected to runtime or session policy, is never a silent system-resolver fallback, provides no system-DNS interception/leak guarantee, and has no DNSSEC or DoQ. The built-in transport fails closed with `RoutingUnavailable` when `respect_rules` is requested; the pure opt-in full-v2 DNS declarations are not runtime behavior.

## 7. Compatibility status, acceptance, and claims

### 7.1 Status definitions

| Status | Meaning |
| --- | --- |
| Measured | Acceptance for the corresponding batch is complete and reproducible evidence exists; the claim MAY be publicized only within the qualified direction/mode/version |
| Current slice | Only part of the semantics has been implemented/verified, with gaps stated item by item; a protocol name MUST NOT substitute for the mode scope |
| Planned (B/R/G/D batch) | In the target catalog but acceptance is not complete; no release date is committed |
| Conditional item | Requires at least one of: a lawful public specification, a maintained implementation, an independent peer, a security review, or real demand; no public claim is initiated while the condition is unmet |
| Retired/removed | Retain the original ID and reason; deprecated protocols MUST NOT be automatically migrated to insecure alternatives by default, and migration/rollback guidance MUST be provided |

Every evidence record MUST include: Yone commit/artifact digest, role (outbound/inbound/import), exact protocol version and mode, transport/security combination, independent peer and its version, test-case results, platform (when claiming host support), known uncovered items, and security boundaries. mihomo black-box differential testing MUST pin a commit/version and configuration scope; upgrading the reference version MUST trigger re-verification and MUST NOT silently move the target.

### 7.2 Definition of Done for a new protocol or capability

1. **Scope and specification**: Assign a new, non-reused ID and state the protocol/transport/rule or configuration category, target batch, specification version, allowed combinations, and explicit exclusions; review licenses, dependency sources, cryptography, and security risks.
2. **Configuration failure before traffic**: Positive and negative configuration/capability validation and clear, redacted diagnostics; unsupported, malformed, unauthenticated, wrong-certificate, or over-limit inputs MUST NOT produce implicit direct connections, DNS leaks, or half-enabled listeners.
3. **Normal and adversarial data planes**: Streams/datagrams and half-close/cancellation/backpressure/resource limits/statistics boundaries; at least one independent implementation interoperates according to the public specification; the production encoder and test oracle MUST NOT self-validate from the same source; where standard vectors exist, run them first.
4. **Policy and observable behavior**: Protocols that interact with routing/policy MUST verify rules, DNS, group selection, and reload/stop; key terminal states and errors are explainable, and secrets MUST NOT enter logs, errors, or metrics projections.
5. **Status and documentation**: After evidence is archived and the gate review passes, update the "Measured" boundary, user-readable limitations, and roadmap; outbound success alone MUST NOT be used to claim that inbound, TUN, other platforms, or all transports are equally available. A batch plan in this document does not automatically become measured merely because code exists.

## 8. Addition, promotion, retirement, and anti-drift process

1. **Observe without silently changing scope**: New protocols/transports/rules are named first in a design discussion or candidate list. Inputs not entered in the catalog are not guaranteed compatible; before implementation, update the corresponding catalog in this document and select a B1–B4/R/G/D batch. Later implementation of B3/B4 items already in the catalog does not require a separate project proposal, but MUST pass acceptance under Section 7.2.
2. **Classify by impact**: Conventional protocol/transport combinations within existing interfaces and dependency rules need only updates to the compatibility matrix, tests, and required technical records. For a new cryptographic trust model, an asynchronous/datagram/platform boundary, the introduction of `unsafe`/heavyweight dependencies, a change to default security policy, or a system/TUN capability, an [ADR](adr/index.md) MUST first be written and accepted. B4 network integration MUST have a standalone ADR by default.
3. **Queue by default; do not jump the line**: Newly emerging B3 candidates enter "conditional/follow-up" by default and MUST provide evidence of real demand or compatibility value. Before an item is promoted to B1/B2, this baseline and the roadmap MUST be explicitly adjusted; a new release of a reference implementation MUST NOT divert a committed mainline batch. Merging a new protocol MUST NOT bypass Q0 or the test gates.
4. **List versions and modes separately**: Protocol versions (such as TUIC v4/v5 and Hysteria v1/v2), distinct core modes, and additional transports/obfuscation/protocol extensions are assessed independently. A pass for an older version MUST NOT substitute for a pass for a newer version, and a pass for the base protocol MUST NOT substitute for a pass for an extension.
5. **Retirement leaves a trail**: Yone MUST still parse old configurations to report migration errors. Items removed from verification are downgraded to "retired," retaining their ID and reason in this document; support commitments MUST NOT be deleted silently, and previously secure configurations MUST NOT be diverted to `DIRECT`. Removing a public server endpoint or API MUST be accompanied by migration guidance and an ADR.
6. **Review**: At every phase exit, protocol addition or major upgrade, and before every release, check this document, the [README](../../README.md), the roadmap, tests, and real artifacts against one another; any claim that exceeds the evidence MUST be downgraded and corrected immediately. Future protocols, rules, DNS/group/platform capabilities MAY enter only through the catalog or an ADR; they MUST NOT become support facts out of nowhere in marketing pages, UI labels, or commit descriptions.

## 9. Change history

| Version | Date | Change |
| --- | --- | --- |
| v1.0 | 2026-12-21 | First froze the compatibility claim framework, the Y-P01–Y-P24 catalog, transport/inbound/rule/group/DNS/configuration targets, and the addition/retirement process; current capability remains only the v0.1 loopback DIRECT/REJECT slice |
