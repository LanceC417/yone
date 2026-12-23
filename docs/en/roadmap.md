English | [简体中文](../zh-CN/roadmap.md)

# Yone development roadmap from scratch

This roadmap separates delivered, locally verified behavior from future goals. It is not a promise of dates, production fitness, or third-party interoperability. The [ADR index](adr/index.md) is authoritative for decisions; [compatibility](compatibility.md) and [testing](testing.md) record the evidence limits.

## 1. Status at a glance

| Stage | Goal | Recorded status (2026-12-23) |
| --- | --- | --- |
| Released v0.1.0 | Strict loopback kernel and stable development boundaries | Immutable annotated tag for the limited four-crate baseline. |
| v0.2.0 documentation baseline | Bounded opt-in runtime capabilities, explicit profiles and local diagnostics | Dated and locally verified in the private workspace; this documentation does not itself create a tag or publish anything. |
| Work after v0.2.0 | Next changes under semantic-versioning and evidence rules | No committed scope or date; Unreleased changelog entries are empty until change lands. |
| Q0 test foundation | Deterministic seams, attributable evidence and honest limits | Incomplete and not exited. Local checks exist, but exact-minimum toolchain execution remains unverified and earlier reports/counts are historical. |
| S5 production vertical loop | Broader executable protocols, runtime DNS policy, production inbound modes and complete control | Not delivered. Only the bounded v0.2.0 subset exists. Positive runtime evidence beyond plaintext is limited to synthetic-loopback Shadowsocks AEAD (AES-128-GCM/AES-256-GCM); VLESS v0 is also covered only over raw plaintext TCP. No positive public-WebPKI TLS, VLESS over TLS/WebSocket or real remote evidence exists. |
| S6–S8 | System integration, ecosystem breadth and sustained validation | Future direction only; no delivery commitment, audit, certification or device validation. |

## 2. Delivered v0.1.0 baseline

The annotated tag `v0.1.0` freezes a four-crate workspace: `yone-core`, `yone-runtime`, `yone-ffi`, and development-only `yone-testkit`. It provided strict parsing of a limited rule/direct subset, loopback mixed HTTP/SOCKS5 with DIRECT/REJECT only, and C ABI v1. Rules were DOMAIN, DOMAIN-SUFFIX, DOMAIN-KEYWORD and literal IP-CIDR/IP-CIDR6 with explicit no-resolve and a terminal MATCH. No CLI, named proxy execution, remote protocols, UDP, DNS policy, hot reload or control API was part of that release. Later files do not retroactively change the tag.

## 3. v0.2.0 delivered increments and their limits

- **Runtime profiles.** Default legacy behavior remains available; only explicit `yone-profile: full-v2` selects `FullEngine`. Both expose immutable in-process configuration snapshots and pin admitted sessions. Full-v2 adds bounded named upstreams, extended statistics, atomic in-process reload, and manual selection for configured `select` groups. It executes only its documented subset; unsupported behavior never silently falls back to DIRECT.
- **Inbound boundary.** One loopback mixed listener without LAN access handles TCP HTTP CONNECT, plain HTTP GET/HEAD and SOCKS5 no-auth CONNECT. There is no TUN, system proxy takeover, LAN listener, UDP/QUIC relay, TLS server inbound or additional inbound type.
- **Named upstream boundary.** Full-v2 wires HTTP CONNECT, SOCKS5, Shadowsocks SIP004 AEAD, Trojan and VLESS v0 transport paths with strict outbound TLS checks. Bounded runtime loopback checks positively relay plaintext HTTP/SOCKS5 and, to in-test synthetic peers, named Shadowsocks with AES-128-GCM or AES-256-GCM and VLESS v0 over raw plaintext TCP (`tls: false`, no flow). HTTPS CONNECT and Trojan have only negative runtime checks against untrusted local TLS endpoints. These synthetic peers are not independent production implementations; no positive public-WebPKI TLS, VLESS over TLS/WebSocket, runtime ChaCha relay or real remote interoperability is established. VMess remains a configuration model, and unsupported protocols such as WireGuard, Hysteria2, TUIC and AnyTLS are not executable.
- **Standalone libraries.** `yone-dns` provides a bounded wire codec, cache/stub resolution and UDP/TCP/DoT/DoH client transports without runtime integration. `yone-import` parses already-fetched inputs offline into typed models without fetching, saving, installing or applying. `yone-transport` supplies strict TLS and protocol client primitives; its protected paths are integrated as bounded runtime code but are not remote validation.
- **Local tools and governance.** `yone` CLI, additive FFI methods and loopback control enable preview/import inspection, status, reload and manual selection. Known interface gap: full-v2 `explain` is not yet reachable through the public facade. License texts, policies, bilingual changelogs, pinned read-only CI and manual artifact-only release draft tooling do not publish the repository or certify the software.

## 4. Q0: make the test foundation accountable (not exited)

Q0 requires reproducible evidence for each claimed boundary. The workspace now has local tests, offline/locked Cargo checks, bilingual documentation checks and release consistency scripts. CI definitions alone are not evidence that remote CI executed. The workspace declares Rust 1.88 as MSRV; exact-minimum execution remains unverified here, with host validation on Rust 1.95. Reports predate the current eight-crate workspace and must not be restated as current totals or coverage. No independent audit, external certification, mobile/OHOS device validation, or Q0 exit is claimed. Fresh, attributable verification of the expanded runtime remains part of this open foundation work.

## 5. S5: production vertical loop (future, not delivered)

- **S5.1 Runtime coverage.** Expand only through explicit accepted decisions and tests. Still missing: UDP/QUIC and TUN relay, broader executable rule/action coverage, automatic health-based group selection, fallback/load-balance/relay/nested groups, VMess execution, REALITY/Vision or VLESS encryption, gRPC/H2, multiplexing, server-side protocols and multi-hop. Facts unavailable at runtime fail closed rather than being guessed.
- **S5.2 DNS policy and leakage evidence.** The standalone resolver is not wired into runtime. There is no executable DNS policy, system-resolver interception, fake-IP packet interception, DNS-leak guarantee, DNSSEC or DoQ. A full-v2 configuration enabling runtime DNS is rejected.
- **S5.3 Subscriptions and credential lifecycle.** Offline import is not subscription acquisition or activation. No automatic subscription fetch/update, runtime providers or rule providers, save/install/apply pipeline, QR camera/generation path, secure credential vault, or production secrets management is delivered.
- **S5.4 Operations and protocol proof.** No GUI, daemon/system service, mobile shell, file watcher, SIGHUP reload, rebinding, session migration, persistence, remote control, authenticated TLS control plane, or multi-hop routing. Production readiness is not established by these local tests and would require broader runtime evidence and independent interoperability validation. In particular, no positive public-WebPKI TLS (including HTTPS CONNECT and Trojan), VLESS over TLS/WebSocket, runtime ChaCha20-IETF-Poly1305 relay or real remote interoperability evidence exists; synthetic in-test peers are not independent production implementations.

## 6. S6–S8: platform and ecosystem work (future)

S6 system integration would require independently validated desktop, server and device adapters with lifecycle, privilege and rollback evidence. S7 ecosystem breadth would require accepted, implemented and tested protocol/configuration extensions rather than declarations alone. S8 sustained validation would require repeatable cross-platform and minimum-toolchain runs, security maintenance and external review where appropriate. None is scheduled or claimed complete. Public source visibility, publishing artifacts, or making release announcements are separate owner decisions; private local validation must not be presented as public release or external assurance.

## 7. Definition of done and change discipline

A roadmap item is delivered only when the repository records its actual boundary, accepted decision status, implementation, reproducible tests and honest limitations. Update [README](../../README.md), bilingual changelogs and technical docs together; follow [RELEASING](../../.github/RELEASING.md) for version and tag rules. Keep Proposed models or plans out of delivered claims, never promote unimplemented behavior by documentation alone, and never imply an audit, certification, service-level guarantee or production security where none exists.
