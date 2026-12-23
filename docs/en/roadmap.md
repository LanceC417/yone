English | [简体中文](../zh-CN/roadmap.md)

# Yone development roadmap from scratch

> Calibrated on 2026-12-23 against the code in the workspace. This roadmap states direction and evidence boundaries, not delivery dates or feature promises. The [ADR index](adr/index.md) is authoritative for decision status; only the signed annotated tag `v0.1.0` is a released version.

## 1. Status at a glance

Yone remains early-stage software pursuing a Rust-native proxy kernel across many platforms and device classes. The project has a tested limited loopback baseline and several bounded unreleased increments. It does not yet have a production remote-proxy runtime, shipped GUI, system VPN/TUN service, or platform adapter in this repository. No independent audit, external certification, production-readiness assurance, or real-remote interoperability result is claimed.

| Stage | Goal | Recorded status (2026-12-23) |
| --- | --- | --- |
| Released v0.1.0 | Strict loopback kernel subset and stable development boundaries | Tagged and frozen limited baseline; tag contents are not changed by later files |
| Unreleased work after the tag | Add bounded opt-in capabilities without overstating release scope | Present in workspace, not a release; compiled FFI discovery marker for limited additions remains candidate true, accepted false |
| Q0 test foundation | Deterministic seams, fixtures and attributable evidence | Incomplete and not exited; earlier reports and aggregate counts are historical |
| S5 production vertical loop | Real remote protocols, runtime DNS policy, subscriptions and complete control | Not delivered; only bounded pieces and standalone libraries exist |
| S6–S8 | System integration, broader ecosystem and sustained validation | Future direction, no date or delivery commitment |

## 2. Released v0.1.0 baseline

The sole release is the annotated signed tag `v0.1.0` dated 2026-12-23. Its four crates are `core`, `runtime`, `ffi` and development-only `testkit`. It provides strict parsing of a documented YAML and rule subset, executable `DIRECT`/`REJECT` only, a loopback mixed listener for HTTP CONNECT, plain HTTP GET/HEAD and SOCKS5 no-authentication CONNECT, visible counters, and C ABI v1 with contract/redaction tests. Remote proxy selection is rejected rather than rerouted. This is not a general proxy or production-readiness milestone.

## 3. Unreleased bounded work after the tag

- **Runtime:** exact opt-in plaintext `named-tcp-v1` HTTP CONNECT/SOCKS5 outbounds with paired deterministic `manual-select-v1` selecting one validated endpoint; additive accounting/statistics and non-blocking observer teardown. Explicit in-process atomic `Engine::reload_config` publishes routing snapshots while pinning existing connections; bind address, port and log level remain immutable. The default legacy engine is unchanged unless opted in. There is no production TLS runtime upstream, automatic health check, retry, load balancing, failover, watcher/SIGHUP, session migration, persistence or remote management.
- **Interfaces:** unreleased CLI `yone` offers bounded offline check/explain/preview/import and local loopback `serve` control. Additive FFI `core.preview_config`, `core.import_preview` and `runtime.reload` extend C ABI v1 without changing existing accepted ABI boundaries. Offline inspection is bounded and redacted, does not fetch, save, activate or apply, and never writes the runtime registry. Redaction is a contract, not an audit.
- **Standalone libraries:** `yone-dns` implements wire/cache/stub-resolver logic, hosts/fallback policies, fake-IP allocation and built-in UDP/TCP/DoT/DoH client transports (strict TLS verification on DoT/DoH); it is not wired to runtime, never falls back silently to system DNS and lacks DNSSEC/DoQ. `yone-import` is a pure offline parser for already-fetched proxy YAML, URI lists/single links, Base64 wrappers and SIP008 JSON; it yields typed models or collects rejected entries, but does not execute nodes, fetch subscriptions, use a QR camera or install/apply. `yone-transport` supplies standalone strict-TLS, RFC6455 WebSocket/WSS, Shadowsocks SIP004 AEAD, Trojan and VLESS v0 raw TCP client primitives; it is not runtime-integrated and lacks REALITY/Vision/VLESS encryption or flow, UDP, multiplexing, VMess/mTLS and server listeners.
- **Opt-in pure full-v2 core:** models, rules, groups, DNS and provider declarations with validation and local tests only. Runtime, CLI and FFI do not expose or execute it; it neither replaces the default engine nor implies an accepted production mode.

## 4. Q0: make the test foundation accountable (not exited)

Q0 remains incomplete. Deterministic in-memory environments, scripted peers, bounded parsers and local regression suites help test the baseline and bounded additions, but they do not prove broad OS fault handling, real remote interoperability, production-only coverage or enforced mutation thresholds. Exact execution under declared MSRV Rust 1.88 is not recorded; the checked-in Rust 1.85 measurement is historical, and earlier aggregate counts, coverage and mutation numbers are not restated as live results. The declared MSRV may be stricter than recorded host tests; ordinary host execution with current stable tooling does not substitute for exact minimum evidence. No independent security audit or certification exists.

## 5. S5: production vertical loop (future, not delivered)

- **Remote data plane:** move beyond plaintext bounded loopback profiles to production remote protocols, authentication, transport security, UDP/QUIC where applicable, and independent real-peer interoperability. Standalone primitives or local synthetic tests are not runtime delivery.
- **Runtime policy and DNS:** integrate explicit DNS responsibility, upstream selection, caching/leak boundaries, domain restoration and session semantics under accepted ADRs. The standalone DNS library and pure full-v2 declarations are groundwork, not an integrated resolver or DNS leak-prevention guarantee.
- **Import and subscriptions:** grow from offline parsing and redacted inspection toward explicit user channels, a unified validated candidate pipeline, preview, deliberate save and activation, and separately governed subscription refresh. No fetch/save/apply is implied now; parse success is not node execution.
- **Control and recovery:** evolve beyond local CLI inspection and limited in-process reload toward audited lifecycle, observability and recovery requirements without bypassing explicit authorization or declaring unverified fault tolerance.

## 6. S6–S8: platform and ecosystem work (future)

S6 concerns real system integration through thin host/platform adapters with explicit permissions, lifecycle and network extension boundaries. Earlier external host evidence is historical and not a shipped adapter. S7 covers broader extension: compatibility breadth, further transports and performance work only after foundations and evidence exist. S8 covers sustained validation and independent implementation diversity. None has a promised date, benchmark superiority, compliance status or production availability claim here.

## 7. Definition of done and change discipline

Every delivered claim must cite reproducible evidence tied to a commit, command, toolchain, scope and limitations; planned or Proposed work stays clearly separated from accepted and released capabilities. Version governance follows [the release policy](../../.github/RELEASING.md): only the owner changes release scope/version tags, and CI/release drafts create artifacts rather than publishing automatically. A public release, visibility change, registry publication or announcement is a separate owner decision; no engineering milestone on this roadmap authorizes it.
