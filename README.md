English | [简体中文](README.zh-CN.md)

# Yone

Yone is an independently developed Rust-native network proxy kernel. The project has a long-term goal of supporting mainstream platforms and diverse device classes through a shared, testable core. It is not "mihomo in Rust": it studies public specifications, observable behavior, and test vectors of the wider ecosystem while retaining an independent implementation and product direction.

This repository contains the workspace crates, the C ABI header, demonstration configuration, verification scripts, and bilingual technical documentation. It does not ship a client GUI, operating-system network service, or proprietary device adapter.

## Current status

Yone is early-stage software. The only tagged release is the limited loopback baseline `v0.1.0` (2026-12-23). Development after that tag is **unreleased** and is not a `v0.2.0` release, dated commitment, or promise of feature scope. The dated records in [the ADR index](docs/en/adr/index.md) distinguish decisions accepted with explicit limits from proposals that remain Proposed.

No independent security audit, external compliance certification, production-readiness assurance, or remote-interoperability guarantee is claimed. See [SECURITY.md](SECURITY.md) for the current reporting and support boundary.

## Released v0.1.0 baseline

The annotated tag `v0.1.0` identifies a limited functional loopback kernel. Its tag contents are frozen; governance files, license texts, CI, and release checks added later do not retroactively change that tag.

- Strict parsing of the configuration subset `mode` (`rule`/`direct`), `mixed-port`, loopback `bind-address`, `log-level`, and `rules`; `proxies` and `proxy-groups` are declaration-only diagnostics.
- Rules `DOMAIN`, `DOMAIN-SUFFIX`, `DOMAIN-KEYWORD`, `IP-CIDR`, and `IP-CIDR6`; IP rules require `no-resolve` and literals only. A `rule` list must end in terminal `MATCH`; missing or early `MATCH` and implicit `DIRECT` fallback are rejected.
- Executable outbounds `DIRECT` and `REJECT` only. Selecting a declared proxy is reported as unsupported and rejected, never rerouted to `DIRECT`.
- A loopback mixed listener for HTTP `CONNECT`, plain HTTP `GET`/`HEAD`, and SOCKS5 no-authentication `CONNECT`, with visible connection and byte counters.
- The `yone-core`, `yone-runtime`, `yone-ffi`, and development-only `yone-testkit` crates, including the C ABI v1 boundary documented in [`yone.h`](crates/yone-ffi/include/yone.h).

## Unreleased development on this branch

The following work is present in the workspace after the released tag. It is bounded, opt-in where applicable, and does not turn v0.1.0 or the project into a production-ready proxy.

- **Limited plaintext named outbounds:** the exact opt-in `s5-outbound: named-tcp-v1` profile supports strictly validated plaintext HTTP `CONNECT` and SOCKS5 TCP upstream proxies, with explicit failure instead of fallback. The paired exact `s5-select: manual-select-v1` profile deterministically selects one validated named endpoint; it adds no automatic health probing, load balancing, retry, or failover. Loopback tests use synthetic credentials and locally authored peers, not real remote interoperability evidence.
- **Runtime accounting and reload:** additive capability/stats fields and non-blocking observation-worker teardown accompany the narrow named-outbound profile; their exact limits are recorded in the [FFI contract](docs/en/ffi.md). Explicit in-process `Engine::reload_config` atomically publishes a validated immutable routing snapshot while pinning existing connections and letting stop/destroy win. Bind address, port, and log level remain immutable; there is no file watcher, SIGHUP reload, session migration, persistence, or remote control.
- **Standalone libraries:** `yone-dns` is a bounded standalone DNS wire codec, cache/stub resolver, and built-in UDP/TCP/DoT/DoH client (strict TLS certificate checking on DoT/DoH), hosts/fallback policies and fake-IP allocation. `yone-import` is a pure offline bounded parser for already-fetched Clash proxy YAML, share-link URI lists and single links, Base64 wrappers and SIP008 JSON; it yields typed models and can report rejected entries, but never executes a node. `yone-transport` is a standalone strict-TLS, RFC6455 WebSocket/WSS, Shadowsocks SIP004 AEAD, Trojan and VLESS v0 TCP client-primitives library. These crates have local synthetic tests only. They are not wired into the runtime or system DNS, do not encrypt runtime upstreams, and establish no real remote interoperability; ADR-0027 remains Proposed.
- **Offline diagnostics and CLI:** the `yone` binary provides version, offline config check/explain, bounded offline draft preview, redacted import inspection, and local loopback `serve` with optional token-protected control routes. `yone preview` and `yone import` never fetch, save, activate, install, or apply a configuration. The [CLI reference](docs/en/cli.md) records bounds, output, and exit behavior.
- **Additive inspection over FFI:** `core.preview_config` and `core.import_preview` expose offline preview and redacted import metadata without runtime handles, registry changes, network access, or filesystem writes. The request envelope still bounds inputs; responses never contain raw configuration, secrets, or subscription payloads. Redaction is a documented response contract, not an audit or certification.
- **Governance and release engineering:** complete license texts, a security policy, bilingual contribution and changelog policies, pinned read-only CI verification, a manual artifact-only release workflow, and an offline release/version consistency checker. These gates do not publish the private repository or approve a release on their own.

## Not implemented or not claimed

No shipped GUI, system VPN/TUN service, or host adapter is present in this workspace. Runtime support for production remote proxy protocols and authentication, an encrypted runtime transport path, UDP relay, runtime-policy DNS resolution, system DNS interception, DNSSEC or DoQ, GEOIP, `RULE-SET`, subscription fetching/auto-update, QR scanning/import, and remote management are not accepted as available features. Offline typed-model parsing and standalone client primitives do not make a node executable or a runtime feature, and Proposed ADR-0027 stays Proposed. An opt-in pure `full-v2` core module provides policy models, validation and local tests only; runtime, CLI and FFI neither expose nor execute it. The default engine remains the legacy baseline plus the bounded unreleased additions described above. The test foundation and quality gates remain incomplete; passing bounded synthetic tests is not evidence of broad interoperability, security certification, or production readiness.

## Repository layout

| Path | Contents |
| --- | --- |
| `crates/` | Eight workspace crates: core, runtime, FFI, testkit, CLI, DNS, import, and transport libraries. |
| [`configs/demo.yaml`](configs/demo.yaml) | Synthetic v0.1 loopback demonstration configuration; no real nodes or credentials. |
| `scripts/` | Formatting, documentation, release policy, and bounded local verification tools. |
| `.github/` | Pinned read-only CI and manual artifact-only release draft workflows, plus [release policy](.github/RELEASING.md). |
| `docs/en/` | Authoritative English technical documentation. |
| `docs/zh-CN/` | Complete official Simplified Chinese translations. |
| [`LICENSE-MIT`](LICENSE-MIT), [`LICENSE-APACHE`](LICENSE-APACHE) | Full license texts for the workspace's `MIT OR Apache-2.0` declaration. |

## Build and verification

Run commands from the repository root. Building and testing currently require Cargo and Rust 1.88 or later (edition 2021), as declared by the workspace `Cargo.toml`. Use Python 3.9 or newer for the standard-library release checker; existing verification shell scripts may require a POSIX shell on Linux or macOS. Do not assume uninstalled optional tools are available.

```bash
bash scripts/check.sh
bash scripts/check-docs.sh
python3 scripts/check_release.py --tag v0.1.0
python3 scripts/test_check_release.py
```

`scripts/check.sh` covers rustfmt, the toolchain declaration, strict Clippy, and locked workspace tests. `scripts/check-docs.sh` covers bilingual structure, identifiers, links, paths, and balanced fences, not semantic or translation-quality proof. The release checker validates workspace version agreement, `Cargo.lock`, changelog structure, and the canonical tag format; its self-tests exercise negative cases too. CI runs these verification gates without publishing, tagging, or uploading release artifacts. See [the release policy](.github/RELEASING.md) for the manual owner-controlled steps.

## Documentation

- [Architecture baseline](docs/en/architecture.md), [compatibility baseline](docs/en/compatibility.md), and [testing standard](docs/en/testing.md) describe boundaries, planned support, and evidence requirements; plans are not delivered features.
- [CLI reference](docs/en/cli.md), [FFI contract](docs/en/ffi.md), and [import baseline](docs/en/import.md) describe interfaces and limits.
- [ADR index](docs/en/adr/index.md) is the authoritative decision status list. [Roadmap](docs/en/roadmap.md) records staged goals and current evidence limits.
- [Changelog](CHANGELOG.md) records released facts and unreleased work. [Contributing](CONTRIBUTING.md) explains changes, tests, and reporting.

## License and independence

The workspace manifest declares `MIT OR Apache-2.0`; the full texts are in [`LICENSE-MIT`](LICENSE-MIT) and [`LICENSE-APACHE`](LICENSE-APACHE). Governance details are in [CONTRIBUTING.md](CONTRIBUTING.md). Unless explicitly stated otherwise, intentionally submitted contributions are offered under both licenses; only submit work you are entitled to license and record third-party notices. The project owner remains responsible for any trademark clearance before public distribution.

Yone is independently implemented and contains no source code from mihomo or Clash. Studying public behavior, specifications, and test vectors does not grant rights to third-party trademarks or contradictory licenses. No target-market trademark search or formal legal certification is claimed here.
