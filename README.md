English | [简体中文](README.zh-CN.md)

# Yone

Yone is an independently developed Rust-native network proxy kernel. It aims to support mainstream platforms and diverse device classes through a shared, testable core. It is not a Rust port of mihomo: public specifications, observable behavior, and ecosystem test vectors inform an independent implementation.

The workspace contains eight crates, the C ABI v1 header, the local `yone` CLI, demonstration configuration, verification scripts, and bilingual documentation. It does not contain a GUI, operating-system VPN/TUN service, mobile adapter, or production deployment package.

## Current status

The latest release recorded by this documentation baseline is **v0.2.0 (2026-12-23)**, validated locally in the private repository. It is not an open-source announcement or proof of remote interoperability. The historical annotated tag `v0.1.0` remains immutable; its limited baseline is preserved below. See the [changelog](CHANGELOG.md) and [release policy](.github/RELEASING.md).

Yone remains early-stage software. No independent security audit, external compliance certification, production-readiness assurance, real-remote interoperability result, or mobile/OHOS device validation is claimed. The test foundation is incomplete. See [SECURITY.md](SECURITY.md) for reporting and support boundaries and the [ADR index](docs/en/adr/index.md) for dated decisions, including rejected proposals.

## What v0.2.0 provides

- **Two explicit runtime profiles.** The default legacy profile retains the v0.1 loopback engine and the opt-in plaintext `named-tcp-v1` HTTP CONNECT/SOCKS5 upstream support with paired `manual-select-v1`. Only an explicit `yone-profile: full-v2` configuration selects `FullEngine` through `RuntimeEngine`, the CLI, and FFI `runtime.create`. Legacy and full-v2 configurations are not silently rewritten into each other.
- **Bounded full-v2 runtime.** The inbound is one loopback mixed listener with no LAN access: HTTP CONNECT, plain HTTP GET/HEAD, and SOCKS5 no-authentication CONNECT over TCP. Actions include DIRECT, REJECT, REJECT-DROP, and explicit manual selection. No unsupported action or node falls back to DIRECT. UDP, TUN, automatic group selection, and other inbound listeners are not provided.
- **Named upstreams.** HTTP CONNECT supports optional Basic credentials and optional TLS; SOCKS5 supports no-authentication or RFC 1929 credentials and optional TLS; Shadowsocks uses SIP004 AEAD with `aes-128-gcm`, `aes-256-gcm`, or `chacha20-ietf-poly1305`; Trojan uses TCP with mandatory TLS; VLESS is v0 with no flow, raw TCP or TLS, and an optional WebSocket path. Outbound TLS uses strict certificate-chain and hostname verification with no skip-verification switch. Per-node custom-CA versus system-CA configuration is not provided. TLS terminates at the named upstream; this is not target TLS interception or a production security guarantee.
- **Rules and support limits.** The pure `full-v2` core models documented rule conditions, action types, and group/protocol declarations. Only the bounded subset wired into `FullEngine` is executable. Facts unavailable at runtime, such as resolved DNS addresses, user/UID, and process facts, fail closed if evaluation reaches them. VMess is a configuration model only; WireGuard, Hysteria2, TUIC, and AnyTLS are unsupported. Automatic url-test, fallback, load-balance, relay, nested group execution, and multi-hop are not available.
- **Local lifecycle and diagnostics.** The `yone` binary provides version, help, config check, preview, redacted import inspection, foreground `serve`, and loopback control routes for status, reload, explain, groups, and manual selection. Both backends publish immutable in-process snapshots, pin accepted connections to their selected snapshot, and advance the configuration generation on successful reload. Listener address, port, and log level remain immutable; there is no file watcher, SIGHUP reload, rebind, session migration, persistence, or remote management.
- **Offline inspection.** `yone preview`, `yone import`, FFI `core.preview_config`, and `core.import_preview` inspect already-supplied bounded input without creating a runtime, fetching a subscription, writing files, installing, or applying anything. Import inspection is redacted metadata, not execution or a protocol-support promise.
- **Governance and release engineering.** Full MIT and Apache-2.0 texts, security and contribution policies, bilingual changelogs, pinned read-only CI, manual artifact-only release draft workflow, and an offline version/changelog checker with self-tests. These gates do not publish the repository or create a release on their own.

## Recorded v0.2.0 limitations

- **yone-dns remains standalone.** The crate supplies a bounded DNS wire codec, cache/stub resolution, fake-IP allocation, and built-in UDP/TCP/DoT/DoH client transports with strict TLS for DoT/DoH. It is not wired into `RuntimeEngine`. A full-v2 config with `dns.enable: true` is rejected; there is no runtime DNS policy execution, system resolver interception, DNS-leak-proof claim, DNSSEC, or DoQ.
- **yone-import is offline only.** It parses already-fetched Clash proxy YAML, single share links or URI lists, Base64/Base64url wrappers, and SIP008 JSON into typed models, rejecting unsafe TLS options and optionally collecting item errors. Support for parsing a scheme is not support for executing it. The standalone crate never fetches, saves, installs, applies or publicly renders credentials, and there is no subscription auto-update or QR camera/generation path; applying a parsed import is a separate, unreleased, explicit runtime API described below.
- **Protected upstream evidence is bounded.** The full-v2 runtime integrates `yone-transport` upstream paths. Local synthetic loopback runtime checks positively relay plaintext HTTP/SOCKS5 and, against in-test synthetic peers, named Shadowsocks with AES-128-GCM or AES-256-GCM and VLESS v0 over raw plaintext TCP (`tls: false`, no flow/encryption). The additive embedding API `FullEngine::with_trust_anchors(config, trust)` supplies an explicit `TrustAnchors` trust source (re-exported by `yone-runtime` from `yone-transport`) for strict certificate and hostname verification of HTTP, SOCKS5, Trojan and VLESS TLS upstreams; `FullEngine::new` keeps the bundled WebPKI default. Trust anchors are not configurable through YAML, CLI or FFI, and verification cannot be disabled. Three of the four passing tests in `crates/yone-runtime/tests/full_tls_trust.rs` positively exercise local TLS upstreams on `127.0.0.1` against in-test synthetic peers when the repository test CA is explicitly trusted: HTTP CONNECT with ALPN `http/1.1`, SOCKS5 and Trojan authentication with payload relay pass; the fourth verifies that the default WebPKI and a wrong custom CA refuse the TLS HTTP CONNECT peer without direct fallback. VLESS over TLS is not positively exercised by those tests. Those synthetic peers are not independent production implementations. No positive public-WebPKI TLS, VLESS over TLS/WebSocket, runtime ChaCha relay or real remote interoperability evidence is claimed; no mobile/OHOS device validation is claimed.
- **Known interface gap.** In this build `RuntimeEngine::explain` still returns `UNSUPPORTED_PROFILE_FEATURE` for a full-v2 handle. Consequently CLI offline `explain`, control `GET /v1/explain`, and FFI `runtime.explain` expose only legacy explanations; the internal plan-aware full-v2 explainer is not reachable through those public entries. This does not remove the accepted reload, status, or manual-selection operations.
- **Other non-goals.** No GUI, system proxy takeover, TUN/VPN service, UDP/QUIC relay, TLS server inbound, VMess execution, REALITY, VLESS encryption/flow, gRPC/H2, multiplexing, automatic health probing/failover/load balancing, provider downloads, rule/proxy providers at runtime, SIGHUP/watcher, authentication control plane, remote management, or multi-hop routing. The runtime never implies production hardening, audits, or certification.

## Unreleased runtime import application (not in v0.2.0)

- **Explicit embedded API.** Not yet released, the additive embedder-only Rust API `FullEngine::apply_import(&self, baseline_yaml: &str, input: &[u8], options: ImportOptions, collision_policy: ImportCollisionPolicy) -> Result<ImportApplyReceipt, RuntimeError>` applies already-supplied bounded import bytes offline in memory to a running, explicitly enabled `full-v2` engine. `baseline_yaml` must equal the engine's current published semantic configuration snapshot; invalid, legacy and drifted baselines are rejected before publication (`IMPORT_BASELINE_INVALID`, `IMPORT_BASELINE_REQUIRES_FULL_V2`, `IMPORT_BASELINE_DRIFT`). This API is unavailable through YAML, CLI, FFI or control, and it does not fetch or download inputs, save to disk, persist subscriptions, migrate old configurations, create groups automatically, enable a stopped engine or make unsupported parsed schemes executable.
- **Atomic publication and preserved state.** Strict item handling (`ImportOptions::strict()`, the default) rejects the batch on any rejected input item; explicit collect mode (`ImportOptions::collect()`) keeps valid items and records rejected counts. After item selection, every imported candidate must still be executable with supported options or the whole batch is rejected atomically under either item policy. The receipt is redacted count/format metadata, not names, credentials, endpoints or configuration text. Existing manual selections and all non-proxy policy are preserved; a candidate that would invalidate a manual selection is rejected atomically. By default (`ImportCollisionPolicy::Reject`), a same-name proxy or group rejects the batch; explicit `Replace` replaces only a same-name proxy, never a group. Candidates must be executable within the recorded runtime subset and pass existing trust validation. Success publishes exactly one generation (`generation = previous_generation + 1`); any failure leaves the published snapshot unchanged. Already accepted sessions remain pinned to their old snapshot, while new sessions use the new one.
- **Bounded evidence.** The five tests in `crates/yone-runtime/tests/import_apply.rs` cover atomic rejection, redacted counts and an explicit-replace integration using real loopback HTTP CONNECT traffic with synthetic upstream peers and credentials. In that flow an already pinned session keeps using the old synthetic upstream credential while a new session reaches the new synthetic upstream with the new credential and receives its echo. Only HTTP CONNECT is exercised in the successful imported-traffic test; other supported protocols share runtime paths but were not each tested with successful imported traffic. This API is not a complete user import lifecycle, production-readiness claim or evidence for unsupported schemes.

## Historical released v0.1.0 baseline

The annotated tag `v0.1.0` identifies a limited functional loopback kernel frozen at that tag. Later governance files, license texts, CI, and release checks do not retroactively change it. Its workspace contained four crates: `yone-core`, `yone-runtime`, `yone-ffi`, and development-only `yone-testkit`. It offered strict parsing of a limited rule/direct subset; DOMAIN, DOMAIN-SUFFIX, DOMAIN-KEYWORD, and literal IP-CIDR/IP-CIDR6 rules with explicit no-resolve; terminal MATCH; loopback mixed HTTP/SOCKS5 with DIRECT/REJECT only; and C ABI v1. No CLI, named proxy execution, remote protocols, UDP, DNS policy, hot reload, or control API was released in that tag. See the dated [changelog](CHANGELOG.md) for the precise historical record.

## Repository layout

| Path | Contents |
| --- | --- |
| `crates/` | Eight workspace crates: core, runtime, FFI, testkit, CLI, DNS, import, and transport. |
| [`configs/demo.yaml`](configs/demo.yaml) | Synthetic legacy loopback demonstration configuration; no real nodes or credentials. |
| `scripts/` | Formatting, documentation, toolchain, release policy, and local verification tools. |
| `.github/` | Pinned read-only CI, manual artifact-only release draft workflow, and [release policy](.github/RELEASING.md). |
| `docs/en/` | Authoritative English technical documentation. |
| `docs/zh-CN/` | Official Simplified Chinese translations. |
| [`LICENSE-MIT`](LICENSE-MIT), [`LICENSE-APACHE`](LICENSE-APACHE) | Full license texts for the workspace `MIT OR Apache-2.0` declaration. |

## Build and verification

Run commands from the repository root. Building and testing requires Cargo and Rust 1.88 or later (edition 2021), as declared in `Cargo.toml`. The declared MSRV is Rust 1.88. A bounded local execution record for exact Rust/Cargo 1.88.0 on `aarch64-apple-darwin` at `main@2c014e808c65b6aa55a137d78e7795929d542719` (2026-12-23) reports passing `cargo check --workspace --locked --offline`, `cargo fmt --all -- --check` and `cargo test --workspace --locked --offline`: 520 passed, 0 failed, 0 ignored across 84 non-doctest harnesses (including three zero-test library harnesses) and eight doctest harnesses with no tests. This is only a bounded check/test/fmt record on that commit with the minimal profile plus rustfmt, not exhaustive 1.88 toolchain, Clippy, C FFI or release-script validation; the formal Rust gate remains Rust 1.95 and the ordinary recorded host uses rustc/cargo 1.95.0. Historical reports are not current aggregate coverage. Python 3.9 or newer is required for the standard-library release checker. Use only tools actually installed; optional linters are not assumed present.

```bash
cargo fmt --all -- --check
cargo test --workspace --locked
bash scripts/check-docs.sh
python3 scripts/check_toolchain.py
python3 scripts/check_release.py --tag v0.2.0
python3 scripts/test_check_release.py
bash scripts/check.sh
```

The direct commands separate formatting, tests, documentation checks, toolchain declaration validation, and release consistency. `bash scripts/check-docs.sh` validates bilingual structure, identifiers, links, repository paths, and fences, not semantic truth or translation quality. `scripts/check.sh` combines rustfmt, toolchain declaration, strict Clippy, and locked workspace tests; consult the script before substituting a shared `CARGO_TARGET_DIR`. The offline release checker validates workspace/crate versions, `Cargo.lock`, changelog structure and version agreement, canonical tags, and governance presence; it does not prove semantic compatibility or publish anything. CI runs verification gates with pinned actions and no publishing permission. Owner-controlled steps are in the [release policy](.github/RELEASING.md).

## Documentation

- [Architecture](docs/en/architecture.md), [compatibility](docs/en/compatibility.md), and [testing standard](docs/en/testing.md) distinguish implemented boundaries from target design and evidence requirements.
- [CLI reference](docs/en/cli.md), [FFI contract](docs/en/ffi.md), and [import baseline](docs/en/import.md) describe interfaces and limits.
- [ADR index](docs/en/adr/index.md) is authoritative for decision status. [Roadmap](docs/en/roadmap.md) records delivered stages and remaining gaps.
- [Changelog](CHANGELOG.md) records dated releases; [contributing](CONTRIBUTING.md) explains changes, tests, and reporting.

## License and independence

The workspace manifest declares `MIT OR Apache-2.0`; full texts are in [`LICENSE-MIT`](LICENSE-MIT) and [`LICENSE-APACHE`](LICENSE-APACHE). See [CONTRIBUTING.md](CONTRIBUTING.md) and [CONTRIBUTING.zh-CN.md](CONTRIBUTING.zh-CN.md). Unless explicitly stated otherwise, intentionally submitted contributions are offered under both licenses; submit only work you may license and record third-party notices. Trademark clearance for public distribution remains an owner decision.

Yone is independently implemented and contains no mihomo or Clash source code. Studying public behavior, specifications, and test vectors does not grant rights to third-party trademarks or conflicting licenses. No trademark search or formal legal certification is claimed.
