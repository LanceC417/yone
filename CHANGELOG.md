# Changelog

All notable changes to Yone are recorded here, following [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning 2.0.0](https://semver.org/).

A dated release records a version validated and approved for tagging in this private repository; it is not by itself an open-source announcement. Tags use `vMAJOR.MINOR.PATCH` without leading zeroes or suffixes; headings and `Cargo.toml` use `MAJOR.MINOR.PATCH`. The `[Unreleased]` section records pending work not yet assigned to a dated release; an `- Unreleased` heading is only a planning draft. See [.github/RELEASING.md](.github/RELEASING.md) for bump rules and the manual owner-controlled checklist.

Yone is early-stage software. Entries describe bounded implementation and evidence; they are not security certifications, production-readiness guarantees, or real-remote interoperability claims.

## [Unreleased]

### Added
- `yone-runtime`: additive embedder-only `FullEngine::with_trust_anchors(config, trust)` accepts an explicit `TrustAnchors` source (re-exported by `yone-runtime` from `yone-transport`) for strict certificate and hostname verification of HTTP, SOCKS5, Trojan and VLESS TLS upstreams. `FullEngine::new` keeps the bundled WebPKI roots; YAML, CLI and FFI cannot select trust anchors, and verification cannot be disabled.
- Tests: three of the four passing loopback tests in `crates/yone-runtime/tests/full_tls_trust.rs` positively exercise local TLS upstreams on `127.0.0.1` against in-test synthetic peers when the repository test CA is explicitly trusted: HTTP CONNECT with ALPN `http/1.1`, SOCKS5, and Trojan authentication with payload relay. The fourth verifies that the default WebPKI and a wrong custom CA refuse the TLS HTTP CONNECT peer without direct fallback. VLESS over TLS is not positively exercised.
- MSRV evidence: a bounded 2026-12-23 local run of exact Rust/Cargo 1.88.0 on `aarch64-apple-darwin` at `main@2c014e808c65b6aa55a137d78e7795929d542719` passed `cargo check --workspace --locked --offline`, `cargo test --workspace --locked --offline` and the `cargo fmt --all -- --check` format check (520 passed, 0 failed, 0 ignored; 84 non-doctest harnesses and eight empty doctest harnesses). This is not exhaustive 1.88 toolchain, Clippy, C FFI or release-script validation and does not change the formal Rust 1.95 gate.
- `yone-runtime`: additive embedder-only `FullEngine::apply_import(&self, baseline_yaml: &str, input: &[u8], options: ImportOptions, collision_policy: ImportCollisionPolicy) -> Result<ImportApplyReceipt, RuntimeError>` applies already-supplied bounded import bytes offline in memory to a running explicit full-v2 engine. Invalid, non-full-v2 and drifted baselines are rejected before publication (`IMPORT_BASELINE_INVALID`, `IMPORT_BASELINE_REQUIRES_FULL_V2`, `IMPORT_BASELINE_DRIFT`). On success it preserves existing manual selections and non-proxy policy and continues to enforce trust validation. Default `ImportCollisionPolicy::Reject` refuses same-name proxy/group collisions; explicit `Replace` replaces only a same-name proxy, never a group. `ImportOptions::strict()` (the default) rejects the batch on any rejected input item, while explicit `collect()` keeps valid items and records rejected counts; after item selection, every imported node must still be executable with supported options or the whole batch is rejected atomically. Receipts report redacted counts/format metadata only, never names, credentials, endpoints or configuration text. Success publishes exactly one generation; any failure leaves the published snapshot unchanged. Not exposed through YAML, CLI, FFI or control; no fetching, disk persistence, migration, automatic groups, stopped-engine activation or promotion of unsupported schemes.
- Tests: the five tests in `crates/yone-runtime/tests/import_apply.rs` cover explicit replacement with real loopback HTTP CONNECT echo traffic, where an old pinned session keeps its old synthetic upstream credential while a new session uses the new credential, plus collision, baseline/profile/input-bound, option and stopped-engine atomic failures and redacted collect counts. Only HTTP CONNECT is exercised in successful imported-traffic tests; other supported protocols share runtime paths but were not each tested with successful imported traffic.

### Changed
<!-- Record backward-compatible changes here. -->

### Deprecated
<!-- Record features still present but scheduled for removal here. -->

### Removed
<!-- Record removals here with migration guidance. -->

### Fixed
<!-- Record backward-compatible fixes here. -->

### Security
<!-- Record fixed vulnerabilities or material security-boundary changes here; never claim an audit. -->

## [0.2.0] - 2026-12-23

This dated release is the v0.2.0 workspace baseline validated locally in the private repository. It supersedes v0.1.0 for new work but does not change the historical `v0.1.0` tag. No independent safety audit, certification, mobile/OHOS device validation, or production assurance is included or implied.

### Added

- **Explicit full-v2 runtime:** `RuntimeEngine` selects the new `FullEngine` only for an explicit top-level `yone-profile: full-v2` configuration; the default legacy engine and opt-in legacy plaintext `named-tcp-v1`/`manual-select-v1` behavior remain. The full-v2 runtime provides a loopback mixed listener restricted to HTTP CONNECT, plain HTTP GET/HEAD, and SOCKS5 no-authentication CONNECT over TCP. It supports DIRECT, REJECT, REJECT-DROP, and explicit manual selection without fallback to DIRECT. Facts unavailable to evaluation fail closed. UDP, TUN, DNS policy execution, automatic groups, nested group execution, multi-hop, and production security guarantees are not added.
- **Bounded named upstreams:** the full-v2 runtime integrates yone-transport paths for HTTP CONNECT (optional Basic credentials and optional TLS), SOCKS5 (no-auth or RFC 1929 credentials and optional TLS), Shadowsocks SIP004 AEAD (`aes-128-gcm`, `aes-256-gcm`, or `chacha20-ietf-poly1305`, no outer TLS from this profile), Trojan (TCP with mandatory TLS), and VLESS v0 without flow (raw TCP or TLS, optional WebSocket path). TLS uses strict certificate-chain and hostname verification with no skip-verification option; per-node custom-CA versus system-CA configuration is not available. VMess remains configuration-only and is rejected for execution; WireGuard, Hysteria2, TUIC, AnyTLS, REALITY, VLESS encryption, and unsupported transports are not implemented. Evidence is bounded to compiled integration plus local synthetic tests. Runtime loopback checks positively relay plaintext HTTP/SOCKS5 and, through in-test synthetic peers, named Shadowsocks SIP004 AEAD with AES-128-GCM or AES-256-GCM and VLESS v0 over raw plaintext TCP (`tls: false`, no flow/encryption); HTTP CONNECT and SOCKS5 ingress round trips check bidirectional payloads, stats and close behavior, while unsupported ciphers, tampered Shadowsocks replies and invalid VLESS headers fail closed without DIRECT. Runtime coverage for TLS-bearing HTTPS CONNECT and Trojan is negative only: untrusted local TLS endpoints fail strict verification without plaintext leakage or DIRECT fallback. These synthetic peers are not independent production implementations. No positive public-WebPKI runtime TLS, VLESS over TLS/WebSocket, runtime ChaCha20-IETF-Poly1305 relay or real remote interoperability evidence is claimed.
- **Atomic local lifecycle and manual selection:** in-process reload is available for the legacy engine and full-v2 runtime through `Engine::reload_config`/`FullEngine::reload_config` and the host facade. Successful reload returns `previous_generation` and `generation`, publishes a validated immutable routing snapshot, and pins existing accepted sessions to their snapshot. Listener address, port, and log level are immutable; invalid candidates are rejected without replacing the prior snapshot. Full-v2 supports deterministic manual selection of one directly declared executable member of a `select` group; selection does not advance configuration generation. Runtime accounting includes additive named-route counters, zero-omitted fields, and full-v2 node/protocol/group breakdowns. No watcher, SIGHUP handling, rebind, session migration, persistence, automatic health/failover/load balancing, or remote management is added.
- **Local CLI:** the `yone` binary provides `version`, help, `check`, offline `explain` under its documented legacy scope, offline `preview`, redacted offline `import`, and foreground `serve` with optional token-protected loopback control routes `GET /v1/status`, `POST /v1/reload`, `GET /v1/explain`, `GET /v1/groups`, and `POST /v1/select`. Control is a local operator interface, not remote management or a hostile-local-process security boundary.
- **Offline inspection and import model:** additive FFI `core.preview_config` and `core.import_preview`, CLI `preview`/`import`, and the pure offline `yone-import` crate inspect bounded caller-supplied input. The importer parses Clash proxy YAML, share-link lists or single links, Base64/Base64url wrappers, and SIP008 JSON into typed models; strict mode rejects unsafe TLS options or bad input, while collect mode reports item rejections. Parsing a scheme does not make it executable. No fetch, download, save, install, apply, subscription update, QR camera path, or raw credential output is provided.
- **Standalone library crates:** `yone-dns` provides a bounded DNS wire codec, cache/stub resolution, hosts/fallback policies, fake-IP allocation, and built-in UDP/TCP/DoT/DoH client transports with strict TLS on encrypted DoT/DoH. `yone-dns` is not wired into the runtime; `dns.enable: true` is rejected in full-v2 and no system resolver interception, leak-proof guarantee, DNSSEC, or DoQ is claimed. `yone-transport` provides the strict-TLS and client protocol primitives integrated into the bounded full-v2 named upstream paths described above. `yone-cli` supplies the local binary.
- **Governance and release engineering:** complete [MIT](LICENSE-MIT) and [Apache-2.0](LICENSE-APACHE) texts for the existing workspace declaration, [SECURITY.md](SECURITY.md), bilingual contribution and release policies, pinned read-only CI, a manual artifact-only release draft workflow, and an offline release/version checker with self-tests. These files do not alter the v0.1.0 tag or publish the private repository.

### Changed

- Workspace release version advances to `0.2.0` across the now eight member crates and the lockfile. The declared workspace MSRV is Rust 1.88 (edition 2021); exact-minimum execution is not established by this changelog, and historical reports do not assert fresh aggregate test or coverage totals for this release.
- `core.info` keeps the frozen ABI v1 baseline reply, with its historical version identifier, so hosts can rely on that contract across package releases. `core.capabilities.version` reports the current package version. ABI v1 symbols and the success/error JSON envelope remain compatible. The legacy `named-tcp-v1` capability marker remains `candidate: true`, `accepted: false` as compiled; the additive `full_v2` capabilities object advertises only wired bounded features and marks DNS, automatic group selection, UDP, and TUN disabled.
- The [ADR index](docs/en/adr/index.md) records final project-owner dispositions: ADR-0018 through ADR-0021 are Rejected as current proposals with existing behavior unchanged; ADR-0022 through ADR-0026 and ADR-0028 through ADR-0031 remain accepted with explicit limits; ADR-0027 is accepted only for the bounded strict-TLS/full-v2 protected upstream scope actually integrated. Rejection closes those proposals, not all future new ADRs. Documentation now distinguishes current recorded implementation from historical proposals.
- Bilingual README, CLI, FFI, import, compatibility, architecture, testing, test-foundation, and roadmap documents are calibrated to the implemented and unfinished surfaces. The known interface gap remains documented: `RuntimeEngine::explain` returns `UNSUPPORTED_PROFILE_FEATURE` for a full-v2 handle in this build, so CLI/control/FFI explain expose only legacy decisions even though internal plan-aware explain exists.

### Fixed

- Froze the `core.info` ABI baseline so package-version bumps do not silently rewrite its historical baseline reply; current-version discovery uses `core.capabilities.version`. No claim is made that historical legacy capability metadata was renamed or that the compiled `named-tcp-v1` candidate marker was promoted.

### Security

- The explicit full-v2 named upstream path enforces strict TLS certificate-chain and hostname checks without a skip-verification switch, rejects unsupported actions/protocols instead of silently falling back, rejects runtime `dns.enable: true` and unavailable route facts fail closed, and keeps offline inspection redacted and bounded. These are bounded engineering controls, not evidence of an audit. No fixed vulnerability or advisory is announced by this entry; no independent security audit, external certification, or production-readiness assurance exists.

## [0.1.0] - 2026-12-23

The first tagged baseline is a limited functional loopback kernel, not a production-ready general-purpose proxy. The contents of `v0.1.0` are the files reachable from that tag; governance files added later (full license texts, security policy, this changelog, CI, and release checks) do not retroactively change the tag.

### Added

- Workspace crates `yone-core`, `yone-runtime`, `yone-ffi`, and dev-only `yone-testkit`, with the workspace manifest declaring `MIT OR Apache-2.0`.
- `yone-core`: strict parsing of the limited configuration subset `mode` (`rule`/`direct`), `mixed-port`, loopback `bind-address`, `log-level`, and `rules`; proxy and group declarations are retained only as names and types for diagnostics.
- `yone-core`: `DOMAIN`, `DOMAIN-SUFFIX`, `DOMAIN-KEYWORD`, `IP-CIDR`, and `IP-CIDR6` rules; IP rules require `no-resolve` and match IP literals only. In `rule` mode the list must end with a terminal `MATCH`; missing or early `MATCH` and implicit `DIRECT` fallback are rejected.
- `yone-core`: executable outbounds `DIRECT` and `REJECT` only. Selecting a declared proxy is recorded as `unsupported` and rejected, never rerouted to `DIRECT`.
- `yone-runtime`: a loopback mixed listener for HTTP `CONNECT`, plain HTTP `GET`/`HEAD` forward proxying, and SOCKS5 no-authentication `CONNECT`, with connection counts and visible uplink/downlink byte statistics.
- `yone-ffi`: the C ABI v1 embedding boundary; `yone-testkit`: deterministic, development-only test facilities.

### Security

- No security fixes or advisories accompany this baseline. No independent security audit, certification, or production-readiness assurance is included or claimed. See [SECURITY.md](SECURITY.md) for reporting and scope.

Not implemented in this release: a shipped GUI, CLI, system service, or host adapter; production remote proxy protocols or authentication; UDP, DNS, GEOIP, `RULE-SET`, TUN/VPN, automatic hot reload or file watching, a control REST API, subscription fetching, or share-link import. Later records and ADRs are not part of `v0.1.0`.
