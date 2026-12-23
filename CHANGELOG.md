# Changelog

All notable changes to Yone are recorded here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the release versions follow [Semantic Versioning 2.0.0](https://semver.org/).

In this log, a release means a tagged, dated workspace version; it does not by itself announce public distribution. Release tags use `vMAJOR.MINOR.PATCH` without leading zeroes or suffixes, while headings and `Cargo.toml` use `MAJOR.MINOR.PATCH` without the `v`. A heading ending in `- Unreleased` is a planning draft, not a release. See [.github/RELEASING.md](.github/RELEASING.md) for the version rules, checklist, and publication boundary.

Yone is early-stage software. Entries describe what a version implements; they are not security certifications or production-readiness claims.

## [Unreleased]

### Added

- **Unreleased runtime work:** opt-in plaintext `named-tcp-v1` HTTP CONNECT/SOCKS5 named outbounds, paired deterministic `manual-select-v1` selection of one validated endpoint, additive runtime accounting/statistics and observer-worker teardown. The default legacy engine is unchanged unless a supported opt-in profile is selected; the compiled FFI discovery marker remains `candidate: true, accepted: false` for this work. Loopback tests use synthetic credentials and locally authored peers; this is not production TLS, automatic health checks/failover, encrypted runtime upstreams, or real remote interoperability.
- **Unreleased reload and diagnostics:** explicit in-process atomic `Engine::reload_config`, additive `runtime.reload`, the `yone` CLI with local `serve` control routes, and bounded `yone preview`/`yone import` with additive offline FFI `core.preview_config`/`core.import_preview`. Bind address, port and log level stay immutable. Inputs are bounded and import output is redacted; no fetch, save, install, apply, watcher/SIGHUP, session migration or remote management is included. The pure opt-in `full-v2` core module is not exposed or executed by runtime, CLI or FFI.
- **Unreleased library work:** standalone `yone-dns`, `yone-import` and `yone-transport` crates with local synthetic tests. `yone-dns` has wire/cache/stub-resolver logic, fake-IP allocation and built-in UDP/TCP/DoT/DoH transports, with strict TLS on encrypted DoT/DoH (no runtime wiring, system-DNS use, DNSSEC or DoQ). `yone-import` parses already-fetched Clash proxy YAML, share-URI lists/single links, Base64 wrappers and SIP008 into typed models, strictly or collecting rejected entries; it never dials/executes or fetches/saves/applies and has no QR camera path. `yone-transport` contains standalone strict-TLS, WebSocket/WSS, Shadowsocks SIP004 AEAD, Trojan and VLESS v0 TCP client primitives; REALITY/Vision/VLESS encryption or flow, UDP, multiplexing, VMess/mTLS and server listeners are outside it. None is evidence of runtime integration, production encrypted upstreams or real remote interoperability.
<!-- Record backward-compatible additions here when they are ready to mention. -->
- **Release governance:** complete [MIT](LICENSE-MIT) and [Apache-2.0](LICENSE-APACHE) texts, [SECURITY.md](SECURITY.md), bilingual contribution/release policy, pinned read-only CI and artifact-only manual release workflow, and an offline release consistency checker with tests. These files do not change tag `v0.1.0` and do not announce a public release.

### Changed
<!-- Record backward-compatible behavior or documentation changes here. -->

- **Unreleased documentation:** ADR records and the bilingual index now distinguish limited accepted surfaces from proposals; README, CLI, FFI, and import documentation describe implemented limits without treating Planned or Proposed work as delivered production support.

### Deprecated
<!-- Record features still available but scheduled for removal here. -->

### Removed
<!-- Record removals here with migration guidance. -->

### Fixed
<!-- Record backward-compatible bug fixes here. -->

### Security
<!-- Record fixed vulnerabilities or material security-boundary changes here; do not claim an audit. -->

- Adds truthful reporting and contribution policies and documents input bounds and redaction contracts. It announces no fixed vulnerability, security audit, certification, or production-readiness assurance.

## [0.2.0] - Unreleased

> Planning structure only: `0.2.0` is not released, has no release date, and promises no feature. Candidate or Proposed work described in `docs/` is not an accepted release capability. Replace `Unreleased` with the actual date only after the owner approves the exact scope and the version bump passes the release checks.

### Added
<!-- Planned additions go here; leave empty rather than claiming unaccepted candidate features. -->

### Changed
<!-- Planned changes go here. -->

### Deprecated
<!-- Planned deprecations go here. -->

### Removed
<!-- Planned removals go here. -->

### Fixed
<!-- Planned fixes go here. -->

### Security
<!-- Planned security work goes here; never describe an audit that has not occurred. -->

## [0.1.0] - 2026-12-23

The first tagged baseline is a limited functional loopback kernel, not a production-ready general-purpose proxy. The contents of `v0.1.0` are the files reachable from that tag; governance files added later (full license texts, the security policy, this changelog, CI, and release checks) do not retroactively change the tag.

### Added

- Workspace crates `yone-core`, `yone-runtime`, `yone-ffi`, and dev-only `yone-testkit`, with the workspace manifest declaring `MIT OR Apache-2.0`.
- `yone-core`: strict parsing of the limited configuration subset `mode` (`rule`/`direct`), `mixed-port`, loopback `bind-address`, `log-level`, and `rules`; proxy and group declarations are retained only as names and types for diagnostics.
- `yone-core`: `DOMAIN`, `DOMAIN-SUFFIX`, `DOMAIN-KEYWORD`, `IP-CIDR`, and `IP-CIDR6` rules; IP rules require `no-resolve` and match IP literals only. In `rule` mode the list must end with a terminal `MATCH`; missing or early `MATCH` and implicit `DIRECT` fallback are rejected.
- `yone-core`: executable outbounds `DIRECT` and `REJECT` only. Selecting a declared proxy is recorded as `unsupported` and rejected, never rerouted to `DIRECT`.
- `yone-runtime`: a loopback mixed listener for HTTP `CONNECT`, plain HTTP `GET`/`HEAD` forward proxying, and SOCKS5 no-authentication `CONNECT`, with connection counts and visible uplink/downlink byte statistics.
- `yone-ffi`: the C ABI v1 embedding boundary; `yone-testkit`: deterministic, development-only test facilities.

### Security

- No security fixes or advisories accompany this baseline. No independent security audit, certification, or production-readiness assurance is included or claimed. See [SECURITY.md](SECURITY.md) for reporting and scope.

Not implemented in this release: a shipped GUI, CLI, system service, or host adapter; production remote proxy protocols or authentication; UDP, DNS, GEOIP, `RULE-SET`, TUN/VPN, automatic hot reload or file watching, a control REST API, subscription fetching, or share-link import. Later candidate records and Proposed ADRs remain subject to their own status and are not part of `v0.1.0`.
