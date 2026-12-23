# Changelog

All notable changes to Yone are recorded here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the release versions follow [Semantic Versioning 2.0.0](https://semver.org/).

In this log, a release means a tagged, dated workspace version; it does not by itself announce public distribution. Release tags use `vMAJOR.MINOR.PATCH` without leading zeroes or suffixes, while headings and `Cargo.toml` use `MAJOR.MINOR.PATCH` without the `v`. A heading ending in `- Unreleased` is a planning draft, not a release. See [.github/RELEASING.md](.github/RELEASING.md) for the version rules, checklist, and publication boundary.

Yone is early-stage software. Entries describe what a version implements; they are not security certifications or production-readiness claims.

## [Unreleased]

### Added
<!-- Record backward-compatible additions here when they are ready to mention. -->

### Changed
<!-- Record backward-compatible behavior or documentation changes here. -->

### Deprecated
<!-- Record features still available but scheduled for removal here. -->

### Removed
<!-- Record removals here with migration guidance. -->

### Fixed
<!-- Record backward-compatible bug fixes here. -->

### Security
<!-- Record fixed vulnerabilities or material security-boundary changes here; do not claim an audit. -->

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
