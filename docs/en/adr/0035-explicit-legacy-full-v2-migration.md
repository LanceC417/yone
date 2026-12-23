English | [简体中文](../../zh-CN/adr/0035-explicit-legacy-full-v2-migration.md)

# ADR-0035: Explicit conservative migration from named-tcp-v1 to full-v2

- Status: Accepted (limited) — explicit offline Rust conversion of one specified legacy profile; no automatic migration.
- Date: 2026-12-24
- Affected contracts: additive pure `yone_core::migrate_named_tcp_v1` and runtime wrappers `yone_runtime::migrate_legacy_config` / `migrate_legacy_config_with_trust_anchors`; typed redacted conversion result. No change to legacy parsing/execution, CLI/FFI, persistent files or frozen ABI.

## Context and constraints

The legacy explicit plaintext `named-tcp-v1` / `manual-select-v1` profile and opt-in `full-v2` have distinct grammars and lifecycle contracts. Silently auto-upgrading on load would change decisions or security assumptions and violate compatibility. Hand-rewriting legacy documents is possible but risks losing rule fidelity, fixed selection or safe error behavior.

## Decision

Accept a pure core conversion for only rule-mode legacy input carrying the exact opt-in plaintext outbound profile with direct HTTP CONNECT/SOCKS5 named nodes, flat direct-member manual `select` groups, no unsupported shape and rules losslessly representable in strict full-v2. IPv6, nested groups, unknown/ignored sections, unrepresentable rules and invalid forms reject the whole source with stable codes; there is no best-effort partial conversion or silent semantic downgrade. The result is typed full-v2 configuration plus explicit selections; Debug/errors do not echo raw source or credentials. No sockets, filesystem, environment or Engine are created by core.

Runtime wrappers parse and convert in memory, validate executability and selections using the chosen trust anchors, and return a stopped `FullEngine` at generation 1 with explicit fixed selections retained, including a non-first member. The default wrapper uses bundled WebPKI; `_with_trust_anchors` is only for embedders with an explicit trust source. The caller must start it explicitly. These wrappers do not start engines, write migrated files, mutate legacy configuration or register replacement engines. Conversion is opt-in and one-way at the call site; no automatic migration exists on load, reload, import, CLI or FFI.

## Alternatives and trade-offs

- Automatic in-place upgrade or dual parser: convenient but changes compatibility and may unexpectedly enable new runtime behavior. Rejected; legacy remains frozen and unchanged until an explicit caller chooses a new engine.
- Best-effort rewrite retaining unknown sections as comments or ignored fields: could hide loss of policy or credentials. Rejected in favor of whole-input rejection with bounded diagnostics.
- Require humans to rewrite every file manually: avoids new conversion code but is error-prone. A narrow no-I/O core transformation gives reviewable, testable equivalence for only the documented intersection.

## Consequences, migration and rollback

Remains plaintext inside legacy proxy authentication; migration provides no security confidentiality upgrade and does not silently turn legacy policies into TLS or production-protected routes. No general legacy Clash compatibility, disk tooling, UI migration flow, CLI/FFI conversion, rollback writer or persistence is promised. Rollback removes the additive APIs; users continue using the original legacy engine and no file needs restoring because conversion never wrote one.

## Verification and review

`crates/yone-core/tests/legacy_migration.rs` tests lossless typed conversion and redacted rejection codes; `crates/yone-runtime/tests/legacy_migration.rs` checks start/preflight and synthetic loopback HTTP/SOCKS5 traffic, selection and rejection. Not all legacy features/protocols are covered. Review before adding any legacy feature, conversion entry point, protocol family or trust policy, or before claiming production compatibility. Final integrated gates on the exact delivered revision are required.
