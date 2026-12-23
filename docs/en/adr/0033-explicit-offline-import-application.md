English | [简体中文](../../zh-CN/adr/0033-explicit-offline-import-application.md)

# ADR-0033: Explicit in-memory import application in a running full-v2 engine

- Status: Accepted (limited) — additive embedder API only; the offline preview boundary in ADR-0031 remains separate.
- Date: 2026-12-24
- Affected contracts: additive `FullEngine::apply_import`, `ImportCollisionPolicy`, `ImportOptions` use and redacted `ImportApplyReceipt`; explicit full-v2 snapshot, generation, DNS and automatic-health ownership. No CLI/FFI/control application command, file writer, persistent subscription or new protocol is authorized.

## Context and constraints

ADR-0031 accepted offline parsing, preview and redacted inspection but no runtime application. Operators still needed a way to apply an already-obtained batch to an explicitly full-v2 engine without restarting it or confusing a preview with permission. Importing arbitrary configuration text would let a data update replace listeners, routing policy, groups, DNS or trust and could silently break sessions or unsupported features.

## Decision

Accept `FullEngine::apply_import(&self, baseline_yaml: &str, input: &[u8], options: ImportOptions, collision_policy: ImportCollisionPolicy) -> Result<ImportApplyReceipt, RuntimeError>` for a running engine only. Input must already be supplied by the caller and bounded by the documented parser limits; the method performs no network fetch or disk I/O. The explicit full-v2 baseline must parse and equal the currently published configuration semantically; invalid, wrong-profile or drifted baselines are rejected before publication. Parsing uses the shared `yone-import` path, not a weaker private grammar.

Only validated HTTP/SOCKS5/Shadowsocks/VLESS/Trojan executable nodes are eligible, with runtime protocol agreement, strict options and preflight under configured trust. Default `Reject` refuses collisions; explicit `Replace` can replace only an existing same-name proxy, never a group. Strict mode rejects the batch on any rejected item; explicit collect reports counts and still rejects the whole application if an accepted item cannot run. Only proxy nodes may change: immutable runtime fields, rules, DNS, groups, routing, providers and other non-proxy configuration must match the baseline. Existing manual selections are preserved and revalidated. Every failure is atomic.

Success advances generation exactly once by checked increment, appends or replaces nodes, rebuilds resolver state and prepares health state for the new generation, cancels old scheduler ownership, and publishes one immutable snapshot. Receipts contain format metadata, counters and generations only, never names, credentials, endpoints or configuration text. Pinned sessions retain their previous snapshot. Calling again after success requires the new published baseline. Preview results and baseline strings are not authorization tickets.

## Alternatives and trade-offs

- Import a complete YAML candidate: superficially simpler but can alter security-critical listeners, rules and trust. Rejected. This API transforms a bounded node batch inside an operator-supplied full-v2 baseline, not general configuration upload.
- Reuse preview as a commit ticket or parse the import in FFI/CLI: risks stale acceptance and expands the exposed authority. Rejected; these entry points remain inspection-only.
- Restart to apply every imported node: avoids in-process state changes but loses continuity and pins nothing. A separately tested explicit publication operation is narrower and observable.

## Consequences, migration and rollback

No existing caller must migrate. Only Rust embedders can call the API; release, install, auto-update, background refresh, provider retrieval, credential vault or accepted-node protocols beyond the listed set are not delivered. Groups and DNS are not imported here. Rollback removes the additive API and leaves ordinary loading/preview untouched; never weaken atomicity to roll back a partial application. A successful import is bounded availability, not proof of public-network interoperability.

## Verification and review

`crates/yone-runtime/tests/import_apply.rs` covers positive loopback HTTP relay for imported nodes, collision/baseline/validation/stop failures, atomic receipt redaction and old/new session behavior; `runtime_dns.rs` also covers resolver rebuild. Other protocols are not individually proven through this API. Review changes to accepted protocols, option normalization, trust or DNS/health rebuild, or any proposal for persistence, scheduled updates or broader CLI/FFI authority. Claims must pass final integrated gates on the exact source revision.
