English | [简体中文](../../zh-CN/adr/0029-explicit-manual-select-groups-candidate.md)

# ADR-0029: explicit manual selection groups for the named outbound candidate

- Status: Accepted — limited, explicit, deterministic manual-select-v1 groups for the named-tcp-v1 profile (decided 2026-12-23); not a health-check or automatic selection feature.
- Date: 2026-12-23; disposition updated 2026-12-24
- Affected contracts: selective parsing of top-level `s5-select`; `Decision.action` and `Decision.target` when a rule targets a group; existing `Config::resolve_plan` return shape. No runtime, FFI, dependency or manifest change.

## Current disposition (updated 2026-12-24)

- **2026-12-24 update:** This legacy `s5-select` contract remains unchanged and manual. Explicit `full-v2` now also has a separate bounded decision for flat direct-member `url-test`, `fallback` and `load-balance` groups in ADR-0034; automatic runtime selection is not a legacy feature and does not broaden this manual-select scope.

- **Decision:** Accept the explicit `s5-select: manual-select-v1` extension only together with the legacy `named-tcp-v1` opt-in. It admits bounded, named, explicitly ordered manual groups whose members are validated eligible named outbound nodes; a group route selects its configured manual member rather than DIRECT, an automatic policy or an implicit fallback. Groups outside that contract, cycles, missing or invalid members and unsupported profiles are rejected rather than guessed.
- **Evidence:** Core profile/decision tests in `crates/yone-core/tests/s5_slices.rs` and runtime loopback selection/failure tests in `crates/yone-runtime/tests/s5_manual_select_runtime.rs` cover the legacy plan and routing behavior with synthetic peers. The separate `full-v2` profile also implements deterministic manual selection of one directly declared executable named node through `runtime.groups`/`runtime.select_group` and local control routes; that does not change the exact `s5-select` contract.
- **Consequences:** Manual choice is deterministic and observable. Legacy `s5-select` has no automatic health probing, load balancing, latency-based selection, failover or multi-hop behavior. `full-v2` manual selection still requires a `select` group with one direct executable named member; a stale or incompatible selected member is not migrated after reload. Non-select groups are governed separately: ADR-0034 accepts only documented flat direct-member automatic kinds, while unsupported shapes remain rejected. This record adds no production-security or public-interoperability claim. Original proposal sections below are historical.


## Context

The exact opt-in `s5-outbound: named-tcp-v1` candidate (ADR-0023) deliberately rejects nonempty `proxy-groups` with `UNSUPPORTED_PROXY_GROUPS`. It supports single named proxy nodes, validated HTTP CONNECT or SOCKS5 endpoints and loopback diagnostics only. Users need an explicit way to choose a named destination for a rule without turning groups into unsupported implicit routing or automatic load balancing. Older configurations, including those using legacy `proxy-groups` declarations, must retain their exact decisions, summaries, warnings and diagnostics. Invalid or ambiguous choices must fail closed and never fall back to another group member or DIRECT.

## Decision (proposed)

### Opt-in and compatibility

`s5-select` is a companion top-level key. Its only recognized value is the exact YAML string `manual-select-v1` (`MANUAL_SELECT_V1_PROFILE`). It is active only when `s5-outbound` is also the exact string `named-tcp-v1`. The following table fixes the compatibility boundary:

| Configuration | Result |
| --- | --- |
| `s5-outbound` absent, `null`, or not the exact named profile | Legacy parsing and decisions. `s5-select` is an unknown ignored section with its usual warning in `ignored_sections`/`warnings`, even if its value is invalid or a series of rules matches every target. Existing `proxy-groups` declarations retain legacy behavior. |
| Exact named profile, `s5-select` absent | Unchanged single-node candidate, including rejecting nonempty `proxy-groups` with `UNSUPPORTED_PROXY_GROUPS`. Empty or `null` `proxy-groups` remains accepted as before. |
| Exact named profile, `s5-select` present with any value other than exact `manual-select-v1` | `UNSUPPORTED_S5_SELECT_PROFILE`, including `null`, empty, wrong type, whitespace variants or unsupported profiles. |
| Exact named profile and exact manual profile | Strict named validation plus validated manual select groups below. The recognized key is consumed and contributes no ignored section or warning. |

Manual selection supports only `select`; there is no health check, latency measurement, adaptive probe, automatic switch, random choice, fallback, or rule-directed group mutation. A `mode: direct` configuration is still validated but every matched decision short-circuits to `Action::Direct`, so a configured selection is not used. There is no runtime toggle to enable a profile: configuration remains an explicit opt-in.

### Group schema and validation

`proxy-groups` is a YAML sequence of mappings, bounded by `MAX_SELECT_GROUPS = 256`. Each mapping permits only `name`, `type`, `proxies` and `select`. Validation is strict and deterministic, performed in configuration order:

1. Group `name` is required; group and member names use the named-node token grammar: nonempty ASCII graphic characters, at most 64, no whitespace, comma or control characters. Exact spelling is preserved with no trimming or case folding and must not be empty. Built-in-reserved names (`DIRECT`, `REJECT`, `REJECT-DROP`, `PASS`, `COMPATIBLE`, `GLOBAL`) are prohibited case-insensitively. Duplicate group names and collisions between a group name and a declared node name are rejected. Different case is a different spelling; there is no implicit normalization.
2. `type` must be the exact string `select`. Other types are `UNSUPPORTED_PROXY_GROUP_TYPE`. There are no automatic or built-in group types.
3. `proxies` must be a nonempty sequence with at most `MAX_SELECT_GROUP_MEMBERS = 256` entries. Every entry is an ASCII named-node token, no reserved names, and no exact duplicate within that group. Entries name either a declared node or another declared select group; forward references are allowed. Unknown names, wrong spelling and cycles are errors. Membership order carries no priority.
4. `select` is a required ASCII named-node token and must exactly equal one of that group's own `proxies`. Every group therefore explicitly chooses one member. A nested group can be selected; resolution follows those explicit links until a declared named node is reached. A cycle is rejected, so resolution always terminates.

After all groups have been parsed, membership references, name collisions and cycles are checked. Cycle detection covers every declared group edge, including groups that no rule references or selects; an unselected cycle is still invalid configuration. Unsupported fields, wrong YAML types, malformed names, missing required values, unknown members and cycles produce stable error codes. Diagnostics include at most configuration indices and fixed allowed-field names, never rejected values, credentials or arbitrary input. These constraints bound validation work and the resolution chain; there is no resource-probing or runtime state attached to a group.

### Rule matching, decision and plan

Under the manual profile, a rule targeting an exact declared node keeps its existing behavior. A rule may also target an exact declared group name; rule references are checked against declared nodes and groups, and an unknown target still produces `UNKNOWN_TARGET`. A match produces `Action::NamedProxy`, with `Decision.target` equal to the rule's configured target (the group spelling if a group matched). `Decision.host` and `Decision.port` remain the normalized request target. `Decision` contains no proxy endpoint, selected member, credentials, or runtime result. Its serialized shape and action spelling are unchanged from the named candidate.

`Config::resolve_plan(&decision)` evaluates the receiver's current policy and accepts a decision only if it is exactly the fresh decision for that target. A mismatch is the generic `INVALID_DECISION`; matching keys are never reflected. For a matched group, the plan resolves the group's configured `select` through any nested groups to the final declared node and returns `RoutePlan::NamedProxy(OutboundEndpoint)` for that single node. The endpoint's `name()` is the final node's name, which can differ from the group name in `Decision.target`; its `protocol()`, `host()`, `port()` and optional redacted credentials are that node's validated data. A rule or selection naming a missing or unsupported node must not silently resolve elsewhere. Unsupported legacy/declaration actions retain their existing mapping. No group member is probed, ranked, or tried after failure.

`Decision` is plain, public, serializable policy output. Fresh-evaluation consistency is policy coherence, not an authenticity token, signature, capability or protection against a caller constructing another valid fresh decision. The returned plan is data for an execution layer, not an assertion that a connection occurred. The new `Config::resolve_plan` behavior changes no method signature. Static inspection showed existing runtime call sites can receive a plan whose endpoint is the selected node while preserving the decision's group label and original target host/port. Runtime integration is now exercised by two real-loopback candidate tests in the runtime package (see Verification); that evidence remains synthetic loopback evidence for this Proposed candidate, not acceptance.

### Failure codes

The candidate uses fixed codes for the new branch: `UNSUPPORTED_S5_SELECT_PROFILE`, `TOO_MANY_PROXY_GROUPS`, `INVALID_PROXY_GROUP`, `UNSUPPORTED_PROXY_GROUP_FIELD`, `INVALID_GROUP_NAME`, `RESERVED_GROUP_NAME`, `UNSUPPORTED_PROXY_GROUP_TYPE`, `EMPTY_PROXY_GROUP`, `INVALID_GROUP_CANDIDATES`, `TOO_MANY_GROUP_MEMBERS`, `INVALID_GROUP_MEMBER`, `RESERVED_GROUP_MEMBER`, `DUPLICATE_GROUP_MEMBER`, `INVALID_GROUP_SELECTION`, `SELECTION_NOT_CANDIDATE`, `DUPLICATE_GROUP_NAME`, `UNKNOWN_GROUP_MEMBER` and `CYCLIC_PROXY_GROUP`. Existing named-node parsing errors remain in force for group and member token spellings. These codes describe candidates under the strict opt-in path; they do not alter legacy diagnostics.

## Alternatives considered

- **Enable `proxy-groups` inside `named-tcp-v1` automatically.** Rejected: legacy files use groups for declarations and already possess warning and decision behavior. Interpreting their presence as executable routing would be silent enablement and a compatibility break. The two explicit exact keys form a distinct profile.
- **Reuse arbitrary existing group names or automatic url-test/fallback types.** Rejected: name-only reuse couples unrelated schemas; health/latency-based selection adds state, clocks, probes and failure policy outside this pure policy layer. Only explicit fixed choices are in scope.
- **Cycle-tolerant resolution that falls back to DIRECT or first member.** Rejected: an ambiguous or invalid operator choice must fail at validation, not route unexpectedly. Even an unreferenced cycle is rejected so adding a rule later cannot activate malformed data.
- **Allow selection to be a live mutable pointer or a runtime command.** Rejected for this candidate: decisions and plans then depend on mutable control state not visible in the configuration snapshot. Callers can change configuration deliberately; core does not add a control channel.

## Consequences, trust limits and rollback

The feature is a truthful manual mapping from rule target to one configured named-node destination. A rule can still only produce the actions of the named profile; it does not enable generic routing, discovery, automatic failover, or direct fallback. It adds no confidentiality. As with ADR-0023/ADR-0028, plaintext HTTP CONNECT and SOCKS5 credentials are not protected from network observers; upstream transport security and authenticated proxy trust remain separate pending gates, not guarantees of this proposal. Tests use only synthetic names/credentials and loopback-sized example configuration.

No existing configuration requires migration. Removing `s5-select` reverts a manual-profile configuration to the prior strict node profile, which rejects nonempty groups; removing both keys returns to legacy behavior. Rolling back implementation support makes configurations relying on the manual profile fail closed instead of rerouting. There are no persistent stores or on-disk migrations to undo.

## Verification

On 2026-12-23, `cargo test -p yone-core --locked --offline` in the isolated core target directory passed 66 tests, 0 failed: 57 pre-existing plus 9 new `s5_slices` tests (2 DNS-boundary cases from ADR-0028 and 7 manual-select cases). The manual cases cover legacy isolation including ignored section values, exact opt-in and invalid profile values, reserved names, duplicate names/members, group types/fields/containers, empty and oversized groups/members, missing or unknown selection, unknown and forward references, cycles on unselected edges, deterministic nested and alternate selections, direct-mode short circuit with validation still active, redaction of synthetic secrets in debug/error output, altered decision rejection and the included `configs/s5-manual-select-loopback.yaml` example. Strict node field/port/host validation is inherited unchanged and exercised by the pre-existing named-outbound tests. Separately, `cargo test -p yone-runtime --locked --offline` in an isolated target passed 77 tests, including two new `s5_manual_select_runtime.rs` real-Tokio-loopback integration cases: a nested manual group selecting an explicitly chosen HTTP Basic node while ignoring an unselected earlier SOCKS candidate, checked through outer CONNECT authority/Basic wire, tunnelled echo and statistics release; and a selected-node 403 with synthetic remote marker yielding only a generic 502 and named failure without fallback. The runtime fixture is an equivalent temporary pure-data `Config` using ephemeral loopback ports rather than directly starting the checked-in fixed-port example. Core tests alone establish configuration behavior; runtime cases alone establish only these synthetic loopback paths, not upstream TLS, real external interoperability or protection against a malicious local process. The ADR remains Proposed and does not change the accepted status of any runtime capability.
