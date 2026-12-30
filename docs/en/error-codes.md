English | [简体中文](../zh-CN/error-codes.md)

# Yone error codes

This catalog lists the error codes defined by Yone v0.1 across the C ABI, configuration parser, routing evaluator, and runtime lifecycle. See the [C ABI reference](ffi.md) for request shapes and response ownership.

## Response contract

A failed C ABI call returns `ok=false` with `error.code` and `error.message`. Branch on the stable code; treat the message as diagnostic text rather than a stable API, except where a fixed message is noted below. Rule-related configuration errors also include `rule_index`, a 1-based index into the configured rule list.

The C ABI validates the request envelope and method parameters before dispatch. Rejected shapes, unknown fields, missing fields, wrong types, and duplicate parameter keys therefore cannot allocate a runtime, bind a listener, or change lifecycle state. The fixed request-shape and parameter diagnostics do not echo rejected input. Configuration diagnostics are a separate boundary: they may include caller-declared names, indices, or source positions, so do not log them without the same care as configuration content.

## C ABI request errors

| Code | Meaning |
| --- | --- |
| `REQUEST_TOO_LARGE` | The request exceeds 2,097,152 UTF-8 input bytes, not counting the terminating NUL. The C ABI checks the limit after reading the full NUL-terminated C input and validating it as UTF-8, and before JSON parsing; the limit does not bound the read (see [request reading and host preflight](ffi.md#request-limits-and-c-string-lifetime)). Fixed message: `request exceeds 2097152 bytes`. |
| `INVALID_REQUEST` | The pointer is null, the text is not valid UTF-8, or the input is not one valid JSON object with a string `method` and an optional `params` member. Arrays, positional requests, trailing input, unknown envelope keys, and missing, duplicate, or wrongly typed envelope fields are rejected. Messages are fixed: `request is not valid JSON` or `request must be a JSON object with a string method and optional params`, or the specific pointer/UTF-8 message. |
| `INVALID_PARAMS` | A recognized method received the wrong parameters. For `runtime.*`, `params` must be an object with exactly the required fields and correct types; a non-object, missing or unknown field, out-of-range or floating-point integer, or duplicate key (including an escaped spelling of a key) is rejected before dispatch. Fixed message for method schemas: `params do not match the method schema`. `core.info` accepts only omitted or null `params`; anything else returns the fixed message `core.info takes no params`. |
| `UNKNOWN_METHOD` | The envelope has a string method but it is not a recognized Yone operation. Fixed message: `method is not a recognized Yone operation`. |

## Configuration errors

These errors come from configuration validation, normally through `runtime.create`. A rejected configuration creates no runtime handle.

| Code | Meaning |
| --- | --- |
| `CONFIG_TOO_LARGE` | The configuration exceeds 1,048,576 bytes. The fixed message is `configuration exceeds 1048576 bytes`; validation stops before YAML parsing. |
| `CONFIG_YAML_INVALID` | The YAML syntax or decoding limits are invalid, the root is empty or is not a mapping, or a numeric scalar is outside the range the YAML/u64 decoding model can represent (for example an oversized named outbound port). Such an out-of-range number fails first in the parse layer as `CONFIG_YAML_INVALID`; it does not reach field validation as `INVALID_PORT`. Syntax diagnostics include a source position when available rather than the raw parser error. |
| `UNSUPPORTED_MODE` | `mode` is not executable in v0.1. Only ASCII case variants of `rule` and `direct` are supported; they normalize to lowercase. Omitted or explicit null `mode` uses the default `rule`. Any other string is refused with this code; a non-string value is `INVALID_CONFIG`. |
| `INVALID_PORT` | In configuration, `mixed-port` omitted or explicitly null uses the default 7890; otherwise it must be an integer from 0 through 65535 (or it is `INVALID_PORT`). Zero requests an OS-assigned port for embedding/tests. A strictly validated named outbound `port` must be an integer decoded as `u64` in 1 through 65535; zero, larger decoded `u64` values and non-integers that reach field validation are `INVALID_PORT`. A numeric scalar beyond the YAML/u64 representable range fails earlier with `CONFIG_YAML_INVALID`, not this code. A routing-time `INVALID_PORT` is listed separately below. |
| `INVALID_BIND_ADDRESS` | `bind-address` omitted or explicitly null uses the default `127.0.0.1`; otherwise a present string is trimmed and must be an IP literal. A hostname or malformed literal is refused with this code; a non-string value is `INVALID_CONFIG`. A valid but non-loopback literal is `NON_LOOPBACK_BIND` instead. |
| `NON_LOOPBACK_BIND` | `bind-address` is a valid IP literal but not a loopback address. Yone v0.1 refuses non-loopback listeners. |
| `UNSUPPORTED_FIELD` | A known field requests an unsupported capability. In particular, `allow-lan: true` is refused with this code; omitted, explicit null or `false` selects the default loopback-only behavior. Non-boolean `allow-lan` values are `INVALID_CONFIG`. |
| `INVALID_CONFIG` | General structural validation failed where no more specific code applies: for example a wrong value type, non-string top-level key, malformed proxy/group declaration, or a `rules` value that is not a sequence of strings. `log-level` omitted or explicitly null uses the default `info`; a present string is ASCII-lowercased and must be `silent`, `error`, `warning`, `info` or `debug`, otherwise this code applies (non-string values included). |
| `RESERVED_OUTBOUND_NAME` | A declared proxy or proxy group uses a reserved name case-insensitively, such as `DIRECT` or `REJECT`. The diagnostic may identify the declaration and name. |
| `DUPLICATE_OUTBOUND` | A proxy or proxy group redeclares an outbound name already declared in that configuration. The diagnostic may include the repeated name. |
| `INVALID_RULE` | A rule is malformed or uses an invalid value for an otherwise supported rule: for example a non-string entry, empty or wrong-count field, invalid domain or network, or `MATCH` that is not last. Includes `rule_index`. |
| `MISSING_MATCH` | In `rule` mode the rules do not end in a terminal `MATCH` rule; implicit direct fallback is forbidden. This error has no `rule_index`. |
| `UNSUPPORTED_RULE_OPTION` | An `IP-CIDR` or `IP-CIDR6` rule omits its required `no-resolve` option or supplies an extra/unsupported option. Includes `rule_index`. |
| `UNSUPPORTED_RULE` | The rule kind is known but not implemented in v0.1, or is unrecognized. Yone refuses it instead of skipping it. Includes `rule_index`. |
| `UNKNOWN_TARGET` | A rule target is neither `DIRECT`, `REJECT`, nor an outbound name explicitly declared in the configuration. Includes `rule_index`. |

A declared named proxy/group target is not an error during configuration or explanation: it is accepted as a rule whose decision is `UNSUPPORTED_TARGET`, because v0.1 does not execute named outbounds. Only an undeclared target produces `UNKNOWN_TARGET`.

## Runtime lifecycle errors

| Code | Meaning |
| --- | --- |
| `BIND_FAILED` | `runtime.start` could not bind or prepare its listener. The diagnostic includes the requested socket address and the underlying operating-system error. |
| `START_FAILED` | The startup handshake failed before startup completed; for example, the accept loop ended before signalling readiness. |
| `RUNTIME_LIMIT` | `runtime.create` could not allocate another runtime identifier because the identifier space is exhausted. No handle is created. |
| `RUNTIME_NOT_FOUND` | The requested runtime id is unknown, was already destroyed, or belongs to a handle retired by a concurrent destroy. Also returned to lifecycle calls already associated with a retired handle. The message names the numeric id. |
| `RUNTIME_UNAVAILABLE` | The embedded host runtime's I/O threads could not be initialized. The message begins `unable to start Yone I/O threads:`. |
| `INVALID_PAGINATION` | A `runtime.snapshot` or `runtime.connections` page limit is outside `1..=64`. Fixed message: `page limit must be between 1 and 64`. Offsets are any non-negative integer; an offset past the total returns an empty page and null `next_offset`. |
| `INVALID_CURSOR` | A continuation cursor is malformed/wrong-kind, combined with a raw offset, or a raw non-zero offset was supplied without a cursor. Use the returned `next_cursor`/group `members_next_cursor`. |
| `STALE_CURSOR` | A well-formed cursor no longer matches the owning runtime instance, configuration generation, selection revision, health/round-robin view or connection view. |
| `CONNECTION_ID_EXHAUSTED` | Per-process monotonic connection identifier space reached its limit; no identifier wraps or is reused. |
| `CONNECTION_NOT_FOUND` | The `connection_id` of `runtime.close_connection` does not exist in this runtime instance, including an ID from another instance. Fixed message: `no connection with this identifier exists in this runtime`. |
| `CONNECTION_NOT_ACTIVE` | The `connection_id` of `runtime.close_connection` is already in this instance's retained terminal history and cannot be cancelled again. Fixed message: `connection is no longer active`. |
| `UNSUPPORTED_PROFILE_FEATURE` | `runtime.snapshot`, `runtime.connections` and `runtime.close_connection` are explicit full-v2 only; a legacy handle returns the corresponding `runtime.<method> requires yone-profile: full-v2` message. |
| `INTERNAL_ERROR` | The C boundary contained a Rust panic, or the final response could not be encoded. Panic responses use the fixed message `a Rust panic was contained at the FFI boundary`; encoding failure uses `response encoding failed`. A contained panic is not a success and should not be retried blindly; see the lifecycle containment notes in the [C ABI reference](ffi.md). |

## Offline import review findings (unreleased)

`yone review`, `review_config`, `review_import`, and `review_input` produce schema `yone.import-review.v1` without creating a runtime. `findings[].code` and `features[].code` are stable symbolic identifiers; strict parser and importer codes keep their existing meanings. The following review-specific codes are additive and do not turn a rejected review into a CLI failure: the CLI still exits 0 with `ok: true` and `data.rejected: true`. CLI argument errors exit 2 (`REVIEW_USAGE`, `REVIEW_INPUT_REQUIRED`, `REVIEW_BASELINE_REQUIRED`, `COMPAT_TAKES_NO_ARGUMENTS`); read/size errors exit 3 (`INPUT_TOO_LARGE`, `INPUT_READ_FAILED`, `CONFIG_TOO_LARGE`, `CONFIG_READ_FAILED`, `CONFIG_NOT_UTF8`); invalid or legacy baselines exit 1 (for example `REVIEW_BASELINE_REQUIRES_FULL_V2` or the strict parser's code).

| Code | Meaning |
| --- | --- |
| `REVIEW_BASELINE_REQUIRES_FULL_V2` | The baseline is not full-v2. Review never converts a legacy baseline or applies a delta against it; this is a runtime error/CLI exit 1. |
| `REVIEW_CANDIDATE_INVALID` / `REVIEW_CANDIDATE_REJECTED` | The projected candidate cannot be parsed or fails runtime-capability validation. Review reports the finding with `would_apply: false` and never activates it. |
| `IMPORT_NAME_COLLISION` | A target name collides under the Reject collision policy or within the imported list; the finding includes the affected index. `--replace` only previews replacement and still does not activate a generation. |
| `COLLECT_PARTIAL_REJECTED` | Collect mode kept valid items but rejected at least one. The report is `partial: true`, `rejected: true`, and `applicable_for_apply: false`. |
| `NODE_OPTION_UNSUPPORTED` / `NODE_RUNTIME_PREFLIGHT_REJECTED` / `PROTOCOL_NOT_EXECUTABLE` | A parsed node variant cannot execute here: unsupported transport/option/cipher/flow, TLS preflight rejection, or a protocol with no executable runtime plan. |
| `RULE_TARGET_NOT_EXECUTABLE` / `RULE_TARGET_UNRESOLVED` | A parsed rule targets a node, group or action without an executable current-mode plan, or a target that cannot be resolved. The affected rule field/index is reported and is never dropped or defaulted to DIRECT. |
| `ROUTE_CONTEXT_UNAVAILABLE` | A rule requires runtime context (for example `PROCESS-NAME`) that the selected mode or current host cannot provide; the report marks it host-dependent rather than silently executable. Offline review also uses this code when bounded residual-condition simplification leaves different HTTP and SOCKS5 residuals for an `IN-TYPE` path (including nested branches), with field `rules[index].inbound`; it reports a potential limitation, not that every request fails. Identically normalizing conditions stay reviewable and runtime/explain behavior is unchanged. |
| `DEFAULT_ACTION_TARGET_MISSING` / `DEFAULT_ACTION_TARGET_NOT_EXECUTABLE` / `DEFAULT_ACTION_PASS_UNSUPPORTED` | The final default action names an absent or non-executable target, or uses unsupported PASS. It is reported without falling back to DIRECT. |
| `LEGACY_DECLARATION_ONLY` / `LEGACY_DECLARATION_ONLY_TARGET` / `LEGACY_UNSUPPORTED_SECTION` | A legacy declaration or ignored section is not executed. Classification reports it instead of silently treating it as active. |
| `FEATURE_NOT_ASSESSED_AFTER_PARSE_FAILURE` | The strict parser rejected the document before a downstream feature could be judged; this is not a claim that the feature is supported. |

Whole-configuration diagnostic findings never authorize application; `would_apply` can be true only for a qualified node-increment subscription review with an explicit full-v2 baseline. Feature findings use uppercase identifiers such as `HOST_MANAGED_CONTROL_PLANE`, `REDIR_PORT_UNSUPPORTED`, `TUN_ENABLE_REQUIRES_HOST`, `TUN_OPTIONS_REQUIRE_HOST`, `ALLOW_LAN_REFUSED`, `PROVIDERS_REQUIRE_HOST`, `LISTENERS_REQUIRE_HOST`, `DNS_EXECUTABLE`, `DNS_REQUIRES_HOST`, `ORDERED_TERMINAL_MATCH`, `MISSING_TERMINAL_MATCH`, and `DEFAULT_ACTION_*`. Consult `findings[].class` and `features[].class` to distinguish executable, parseable-only, host-managed, and rejected outcomes. `yone compat` exposes the static capability declarations and limits (`yone.compatibility-matrix.v1`); see [import.md](import.md).

## Routing evaluation errors

These errors come from `runtime.explain` after lookup and parameter validation. They have no `rule_index`.

| Code | Meaning |
| --- | --- |
| `INVALID_HOST` | The destination host is empty or too long, has malformed bracketed IPv6 syntax, or is not a valid accepted domain/IP literal. |
| `INVALID_PORT` | The destination port is zero. Wrong JSON types and values outside the 16-bit unsigned range are rejected earlier as `INVALID_PARAMS`. |
| `NO_MATCHING_RULE` | Rule evaluation reached the end without a match or terminal `MATCH`. Accepted `rule` configurations require a terminal `MATCH`, so this is a defensive invariant failure rather than an ordinary routing outcome. |

A bad destination is an error only for the explanation call; the runtime is not stopped and no traffic is sent.
