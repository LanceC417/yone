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
| `INTERNAL_ERROR` | The C boundary contained a Rust panic, or the final response could not be encoded. Panic responses use the fixed message `a Rust panic was contained at the FFI boundary`; encoding failure uses `response encoding failed`. A contained panic is not a success and should not be retried blindly; see the lifecycle containment notes in the [C ABI reference](ffi.md). |

## Routing evaluation errors

These errors come from `runtime.explain` after lookup and parameter validation. They have no `rule_index`.

| Code | Meaning |
| --- | --- |
| `INVALID_HOST` | The destination host is empty or too long, has malformed bracketed IPv6 syntax, or is not a valid accepted domain/IP literal. |
| `INVALID_PORT` | The destination port is zero. Wrong JSON types and values outside the 16-bit unsigned range are rejected earlier as `INVALID_PARAMS`. |
| `NO_MATCHING_RULE` | Rule evaluation reached the end without a match or terminal `MATCH`. Accepted `rule` configurations require a terminal `MATCH`, so this is a defensive invariant failure rather than an ordinary routing outcome. |

A bad destination is an error only for the explanation call; the runtime is not stopped and no traffic is sent.
