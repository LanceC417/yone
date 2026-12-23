English | [简体中文](../zh-CN/ffi.md)

# C ABI v1 and JSON request envelope

| Item | Content |
| --- | --- |
| Status | Frozen ABI v1 entry points with additive methods; package version 0.2.0 dated 2026-12-23 has local verification evidence only |
| Header | `crates/yone-ffi/include/yone.h` documents the three exported symbols and caller obligations |
| Boundary | In-process JSON over C, not a network service; callers must not assume every advertised capability is wired into the compiled runtime |

## Exported C symbols

| Symbol | Contract |
| --- | --- |
| `uint32_t yone_abi_version(void)` | Returns 1. The ABI major remains frozen; `core.info` retains its historical version value while `core.capabilities` reports the current package version. |
| `char *yone_invoke_json(const char *request)` | Accepts one NUL-terminated UTF-8 JSON request, returns an owned NUL-terminated UTF-8 JSON response from the same linked library/build. |
| `void yone_string_free(char *value)` | Frees a response allocated by `yone_invoke_json`; a null pointer is a no-op. Never free an arbitrary or cross-library string with it. |

Pass a non-null, valid, NUL-terminated C string of at most 2,097,152 bytes including its terminating NUL for the request. NULL returns an `INVALID_REQUEST` error envelope without dereferencing; malformed UTF-8, dangling pointers, missing termination, or writes to input are invalid for the caller. The host must preflight size because reading stops only at its terminator. A returned pointer must be freed exactly once with `yone_string_free`; never reuse it after free or with another allocator.

## Request and response envelope

A request is one JSON object with `"method"` and optional `"params"`. Duplicate keys, trailing data, a malformed envelope, or wrong top-level types produce `INVALID_REQUEST`; an unknown method produces `UNKNOWN_METHOD`. Each method rejects unknown fields and wrong parameter types with `INVALID_PARAMS` and a fixed sanitized message, without echoing untrusted input. A successful response is `{"ok":true,"data":...}`; failure is `{"ok":false,"error":{"code":"...","message":"..."}}`, with optional numeric `rule_index` on applicable configuration/route errors. Magic-number codes are listed in [error codes](error-codes.md). Panics inside dispatch are contained and reported as `INTERNAL_ERROR`; unwinding must not cross the C boundary.

## Core methods

| Method | Parameters and result |
| --- | --- |
| `core.info` | Omitted or null `params`, otherwise `INVALID_PARAMS`. Returns the frozen name `yone`, historical `version` `0.1.0`, `abi_version` 1, built-in outbounds, and the original baseline capability facts: YAML config, mixed inbound, HTTP CONNECT/plain HTTP GET/HEAD/SOCKS5 CONNECT transports, the six legacy matchers, and false for named-outbound execution, UDP, and core DNS. |
| `core.capabilities` | Omitted or null `params` only. Returns name `yone`, current package `version`, ABI version, and legacy `named-tcp-v1` facts: opt-in key `s5-outbound: named-tcp-v1` with default disabled, HTTP/SOCKS5 upstream protocols, extended stats fields, and `candidate:true`, `accepted:false`. The compiled legacy marker intentionally remains historical while ADR-0024 is accepted as an additive contract. A separate `full_v2` object advertises the opt-in `yone-profile: full-v2` profile: named HTTP/SOCKS5/Shadowsocks/Trojan/VLESS outbounds, manual group selection through this API, atomic reload, and mixed inbound, while `udp` and `tun` are false. `dns_enabled: true` and `automatic_group_selection: true` mean the runtime has conditional implementations, not that every profile enables them: the nested `dns` object requires opt-in `dns.enable` (default false), explicit numeric UDP/TCP/DoT/DoH endpoints, normal `enhanced-mode`, and exact ASCII policy hosts, while excluding fallback, bootstrap and respect-rules routing. The nested `automatic_groups` object limits selection to `url-test`, `fallback` and `load-balance` with a health URL, explicit `lazy:false`, `tolerance:0`, and flat directly declared executable members. These are bounded capability declarations, not activation defaults, a production assurance, or a claim that every advertised form is executed or interoperable. |
| `core.preview_config` | Exact object `{"config":STRING}`, optional `"baseline":STRING`. Each string is at most 1,048,576 UTF-8 bytes or returns `CONFIG_TOO_LARGE`. Calls `preview_config_bytes` for an offline candidate report; never creates a runtime, mutates configuration, uses the network, or reads files. |
| `core.import_preview` | Exact object `{"input":STRING}`, optional boolean `"collect"` default false. Input is at most 4,194,304 UTF-8 bytes or returns `INPUT_TOO_LARGE`. Strict mode is default; collect retains valid nodes and rejection metadata. Returns redacted fields `format`, `base64_layers`, `inner_format`, `nodes` (`name`, `server`, `port`, `protocol`), and `rejected` (`index`, `code`, `message`). Raw input, credentials, and unreported fields never cross this result. The overall request envelope limit applies as well as the method limit. |

`core.info.version` is deliberately frozen for ABI consumers and does not track the workspace package version. Use `core.capabilities.version` for current package identity and the capability lists for what is actually wired. Neither method is a substitute for reading the recorded limitations.

## Runtime method family

| Method | Parameters and result |
| --- | --- |
| `runtime.create` | `{"config":STRING}`, at most 1 MiB or `CONFIG_TOO_LARGE`. Parses configuration and returns `runtime` ID and `summary`. Only an explicit `yone-profile: full-v2` selects the full engine; other accepted configurations use the legacy engine. Failure creates no handle. |
| `runtime.start` | `{"runtime":ID}`. Starts the selected engine and returns its status; already running is an idempotent success. Bind/start failures are sanitized errors. |
| `runtime.stop` | `{"runtime":ID}`. Stops tracked work and returns final status; stopping a stopped runtime is an idempotent success. |
| `runtime.status` | `{"runtime":ID}`. Returns current legacy or full-v2 status and statistics. A handle that is shutting down can report stopping until tracked work exits. |
| `runtime.reload` | `{"runtime":ID,"config":STRING}`, at most 1 MiB. Validates and atomically publishes a running runtime's replacement snapshot, returning `previous_generation` and `generation`. Invalid, unsupported, immutable-field, or non-running cases leave the previous snapshot active. Bind address, port, and log level cannot change. |
| `runtime.explain` | `{"runtime":ID,"host":STRING,"port":PORT}`. Offline legacy decision explanation, without resolution or dialing. **Known gap:** full-v2 currently returns `UNSUPPORTED_PROFILE_FEATURE` from the facade until its plan-aware explainer is exposed. |
| `runtime.groups` | `{"runtime":ID}`. Full-v2 returns `selections` keyed by group and the configuration `generation`. Legacy returns `UNSUPPORTED_PROFILE_FEATURE`. Reading does not perform health checks. |
| `runtime.select_group` | `{"runtime":ID,"group":STRING,"member":STRING}`. Full-v2 manually selects one directly declared executable named node of a configured `select` group. Nested groups, other kinds, unknown members, and unsupported protocols return typed errors such as `GROUP_NOT_FOUND`, `GROUP_KIND_UNSUPPORTED`, `UNKNOWN_GROUP_MEMBER`, or `GROUP_NESTING_UNSUPPORTED`. Success returns `group`, `previous`, `selected`, and `generation`. Selection does not increment configuration generation; existing sessions stay pinned to their admitted selection, while later admissions use the new one. No automatic health, balancing, failover, or fallback is implied. |
| `runtime.destroy` | `{"runtime":ID}`. Retires the handle, stops the runtime if needed, waits for that shutdown, and returns `runtime`, `destroyed:true`, and `final_status`. Later operations on the ID return `RUNTIME_NOT_FOUND`; callers still must not use stale pointers or IDs as authentication. |

Lifecycle, reload, group reads, and manual selections for one handle are serialized by an internal gate; a destroy that wins prevents a queued operation from restarting or using a retired handle. Operations on different handles are independent. A failed reload or selection does not roll back an already valid snapshot. Selection is allowed independently of listener state; it changes routing choices, not the listener or configuration generation.

## Status and statistics

Legacy and full status expose `state`, `mixed_address` (only while accepting), and `stats`. Full status additionally has `generation`. Base statistics always include `accepted`, `active`, `direct`, `rejected`, `unsupported`, `failed`, `cancelled`, `bytes_up`, and `bytes_down`. Additive counters `proxied`, `named_failed`, `handshake_bytes_up`, and `handshake_bytes_down` are omitted when zero. `failed` includes `named_failed` as a subset; never add it as another terminal state. Completed-session conservation is `accepted = active + direct + proxied + rejected + unsupported + failed + cancelled`. Handshake counters are wire diagnostics, not tunnel payload. Full statistics also include `reject_drop` and `by_node`, `by_protocol`, and `by_group` breakdown maps with `sessions`, `succeeded`, `failed`, `unsupported`, `cancelled`, `bytes_up`, and `bytes_down`. Counters are in-memory diagnostics, not billing or an attestation.

## Request limits and C string lifetime

`yone_invoke_json` accepts only a non-NULL pointer to a live, readable, NUL-terminated C string for the duration of the call. This ABI has no caller-supplied buffer length. A NULL request is rejected as `INVALID_REQUEST` without dereferencing it; an invalid, dangling or unterminated non-NULL pointer violates the contract and is undefined behavior. The host must read and bound the input in its own trusted buffer before calling.

For a valid non-NULL request, the library reads through the terminating NUL, validates UTF-8 and rejects a UTF-8 payload over 2,097,152 bytes (not counting the NUL) as `REQUEST_TOO_LARGE` before JSON parsing. Reading through NUL is not bounded by that limit; the host preflight is the safety boundary. Method-specific input limits are additional: runtime configuration text and each `core.preview_config` string are at most 1,048,576 bytes, while `core.import_preview` accepts at most 4,194,304 bytes of input subject to the overall envelope bound.

A non-NULL response pointer is library-owned memory allocated for the returned string. Copy or consume it as needed, then call `yone_string_free` exactly once on that pointer from the same linked library/build that produced it. Do not free it through another allocator, another library instance or with a mismatched free operation. `yone_string_free(NULL)` is a no-op. Dispatch panics contained inside the library return an `INTERNAL_ERROR` response; no unwind may cross the C boundary.

## Related contracts

- [CLI and local control API](cli.md)
- [Architecture and recorded boundaries](architecture.md)
- [Compatibility overview](compatibility.md)
- [Import boundary](import.md)
- [Release policy](../../.github/RELEASING.md)
