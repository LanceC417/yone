English | [简体中文](../zh-CN/cli.md)

# Yone local CLI and loopback control API

| Item | Content |
| --- | --- |
| Status | v0.2.0 dated release baseline (2026-12-23), validated locally; Rust binary for the supported local build environment, not a system service or GUI |
| Scope | Offline configuration checks, legacy route explanation, preview/import inspection, foreground loopback mixed inbound with either runtime profile, and explicit local lifecycle/manual-selection operations |
| Non-goals | TUN/VPN or system-proxy takeover, GUI, daemon installation, subscription download, remote management, TLS server inbound, or production credential management |

## Commands

The `yone` binary is built from `crates/yone-cli` with `cargo build -p yone-cli --bin yone`. Commands print one JSON result object; errors use JSON on standard error with a non-zero exit. Exit codes are 2 for usage, 3 for input I/O/size, 4 for invalid configuration or a route/import query that fails validation, and 1 for runtime/control failure. Input bounds count bytes; `-` reads the respective input from standard input.

| Command | Behavior |
| --- | --- |
| `yone version` / `--version` / `-V` | Print the CLI package version, core version, and ABI version. |
| `yone check --config FILE` / `validate --config FILE` | Read bounded UTF-8 configuration input and validate it under the selected profile. It does not dial a target. |
| `yone explain --config FILE HOST PORT` | Offline decision explanation from `RuntimeEngine::explain`, without DNS resolution or dialing. **Current gap:** a full-v2 configuration returns `UNSUPPORTED_PROFILE_FEATURE` because the host facade does not yet expose its internal plan-aware explainer; only legacy decisions are available here. |
| `yone preview --config FILE [--baseline FILE]` | Offline bounded candidate preview of at most 1 MiB per input, optionally compared to a baseline. Output is a non-binding draft report; it never accepts, installs, or applies configuration. |
| `yone import [--collect] --input FILE` | Offline bounded redacted import inspection of up to 4 MiB UTF-8. Strict mode is default and fails on a rejected item; `--collect` keeps valid entries and reports item rejection metadata. Nothing is fetched, saved, installed, executed, or applied. |
| `yone serve --config FILE [--control ADDR --control-token-env ENV]` | Start `RuntimeEngine` in the foreground and print a started receipt. Configuration with explicit `yone-profile: full-v2` selects `FullEngine`; other supported configurations use the legacy engine. SIGINT/SIGTERM trigger orderly shutdown. |

The legacy profile preserves its bounded rule subset and explicit plaintext `s5-outbound`/`s5-select` extensions. Full-v2 requires its explicit profile key and accepts only a loopback mixed listener with `allow_lan` disabled; HTTP CONNECT, plain HTTP GET/HEAD, and SOCKS5 no-auth CONNECT are its executable TCP inbounds. Unsupported rules/actions/protocols are rejected or reported without fallback to DIRECT. Named full-v2 upstreams and strict TLS bounds are described in the [README](../../README.md); the runtime does not provide UDP, TUN, runtime DNS, subscription fetching, or remote management.

## Local control API

Both `--control` and `--control-token-env` must be supplied together for `serve`. The control server requires a loopback bind address and a non-empty token read from the named environment variable; it never logs the token or accepts an empty value. Every request needs `Authorization: Bearer TOKEN`. Only one bounded HTTP/1.1 request is served per connection; ambiguous framing is rejected and responses set `Cache-Control: no-store`. This is a local operator interface, not remote administration or a boundary against hostile local processes.

| Route | Request | Result |
| --- | --- | --- |
| `GET /v1/status` | No query or body | `data` contains current `status` and `config_generation`. Legacy status has `state`, `mixed_address`, and `stats`; full-v2 status has `state`, `mixed_address`, `generation`, and flattened legacy/extended `stats`, including `reject_drop`, `by_node`, `by_protocol`, and `by_group`. |
| `POST /v1/reload` | JSON `{"config":"..."}` as `application/json`, or raw YAML with `application/yaml`, `text/yaml`, or `application/x-yaml` | Atomically validates and publishes a running engine's replacement snapshot, returning `previous_generation` and `generation`. Invalid, unsupported, immutable-field, stopped, or stopping cases return sanitized errors and leave the prior snapshot active. |
| `GET /v1/explain?host=HOST&port=PORT` | Exactly those two query parameters | Delegates to offline `RuntimeEngine::explain`. Legacy returns its frozen decision shape; full-v2 currently reports the facade explain gap rather than a plan-aware answer. No DNS or dialing. |
| `GET /v1/groups` | No query or body | Full-v2 returns current manual `selections` and configuration `generation`; legacy handles reject the operation with `UNSUPPORTED_PROFILE_FEATURE`. |
| `POST /v1/select` | JSON only, fixed shape `{"group":"...","member":"..."}` with bounded identifier strings | Full-v2 validates the configured `select` group and directly declared executable named member, then publishes the manual selection and returns `group`, `previous`, `selected`, and `generation`. Nested, unsupported-kind, non-executable, unknown, or malformed choices are rejected. Selection does not advance configuration generation; existing sessions keep their pinned snapshot/selection. |

Reload is local, explicit, in-process replacement only. Listener address, mixed port, and log level are immutable. Existing accepted sessions remain pinned to their snapshot; new connections use the successful replacement. Full-v2 never converts to legacy during reload. Manual selection applies only to `select` groups with one directly declared executable named node; it is not automatic health probing, failover, load balancing, relay chaining, or nested selection. There is no file watcher, SIGHUP reload, rebind, session migration, persistence, remote control, or TLS on the control server.

## Related contracts

- [FFI envelope and additive operations](ffi.md)
- [Roadmap and remaining gaps](roadmap.md)
- [Import boundary](import.md)
- [Error codes](error-codes.md)
- [Release policy](../../.github/RELEASING.md)
