English | [简体中文](../zh-CN/cli.md)

# Yone local CLI and loopback control API

| Item | Content |
| --- | --- |
| Status | v0.2 development baseline (unreleased); Linux/macOS Rust binary, not a system service or GUI |
| Scope | Parse and validate configuration files, explain a route, preview draft configuration and redacted import metadata offline, serve the loopback mixed inbound, and reload an active engine locally |
| Non-goals | TUN/system proxy takeover, GUI, background daemon installation, automatic subscription downloads, remote control, or credential management |

## Commands

The `yone` binary is built from `crates/yone-cli` with `cargo build -p yone-cli --bin yone`. It prints one JSON object per result. Errors are printed as JSON to standard error with a non-zero exit code: 2 usage, 3 input I/O, 4 invalid configuration or route query, and 1 runtime/control failure. `--config -` reads configuration bytes from standard input with the same bounded UTF-8 rules as files.

| Command | Behavior |
| --- | --- |
| `yone version` | Print binary, core and C ABI versions as JSON. |
| `yone check --config FILE` | Read at most 1 MiB, require UTF-8 and YAML, validate under the strict selected profile, and print a summary. It never dials a network target. |
| `yone explain --config FILE HOST PORT` | Validate then report the matching rule, action, target and rule index. It does not resolve DNS or dial. Port 0 is rejected by routing validation. |
| `yone preview --config FILE [--baseline FILE]` | Read each input (at most 1 MiB, UTF-8) offline and print a draft preview report under `data`; `--baseline` compares against a second input. It does not accept, install, or apply a configuration. Exit code 3 covers input I/O and size errors; usage errors exit 2. |
| `yone import [--collect] --input FILE` | Read at most 4 MiB of UTF-8 offline and print only redacted import metadata (`format`, `base64_layers`, `inner_format`, node endpoints/protocol, and rejection codes/messages). Strict mode is the default and fails on a rejected item with exit code 4; `--collect` keeps valid entries and reports item rejections. It never fetches, downloads, saves, installs, or applies anything. |
| `yone serve --config FILE [--control ADDR --control-token-env ENV]` | Start the engine in the foreground, print a started receipt, and stop cleanly on SIGINT or SIGTERM. The default mixed listener is loopback only. Both control options must be provided together and the token is read from the named environment variable without logging it. |

## Local control API

The optional control server refuses non-loopback bind addresses and an empty token. Requests need `Authorization: Bearer TOKEN` paired with one of the three routes below. Only one HTTP/1.1 request is served per connection; the server bounds headers, body size, concurrency and request time, rejects ambiguous framing, and sends `Cache-Control: no-store`. It is a local operator interface, not an authenticated remote API or a security boundary across hostile local processes.

| Route | Request | Result |
| --- | --- | --- |
| `GET /v1/status` | no body | Lifecycle state and active configuration generation. |
| `POST /v1/reload` | JSON `{"config":"..."}` with `application/json`, or raw YAML with `application/yaml`, `text/yaml` or `application/x-yaml` | `previous_generation` and `generation` from an atomic in-memory configuration replacement. |
| `GET /v1/explain?host=HOST&port=PORT` | exactly those two query parameters | Rule decision for the supplied hostname and port; percent-encoded IPv6 works. |

Reload is running-only, validates the complete candidate before publishing, and accepts only hot-swappable routing data. Listener address, port and log level are immutable. Invalid candidates, stopped/stopping engines, immutable changes and exhausted generations return a sanitized error and retain the prior routing snapshot; no configuration value or parser message is echoed. Existing accepted connections keep the snapshot they selected. This implementation does not watch files, install signal handlers, rebind listeners, migrate sessions, expose group controls or persist state.

## Related contracts

- [FFI envelope and additive operations](ffi.md)
- [Roadmap and current delivery stages](roadmap.md)
- [Import boundary](import.md)
- [Error codes](error-codes.md)
