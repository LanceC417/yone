/* Yone C ABI v1. Matches crates/yone-ffi/src/lib.rs. */
#ifndef YONE_H
#define YONE_H
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif
/* Returns a Rust-allocated, NUL-terminated JSON envelope; non-NULL in v1.
 * The caller owns it and MUST pass it to yone_string_free exactly once
 * (yone_string_free(NULL) is a no-op). Free with the matching yone-ffi library
 * and Rust runtime that allocated it; an invalid, copied, or already-freed
 * pointer is undefined behavior. Do not unload the library while replies live.
 * Reply: {"ok":true,"data":...} or {"ok":false,"error":{"code":...,"message":...}}.
 * Request: one JSON object with a string "method" and optional "params".
 * Arrays and positional requests are invalid. core.info accepts omitted or
 * null "params"; runtime.* methods require an object with exactly their
 * named fields and reject duplicate keys. See the FFI contract for details.
 * core.info is the frozen ABI v1 baseline projection. Candidate builds also
 * expose the additive read-only core.capabilities method (same strict params
 * shape as core.info: omitted or null only; any explicit params including {}
 * is INVALID_PARAMS). It alone advertises opt-in named outbound execution.
 * Existing named-tcp-v1 fields are preserved; the additive full_v2 object
 * describes the opt-in `yone-profile: full-v2` scope: single-hop named
 * HTTP, SOCKS5, Shadowsocks, Trojan and VLESS outbounds, manual selection
 * in `select` proxy groups, and atomic config reload. dns_enabled and
 * automatic_group_selection are true only as conditional implementation
 * capabilities: the nested dns and automatic_groups records state required
 * configuration (dns.enable opt-in with explicit numeric endpoints and
 * bounded nameserver/fallback forms; explicit health URL, bounded lazy
 * object with default true and eager versus on-demand modes, shared
 * tolerance:0 lower bound plus per-kind tolerance_ranges, and flat direct
 * executable members). Neither feature is active in every profile. UDP,
 * TUN and unlisted protocols remain false. The public contract freezes the
 * required capability fields, types, meanings, defaults and conditional
 * dependencies; additional additive members are permitted.
 * core.info stays byte-for-byte unchanged. This does not change ABI v1, the
 * three exported symbols, the envelope, or the default legacy behavior.
 * runtime.create takes exact {"config":string}; its parsed config selects
 * either the default legacy profile or explicit yone-profile: full-v2, and
 * all start/stop/status/explain/reload/destroy calls go through that selected
 * runtime facade. Legacy status output is unchanged; full-v2 status adds
 * generation and extends stats with reject_drop plus by_node, by_protocol
 * and by_group maps (zero optional extended counters stay omitted).
 * Additive runtime.reload takes {"runtime":id,"config":"yaml"} (exact fields)
 * and requires an active runtime. It validates and atomically publishes only
 * hot-swappable routing data, returning previous_generation/generation;
 * invalid, stopped, stopping, immutable-field, or exhausted-generation reloads
 * leave the previous snapshot active. Failures are sanitized stable codes and
 * never echo configuration values. Reload shares the per-handle lifecycle
 * gate with start, stop, destroy, and the manual group methods below.
 * Additive manual group methods are full-v2 only. On legacy profile handles
 * both reject with ApiError code UNSUPPORTED_PROFILE_FEATURE (runtime.groups
 * message "runtime.groups requires yone-profile: full-v2"; select_group
 * message "manual group selection requires yone-profile: full-v2").
 * runtime.groups takes exact {"runtime":integer} and on full-v2 returns
 * {"selections":{group:member,...},"generation":integer}. selections is
 * the explicit manual selection map only; a group's configured default
 * first member is not listed until explicitly selected.
 * runtime.select_group takes exact {"runtime":integer,"group":string,
 * "member":string} and on full-v2 returns {group,previous(null|string),
 * selected,generation} without advancing generation. Both require an
 * available runtime and share the per-handle lifecycle gate with start, stop,
 * reload and destroy, so calls queued behind destroy reject as
 * RUNTIME_NOT_FOUND. select_group requires an existing select group and a
 * declared, direct, executable member node; nested groups and unlisted
 * protocols are rejected, and transport/credentials are preflighted. Stable
 * sanitized codes include GROUP_NOT_FOUND, GROUP_KIND_UNSUPPORTED,
 * UNKNOWN_GROUP_MEMBER, GROUP_NESTING_UNSUPPORTED, UNSUPPORTED_OUTBOUND_TYPE,
 * PROTOCOL_TRANSPORT_UNSUPPORTED and UPSTREAM_INVALID_CREDENTIAL. Errors
 * never echo member credentials or configuration values.
 * Additive offline diagnostics do not touch the runtime registry:
 * core.preview_config accepts exact {"config":string,"baseline":string?}
 * within 1 MiB per field and returns the draft offline report;
 * core.import_preview accepts exact {"input":string,"collect":bool?} and
 * returns only redacted node metadata and sanitized rejection codes. Imported
 * material is never installed automatically. Both methods perform no network
 * or filesystem access.
 * The request must be a readable NUL-terminated C string kept alive through the
 * call; NULL returns INVALID_REQUEST. The 2 MiB limit applies to the UTF-8
 * payload excluding the terminating NUL and is checked only after the whole
 * C string is read and validated as UTF-8, so it does not bound the scan.
 * Hosts should preflight UTF-8 length and never pass unterminated input.
 * The returned pointer is independent of the request and may outlive it.
 * See docs/en/ffi.md for all methods and docs/en/error-codes.md for failures. */
char *yone_invoke_json(const char *request);
void yone_string_free(char *pointer);
uint32_t yone_abi_version(void);
#ifdef __cplusplus
}
#endif
#endif
