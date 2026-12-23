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
 * is INVALID_PARAMS). It alone advertises opt-in named outbound execution;
 * core.info stays byte-for-byte unchanged. This does not change ABI v1, the
 * three exported symbols, the envelope, or the default legacy behavior.
 * Additive runtime.reload takes {"runtime":id,"config":"yaml"} (exact fields)
 * and requires an active runtime. It validates and atomically publishes only
 * hot-swappable routing data, returning previous_generation/generation;
 * invalid, stopped, stopping, immutable-field, or exhausted-generation reloads
 * leave the previous snapshot active. Failures are sanitized stable codes and
 * never echo configuration values. Reload shares the per-handle lifecycle
 * gate with start, stop, and destroy.
 * Additive offline diagnostics do not touch the runtime registry:
 * core.preview_config accepts exact {"config":string,"baseline":string?}
 * within 1 MiB per field and returns the draft offline report;
 * core.import_preview accepts exact {"input":string,"collect":bool?} and
 * returns only redacted node metadata and sanitized rejection codes. Imported
 * material is never installed automatically. Both methods perform no network
 * or filesystem access.
 * The request must be a readable NUL-terminated C string kept alive through the
 * call; NULL returns INVALID_REQUEST. The 2 MiB limit is checked only after
 * the whole C string is read and validated as UTF-8, so it does not bound the
 * scan. Hosts should preflight UTF-8 length and never pass unterminated input.
 * The returned pointer is independent of the request and may outlive it.
 * See docs/en/ffi.md for all methods and docs/en/error-codes.md for failures. */
char *yone_invoke_json(const char *request);
void yone_string_free(char *pointer);
uint32_t yone_abi_version(void);
#ifdef __cplusplus
}
#endif
#endif
