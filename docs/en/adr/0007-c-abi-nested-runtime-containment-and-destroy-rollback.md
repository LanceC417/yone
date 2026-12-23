English | [简体中文](../../zh-CN/adr/0007-c-abi-nested-runtime-containment-and-destroy-rollback.md)

# ADR-0007: C ABI nested-runtime containment and destroy rollback

- Status: Accepted
- Date: 2026-12-22
- Affected baseline clauses or requirement IDs: ARC-INV-07, ARC-INV-12; QF-07, QF-10; C ABI v1 lifecycle responses

## Context and constraints

The C ABI already catches unwinding at `yone_invoke_json`, but no ordinary request was known to reach that fence. A host calling `runtime.start`, `runtime.stop` or `runtime.destroy` synchronously from inside another Tokio runtime reaches an embedded executor that cannot be entered recursively. Tokio panics before the operation can run; the outer C ABI fence returns `INTERNAL_ERROR` with a generic message. This is a real boundary path requiring no test-only branch.

`runtime.destroy` previously removed the registry handle before driving stop. With the old ordering, a nested-host panic discarded the only engine reference even though it stopped nothing: the call reported an internal error while subsequent status could no longer inspect the handle. Existing normal destroy semantics require removal so a concurrent start cannot race with destruction, and ABI version 1 symbols, method names and JSON envelopes must remain unchanged. No new dependency, unsafe code or test-only production switch is allowed.

## Decision

1. Keep the existing outer `catch_unwind` as the sole response boundary. A refused nested `runtime.start` or `runtime.stop` returns `INTERNAL_ERROR` with the fixed boundary message; the tested calls make no lifecycle transition and the engine remains usable from a synchronous host thread.
2. In `runtime.destroy`, first obtain the embedded runtime and then remove the registered handle while retaining an owned engine clone for stopping. Guard the runtime-driving stop call locally. On success the handle remains removed and `destroyed: true` plus final status is returned. On an unwind, restore the original handle before resuming the unwind to the outer C ABI fence, which returns the generic internal error. Concurrent destroy still has one removal winner; restoring on unwind does not recreate a successfully destroyed handle.
3. Destroy removes a handle only after a successful stop. A refused nested destroy leaves the runtime inspectable and retryable; after the call returns to a synchronous host context, destroy can stop and remove it. The rollback covers an unwind before stop takes effect, not arbitrary panics after partial stop side effects.

## Alternatives and trade-offs

Documenting only the calling restriction would leave the observable destructive failure in place. Moving removal after stop was tried conceptually and rejected because a concurrent start or destroy could claim the handle during the wait. Returning a new dedicated error code was unnecessary for this path, would require distinguishing executor-entry failure before the future runs and changes client-visible error expectations; the generic boundary code already identifies an internal call failure. Installing a global panic hook, test feature or alternate test entry would weaken the evidence that the real exported C symbol contains the fault. Ignoring the unwind is not an option because unwinding across C is forbidden.

## Consequences, migration, and rollback

Clients should call blocking lifecycle commands from the documented non-Tokio host worker context. A failed nested call leaves the lifecycle retryable rather than silently succeeding or destroying its handle. The boundary response is stable and generic; Tokio may still print its own standard panic diagnostic to stderr for this invalid nested call, so host log capture is outside this response-redaction guarantee. Process abort, out-of-memory exit, memory corruption and non-unwinding failures remain outside containment.

Rollback removes the local destroy guard and restoration, restores removal-before-stop, and removes the nested-host regression test and documentation while leaving the generic C ABI fence intact. That rollback knowingly reintroduces handle loss on the tested panic path.

## Verification and review

A real exported-symbol integration test creates a runtime, enters separately built current-thread Tokio hosts, and invokes start, stop and destroy from nested contexts. Each call returns the generic `INTERNAL_ERROR`; subsequent status and the idle counters show no partial transition. After leaving the nested host, start, stop and destroy succeed in order. The full 20-test C ABI contract suite passed 30 consecutive runs. The workspace then had 118 Rust tests (100 added), including 21 real C ABI integration tests (20 contract plus one response-redaction suite); FFI crate totals include four unit tests. New local coverage measurement is recorded in ADR-0004.

Review is required if lifecycle calls become safely reentrant, destroy stop spans additional side effects, another adapter adds async entry points, or stderr/panic-payload redaction becomes part of the claimed boundary. The evidence is limited to the three tested nested calls, one current-thread host configuration and unwind-capable builds; it does not establish freedom from all internal panics, OS thread restrictions or remote-protocol behavior.

**Correction status (2026-12-22, after concurrent start/destroy verification):** The context above assumed registry removal from the earlier implementation already prevented concurrent start racing with destruction. A real synchronized test disproved that assumption: an earlier cloned handle could start after destroy reported success. ADR-0011 adds per-handle lifecycle serialization and permanent retirement, preserving this ADR’s nested-call containment and rollback intent. The historical narrative above is retained; ADR-0011 governs the later lifecycle guarantee.
