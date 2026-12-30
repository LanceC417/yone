English | [简体中文](../../zh-CN/adr/0097-packet-device-nonblocking-review.md)

# ADR-0097 (Proposed): Packet Device Non-Blocking Endpoints, Shared Budget and Single-Owner Loop Review

- Status: **Proposed / not accepted**. This is card-06 R2 evidence for a default-off controlled experiment; it grants no production contract, OS adapter or runtime wiring.
- Scope: only the optional `controlled-nonblocking` feature in `crates/yone-packet/src/controlled.rs`, its native channel support and its package tests (`crates/yone-packet/tests/controlled_loop.rs`, `crates/yone-packet/tests/controlled_nonblocking.rs`). The synchronous v1 contract in `crates/yone-packet/src/lib.rs` is unchanged. No dependency was added, no `unsafe` was introduced, and no OS TUN or raw descriptor is created, protected or accepted.

## 1. v1 boundary and the review question

V1 offers one blocking `read_packet(&mut self, ...)` and `write_packet(&mut self, ...)` endpoint over an in-memory link with raw IPv4 packets, host-supplied MTU, generation checks, bounded queues and idempotent close. A single thread cannot wait for both directions, and timers or stop wait behind a blocking read. `PacketControl` can wake a blocked call from another thread but is not a non-blocking readiness or split RX/TX contract. Card 06 therefore keeps v1 as-is and builds a separate controlled experiment behind a default-off feature.

## 2. R2 controlled implementation

### 2.1 Condition-based wakeups and OS error classification

- `MemoryEndpointNB` (from `MemoryFabric::attach` or `memory_pair`) and `UnixDatagramEndpointNB` (`unix_datagram_pair`, `#[cfg(unix)]`) expose owner-bound `try_read(&mut self, ...)`, `try_write(&mut self, ...)`, `wait_ready(&self, Duration)`, `cancel`, `close` and `stats`. Per-role counters are measured per endpoint handle, not shared across the two peers.
- Memory readiness is a condition checked under the fabric mutex and notified through a condvar on every write, read, cancel and close. A writer that has not blocked and has no inbound frame is not reported ready merely because capacity exists. A blocked writer records the length of the packet that failed; `wait_ready` returns true for newly received inbound data, terminal state, or capacity for **that** blocked packet in frames, generation bytes and shared instance bytes. Freeing less than that packet needs keeps readiness false, so wakeups do not become stale or spin.
- The Unix channel separates write and read epoch counters per endpoint, notifies on full sends, successful receives (even rejected frames), cancel and close, and reports unknown queue occupancy as `None`. Native pressure behavior still depends on the host socket buffers.

| Class | Examples classified by `classify_native_error` | `to_try_error()` | Native observation |
|---|---|---|---|
| `TemporaryPressure` | `WouldBlock`, `Interrupted`, `TimedOut`, `ENOBUFS` (macOS/BSD 55, Linux/Android 105), `ENOMEM` (12) | `TryError::WouldBlock` | `pressure_reads/writes` |
| `Closed` | `EBADF` (9), `BrokenPipe`, `ConnectionReset`, `ConnectionAborted`, `NotConnected`, `UnexpectedEof` | `TryError::Packet(PacketError::QueueClosed)` | `closed_errors`, `closed` |
| `Cancelled` | `ECANCELED` (macOS/iOS 89, Linux/Android 125) | `TryError::Packet(PacketError::Cancelled)` | `cancelled_errors` |
| `Unrecoverable` | `PermissionDenied`, `InvalidInput`, `InvalidData`, `AddrNotAvailable`, `AddrInUse`, `Unsupported`, `WriteZero` | `TryError::Native(NativeError)` | `unrecoverable_errors` |
| `Unknown` | Any other OS error | `TryError::Native(NativeError)` | `unknown_errors`, `last_error` |

An unclassified OS error is never swallowed or mislabeled as backpressure. `NonBlockingStats` reports `queue: Some(QueueObservation)` and `dropped_frames: Some(u64)` only where memory queues measure them, and `native: Some(NativeObservation)` only on the native channel; native queue occupancy and dropped-frame counts stay `None`, not zero. Full-size IPv4 writes, MTU+1, invalid frames, truncated/invalid reads, close and cancel are covered by the tests below.

### 2.2 Per-generation and shared instance budgets

- Memory and loop defaults are `MAX_FRAMES_PER_DIRECTION = 128` per generation per direction and `MAX_BYTES_PER_GENERATION = 512 KiB` combined across both directions per generation. Each direction checks its frame limit and the combined byte limit first; reaching either produces backpressure (`TryError::WouldBlock` or `QueuePushError::Backpressure`) and never silently drops a queued frame.
- Up to `MAX_COEXISTING_GENERATIONS = 2` generations coexist. Their shared instance budget defaults to `512` frames and `1 MiB` in the loop (two generations x two directions x 128 frames, and two generations x 512 KiB), with peaks recorded across both generations. `MemoryFabric` provides the same two-generation structure with explicit per-generation and instance limits via `with_instance_limits`. The loop reserves the shared budget under the same queue-state lock order before device I/O; in-flight read reservations are excluded from reported queued peaks.
- `MemoryFabric::attach` rejects zero capacity, duplicate live generation, stale/non-increasing generation, and a third live generation (`AttachError`). The loop returns `LoopError::DuplicateGeneration`, `StaleGeneration`, `GenerationLimit` or `UnknownGeneration` correspondingly, retires a generation on cancel/close/terminal peer state, and releases its budget and handles.

### 2.3 Running single-owner non-blocking loop and bridge API

`LoopConfig` / `ControlledLoop` / `spawn_controlled_loop` run one owner thread. Defaults: 128 frames per direction, 512 KiB per generation, 512 frames and 1 MiB per instance, at most 32 frames per direction per round, 2 generations, 16 commands and 16 timers per round, and a 200 microsecond idle wait. `LoopConfig` validation rejects zero limits, a round cap above 32, more than two generations and a zero idle wait. The loop owns every endpoint and queue transition; callers and timers receive only handle types.

- **Control plane:** `LoopControl::attach(Box<dyn NonBlockingPacketDevice>)` returns `AttachedGeneration { generation, downlink, uplink }`. `cancel_generation(generation)` returns `CancelOutcome` with dropped frames/bytes and latency; `add_timer` / `remove_timer` manage one-shot or periodic timers; `stop()`, `wait_stopped(timeout)` and `stop_and_wait(timeout)` provide bounded stop. Control requests are acknowledged through bounded channels with a 5 second timeout and `LoopError::Stopped` after shutdown.
- **Data plane:** `DownlinkQueue::try_push` / `push_timeout(packet, timeout)` only accepts frozen-v1-valid IPv4 frames and waits for capacity without dropping; `UplinkQueue::try_pop(&mut out)` / `pop_timeout(&mut out, timeout)` returns `QueuePushError` (`Backpressure(QueueLimit)`, `Closed`, `Cancelled`, `Packet`) or `QueuePopError` (`Empty`, `Timeout`, `BufferTooSmall`, `Closed`, `Cancelled`). Queue handles expose measured `QueueStats` (frames, bytes, peaks, pushed/popped, blocked waiters, closed/cancelled).
- **Scheduling:** each round processes bounded commands and due timers, pumps at most 32 writes and 32 reads per direction round-robin across generations, fires due timers and bounded commands again, and waits on a condition variable only when no work is pending, bounded by `idle_wait` and the next timer. `TimerSpec::once/periodic` callbacks run without queue locks and receive a `TimerContext` with current generations and downlink handles. Controls, timers and cancellation thus interleave with sustained load rather than waiting behind an unbounded drain. `LoopStats` records rounds, frame/byte/queue/timer/handle/task peaks, per-round write/read maxima, per-instance limit blocks, drops, cancelled/retired counts, native errors and measured cancel/timer/stop latencies; it does not embed packet bytes.

This package-level API is the bridge surface consumed by the 04+05+06 same-host integration test `crates/yone-runtime/tests/controlled_host_joint.rs`. The packet package itself still does not add a runtime bridge; the joint test lives in `yone-runtime` behind the controlled features and constructs only real loopback plus the 06 queues/loop.

## 3. Reproducible R2 evidence

Run offline with a private toolchain home and target directory. The independent external `audit_r1_device.rs` probe (SHA-256 `16f97c496ef1c3e2801a7715157ee6a0dbd0cc802402b4bb1e16b675001e35ce`) was copied unchanged into a temporary probe workspace and never edited.

| Check | Rust toolchains | Result |
|---|---|---|
| External `audit_r1_device` (memory + Unix capacity-release wake probes) | 1.95.0 and 1.88.0 | exit 0, 2 passed / 0 failed on each |
| `cargo test -p yone-packet --features controlled-nonblocking --test controlled_loop --locked --offline` | 1.95.0 and 1.88.0 | exit 0, 12 passed / 0 failed on each (includes two loop instances x 100 rounds on memory and Unix) |
| `cargo test -p yone-packet --locked --offline` (default build) | 1.95.0 and 1.88.0 | exit 0: 0 lib, 1 controlled_nonblocking, 3 lifecycle_experiment, 19 packet_contract, 0 doctests |
| `cargo test -p yone-packet --features controlled-nonblocking --locked --offline` | 1.95.0 and 1.88.0 | exit 0: 1 lib classification test, 12 controlled_loop, 3 controlled_nonblocking, 3 lifecycle_experiment, 19 packet_contract, 0 doctests |

`crates/yone-packet/tests/controlled_loop.rs` covers two-generation shared frame/byte peaks and wakeup, per-role measured fields, blocked large-writer readiness, frame/byte/combined limits and FIFO producer wakeups, 32-frame round cap with timers and stop while blocked, slow bidirectional readers with cancel/blocked handles/rebind/old-generation operations, equivalent Unix datagram traffic, configuration/timer edge validation, and two independent loop instances each running at least 100 periodic timer rounds and bidirectional packet traffic. Raw evidence logs and the joint report are retained in the local review archive outside tracked documentation.

## 4. Unresolved items and review gates

- The same-host 04+05+06 runtime integration test `yone-runtime/tests/controlled_host_joint.rs` is complete (6 tests, 10 consecutive passing runs on each of Rust 1.95.0 and 1.88.0). It consumes the public `ControlledLoop`/`LoopControl`/queue API above without pre-filling or manual ordering, runs a real loopback TCP bridge with the 04 host/connection path and 05 controlled egress, and proves zero-uplink, bidirectional, sustained-pressure reverse progress and stuck-approval dispositions with zero peer traffic and final resource reclamation. The bridge synthesizes a 20-byte IPv4 header around loopback TCP payload only to satisfy the v1 packet contract; it is not an IP stack, TUN or OS forwarding claim.
- No OS TUN, packet fd adapter, FFI/runtime wiring, new dependency or unsafe code is implemented. The only native channel is the safe standard-library `UnixDatagram::pair` test channel on Unix; non-Unix targets build the memory path only.
- Native kernel buffer capacity is host-dependent; native stats intentionally leave queue occupancy and dropped counts `None`. Readiness there is event-based on peer progress rather than exact kernel occupancy, and unknown OS errors remain surfaced as `TryError::Native`.
- A production non-blocking contract, split RX/TX ownership, descriptor ownership/close-once rules, async runtime choice and OHOS runtime TUN validation still require explicit review; no performance or TUN claim is made from these host tests.

## 5. Explicit non-claims

This proposal adds no production packet API, no network/TUN capability, no IPv6/fragmentation/ICMP support, no new dependency, no `unsafe`, no FFI changes and no production-readiness claim. The controlled memory and Unix test channels are experiments, not an OS adaptation.
