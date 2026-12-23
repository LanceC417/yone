#!/usr/bin/env python3
"""Real-flow oracle for the Yone C ABI.

Only Python stdlib is used. The synthetic origin, raw TCP client, and host
driver are reusable for named-outbound probes: a host is any executable that
implements the line protocol emitted by real_flow_host.c. Outputs contain only
fixed labels, counts, lengths, and offset numbers, never raw request/response
bytes.
"""

from __future__ import annotations

import argparse
import errno
import json
import queue
import socket
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Optional


class HarnessError(Exception):
    """A desensitized test failure."""


def _show(value: Any) -> str:
    if isinstance(value, (bytes, bytearray, memoryview)):
        return f"<{len(value)} bytes>"
    text = repr(value)
    return text if len(text) <= 180 else text[:177] + "..."


class Checks:
    def __init__(self) -> None:
        self.total = 0
        self.by_section: dict[str, int] = {}
        self.section = "setup"

    def start(self, section: str) -> None:
        self.section = section

    def _record(self) -> None:
        self.total += 1
        self.by_section[self.section] = self.by_section.get(self.section, 0) + 1

    def true(self, condition: Any, label: str) -> None:
        self._record()
        if not condition:
            raise HarnessError(f"check failed [{self.section}]: {label}")

    def eq(self, actual: Any, expected: Any, label: str) -> None:
        if actual != expected:
            self._record()
            raise HarnessError(
                f"check failed [{self.section}]: {label}: expected {_show(expected)}, got {_show(actual)}"
            )
        self._record()

    def same_bytes(self, actual: bytes, expected: bytes, label: str) -> None:
        actual = bytes(actual)
        expected = bytes(expected)
        if actual != expected:
            self._record()
            limit = min(len(actual), len(expected))
            offset = next((i for i in range(limit) if actual[i] != expected[i]), limit)
            raise HarnessError(
                f"check failed [{self.section}]: {label}: byte mismatch at offset {offset} "
                f"(actual {len(actual)} bytes, expected {len(expected)} bytes)"
            )
        self._record()


ZERO_STATS: dict[str, int] = {
    "accepted": 0,
    "active": 0,
    "direct": 0,
    "rejected": 0,
    "unsupported": 0,
    "failed": 0,
    "cancelled": 0,
    "bytes_up": 0,
    "bytes_down": 0,
}


def stats_with(**updated: int) -> dict[str, int]:
    result = dict(ZERO_STATS)
    result.update(updated)
    return result


DIRECT_YAML = """\
mode: rule
mixed-port: 0
bind-address: 127.0.0.1
log-level: silent
rules:
  - DOMAIN-SUFFIX,blocked.invalid,REJECT
  - IP-CIDR,127.0.0.0/8,DIRECT,no-resolve
  - MATCH,REJECT
"""

REJECT_YAML = """\
mode: rule
mixed-port: 0
bind-address: 127.0.0.1
log-level: silent
rules:
  - IP-CIDR,127.0.0.1/32,REJECT,no-resolve
  - IP-CIDR,127.0.0.0/8,DIRECT,no-resolve
  - MATCH,REJECT
"""


@dataclass
class CommandResult:
    op: str
    replies: dict[str, Any]
    ready: list[str]


class HostDriver:
    """Drive any real-flow host over its stdin/stdout protocol."""

    def __init__(self, host_path: Path, timeout: float = 15.0) -> None:
        self.timeout = timeout
        self._lines: "queue.Queue[Any]" = queue.Queue()
        self._stderr_lines: list[str] = []
        self.proc = subprocess.Popen(
            [str(host_path)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            bufsize=1,
        )
        self._stdout_thread = threading.Thread(target=self._pump_stdout, name="host-stdout", daemon=True)
        self._stderr_thread = threading.Thread(target=self._pump_stderr, name="host-stderr", daemon=True)
        self._stdout_thread.start()
        self._stderr_thread.start()
        self.seq = 0
        self.ownership: Optional[dict[str, int]] = None
        self._finished = False
        greeting = self._readline()
        parts = greeting.split(" ")
        if parts != ["HELLO", "yone-c-real-flow", "1", "abi=1"]:
            raise HarnessError(f"unexpected host greeting: {_show(greeting)}")

    def _pump_stdout(self) -> None:
        try:
            assert self.proc.stdout is not None
            for line in self.proc.stdout:
                self._lines.put(line.rstrip("\r\n"))
        except Exception as exc:  # pragma: no cover - defensive plumbing
            self._lines.put(("READER_ERROR", type(exc).__name__))
        finally:
            self._lines.put(None)

    def _pump_stderr(self) -> None:
        try:
            assert self.proc.stderr is not None
            for line in self.proc.stderr:
                if len(self._stderr_lines) < 100:
                    self._stderr_lines.append(line.rstrip("\r\n")[:240])
        except Exception:
            pass

    def _stderr_summary(self) -> str:
        return " | ".join(self._stderr_lines[:3]) if self._stderr_lines else "empty"

    def _readline(self, timeout: Optional[float] = None) -> str:
        try:
            item = self._lines.get(timeout=self.timeout if timeout is None else timeout)
        except queue.Empty as exc:
            raise HarnessError("timed out waiting for host protocol output") from exc
        if item is None:
            raise HarnessError(
                f"host closed stdout unexpectedly (exit={self.proc.poll()}, stderr={self._stderr_summary()})"
            )
        if isinstance(item, tuple):
            raise HarnessError(f"host stdout reader failed: {item[1]}")
        return item

    def command(self, text: str, expect_op: str, timeout: Optional[float] = None) -> CommandResult:
        self.seq += 1
        seq = self.seq
        assert self.proc.stdin is not None
        try:
            self.proc.stdin.write(text + "\n")
            self.proc.stdin.flush()
        except (BrokenPipeError, OSError) as exc:
            raise HarnessError(f"cannot write to host stdin: {type(exc).__name__}") from exc
        replies: dict[str, Any] = {}
        ready: list[str] = []
        while True:
            line = self._readline(timeout)
            parts = line.split(" ", 3)
            tag = parts[0]
            if tag == "READY":
                if len(parts) != 3 or not parts[1].isdigit() or int(parts[1]) != seq:
                    raise HarnessError(f"malformed READY line prefix/sequence for command {seq}")
                ready.append(parts[2])
            elif tag == "REPLY":
                if len(parts) != 4 or not parts[1].isdigit() or int(parts[1]) != seq or not parts[2]:
                    raise HarnessError(f"malformed REPLY line envelope for command {seq}")
                try:
                    reply = json.loads(parts[3])
                except json.JSONDecodeError as exc:
                    raise HarnessError(f"host REPLY is not valid JSON for command {seq}") from exc
                if parts[2] in replies:
                    raise HarnessError(f"duplicate REPLY slot {_show(parts[2])} for command {seq}")
                replies[parts[2]] = reply
            elif tag == "OWNERSHIP":
                values: dict[str, int] = {}
                for token in line.split(" ")[1:]:
                    if "=" not in token:
                        raise HarnessError("malformed OWNERSHIP token")
                    key, _, raw = token.partition("=")
                    if not raw.isdigit():
                        raise HarnessError("malformed OWNERSHIP count")
                    values[key] = int(raw)
                if set(values) != {"returned", "freed", "unique", "live"}:
                    raise HarnessError("unexpected OWNERSHIP fields")
                self.ownership = values
            elif tag == "ERROR":
                raise HarnessError(f"host reported protocol ERROR for command {seq}")
            elif tag == "DONE":
                if len(parts) != 3 or not parts[1].isdigit() or int(parts[1]) != seq:
                    raise HarnessError(f"malformed DONE line prefix/sequence for command {seq}")
                if parts[2] != expect_op:
                    raise HarnessError(f"unexpected DONE operation for command {seq}")
                return CommandResult(op=parts[2], replies=replies, ready=ready)
            else:
                raise HarnessError(f"unexpected host output tag for command {seq}")

    def finish(self) -> dict[str, int]:
        self.command("QUIT", expect_op="QUIT")
        if self._readline() != "BYE":
            raise HarnessError("host did not send BYE after QUIT")
        self._finished = True
        if self.proc.stdin is not None:
            self.proc.stdin.close()
        try:
            return_code = self.proc.wait(timeout=self.timeout)
        except subprocess.TimeoutExpired as exc:
            self.proc.kill()
            self.proc.wait(timeout=5)
            raise HarnessError("host did not exit after QUIT") from exc
        self._stdout_thread.join(timeout=2)
        self._stderr_thread.join(timeout=2)
        if return_code != 0:
            raise HarnessError(f"host exit code {return_code}; stderr={self._stderr_summary()}")
        if self.ownership is None:
            raise HarnessError("host did not emit OWNERSHIP audit")
        return dict(self.ownership)

    def close(self) -> None:
        if self.proc.poll() is None:
            try:
                self.proc.terminate()
                self.proc.wait(timeout=2)
            except Exception:
                try:
                    self.proc.kill()
                    self.proc.wait(timeout=2)
                except Exception:
                    pass
        for stream in (self.proc.stdin, self.proc.stdout, self.proc.stderr):
            if stream is not None:
                try:
                    stream.close()
                except Exception:
                    pass

    def __enter__(self) -> "HostDriver":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()


class ConnectionRecord:
    def __init__(self, server: "SyntheticServer", index: int, peer: Any) -> None:
        self._server = server
        self.index = index
        self.peer = peer
        self.received = bytearray()
        self.request_head = b""
        self.extra_after_head = b""

    def note(self, data: bytes) -> None:
        with self._server._lock:
            self.received.extend(data)
            self._server.bytes_received += len(data)


Handler = Callable[[socket.socket, ConnectionRecord, "SyntheticServer"], None]


class SyntheticServer:
    """Controllable loopback origin with exact accept and byte accounting."""

    def __init__(self, handler: Handler, name: str, io_timeout: float = 5.0) -> None:
        self.handler = handler
        self.name = name
        self.io_timeout = io_timeout
        self._lock = threading.Lock()
        self.accepted = 0
        self.bytes_received = 0
        self.records: list[ConnectionRecord] = []
        self.errors: list[str] = []
        self._threads: list[threading.Thread] = []
        self._stop = threading.Event()
        self._listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._listener.bind(("127.0.0.1", 0))
        self._listener.listen(16)
        self.host, self.port = self._listener.getsockname()
        self.address = (self.host, self.port)
        self._accept_thread: Optional[threading.Thread] = None

    def start(self) -> "SyntheticServer":
        self._accept_thread = threading.Thread(target=self._accept_loop, name=self.name + "-accept", daemon=True)
        self._accept_thread.start()
        return self

    def _accept_loop(self) -> None:
        self._listener.settimeout(0.25)
        while not self._stop.is_set():
            try:
                connection, peer = self._listener.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            connection.settimeout(self.io_timeout)
            with self._lock:
                self.accepted += 1
                record = ConnectionRecord(self, self.accepted, peer)
                self.records.append(record)
            worker = threading.Thread(
                target=self._run_handler,
                args=(connection, record),
                name=f"{self.name}-conn-{record.index}",
                daemon=True,
            )
            with self._lock:
                self._threads.append(worker)
            worker.start()

    def _run_handler(self, connection: socket.socket, record: ConnectionRecord) -> None:
        try:
            self.handler(connection, record, self)
        except Exception as exc:
            with self._lock:
                self.errors.append(type(exc).__name__)
        finally:
            try:
                connection.close()
            except OSError:
                pass

    def snapshot(self) -> tuple[int, int, int]:
        with self._lock:
            return self.accepted, self.bytes_received, len(self.records)

    def close(self) -> None:
        self._stop.set()
        try:
            self._listener.close()
        except OSError:
            pass
        if self._accept_thread is not None:
            self._accept_thread.join(timeout=1.5)
        with self._lock:
            workers = list(self._threads)
        for worker in workers:
            worker.join(timeout=self.io_timeout + 1.0)

    def __enter__(self) -> "SyntheticServer":
        return self.start()

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()


def read_request_head(connection: socket.socket, record: ConnectionRecord, limit: int = 65536) -> tuple[bytes, bytes]:
    buffer = bytearray()
    while b"\r\n\r\n" not in buffer:
        chunk = connection.recv(4096)
        if not chunk:
            raise RuntimeError("peer closed before completing request head")
        record.note(chunk)
        buffer.extend(chunk)
        if len(buffer) > limit:
            raise RuntimeError("request head exceeded synthetic origin limit")
    end = buffer.index(b"\r\n\r\n") + 4
    record.request_head = bytes(buffer[:end])
    record.extra_after_head = bytes(buffer[end:])
    return record.request_head, record.extra_after_head


class SplitResponseResponder:
    """Read the head, then release a scripted response in gated chunks."""

    def __init__(
        self,
        chunks: list[bytes],
        gates: list[threading.Event],
        head_observed: threading.Event,
        gate_timeout: float = 5.0,
    ) -> None:
        if len(chunks) < 1 or len(gates) != len(chunks) - 1:
            raise ValueError("split responder requires one gate before each non-first chunk")
        self.chunks = chunks
        self.gates = gates
        self.head_observed = head_observed
        self.gate_timeout = gate_timeout
        self.sent_all = threading.Event()

    def __call__(self, connection: socket.socket, record: ConnectionRecord, server: SyntheticServer) -> None:
        read_request_head(connection, record)
        self.head_observed.set()
        connection.sendall(self.chunks[0])
        for index in range(1, len(self.chunks)):
            if not self.gates[index - 1].wait(self.gate_timeout):
                raise RuntimeError(f"split-response gate {index - 1} timed out")
            connection.sendall(self.chunks[index])
        self.sent_all.set()
        try:
            connection.shutdown(socket.SHUT_WR)
        except OSError:
            pass


def forbid_origin(connection: socket.socket, record: ConnectionRecord, server: SyntheticServer) -> None:
    del connection, record, server
    raise RuntimeError("forbidden route reached synthetic origin")


class RawClient(threading.Thread):
    """Raw TCP client that records partial prefixes at exact byte boundaries."""

    def __init__(self, address: tuple[str, int], payload: bytes, boundaries: list[int], timeout: float = 5.0) -> None:
        super().__init__(name="synthetic-tcp-client", daemon=True)
        self.address = address
        self.payload = payload
        self.boundaries = list(boundaries)
        self.timeout = timeout
        self._lock = threading.Lock()
        self.received = bytearray()
        self.partial_events = [threading.Event() for _ in self.boundaries]
        self.done = threading.Event()
        self.error: Optional[str] = None

    def run(self) -> None:
        next_boundary = 0
        try:
            with socket.create_connection(self.address, timeout=self.timeout) as connection:
                connection.settimeout(self.timeout)
                connection.sendall(self.payload)
                while True:
                    data = connection.recv(65536)
                    if not data:
                        break
                    with self._lock:
                        self.received.extend(data)
                        total = len(self.received)
                    while next_boundary < len(self.boundaries) and total >= self.boundaries[next_boundary]:
                        self.partial_events[next_boundary].set()
                        next_boundary += 1
        except Exception as exc:
            self.error = f"{type(exc).__name__}: {str(exc)[:120]}"
        finally:
            self.done.set()

    def snapshot(self) -> bytes:
        with self._lock:
            return bytes(self.received)

    def wait_prefix(self, checks: Checks, index: int, expected: bytes, label: str) -> None:
        observed = self.partial_events[index].wait(self.timeout)
        if not observed:
            raise HarnessError(
                f"check failed [{checks.section}]: {label}: prefix event not observed (client error={self.error or 'none'})"
            )
        checks.same_bytes(self.snapshot(), expected, label)

    def finish(self, checks: Checks, timeout: float = 10.0) -> bytes:
        self.join(timeout=timeout)
        if self.is_alive():
            raise HarnessError(f"check failed [{checks.section}]: raw TCP client thread did not finish")
        if self.error is not None:
            raise HarnessError(f"check failed [{checks.section}]: raw TCP client error: {self.error}")
        checks.true(self.done.is_set(), "raw TCP client reached EOF")
        return self.snapshot()


# ---------- protocol envelope checks ----------


def expect_ok(checks: Checks, reply: Any, label: str) -> dict[str, Any]:
    checks.true(isinstance(reply, dict), f"{label}: reply is a JSON object")
    checks.eq(reply.get("ok"), True, f"{label}: ok true")
    checks.true("error" not in reply, f"{label}: success envelope has no error member")
    data = reply.get("data")
    checks.true(isinstance(data, dict), f"{label}: data is an object")
    return data


def expect_error(checks: Checks, reply: Any, code: str, message: Optional[str], label: str) -> dict[str, Any]:
    checks.true(isinstance(reply, dict), f"{label}: reply is a JSON object")
    checks.eq(reply.get("ok"), False, f"{label}: ok false")
    checks.true("data" not in reply, f"{label}: error envelope has no data member")
    error = reply.get("error")
    checks.true(isinstance(error, dict), f"{label}: error is an object")
    checks.eq(error.get("code"), code, f"{label}: error code")
    if message is not None:
        checks.eq(error.get("message"), message, f"{label}: error message")
    return error


def check_status(
    checks: Checks,
    data: Any,
    state: str,
    address: Optional[str],
    stats: dict[str, int],
    label: str,
) -> None:
    checks.true(isinstance(data, dict), f"{label}: status data is an object")
    checks.eq(data.get("state"), state, f"{label}: state")
    if address is None:
        checks.true(data.get("mixed_address") is None, f"{label}: mixed_address released")
    else:
        checks.eq(data.get("mixed_address"), address, f"{label}: bound mixed_address")
    checks.eq(data.get("stats"), stats, f"{label}: live counters and exact byte totals")


def parse_proxy_address(checks: Checks, address: str) -> tuple[str, int]:
    parts = address.rsplit(":", 1)
    checks.eq(len(parts), 2, "READY/status address has host:port form")
    host, port_text = parts
    checks.eq(host, "127.0.0.1", "proxy is on IPv4 loopback")
    checks.true(port_text.isdigit(), "proxy port is decimal")
    port = int(port_text)
    checks.true(1 <= port <= 65535, "proxy port is in range")
    return host, port


def create_runtime(checks: Checks, driver: HostDriver, config_path: Path) -> int:
    result = driver.command(f"CREATE {config_path}", expect_op="CREATE")
    checks.eq(set(result.replies), {"create"}, "CREATE returned one reply")
    data = expect_ok(checks, result.replies["create"], "runtime.create")
    runtime = data.get("runtime")
    checks.true(isinstance(runtime, int) and not isinstance(runtime, bool) and runtime > 0, "runtime.create numeric id")
    checks.true(isinstance(data.get("summary"), dict), "runtime.create summary object")
    return runtime


def start_runtime(checks: Checks, driver: HostDriver, runtime: int) -> tuple[dict[str, Any], str, list[str]]:
    result = driver.command(f"START {runtime}", expect_op="START")
    checks.eq(set(result.replies), {"start"}, "START returned one reply")
    data = expect_ok(checks, result.replies["start"], "runtime.start")
    address = data.get("mixed_address")
    checks.true(isinstance(address, str) and len(address) > 0, "runtime.start returned an address")
    checks.eq(len(result.ready), 1, "successful START emitted exactly one READY line")
    checks.eq(result.ready[0], address, "READY address equals exported runtime.start data")
    return data, address, result.ready


def explain_runtime(checks: Checks, driver: HostDriver, runtime: int, host: str, port: int) -> dict[str, Any]:
    result = driver.command(f"EXPLAIN {runtime} {host} {port}", expect_op="EXPLAIN")
    checks.eq(set(result.replies), {"explain"}, "EXPLAIN returned one reply")
    checks.eq(len(result.ready), 0, "EXPLAIN emitted no READY")
    return expect_ok(checks, result.replies["explain"], "runtime.explain")


def simple_runtime_command(checks: Checks, driver: HostDriver, runtime: int, command: str, slot: str) -> dict[str, Any]:
    result = driver.command(f"{command} {runtime}", expect_op=command)
    checks.eq(set(result.replies), {slot}, f"{command} returned one reply")
    checks.eq(len(result.ready), 0, f"{command} emitted no READY")
    return expect_ok(checks, result.replies[slot], f"runtime.{slot}")


def wait_for_stats(
    checks: Checks,
    driver: HostDriver,
    runtime: int,
    state: str,
    address: Optional[str],
    expected_stats: dict[str, int],
    label: str,
    timeout: float = 5.0,
) -> tuple[dict[str, Any], int]:
    """Poll the exported status API with a finite deadline after client EOF.

    The relay records counters when its worker observes EOF; seeing the final
    response bytes at the client does not imply that worker has finished. Each
    poll is a real runtime.status reply, not a fixed readiness delay.
    """
    deadline = time.monotonic() + timeout
    polls = 0
    last_data: Any = None
    while True:
        polls += 1
        last_data = simple_runtime_command(checks, driver, runtime, "STATUS", "status")
        stats = last_data.get("stats") if isinstance(last_data, dict) else None
        if (
            isinstance(stats, dict)
            and stats == expected_stats
            and last_data.get("state") == state
            and last_data.get("mixed_address") == address
        ):
            return last_data, polls
        if time.monotonic() >= deadline:
            raise HarnessError(
                f"check failed [{checks.section}]: {label}: stats did not reach terminal values within {timeout}s "
                f"(polls={polls}, last_stats={_show(stats)})"
            )
        time.sleep(0.001)


# ---------- deterministic byte fixtures ----------


def build_client_request(origin_port: int) -> bytes:
    # Bodyless GET: no Transfer-Encoding or nonzero Content-Length. Includes
    # every other hop-by-hop form plus two Connection-nominated fields, and a
    # synthetic loopback-only Proxy-Authorization credential that must vanish.
    lines = [
        f"GET http://127.0.0.1:{origin_port}/v1/ordinary?case=synthetic-response&mode=split HTTP/1.1",
        f"Host: origin.synthetic.invalid:{origin_port}",
        "User-Agent: yone-real-flow-c11/1",
        "X-Yone-Synthetic: direct-get",
        "Keep-Alive: timeout=30, max=100",
        "Proxy-Connection: keep-alive",
        "Proxy-Authorization: Basic c3ludGhldGljOnNlY3JldA==",
        "Proxy-Authenticate: Basic realm=\"synthetic-only\"",
        "TE: trailers",
        "Trailer: X-Synthetic-Trailer",
        "Upgrade: synthetic-protocol",
        "Connection: keep-alive, X-Synthetic-Strip-A, X-Synthetic-Strip-B",
        "X-Synthetic-Strip-A: must-not-be-forwarded",
        "X-Synthetic-Strip-B: must-not-be-forwarded-either",
        "Accept: application/x-yone-synthetic",
    ]
    return ("\r\n".join(lines) + "\r\n\r\n").encode("ascii")


def build_expected_forward_head(origin_port: int) -> bytes:
    lines = [
        "GET /v1/ordinary?case=synthetic-response&mode=split HTTP/1.1",
        f"host: 127.0.0.1:{origin_port}",
        "user-agent: yone-real-flow-c11/1",
        "x-yone-synthetic: direct-get",
        "accept: application/x-yone-synthetic",
        "Connection: close",
    ]
    return ("\r\n".join(lines) + "\r\n\r\n").encode("ascii")


def build_origin_response() -> tuple[bytes, bytes, bytes]:
    # Deterministic binary business body including NUL/CR/LF and nonzero bytes,
    # larger than the runtime's 8192-byte relay buffer so a middle chunk splits.
    body = bytearray(20500)
    for index in range(len(body)):
        body[index] = (index * 37 + (index >> 8) * 11 + 7) & 0xFF
    body.extend(b"\r\n--synthetic-end--\r\n")
    body_bytes = bytes(body)
    head = (
        "HTTP/1.1 200 OK\r\n"
        "Content-Type: application/octet-stream\r\n"
        f"Content-Length: {len(body_bytes)}\r\n"
        "Connection: close\r\n"
        "X-Synthetic-Origin: loopback-only\r\n"
        "\r\n"
    ).encode("ascii")
    return head + body_bytes, head, body_bytes


REJECT_BODY = b"Yone: blocked by REJECT rule\n"
REJECT_RESPONSE = (
    b"HTTP/1.1 403 Forbidden\r\n"
    b"Content-Type: text/plain; charset=utf-8\r\n"
    + f"Content-Length: {len(REJECT_BODY)}\r\n".encode("ascii")
    + b"Connection: close\r\n\r\n"
    + REJECT_BODY
)


def build_reject_client_request(origin_port: int) -> bytes:
    lines = [
        f"GET http://127.0.0.1:{origin_port}/v1/must-not-dial?case=reject HTTP/1.1",
        f"Host: 127.0.0.1:{origin_port}",
        "User-Agent: yone-real-flow-c11/1",
        "Proxy-Authorization: Basic c3ludGhldGljOnNlY3JldA==",
        "Accept: */*",
    ]
    return ("\r\n".join(lines) + "\r\n\r\n").encode("ascii")


def assert_proxy_refused(checks: Checks, address: str, label: str) -> None:
    host, port = parse_proxy_address(checks, address)
    probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    probe.settimeout(1.0)
    try:
        code = probe.connect_ex((host, port))
    finally:
        probe.close()
    checks.eq(code, errno.ECONNREFUSED, f"{label}: destroyed runtime listener refuses loopback connect")


def assert_handle_gone(
    checks: Checks,
    driver: HostDriver,
    runtime: int,
    origin_port: int,
    proxy_address: Optional[str],
    label: str,
) -> None:
    message = f"no runtime with id {runtime}"
    cases = [
        ("STATUS", "status"),
        ("EXPLAIN", "explain"),
        ("START", "start"),
        ("STOP", "stop"),
        ("DESTROY", "destroy"),
    ]
    for command, slot in cases:
        if command == "EXPLAIN":
            line = f"EXPLAIN {runtime} 127.0.0.1 {origin_port}"
        else:
            line = f"{command} {runtime}"
        result = driver.command(line, expect_op=command)
        checks.eq(set(result.replies), {slot}, f"{label}: old handle {command} returned one error reply")
        checks.eq(len(result.ready), 0, f"{label}: old handle {command} emitted no READY")
        expect_error(checks, result.replies[slot], "RUNTIME_NOT_FOUND", message, f"{label}: old handle {command}")
    if proxy_address is not None:
        assert_proxy_refused(checks, proxy_address, label)


# ---------- direct ordinary GET flow ----------


def run_direct_flow(checks: Checks, driver: HostDriver, config_path: Path, report: dict[str, Any]) -> None:
    checks.start("direct:control")
    runtime = create_runtime(checks, driver, config_path)
    start_data, proxy_address, _ = start_runtime(checks, driver, runtime)
    check_status(checks, start_data, "running", proxy_address, stats_with(), "start before traffic")
    control = simple_runtime_command(checks, driver, runtime, "STATUS", "status")
    check_status(checks, control, "running", proxy_address, stats_with(), "status before traffic")
    proxy_host, proxy_port = parse_proxy_address(checks, proxy_address)

    # Publishing and probing the READY address reports whether it is actually
    # closed after destroy. The origin port is only needed for the request URL.
    checks.start("direct:origin-bytes")
    full_response, response_head, body = build_origin_response()
    split_zero = len(response_head) + 31
    split_one = split_zero + 8193
    chunks = [full_response[:split_zero], full_response[split_zero:split_one], full_response[split_one:]]
    checks.true(len(chunks[0]) > len(response_head), "fixture first chunk includes partial business body")
    checks.true(len(chunks[1]) == 8193 and len(chunks[1]) > 8192, "fixture middle chunk crosses relay buffer")
    checks.true(len(chunks[2]) > 0, "fixture final chunk carries remaining business body")
    gates = [threading.Event(), threading.Event()]
    head_observed = threading.Event()
    responder = SplitResponseResponder(chunks, gates, head_observed)
    expected_origin_head = b""
    expected_client_request = b""
    expected_full = full_response
    with SyntheticServer(responder, "ordinary-origin") as origin:
        origin_port = origin.port
        expected_origin_head = build_expected_forward_head(origin_port)
        expected_client_request = build_client_request(origin_port)
        checks.eq(expected_client_request.endswith(b"\r\n\r\n"), True, "client sends one ordinary GET head, no body")
        checks.eq(b"Transfer-Encoding" in expected_client_request, False, "bodyless fixture omits Transfer-Encoding trigger")
        checks.eq(b"Content-Length" in expected_client_request, False, "bodyless fixture omits Content-Length")
        decision = explain_runtime(checks, driver, runtime, "127.0.0.1", origin_port)
        checks.eq(
            decision,
            {
                "action": "DIRECT",
                "target": "DIRECT",
                "rule": "IP-CIDR,127.0.0.0/8,DIRECT",
                "rule_index": 2,
                "host": "127.0.0.1",
                "port": origin_port,
            },
            "explain returns named DIRECT rule decision",
        )
        client = RawClient((proxy_host, proxy_port), expected_client_request, [len(chunks[0]), len(chunks[0]) + len(chunks[1])])
        try:
            client.start()
            checks.true(head_observed.wait(5.0), "origin observed complete forwarded request head within timeout")
            checks.start("direct:request-rewrite")
            checks.eq(origin.accepted, 1, "ordinary GET caused exactly one upstream dial/accept")
            record = origin.records[0]
            checks.same_bytes(record.request_head, expected_origin_head, "origin received exact rewritten request head")
            checks.same_bytes(record.extra_after_head, b"", "origin received no bytes beyond request head")
            checks.eq(record.request_head.count(b"\r\n"), 7, "rewritten head has request line, five emitted headers, and terminator")
            checks.true(b"origin.synthetic.invalid" not in record.request_head, "origin Host authority was rewritten")
            checks.true(b"Proxy-Authorization" not in record.request_head and b"Proxy-Authenticate" not in record.request_head, "proxy auth fields removed")
            checks.true(b"Keep-Alive" not in record.request_head and b"Proxy-Connection" not in record.request_head, "connection management fields removed")
            checks.true(b"TE:" not in record.request_head and b"Trailer:" not in record.request_head and b"Upgrade:" not in record.request_head, "TE Trailer Upgrade removed")
            checks.true(b"X-Synthetic-Strip" not in record.request_head, "Connection-nominated fields removed")
            checks.same_bytes(expected_client_request[: expected_client_request.find(b"\r\n")], b"GET http://127.0.0.1:" + str(origin_port).encode("ascii") + b"/v1/ordinary?case=synthetic-response&mode=split HTTP/1.1", "client used absolute-form ordinary loopback GET")

            checks.start("direct:split-response")
            client.wait_prefix(checks, 0, chunks[0], "client saw exact first gated response prefix (head plus 31 body bytes)")
            gates[0].set()
            client.wait_prefix(checks, 1, chunks[0] + chunks[1], "client saw exact second gated response prefix after first split")
            gates[1].set()
            received = client.finish(checks, timeout=10.0)
            checks.same_bytes(received, full_response, "client received complete response bytes including headers and binary body")
            checks.eq(len(received), len(response_head) + len(body), "received response length is head plus complete business body")
            checks.true(len(body) > 20000, "business response spans multiple relay reads")
            checks.true(gates[0].is_set() and gates[1].is_set(), "both response-release gates were used")
        finally:
            for gate in gates:
                gate.set()
    checks.start("direct:origin-final")
    checks.eq(origin.errors, [], "ordinary origin handler completed without error")
    checks.eq(origin.accepted, 1, "origin accepted exactly one connection for ordinary flow")
    checks.eq(origin.bytes_received, len(expected_origin_head), "origin byte counter equals exact forwarded head length")
    checks.eq(len(origin.records), 1, "origin has exactly one connection record")
    checks.same_bytes(bytes(origin.records[0].received), expected_origin_head, "origin cumulative received bytes equal exact rewritten request head")

    checks.start("direct:terminal-status")
    expected_stats = stats_with(accepted=1, direct=1, bytes_up=len(expected_origin_head), bytes_down=len(full_response))
    converged, polls = wait_for_stats(
        checks, driver, runtime, "running", proxy_address, expected_stats, "direct worker stats reach terminal state"
    )
    check_status(checks, converged, "running", proxy_address, expected_stats, "direct flow converged while running")
    explicit = simple_runtime_command(checks, driver, runtime, "STATUS", "status")
    check_status(checks, explicit, "running", proxy_address, expected_stats, "separate status confirms direct bytes")
    stopped = simple_runtime_command(checks, driver, runtime, "STOP", "stop")
    check_status(checks, stopped, "stopped", None, expected_stats, "stop returns terminal stopped status")
    after_stop = simple_runtime_command(checks, driver, runtime, "STATUS", "status")
    check_status(checks, after_stop, "stopped", None, expected_stats, "status remains terminal stopped after stop")
    destroyed = simple_runtime_command(checks, driver, runtime, "DESTROY", "destroy")
    checks.eq(set(destroyed), {"runtime", "destroyed", "final_status"}, "destroy result has expected fields")
    checks.eq(destroyed.get("runtime"), runtime, "destroy reports same runtime id")
    checks.eq(destroyed.get("destroyed"), True, "destroy reports destroyed true")
    check_status(checks, destroyed.get("final_status"), "stopped", None, expected_stats, "destroy final_status is terminal")

    checks.start("direct:old-handle")
    assert_handle_gone(checks, driver, runtime, origin_port, proxy_address, "direct after destroy")
    report["direct"] = {
        "up_bytes": len(expected_origin_head),
        "down_bytes": len(full_response),
        "body_bytes": len(body),
        "split_prefix_lengths": [len(chunks[0]), len(chunks[0]) + len(chunks[1])],
        "chunk_lengths": [len(chunk) for chunk in chunks],
        "status_polls": polls,
    }


# ---------- rejected route: fresh origin stays untouched ----------


def run_reject_flow(checks: Checks, driver: HostDriver, config_path: Path, report: dict[str, Any]) -> None:
    checks.start("reject:control")
    with SyntheticServer(forbid_origin, "forbidden-origin") as origin:
        origin_port = origin.port
        runtime = create_runtime(checks, driver, config_path)
        start_data, proxy_address, _ = start_runtime(checks, driver, runtime)
        check_status(checks, start_data, "running", proxy_address, stats_with(), "reject runtime start before traffic")
        checks.eq(origin.snapshot(), (0, 0, 0), "start and READY do not dial the upstream origin")
        proxy_host, proxy_port = parse_proxy_address(checks, proxy_address)
        decision = explain_runtime(checks, driver, runtime, "127.0.0.1", origin_port)
        checks.eq(
            decision,
            {
                "action": "REJECT",
                "target": "REJECT",
                "rule": "IP-CIDR,127.0.0.1/32,REJECT",
                "rule_index": 1,
                "host": "127.0.0.1",
                "port": origin_port,
            },
            "explain returns named REJECT rule decision",
        )
        checks.eq(origin.snapshot(), (0, 0, 0), "explain decision has no upstream effect")

        checks.start("reject:local-response")
        client = RawClient((proxy_host, proxy_port), build_reject_client_request(origin_port), [])
        client.start()
        received = client.finish(checks, timeout=10.0)
        checks.same_bytes(received, REJECT_RESPONSE, "rejected GET returned exact local 403 response without origin")
        checks.eq(received, REJECT_RESPONSE, "client bytes equal authored local rejection fixture")
        checks.true(len(received) > 0, "rejection returned real response bytes")

        checks.start("reject:zero-origin-traffic")
        checks.eq(origin.snapshot(), (0, 0, 0), "REJECT performed zero upstream accepts, bytes, or connection records")
        checks.eq(origin.accepted, 0, "origin accept counter is zero")
        checks.eq(origin.bytes_received, 0, "origin byte counter is zero")
        checks.eq(origin.records, [], "origin has no connection record")
        checks.eq(origin.errors, [], "forbidden-origin guard was never invoked")

        checks.start("reject:terminal-status")
        expected_stats = stats_with(accepted=1, rejected=1)
        converged, polls = wait_for_stats(
            checks, driver, runtime, "running", proxy_address, expected_stats, "reject stats reach terminal state"
        )
        check_status(checks, converged, "running", proxy_address, expected_stats, "rejected stats have zero business bytes")
        stopped = simple_runtime_command(checks, driver, runtime, "STOP", "stop")
        check_status(checks, stopped, "stopped", None, expected_stats, "reject runtime stop returns terminal status")
        after_stop = simple_runtime_command(checks, driver, runtime, "STATUS", "status")
        check_status(checks, after_stop, "stopped", None, expected_stats, "reject runtime stays stopped")
        checks.eq(origin.snapshot(), (0, 0, 0), "stop never dials the origin")
        destroyed = simple_runtime_command(checks, driver, runtime, "DESTROY", "destroy")
        checks.eq(destroyed.get("runtime"), runtime, "reject destroy reports same runtime")
        checks.eq(destroyed.get("destroyed"), True, "reject destroy reports true")
        check_status(checks, destroyed.get("final_status"), "stopped", None, expected_stats, "reject destroy final_status")
        checks.eq(origin.snapshot(), (0, 0, 0), "destroy never dials the origin")

        checks.start("reject:old-handle")
        assert_handle_gone(checks, driver, runtime, origin_port, proxy_address, "reject after destroy")
        checks.eq(origin.snapshot(), (0, 0, 0), "old-handle invalid calls never dial the origin")
    checks.eq(origin.errors, [], "forbidden-origin handler logged no calls through context close")
    report["reject"] = {
        "response_bytes": len(REJECT_RESPONSE),
        "origin_accepted": origin.accepted,
        "origin_received_bytes": origin.bytes_received,
        "status_polls": polls,
    }


# ---------- concurrent same-handle interleavings ----------


def race_command(
    checks: Checks,
    driver: HostDriver,
    runtime: int,
    op_a: str,
    op_b: str,
    target: Optional[tuple[str, int]] = None,
) -> tuple[Any, Any]:
    line = f"RACE {runtime} {op_a} {op_b}"
    if target is not None:
        line += f" {target[0]} {target[1]}"
    result = driver.command(line, expect_op="RACE")
    slots = {f"a.{op_a}", f"b.{op_b}"}
    checks.eq(set(result.replies), slots, f"RACE {op_a}/{op_b} returned both worker replies")
    checks.eq(len(result.ready), 0, f"RACE {op_a}/{op_b} emitted no READY")
    return result.replies[f"a.{op_a}"], result.replies[f"b.{op_b}"]


def race_stop_destroy(
    checks: Checks, driver: HostDriver, config_path: Path, origin_port: int, rounds: int, report: dict[str, Any]
) -> None:
    checks.start("race:stop-destroy")
    counts = {"both_ok": 0, "stop_not_found": 0}
    for _ in range(rounds):
        runtime = create_runtime(checks, driver, config_path)
        _, proxy_address, _ = start_runtime(checks, driver, runtime)
        stop_reply, destroy_reply = race_command(checks, driver, runtime, "stop", "destroy")
        destroyed = expect_ok(checks, destroy_reply, "stop/destroy race destroy side")
        checks.eq(destroyed.get("runtime"), runtime, "stop/destroy race destroy id")
        checks.eq(destroyed.get("destroyed"), True, "stop/destroy race destroyed true")
        check_status(checks, destroyed.get("final_status"), "stopped", None, stats_with(), "stop/destroy final_status")
        if isinstance(stop_reply, dict) and stop_reply.get("ok") is True:
            stopped = expect_ok(checks, stop_reply, "stop/destroy race admitted stop")
            check_status(checks, stopped, "stopped", None, stats_with(), "admitted stop returns terminal status")
            counts["both_ok"] += 1
        else:
            expect_error(checks, stop_reply, "RUNTIME_NOT_FOUND", f"no runtime with id {runtime}", "stop/destroy race retired stop")
            counts["stop_not_found"] += 1
        assert_handle_gone(checks, driver, runtime, origin_port, proxy_address, "after stop/destroy race")
    checks.eq(sum(counts.values()), rounds, "every stop/destroy round had a valid linearization")
    report["stop_destroy"] = {"rounds": rounds, **counts}


def race_status_destroy(
    checks: Checks, driver: HostDriver, config_path: Path, origin_port: int, rounds: int, report: dict[str, Any]
) -> None:
    checks.start("race:status-destroy")
    counts = {"admitted_running": 0, "admitted_stopped": 0, "not_found": 0}
    for _ in range(rounds):
        runtime = create_runtime(checks, driver, config_path)
        _, proxy_address, _ = start_runtime(checks, driver, runtime)
        status_reply, destroy_reply = race_command(checks, driver, runtime, "status", "destroy")
        destroyed = expect_ok(checks, destroy_reply, "status/destroy race destroy side")
        checks.eq(destroyed.get("runtime"), runtime, "status/destroy race destroy id")
        checks.eq(destroyed.get("destroyed"), True, "status/destroy race destroyed true")
        check_status(checks, destroyed.get("final_status"), "stopped", None, stats_with(), "status/destroy final_status")
        if isinstance(status_reply, dict) and status_reply.get("ok") is True:
            observed = expect_ok(checks, status_reply, "status/destroy race admitted status")
            checks.eq(observed.get("stats"), stats_with(), "admitted status has exact zero stats")
            observed_state = observed.get("state")
            if observed_state == "running":
                checks.eq(observed.get("mixed_address"), proxy_address, "admitted running status keeps bound address")
                counts["admitted_running"] += 1
            elif observed_state == "stopped":
                checks.true(observed.get("mixed_address") is None, "admitted stopped status has no mixed_address")
                counts["admitted_stopped"] += 1
            else:
                checks.true(False, "admitted status state is running or stopped")
        else:
            expect_error(checks, status_reply, "RUNTIME_NOT_FOUND", f"no runtime with id {runtime}", "status/destroy race retired status")
            counts["not_found"] += 1
        assert_handle_gone(checks, driver, runtime, origin_port, proxy_address, "after status/destroy race")
    admitted = counts["admitted_running"] + counts["admitted_stopped"]
    checks.eq(admitted + counts["not_found"], rounds, "every status/destroy round had a valid linearization")
    checks.true(admitted > 0, "status/destroy campaign actually observed admitted in-flight status with destroy")
    report["status_destroy"] = {"rounds": rounds, **counts}


def race_explain_destroy(
    checks: Checks, driver: HostDriver, config_path: Path, origin_port: int, rounds: int, report: dict[str, Any]
) -> None:
    checks.start("race:explain-destroy")
    counts = {"admitted_direct": 0, "not_found": 0}
    expected_decision = {
        "action": "DIRECT",
        "target": "DIRECT",
        "rule": "IP-CIDR,127.0.0.0/8,DIRECT",
        "rule_index": 2,
        "host": "127.0.0.1",
        "port": origin_port,
    }
    for _ in range(rounds):
        runtime = create_runtime(checks, driver, config_path)
        _, proxy_address, _ = start_runtime(checks, driver, runtime)
        explain_reply, destroy_reply = race_command(
            checks, driver, runtime, "explain", "destroy", target=("127.0.0.1", origin_port)
        )
        destroyed = expect_ok(checks, destroy_reply, "explain/destroy race destroy side")
        checks.eq(destroyed.get("runtime"), runtime, "explain/destroy race destroy id")
        checks.eq(destroyed.get("destroyed"), True, "explain/destroy race destroyed true")
        check_status(checks, destroyed.get("final_status"), "stopped", None, stats_with(), "explain/destroy final_status")
        if isinstance(explain_reply, dict) and explain_reply.get("ok") is True:
            decision = expect_ok(checks, explain_reply, "explain/destroy race admitted explain")
            checks.eq(decision, expected_decision, "admitted explain returns complete direct decision")
            counts["admitted_direct"] += 1
        else:
            expect_error(checks, explain_reply, "RUNTIME_NOT_FOUND", f"no runtime with id {runtime}", "explain/destroy race retired explain")
            counts["not_found"] += 1
        assert_handle_gone(checks, driver, runtime, origin_port, proxy_address, "after explain/destroy race")
    admitted = counts["admitted_direct"]
    checks.eq(admitted + counts["not_found"], rounds, "every explain/destroy round had a valid linearization")
    checks.true(admitted > 0, "explain/destroy campaign actually observed admitted in-flight explain with destroy")
    report["explain_destroy"] = {"rounds": rounds, **counts}


def run_race_campaigns(
    checks: Checks, driver: HostDriver, config_path: Path, rounds: int, report: dict[str, Any]
) -> None:
    checks.start("race:setup-origin")
    with SyntheticServer(forbid_origin, "race-origin") as origin:
        origin_port = origin.port
        race_stop_destroy(checks, driver, config_path, origin_port, rounds, report)
        race_status_destroy(checks, driver, config_path, origin_port, rounds, report)
        race_explain_destroy(checks, driver, config_path, origin_port, rounds, report)
        checks.start("race:zero-origin-traffic")
        checks.eq(origin.snapshot(), (0, 0, 0), "all control-plane races caused zero upstream accepts/bytes/records")
        checks.eq(origin.errors, [], "race origin guard never invoked")
    checks.eq(origin.accepted, 0, "race campaigns never dialed synthetic origin")
    checks.eq(origin.errors, [], "race origin clean through close")


def run_suite(host_path: Path, rounds: int) -> tuple[int, dict[str, Any]]:
    checks = Checks()
    report: dict[str, Any] = {}
    checks.start("setup")
    with tempfile.TemporaryDirectory(prefix="yone-ffi-real-flow-") as temp_dir:
        directory = Path(temp_dir)
        direct_path = directory / "direct.yaml"
        reject_path = directory / "reject.yaml"
        direct_path.write_text(DIRECT_YAML, encoding="utf-8")
        reject_path.write_text(REJECT_YAML, encoding="utf-8")
        checks.true(direct_path.is_file() and reject_path.is_file(), "synthetic YAML configs written in ephemeral temp dir")
        with HostDriver(host_path) as driver:
            run_direct_flow(checks, driver, direct_path, report)
            run_reject_flow(checks, driver, reject_path, report)
            run_race_campaigns(checks, driver, direct_path, rounds, report)
            checks.start("ownership")
            ownership = driver.finish()
            report["ownership"] = ownership
            checks.eq(set(ownership), {"returned", "freed", "unique", "live"}, "wrapper emitted all ownership counters")
            checks.true(ownership["returned"] > 0, "wrapper observed non-NULL replies")
            checks.eq(ownership["freed"], ownership["returned"], "wrapper freed exactly as many replies as returned")
            checks.eq(ownership["unique"], ownership["returned"], "wrapper observed every returned pointer unique")
            checks.eq(ownership["live"], 0, "wrapper retained no live reply after audit")
    report["checks"] = checks.total
    report["by_section"] = dict(checks.by_section)
    return checks.total, report


def print_report(report: dict[str, Any]) -> None:
    direct = report["direct"]
    reject = report["reject"]
    stop_race = report["stop_destroy"]
    status_race = report["status_destroy"]
    explain_race = report["explain_destroy"]
    ownership = report["ownership"]
    print("Yone C11 real-flow suite: PASS")
    print("Host: yone-c-real-flow/1 ABI 1 through public yone.h and static libyone_ffi.a")
    print(f"Checks: {report['checks']} total")
    print(
        f"Direct: rewritten_head={direct['up_bytes']}B complete_response={direct['down_bytes']}B "
        f"business_body={direct['body_bytes']}B chunks={direct['chunk_lengths']} "
        f"partial_prefixes={direct['split_prefix_lengths']} status_polls={direct['status_polls']}"
    )
    print(
        f"Reject: local_response={reject['response_bytes']}B origin_accepted={reject['origin_accepted']} "
        f"origin_bytes={reject['origin_received_bytes']} status_polls={reject['status_polls']}"
    )
    print(
        f"Race stop/destroy: rounds={stop_race['rounds']} stop_ok_then_destroy={stop_race['both_ok']} "
        f"stop_not_found={stop_race['stop_not_found']} all_destroy_ok"
    )
    print(
        f"Race status/destroy: rounds={status_race['rounds']} admitted_running={status_race['admitted_running']} "
        f"admitted_stopped={status_race['admitted_stopped']} status_not_found={status_race['not_found']} all_destroy_ok"
    )
    print(
        f"Race explain/destroy: rounds={explain_race['rounds']} admitted_direct={explain_race['admitted_direct']} "
        f"explain_not_found={explain_race['not_found']} all_destroy_ok"
    )
    print(
        f"Ownership: returned={ownership['returned']} freed={ownership['freed']} "
        f"unique={ownership['unique']} live={ownership['live']} (C asserts + Python checks)"
    )
    print("RESULT: PASS")


def main() -> int:
    parser = argparse.ArgumentParser(description="Real-flow C ABI oracle using loopback synthetic data only")
    parser.add_argument("--host", required=True, type=Path, help="compiled real-flow host executable")
    parser.add_argument("--race-rounds", type=int, default=64, help="rounds per same-handle interleaving campaign")
    args = parser.parse_args()
    if args.race_rounds < 1:
        parser.error("--race-rounds must be at least 1")
    try:
        _, report = run_suite(args.host, args.race_rounds)
    except HarnessError as exc:
        print(f"FAIL: {exc}")
        return 1
    except Exception as exc:
        print(f"FAIL: unexpected {type(exc).__name__}: {str(exc)[:200]}")
        return 1
    print_report(report)
    return 0


if __name__ == "__main__":
    sys.exit(main())
