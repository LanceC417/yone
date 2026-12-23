#!/usr/bin/env python3
"""Drive the real production Engine over loopback TCP with independent Python peers.

No extra proxy implementation is substituted for the engine: an example binary only
starts Engine::new(config), publishes the OS-selected loopback address and stops on
stdin. Python standard-library HTTP/origin and raw echo peers exchange real bytes with
that engine. The bounded report never prints generated secret material.
"""

from __future__ import annotations

import argparse
import base64
import contextlib
import http.client
import http.server
import json
import os
import secrets
import select
import socket
import struct
import subprocess
import sys
import tempfile
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCHEMA = "yone.q0.interop.report.v1"
MAX_PEER_BYTES = 1_048_576
TIMEOUT_SECONDS = 10.0
CASES = (
    "http_forward_get_through_independent_origin",
    "connect_tunnel_half_close_through_independent_echo",
    "socks5_no_auth_connect_through_independent_echo",
    "rejected_connect_is_not_forwarded",
)
CONFIG = "mode: rule\nmixed-port: 0\nbind-address: 127.0.0.1\nallow-lan: false\nlog-level: info\nrules:\n  - DOMAIN-SUFFIX,blocked.invalid,REJECT\n  - MATCH,DIRECT\n"


class RunnerError(RuntimeError):
    """The local harness or production process failed before a usable result."""


class ProtocolFailure(RuntimeError):
    """An independent peer observed a concrete disagreement with the bounded expectation."""
    def __init__(self, case: str, category: str) -> None:
        super().__init__(f"{case}: {category}")
        self.case = case
        self.category = category


def require(condition: bool, case: str, category: str) -> None:
    if not condition:
        raise ProtocolFailure(case, category)


def command_env() -> dict[str, str]:
    env = os.environ.copy()
    cache = ROOT.parent / ".cargo-home"
    if cache.is_dir():
        env.setdefault("CARGO_HOME", str(cache))
    return env


def build_host(env: dict[str, str]) -> Path:
    argv = [env.get("CARGO", "cargo"), "build", "--offline", "--locked", "-q",
            "-p", "yone-runtime", "--example", "interop_host", "--message-format=json"]
    try:
        proc = subprocess.run(argv, cwd=ROOT, env=env, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, text=True, encoding="utf-8",
                              errors="replace", timeout=300, check=False)
    except (OSError, subprocess.TimeoutExpired) as error:
        raise RunnerError(f"cannot execute local cargo build: {type(error).__name__}") from None
    if proc.returncode != 0:
        raise RunnerError("local interop_host build failed: " + proc.stderr[-1200:])
    for line in proc.stdout.splitlines():
        try:
            message = json.loads(line)
        except json.JSONDecodeError:
            continue
        target = message.get("target", {})
        executable = message.get("executable")
        if (message.get("reason") == "compiler-artifact" and target.get("name") == "interop_host"
                and isinstance(executable, str) and executable):
            path = Path(executable)
            if path.is_file():
                return path
    raise RunnerError("cargo build did not report an interop_host executable")


def _readline_with_timeout(stream, timeout: float) -> str:
    ready, _, _ = select.select([stream], [], [], timeout)
    if not ready:
        raise RunnerError("interop host did not publish its listening address before deadline")
    line = stream.readline()
    if not line:
        raise RunnerError("interop host exited before publishing its listening address")
    return line


class RunningHost:
    def __init__(self, helper: Path, config_text: str, env: dict[str, str]) -> None:
        self.helper = helper
        self.config_text = config_text
        self.env = env
        self.tempdir = None
        self.proc = None
        self.host = ""
        self.port = 0
        self._startup_line = ""
        self.stdout_text = ""
        self.stderr_text = ""

    def __enter__(self) -> "RunningHost":
        self.tempdir = tempfile.TemporaryDirectory(prefix="yone-q0-interop-")
        config_path = Path(self.tempdir.name) / "interop.yaml"
        config_path.write_text(self.config_text, encoding="utf-8")
        try:
            self.proc = subprocess.Popen(
                [str(self.helper), str(config_path)], cwd=ROOT, env=self.env,
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                text=True, encoding="utf-8", errors="replace", bufsize=1,
            )
            raw_line = _readline_with_timeout(self.proc.stdout, TIMEOUT_SECONDS)
            line = raw_line.strip()
            if not line.startswith("LISTEN "):
                raise RunnerError("interop host published an unexpected startup line")
            address = line[len("LISTEN "):]
            host, port_text = address.rsplit(":", 1)
            self.port = int(port_text)
            self._startup_line = raw_line
            if host != "127.0.0.1" or not 1 <= self.port <= 65535:
                raise RunnerError("interop host did not publish a loopback IPv4 port")
            self.host = host
            return self
        except BaseException:
            self._stop_process(kill_only=True)
            self._close_tempdir()
            raise

    def _stop_process(self, kill_only: bool = False) -> None:
        proc = self.proc
        if proc is None:
            return
        if proc.poll() is None and not kill_only:
            try:
                out, err = proc.communicate(input="stop\n", timeout=TIMEOUT_SECONDS)
            except subprocess.TimeoutExpired:
                proc.kill()
                out, err = proc.communicate(timeout=TIMEOUT_SECONDS)
        else:
            if proc.poll() is None:
                proc.kill()
            out, err = proc.communicate(timeout=TIMEOUT_SECONDS)
        self.stdout_text = out or ""
        self.stderr_text = err or ""

    def _close_tempdir(self) -> None:
        if self.tempdir is not None:
            self.tempdir.cleanup()
            self.tempdir = None

    def __exit__(self, exc_type, exc, traceback) -> bool:
        try:
            self._stop_process()
            if self.proc is not None and self.proc.returncode != 0 and exc_type is None:
                raise RunnerError(f"interop host exited with status {self.proc.returncode}")
            expected = f"LISTEN {self.host}:{self.port}"
            lines = [self._startup_line.strip()] + self.stdout_text.splitlines()
            if lines != [expected, "STOPPED"] and exc_type is None:
                raise RunnerError("interop host emitted unexpected stdout beyond its address and stop confirmation")
            if self.stderr_text and exc_type is None:
                raise RunnerError("interop host emitted unexpected stderr")
        finally:
            self._close_tempdir()
        return False

    def combined_output(self) -> str:
        return self._startup_line + self.stdout_text + self.stderr_text


class EchoServer:
    """Independent raw TCP peer: consume to FIN, reply with a tagged reversal-safe echo, FIN."""
    def __init__(self) -> None:
        self._listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._listener.bind(("127.0.0.1", 0))
        self._listener.listen(4)
        self._listener.settimeout(0.1)
        self.port = self._listener.getsockname()[1]
        self._stop = threading.Event()
        self._condition = threading.Condition()
        self._received: list[bytes] = []
        self._errors: list[str] = []
        self._thread = threading.Thread(target=self._serve, name="interop-echo-peer", daemon=True)
        self._thread.start()

    def _serve(self) -> None:
        try:
            while not self._stop.is_set():
                try:
                    connection, _ = self._listener.accept()
                except socket.timeout:
                    continue
                except OSError:
                    if self._stop.is_set():
                        break
                    raise
                with connection:
                    connection.settimeout(TIMEOUT_SECONDS)
                    data = bytearray()
                    while True:
                        chunk = connection.recv(65536)
                        if not chunk:
                            break
                        data.extend(chunk)
                        if len(data) > MAX_PEER_BYTES:
                            raise ValueError("peer input exceeded scripted bound")
                    payload = bytes(data)
                    with self._condition:
                        self._received.append(payload)
                        self._condition.notify_all()
                    connection.sendall(b"independent-echo:" + payload)
                    connection.shutdown(socket.SHUT_WR)
        except BaseException as error:
            with self._condition:
                self._errors.append(type(error).__name__)
                self._condition.notify_all()

    def received(self, timeout: float = TIMEOUT_SECONDS) -> bytes:
        with self._condition:
            if not self._condition.wait_for(lambda: bool(self._received) or bool(self._errors), timeout=timeout):
                raise RunnerError("independent echo peer did not observe the tunnel payload")
            if self._errors:
                raise RunnerError("independent echo peer failed: " + self._errors[0])
            return self._received[-1]

    def close(self) -> None:
        self._stop.set()
        self._listener.close()
        self._thread.join(TIMEOUT_SECONDS)
        if self._thread.is_alive():
            raise RunnerError("independent echo peer did not stop")
        with self._condition:
            if self._errors:
                raise RunnerError("independent echo peer failed: " + self._errors[0])

    def __enter__(self) -> "EchoServer":
        return self

    def __exit__(self, exc_type, exc, traceback) -> bool:
        self.close()
        return False


class OriginHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self) -> None:
        record = {"method": self.command, "path": self.path,
                  "headers": [(name, value) for name, value in self.headers.items()]}
        with self.server.records_lock:
            self.server.records.append(record)
        body = ("independent-origin:" + self.path).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Origin-Path", self.path)
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: object) -> None:
        return


class OriginServer:
    def __init__(self) -> None:
        self._server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), OriginHandler)
        self._server.daemon_threads = True
        self._server.records_lock = threading.Lock()
        self._server.records = []
        self.port = self._server.server_address[1]
        self._thread = threading.Thread(target=self._server.serve_forever, kwargs={"poll_interval": 0.05},
                                        name="interop-origin-peer", daemon=True)
        self._thread.start()

    def records(self) -> list[dict]:
        with self._server.records_lock:
            return list(self._server.records)

    def close(self) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(TIMEOUT_SECONDS)
        if self._thread.is_alive():
            raise RunnerError("independent origin peer did not stop")

    def __enter__(self) -> "OriginServer":
        return self

    def __exit__(self, exc_type, exc, traceback) -> bool:
        self.close()
        return False


def recv_exact(sock: socket.socket, count: int) -> bytes:
    data = bytearray()
    while len(data) < count:
        chunk = sock.recv(count - len(data))
        if not chunk:
            raise EOFError("peer closed within fixed-size protocol field")
        data.extend(chunk)
    return bytes(data)


def recv_to_eof(sock: socket.socket, limit: int = MAX_PEER_BYTES) -> bytes:
    data = bytearray()
    while True:
        chunk = sock.recv(65536)
        if not chunk:
            return bytes(data)
        data.extend(chunk)
        if len(data) > limit:
            raise ValueError("response exceeded bounded peer size")


def recv_head(sock: socket.socket, limit: int = 32768) -> bytes:
    data = bytearray()
    while b"\r\n\r\n" not in data:
        chunk = sock.recv(4096)
        if not chunk:
            raise EOFError("peer closed before completing HTTP header")
        data.extend(chunk)
        if len(data) > limit:
            raise ValueError("HTTP header exceeded bound")
    head, separator, leftover = bytes(data).partition(b"\r\n\r\n")
    if not separator or leftover:
        raise ValueError("unexpected bytes beyond HTTP header")
    return head + separator


def connect_socket(host: RunningHost) -> socket.socket:
    sock = socket.create_connection((host.host, host.port), timeout=TIMEOUT_SECONDS)
    sock.settimeout(TIMEOUT_SECONDS)
    return sock


def case_http_forward(host: RunningHost, sentinel: str, business: str, auth: str) -> None:
    case = "http_forward_get_through_independent_origin"
    with OriginServer() as origin:
        path = "/probe?q=" + business
        target = f"http://127.0.0.1:{origin.port}" + path
        connection = http.client.HTTPConnection(host.host, host.port, timeout=TIMEOUT_SECONDS)
        try:
            connection.request("GET", target, headers={
                "Proxy-Connection": "keep-alive",
                "Proxy-Authorization": "Basic " + auth,
                "Connection": "keep-alive",
                "X-Business-Token": business,
            })
            response = connection.getresponse()
            body = response.read()
            status = response.status
            headers = {name.lower(): value for name, value in response.getheaders()}
        finally:
            connection.close()
        expected = ("independent-origin:" + path).encode("utf-8")
        require(status == 200, case, "origin response status did not survive proxy")
        require(body == expected, case, "origin response body did not match independent peer output")
        require(headers.get("x-origin-path") == path, case, "origin response header changed")
        records = origin.records()
        require(len(records) == 1, case, "origin did not observe exactly one proxied GET")
        record = records[0]
        require(record["method"] == "GET" and record["path"] == path, case, "origin-form target was not preserved")
        names = [name.lower() for name, _ in record["headers"]]
        require("proxy-authorization" not in names, case, "proxy authorization escaped the proxy")
        require("proxy-connection" not in names, case, "hop-by-hop proxy-connection was not stripped")
        require("keep-alive" not in names, case, "hop-by-hop keep-alive was not stripped")
        connections = [value.lower() for name, value in record["headers"] if name.lower() == "connection"]
        require(connections == ["close"], case, "origin connection header was not normalized to close")
        business_values = [value for name, value in record["headers"] if name.lower() == "x-business-token"]
        require(business_values == [business], case, "ordinary business header was not preserved")
        captured = json.dumps(record, ensure_ascii=False)
        require(sentinel not in captured and auth not in captured, case, "random proxy sentinel reached independent origin")


def case_connect(host: RunningHost, sentinel: str, auth: str) -> None:
    case = "connect_tunnel_half_close_through_independent_echo"
    with EchoServer() as echo:
        sock = connect_socket(host)
        try:
            target = f"127.0.0.1:{echo.port}"
            request = (f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n"
                       f"Proxy-Authorization: Basic {auth}\r\n"
                       "Proxy-Connection: keep-alive\r\n\r\n").encode("ascii")
            sock.sendall(request)
            head = recv_head(sock)
            expected_head = b"HTTP/1.1 200 Connection Established\r\nProxy-Agent: Yone\r\n\r\n"
            require(head == expected_head, case, "CONNECT acceptance header disagreed with bounded expectation")
            payload = b"independent-connect-payload-" + secrets.token_bytes(32).hex().encode("ascii")
            sock.sendall(payload)
            sock.shutdown(socket.SHUT_WR)
            reply = recv_to_eof(sock)
            require(reply == b"independent-echo:" + payload, case, "tunneled half-close echo differed")
        finally:
            sock.close()
        received = echo.received()
        require(received.startswith(b"independent-connect-payload-"), case, "echo peer received unexpected payload")
        require(sentinel.encode("utf-8") not in received and auth.encode("ascii") not in received,
                case, "CONNECT credential reached independent echo peer")


def case_socks5(host: RunningHost) -> None:
    case = "socks5_no_auth_connect_through_independent_echo"
    with EchoServer() as echo:
        sock = connect_socket(host)
        try:
            sock.sendall(b"\x05\x01\x00")
            require(recv_exact(sock, 2) == b"\x05\x00", case, "SOCKS5 no-auth method was not selected")
            request = b"\x05\x01\x00\x01" + socket.inet_aton("127.0.0.1") + struct.pack("!H", echo.port)
            sock.sendall(request)
            reply = recv_exact(sock, 4)
            bound = recv_exact(sock, 6)
            require(reply == b"\x05\x00\x00\x01" and len(bound) == 6, case, "SOCKS5 CONNECT reply did not follow address type and succeeded status")
            payload = b"independent-socks5-payload-" + secrets.token_bytes(32).hex().encode("ascii")
            sock.sendall(payload)
            sock.shutdown(socket.SHUT_WR)
            reply = recv_to_eof(sock)
            require(reply == b"independent-echo:" + payload, case, "SOCKS5 tunneled half-close echo differed")
        finally:
            sock.close()
        received = echo.received()
        require(received.startswith(b"independent-socks5-payload-"), case, "echo peer received unexpected SOCKS5 payload")


def case_rejected(host: RunningHost, sentinel: str, auth: str) -> None:
    case = "rejected_connect_is_not_forwarded"
    sock = connect_socket(host)
    try:
        request = (f"CONNECT blocked.invalid:443 HTTP/1.1\r\nHost: blocked.invalid:443\r\n"
                   f"Proxy-Authorization: Basic {auth}\r\n\r\n").encode("ascii")
        sock.sendall(request)
        response = recv_to_eof(sock)
    finally:
        sock.close()
    require(response.startswith(b"HTTP/1.1 403 Forbidden\r\n"), case, "REJECT rule did not produce a 403 response")
    require(sentinel.encode("utf-8") not in response and auth.encode("ascii") not in response,
            case, "proxy credential was reflected in rejection response")


def run_campaign(helper: Path, env: dict[str, str]) -> dict:
    sentinel = "sentinel-" + secrets.token_urlsafe(32)
    auth = base64.b64encode(sentinel.encode("ascii")).decode("ascii")
    business = "biz-" + secrets.token_hex(12)
    passed: list[str] = []
    with RunningHost(helper, CONFIG, env) as host:
        case_http_forward(host, sentinel, business, auth)
        passed.append(CASES[0])
        case_connect(host, sentinel, auth)
        passed.append(CASES[1])
        case_socks5(host)
        passed.append(CASES[2])
        case_rejected(host, sentinel, auth)
        passed.append(CASES[3])
    output = host.combined_output()
    require(sentinel not in output and auth not in output,
            "host_output_redaction", "random proxy sentinel appeared in development host stdout or stderr")
    return {
        "schema": SCHEMA,
        "generated_by": "scripts/q0_interop.py",
        "status": "no-findings-observed",
        "production_data_plane": "yone-runtime Engine over TokioEnv on real loopback TCP",
        "peer": "independent Python standard-library HTTP/1.1 origin, http.client, raw TCP echo and SOCKS5/HTTP clients",
        "cases": [{"id": name, "status": "pass"} for name in passed],
        "case_count": len(passed),
        "bounded": True,
        "scope": "one live local loopback campaign per invocation; sentinels are fresh OS-random and never reported",
        "limitations": [
            "not proof of absence or protocol conformance beyond these four bounded observations",
            "HTTP GET forwarding, CONNECT half-close tunneling, SOCKS5 no-auth CONNECT and a REJECT decision only",
            "IPv4 loopback only; no remote proxy protocols, UDP, DNS-provider/TTL semantics, TLS, device/adapter or long-horizon stress coverage",
            "fixtures are independent Python standard-library peers authored here, not a third-party proxy or cross-vendor certification",
        ],
    }


def write_atomic(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary = tempfile.mkstemp(prefix=path.name + ".", dir=path.parent)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            handle.write(text)
        os.replace(temporary, path)
    except BaseException:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(temporary)
        raise


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--helper", type=Path, help="prebuilt interop_host executable; otherwise builds the workspace example")
    parser.add_argument("--output", type=Path, help="atomically write the bounded JSON evidence report")
    args = parser.parse_args()
    env = command_env()
    try:
        helper = args.helper if args.helper is not None else build_host(env)
        report = run_campaign(helper, env)
    except ProtocolFailure as failure:
        finding = {
            "schema": SCHEMA, "generated_by": "scripts/q0_interop.py",
            "status": "finding", "case": failure.case, "category": failure.category,
            "bounded": True,
        }
        rendered = json.dumps(finding, indent=2, ensure_ascii=False) + "\n"
        if args.output is not None:
            write_atomic(args.output, rendered)
        else:
            sys.stdout.write(rendered)
        print(f"Q0 interop finding: {failure.case}: {failure.category}", file=sys.stderr)
        return 1
    except (RunnerError, OSError, EOFError, ValueError, socket.timeout) as error:
        print(f"Q0 interop runner error: {type(error).__name__}: {error}", file=sys.stderr)
        return 2
    rendered = json.dumps(report, indent=2, ensure_ascii=False) + "\n"
    if args.output is not None:
        args.output = args.output if args.output.is_absolute() else ROOT / args.output
        write_atomic(args.output, rendered)
    else:
        sys.stdout.write(rendered)
    print("Q0 interop: {} bounded live peer cases passed; no finding observed".format(report["case_count"]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
