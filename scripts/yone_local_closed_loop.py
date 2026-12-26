#!/usr/bin/env python3
"""Local real-client closed-loop check: curl -> Yone -> two independent peer processes -> self-hosted target.

Developer verification utility only. All credentials and target names are
synthetic and loopback-only. Peers are independently written Python stdlib
processes; this is not third-party interoperability evidence. Public output is
a sanitized JSON summary and never contains the synthetic credentials.
"""
from __future__ import annotations

import argparse
import base64
import json
import os
from pathlib import Path
import queue
import select
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time

HTTP_USER = "synthetic-http-user"
HTTP_PASSWORD = "synthetic-http-password"
SOCKS_USER = "synthetic-socks-user"
SOCKS_PASSWORD = "synthetic-socks-password"
TARGET_HOSTS = ("target-http.yone.test", "target-socks.yone.test")


def append_json(path: str, record: dict) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    try:
        os.write(fd, (json.dumps(record, sort_keys=True) + "\n").encode("utf-8"))
    finally:
        os.close(fd)


def read_head(conn: socket.socket) -> bytes:
    data = b""
    while b"\r\n\r\n" not in data:
        chunk = conn.recv(4096)
        if not chunk:
            break
        data += chunk
        if len(data) > 65536:
            raise ValueError("oversized synthetic peer head")
    return data


def relay(a: socket.socket, b: socket.socket) -> None:
    alive_a = alive_b = True
    while alive_a or alive_b:
        read_a = [a] if alive_a else []
        read_b = [b] if alive_b else []
        ready, _, _ = select.select(read_a + read_b, [], [], 15.0)
        if not ready:
            break
        if a in ready:
            chunk = a.recv(65536)
            if not chunk:
                alive_a = False
                try:
                    b.shutdown(socket.SHUT_WR)
                except OSError:
                    pass
            else:
                b.sendall(chunk)
        if b in ready:
            chunk = b.recv(65536)
            if not chunk:
                alive_b = False
                try:
                    a.shutdown(socket.SHUT_WR)
                except OSError:
                    pass
            else:
                a.sendall(chunk)


def worker_target(listener: socket.socket, log: str) -> None:
    while True:
        conn, _ = listener.accept()
        threading.Thread(target=handle_target, args=(conn, log), daemon=True).start()


def handle_target(conn: socket.socket, log: str) -> None:
    try:
        conn.settimeout(10.0)
        head = read_head(conn)
        if not head:
            return
        text = head.split(b"\r\n\r\n", 1)[0].decode("latin-1")
        lines = text.split("\r\n")
        parts = lines[0].split(" ")
        path = parts[1] if len(parts) >= 2 else ""
        headers = {}
        for line in lines[1:]:
            if ":" in line:
                key, value = line.split(":", 1)
                headers[key.strip().lower()] = value.strip()
        host = headers.get("host", "")
        append_json(log, {"worker": "target", "event": "request", "path": path, "host": host})
        body = ("YONE-CLOSED-LOOP path={} host={}\n".format(path, host)).encode("utf-8")
        response = ("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n".format(len(body))).encode("ascii") + body
        conn.sendall(response)
    except (OSError, ValueError, UnicodeError):
        pass
    finally:
        conn.close()


def worker_http(listener: socket.socket, log: str, target_port: int) -> None:
    expected = "Basic " + base64.b64encode((HTTP_USER + ":" + HTTP_PASSWORD).encode()).decode()
    while True:
        conn, _ = listener.accept()
        threading.Thread(target=handle_http_upstream, args=(conn, log, expected, target_port), daemon=True).start()


def handle_http_upstream(conn: socket.socket, log: str, expected: str, target_port: int) -> None:
    upstream = None
    try:
        conn.settimeout(10.0)
        head = read_head(conn)
        if not head:
            return
        lines = head.split(b"\r\n\r\n", 1)[0].decode("latin-1").split("\r\n")
        parts = lines[0].split(" ")
        headers = {}
        for line in lines[1:]:
            if ":" in line:
                key, value = line.split(":", 1)
                headers[key.strip().lower()] = value.strip()
        authenticated = headers.get("proxy-authorization", "") == expected
        authority = parts[1] if len(parts) >= 3 else ""
        append_json(log, {"worker": "upstream-http", "event": "request", "authenticated": authenticated, "authority": authority})
        host, _, port_text = authority.rpartition(":")
        port = int(port_text) if port_text.isdigit() else 0
        if parts[:2] != ["CONNECT", authority] or not authenticated:
            conn.sendall(b"HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            return
        if host not in ("127.0.0.1",) + TARGET_HOSTS or port != target_port:
            conn.sendall(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            return
        upstream = socket.create_connection(("127.0.0.1", port), timeout=10.0)
        conn.sendall(b"HTTP/1.1 200 Connection Established\r\nProxy-Agent: independent-synthetic-http-peer\r\n\r\n")
        append_json(log, {"worker": "upstream-http", "event": "tunnel", "authority": authority})
        relay(conn, upstream)
    except (OSError, ValueError, UnicodeError):
        pass
    finally:
        if upstream is not None:
            upstream.close()
        conn.close()


def recv_exact(conn: socket.socket, count: int) -> bytes:
    data = b""
    while len(data) < count:
        chunk = conn.recv(count - len(data))
        if not chunk:
            raise EOFError("truncated synthetic socks peer")
        data += chunk
    return data


def worker_socks(listener: socket.socket, log: str, target_port: int) -> None:
    while True:
        conn, _ = listener.accept()
        threading.Thread(target=handle_socks_upstream, args=(conn, log, target_port), daemon=True).start()


def handle_socks_upstream(conn: socket.socket, log: str, target_port: int) -> None:
    upstream = None
    try:
        conn.settimeout(10.0)
        version, method_count = recv_exact(conn, 2)
        methods = recv_exact(conn, method_count)
        if version != 5 or 2 not in methods:
            conn.sendall(b"\x05\xff")
            return
        conn.sendall(b"\x05\x02")
        auth_version, username_len = recv_exact(conn, 2)
        username = recv_exact(conn, username_len)
        password_len = recv_exact(conn, 1)[0]
        password = recv_exact(conn, password_len)
        authenticated = auth_version == 1 and username == SOCKS_USER.encode() and password == SOCKS_PASSWORD.encode()
        append_json(log, {"worker": "upstream-socks", "event": "auth", "authenticated": authenticated})
        if not authenticated:
            conn.sendall(b"\x01\x01")
            return
        conn.sendall(b"\x01\x00")
        version, command, reserved, atyp = recv_exact(conn, 4)
        if atyp == 1:
            host = socket.inet_ntoa(recv_exact(conn, 4))
        elif atyp == 3:
            host = recv_exact(conn, recv_exact(conn, 1)[0]).decode("ascii")
        else:
            conn.sendall(b"\x05\x08\x00\x01\x00\x00\x00\x00\x00\x00")
            return
        port = int.from_bytes(recv_exact(conn, 2), "big")
        allowed = host in TARGET_HOSTS or host == "127.0.0.1"
        append_json(log, {"worker": "upstream-socks", "event": "request", "authenticated": authenticated, "authority": "{}:{}".format(host, port), "atyp": atyp, "command": command, "reserved": reserved})
        if version != 5 or command != 1 or reserved != 0 or not allowed or port != target_port:
            conn.sendall(b"\x05\x02\x00\x01\x00\x00\x00\x00\x00\x00")
            return
        upstream = socket.create_connection(("127.0.0.1", port), timeout=10.0)
        conn.sendall(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x00")
        relay(conn, upstream)
    except (OSError, ValueError, UnicodeError, EOFError):
        pass
    finally:
        if upstream is not None:
            upstream.close()
        conn.close()


def run_worker(role: str) -> int:
    listener = socket.socket(fileno=int(os.environ["LISTEN_FD"]))
    log = os.environ["LOG_PATH"]
    target_port = int(os.environ["TARGET_PORT"])
    if role == "target":
        worker_target(listener, log)
    elif role == "upstream-http":
        worker_http(listener, log, target_port)
    elif role == "upstream-socks":
        worker_socks(listener, log, target_port)
    elif role == "f2-origin":
        worker_f2_origin(listener, log, os.environ.get("WORKER_NAME", "origin"))
    elif role == "f2-http":
        worker_f2_http(listener, log, target_port, os.environ.get("WORKER_NAME", "upstream-http"))
    elif role == "f2-socks":
        worker_f2_socks(listener, log, target_port, os.environ.get("WORKER_NAME", "upstream-socks"))
    else:
        return 2
    return 0


def make_config(http_port: int, socks_port: int) -> str:
    return (
        "mode: rule\nmixed-port: 0\nbind-address: 127.0.0.1\nlog-level: info\n"
        "s5-outbound: named-tcp-v1\nproxies:\n"
        "  - name: upstream-http\n    type: http\n    server: 127.0.0.1\n    port: {}\n    username: {}\n    password: {}\n"
        "  - name: upstream-socks\n    type: socks5\n    server: 127.0.0.1\n    port: {}\n    username: {}\n    password: {}\n"
        "rules:\n  - DOMAIN,target-http.yone.test,upstream-http\n  - DOMAIN,target-socks.yone.test,upstream-socks\n  - MATCH,REJECT\n"
    ).format(http_port, HTTP_USER, HTTP_PASSWORD, socks_port, SOCKS_USER, SOCKS_PASSWORD)


def read_records(work: Path, name: str) -> list:
    path = work / (name + ".jsonl")
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def scenario_list(work: Path) -> list:
    scenario = "socks5-inbound-to-http-upstream" if True else ""
    rows = []
    # Rebuilt against each free target port below.
    return rows


def run_demo(args: argparse.Namespace) -> int:
    curl = args.curl or shutil.which("curl") or ("/usr/bin/curl" if Path("/usr/bin/curl").exists() else None)
    if not curl:
        raise RuntimeError("curl is required for this real-client closed-loop check")
    gateway = args.gateway
    if not gateway:
        target_dir = os.environ.get("YONE_CLOSED_LOOP_TARGET_DIR", "/tmp/yone-local-closed-loop-target")
        build_env = os.environ.copy()
        build_env["CARGO_NET_OFFLINE"] = "true"
        subprocess.run(["cargo", "build", "--locked", "--offline", "-p", "yone-runtime", "--example", "local_gateway", "--target-dir", target_dir], check=True, env=build_env)
        gateway = str(Path(target_dir) / "debug" / "examples" / "local_gateway")
    workers = []
    gateway_proc = None
    with tempfile.TemporaryDirectory(prefix="yone-local-closed-loop-") as tmp:
        work = Path(tmp)
        listeners = {}
        for role in ("target", "upstream-http", "upstream-socks"):
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind(("127.0.0.1", 0))
            sock.listen(128)
            listeners[role] = sock
        target_port = listeners["target"].getsockname()[1]
        http_port = listeners["upstream-http"].getsockname()[1]
        socks_port = listeners["upstream-socks"].getsockname()[1]
        try:
            for role, sock in listeners.items():
                env = os.environ.copy()
                for name in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "all_proxy", "no_proxy"):
                    env.pop(name, None)
                env["LISTEN_FD"] = str(sock.fileno())
                env["LOG_PATH"] = str(work / (role + ".jsonl"))
                env["TARGET_PORT"] = str(target_port)
                workers.append(subprocess.Popen([sys.executable, "-B", str(Path(__file__).resolve()), "--worker", role], pass_fds=(sock.fileno(),), env=env))
                sock.close()
            config_path = work / "synthetic.yaml"
            config_path.write_text(make_config(http_port, socks_port), encoding="utf-8")
            os.chmod(config_path, 0o600)
            gateway_proc = subprocess.Popen([gateway, str(config_path)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, bufsize=1)
            deadline = time.monotonic() + 15.0
            ready, _, _ = select.select([gateway_proc.stdout], [], [], max(0.0, deadline - time.monotonic()))
            if not ready:
                raise RuntimeError("gateway did not publish YONE_MIXED_ADDRESS")
            first_line = gateway_proc.stdout.readline().strip()
            if not first_line.startswith("YONE_MIXED_ADDRESS="):
                raise RuntimeError("gateway startup failed before address publication")
            mixed = first_line.split("=", 1)[1]
            curl_env = os.environ.copy()
            for name in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "all_proxy", "no_proxy"):
                curl_env.pop(name, None)
            curl_version = subprocess.run([curl, "--version"], check=True, capture_output=True, text=True).stdout.splitlines()[0]
            scenarios = [
                ("plain-http", "http-upstream", "/plain-http", "target-http.yone.test"),
                ("plain-http", "socks-upstream", "/plain-socks", "target-socks.yone.test"),
                ("http-connect", "http-upstream", "/connect-http", "target-http.yone.test"),
                ("http-connect", "socks-upstream", "/connect-socks", "target-socks.yone.test"),
                ("socks5", "http-upstream", "/socks-http", "target-http.yone.test"),
                ("socks5", "socks-upstream", "/socks-socks", "target-socks.yone.test"),
            ]
            results = []
            counts = {"target": 0, "upstream-http": 0, "upstream-socks": 0}
            for inbound, upstream, path, domain in scenarios:
                url = "http://{}:{}{}".format(domain, target_port, path)
                cmd = [curl, "-sS", "--fail", "--max-time", "10", "--noproxy", ""]
                if inbound == "plain-http":
                    cmd += ["--proxy", "http://" + mixed, url]
                elif inbound == "http-connect":
                    cmd += ["--proxytunnel", "--proxy", "http://" + mixed, url]
                else:
                    cmd += ["--socks5-hostname", mixed, url]
                completed = subprocess.run(cmd, env=curl_env, capture_output=True, text=True, timeout=15)
                if completed.returncode != 0 or ("YONE-CLOSED-LOOP path={} ".format(path) not in completed.stdout) or ("host=" + domain) not in completed.stdout:
                    raise RuntimeError("scenario failed {} via {} rc={} body={!r}".format(inbound, upstream, completed.returncode, completed.stdout[:200]))
                expected_worker = "upstream-http" if upstream == "http-upstream" else "upstream-socks"
                expected_counts = dict(counts)
                expected_counts["target"] += 1
                expected_counts[expected_worker] += 1
                for worker_name, expected_count in expected_counts.items():
                    actual = len([r for r in read_records(work, worker_name) if r.get("event") == "request"])
                    if actual != expected_count:
                        raise RuntimeError("routing observation mismatch for {}: {} != {}".format(worker_name, actual, expected_count))
                counts = expected_counts
                observed = [r for r in read_records(work, expected_worker) if r.get("event") == "request"][-1]
                if observed.get("authenticated") is not True or observed.get("authority") != "{}:{}".format(domain, target_port):
                    raise RuntimeError("upstream did not observe authenticated preserved target authority")
                target_record = read_records(work, "target")[-1]
                if target_record.get("path") != path or not str(target_record.get("host", "")).startswith(domain + ":"):
                    raise RuntimeError("self-hosted target observation mismatch")
                results.append({"inbound": inbound, "named_upstream": upstream, "request_path": path, "target_domain": domain, "curl_exit": completed.returncode, "upstream_authenticated": True, "target_verified": True})
            # Fail-closed checks: stop only the HTTP upstream, leave the direct
            # self-hosted target and the other named upstream available.
            http_worker = workers[1]
            http_worker.terminate()
            http_worker.wait(timeout=5)
            target_before = counts["target"]
            socks_before = counts["upstream-socks"]
            failed_closed = []
            for inbound, path, domain in (("plain-http", "/must-not-leak-plain", "target-http.yone.test"), ("socks5", "/must-not-leak-socks", "target-http.yone.test")):
                url = "http://{}:{}{}".format(domain, target_port, path)
                if inbound == "plain-http":
                    cmd = [curl, "-sS", "--fail", "--max-time", "10", "--noproxy", "", "--proxy", "http://" + mixed, url]
                else:
                    cmd = [curl, "-sS", "--fail", "--max-time", "10", "--noproxy", "", "--socks5-hostname", mixed, url]
                completed = subprocess.run(cmd, env=curl_env, capture_output=True, text=True, timeout=15)
                if completed.returncode == 0:
                    raise RuntimeError("offline HTTP upstream unexpectedly succeeded")
                if len(read_records(work, "target")) != target_before or len([r for r in read_records(work, "upstream-socks") if r.get("event") == "request"]) != socks_before:
                    raise RuntimeError("failed named route reached target or alternate upstream")
                failed_closed.append({"inbound": inbound, "stopped_named_upstream": "http-upstream", "curl_exit_nonzero": True, "target_requests_unchanged": True, "alternate_upstream_unchanged": True})
            # Engine remains healthy for the independent SOCKS named route.
            healthy_url = "http://target-socks.yone.test:{}/after-offline".format(target_port)
            completed = subprocess.run([curl, "-sS", "--fail", "--max-time", "10", "--noproxy", "", "--proxy", "http://" + mixed, healthy_url], env=curl_env, capture_output=True, text=True, timeout=15)
            if completed.returncode != 0 or "YONE-CLOSED-LOOP path=/after-offline" not in completed.stdout:
                raise RuntimeError("healthy independent route did not survive the other upstream being offline")
            after_counts = {name: len([r for r in read_records(work, name) if r.get("event") == "request"]) for name in counts}
            if after_counts != {"target": target_before + 1, "upstream-http": counts["upstream-http"], "upstream-socks": socks_before + 1}:
                raise RuntimeError("post-failure healthy route counts mismatch")
            gateway_proc.stdin.write("\n")
            gateway_proc.stdin.flush()
            try:
                rest_out, gateway_err = gateway_proc.communicate(timeout=15)
            except subprocess.TimeoutExpired:
                gateway_proc.kill()
                raise RuntimeError("gateway did not stop gracefully")
            stopped_line = (first_line + "\n" + rest_out).splitlines()[-1]
            if gateway_proc.returncode != 0 or not stopped_line.startswith("YONE_STOPPED state=stopped") or "active=0" not in stopped_line:
                raise RuntimeError("gateway did not reach explicit stopped state")
            summary = {
                "schema": "yone.local-closed-loop.v1",
                "status": "passed",
                "curl_version": curl_version,
                "inbound_modes": ["plain-http", "http-connect", "socks5"],
                "named_upstreams": ["http-authenticated", "socks5-rfc1929-authenticated"],
                "peer_implementation": "independent Python stdlib processes written for this local verification; synthetic targets only; not third-party interoperability evidence",
                "normal_scenarios": results,
                "fail_closed_scenarios": failed_closed,
                "healthy_after_failure": {"named_upstream": "socks-upstream", "target_verified": True},
                "request_observations": {"target": after_counts["target"], "upstream-http": after_counts["upstream-http"], "upstream-socks": after_counts["upstream-socks"]},
                "gateway_control": {"explicit_stop": True, "state": "stopped", "active": 0},
                "redaction": "summary contains only synthetic paths/domains/boolean auth results; no credential strings",
            }
            rendered = json.dumps(summary, indent=2, ensure_ascii=True) + "\n"
            for secret in (HTTP_USER, HTTP_PASSWORD, SOCKS_USER, SOCKS_PASSWORD):
                if secret in rendered:
                    raise RuntimeError("synthetic credential accidentally included in report")
            if args.output:
                Path(args.output).write_text(rendered, encoding="utf-8")
            print(rendered, end="")
            return 0
        finally:
            if gateway_proc is not None and gateway_proc.poll() is None:
                try:
                    gateway_proc.stdin.write("\n")
                    gateway_proc.stdin.flush()
                except OSError:
                    pass
                try:
                    gateway_proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    gateway_proc.kill()
                    gateway_proc.wait(timeout=5)
            for worker in workers:
                if worker.poll() is None:
                    worker.terminate()
            for worker in workers:
                try:
                    worker.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    worker.kill()


### full-v2 loopback workers and public C ABI host plumbing ##################

F2_PROXY_ENV = (
    "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY",
    "http_proxy", "https_proxy", "all_proxy", "no_proxy",
)
_F2_LOG_LOCK = threading.Lock()


def _f2_log(path: str, record: dict) -> None:
    with _F2_LOG_LOCK:
        append_json(path, record)


class _F2ConnIds:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._next = 0

    def next(self) -> int:
        with self._lock:
            self._next += 1
            return self._next


def _f2_split_head(head: bytes) -> tuple:
    text = head.split(b"\r\n\r\n", 1)[0].decode("latin-1")
    lines = text.split("\r\n")
    return (lines[0] if lines else ""), lines[1:]


def _f2_headers(lines: list) -> dict:
    headers = {}
    for line in lines:
        if ":" in line:
            key, value = line.split(":", 1)
            headers[key.strip().lower()] = value.strip()
    return headers


def _f2_relay(a: socket.socket, b: socket.socket) -> tuple:
    a_to_b = 0
    b_to_a = 0
    alive_a = alive_b = True
    while alive_a or alive_b:
        ready, _, _ = select.select(([a] if alive_a else []) + ([b] if alive_b else []), [], [], 10.0)
        if not ready:
            break
        if a in ready:
            chunk = a.recv(65536)
            if not chunk:
                alive_a = False
                try:
                    b.shutdown(socket.SHUT_WR)
                except OSError:
                    pass
            else:
                b.sendall(chunk)
                a_to_b += len(chunk)
        if b in ready:
            chunk = b.recv(65536)
            if not chunk:
                alive_b = False
                try:
                    a.shutdown(socket.SHUT_WR)
                except OSError:
                    pass
            else:
                a.sendall(chunk)
                b_to_a += len(chunk)
    return a_to_b, b_to_a


def worker_f2_origin(listener: socket.socket, log: str, name: str) -> None:
    ids = _F2ConnIds()
    while True:
        conn, _ = listener.accept()
        cid = ids.next()
        threading.Thread(target=handle_f2_origin, args=(conn, log, name, cid), daemon=True).start()


def handle_f2_origin(conn: socket.socket, log: str, name: str, cid: int) -> None:
    sent = 0
    outcome = "ok"
    _f2_log(log, {"worker": "origin", "name": name, "event": "accept", "conn": cid})
    try:
        conn.settimeout(10.0)
        head = read_head(conn)
        if not head:
            outcome = "empty"
            return
        first_line, header_lines = _f2_split_head(head)
        headers = _f2_headers(header_lines)
        parts = first_line.split(" ")
        method = parts[0] if parts else ""
        path = parts[1] if len(parts) >= 2 else ""
        host = headers.get("host", "")
        _f2_log(log, {
            "worker": "origin", "name": name, "event": "first_request", "conn": cid,
            "request_line": first_line, "method": method, "path": path, "host": host,
            "head_bytes": len(head),
        })
        body = "YONE-F2-ORIGIN name={} path={} host={}\n".format(name, path, host).encode("utf-8")
        response = (
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n"
            "Connection: close\r\nX-Yone-Synthetic-Origin: {}\r\n\r\n".format(len(body), name)
        ).encode("ascii") + body
        conn.sendall(response)
        sent = len(response)
        _f2_log(log, {
            "worker": "origin", "name": name, "event": "respond", "conn": cid,
            "status": 200, "body_bytes": len(body), "response_bytes": sent,
        })
    except (OSError, ValueError, UnicodeError):
        outcome = "error"
    finally:
        try:
            conn.close()
        except OSError:
            pass
        _f2_log(log, {
            "worker": "origin", "name": name, "event": "close", "conn": cid,
            "outcome": outcome, "bytes_sent": sent,
        })


def worker_f2_http(listener: socket.socket, log: str, target_port: int, name: str) -> None:
    ids = _F2ConnIds()
    expected = "Basic " + base64.b64encode((HTTP_USER + ":" + HTTP_PASSWORD).encode()).decode()
    while True:
        conn, _ = listener.accept()
        cid = ids.next()
        threading.Thread(
            target=handle_f2_http_upstream,
            args=(conn, log, target_port, name, cid, expected),
            daemon=True,
        ).start()


def handle_f2_http_upstream(conn: socket.socket, log: str, target_port: int, name: str, cid: int, expected: str) -> None:
    upstream = None
    byte_up = 0
    byte_down = 0
    outcome = "ok"
    _f2_log(log, {"worker": "upstream-http", "name": name, "event": "accept", "conn": cid})
    try:
        conn.settimeout(10.0)
        head = read_head(conn)
        if not head:
            outcome = "empty"
            return
        first_line, header_lines = _f2_split_head(head)
        headers = _f2_headers(header_lines)
        parts = first_line.split(" ")
        authenticated = headers.get("proxy-authorization", "") == expected
        authority = parts[1] if len(parts) >= 3 else ""
        _f2_log(log, {
            "worker": "upstream-http", "name": name, "event": "first_packet", "conn": cid,
            "request_line": first_line, "method": parts[0] if parts else "",
            "authority": authority, "authenticated": authenticated, "head_bytes": len(head),
        })
        host, _, port_text = authority.rpartition(":")
        port = int(port_text) if port_text.isdigit() else 0
        if parts[:1] != ["CONNECT"] or not authenticated:
            outcome = "rejected"
            conn.sendall(b"HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            return
        if host not in ("127.0.0.1",) + TARGET_HOSTS or port != target_port:
            outcome = "bad_target"
            conn.sendall(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            return
        try:
            upstream = socket.create_connection(("127.0.0.1", target_port), timeout=10.0)
        except OSError:
            outcome = "connect_failed"
            try:
                conn.sendall(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            except OSError:
                pass
            return
        response_first_line = "HTTP/1.1 200 Connection Established"
        conn.sendall((response_first_line + "\r\nProxy-Agent: yone-f2-synthetic-http-peer\r\n\r\n").encode("ascii"))
        _f2_log(log, {
            "worker": "upstream-http", "name": name, "event": "tunnel", "conn": cid,
            "response_first_line": response_first_line, "authority": authority,
        })
        byte_up, byte_down = _f2_relay(conn, upstream)
    except (OSError, ValueError, UnicodeError):
        outcome = "error"
    finally:
        if upstream is not None:
            try:
                upstream.close()
            except OSError:
                pass
        try:
            conn.close()
        except OSError:
            pass
        _f2_log(log, {
            "worker": "upstream-http", "name": name, "event": "close", "conn": cid,
            "outcome": outcome, "bytes_up": byte_up, "bytes_down": byte_down,
        })


def worker_f2_socks(listener: socket.socket, log: str, target_port: int, name: str) -> None:
    ids = _F2ConnIds()
    while True:
        conn, _ = listener.accept()
        cid = ids.next()
        threading.Thread(
            target=handle_f2_socks_upstream,
            args=(conn, log, target_port, name, cid),
            daemon=True,
        ).start()


def handle_f2_socks_upstream(conn: socket.socket, log: str, target_port: int, name: str, cid: int) -> None:
    upstream = None
    byte_up = 0
    byte_down = 0
    outcome = "ok"
    _f2_log(log, {"worker": "upstream-socks", "name": name, "event": "accept", "conn": cid})
    try:
        conn.settimeout(10.0)
        header = recv_exact(conn, 2)
        version = header[0]
        method_count = header[1]
        methods = recv_exact(conn, method_count)
        greeting = header + methods
        _f2_log(log, {
            "worker": "upstream-socks", "name": name, "event": "first_packet", "conn": cid,
            "greeting_hex": greeting.hex(), "version": version, "methods": list(methods),
        })
        if version != 5 or 2 not in methods:
            conn.sendall(b"\x05\xff")
            outcome = "rejected_method"
            return
        conn.sendall(b"\x05\x02")
        auth_version, username_len = recv_exact(conn, 2)
        username = recv_exact(conn, username_len)
        password_len = recv_exact(conn, 1)[0]
        password = recv_exact(conn, password_len)
        authenticated = (
            auth_version == 1
            and username == SOCKS_USER.encode()
            and password == SOCKS_PASSWORD.encode()
        )
        _f2_log(log, {
            "worker": "upstream-socks", "name": name, "event": "auth", "conn": cid,
            "authenticated": authenticated,
        })
        if not authenticated:
            conn.sendall(b"\x01\x01")
            outcome = "rejected_auth"
            return
        conn.sendall(b"\x01\x00")
        req_version, command, reserved, atyp = recv_exact(conn, 4)
        if atyp == 1:
            host = socket.inet_ntoa(recv_exact(conn, 4))
        elif atyp == 3:
            host = recv_exact(conn, recv_exact(conn, 1)[0]).decode("ascii")
        else:
            conn.sendall(b"\x05\x08\x00\x01\x00\x00\x00\x00\x00\x00")
            outcome = "bad_atyp"
            return
        port = int.from_bytes(recv_exact(conn, 2), "big")
        authority = "{}:{}".format(host, port)
        allowed = host in TARGET_HOSTS or host == "127.0.0.1"
        _f2_log(log, {
            "worker": "upstream-socks", "name": name, "event": "request", "conn": cid,
            "authenticated": authenticated, "authority": authority, "atyp": atyp,
            "command": command, "reserved": reserved,
        })
        if req_version != 5 or command != 1 or reserved != 0 or not allowed or port != target_port:
            conn.sendall(b"\x05\x02\x00\x01\x00\x00\x00\x00\x00\x00")
            outcome = "bad_request"
            return
        try:
            upstream = socket.create_connection(("127.0.0.1", target_port), timeout=10.0)
        except OSError:
            outcome = "connect_failed"
            try:
                conn.sendall(b"\x05\x04\x00\x01\x00\x00\x00\x00\x00\x00")
            except OSError:
                pass
            return
        conn.sendall(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x00")
        _f2_log(log, {
            "worker": "upstream-socks", "name": name, "event": "tunnel", "conn": cid,
            "authority": authority,
        })
        byte_up, byte_down = _f2_relay(conn, upstream)
    except (OSError, ValueError, UnicodeError, EOFError):
        outcome = "error"
    finally:
        if upstream is not None:
            try:
                upstream.close()
            except OSError:
                pass
        try:
            conn.close()
        except OSError:
            pass
        _f2_log(log, {
            "worker": "upstream-socks", "name": name, "event": "close", "conn": cid,
            "outcome": outcome, "bytes_up": byte_up, "bytes_down": byte_down,
        })


def f2_make_config(http_port: int, socks_port: int, standby_port: int, offline_port: int, same_port: int, reload_extra: bool = False) -> str:
    extra_rule = "  - DOMAIN,reload-only.yone.test,REJECT\n" if reload_extra else ""
    return (
        "yone-profile: full-v2\n"
        "mode: rule\n"
        "mixed-port: 0\n"
        "bind-address: 127.0.0.1\n"
        "log-level: info\n"
        "proxies:\n"
        "  - {name: node-http, type: http, server: 127.0.0.1, port: %d, username: '%s', password: '%s'}\n"
        "  - {name: node-socks, type: socks5, server: 127.0.0.1, port: %d, username: '%s', password: '%s'}\n"
        "  - {name: node-standby-http, type: http, server: 127.0.0.1, port: %d, username: '%s', password: '%s'}\n"
        "  - {name: node-offline-http, type: http, server: 127.0.0.1, port: %d, username: '%s', password: '%s'}\n"
        "  - {name: node-offline-socks, type: socks5, server: 127.0.0.1, port: %d, username: '%s', password: '%s'}\n"
        "proxy-groups:\n"
        "  - {name: Manual, type: select, proxies: [node-http, node-socks, node-standby-http, node-offline-http, node-offline-socks]}\n"
        "rules:\n"
        "  - DOMAIN,target-http.yone.test,Manual\n"
        "  - DOMAIN,target-socks.yone.test,Manual\n"
        "  - DST-PORT,%d,Manual\n"
        "  - IP-CIDR,127.0.0.1/32,DIRECT,no-resolve\n"
        "%s"
        "  - MATCH,REJECT\n"
    ) % (
        http_port, HTTP_USER, HTTP_PASSWORD,
        socks_port, SOCKS_USER, SOCKS_PASSWORD,
        standby_port, HTTP_USER, HTTP_PASSWORD,
        offline_port, HTTP_USER, HTTP_PASSWORD,
        offline_port, SOCKS_USER, SOCKS_PASSWORD,
        same_port,
        extra_rule,
    )


def read_worker_records(path: Path) -> list:
    path = Path(path)
    if not path.exists():
        return []
    records = []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        if not line.strip():
            continue
        try:
            value = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(value, dict):
            records.append(value)
    return records


def f2_summarize(path: Path, kind: str) -> dict:
    records = read_worker_records(path)
    accepts = [r for r in records if r.get("event") == "accept"]
    closes = [r for r in records if r.get("event") == "close"]
    summary = {
        "requests": 0,
        "accepts": len(accepts),
        "closes": len(closes),
        "active": len(accepts) - len(closes),
    }
    if kind == "origin":
        requests = [r for r in records if r.get("event") == "first_request"]
        responds = [r for r in records if r.get("event") == "respond"]
        summary["requests"] = len(requests)
        summary["bytes_sent"] = sum(int(r.get("response_bytes", 0)) for r in responds)
        summary["last_request"] = requests[-1] if requests else None
        summary["last_respond"] = responds[-1] if responds else None
    elif kind == "http":
        first_packets = [r for r in records if r.get("event") == "first_packet"]
        tunnels = [r for r in records if r.get("event") == "tunnel"]
        summary["requests"] = len(first_packets)
        summary["tunnels"] = len(tunnels)
        summary["authenticated_requests"] = sum(1 for r in first_packets if r.get("authenticated") is True)
        summary["bytes_up"] = sum(int(r.get("bytes_up", 0)) for r in closes)
        summary["bytes_down"] = sum(int(r.get("bytes_down", 0)) for r in closes)
        summary["last_first_packet"] = first_packets[-1] if first_packets else None
        summary["last_tunnel"] = tunnels[-1] if tunnels else None
    else:
        first_packets = [r for r in records if r.get("event") == "first_packet"]
        auths = [r for r in records if r.get("event") == "auth"]
        requests = [r for r in records if r.get("event") == "request"]
        tunnels = [r for r in records if r.get("event") == "tunnel"]
        summary["first_packets"] = len(first_packets)
        summary["auths"] = len(auths)
        summary["authenticated"] = sum(1 for r in auths if r.get("authenticated") is True)
        summary["requests"] = len(requests)
        summary["tunnels"] = len(tunnels)
        summary["bytes_up"] = sum(int(r.get("bytes_up", 0)) for r in closes)
        summary["bytes_down"] = sum(int(r.get("bytes_down", 0)) for r in closes)
        summary["last_first_packet"] = first_packets[-1] if first_packets else None
        summary["last_request"] = requests[-1] if requests else None
        summary["last_auth"] = auths[-1] if auths else None
    return summary


def f2_counts(logs: dict) -> dict:
    return {key: f2_summarize(path, kind) for key, (path, kind) in logs.items()}


def f2_hop_counts(counts: dict) -> dict:
    return {
        key: {
            "requests": value["requests"],
            "accepts": value["accepts"],
            "closes": value["closes"],
            "active": value["active"],
        }
        for key, value in counts.items()
    }


def f2_last_event(path: Path, event: str):
    for record in reversed(read_worker_records(path)):
        if record.get("event") == event:
            return record
    return None


class F2HostDriver:
    def __init__(self, host_path: Path, timeout: float = 20.0) -> None:
        self.timeout = timeout
        self._lines = queue.Queue()
        self._stderr_lines = []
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
        self._stdout_thread = threading.Thread(target=self._pump_stdout, daemon=True)
        self._stderr_thread = threading.Thread(target=self._pump_stderr, daemon=True)
        self._stdout_thread.start()
        self._stderr_thread.start()
        self.seq = 0
        self._finished = False
        greeting = self._readline(self.timeout)
        if greeting != "HELLO yone-c-full-v2-flow 1 abi=1":
            self.close()
            raise RuntimeError("unexpected full-v2 C host greeting")

    def _pump_stdout(self) -> None:
        try:
            assert self.proc.stdout is not None
            for line in self.proc.stdout:
                self._lines.put(line.rstrip("\r\n"))
        finally:
            self._lines.put(None)

    def _pump_stderr(self) -> None:
        try:
            assert self.proc.stderr is not None
            for line in self.proc.stderr:
                if len(self._stderr_lines) < 50:
                    self._stderr_lines.append(line.rstrip("\r\n")[:200])
        except Exception:
            pass

    def _readline(self, timeout: float) -> str:
        try:
            item = self._lines.get(timeout=timeout)
        except queue.Empty as exc:
            raise RuntimeError("timed out waiting for full-v2 C host") from exc
        if item is None:
            detail = " | ".join(self._stderr_lines[:3]) if self._stderr_lines else "empty"
            raise RuntimeError("full-v2 C host closed stdout: " + detail)
        return item

    def command(self, text: str, expect_op: str) -> dict:
        self.seq += 1
        seq = self.seq
        if self.proc.stdin is None:
            raise RuntimeError("full-v2 C host stdin is unavailable")
        try:
            self.proc.stdin.write(text + "\n")
            self.proc.stdin.flush()
        except OSError as exc:
            raise RuntimeError("cannot write to full-v2 C host") from exc
        replies = {}
        while True:
            line = self._readline(self.timeout)
            if line.startswith("REPLY "):
                parts = line.split(" ", 3)
                if len(parts) != 4 or not parts[1].isdigit() or int(parts[1]) != seq or not parts[2]:
                    raise RuntimeError("malformed full-v2 C host REPLY envelope")
                try:
                    replies[parts[2]] = json.loads(parts[3])
                except json.JSONDecodeError as exc:
                    raise RuntimeError("full-v2 C host REPLY is not valid JSON") from exc
            elif line.startswith("ERROR "):
                parts = line.split(" ", 3)
                raise RuntimeError("full-v2 C host control error: " + (parts[3] if len(parts) > 3 else "unknown"))
            elif line.startswith("DONE "):
                parts = line.split(" ")
                if len(parts) != 3 or not parts[1].isdigit() or int(parts[1]) != seq or parts[2] != expect_op:
                    raise RuntimeError("malformed full-v2 C host DONE line")
                return replies
            else:
                raise RuntimeError("unexpected full-v2 C host output")

    def finish(self) -> dict:
        if self._finished:
            raise RuntimeError("full-v2 C host already finished")
        self.seq += 1
        seq = self.seq
        if self.proc.stdin is None:
            raise RuntimeError("full-v2 C host stdin is unavailable")
        try:
            self.proc.stdin.write("QUIT\n")
            self.proc.stdin.flush()
        except OSError as exc:
            raise RuntimeError("cannot write QUIT to full-v2 C host") from exc
        ownership = None
        saw_bye = False
        while True:
            line = self._readline(self.timeout)
            if line.startswith("OWNERSHIP "):
                fields = {}
                for item in line.split(" ")[1:]:
                    if "=" in item:
                        key, value = item.split("=", 1)
                        fields[key] = int(value) if value.isdigit() else value
                ownership = fields
            elif line.startswith("DONE "):
                parts = line.split(" ")
                if len(parts) == 3 and parts[1].isdigit() and int(parts[1]) == seq and parts[2] == "QUIT":
                    continue
                raise RuntimeError("unexpected DONE line during full-v2 C host quit")
            elif line == "BYE":
                saw_bye = True
                break
            else:
                raise RuntimeError("unexpected output during full-v2 C host quit")
        self._finished = True
        try:
            self.proc.wait(timeout=10)
        except subprocess.TimeoutExpired as exc:
            raise RuntimeError("full-v2 C host did not exit after QUIT") from exc
        if self.proc.returncode != 0:
            raise RuntimeError("full-v2 C host exited non-zero")
        if ownership is None or not saw_bye:
            raise RuntimeError("full-v2 C host quit audit missing")
        return ownership

    def close(self) -> None:
        if self.proc.poll() is None:
            try:
                self.proc.terminate()
            except OSError:
                pass
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                try:
                    self.proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    pass
        for stream in (self.proc.stdin, self.proc.stdout, self.proc.stderr):
            if stream is not None:
                try:
                    stream.close()
                except OSError:
                    pass


class _F2Worker:
    def __init__(self, proc, port: int, log_path: Path, role: str, name: str) -> None:
        self.proc = proc
        self.port = port
        self.log_path = Path(log_path)
        self.role = role
        self.name = name

    def stop(self) -> None:
        if self.proc.poll() is None:
            self.proc.terminate()
        try:
            self.proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait(timeout=5)


def f2_start_worker(work: Path, role: str, log_name: str, target_port: int, name: str, port: int = 0) -> _F2Worker:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    deadline = time.monotonic() + 5.0
    while True:
        try:
            sock.bind(("127.0.0.1", port))
            break
        except OSError:
            if port == 0 or time.monotonic() >= deadline:
                sock.close()
                raise RuntimeError("cannot bind synthetic full-v2 worker port")
            time.sleep(0.05)
    sock.listen(128)
    bound_port = sock.getsockname()[1]
    env = os.environ.copy()
    for item in F2_PROXY_ENV:
        env.pop(item, None)
    env["LISTEN_FD"] = str(sock.fileno())
    env["LOG_PATH"] = str(work / log_name)
    env["TARGET_PORT"] = str(target_port)
    env["WORKER_NAME"] = name
    proc = subprocess.Popen(
        [sys.executable, "-B", str(Path(__file__).resolve()), "--worker", role],
        pass_fds=(sock.fileno(),),
        env=env,
    )
    sock.close()
    return _F2Worker(proc, bound_port, work / log_name, role, name)


def f2_closed_port() -> int:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


def f2_build_host(repo_root: Path, ffi_target: Path, build_dir: Path) -> Path:
    if os.uname().sysname != "Darwin":
        raise RuntimeError("full-v2 C host runner currently provides only the macOS link command")
    archive = ffi_target / "debug" / "libyone_ffi.a"
    if not archive.is_file():
        raise RuntimeError("missing debug/libyone_ffi.a under --ffi-target; build yone-ffi --lib first")
    source = repo_root / "crates" / "yone-ffi" / "tests" / "c_host" / "full_v2_flow_host.c"
    include_dir = repo_root / "crates" / "yone-ffi" / "include"
    if not source.is_file():
        raise RuntimeError("missing full_v2_flow_host.c source")
    host_path = build_dir / "full_v2_flow_host"
    command = [
        os.environ.get("CC", "cc"),
        "-std=c11", "-Wall", "-Wextra", "-Werror", "-pedantic", "-pthread",
        "-I", str(include_dir), str(source), str(archive),
        "-o", str(host_path),
        "-framework", "Security", "-framework", "CoreFoundation",
        "-framework", "SystemConfiguration", "-liconv", "-lm",
    ]
    completed = subprocess.run(command, capture_output=True, text=True)
    if completed.returncode != 0:
        raise RuntimeError("failed to compile full-v2 C driver through public yone.h")
    return host_path


def f2_exchange(host: F2HostDriver, line: str, op: str, slot: str) -> dict:
    replies = host.command(line, op)
    if slot not in replies:
        raise RuntimeError("missing full-v2 C host reply slot for " + op)
    return replies[slot]


def f2_ok(reply: dict, label: str) -> dict:
    if not isinstance(reply, dict) or reply.get("ok") is not True or "data" not in reply or "error" in reply:
        raise RuntimeError(label + " returned a non-ok full-v2 ABI envelope")
    data = reply.get("data")
    if not isinstance(data, dict):
        raise RuntimeError(label + " returned non-object data")
    return data


def f2_err(reply: dict, label: str) -> dict:
    if not isinstance(reply, dict) or reply.get("ok") is not False or "data" in reply:
        raise RuntimeError(label + " did not return an error envelope")
    error = reply.get("error")
    if not isinstance(error, dict) or not isinstance(error.get("code"), str) or not isinstance(error.get("message"), str):
        raise RuntimeError(label + " returned a malformed error envelope")
    return error


def f2_status(host: F2HostDriver, runtime: int) -> dict:
    return f2_ok(f2_exchange(host, "STATUS {}".format(runtime), "STATUS", "status"), "runtime.status")


def f2_conserved(stats: dict) -> bool:
    accepted = stats.get("accepted", 0)
    active = stats.get("active", 0)
    direct = stats.get("direct", 0)
    proxied = stats.get("proxied", 0)
    rejected = stats.get("rejected", 0)
    unsupported = stats.get("unsupported", 0)
    failed = stats.get("failed", 0)
    cancelled = stats.get("cancelled", 0)
    return accepted == active + direct + proxied + rejected + unsupported + failed + cancelled


def f2_breakdown(stats: dict, section: str, name: str) -> dict:
    zeros = {"sessions": 0, "succeeded": 0, "failed": 0, "unsupported": 0, "cancelled": 0, "bytes_up": 0, "bytes_down": 0}
    container = stats.get(section)
    if not isinstance(container, dict):
        return zeros
    entry = container.get(name)
    if not isinstance(entry, dict):
        return zeros
    return entry


def f2_expect_breakdowns(status: dict, nodes: dict, protocols: dict, groups: dict, label: str) -> None:
    stats = status.get("stats") if isinstance(status.get("stats"), dict) else {}
    for name, wanted in nodes.items():
        actual = f2_breakdown(stats, "by_node", name)
        for field, value in wanted.items():
            if actual.get(field, 0) != value:
                raise RuntimeError("{}: by_node[{}].{}={} expected {}".format(label, name, field, actual.get(field, 0), value))
    for name, wanted in protocols.items():
        actual = f2_breakdown(stats, "by_protocol", name)
        for field, value in wanted.items():
            if actual.get(field, 0) != value:
                raise RuntimeError("{}: by_protocol[{}].{}={} expected {}".format(label, name, field, actual.get(field, 0), value))
    for name, wanted in groups.items():
        actual = f2_breakdown(stats, "by_group", name)
        for field, value in wanted.items():
            if actual.get(field, 0) != value:
                raise RuntimeError("{}: by_group[{}].{}={} expected {}".format(label, name, field, actual.get(field, 0), value))


def f2_mismatch(status: dict, counts: dict, expected: dict):
    if status.get("state") != "running":
        return "state={}".format(status.get("state"))
    if status.get("generation") != expected.get("generation"):
        return "generation={} expected {}".format(status.get("generation"), expected.get("generation"))
    stats = status.get("stats") if isinstance(status.get("stats"), dict) else {}
    for field, value in expected["stats"].items():
        actual = stats.get(field, 0)
        if actual != value:
            return "stats.{}={} expected {}".format(field, actual, value)
    for key, value in expected["requests"].items():
        actual = counts[key]["requests"]
        if actual != value:
            return "{}.requests={} expected {}".format(key, actual, value)
    for key, value in expected["accepts"].items():
        actual = counts[key]["accepts"]
        if actual != value:
            return "{}.accepts={} expected {}".format(key, actual, value)
    for key, summary in counts.items():
        if summary["active"] != 0:
            return "{}.active={} expected 0".format(key, summary["active"])
    return None


def f2_wait_state(host: F2HostDriver, runtime: int, logs: dict, expected: dict, label: str, timeout: float = 10.0) -> tuple:
    deadline = time.monotonic() + timeout
    last_mismatch = "no poll completed"
    while time.monotonic() < deadline:
        status = f2_status(host, runtime)
        counts = f2_counts(logs)
        mismatch = f2_mismatch(status, counts, expected)
        if mismatch is None:
            return status, counts
        last_mismatch = mismatch
        time.sleep(0.05)
    raise RuntimeError("timed out waiting for {}: {}".format(label, last_mismatch))


def f2_curl(curl: str, curl_env: dict, work: Path, label: str, inbound: str, mixed: str, url: str) -> dict:
    header_path = work / (label + ".headers")
    body_path = work / (label + ".body")
    command = [
        curl, "-sS", "--max-time", "8", "--noproxy", "",
        "--dump-header", str(header_path), "--output", str(body_path),
        "--write-out", "%{http_code} %{size_download} %{time_total}",
    ]
    if inbound == "plain-http":
        command += ["--proxy", "http://" + mixed, url]
    elif inbound == "http-connect":
        command += ["--proxytunnel", "--proxy", "http://" + mixed, url]
    elif inbound == "socks5":
        command += ["--socks5-hostname", mixed, url]
    else:
        raise RuntimeError("unknown synthetic inbound mode")
    completed = subprocess.run(command, env=curl_env, capture_output=True, text=True, timeout=15)
    return f2_parse_curl(completed, header_path, body_path)


def f2_parse_curl(completed, header_path: Path, body_path: Path) -> dict:
    headers_text = header_path.read_text(encoding="latin-1") if header_path.exists() else ""
    header_lines = headers_text.splitlines()
    response_status_lines = [line for line in header_lines if line.startswith("HTTP/")]
    first_response_line = response_status_lines[-1] if response_status_lines else (header_lines[0] if header_lines else "")
    tunnel_response_line = response_status_lines[0] if len(response_status_lines) > 1 else ""
    body = body_path.read_bytes() if body_path.exists() else b""
    metrics = completed.stdout.strip().split()
    http_code = metrics[0] if len(metrics) >= 1 else ""
    size_download = int(metrics[1]) if len(metrics) >= 2 and metrics[1].isdigit() else len(body)
    elapsed = metrics[2] if len(metrics) >= 3 else ""
    stderr_first = ""
    if completed.stderr.strip():
        stderr_first = completed.stderr.strip().splitlines()[0][:160]
    return {
        "curl_exit": completed.returncode,
        "http_code": http_code,
        "size_download": size_download,
        "time_total": elapsed,
        "first_response_line": first_response_line,
        "tunnel_response_line": tunnel_response_line,
        "response_status_lines": response_status_lines,
        "body_text": body.decode("utf-8", "replace"),
        "stderr_first_line": stderr_first,
    }


def f2_curl_direct(curl: str, curl_env: dict, work: Path, label: str, url: str) -> dict:
    """Client request that stays outside the proxy.

    No --proxy/--proxytunnel/--socks5 argument is passed and --noproxy '*'
    disables every system proxy, so the request reaches the target directly.
    """
    header_path = work / (label + ".headers")
    body_path = work / (label + ".body")
    command = [
        curl, "-sS", "--max-time", "8", "--noproxy", "*",
        "--dump-header", str(header_path), "--output", str(body_path),
        "--write-out", "%{http_code} %{size_download} %{time_total}",
        url,
    ]
    completed = subprocess.run(command, env=curl_env, capture_output=True, text=True, timeout=15)
    result = f2_parse_curl(completed, header_path, body_path)
    result["proxy_arguments"] = [
        item for item in command
        if item.startswith("--proxy") or item.startswith("--proxytunnel") or item.startswith("--socks5")
    ]
    return result


def run_full_v2(args: argparse.Namespace) -> int:
    curl = args.curl or shutil.which("curl") or ("/usr/bin/curl" if Path("/usr/bin/curl").exists() else None)
    if not curl:
        raise RuntimeError("curl is required for this real-client closed-loop check")
    repo_root = Path(__file__).resolve().parent.parent
    curl_env = os.environ.copy()
    for name in F2_PROXY_ENV:
        curl_env.pop(name, None)
    curl_version = subprocess.run([curl, "--version"], check=True, capture_output=True, text=True).stdout.splitlines()[0]

    with tempfile.TemporaryDirectory(prefix="yone-f2-closed-loop-") as tmp:
        work = Path(tmp)
        host_build_dir = args.host_build_dir if args.host_build_dir is not None else (work / "host-build")
        host_build_dir.mkdir(parents=True, exist_ok=True)
        host_path = f2_build_host(repo_root, args.ffi_target, host_build_dir)
        workers = []
        host = None
        try:
            http_origin = f2_start_worker(work, "f2-origin", "origin-http.jsonl", 0, "origin-http")
            workers.append(http_origin)
            socks_origin = f2_start_worker(work, "f2-origin", "origin-socks.jsonl", 0, "origin-socks")
            workers.append(socks_origin)
            direct_origin = f2_start_worker(work, "f2-origin", "origin-direct.jsonl", 0, "origin-direct")
            workers.append(direct_origin)
            same_origin = f2_start_worker(work, "f2-origin", "origin-same.jsonl", 0, "origin-same")
            workers.append(same_origin)
            http_upstream = f2_start_worker(work, "f2-http", "upstream-http.jsonl", http_origin.port, "upstream-http")
            workers.append(http_upstream)
            socks_upstream = f2_start_worker(work, "f2-socks", "upstream-socks.jsonl", socks_origin.port, "upstream-socks")
            workers.append(socks_upstream)
            standby_http = f2_start_worker(work, "f2-http", "standby-http.jsonl", http_origin.port, "standby-http")
            workers.append(standby_http)
            offline_port = f2_closed_port()
            restored_log = work / "upstream-http-restored.jsonl"
            logs = {
                "origin-http": (http_origin.log_path, "origin"),
                "origin-socks": (socks_origin.log_path, "origin"),
                "origin-direct": (direct_origin.log_path, "origin"),
                "origin-same": (same_origin.log_path, "origin"),
                "upstream-http": (http_upstream.log_path, "http"),
                "upstream-socks": (socks_upstream.log_path, "socks"),
                "standby-http": (standby_http.log_path, "http"),
                "upstream-http-restored": (restored_log, "http"),
            }

            config_v1 = work / "f2-config-v1.yaml"
            config_v1.write_text(
                f2_make_config(http_upstream.port, socks_upstream.port, standby_http.port, offline_port, same_origin.port),
                encoding="utf-8",
            )
            os.chmod(config_v1, 0o600)
            config_v2 = work / "f2-config-v2.yaml"
            config_v2.write_text(
                f2_make_config(http_upstream.port, socks_upstream.port, standby_http.port, offline_port, same_origin.port, reload_extra=True),
                encoding="utf-8",
            )
            os.chmod(config_v2, 0o600)
            bad_syntax = work / "f2-reload-bad-syntax.yaml"
            bad_syntax.write_text(
                "yone-profile: full-v2\nmode: rule\nmixed-port: 0\nbind-address: 127.0.0.1\n"
                "log-level: info\nrules: [yone-f2-reload-secret-marker\n",
                encoding="utf-8",
            )
            os.chmod(bad_syntax, 0o600)
            bad_immutable = work / "f2-reload-bad-immutable.yaml"
            base_text = config_v1.read_text(encoding="utf-8")
            bad_immutable.write_text(base_text.replace("mixed-port: 0", "mixed-port: 1", 1), encoding="utf-8")
            os.chmod(bad_immutable, 0o600)

            host = F2HostDriver(host_path)
            caps = f2_ok(f2_exchange(host, "CAPS", "CAPS", "caps"), "core.capabilities")
            full_caps = caps.get("full_v2") if isinstance(caps.get("full_v2"), dict) else {}
            if caps.get("abi_version") != 1 or full_caps.get("profile") != "full-v2" or full_caps.get("opt_in") is not True:
                raise RuntimeError("core.capabilities did not advertise opt-in full-v2")
            create_data = f2_ok(f2_exchange(host, "CREATE " + str(config_v1), "CREATE", "create"), "runtime.create")
            runtime = create_data.get("runtime")
            if not isinstance(runtime, int):
                raise RuntimeError("runtime.create did not return an integer runtime id")
            start_data = f2_ok(f2_exchange(host, "START {}".format(runtime), "START", "start"), "runtime.start")
            if start_data.get("state") != "running" or not isinstance(start_data.get("mixed_address"), str):
                raise RuntimeError("runtime.start did not expose a running loopback mixed address")
            mixed = start_data["mixed_address"]
            if not mixed.startswith("127.0.0.1:"):
                raise RuntimeError("runtime.start returned a non-loopback mixed address")

            expected = {
                "generation": 1,
                "stats": {
                    "accepted": 0, "active": 0, "direct": 0, "proxied": 0,
                    "failed": 0, "named_failed": 0, "rejected": 0, "unsupported": 0, "cancelled": 0,
                },
                "requests": {key: 0 for key in logs},
                "accepts": {key: 0 for key in logs},
            }
            select_http = f2_ok(
                f2_exchange(host, "SELECT {} Manual node-http".format(runtime), "SELECT", "select"),
                "runtime.select_group initial",
            )
            if (
                select_http.get("group") != "Manual"
                or select_http.get("previous") is not None
                or select_http.get("selected") != "node-http"
                or select_http.get("generation") != 1
            ):
                raise RuntimeError("initial manual selection receipt mismatch")
            groups_initial = f2_ok(
                f2_exchange(host, "GROUPS {}".format(runtime), "GROUPS", "groups"),
                "runtime.groups initial",
            )
            if groups_initial.get("selections") != {"Manual": "node-http"} or groups_initial.get("generation") != 1:
                raise RuntimeError("initial runtime.groups mismatch")
            initial_status, initial_counts = f2_wait_state(host, runtime, logs, expected, "full-v2 started")

            normal_scenarios = []

            def success_request(label, inbound, domain, port, path, origin_key, origin_name, upstream_key, upstream_kind, selected_node):
                before_status = f2_status(host, runtime)
                before_stats = before_status.get("stats") if isinstance(before_status.get("stats"), dict) else {}
                before_counts = f2_counts(logs)
                url = "http://{}:{}{}".format(domain, port, path)
                result = f2_curl(curl, curl_env, work, label, inbound, mixed, url)
                marker = "YONE-F2-ORIGIN name={} path={}".format(origin_name, path)
                if result["curl_exit"] != 0 or result["http_code"] != "200" or marker not in result["body_text"]:
                    raise RuntimeError(
                        "success scenario failed for {} via {}: rc={} code={}".format(
                            label, inbound, result["curl_exit"], result["http_code"]
                        )
                    )
                if result["first_response_line"].strip() != "HTTP/1.1 200 OK":
                    raise RuntimeError("success scenario response first line mismatch for " + label)
                expected["stats"]["accepted"] += 1
                expected["stats"]["proxied"] += 1
                expected["requests"][origin_key] += 1
                expected["accepts"][origin_key] += 1
                expected["requests"][upstream_key] += 1
                expected["accepts"][upstream_key] += 1
                status, counts = f2_wait_state(host, runtime, logs, expected, "success " + label)
                after_stats = status.get("stats") if isinstance(status.get("stats"), dict) else {}
                if (
                    after_stats.get("bytes_up", 0) <= before_stats.get("bytes_up", 0)
                    or after_stats.get("bytes_down", 0) <= before_stats.get("bytes_down", 0)
                ):
                    raise RuntimeError("runtime byte counters did not advance for " + label)
                origin_path = logs[origin_key][0]
                upstream_path = logs[upstream_key][0]
                origin_rec = f2_last_event(origin_path, "first_request")
                respond_rec = f2_last_event(origin_path, "respond")
                upstream_first = f2_last_event(upstream_path, "first_packet")
                tunnel_rec = f2_last_event(upstream_path, "tunnel")
                if origin_rec is None or respond_rec is None or upstream_first is None or tunnel_rec is None:
                    raise RuntimeError("missing hop records for " + label)
                if origin_rec.get("path") != path:
                    raise RuntimeError("origin path record mismatch for " + label)
                if not str(origin_rec.get("host", "")).startswith(domain):
                    raise RuntimeError("origin host record mismatch for " + label)
                authority = "{}:{}".format(domain, port)
                hop_up_delta = counts[upstream_key]["bytes_up"] - before_counts[upstream_key]["bytes_up"]
                hop_down_delta = counts[upstream_key]["bytes_down"] - before_counts[upstream_key]["bytes_down"]
                hop = {
                    "upstream_worker": upstream_key,
                    "first_packet": {
                        "request_line": upstream_first.get("request_line"),
                        "authority": upstream_first.get("authority"),
                        "authenticated": upstream_first.get("authenticated"),
                        "head_bytes": upstream_first.get("head_bytes"),
                    },
                    "tunnel_response_first_line": tunnel_rec.get("response_first_line"),
                    "bytes_up": hop_up_delta,
                    "bytes_down": hop_down_delta,
                    "bytes_up_total": counts[upstream_key]["bytes_up"],
                    "bytes_down_total": counts[upstream_key]["bytes_down"],
                    "active_after": counts[upstream_key]["active"],
                }
                if upstream_kind == "http":
                    if upstream_first.get("authenticated") is not True or upstream_first.get("authority") != authority:
                        raise RuntimeError("HTTP upstream did not observe authenticated preserved authority for " + label)
                    if tunnel_rec.get("response_first_line") != "HTTP/1.1 200 Connection Established":
                        raise RuntimeError("HTTP upstream tunnel response first line mismatch for " + label)
                    hop["first_packet"]["response_first_line"] = "HTTP/1.1 200 Connection Established"
                else:
                    auth_rec = f2_last_event(upstream_path, "auth")
                    request_rec = f2_last_event(upstream_path, "request")
                    if auth_rec is None or auth_rec.get("authenticated") is not True:
                        raise RuntimeError("SOCKS5 upstream auth record mismatch for " + label)
                    if (
                        request_rec is None
                        or request_rec.get("authenticated") is not True
                        or request_rec.get("authority") != authority
                    ):
                        raise RuntimeError("SOCKS5 upstream request record mismatch for " + label)
                    if request_rec.get("command") != 1 or request_rec.get("reserved") != 0:
                        raise RuntimeError("SOCKS5 upstream command/reserved mismatch for " + label)
                    hop["first_packet"]["greeting_hex"] = upstream_first.get("greeting_hex")
                    hop["first_packet"]["methods"] = upstream_first.get("methods")
                    hop["socks_request"] = {
                        "authority": request_rec.get("authority"),
                        "atyp": request_rec.get("atyp"),
                        "command": request_rec.get("command"),
                        "reserved": request_rec.get("reserved"),
                        "authenticated": request_rec.get("authenticated"),
                    }
                if (
                    hop_up_delta != origin_rec.get("head_bytes")
                    or hop_down_delta != respond_rec.get("response_bytes")
                ):
                    raise RuntimeError(
                        "per-hop byte mismatch for {}: upstream_up={} origin_head={} upstream_down={} origin_response={}".format(
                            label,
                            hop_up_delta,
                            origin_rec.get("head_bytes"),
                            hop_down_delta,
                            respond_rec.get("response_bytes"),
                        )
                    )
                if not f2_conserved(after_stats):
                    raise RuntimeError("full-v2 stats not conserved after " + label)
                record = {
                    "label": label,
                    "inbound": inbound,
                    "selected_node": selected_node,
                    "upstream_type": upstream_kind,
                    "target_domain": domain,
                    "target_port": port,
                    "request_path": path,
                    "client_first_response_line": result["first_response_line"],
                    "client_tunnel_response_line": result["tunnel_response_line"],
                    "client_response_status_lines": result["response_status_lines"],
                    "client_http_code": result["http_code"],
                    "client_body_bytes": result["size_download"],
                    "client_curl_exit": result["curl_exit"],
                    "upstream_hop": hop,
                    "origin_hop": {
                        "origin": origin_name,
                        "request_line": origin_rec.get("request_line"),
                        "path": origin_rec.get("path"),
                        "host": origin_rec.get("host"),
                        "head_bytes": origin_rec.get("head_bytes"),
                        "response_bytes": respond_rec.get("response_bytes"),
                        "body_bytes": respond_rec.get("body_bytes"),
                        "active_after": counts[origin_key]["active"],
                    },
                    "runtime_stats": {
                        "generation": status.get("generation"),
                        "accepted": after_stats.get("accepted"),
                        "active": after_stats.get("active"),
                        "proxied": after_stats.get("proxied"),
                        "direct": after_stats.get("direct"),
                        "failed": after_stats.get("failed"),
                        "named_failed": after_stats.get("named_failed", 0),
                        "bytes_up": after_stats.get("bytes_up"),
                        "bytes_down": after_stats.get("bytes_down"),
                    },
                    "release": {
                        "runtime_active_zero": after_stats.get("active") == 0,
                        "upstream_active_zero": counts[upstream_key]["active"] == 0,
                        "origin_active_zero": counts[origin_key]["active"] == 0,
                    },
                }
                return status, counts, record

            offline_failure_records = []

            def failure_request(label, inbound, domain, port, path, selected_node, category):
                before_status = f2_status(host, runtime)
                before_stats = before_status.get("stats") if isinstance(before_status.get("stats"), dict) else {}
                before_node = f2_breakdown(before_stats, "by_node", selected_node)
                before_group = f2_breakdown(before_stats, "by_group", "Manual")
                url = "http://{}:{}{}".format(domain, port, path)
                result = f2_curl(curl, curl_env, work, label, inbound, mixed, url)
                explicit = result["curl_exit"] != 0 or (
                    result["http_code"].isdigit() and int(result["http_code"]) >= 400
                )
                if not explicit:
                    raise RuntimeError(
                        "offline-selected request did not fail explicitly for {} via {}: rc={} code={}".format(
                            label, inbound, result["curl_exit"], result["http_code"]
                        )
                    )
                if "YONE-F2-ORIGIN" in result["body_text"]:
                    raise RuntimeError("offline-selected request reached an origin for " + label)
                expected["stats"]["accepted"] += 1
                expected["stats"]["failed"] += 1
                expected["stats"]["named_failed"] += 1
                status, counts = f2_wait_state(host, runtime, logs, expected, "failure " + label)
                after_stats = status.get("stats") if isinstance(status.get("stats"), dict) else {}
                after_node = f2_breakdown(after_stats, "by_node", selected_node)
                after_group = f2_breakdown(after_stats, "by_group", "Manual")
                if after_node.get("failed", 0) != before_node.get("failed", 0) + 1:
                    raise RuntimeError("selected node failure counter did not advance for " + label)
                if after_group.get("failed", 0) != before_group.get("failed", 0) + 1:
                    raise RuntimeError("select group failure counter did not advance for " + label)
                standby_entry = f2_breakdown(after_stats, "by_node", "node-standby-http")
                if standby_entry.get("sessions", 0) != 0:
                    raise RuntimeError("standby node was contacted during failure " + label)
                if not f2_conserved(after_stats):
                    raise RuntimeError("full-v2 stats not conserved after " + label)
                record = {
                    "label": label,
                    "category": category,
                    "inbound": inbound,
                    "selected_node": selected_node,
                    "target_domain": domain,
                    "target_port": port,
                    "request_path": path,
                    "curl_exit": result["curl_exit"],
                    "http_code": result["http_code"],
                    "first_response_line": result["first_response_line"],
                    "explicit_failure": True,
                    "origin_body_observed": False,
                    "selected_node_by_node": after_node,
                    "group_Manual": after_group,
                    "standby_node_sessions": standby_entry.get("sessions", 0),
                    "runtime_stats": {
                        "accepted": after_stats.get("accepted"),
                        "active": after_stats.get("active"),
                        "direct": after_stats.get("direct"),
                        "proxied": after_stats.get("proxied"),
                        "failed": after_stats.get("failed"),
                        "named_failed": after_stats.get("named_failed", 0),
                    },
                    "all_worker_requests_and_accepts": f2_hop_counts(counts),
                    "all_source_and_standby_unchanged": True,
                }
                offline_failure_records.append(record)
                return status, counts, record

            direct_records = []

            def direct_request(label, path):
                url = "http://127.0.0.1:{}{}".format(direct_origin.port, path)
                result = f2_curl(curl, curl_env, work, label, "plain-http", mixed, url)
                marker = "YONE-F2-ORIGIN name=origin-direct path={}".format(path)
                if result["curl_exit"] != 0 or result["http_code"] != "200" or marker not in result["body_text"]:
                    raise RuntimeError(
                        "direct control failed for {}: rc={} code={}".format(label, result["curl_exit"], result["http_code"])
                    )
                expected["stats"]["accepted"] += 1
                expected["stats"]["direct"] += 1
                expected["requests"]["origin-direct"] += 1
                expected["accepts"]["origin-direct"] += 1
                status, counts = f2_wait_state(host, runtime, logs, expected, "direct " + label)
                after_stats = status.get("stats") if isinstance(status.get("stats"), dict) else {}
                origin_rec = f2_last_event(logs["origin-direct"][0], "first_request")
                if origin_rec is None or origin_rec.get("path") != path:
                    raise RuntimeError("direct origin observation mismatch for " + label)
                if not f2_conserved(after_stats):
                    raise RuntimeError("full-v2 stats not conserved after direct " + label)
                record = {
                    "label": label,
                    "target": "127.0.0.1:{}".format(direct_origin.port),
                    "request_path": path,
                    "curl_exit": result["curl_exit"],
                    "http_code": result["http_code"],
                    "first_response_line": result["first_response_line"],
                    "origin_hop": {
                        "origin": "origin-direct",
                        "request_line": origin_rec.get("request_line"),
                        "path": origin_rec.get("path"),
                        "host": origin_rec.get("host"),
                        "head_bytes": origin_rec.get("head_bytes"),
                    },
                    "runtime_stats": {
                        "accepted": after_stats.get("accepted"),
                        "active": after_stats.get("active"),
                        "direct": after_stats.get("direct"),
                        "proxied": after_stats.get("proxied"),
                        "failed": after_stats.get("failed"),
                    },
                    "direct_origin_active_after": counts["origin-direct"]["active"],
                }
                direct_records.append(record)
                return status, counts, record

            # Same-target contrast helpers. One 127.0.0.1:port origin is
            # used for both paths: a client request that stays outside the
            # proxy, and a request for the very same address and port that
            # enters Yone and is routed by rule into the Manual group.
            def same_origin_counts():
                return f2_counts(logs)["origin-same"]

            def same_target_direct_probe(label, path):
                url = "http://127.0.0.1:{}{}".format(same_origin.port, path)
                before_counts = same_origin_counts()
                before_status = f2_status(host, runtime)
                before_stats = before_status.get("stats") if isinstance(before_status.get("stats"), dict) else {}
                result = f2_curl_direct(curl, curl_env, work, label, url)
                after_counts = same_origin_counts()
                after_status = f2_status(host, runtime)
                after_stats = after_status.get("stats") if isinstance(after_status.get("stats"), dict) else {}
                marker = "YONE-F2-ORIGIN name=origin-same path={}".format(path)
                if result["curl_exit"] != 0 or result["http_code"] != "200" or marker not in result["body_text"]:
                    raise RuntimeError(
                        "direct probe failed for {}: rc={} code={}".format(
                            label, result["curl_exit"], result["http_code"]
                        )
                    )
                if result["proxy_arguments"]:
                    raise RuntimeError("direct probe for {} used a proxy argument".format(label))
                if after_counts["requests"] != before_counts["requests"] + 1:
                    raise RuntimeError("direct probe did not add one origin request for " + label)
                if after_counts["accepts"] != before_counts["accepts"] + 1:
                    raise RuntimeError("direct probe did not add one origin accept for " + label)
                for field in ("accepted", "direct", "proxied", "failed", "named_failed"):
                    if after_stats.get(field) != before_stats.get(field):
                        raise RuntimeError(
                            "direct probe reached the proxy for {}: stats.{} moved".format(label, field)
                        )
                expected["requests"]["origin-same"] += 1
                expected["accepts"]["origin-same"] += 1
                f2_wait_state(host, runtime, logs, expected, "direct probe " + label)
                return {
                    "label": label,
                    "probe": "outside-proxy-direct",
                    "target": "127.0.0.1:{}".format(same_origin.port),
                    "request_path": path,
                    "curl_exit": result["curl_exit"],
                    "http_code": result["http_code"],
                    "first_response_line": result["first_response_line"],
                    "body_marker": marker,
                    "origin_counts_before": {
                        "requests": before_counts["requests"],
                        "accepts": before_counts["accepts"],
                    },
                    "origin_counts_after": {
                        "requests": after_counts["requests"],
                        "accepts": after_counts["accepts"],
                    },
                    "origin_delta": {"requests": 1, "accepts": 1},
                    "runtime_accepted_before": before_stats.get("accepted"),
                    "runtime_accepted_after": after_stats.get("accepted"),
                    "entered_proxy": False,
                    "client_command_policy": "curl --noproxy '*' without --proxy/--proxytunnel/--socks5",
                    "client_proxy_arguments": result["proxy_arguments"],
                }

            def same_target_offline_failure(label, path):
                url = "http://127.0.0.1:{}{}".format(same_origin.port, path)
                before_counts = f2_counts(logs)
                before_status = f2_status(host, runtime)
                before_stats = before_status.get("stats") if isinstance(before_status.get("stats"), dict) else {}
                before_node = f2_breakdown(before_stats, "by_node", "node-offline-http")
                before_group = f2_breakdown(before_stats, "by_group", "Manual")
                result = f2_curl(curl, curl_env, work, label, "plain-http", mixed, url)
                after_counts = f2_counts(logs)
                after_status = f2_status(host, runtime)
                after_stats = after_status.get("stats") if isinstance(after_status.get("stats"), dict) else {}
                explicit = result["curl_exit"] != 0 or (
                    result["http_code"].isdigit() and int(result["http_code"]) >= 400
                )
                if not explicit:
                    raise RuntimeError(
                        "same-target request did not fail explicitly for {}: rc={} code={}".format(
                            label, result["curl_exit"], result["http_code"]
                        )
                    )
                if result["curl_exit"] == 28:
                    raise RuntimeError("same-target request timed out instead of failing for " + label)
                try:
                    elapsed = float(result["time_total"])
                except (TypeError, ValueError):
                    elapsed = -1.0
                if elapsed < 0.0 or elapsed >= 5.0:
                    raise RuntimeError("same-target request did not fail fast for {}: {}s".format(label, elapsed))
                if "YONE-F2-ORIGIN" in result["body_text"]:
                    raise RuntimeError("same-target request reached the origin for " + label)
                if after_counts["origin-same"]["requests"] != before_counts["origin-same"]["requests"]:
                    raise RuntimeError("origin received a request during the offline-node attempt " + label)
                if after_counts["origin-same"]["accepts"] != before_counts["origin-same"]["accepts"]:
                    raise RuntimeError("origin accepted a connection during the offline-node attempt " + label)
                if after_counts["standby-http"]["accepts"] != before_counts["standby-http"]["accepts"]:
                    raise RuntimeError("standby node was contacted during the offline-node attempt " + label)
                if after_counts["standby-http"]["requests"] != before_counts["standby-http"]["requests"]:
                    raise RuntimeError("standby node saw a request during the offline-node attempt " + label)
                for field in ("direct", "proxied"):
                    if after_stats.get(field) != before_stats.get(field):
                        raise RuntimeError(
                            "runtime stats.{} moved during the offline-node attempt {}".format(field, label)
                        )
                if after_stats.get("accepted") != before_stats.get("accepted") + 1:
                    raise RuntimeError("runtime stats.accepted did not advance by one for " + label)
                if after_stats.get("failed") != before_stats.get("failed") + 1:
                    raise RuntimeError("runtime stats.failed did not advance by one for " + label)
                if after_stats.get("named_failed", 0) != before_stats.get("named_failed", 0) + 1:
                    raise RuntimeError("runtime stats.named_failed did not advance by one for " + label)
                after_node = f2_breakdown(after_stats, "by_node", "node-offline-http")
                if after_node.get("sessions", 0) != before_node.get("sessions", 0) + 1:
                    raise RuntimeError("offline node session counter did not advance for " + label)
                if after_node.get("failed", 0) != before_node.get("failed", 0) + 1:
                    raise RuntimeError("offline node failure counter did not advance for " + label)
                standby_entry = f2_breakdown(after_stats, "by_node", "node-standby-http")
                if standby_entry.get("sessions", 0) != 0:
                    raise RuntimeError("standby node session recorded during the offline-node attempt " + label)
                after_group = f2_breakdown(after_stats, "by_group", "Manual")
                if after_group.get("failed", 0) != before_group.get("failed", 0) + 1:
                    raise RuntimeError("select group failure counter did not advance for " + label)
                if not f2_conserved(after_stats):
                    raise RuntimeError("full-v2 stats not conserved after " + label)
                expected["stats"]["accepted"] += 1
                expected["stats"]["failed"] += 1
                expected["stats"]["named_failed"] += 1
                f2_wait_state(host, runtime, logs, expected, "same-target offline failure " + label)
                return {
                    "label": label,
                    "category": "same-target-offline-node",
                    "inbound": "plain-http",
                    "selected_node": "node-offline-http",
                    "target": "127.0.0.1:{}".format(same_origin.port),
                    "request_path": path,
                    "curl_exit": result["curl_exit"],
                    "http_code": result["http_code"],
                    "first_response_line": result["first_response_line"],
                    "response_status_lines": result["response_status_lines"],
                    "stderr_first_line": result["stderr_first_line"],
                    "time_total": result["time_total"],
                    "explicit_failure": True,
                    "timed_out": False,
                    "origin_body_observed": False,
                    "origin_counts_before": {
                        "requests": before_counts["origin-same"]["requests"],
                        "accepts": before_counts["origin-same"]["accepts"],
                    },
                    "origin_counts_after": {
                        "requests": after_counts["origin-same"]["requests"],
                        "accepts": after_counts["origin-same"]["accepts"],
                    },
                    "origin_delta": {"requests": 0, "accepts": 0},
                    "standby_counts_before": {
                        "requests": before_counts["standby-http"]["requests"],
                        "accepts": before_counts["standby-http"]["accepts"],
                    },
                    "standby_counts_after": {
                        "requests": after_counts["standby-http"]["requests"],
                        "accepts": after_counts["standby-http"]["accepts"],
                    },
                    "standby_delta": {"requests": 0, "accepts": 0},
                    "selected_node_by_node": after_node,
                    "group_Manual": after_group,
                    "standby_node_sessions": standby_entry.get("sessions", 0),
                    "runtime_stats_before": {
                        "accepted": before_stats.get("accepted"),
                        "active": before_stats.get("active"),
                        "direct": before_stats.get("direct"),
                        "proxied": before_stats.get("proxied"),
                        "failed": before_stats.get("failed"),
                        "named_failed": before_stats.get("named_failed", 0),
                    },
                    "runtime_stats": {
                        "accepted": after_stats.get("accepted"),
                        "active": after_stats.get("active"),
                        "direct": after_stats.get("direct"),
                        "proxied": after_stats.get("proxied"),
                        "failed": after_stats.get("failed"),
                        "named_failed": after_stats.get("named_failed", 0),
                    },
                    "runtime_direct_delta": after_stats.get("direct", 0) - before_stats.get("direct", 0),
                    "runtime_proxied_delta": after_stats.get("proxied", 0) - before_stats.get("proxied", 0),
                }

            # Six success combinations: three inbounds through HTTP upstream,
            # then the same runtime is switched to the SOCKS5 upstream and the
            # three inbounds are repeated.
            success_combinations = []
            switch = None
            http_specs = (
                ("f2-http-plain-http", "plain-http", "/f2-http-plain-http"),
                ("f2-http-connect-http", "http-connect", "/f2-http-connect-http"),
                ("f2-http-socks5-http", "socks5", "/f2-http-socks5-http"),
            )
            for label, inbound, path in http_specs:
                _, _, rec = success_request(
                    label, inbound, "target-http.yone.test", http_origin.port, path,
                    "origin-http", "origin-http", "upstream-http", "http", "node-http",
                )
                success_combinations.append(rec)
            status_after_http, counts_after_http = f2_wait_state(host, runtime, logs, expected, "after HTTP combinations")
            f2_expect_breakdowns(
                status_after_http,
                {
                    "node-http": {"sessions": 3, "succeeded": 3, "failed": 0},
                    "node-socks": {"sessions": 0, "succeeded": 0, "failed": 0},
                    "node-standby-http": {"sessions": 0, "succeeded": 0, "failed": 0},
                    "node-offline-http": {"sessions": 0, "succeeded": 0, "failed": 0},
                    "node-offline-socks": {"sessions": 0, "succeeded": 0, "failed": 0},
                },
                {"http": {"sessions": 3, "succeeded": 3, "failed": 0}, "socks5": {"sessions": 0, "succeeded": 0, "failed": 0}},
                {"Manual": {"sessions": 3, "succeeded": 3, "failed": 0}},
                "after HTTP combinations",
            )
            select_socks = f2_ok(
                f2_exchange(host, "SELECT {} Manual node-socks".format(runtime), "SELECT", "select"),
                "runtime.select_group HTTP to SOCKS switch",
            )
            if (
                select_socks.get("previous") != "node-http"
                or select_socks.get("selected") != "node-socks"
                or select_socks.get("generation") != 1
            ):
                raise RuntimeError("HTTP to SOCKS manual switch receipt mismatch")
            groups_after_switch = f2_ok(
                f2_exchange(host, "GROUPS {}".format(runtime), "GROUPS", "groups"),
                "runtime.groups after switch",
            )
            if groups_after_switch.get("selections") != {"Manual": "node-socks"} or groups_after_switch.get("generation") != 1:
                raise RuntimeError("runtime.groups after HTTP to SOCKS switch mismatch")
            status_after_switch, counts_after_switch = f2_wait_state(
                host, runtime, logs, expected, "after HTTP to SOCKS switch"
            )
            socks_specs = (
                ("f2-socks-plain-socks", "plain-http", "/f2-socks-plain-socks"),
                ("f2-socks-connect-socks", "http-connect", "/f2-socks-connect-socks"),
                ("f2-socks-socks5-socks", "socks5", "/f2-socks-socks5-socks"),
            )
            for label, inbound, path in socks_specs:
                _, _, rec = success_request(
                    label, inbound, "target-socks.yone.test", socks_origin.port, path,
                    "origin-socks", "origin-socks", "upstream-socks", "socks", "node-socks",
                )
                success_combinations.append(rec)
            status_after_socks, counts_after_socks = f2_wait_state(
                host, runtime, logs, expected, "after six success combinations"
            )
            if len(success_combinations) != 6:
                raise RuntimeError("expected exactly six success combinations")
            f2_expect_breakdowns(
                status_after_socks,
                {
                    "node-http": {"sessions": 3, "succeeded": 3, "failed": 0},
                    "node-socks": {"sessions": 3, "succeeded": 3, "failed": 0},
                    "node-standby-http": {"sessions": 0, "succeeded": 0, "failed": 0},
                    "node-offline-http": {"sessions": 0, "succeeded": 0, "failed": 0},
                    "node-offline-socks": {"sessions": 0, "succeeded": 0, "failed": 0},
                },
                {"http": {"sessions": 3, "succeeded": 3, "failed": 0}, "socks5": {"sessions": 3, "succeeded": 3, "failed": 0}},
                {"Manual": {"sessions": 6, "succeeded": 6, "failed": 0}},
                "after six success combinations",
            )
            switch = {
                "same_runtime_id": True,
                "http_stage": {
                    "selection_receipt": select_http,
                    "groups": groups_initial,
                    "worker_counts": f2_hop_counts(counts_after_http),
                    "runtime_stats": {
                        key: (status_after_http.get("stats") or {}).get(key, 0)
                        for key in ("accepted", "active", "proxied", "direct", "failed", "named_failed", "bytes_up", "bytes_down")
                    },
                },
                "switch_receipt": select_socks,
                "groups_after_switch": groups_after_switch,
                "socks_stage": {
                    "worker_counts": f2_hop_counts(counts_after_socks),
                    "runtime_stats": {
                        key: (status_after_socks.get("stats") or {}).get(key, 0)
                        for key in ("accepted", "active", "proxied", "direct", "failed", "named_failed", "bytes_up", "bytes_down")
                    },
                },
                "generation_unchanged": 1,
                "observed_counts": {
                    "origin_http": counts_after_socks["origin-http"]["requests"],
                    "origin_socks": counts_after_socks["origin-socks"]["requests"],
                    "upstream_http": counts_after_socks["upstream-http"]["requests"],
                    "upstream_socks": counts_after_socks["upstream-socks"]["requests"],
                },
            }

            # Same-target baseline: the target is reachable directly, outside
            # the proxy, before any proxy attempt is made for that address.
            same_target_baseline = same_target_direct_probe(
                "f2-same-target-direct-baseline", "/f2-same-target-direct-baseline"
            )

            # Wrong reload candidates: malformed syntax and an immutable field.
            bad_syntax_reply = f2_exchange(host, "RELOAD {} {}".format(runtime, bad_syntax), "RELOAD", "reload")
            bad_syntax_err = f2_err(bad_syntax_reply, "runtime.reload malformed")
            if bad_syntax_err.get("code") != "RELOAD_INVALID_CONFIG":
                raise RuntimeError("malformed reload error code mismatch")
            if "yone-f2-reload-secret-marker" in json.dumps(bad_syntax_reply):
                raise RuntimeError("malformed reload echoed configuration marker")
            bad_immutable_reply = f2_exchange(host, "RELOAD {} {}".format(runtime, bad_immutable), "RELOAD", "reload")
            bad_immutable_err = f2_err(bad_immutable_reply, "runtime.reload immutable")
            if bad_immutable_err.get("code") != "RELOAD_IMMUTABLE_FIELD":
                raise RuntimeError("immutable reload error code mismatch")
            status_after_bad_reload = f2_status(host, runtime)
            if status_after_bad_reload.get("generation") != 1:
                raise RuntimeError("rejected reload changed generation")
            groups_after_bad_reload = f2_ok(
                f2_exchange(host, "GROUPS {}".format(runtime), "GROUPS", "groups"),
                "runtime.groups after rejected reload",
            )
            if groups_after_bad_reload.get("generation") != 1 or groups_after_bad_reload.get("selections") != {"Manual": "node-socks"}:
                raise RuntimeError("rejected reload changed generation or selection")
            status_after_bad_settle, counts_after_bad_settle = f2_wait_state(
                host, runtime, logs, expected, "after rejected reloads"
            )
            status_bad_path, counts_bad_path, bad_path_rec = success_request(
                "f2-after-bad-reload", "plain-http", "target-socks.yone.test", socks_origin.port,
                "/f2-after-bad-reload", "origin-socks", "origin-socks", "upstream-socks", "socks", "node-socks",
            )
            wrong_reload = {
                "malformed_candidate": {
                    "code": bad_syntax_err.get("code"),
                    "message": bad_syntax_err.get("message"),
                    "config_marker_echoed": False,
                },
                "immutable_field_candidate": {
                    "code": bad_immutable_err.get("code"),
                    "message": bad_immutable_err.get("message"),
                },
                "generation_before": 1,
                "generation_after": status_bad_path.get("generation"),
                "selection_after_rejections": groups_after_bad_reload.get("selections"),
                "post_rejection_request": {
                    "label": bad_path_rec["label"],
                    "inbound": bad_path_rec["inbound"],
                    "selected_node": bad_path_rec["selected_node"],
                    "upstream_worker": bad_path_rec["upstream_hop"]["upstream_worker"],
                    "target_domain": bad_path_rec["target_domain"],
                    "request_path": bad_path_rec["request_path"],
                    "client_first_response_line": bad_path_rec["client_first_response_line"],
                    "first_packet": bad_path_rec["upstream_hop"]["first_packet"],
                },
                "path_preserved": (
                    bad_path_rec["selected_node"] == "node-socks"
                    and bad_path_rec["upstream_hop"]["upstream_worker"] == "upstream-socks"
                ),
                "worker_counts_after": f2_hop_counts(counts_bad_path),
                "runtime_stats_after": bad_path_rec["runtime_stats"],
            }

            # Valid reload, then select an offline HTTP member while the
            # 127.0.0.1 direct control still works and no source/standby is hit.
            reload_ok = f2_ok(
                f2_exchange(host, "RELOAD {} {}".format(runtime, config_v2), "RELOAD", "reload"),
                "runtime.reload valid candidate",
            )
            if reload_ok.get("previous_generation") != 1 or reload_ok.get("generation") != 2:
                raise RuntimeError("valid reload generation receipt mismatch")
            expected["generation"] = 2
            status_gen2, counts_gen2 = f2_wait_state(host, runtime, logs, expected, "after valid reload")
            if status_gen2.get("mixed_address") != mixed:
                raise RuntimeError("valid reload changed the bound listener address")
            groups_gen2 = f2_ok(
                f2_exchange(host, "GROUPS {}".format(runtime), "GROUPS", "groups"),
                "runtime.groups after valid reload",
            )
            if groups_gen2.get("generation") != 2 or groups_gen2.get("selections") != {"Manual": "node-socks"}:
                raise RuntimeError("valid reload did not retain selection at generation 2")
            select_offline = f2_ok(
                f2_exchange(host, "SELECT {} Manual node-offline-http".format(runtime), "SELECT", "select"),
                "runtime.select_group offline member",
            )
            if (
                select_offline.get("previous") != "node-socks"
                or select_offline.get("selected") != "node-offline-http"
                or select_offline.get("generation") != 2
            ):
                raise RuntimeError("offline member selection receipt mismatch")
            # Same target, same address and port: the direct recheck still
            # succeeds outside the proxy, the identical request through Yone
            # fails explicitly on the offline node, and the target stays
            # directly reachable afterwards.
            same_target_recheck_before = same_target_direct_probe(
                "f2-same-target-direct-recheck-before", "/f2-same-target-direct-recheck-before"
            )
            same_target_failure = same_target_offline_failure(
                "f2-same-target-via-offline-node", "/f2-same-target-via-offline-node"
            )
            same_target_recheck_after = same_target_direct_probe(
                "f2-same-target-direct-recheck-after", "/f2-same-target-direct-recheck-after"
            )
            same_target_contrast = {
                "target": "127.0.0.1:{}".format(same_origin.port),
                "routing_rule": "DST-PORT,{},Manual".format(same_origin.port),
                "same_address_and_port_on_both_paths": True,
                "direct_probe_method": "curl without --proxy and with --noproxy '*' (system proxy disabled)",
                "direct_probes": {
                    "baseline_before_reload": same_target_baseline,
                    "recheck_before_proxy_attempt": same_target_recheck_before,
                    "recheck_after_proxy_attempt": same_target_recheck_after,
                },
                "proxy_attempt_via_offline_node": same_target_failure,
                "origin_requests_from_direct_probes": 3,
                "origin_accepts_from_direct_probes": 3,
                "origin_delta_during_proxy_attempt": {"requests": 0, "accepts": 0},
                "standby_delta_during_proxy_attempt": {"requests": 0, "accepts": 0},
                "runtime_direct_delta_during_proxy_attempt": same_target_failure["runtime_direct_delta"],
                "target_directly_reachable_throughout": True,
                "explicit_failure_via_offline_node": True,
                "no_silent_direct_fallback": True,
                "no_backup_node_fallback": True,
                "reload_generation": 2,
                "selected_node": "node-offline-http",
                "reload_receipt": {
                    "previous_generation": reload_ok.get("previous_generation"),
                    "generation": reload_ok.get("generation"),
                },
                "offline_selection_receipt": select_offline,
            }
            counts_before_offline = f2_counts(logs)
            offline_after_reload = []
            for label, inbound, path in (
                ("f2-offline-after-reload-plain", "plain-http", "/f2-offline-after-reload-plain"),
                ("f2-offline-after-reload-socks", "socks5", "/f2-offline-after-reload-socks"),
            ):
                _, _, rec = failure_request(
                    label, inbound, "target-http.yone.test", http_origin.port, path,
                    "node-offline-http", "valid-reload-offline-node",
                )
                offline_after_reload.append(rec)
            direct_status, direct_counts, direct_rec = direct_request(
                "f2-direct-after-offline-node", "/f2-direct-after-reload"
            )
            counts_after_direct = f2_counts(logs)
            source_keys = ("origin-http", "origin-socks", "origin-same", "upstream-http", "upstream-socks", "standby-http", "upstream-http-restored")
            source_unchanged = all(
                counts_after_direct[key]["requests"] == counts_before_offline[key]["requests"]
                and counts_after_direct[key]["accepts"] == counts_before_offline[key]["accepts"]
                for key in source_keys
            )
            if not source_unchanged:
                raise RuntimeError("source or standby worker received traffic during valid-reload contrast")
            if counts_after_direct["standby-http"]["accepts"] != 0:
                raise RuntimeError("standby upstream received a connection during valid-reload contrast")
            if counts_after_direct["origin-direct"]["requests"] != counts_before_offline["origin-direct"]["requests"] + 1:
                raise RuntimeError("direct control origin request count mismatch")
            f2_expect_breakdowns(
                direct_status,
                {
                    "node-offline-http": {"sessions": 3, "succeeded": 0, "failed": 3},
                    "node-standby-http": {"sessions": 0, "succeeded": 0, "failed": 0},
                    "node-http": {"sessions": 3, "succeeded": 3, "failed": 0},
                    "node-socks": {"sessions": 4, "succeeded": 4, "failed": 0},
                },
                {"http": {"sessions": 6, "succeeded": 3, "failed": 3}, "socks5": {"sessions": 4, "succeeded": 4, "failed": 0}},
                {"Manual": {"sessions": 10, "succeeded": 7, "failed": 3}},
                "valid reload offline node contrast including the same-target offline failure",
            )
            valid_reload_contrast = {
                "reload_receipt": {
                    "previous_generation": reload_ok.get("previous_generation"),
                    "generation": reload_ok.get("generation"),
                },
                "bound_address_unchanged": True,
                "groups_after_reload": groups_gen2,
                "offline_selection_receipt": select_offline,
                "offline_attempts": offline_after_reload,
                "direct_127_0_0_1_control": direct_rec,
                "source_and_standby_worker_counts_before": f2_hop_counts(counts_before_offline),
                "source_and_standby_worker_counts_after": f2_hop_counts(counts_after_direct),
                "source_and_standby_unchanged": True,
                "standby_accepts": counts_after_direct["standby-http"]["accepts"],
                "no_direct_or_backup_fallback_for_named": True,
            }

            # Offline failure class 1: stop the live HTTP upstream; selected
            # node-http fails explicitly, then healthy node-socks recovers.
            http_upstream.stop()
            select_before_http_offline = f2_ok(
                f2_exchange(host, "SELECT {} Manual node-http".format(runtime), "SELECT", "select"),
                "runtime.select_group node-http before HTTP offline",
            )
            if select_before_http_offline.get("selected") != "node-http" or select_before_http_offline.get("generation") != 2:
                raise RuntimeError("HTTP offline selection receipt mismatch")
            attempts_http_offline = []
            for label, inbound, path in (
                ("f2-live-http-offline-plain", "plain-http", "/f2-live-http-offline-plain"),
                ("f2-live-http-offline-socks", "socks5", "/f2-live-http-offline-socks"),
            ):
                _, _, rec = failure_request(
                    label, inbound, "target-http.yone.test", http_origin.port, path,
                    "node-http", "http-upstream-offline",
                )
                attempts_http_offline.append(rec)
            select_recover_socks = f2_ok(
                f2_exchange(host, "SELECT {} Manual node-socks".format(runtime), "SELECT", "select"),
                "runtime.select_group healthy node-socks recovery",
            )
            _, _, recovery_socks_rec = success_request(
                "f2-recover-via-healthy-socks", "plain-http", "target-socks.yone.test",
                socks_origin.port, "/f2-recover-via-healthy-socks",
                "origin-socks", "origin-socks", "upstream-socks", "socks", "node-socks",
            )
            class_http_offline = {
                "class": "http-upstream-offline",
                "stopped_live_peer": "upstream-http",
                "selected_node": "node-http",
                "selection_receipt": select_before_http_offline,
                "attempts": attempts_http_offline,
                "healthy_recovery": {
                    "selection_receipt": select_recover_socks,
                    "selected_node": "node-socks",
                    "request_label": recovery_socks_rec["label"],
                    "target_domain": recovery_socks_rec["target_domain"],
                    "upstream_worker": recovery_socks_rec["upstream_hop"]["upstream_worker"],
                    "client_http_code": recovery_socks_rec["client_http_code"],
                    "first_packet": recovery_socks_rec["upstream_hop"]["first_packet"],
                    "runtime_stats": recovery_socks_rec["runtime_stats"],
                },
            }

            # Offline failure class 2: restart the HTTP upstream on its old
            # port, stop the live SOCKS5 upstream; selected node-socks fails
            # explicitly, then healthy node-http recovers.
            restored_http = f2_start_worker(
                work, "f2-http", "upstream-http-restored.jsonl", http_origin.port,
                "upstream-http-restored", port=http_upstream.port,
            )
            workers.append(restored_http)
            socks_upstream.stop()
            groups_before_socks_offline = f2_ok(
                f2_exchange(host, "GROUPS {}".format(runtime), "GROUPS", "groups"),
                "runtime.groups before SOCKS offline",
            )
            if groups_before_socks_offline.get("selections") != {"Manual": "node-socks"}:
                raise RuntimeError("SOCKS offline class expected node-socks selection")
            attempts_socks_offline = []
            for label, inbound, path in (
                ("f2-live-socks-offline-plain", "plain-http", "/f2-live-socks-offline-plain"),
                ("f2-live-socks-offline-socks", "socks5", "/f2-live-socks-offline-socks"),
            ):
                _, _, rec = failure_request(
                    label, inbound, "target-socks.yone.test", socks_origin.port, path,
                    "node-socks", "socks-upstream-offline",
                )
                attempts_socks_offline.append(rec)
            select_recover_http = f2_ok(
                f2_exchange(host, "SELECT {} Manual node-http".format(runtime), "SELECT", "select"),
                "runtime.select_group healthy node-http recovery",
            )
            _, _, recovery_http_rec = success_request(
                "f2-recover-via-healthy-http", "plain-http", "target-http.yone.test",
                http_origin.port, "/f2-recover-via-healthy-http",
                "origin-http", "origin-http", "upstream-http-restored", "http", "node-http",
            )
            class_socks_offline = {
                "class": "socks5-upstream-offline",
                "stopped_live_peer": "upstream-socks",
                "restarted_peer": {
                    "role": "upstream-http-restored",
                    "original_port_reused": True,
                },
                "selected_node": "node-socks",
                "selection_groups": groups_before_socks_offline,
                "attempts": attempts_socks_offline,
                "healthy_recovery": {
                    "selection_receipt": select_recover_http,
                    "selected_node": "node-http",
                    "request_label": recovery_http_rec["label"],
                    "target_domain": recovery_http_rec["target_domain"],
                    "upstream_worker": recovery_http_rec["upstream_hop"]["upstream_worker"],
                    "client_http_code": recovery_http_rec["client_http_code"],
                    "first_packet": recovery_http_rec["upstream_hop"]["first_packet"],
                    "runtime_stats": recovery_http_rec["runtime_stats"],
                },
            }

            final_status_before_stop = f2_status(host, runtime)
            counts_before_stop = f2_counts(logs)
            if any(value["active"] != 0 for value in counts_before_stop.values()):
                raise RuntimeError("a loopback worker still had an active connection before stop")
            if not f2_conserved(final_status_before_stop.get("stats") or {}):
                raise RuntimeError("full-v2 final stats not conserved before stop")
            stop_data = f2_ok(
                f2_exchange(host, "STOP {}".format(runtime), "STOP", "stop"),
                "runtime.stop",
            )
            if stop_data.get("state") != "stopped" or stop_data.get("mixed_address") is not None:
                raise RuntimeError("runtime.stop did not report stopped with null address")
            stop_stats = stop_data.get("stats") if isinstance(stop_data.get("stats"), dict) else {}
            if stop_stats.get("active") != 0:
                raise RuntimeError("runtime.stop left active sessions")
            if not f2_conserved(stop_stats):
                raise RuntimeError("runtime.stop stats not conserved")
            counts_after_stop = f2_counts(logs)
            workers_unchanged = all(
                counts_after_stop[key]["requests"] == expected["requests"][key]
                and counts_after_stop[key]["accepts"] == expected["accepts"][key]
                and counts_after_stop[key]["active"] == 0
                for key in logs
            )
            if not workers_unchanged:
                raise RuntimeError("stop changed loopback worker observations or left active connections")
            destroy_data = f2_ok(
                f2_exchange(host, "DESTROY {}".format(runtime), "DESTROY", "destroy"),
                "runtime.destroy",
            )
            if destroy_data.get("destroyed") is not True or destroy_data.get("runtime") != runtime:
                raise RuntimeError("runtime.destroy response mismatch")
            after_destroy_reply = f2_exchange(host, "STATUS {}".format(runtime), "STATUS", "status")
            after_destroy_err = f2_err(after_destroy_reply, "runtime.status after destroy")
            if after_destroy_err.get("code") != "RUNTIME_NOT_FOUND":
                raise RuntimeError("destroyed runtime status code was not RUNTIME_NOT_FOUND")
            after_destroy_groups_reply = f2_exchange(host, "GROUPS {}".format(runtime), "GROUPS", "groups")
            after_destroy_groups_err = f2_err(after_destroy_groups_reply, "runtime.groups after destroy")
            if after_destroy_groups_err.get("code") != "RUNTIME_NOT_FOUND":
                raise RuntimeError("destroyed runtime groups code was not RUNTIME_NOT_FOUND")

            stop_destroy = {
                "stop": {
                    "state": stop_data.get("state"),
                    "mixed_address": stop_data.get("mixed_address"),
                    "active": stop_stats.get("active"),
                    "stats": {
                        key: stop_stats.get(key, 0)
                        for key in ("accepted", "active", "direct", "proxied", "failed", "named_failed", "rejected", "unsupported", "cancelled", "bytes_up", "bytes_down")
                    },
                    "conserved": True,
                    "worker_observations_unchanged": True,
                },
                "destroy": {
                    "destroyed": destroy_data.get("destroyed"),
                    "runtime": destroy_data.get("runtime"),
                    "final_status_state": (destroy_data.get("final_status") or {}).get("state"),
                    "final_status_active": ((destroy_data.get("final_status") or {}).get("stats") or {}).get("active"),
                },
                "after_destroy": {
                    "status_error": {"code": after_destroy_err.get("code"), "message": after_destroy_err.get("message")},
                    "groups_error": {"code": after_destroy_groups_err.get("code"), "message": after_destroy_groups_err.get("message")},
                },
            }

            ownership = host.finish()
            if (
                ownership.get("returned", 0) <= 0
                or ownership.get("returned") != ownership.get("freed")
                or ownership.get("live") != 0
            ):
                raise RuntimeError("full-v2 C host reply ownership audit mismatch")

            final_counts = f2_counts(logs)
            final_stats = final_status_before_stop.get("stats") if isinstance(final_status_before_stop.get("stats"), dict) else {}
            summary = {
                "schema": "yone.local-closed-loop.full-v2.v1",
                "status": "passed",
                "profile": "full-v2",
                "driver": {
                    "source": "crates/yone-ffi/tests/c_host/full_v2_flow_host.c",
                    "header": "crates/yone-ffi/include/yone.h",
                    "static_library": "debug/libyone_ffi.a",
                    "exports_used": ["yone_abi_version", "yone_invoke_json", "yone_string_free"],
                    "public_method_path": [
                        "core.capabilities",
                        "runtime.create (yone-profile: full-v2)",
                        "runtime.start",
                        "runtime.select_group",
                        "runtime.groups",
                        "runtime.reload",
                        "runtime.status",
                        "runtime.stop",
                        "runtime.destroy",
                    ],
                },
                "curl_version": curl_version,
                "inbound_modes": ["plain-http", "http-connect", "socks5"],
                "upstreams": ["http-basic-authenticated", "socks5-rfc1929-authenticated"],
                "peer_implementation": "self-hosted Python stdlib loopback peers written for this local verification; synthetic targets only; not third-party interoperability evidence",
                "capabilities": {
                    "abi_version": caps.get("abi_version"),
                    "full_v2_profile": full_caps.get("profile"),
                    "full_v2_opt_in": full_caps.get("opt_in"),
                    "named_outbound_execution": caps.get("named_outbound_execution"),
                },
                "topology": {
                    "origins": {
                        "origin-http": "independent loopback HTTP origin for upstream-http",
                        "origin-socks": "independent loopback HTTP origin for upstream-socks",
                        "origin-direct": "independent loopback direct control origin on 127.0.0.1",
                        "origin-same": "independent loopback origin used as the single same-address same-port control target",
                    },
                    "upstreams": {
                        "upstream-http": "HTTP Basic authenticated peer forwarding only to origin-http",
                        "upstream-socks": "SOCKS5 RFC1929 authenticated peer forwarding only to origin-socks",
                        "standby-http": "authenticated backup HTTP peer that must receive no failover traffic",
                    },
                    "offline_nodes": {
                        "node-offline-http": "declared authenticated HTTP node on a closed loopback port",
                        "node-offline-socks": "declared authenticated SOCKS5 node on a closed loopback port",
                    },
                    "selection_group": "Manual (type select)",
                },
                "success_combinations": success_combinations,
                "same_instance_http_to_socks": switch,
                "wrong_reload_keeps_path": wrong_reload,
                "valid_reload_offline_node_and_direct_control": valid_reload_contrast,
                "same_target_direct_vs_offline_node": same_target_contrast,
                "offline_failure_classes": [class_http_offline, class_socks_offline],
                "healthy_node_recovery": [
                    {
                        "after": "http-upstream-offline",
                        "selected_node": "node-socks",
                        "request_label": recovery_socks_rec["label"],
                        "target_domain": recovery_socks_rec["target_domain"],
                        "upstream_worker": recovery_socks_rec["upstream_hop"]["upstream_worker"],
                        "client_http_code": recovery_socks_rec["client_http_code"],
                        "runtime_stats": recovery_socks_rec["runtime_stats"],
                    },
                    {
                        "after": "socks5-upstream-offline",
                        "selected_node": "node-http",
                        "request_label": recovery_http_rec["label"],
                        "target_domain": recovery_http_rec["target_domain"],
                        "upstream_worker": recovery_http_rec["upstream_hop"]["upstream_worker"],
                        "client_http_code": recovery_http_rec["client_http_code"],
                        "runtime_stats": recovery_http_rec["runtime_stats"],
                    },
                ],
                "stop_and_destroy": stop_destroy,
                "final_runtime_status_before_stop": {
                    "generation": final_status_before_stop.get("generation"),
                    "stats": {
                        key: final_stats.get(key, 0)
                        for key in ("accepted", "active", "direct", "proxied", "failed", "named_failed", "rejected", "unsupported", "cancelled", "bytes_up", "bytes_down")
                    },
                    "by_node": final_stats.get("by_node", {}),
                    "by_protocol": final_stats.get("by_protocol", {}),
                    "by_group": final_stats.get("by_group", {}),
                },
                "final_worker_counts": {
                    key: {
                        "requests": value["requests"],
                        "accepts": value["accepts"],
                        "closes": value["closes"],
                        "active": value["active"],
                        "bytes_up": value.get("bytes_up"),
                        "bytes_down": value.get("bytes_down"),
                        "bytes_sent": value.get("bytes_sent"),
                    }
                    for key, value in final_counts.items()
                },
                "host_ownership": ownership,
                "redaction": "summary contains only synthetic names/paths/domains, counts, booleans and sanitized error codes; no credential strings",
            }
            rendered = json.dumps(summary, indent=2, ensure_ascii=True) + "\n"
            secrets = [
                HTTP_USER, HTTP_PASSWORD, SOCKS_USER, SOCKS_PASSWORD,
                base64.b64encode((HTTP_USER + ":" + HTTP_PASSWORD).encode()).decode(),
                base64.b64encode((SOCKS_USER + ":" + SOCKS_PASSWORD).encode()).decode(),
                "yone-f2-reload-secret-marker",
            ]
            for secret in secrets:
                if secret in rendered:
                    raise RuntimeError("synthetic credential accidentally included in full-v2 report")
            if args.trace_dir is not None:
                trace_dir = Path(args.trace_dir)
                trace_dir.mkdir(parents=True, exist_ok=False)
                (trace_dir / "summary.json").write_text(rendered, encoding="utf-8")
                for key, (path, kind) in logs.items():
                    target = trace_dir / ("worker-" + key + ".jsonl")
                    if path.exists():
                        shutil.copyfile(path, target)
                    else:
                        target.write_text("", encoding="utf-8")
            if args.output:
                output_path = Path(args.output)
                if output_path.exists():
                    raise RuntimeError("output path already exists; choose a new evidence path")
                output_path.write_text(rendered, encoding="utf-8")
            print(rendered, end="")
            return 0
        finally:
            if host is not None:
                host.close()
            for worker in workers:
                worker.stop()


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--gateway", help="prebuilt local_gateway example binary; otherwise build into an isolated target")
    parser.add_argument("--curl", help="curl executable (default: discover)")
    parser.add_argument("--output", type=Path, help="write the sanitized JSON summary atomically outside public reports")
    parser.add_argument("--worker", choices=("target", "upstream-http", "upstream-socks", "f2-origin", "f2-http", "f2-socks"), help=argparse.SUPPRESS)
    parser.add_argument("--profile", choices=("named-tcp-v1", "full-v2"), default="named-tcp-v1", help="closed-loop profile; the default keeps the original named-tcp-v1 entry")
    parser.add_argument("--ffi-target", type=Path, help="cargo target directory containing debug/libyone_ffi.a (required for --profile full-v2)")
    parser.add_argument("--host-build-dir", type=Path, help="optional directory to keep the compiled full-v2 C driver")
    parser.add_argument("--trace-dir", type=Path, help="optional directory for raw loopback worker logs and sanitized full-v2 summary")
    args = parser.parse_args(argv)
    if args.worker:
        return run_worker(args.worker)
    if args.profile == "full-v2":
        if args.ffi_target is None:
            raise RuntimeError("--ffi-target is required for --profile full-v2")
        return run_full_v2(args)
    return run_demo(args)


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
        print("Yone local closed-loop check failed: {}".format(exc), file=sys.stderr)
        raise SystemExit(1)
