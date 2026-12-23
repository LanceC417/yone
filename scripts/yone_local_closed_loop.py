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


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--gateway", help="prebuilt local_gateway example binary; otherwise build into an isolated target")
    parser.add_argument("--curl", help="curl executable (default: discover)")
    parser.add_argument("--output", type=Path, help="write the sanitized JSON summary atomically outside public reports")
    parser.add_argument("--worker", choices=("target", "upstream-http", "upstream-socks"), help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    if args.worker:
        return run_worker(args.worker)
    return run_demo(args)


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
        print("Yone local closed-loop check failed: {}".format(exc), file=sys.stderr)
        raise SystemExit(1)
