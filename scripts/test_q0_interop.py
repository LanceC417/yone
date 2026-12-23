#!/usr/bin/env python3
"""Standard-library unit/contract checks for the bounded independent-peer runner."""

from __future__ import annotations

import http.client
import json
import os
import socket
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

SCRIPTS = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPTS))
import q0_interop  # noqa: E402


class InteropRunnerTests(unittest.TestCase):
    def test_case_table_is_unique_bounded_and_explicitly_partial(self) -> None:
        self.assertEqual(q0_interop.SCHEMA, "yone.q0.interop.report.v1")
        self.assertEqual(len(q0_interop.CASES), 4)
        self.assertEqual(len(set(q0_interop.CASES)), 4)
        self.assertIn("mode: rule", q0_interop.CONFIG)
        self.assertIn("DOMAIN-SUFFIX,blocked.invalid,REJECT", q0_interop.CONFIG)
        self.assertIn("MATCH,DIRECT", q0_interop.CONFIG)

    def test_protocol_failure_has_static_case_and_category_no_captured_values(self) -> None:
        with self.assertRaises(q0_interop.ProtocolFailure) as caught:
            q0_interop.require(False, "example_case", "header mismatch")
        self.assertEqual(str(caught.exception), "example_case: header mismatch")
        self.assertEqual(caught.exception.case, "example_case")
        self.assertEqual(caught.exception.category, "header mismatch")
        q0_interop.require(True, "example_case", "not raised")

    def test_build_host_requires_successful_exact_artifact(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            executable = Path(temporary) / "interop_host"
            executable.write_bytes(b"placeholder")
            artifact = json.dumps({
                "reason": "compiler-artifact",
                "target": {"name": "interop_host"},
                "executable": str(executable),
            })
            unrelated = json.dumps({
                "reason": "compiler-artifact",
                "target": {"name": "other"},
                "executable": str(executable),
            })
            result = mock.Mock(returncode=0, stdout=unrelated + "\nnot-json\n" + artifact + "\n", stderr="")
            with mock.patch.object(q0_interop.subprocess, "run", return_value=result):
                self.assertEqual(q0_interop.build_host({}), executable)
            for stdout in ("", unrelated + "\n"):
                with self.subTest(stdout=stdout):
                    absent = mock.Mock(returncode=0, stdout=stdout, stderr="")
                    with mock.patch.object(q0_interop.subprocess, "run", return_value=absent):
                        with self.assertRaises(q0_interop.RunnerError):
                            q0_interop.build_host({})
            failed = mock.Mock(returncode=101, stdout="", stderr="compile failed")
            with mock.patch.object(q0_interop.subprocess, "run", return_value=failed):
                with self.assertRaises(q0_interop.RunnerError):
                    q0_interop.build_host({})

    def test_running_host_lifecycle_is_clean_and_extra_diagnostics_fail(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            helper = Path(temporary) / "helper.sh"
            helper.write_text("#!/bin/sh\necho LISTEN 127.0.0.1:23456\nread line\necho STOPPED\n", encoding="ascii")
            helper.chmod(0o755)
            with q0_interop.RunningHost(helper, q0_interop.CONFIG, os.environ.copy()) as host:
                self.assertEqual((host.host, host.port), ("127.0.0.1", 23456))
                self.assertEqual(host.combined_output(), "LISTEN 127.0.0.1:23456\n")
            self.assertEqual(host.combined_output(), "LISTEN 127.0.0.1:23456\nSTOPPED\n")
            helper.write_text("#!/bin/sh\necho LISTEN 127.0.0.1:23456\necho unexpected >&2\nread line\necho STOPPED\n", encoding="ascii")
            with self.assertRaises(q0_interop.RunnerError):
                with q0_interop.RunningHost(helper, q0_interop.CONFIG, os.environ.copy()):
                    pass
            self.assertIsNone(host.tempdir)

    def test_startup_failure_is_runner_error_and_removes_config_directory(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            helper = Path(temporary) / "bad.sh"
            helper.write_text("#!/bin/sh\nexit 3\n", encoding="ascii")
            helper.chmod(0o755)
            host = q0_interop.RunningHost(helper, q0_interop.CONFIG, os.environ.copy())
            with self.assertRaises(q0_interop.RunnerError):
                with host:
                    pass
            self.assertIsNone(host.tempdir)
            self.assertIsNotNone(host.proc.returncode)

    def test_independent_origin_peer_answers_raw_http_and_records_headers(self) -> None:
        with q0_interop.OriginServer() as origin:
            connection = http.client.HTTPConnection("127.0.0.1", origin.port, timeout=5)
            try:
                connection.request("GET", "/peer-check?q=7", headers={"X-Peer-Test": "value"})
                response = connection.getresponse()
                body = response.read()
                self.assertEqual((response.status, body), (200, b"independent-origin:/peer-check?q=7"))
            finally:
                connection.close()
            records = origin.records()
            self.assertEqual(len(records), 1)
            self.assertEqual((records[0]["method"], records[0]["path"]), ("GET", "/peer-check?q=7"))
            self.assertIn(("X-Peer-Test", "value"), records[0]["headers"])

    def test_independent_echo_peer_observes_half_close_and_replies(self) -> None:
        with q0_interop.EchoServer() as echo:
            sock = socket.create_connection(("127.0.0.1", echo.port), timeout=5)
            try:
                sock.sendall(b"peer-payload")
                sock.shutdown(socket.SHUT_WR)
                self.assertEqual(q0_interop.recv_to_eof(sock), b"independent-echo:peer-payload")
            finally:
                sock.close()
            self.assertEqual(echo.received(), b"peer-payload")

    def test_checked_in_interop_smoke_is_strict_and_does_not_publish_secrets(self) -> None:
        report = json.loads((q0_interop.ROOT / "reports" / "interop-smoke.json").read_text(encoding="utf-8"))
        self.assertEqual(report["schema"], q0_interop.SCHEMA)
        self.assertEqual(report["status"], "no-findings-observed")
        self.assertEqual(report["generated_by"], "scripts/q0_interop.py")
        self.assertEqual(report["case_count"], 4)
        self.assertEqual(report["cases"], [{"id": name, "status": "pass"} for name in q0_interop.CASES])
        self.assertIs(report["bounded"], True)
        self.assertTrue(any("not proof of absence" in item for item in report["limitations"]))
        rendered = json.dumps(report)
        self.assertNotIn("sentinel-", rendered)
        self.assertNotIn("Basic ", rendered)
        self.assertNotIn("target/debug", rendered)


if __name__ == "__main__":
    unittest.main()
