#!/usr/bin/env python3
"""Failure-propagation tests for the strict verification entry.

The strict entry is only meaningful if a real failure turns it red. These
tests deliberately break one input at a time - a recorded exact-minimum
evidence file that no longer matches the tree, and a mutation baseline that no
longer matches the measured sources - and require the entry to report the
layer as failed and to exit non-zero. They never touch the checked-in
evidence: every broken input is a temporary file outside the repository.
"""

from __future__ import annotations

import hashlib
import json
import os
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

SCRIPTS = Path(__file__).resolve().parent
ROOT = SCRIPTS.parent
ENTRY = ROOT / "scripts" / "verify-all.sh"
sys.path.insert(0, str(SCRIPTS))
import q0_mutation  # noqa: E402
import q0_report  # noqa: E402


class StrictEntryTests(unittest.TestCase):
    def run_entry(self, *args: str, env_extra: dict[str, str] | None = None, timeout: int = 300):
        env = dict(os.environ)
        env.pop("YONE_MSRV_EVIDENCE_PATH", None)
        env.pop("YONE_ALLOW_EVIDENCE_OVERRIDE", None)
        env.pop("YONE_MUTATION_BASELINE_PATH", None)
        env.pop("YONE_ALLOW_BASELINE_OVERRIDE", None)
        env.update(env_extra or {})
        return subprocess.run(
            ["sh", str(ENTRY), *args],
            cwd=str(ROOT), env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            text=True, encoding="utf-8", errors="replace", timeout=timeout, check=False,
        )

    def summary(self, log_dir: Path) -> dict[str, str]:
        summary = log_dir / "summary.txt"
        self.assertTrue(summary.is_file(), f"missing summary: {summary}")
        statuses = {}
        for line in summary.read_text(encoding="utf-8").splitlines():
            parts = line.split(" ", 2)
            if len(parts) == 3:
                statuses[parts[0]] = parts[1]
        return statuses

    def test_stale_exact_minimum_evidence_makes_the_entry_red(self) -> None:
        with tempfile.TemporaryDirectory(prefix="yone-verify-evidence-") as directory:
            root = Path(directory)
            evidence = json.loads((ROOT / "reports" / "msrv-1.88-execution.json").read_text(encoding="utf-8"))
            binding = evidence["source_binding"]
            if isinstance(binding.get("files"), list) and binding["files"]:
                binding["files"][0]["sha256"] = "0" * 64
            else:
                binding["sha256"] = "0" * 64
            broken = root / "stale-evidence.json"
            broken.write_text(json.dumps(evidence), encoding="utf-8")
            result = self.run_entry(
                "--only", "msrv-evidence", str(root / "logs"),
                env_extra={
                    "YONE_MSRV_EVIDENCE_PATH": str(broken),
                    "YONE_ALLOW_EVIDENCE_OVERRIDE": "1",
                },
                timeout=300,
            )
            self.assertNotEqual(result.returncode, 0, result.stdout)
            statuses = self.summary(root / "logs")
            self.assertIn("msrv-evidence-freshness", statuses)
            self.assertEqual(statuses["msrv-evidence-freshness"], "FAIL")

    def test_stale_mutation_baseline_makes_the_entry_red(self) -> None:
        with tempfile.TemporaryDirectory(prefix="yone-verify-mutation-") as directory:
            root = Path(directory)
            # A synthetic baseline with the right shape but a source binding that
            # cannot match the tree: the campaign must refuse it as stale.
            baseline = {
                "schema": "yone.q0.mutation-baseline.v1",
                "generated_by": "scripts/q0_mutation_baseline.py",
                "status": "measured_unmutated_baseline",
                "environment": {"rustc": "rustc 1.95.0", "cargo": "cargo 1.95.0"},
                "isolation": "synthetic fixture",
                "crates": {
                    crate: {
                        "command": f"cargo test --offline --locked -p {crate} --lib --tests --no-fail-fast",
                        "tests_passed": 1,
                        "tests_failed": 0,
                        "harnesses": [{"harness": "synthetic", "tests_passed": 1, "tests_failed": 0}],
                        "source_binding": {"algorithm": "yone.mutation-source.v1", "sha256": "0" * 64, "files": []},
                    }
                    for crate in ("yone-core", "yone-runtime", "yone-ffi")
                },
                "scope": "synthetic stale fixture",
            }
            broken = root / "stale-baseline.json"
            broken.write_text(json.dumps(baseline), encoding="utf-8")
            result = self.run_entry(
                "--only", "mutation-campaign", str(root / "logs"),
                env_extra={
                    "YONE_MUTATION_BASELINE_PATH": str(broken),
                    "YONE_ALLOW_BASELINE_OVERRIDE": "1",
                },
                timeout=600,
            )
            self.assertNotEqual(result.returncode, 0, result.stdout)
            statuses = self.summary(root / "logs")
            self.assertIn("mutation-campaign", statuses)
            self.assertEqual(statuses["mutation-campaign"], "FAIL")

    def test_entry_declares_every_required_layer(self) -> None:
        text = ENTRY.read_text(encoding="utf-8")
        for layer in (
            "rustfmt", "clippy", "rust-tests-$DEV_TOOLCHAIN", "rust-tests-$MSRV_TOOLCHAIN",
            "python-discovery", "docs", "release-consistency", "toolchain-declaration",
            "msrv-evidence-freshness", "mutation-campaign", "q0-gates", "c-host-",
            "closed-loop-named-tcp-v1", "closed-loop-full-v2",
            "ohos-sdk-contract-self-tests", "ohos-sdk-real-build-default",
            "ohos-sdk-real-build-spaced",
        ):
            self.assertIn(layer, text, f"missing layer: {layer}")

    def test_acceptance_toolchains_are_pinned_and_not_the_mutable_alias(self) -> None:
        text = ENTRY.read_text(encoding="utf-8")
        self.assertIn('YONE_DEV_TOOLCHAIN:-1.95.0', text)
        self.assertIn('YONE_MSRV_TOOLCHAIN:-1.88.0', text)
        self.assertNotIn("YONE_DEV_TOOLCHAIN:-stable", text)
        self.assertNotIn("YONE_MSRV_TOOLCHAIN:-stable", text)

    def test_q0_incomplete_is_reported_without_claiming_a_pass(self) -> None:
        text = ENTRY.read_text(encoding="utf-8")
        self.assertIn("INCOMPLETE", text)
        self.assertIn("Q0 has not exited", text)

    def test_a_selection_that_matches_no_layer_is_not_a_pass(self) -> None:
        with tempfile.TemporaryDirectory(prefix="yone-verify-nomatch-") as directory:
            result = self.run_entry("--only", "no-such-layer-exists", str(Path(directory) / "logs"))
            self.assertNotEqual(result.returncode, 0, result.stdout)
            self.assertIn("no layer matched", result.stdout)
            self.assertNotIn("all layers passed", result.stdout)

    def test_a_partial_selection_never_claims_a_full_verification(self) -> None:
        with tempfile.TemporaryDirectory(prefix="yone-verify-scoped-") as directory:
            result = self.run_entry("--only", "msrv-evidence", str(Path(directory) / "logs"))
            self.assertNotIn("all layers passed", result.stdout)
            self.assertIn("scoped verification", result.stdout)

    def test_the_verification_run_never_overwrites_the_checked_in_reference(self) -> None:
        reference = ROOT / "reports" / "mutation-smoke.json"
        before = reference.read_bytes() if reference.is_file() else None
        with tempfile.TemporaryDirectory(prefix="yone-verify-reference-") as directory:
            result = self.run_entry("--only", "msrv-evidence", str(Path(directory) / "logs"))
            self.assertIn(result.returncode, (0, 1, 3), result.stdout)
        after = reference.read_bytes() if reference.is_file() else None
        self.assertEqual(before, after, "the checked-in mutation reference was modified by a verification run")

    def test_a_materially_different_fresh_report_is_reported_against_the_unchanged_reference(self) -> None:
        reference_path = ROOT / "reports" / "mutation-smoke.json"
        if not reference_path.is_file():
            self.skipTest("no checked-in mutation reference to compare against")
        reference_bytes = reference_path.read_bytes()
        with tempfile.TemporaryDirectory(prefix="yone-verify-mismatch-") as directory:
            fresh_path = Path(directory) / "mutation-smoke.json"
            report = json.loads(reference_bytes.decode("utf-8"))
            mutants = report.get("mutants", [])
            if not mutants:
                self.skipTest("the checked-in reference carries no mutant rows")
            mutants[0] = dict(mutants[0])
            mutants[0]["outcome"] = "survived" if mutants[0].get("outcome") != "survived" else "killed"
            report["mutants"] = mutants
            # Keep the fresh report internally consistent so the comparison
            # against the unchanged reference is what decides the outcome.
            report["summary"] = q0_mutation.summarize_outcomes(
                [item["outcome"] for item in mutants]
            )
            report["status"] = (
                "all_selected_mutants_killed"
                if report["summary"]["all_selected_killed"]
                else "selected_mutants_not_all_killed"
            )
            fresh_path.write_text(json.dumps(report), encoding="utf-8")
            handoff = fresh_path.parent / "mutation-handoff.json"
            handoff.write_text(
                json.dumps({
                    "schema": "yone.q0.mutation-handoff.v1",
                    "run_id": "run-fixture",
                    "artifact": fresh_path.name,
                    "artifact_sha256": hashlib.sha256(fresh_path.read_bytes()).hexdigest(),
                    "campaign_status": "passed",
                }),
                encoding="utf-8",
            )
            with mock.patch.dict(os.environ, {
                "YONE_MUTATION_HANDOFF": str(handoff),
                "YONE_MUTATION_RUN_ID": "run-fixture",
            }):
                gate = q0_report.mutation_smoke_gate(dict(os.environ), fresh_path)
            # A materially different fresh report must be reported, never
            # accepted because the reference is the very same file.
            self.assertEqual(gate["status"], "fail", gate)
            self.assertTrue(gate.get("reason"))
            self.assertEqual(gate.get("new_report_source"), "fresh_artifact")
            self.assertEqual(gate.get("reference_sha256"), hashlib.sha256(reference_bytes).hexdigest())
            # The comparison itself must see the material difference.
            equal, differences = q0_report.compare_mutation_reports(report, json.loads(reference_bytes))
            self.assertFalse(equal)
            self.assertTrue(differences)
        self.assertEqual(reference_path.read_bytes(), reference_bytes, "the reference must stay untouched")



    def test_a_single_q0_layer_is_counted_once(self) -> None:
        with tempfile.TemporaryDirectory(prefix="yone-verify-q0count-") as directory:
            log_dir = Path(directory) / "logs"
            result = self.run_entry("--only", "q0-gates", str(log_dir))
            # Without a campaign in this run there is no fresh artifact, so the
            # layer must fail instead of passing on a leftover file.
            self.assertNotEqual(result.returncode, 0, result.stdout)
            summary = log_dir / "summary.txt"
            rows = [
                line for line in summary.read_text(encoding="utf-8").splitlines()
                if line.startswith("q0-gates ")
            ]
            self.assertEqual(len(rows), 1, rows)
            self.assertIn("1 layer(s) ran", result.stdout)

    def test_the_campaign_may_not_write_over_the_checked_in_reference(self) -> None:
        reference = ROOT / "reports" / "mutation-smoke.json"
        if not reference.is_file():
            self.skipTest("no checked-in mutation reference to compare against")
        before = reference.read_bytes()
        with tempfile.TemporaryDirectory(prefix="yone-verify-alias-") as directory:
            log_dir = Path(directory) / "logs"
            log_dir.mkdir(parents=True)
            (log_dir / "mutation-smoke.json").symlink_to(reference)
            result = self.run_entry("--only", "mutation-campaign", str(log_dir))
            self.assertNotEqual(result.returncode, 0, result.stdout)
            summary = log_dir / "summary.txt"
            rows = [
                line for line in summary.read_text(encoding="utf-8").splitlines()
                if line.startswith("mutation-campaign ")
            ]
            self.assertEqual(len(rows), 1, rows)
            self.assertIn("FAIL", rows[0])
        self.assertEqual(reference.read_bytes(), before, "the checked-in reference must stay untouched")

    def test_overlapping_entries_do_not_share_log_directory_evidence(self) -> None:
        with tempfile.TemporaryDirectory(prefix="yone-verify-concurrent-") as directory:
            root = Path(directory)
            log_dir = root / "logs"
            bin_dir = root / "bin"
            bin_dir.mkdir()
            fake_cargo = bin_dir / "cargo"
            fake_cargo.write_text("#!/bin/sh\nsleep 1.5\nexit 0\n", encoding="utf-8")
            fake_cargo.chmod(0o755)
            env = dict(os.environ)
            env["PATH"] = str(bin_dir) + os.pathsep + env.get("PATH", "")
            first = subprocess.Popen(
                ["sh", str(ENTRY), "--only", "rustfmt", str(log_dir)],
                cwd=str(ROOT), env=env, stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT, text=True,
            )
            try:
                marker = log_dir / "run-start"
                deadline = time.time() + 5
                while not marker.is_file() and time.time() < deadline:
                    time.sleep(0.02)
                self.assertTrue(marker.is_file(), "first entry did not start")
                lock = log_dir / ".verify-all.lock"
                self.assertTrue(lock.is_symlink(), "first entry did not hold the log lock")
                marker_before = marker.read_bytes()
                summary_before = (log_dir / "summary.txt").read_bytes()
                second = self.run_entry(
                    "--only", "rustfmt", str(log_dir),
                    env_extra={"PATH": env["PATH"]}, timeout=30,
                )
                self.assertNotEqual(second.returncode, 0, second.stdout)
                self.assertIn("already writing", second.stdout)
                self.assertEqual(marker.read_bytes(), marker_before)
                self.assertEqual((log_dir / "summary.txt").read_bytes(), summary_before)
            finally:
                output, _ = first.communicate(timeout=30)
            self.assertEqual(first.returncode, 0, output)
            rows = [
                line for line in (log_dir / "summary.txt").read_text(encoding="utf-8").splitlines()
                if line.startswith("rustfmt ")
            ]
            self.assertEqual(len(rows), 1, rows)
            self.assertIn("PASS", rows[0])
            self.assertFalse((log_dir / ".verify-all.lock").exists())

    def _failing_fake_cargo_env(self, root: Path) -> tuple[dict[str, str], Path]:
        bin_dir = root / "bin"
        bin_dir.mkdir()
        marker = root / "cargo-was-dispatched"
        fake_cargo = bin_dir / "cargo"
        fake_cargo.write_text(
            '#!/bin/sh\nprintf "dispatched\\n" >> "$FAKE_CARGO_MARKER"\nexit 0\n',
            encoding="utf-8",
        )
        fake_cargo.chmod(0o755)
        env = dict(os.environ)
        env["PATH"] = str(bin_dir) + os.pathsep + env.get("PATH", "")
        env["FAKE_CARGO_MARKER"] = str(marker)
        return env, marker

    def _dead_pid(self) -> int:
        process = subprocess.Popen(["sh", "-c", "exit 0"])
        process.wait(timeout=10)
        return process.pid

    def _seed_stale_lock_dir(self, log_dir: Path, pid: int) -> dict[Path, bytes]:
        log_dir.mkdir(parents=True)
        preserved = {
            log_dir / "summary.txt": b"rustfmt PASS preserved-summary\n",
            log_dir / "run-start": b"preserved-run-start\n",
            log_dir / "preserved-evidence.json": b'{"preserved": true}\n',
        }
        for path, content in preserved.items():
            path.write_bytes(content)
        (log_dir / ".verify-all.lock").symlink_to(str(pid))
        return preserved

    def test_stale_lock_is_refused_and_preserves_existing_records(self) -> None:
        with tempfile.TemporaryDirectory(prefix="yone-verify-stale-") as directory:
            root = Path(directory)
            log_dir = root / "logs"
            env, dispatched = self._failing_fake_cargo_env(root)
            dead_pid = self._dead_pid()
            preserved = self._seed_stale_lock_dir(log_dir, dead_pid)
            result = self.run_entry("--only", "rustfmt", str(log_dir), env_extra=env, timeout=30)
            self.assertEqual(result.returncode, 4, result.stdout)
            self.assertIn("stale lock", result.stdout)
            self.assertIn("new independent log directory", result.stdout)
            for path, content in preserved.items():
                self.assertEqual(path.read_bytes(), content, f"record changed: {path.name}")
            lock = log_dir / ".verify-all.lock"
            self.assertEqual(lock.readlink(), Path(str(dead_pid)))
            self.assertFalse(dispatched.exists(), "a refused entry must not dispatch any checks")

            # A fresh independent directory remains a real successful control.
            fresh_dir = root / "fresh-logs"
            success = self.run_entry("--only", "rustfmt", str(fresh_dir), env_extra=env, timeout=30)
            self.assertEqual(success.returncode, 0, success.stdout)
            rows = (fresh_dir / "summary.txt").read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(rows), 1, rows)
            self.assertIn("rustfmt PASS", rows[0])
            self.assertFalse((fresh_dir / ".verify-all.lock").exists())

    def test_two_simultaneous_contenders_refuse_a_stale_lock(self) -> None:
        with tempfile.TemporaryDirectory(prefix="yone-verify-contend-") as directory:
            root = Path(directory)
            log_dir = root / "logs"
            env, dispatched = self._failing_fake_cargo_env(root)
            dead_pid = self._dead_pid()
            preserved = self._seed_stale_lock_dir(log_dir, dead_pid)
            contenders = [
                subprocess.Popen(
                    ["sh", str(ENTRY), "--only", "rustfmt", str(log_dir)],
                    cwd=str(ROOT), env=env, stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT, text=True,
                )
                for _ in range(2)
            ]
            outputs = []
            try:
                for process in contenders:
                    output, _ = process.communicate(timeout=30)
                    outputs.append(output)
            finally:
                for process in contenders:
                    if process.poll() is None:
                        process.kill()
                        process.wait(timeout=10)
            for process, output in zip(contenders, outputs):
                self.assertEqual(process.returncode, 4, output)
                self.assertIn("stale lock", output)
                self.assertIn("new independent log directory", output)
            for path, content in preserved.items():
                self.assertEqual(path.read_bytes(), content, f"record changed: {path.name}")
            self.assertEqual((log_dir / ".verify-all.lock").readlink(), Path(str(dead_pid)))
            self.assertFalse(dispatched.exists(), "neither contender may dispatch any checks")

    def test_signal_releases_only_the_owners_lock(self) -> None:
        with tempfile.TemporaryDirectory(prefix="yone-verify-signal-") as directory:
            root = Path(directory)
            log_dir = root / "logs"
            bin_dir = root / "bin"
            bin_dir.mkdir()
            fake_cargo = bin_dir / "cargo"
            fake_cargo.write_text("#!/bin/sh\nexec sleep 30\n", encoding="utf-8")
            fake_cargo.chmod(0o755)
            env = dict(os.environ)
            env["PATH"] = str(bin_dir) + os.pathsep + env.get("PATH", "")
            process = subprocess.Popen(
                ["sh", str(ENTRY), "--only", "rustfmt", str(log_dir)],
                cwd=str(ROOT), env=env, stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT, text=True, start_new_session=True,
            )
            try:
                lock = log_dir / ".verify-all.lock"
                deadline = time.time() + 5
                while (not lock.is_symlink() or not (log_dir / "run-start").is_file()) and time.time() < deadline:
                    time.sleep(0.02)
                self.assertEqual(lock.readlink(), Path(str(process.pid)))
                os.killpg(process.pid, signal.SIGTERM)
                output, _ = process.communicate(timeout=10)
            finally:
                if process.poll() is None:
                    os.killpg(process.pid, signal.SIGKILL)
                    process.wait(timeout=10)
            self.assertNotEqual(process.returncode, 0, output)
            self.assertFalse(lock.exists(), f"owner signal did not release lock: {output}")
            if (log_dir / "summary.txt").exists():
                self.assertNotIn("rustfmt PASS", (log_dir / "summary.txt").read_text(encoding="utf-8"))

if __name__ == "__main__":
    unittest.main()
