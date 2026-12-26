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

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parent
ROOT = SCRIPTS.parent
ENTRY = ROOT / "scripts" / "verify-all.sh"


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
            "closed-loop-named-tcp-v1", "closed-loop-full-v2", "ohos-sdk-build-and-link-probe",
            "ohos-sdk-spaced-path-regression",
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


if __name__ == "__main__":
    unittest.main()