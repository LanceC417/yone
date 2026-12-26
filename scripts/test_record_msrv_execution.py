#!/usr/bin/env python3
"""Negative and unit tests for scripts/record_msrv_execution.py.

The recorder is the only writer of the checked-in exact-minimum execution
evidence, so every condition that must stop it from writing is pinned here:
a failed run, ignored tests, an empty run, a toolchain that is not the
declared minimum, per-package counts that do not add up, and workspace inputs
that changed while the campaign ran. The recorded artifact must also never
carry a local user path.
"""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPTS))
import record_msrv_execution as recorder  # noqa: E402

SAMPLE_OUTPUT = "\n".join([
    "     Running unittests src/lib.rs (target/debug/deps/yone_core)",
    "running 3 tests",
    "test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s",
    "   Doc-tests yone_core",
    "running 0 tests",
    "test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s",
    "test result: FAILED. 2 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s",
    "",
])


class SummarizeTests(unittest.TestCase):
    def test_totals_suites_and_doctests_are_measured_from_the_output(self) -> None:
        summary = recorder.summarize(SAMPLE_OUTPUT)
        self.assertEqual(summary["totals"]["passed"], 5)
        self.assertEqual(summary["totals"]["failed"], 1)
        # One "Running" harness line and one "Doc-tests" line are counted
        # separately; a failing result line still contributes its counters.
        self.assertEqual(summary["suites"], 1)
        self.assertEqual(summary["doc_test_suites"], 1)

    def test_empty_output_is_not_a_pass(self) -> None:
        summary = recorder.summarize("")
        self.assertEqual(summary["totals"]["passed"], 0)
        with self.assertRaises(recorder.RecordError):
            recorder.ensure_clean_pass(summary["totals"])


class RefusalTests(unittest.TestCase):
    def test_failed_run_is_refused(self) -> None:
        with self.assertRaises(recorder.RecordError):
            recorder.ensure_clean_pass({"passed": 10, "failed": 1, "ignored": 0})

    def test_ignored_run_is_refused(self) -> None:
        with self.assertRaises(recorder.RecordError):
            recorder.ensure_clean_pass({"passed": 10, "failed": 0, "ignored": 2})

    def test_empty_run_is_refused(self) -> None:
        with self.assertRaises(recorder.RecordError):
            recorder.ensure_clean_pass({"passed": 0, "failed": 0, "ignored": 0})

    def test_toolchain_must_match_the_declared_minimum(self) -> None:
        recorder.ensure_toolchain_matches(
            "1.88", "rustc 1.88.0 (6b00bc388 2025-06-23)", "cargo 1.88.0 (873a06493 2025-05-10)"
        )
        with self.assertRaises(recorder.RecordError):
            recorder.ensure_toolchain_matches(
                "1.88", "rustc 1.95.0 (59807616e 2026-04-14)", "cargo 1.95.0 (f2d3ce0bd 2026-03-21)"
            )
        with self.assertRaises(recorder.RecordError):
            recorder.ensure_toolchain_matches(
                "1.88", "rustc 1.88.0 (6b00bc388 2025-06-23)", "cargo 1.95.0 (f2d3ce0bd 2026-03-21)"
            )

    def test_package_counts_must_add_up_to_the_workspace_total(self) -> None:
        recorder.ensure_package_counts_consistent({"yone-core": 188, "yone-runtime": 302}, 490)
        with self.assertRaises(recorder.RecordError):
            recorder.ensure_package_counts_consistent({"yone-core": 188, "yone-runtime": 302}, 839)
        with self.assertRaises(recorder.RecordError):
            recorder.ensure_package_counts_consistent({}, 839)
        with self.assertRaises(recorder.RecordError):
            recorder.ensure_package_counts_consistent({"yone-core": "188"}, 188)

    def test_input_fingerprint_change_during_the_run_is_refused(self) -> None:
        recorder.ensure_input_unchanged("same", "same")
        with self.assertRaises(recorder.RecordError):
            recorder.ensure_input_unchanged("before", "after")


class RecordedArtifactTests(unittest.TestCase):
    def setUp(self) -> None:
        self.path = SCRIPTS.parent / "reports" / "msrv-1.88-execution.json"
        self.record = json.loads(self.path.read_text(encoding="utf-8"))

    def test_recorded_evidence_carries_no_local_user_path(self) -> None:
        rendered = json.dumps(self.record, ensure_ascii=False)
        for marker in ("/Users/", "/home/", "/private/tmp", "/var/folders"):
            self.assertNotIn(marker, rendered, f"recorded evidence leaks a local path: {marker}")

    def test_recorded_evidence_describes_the_target_directory_logically(self) -> None:
        isolation = self.record["toolchain_isolation"]
        self.assertIn("logical label", isolation)
        self.assertNotIn(str(SCRIPTS.parent), isolation)

    def test_recorded_evidence_binds_per_file_identity_without_machine_noise(self) -> None:
        binding = self.record["source_binding"]
        paths = [entry["path"] for entry in binding["files"]]
        self.assertIn("Cargo.toml", paths)
        self.assertIn("Cargo.lock", paths)
        self.assertTrue(any(path.startswith("crates/") for path in paths))
        for path in paths:
            self.assertNotIn(".DS_Store", path)
            self.assertFalse(path.endswith(".rs.bk"))
        for entry in binding["files"]:
            self.assertRegex(entry["sha256"], r"^[0-9a-f]{64}$")

    def test_recorded_totals_match_the_recorded_package_counts(self) -> None:
        self.assertEqual(sum(self.record["packages"].values()), self.record["totals"]["passed"])


if __name__ == "__main__":
    unittest.main()