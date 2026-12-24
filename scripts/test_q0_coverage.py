#!/usr/bin/env python3
"""Standard-library unit tests for the local Q0 coverage baseline renderer."""

from __future__ import annotations

import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

SCRIPTS = Path(__file__).resolve().parent
ROOT = SCRIPTS.parent
sys.path.insert(0, str(SCRIPTS))
import q0_coverage  # noqa: E402


def entry(name: str, lines: tuple[int, int], functions: tuple[int, int], regions: tuple[int, int]) -> dict:
    return {
        "filename": name,
        "summary": {
            "lines": {"count": lines[1], "covered": lines[0]},
            "functions": {"count": functions[1], "covered": functions[0]},
            "regions": {"count": regions[1], "covered": regions[0]},
            "branches": {"count": 0, "covered": 0},
        },
    }


class CoverageAggregationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.root = Path("/virtual/yone")
        self.export = {
            "data": [{
                "files": [
                    entry("/virtual/yone/crates/yone-core/src/lib.rs", (9, 10), (2, 3), (5, 6)),
                    entry("/virtual/yone/crates/yone-runtime/src/../src/env.rs", (5, 10), (1, 2), (3, 4)),
                    entry("/virtual/yone/crates/yone-ffi/src/lib.rs", (0, 2), (0, 1), (0, 1)),
                    entry("/virtual/yone/crates/yone-cli/src/main.rs", (2, 4), (1, 2), (2, 3)),
                    entry("/virtual/yone/crates/yone-dns/src/lib.rs", (3, 5), (1, 1), (2, 2)),
                    entry("/virtual/yone/crates/yone-import/src/lib.rs", (4, 6), (1, 2), (2, 3)),
                    entry("/virtual/yone/crates/yone-transport/src/lib.rs", (5, 7), (1, 2), (3, 4)),
                    entry("/virtual/yone/crates/yone-testkit/src/lib.rs", (4, 5), (1, 1), (2, 2)),
                    entry("/virtual/yone/crates/yone-core/tests/rules.rs", (99, 100), (9, 9), (1, 1)),
                    entry("/virtual/yone/crates/yone-testkit/tests/q.rs", (99, 100), (9, 9), (1, 1)),
                    entry("/virtual/yone/crates/yone-core/srcish/lib.rs", (99, 100), (9, 9), (1, 1)),
                    entry("/virtual/yone2/crates/yone-core/src/lib.rs", (99, 100), (9, 9), (1, 1)),
                    entry("/virtual/cargo/registry/yone/crates/yone-core/src/lib.rs", (99, 100), (9, 9), (1, 1)),
                ],
            }],
        }

    def test_aggregates_only_workspace_src_and_separates_dev_testkit(self) -> None:
        scopes = q0_coverage.summarize_export(self.export, root=self.root)
        self.assertEqual(scopes["core"]["file_count"], 1)
        self.assertEqual(scopes["runtime"]["file_count"], 1)
        self.assertEqual(scopes["ffi"]["file_count"], 1)
        self.assertEqual(scopes["cli"]["file_count"], 1)
        self.assertEqual(scopes["dns"]["file_count"], 1)
        self.assertEqual(scopes["import"]["file_count"], 1)
        self.assertEqual(scopes["transport"]["file_count"], 1)
        self.assertEqual(scopes["testkit_dev"]["file_count"], 1)
        self.assertEqual(scopes["production"]["file_count"], 7)
        self.assertEqual(scopes["production"]["included_scopes"], ["core", "runtime", "ffi", "cli", "dns", "import", "transport"])
        self.assertEqual(scopes["runtime"]["files"][0]["path"], "crates/yone-runtime/src/env.rs")
        production = scopes["production"]["summary"]
        self.assertEqual((production["lines"]["covered"], production["lines"]["count"], production["lines"]["percent"]), (28, 44, 63.64))
        self.assertEqual((production["functions"]["covered"], production["functions"]["count"], production["functions"]["percent"]), (7, 13, 53.85))
        self.assertEqual((production["regions"]["covered"], production["regions"]["count"], production["regions"]["percent"]), (17, 23, 73.91))
        self.assertEqual(scopes["transport"]["summary"]["lines"]["percent"], 71.43)
        self.assertEqual(scopes["testkit_dev"]["summary"]["lines"]["percent"], 80.0)

    def test_zero_covered_is_zero_but_no_branch_counters_is_unavailable(self) -> None:
        scopes = q0_coverage.summarize_export(self.export, root=self.root)
        ffi = scopes["ffi"]["summary"]
        self.assertTrue(ffi["lines"]["available"])
        self.assertEqual(ffi["lines"]["percent"], 0.0)
        for scope in (*q0_coverage.SOURCE_SCOPES, "production"):
            branches = scopes[scope]["summary"]["branches"]
            self.assertFalse(branches["available"])
            self.assertIsNone(branches["percent"])
            self.assertEqual((branches["covered"], branches["count"]), (0, 0))
        empty = q0_coverage.aggregate_files([])
        for metric in q0_coverage.METRICS:
            self.assertFalse(empty[metric]["available"])
            self.assertIsNone(empty[metric]["percent"])

    def test_malformed_or_duplicate_counter_inputs_fail_closed(self) -> None:
        bad_count = {"data": [{"files": [entry("/virtual/yone/crates/yone-core/src/lib.rs", (11, 10), (1, 1), (1, 1))]}]}
        for export in (None, {}, {"data": []}, {"data": [{"files": "nope"}]}, bad_count):
            with self.subTest(export=export), self.assertRaises(ValueError):
                q0_coverage.summarize_export(export, root=self.root)
        duplicate = {"data": [{"files": [
            entry("/virtual/yone/crates/yone-core/src/lib.rs", (1, 2), (1, 1), (1, 1)),
            entry("/virtual/yone/crates/yone-core/src/lib.rs", (1, 2), (1, 1), (1, 1)),
        ]}]}
        with self.assertRaises(ValueError):
            q0_coverage.summarize_export(duplicate, root=self.root)
        for covered, count in ((-1, 1), (1, -1), (True, 2), (1.0, 2)):
            malformed = {"data": [{"files": [{"filename": "/virtual/yone/crates/yone-core/src/lib.rs", "summary": {
                "lines": {"count": count, "covered": covered},
                "functions": {"count": 1, "covered": 1},
                "regions": {"count": 1, "covered": 1},
                "branches": {"count": 0, "covered": 0},
            }}]}]}
            with self.subTest(covered=covered, count=count), self.assertRaises(ValueError):
                q0_coverage.summarize_export(malformed, root=self.root)
        self.assertIsNone(q0_coverage.classify_source("/outside/yone/crates/yone-core/src/lib.rs", root=self.root))

    def test_atomic_writer_replaces_and_leaves_no_temporary_files(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            target = Path(temporary) / "nested" / "report.json"
            q0_coverage.write_atomic(target, "first\n")
            q0_coverage.write_atomic(target, "second\n")
            self.assertEqual(target.read_text(encoding="utf-8"), "second\n")
            self.assertEqual([path.name for path in target.parent.iterdir()], ["report.json"])

    def test_tool_overrides_must_name_executable_files(self) -> None:
        with mock.patch.dict(os.environ, {}, clear=True):
            found = q0_coverage.locate_tool("YONE_LLVM_COV", "sh")
            self.assertTrue(Path(found).is_file())
            with self.assertRaises(q0_coverage.CoverageError):
                q0_coverage.locate_tool("YONE_LLVM_COV", "definitely-not-a-real-llvm-tool")
        with mock.patch.dict(os.environ, {"YONE_LLVM_COV": "/no/such/tool"}, clear=True):
            with self.assertRaises(q0_coverage.CoverageError):
                q0_coverage.locate_tool("YONE_LLVM_COV", "sh")

    def test_checked_in_report_is_explicitly_a_baseline_with_unmeasured_branches(self) -> None:
        report = json.loads((ROOT / "reports" / "q0-coverage.json").read_text(encoding="utf-8"))
        self.assertEqual(report["schema"], q0_coverage.SCHEMA)
        self.assertEqual(report["status"], "measured_baseline_only")
        self.assertEqual(report["unverified"], q0_coverage.UNVERIFIED)
        self.assertEqual(report["limitations"], q0_coverage.LIMITATIONS)
        production_scopes = [scope for scope, (_prefix, kind) in q0_coverage.SOURCE_SCOPES.items() if kind == "production"]
        self.assertEqual(report["scopes"]["production"]["included_scopes"], production_scopes)
        for name, scope in report["scopes"].items():
            summary = scope["summary"]
            for metric in ("lines", "functions", "regions"):
                self.assertGreater(summary[metric]["count"], 0, name)
                expected = round(100.0 * summary[metric]["covered"] / summary[metric]["count"], 2)
                self.assertEqual(summary[metric]["percent"], expected, (name, metric))
            self.assertFalse(summary["branches"]["available"], name)
            self.assertIsNone(summary["branches"]["percent"], name)


class CoverageToolchainTests(unittest.TestCase):
    def test_rustup_multiline_banner_version_is_selected_not_first_line(self) -> None:
        completed = mock.Mock(returncode=0, stdout="LLVM (http://llvm.org/):\n  LLVM version 22.1.2-rust-1.95.0-stable\n  Optimized build.\n")
        with mock.patch.object(q0_coverage.subprocess, "run", return_value=completed):
            self.assertEqual(q0_coverage.tool_version(["llvm-cov"], {}), "LLVM version 22.1.2-rust-1.95.0-stable")
        q0_coverage.validate_toolchain(
            "rustc 1.95.0\nLLVM version: 22.1.2\n",
            "LLVM version 22.1.2-rust-1.95.0-stable",
            "LLVM version 22.1.2-rust-1.95.0-stable",
        )

    def test_llvm_major_and_matching_toolchain_validation(self) -> None:
        self.assertEqual(q0_coverage.llvm_major("LLVM version: 22.1.2"), 22)
        self.assertEqual(q0_coverage.llvm_major("Apple LLVM version 21.0.0 (clang-2100.0.123.102)"), 21)
        self.assertEqual(q0_coverage.llvm_major("Homebrew LLVM version 22.1.8"), 22)
        self.assertIsNone(q0_coverage.llvm_major("unrecognized tool banner"))
        compiler = "rustc 1.95.0\nLLVM version: 22.1.2\n"
        q0_coverage.validate_toolchain(compiler, "LLVM version 22.1.2", "Homebrew LLVM version 22.1.8")
        with self.assertRaisesRegex(q0_coverage.CoverageError, "LLVM toolchain mismatch: rustc uses LLVM 22"):
            q0_coverage.validate_toolchain(compiler, "Apple LLVM version 21.0.0", "Apple LLVM version 21.0.0")
        with self.assertRaisesRegex(q0_coverage.CoverageError, "LLVM toolchain mismatch"):
            q0_coverage.validate_toolchain(compiler, "LLVM version 22.1.2", "LLVM version 21.1.8")
        with self.assertRaisesRegex(q0_coverage.CoverageError, "cannot determine LLVM major version from rustc"):
            q0_coverage.validate_toolchain("rustc 1.95.0", "LLVM version 22.1.2", "LLVM version 22.1.2")
        with self.assertRaisesRegex(q0_coverage.CoverageError, "cannot determine LLVM major version from llvm-cov"):
            q0_coverage.validate_toolchain(compiler, "", "LLVM version 22.1.2")

    def test_run_checked_captures_warnings_after_zero_exit(self) -> None:
        code = "import sys; sys.stderr.write('warning: coverage data version mismatch\\n')"
        argv = [sys.executable, "-c", code]
        env = os.environ.copy()
        plain = q0_coverage.run_checked(argv, env, "fake llvm tool")
        self.assertEqual(plain.returncode, 0)
        self.assertIn("version mismatch", plain.stderr)
        with self.assertRaisesRegex(q0_coverage.CoverageError, "(?s)emitted LLVM diagnostics despite exit 0.*version mismatch"):
            q0_coverage.run_checked(argv, env, "fake llvm tool", strict_diagnostics=True)
        failing = [sys.executable, "-c", "import sys; sys.stderr.write('fatal: bad profile\\n'); sys.exit(7)"]
        with self.assertRaisesRegex(q0_coverage.CoverageError, "(?s)failed with exit code 7.*bad profile"):
            q0_coverage.run_checked(failing, env, "fake llvm tool", strict_diagnostics=True)

    def test_inventory_detects_missing_extra_and_empty_workspace_sources(self) -> None:
        def populate(root: Path) -> dict:
            files = []
            for _scope, (prefix, _kind) in q0_coverage.SOURCE_SCOPES.items():
                path = root / prefix / "lib.rs"
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text("fn unit() {}\n", encoding="utf-8")
                files.append(entry(str(path), (1, 2), (1, 2), (1, 2)))
            return {"data": [{"files": files}]}

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            export = populate(root)
            scopes = q0_coverage.summarize_export(export, root)
            q0_coverage.validate_inventory(scopes, root)
            missing_export = {"data": [{"files": export["data"][0]["files"][1:]}]}
            with self.assertRaisesRegex(q0_coverage.CoverageError, "not_in_export.*yone-core/src/lib.rs"):
                q0_coverage.validate_inventory(q0_coverage.summarize_export(missing_export, root), root)
            ghost = entry(str(root / "crates/yone-core/src/ghost.rs"), (1, 2), (1, 1), (1, 2))
            extra_export = {"data": [{"files": export["data"][0]["files"] + [ghost]}]}
            with self.assertRaisesRegex(q0_coverage.CoverageError, "not_on_disk.*yone-core/src/ghost.rs"):
                q0_coverage.validate_inventory(q0_coverage.summarize_export(extra_export, root), root)
            with self.subTest("empty tree"):
                with tempfile.TemporaryDirectory() as empty:
                    empty_root = Path(empty)
                    (empty_root / "crates/yone-core/src").mkdir(parents=True)
                    with self.assertRaisesRegex(q0_coverage.CoverageError, "empty workspace source tree for scope core"):
                        q0_coverage.source_inventory(empty_root)
            with self.subTest("missing tree"):
                with tempfile.TemporaryDirectory() as missing:
                    with self.assertRaisesRegex(q0_coverage.CoverageError, "missing workspace source tree for scope core"):
                        q0_coverage.source_inventory(Path(missing))
            (root / "crates/yone-core/src/extra.rs").write_text("fn extra() {}\n", encoding="utf-8")
            with self.assertRaisesRegex(q0_coverage.CoverageError, "not_in_export.*yone-core/src/extra.rs"):
                q0_coverage.validate_inventory(scopes, root)


class PerBinaryAttributionTests(unittest.TestCase):
    def test_profile_signature_parses_test_and_probe_names(self) -> None:
        self.assertEqual(
            q0_coverage.profile_signature("test-86863-4320472203249535467_0.profraw", q0_coverage.PROFILE_TEST_PREFIX, True),
            "4320472203249535467_0",
        )
        self.assertEqual(
            q0_coverage.profile_signature("probe-957519852811454176_0.profraw", q0_coverage.PROFILE_PROBE_PREFIX, False),
            "957519852811454176_0",
        )
        for name, prefix, with_pid in (
            ("test-abc.profraw", q0_coverage.PROFILE_TEST_PREFIX, True),
            ("test--sig.profraw", q0_coverage.PROFILE_TEST_PREFIX, True),
            ("test-12-sig.txt", q0_coverage.PROFILE_TEST_PREFIX, True),
            ("other-12-sig.profraw", q0_coverage.PROFILE_TEST_PREFIX, True),
            ("probe-.profraw", q0_coverage.PROFILE_PROBE_PREFIX, False),
        ):
            with self.subTest(name=name), self.assertRaises(q0_coverage.CoverageError):
                q0_coverage.profile_signature(name, prefix, with_pid)

    def test_select_file_views_never_mixes_counters_across_executables(self) -> None:
        def counters(lines: tuple[int, int], functions: tuple[int, int], regions: tuple[int, int]) -> dict:
            return {
                "lines": {"count": lines[1], "covered": lines[0]},
                "functions": {"count": functions[1], "covered": functions[0]},
                "regions": {"count": regions[1], "covered": regions[0]},
                "branches": {"count": 0, "covered": 0},
            }

        first = ("/b/one", {
            "crates/yone-core/src/lib.rs": counters((1, 10), (1, 2), (1, 3)),
            "crates/yone-ffi/src/lib.rs": counters((0, 4), (0, 1), (0, 1)),
        })
        second = ("/b/two", {
            "crates/yone-core/src/lib.rs": counters((9, 12), (2, 2), (4, 5)),
        })
        entries = q0_coverage.select_file_views([first, second])
        self.assertEqual([item["filename"] for item in entries], [
            str(q0_coverage.ROOT / "crates/yone-core/src/lib.rs"),
            str(q0_coverage.ROOT / "crates/yone-ffi/src/lib.rs"),
        ])
        core = entries[0]["summary"]
        self.assertEqual((core["lines"]["covered"], core["lines"]["count"]), (9, 12))
        self.assertEqual((core["functions"]["covered"], core["functions"]["count"]), (2, 2))
        self.assertEqual((core["regions"]["covered"], core["regions"]["count"]), (4, 5))
        ffi = entries[1]["summary"]
        self.assertEqual((ffi["lines"]["covered"], ffi["lines"]["count"]), (0, 4))
        self.assertEqual(q0_coverage.select_file_views([second, first]), entries)

    def test_uninstrumented_sources_are_recorded_with_zero_counters(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            measured = root / "crates/yone-core/src/lib.rs"
            uninstrumented = root / "crates/yone-core/src/root.rs"
            for path in (measured, uninstrumented):
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text("fn unit() {}\n", encoding="utf-8")
            for scope, (prefix, _kind) in q0_coverage.SOURCE_SCOPES.items():
                if scope != "core":
                    (root / prefix).mkdir(parents=True, exist_ok=True)
                    (root / prefix / "lib.rs").write_text("fn unit() {}\n", encoding="utf-8")
            entries = [{"filename": str(measured), "summary": {metric: {"count": 2, "covered": 1} for metric in q0_coverage.METRICS}}]
            filled = q0_coverage.with_uninstrumented_files(entries, root)
            names = [item["filename"] for item in filled]
            self.assertEqual(names.count(str(measured)), 1)
            self.assertEqual(names.count(str(uninstrumented)), 1)
            self.assertEqual(len(names), len(set(names)))
            added = [item for item in filled if item["filename"] == str(uninstrumented)]
            self.assertEqual(len(added), 1)
            for metric in q0_coverage.METRICS:
                self.assertEqual(added[0]["summary"][metric], {"count": 0, "covered": 0})
            # Idempotent: an already recorded file is never duplicated.
            self.assertEqual(q0_coverage.with_uninstrumented_files(filled, root), filled)

    def test_workspace_file_counters_keeps_only_workspace_sources(self) -> None:
        source = str(q0_coverage.ROOT / "crates/yone-core/src/lib.rs")
        export = {"data": [{"files": [
            entry(source, (1, 2), (1, 2), (1, 2)),
            entry("/elsewhere/crates/yone-core/src/lib.rs", (9, 9), (9, 9), (9, 9)),
        ]}]}
        self.assertEqual(list(q0_coverage.workspace_file_counters(export)), ["crates/yone-core/src/lib.rs"])
        duplicate = {"data": [{"files": [entry(source, (1, 2), (1, 2), (1, 2)), entry(source, (1, 2), (1, 2), (1, 2))]}]}
        with self.assertRaises(q0_coverage.CoverageError):
            q0_coverage.workspace_file_counters(duplicate)
        for malformed in (None, {}, {"data": []}, {"data": [{"files": "nope"}]}):
            with self.subTest(malformed=malformed), self.assertRaises(q0_coverage.CoverageError):
                q0_coverage.workspace_file_counters(malformed)


if __name__ == "__main__":
    unittest.main()
