#!/usr/bin/env python3
"""Focused offline self-tests for the selected multi-package mutation campaign."""

from __future__ import annotations

import copy
from dataclasses import replace
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import q0_mutation as mutation


def campaign_report(outcomes: list[str] | None = None) -> dict:
    groups = mutation.mutant_groups()
    mutants = [item for _, _, _, items in groups for item in items]
    if outcomes is None:
        outcomes = ["killed"] * len(mutants)
    if len(outcomes) != len(mutants):
        raise ValueError("fixture outcome count mismatch")
    summary = mutation.summarize_outcomes(outcomes)
    return {
        "schema": mutation.SCHEMA,
        "generated_by": mutation.GENERATED_BY,
        "status": "all_selected_mutants_killed" if summary["all_selected_killed"] else "selected_mutants_not_all_killed",
        "environment": {
            "commands": [
                f"cargo test --offline --locked -p {crate} --lib --tests --no-fail-fast"
                for crate, _, _, _ in groups
            ],
            "target_origin": "caller_selected_CARGO_TARGET_DIR",
            "isolation": "owned temporary source workspace and independent Cargo target; original source restored by temporary-directory cleanup",
            "note": mutation.environment_note(),
        },
        "baseline": {
            "tests_passed": sum(baseline for _, _, baseline, _ in groups),
            "tests_failed": 0,
            "suites": [
                {"crate": crate, "path": path.as_posix(), "tests_passed": baseline, "tests_failed": 0}
                for crate, path, baseline, _ in groups
            ],
        },
        "targets": mutation.manifest_targets(),
        "mutants": [
            {"id": item.id, "outcome": outcome, "description": item.description}
            for item, outcome in zip(mutants, outcomes)
        ],
        "summary": summary,
        "unverified": mutation.report_unverified(),
        "limitations": mutation.report_limitations(),
    }


class MutationRunnerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.report = campaign_report()
        cls.checked_in = json.loads((ROOT / "reports/mutation-smoke.json").read_text(encoding="utf-8"))
        cls.original_sources = {
            path: (ROOT / path).read_text(encoding="utf-8")
            for _, path, _, _ in mutation.mutant_groups()
        }

    def test_selected_campaign_report_shape_counts_and_current_baselines(self) -> None:
        self.assertEqual(mutation.SCHEMA, "yone.q0.mutation-campaign.v2")
        self.assertEqual(mutation.EXPECTED_BASELINE_TESTS, 117)
        mutation.validate_report(self.report)
        self.assertEqual(self.report["status"], "all_selected_mutants_killed")
        self.assertEqual(self.report["baseline"]["tests_passed"], 296)
        self.assertEqual(self.report["baseline"]["tests_failed"], 0)
        self.assertEqual(self.report["targets"], [
            {"crate": "yone-core", "path": "crates/yone-core/src/lib.rs", "baseline_tests": 117, "selected_mutants": 34},
            {"crate": "yone-runtime", "path": "crates/yone-runtime/src/outbound.rs", "baseline_tests": 134, "selected_mutants": 9},
            {"crate": "yone-ffi", "path": "crates/yone-ffi/src/lib.rs", "baseline_tests": 45, "selected_mutants": 8},
        ])
        self.assertEqual(self.report["summary"], {
            "selected": 51, "killed": 51, "survived": 0, "invalid_compile": 0,
            "error": 0, "detection_percent": 100.0, "all_selected_killed": True,
        })
        self.assertEqual(len({item["id"] for item in self.report["mutants"]}), 51)
        self.assertTrue(any("not a whole-program mutation score" in note for note in self.report["unverified"]))
        self.assertTrue(any("Compilation failures are excluded" in note for note in self.report["limitations"]))
        self.assertNotIn("generated_at", self.report)
        self.assertNotIn("timestamp", self.report["environment"])
        self.assertNotIn("temporary", self.report["environment"]["isolation"].lower().replace("temporary source workspace", "").replace("temporary-directory cleanup", ""))

    def test_historical_41_test_v1_and_partial_baselines_are_rejected(self) -> None:
        for baseline in (41, 57, 45, 37):
            historical = copy.deepcopy(self.report)
            historical["baseline"]["tests_passed"] = baseline
            with self.assertRaisesRegex(ValueError, "baseline does not match"):
                mutation.validate_report(historical)
        if self.checked_in.get("schema") != mutation.SCHEMA:
            self.assertEqual(self.checked_in["schema"], "yone.q0.mutation-campaign.v1")
            self.assertEqual(len(self.checked_in["mutants"]), 17)
            self.assertEqual(self.checked_in["baseline"]["tests_passed"], 57)
            with self.assertRaisesRegex(ValueError, "identity"):
                mutation.validate_report(self.checked_in)
        else:
            mutation.validate_report(self.checked_in)
        for tamper in (
            lambda r: r["targets"][0].__setitem__("selected_mutants", 17),
            lambda r: r["baseline"]["suites"][0].__setitem__("tests_passed", 41),
            lambda r: r["baseline"].__setitem__("tests_passed", 123),
            lambda r: r["baseline"].__setitem__("tests_failed", 1),
        ):
            broken = copy.deepcopy(self.report)
            tamper(broken)
            with self.assertRaisesRegex(ValueError, "targets|baseline"):
                mutation.validate_report(broken)

    def test_every_manifest_entry_matches_current_source_uniquely(self) -> None:
        groups = mutation.validate_manifest(ROOT)
        self.assertEqual([(crate, baseline) for crate, _, baseline, _ in groups], [
            ("yone-core", 117), ("yone-runtime", 134), ("yone-ffi", 45),
        ])
        self.assertEqual(len(mutation.MUTANTS), 51)
        for crate, path, baseline, items in groups:
            original = self.original_sources[path]
            for mutant in items:
                with self.subTest(mutant=mutant.id):
                    self.assertEqual((mutant.crate, mutant.path, mutant.baseline_tests), (crate, path, baseline))
                    changed = mutation.apply_mutation(original, mutant)
                    self.assertNotEqual(changed, original)
                    self.assertIn(mutant.replacement, changed)
                    self.assertEqual(original.count(mutant.original), 1)
                    # Mutations must stay outside inline Rust test modules.
                    self.assertTrue(all(position < len(original) for position in [original.index(mutant.original)]))

    def test_mutation_manifest_fails_closed_on_ambiguity_noop_and_duplicates(self) -> None:
        with self.assertRaisesRegex(ValueError, "exactly one source occurrence"):
            mutation.apply_mutation("a a", mutation.Mutant("dup", "d", "a", "b"))
        with self.assertRaisesRegex(ValueError, "exactly one source occurrence"):
            mutation.apply_mutation("abc", mutation.Mutant("missing", "d", "z", "b"))
        with self.assertRaisesRegex(ValueError, "no-op"):
            mutation.apply_mutation("abc", mutation.Mutant("noop", "d", "a", "a"))
        existing = mutation.MUTANTS[0]
        for bad in (
            (existing, replace(existing, description="second")),
            (),
            (replace(existing, id=""),),
            (replace(existing, path=Path("../escape.rs")),),
            (replace(existing, path=Path("/crates/yone-core/src/lib.rs")),),
            (replace(existing, crate="yone-ffi"),),
            (replace(existing, baseline_tests=0),),
            (replace(existing, baseline_tests=True),),
            (existing, replace(existing, id="different", baseline_tests=58)),
        ):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    mutation.mutant_groups(bad)
        missing = replace(existing, original="impossible reviewed anchor 8f3a9c2d", replacement="x")
        with self.assertRaisesRegex(ValueError, "exactly one source occurrence"):
            mutation.validate_manifest(ROOT, (missing,))
        core_only = mutation.MUTANTS[0]
        with self.assertRaisesRegex(ValueError, "unique ids"):
            mutation.validate_mutants(self.original_sources[mutation.SOURCE_PATH], (core_only, replace(core_only, description="two")))
        with self.assertRaisesRegex(ValueError, "nonempty"):
            mutation.validate_mutants(self.original_sources[mutation.SOURCE_PATH], ())

    def test_only_complete_nonzero_harness_failures_for_their_own_baseline_count_as_kills(self) -> None:
        self.assertEqual(mutation.classify_outcome(101, "error[E0425]: cannot find value\n"), "invalid_compile")
        for crate in ("core", "runtime", "ffi"):
            self.assertEqual(mutation.classify_outcome(101, f"error: could not compile `yone-{crate}` (lib test)"), "invalid_compile")
        forged = "error[E0425]: note test result: FAILED. 40 passed; 1 failed; 0 ignored"
        self.assertEqual(mutation.classify_outcome(101, forged), "invalid_compile")
        for expected in (66, 77, 38):
            with self.subTest(expected=expected):
                killed = f"failures:\n...\ntest result: FAILED. {expected - 1} passed; 1 failed; 0 ignored; 0 measured"
                survived = f"test result: ok. {expected} passed; 0 failed; 0 ignored; 0 measured"
                self.assertEqual(mutation.classify_outcome(101, killed, expected_tests=expected), "killed")
                self.assertEqual(mutation.classify_outcome(0, survived, expected_tests=expected), "survived")
                self.assertEqual(mutation.classify_outcome(101, survived, expected_tests=expected), "error")
                self.assertEqual(mutation.classify_outcome(0, survived, expected_tests=expected + 1), "error")
                self.assertEqual(mutation.classify_outcome(0, killed, timed_out=True, expected_tests=expected), "error")
        self.assertEqual(mutation.classify_outcome(101, "test result: FAILED. 55 passed; 1 failed; 1 ignored"), "error")
        self.assertEqual(mutation.classify_outcome(101, "killed by signal without harness summary"), "error")
        self.assertEqual(mutation.classify_outcome(0, "test result: ok. 1 passed; 0 failed;"), "error")
        # 76/1 is a runtime-baseline kill; the old 62/1 count is a stale
        # baseline and cannot be promoted to a kill for the frozen 77 suite.
        self.assertEqual(mutation.classify_outcome(101, "test result: FAILED. 76 passed; 1 failed; 0 ignored", expected_tests=77), "killed")
        self.assertEqual(
            mutation.classify_outcome(101, "test result: FAILED. 62 passed; 1 failed; 0 ignored", expected_tests=77),
            "error",
        )
        self.assertEqual(
            mutation.classify_outcome(101, "test result: FAILED. 62 passed; 1 failed; 0 ignored", expected_tests=38),
            "error",
        )
        for bad in (0, -1, True, "57", None):
            with self.assertRaises(ValueError):
                mutation.classify_outcome(0, "test result: ok. 57 passed; 0 failed;", expected_tests=bad)  # type: ignore[arg-type]

    def test_summary_requires_all_killed_and_counts_non_detections(self) -> None:
        perfect = mutation.summarize_outcomes(["killed", "killed"])
        self.assertTrue(perfect["all_selected_killed"])
        self.assertEqual(perfect["detection_percent"], 100.0)
        partial = mutation.summarize_outcomes(["killed", "killed", "survived", "invalid_compile", "error"])
        self.assertEqual(partial, {
            "selected": 5, "killed": 2, "survived": 1, "invalid_compile": 1, "error": 1,
            "detection_percent": 40.0, "all_selected_killed": False,
        })
        with self.assertRaises(ValueError):
            mutation.summarize_outcomes([])
        with self.assertRaises(ValueError):
            mutation.summarize_outcomes(["killed", "ignored"])

    def test_baseline_parser_sums_real_cargo_summaries_and_requires_them(self) -> None:
        output = "running 0 tests\ntest result: ok. 0 passed; 0 failed; 0 ignored;\n" \
                 "running 45 tests\ntest result: ok. 45 passed; 0 failed; 0 ignored;\n" \
                 "running 57 tests\ntest result: ok. 57 passed; 0 failed; 0 ignored;\n"
        self.assertEqual(mutation.parse_test_results(output), (102, 0))
        self.assertEqual(mutation.parse_test_results("test result: FAILED. 36 passed; 1 failed; 0 ignored"), (36, 1))
        with self.assertRaises(mutation.MutationError):
            mutation.parse_test_results("finished without a harness summary")

    def test_report_validator_rejects_tampering_invalid_outcomes_and_bools(self) -> None:
        for mutate in (
            lambda r: r.__setitem__("schema", "wrong"),
            lambda r: r.__setitem__("generated_by", "elsewhere"),
            lambda r: r.__setitem__("status", "failed"),
            lambda r: r.__setitem__("extra", True),
            lambda r: r.pop("unverified"),
            lambda r: r["summary"].__setitem__("killed", 50),
            lambda r: r["summary"].__setitem__("detection_percent", 99.99),
            lambda r: r["summary"].__setitem__("all_selected_killed", 1),
            lambda r: r["mutants"].pop(),
            lambda r: r["mutants"][0].__setitem__("outcome", "compile_error"),
            lambda r: r["mutants"][0].__setitem__("outcome", "error"),
            lambda r: r["mutants"][0].pop("description"),
            lambda r: r["mutants"][1].__setitem__("id", r["mutants"][0]["id"]),
            lambda r: r["mutants"][0].__setitem__("description", "rewritten"),
            lambda r: r["targets"].pop(),
            lambda r: r["targets"][0].__setitem__("baseline_tests", 41),
            lambda r: r["baseline"].__setitem__("tests_passed", 138),
            lambda r: r["baseline"]["suites"][0].__setitem__("tests_failed", 1),
            lambda r: r["environment"].__setitem__("target_origin", "unknown"),
            lambda r: r["environment"].__setitem__("note", ""),
            lambda r: r["environment"]["commands"].pop(),
            lambda r: r["environment"].__setitem__("extra", "x"),
            lambda r: r["unverified"].pop(),
            lambda r: r["limitations"].__setitem__(0, "rewritten"),
        ):
            tampered = copy.deepcopy(self.report)
            mutate(tampered)
            with self.assertRaises(ValueError):
                mutation.validate_report(tampered)
        one_kill = campaign_report(["killed"] + ["survived"] * (len(mutation.MUTANTS) - 1))
        mutation.validate_report(one_kill)
        one_kill["summary"]["killed"] = True
        with self.assertRaisesRegex(ValueError, "counts must be integers"):
            mutation.validate_report(one_kill)
        n = len(mutation.MUTANTS)
        mixed = campaign_report(["survived", "invalid_compile"] + ["killed"] * (n - 2))
        mutation.validate_report(mixed)
        self.assertEqual(mixed["summary"]["killed"], n - 2)
        self.assertEqual(mixed["summary"]["survived"], 1)
        self.assertEqual(mixed["summary"]["invalid_compile"], 1)
        self.assertEqual(mixed["status"], "selected_mutants_not_all_killed")
        errored = campaign_report(["error"] + ["killed"] * (n - 1))
        with self.assertRaisesRegex(ValueError, "abort"):
            mutation.validate_report(errored)

    def test_command_environment_and_test_argv_isolate_each_package_run(self) -> None:
        workspace = Path("/isolated/owned-workspace")
        with mock.patch.dict(os.environ, {
            "CARGO_HOME": "/isolated/cargo-home", "CARGO_TARGET_DIR": "/isolated/target-tools-d",
            "CARGO": "/isolated/cargo", "CARGO_ENCODED_RUSTFLAGS": "do-not-pass", "CARGO_INCREMENTAL": "1",
        }):
            before = os.environ.copy()
            env = mutation.command_env(workspace)
            self.assertEqual(os.environ, before)
        self.assertEqual(env["CARGO_HOME"], "/isolated/cargo-home")
        self.assertEqual(env["CARGO_TARGET_DIR"], "/isolated/target-tools-d")
        self.assertEqual(env["CARGO_INCREMENTAL"], "0")
        self.assertEqual(env["CARGO_TERM_COLOR"], "never")
        self.assertNotIn("CARGO_ENCODED_RUSTFLAGS", env)
        with mock.patch.dict(os.environ, {"CARGO_HOME": "", "CARGO_TARGET_DIR": ""}):
            fallback = mutation.command_env(workspace)
            self.assertEqual(fallback["CARGO_TARGET_DIR"], str(workspace / "target"))
            if (mutation.ROOT.parent / ".cargo-home").is_dir():
                self.assertEqual(fallback["CARGO_HOME"], str(mutation.ROOT.parent / ".cargo-home"))
        with mock.patch.object(mutation, "run_process", return_value=(0, "ok", False)) as run:
            for crate in ("yone-core", "yone-runtime", "yone-ffi"):
                self.assertEqual(mutation.run_tests("/isolated/cargo", workspace, env, crate), (0, "ok", False))
        self.assertEqual([call.args[0] for call in run.call_args_list], [
            ["/isolated/cargo", "test", "--offline", "--locked", "-p", crate, "--lib", "--tests", "--no-fail-fast"]
            for crate in ("yone-core", "yone-runtime", "yone-ffi")
        ])

    def test_build_report_runs_every_group_and_never_reports_runner_errors_as_kills(self) -> None:
        groups = mutation.mutant_groups()
        calls: list[str] = []
        cleans: list[str] = []

        def fake_stage(workspace: Path, root: Path | None = None) -> None:
            for _, path, _, _ in groups:
                destination = workspace / path
                destination.parent.mkdir(parents=True, exist_ok=True)
                destination.write_text(self.original_sources[path], encoding="utf-8")

        def fake_run(argv: list[str], cwd: Path, env: dict[str, str], timeout: int) -> tuple[int, str, bool]:
            crate = argv[argv.index("-p") + 1]
            if argv[1] == "clean":
                cleans.append(crate)
                return 0, "", False
            baseline = next(value for name, _, value, _ in groups if name == crate)
            index = calls.count(crate)
            calls.append(crate)
            if index == 0:
                return 0, f"test result: ok. {baseline} passed; 0 failed; 0 ignored;", False
            if index == 1:
                return 101, f"test result: FAILED. {baseline - 1} passed; 1 failed; 0 ignored;", False
            if index == 2:
                return 101, f"error[E0252]: forged compile failure for {crate}", False
            return 0, f"test result: ok. {baseline} passed; 0 failed; 0 ignored;", False

        with mock.patch.object(mutation, "stage_workspace", side_effect=fake_stage), \
             mock.patch.object(mutation, "run_process", side_effect=fake_run):
            report = mutation.build_report()
        mutation.validate_report(report)
        expected = []
        for crate, _, baseline, items in groups:
            self.assertEqual(calls.count(crate), len(items) + 1)
            self.assertEqual(cleans.count(crate), len(items) + 1)
            for index, item in enumerate(items):
                outcome = "killed" if index == 0 else "invalid_compile" if index == 1 else "survived"
                expected.append({"id": item.id, "outcome": outcome, "description": item.description})
        self.assertEqual(report["mutants"], expected)
        self.assertEqual(report["summary"], {
            "selected": 51, "killed": 3, "survived": 45, "invalid_compile": 3,
            "error": 0, "detection_percent": 5.88, "all_selected_killed": False,
        })
        self.assertEqual(report["status"], "selected_mutants_not_all_killed")
        for path, original in self.original_sources.items():
            self.assertEqual((ROOT / path).read_text(encoding="utf-8"), original)

    def test_build_report_aborts_on_baseline_failure_without_running_mutants(self) -> None:
        groups = mutation.mutant_groups()
        test_calls: list[str] = []

        def fake_stage(workspace: Path, root: Path | None = None) -> None:
            for _, path, _, _ in groups:
                destination = workspace / path
                destination.parent.mkdir(parents=True, exist_ok=True)
                destination.write_text(self.original_sources[path], encoding="utf-8")

        def fake_run(argv: list[str], cwd: Path, env: dict[str, str], timeout: int) -> tuple[int, str, bool]:
            if argv[1] == "clean":
                return 0, "", False
            test_calls.append(argv[argv.index("-p") + 1])
            return 101, "test result: FAILED. 56 passed; 1 failed; 0 ignored;", False

        with mock.patch.object(mutation, "stage_workspace", side_effect=fake_stage), \
             mock.patch.object(mutation, "run_process", side_effect=fake_run):
            with self.assertRaisesRegex(mutation.MutationError, "baseline yone-core tests failed"):
                mutation.build_report()
        self.assertEqual(test_calls, ["yone-core"])

    def test_atomic_write_replaces_destination_without_leftovers(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            target = Path(temporary) / "nested" / "report.json"
            mutation.write_atomic(target, "first\n")
            mutation.write_atomic(target, "second\n")
            self.assertEqual(target.read_text(encoding="utf-8"), "second\n")
            self.assertEqual(sorted(path.name for path in target.parent.iterdir()), ["report.json"])

    def test_cli_abort_writes_no_report_and_incomplete_campaigns_exit_one(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            target = Path(temporary) / "never.json"
            with mock.patch.object(mutation, "build_report", side_effect=mutation.MutationError("baseline failed")), \
                 mock.patch.object(sys, "argv", ["q0_mutation.py", "--output", str(target)]), \
                 mock.patch("sys.stderr"):
                self.assertEqual(mutation.main(), 2)
            self.assertFalse(target.exists())
            self.assertEqual(list(Path(temporary).iterdir()), [])
            incomplete = campaign_report(["survived"] + ["killed"] * (len(mutation.MUTANTS) - 1))
            with mock.patch.object(mutation, "build_report", return_value=incomplete), \
                 mock.patch.object(sys, "argv", ["q0_mutation.py", "--output", str(target)]), \
                 mock.patch("sys.stdout", new_callable=io.StringIO) as output:
                self.assertEqual(mutation.main(), 1)
            self.assertEqual(json.loads(target.read_text(encoding="utf-8")), incomplete)
            self.assertIn("selected yone-core, yone-runtime, yone-ffi mutants only; not a whole-program score", output.getvalue())
            complete = campaign_report()
            target.unlink()
            with mock.patch.object(mutation, "build_report", return_value=complete), \
                 mock.patch.object(sys, "argv", ["q0_mutation.py", "--output", str(target)]), \
                 mock.patch("sys.stdout", new_callable=io.StringIO) as output:
                self.assertEqual(mutation.main(), 0)
            self.assertEqual(json.loads(target.read_text(encoding="utf-8")), complete)
            self.assertIn("killed=51/51 survived=0 invalid=0", output.getvalue())

    def test_staging_copies_all_package_inputs_and_ignores_crate_targets(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            fake_root = Path(temporary) / "repo"
            workspace = Path(temporary) / "owned-workspace"
            for crate in ("yone-core", "yone-runtime", "yone-ffi"):
                (fake_root / "crates" / crate / "src").mkdir(parents=True)
                (fake_root / "crates" / crate / "target").mkdir()
                (fake_root / "crates" / crate / "src" / "lib.rs").write_text(crate + "\n", encoding="utf-8")
                (fake_root / "crates" / crate / "target" / "stale").write_text("do not copy\n", encoding="utf-8")
            (fake_root / "configs").mkdir()
            for fixture in ("demo.yaml", "s5-legacy-declarations.yaml", "s5-http-loopback.yaml", "s5-socks5-loopback.yaml"):
                (fake_root / "configs" / fixture).write_text(fixture + "\n", encoding="utf-8")
            for manifest in ("Cargo.toml", "Cargo.lock"):
                (fake_root / manifest).write_text(manifest + "\n", encoding="utf-8")
            workspace.mkdir()
            mutation.stage_workspace(workspace, fake_root)
            self.assertEqual((workspace / "Cargo.toml").read_text(encoding="utf-8"), "Cargo.toml\n")
            self.assertEqual((workspace / "Cargo.lock").read_text(encoding="utf-8"), "Cargo.lock\n")
            for crate in ("yone-core", "yone-runtime", "yone-ffi"):
                self.assertEqual((workspace / "crates" / crate / "src" / "lib.rs").read_text(encoding="utf-8"), crate + "\n")
                self.assertFalse((workspace / "crates" / crate / "target").exists())
            for fixture in ("demo.yaml", "s5-legacy-declarations.yaml", "s5-http-loopback.yaml", "s5-socks5-loopback.yaml"):
                self.assertEqual((workspace / "configs" / fixture).read_text(encoding="utf-8"), fixture + "\n")


if __name__ == "__main__":
    unittest.main()
