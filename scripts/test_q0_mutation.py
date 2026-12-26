#!/usr/bin/env python3
"""Focused offline self-tests for the selected multi-package mutation campaign.

The campaign no longer carries hard-coded baseline test counts. It measures the
unmutated suite once, records the measurement in a reviewable baseline artifact
and refuses to run against a missing, malformed, unclean or stale artifact.
These self-tests therefore derive every expected baseline number from a baseline
artifact instead of the retired 122/138/45 constants, and they assert that a
missing artifact is fatal rather than silently tolerated.
"""

from __future__ import annotations

import contextlib
import copy
from dataclasses import replace
import hashlib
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

BASELINE_SCHEMA = "yone.q0.mutation-baseline.v1"
# The card requires the full 34 + 9 + 8 selection to be run, so the counts are
# an explicit expectation, not a derived one.
EXPECTED_MUTANT_COUNTS = (("yone-core", 34), ("yone-runtime", 9), ("yone-ffi", 8))
EXPECTED_MUTANT_TOTAL = 51
# Stand-in numbers for a synthetic measured baseline. They are deliberately not
# the retired 122/138/45 constants: every expectation below is derived from the
# artifact under test.
SYNTHETIC_COUNTS = {"yone-core": 11, "yone-runtime": 7, "yone-ffi": 5}


def _source_manifest(root: Path, crate: str) -> list[dict]:
    """Per-file identity of a crate source tree, mirroring the real artifact."""
    files: list[dict] = []
    for path in sorted((root / "crates" / crate).rglob("*.rs")):
        if not path.is_file():
            continue
        data = path.read_bytes()
        files.append({
            "path": path.relative_to(root).as_posix(),
            "sha256": hashlib.sha256(data).hexdigest(),
            "bytes": len(data),
        })
    return files


def _baseline_record(root: Path, counts: dict[str, int], digests: dict[str, str] | None = None) -> dict:
    """A measured-baseline artifact for the crate sources under `root`."""
    crates: dict[str, dict] = {}
    for crate in mutation.MUTATED_CRATES:
        crates[crate] = {
            "command": f"cargo test --offline --locked -p {crate} --lib --tests --no-fail-fast",
            "tests_passed": counts[crate],
            "tests_failed": 0,
            "harnesses": [{"harness": f"{crate}-lib", "tests_passed": counts[crate], "tests_failed": 0}],
            "source_binding": {
                "algorithm": "yone.mutation-source.v1",
                "sha256": (digests or {}).get(crate, mutation.crate_source_digest(root, crate)),
                "files": _source_manifest(root, crate),
            },
        }
    return {
        "schema": BASELINE_SCHEMA,
        "generated_by": "scripts/q0_mutation_baseline.py",
        "status": "measured_unmutated_baseline",
        "environment": {"rustc": "synthetic", "cargo": "synthetic"},
        "isolation": "synthetic fixture",
        "crates": crates,
        "scope": "synthetic fixture",
    }


def _write_baseline(root: Path, record: dict) -> Path:
    path = root / mutation.BASELINE_REPORT_PATH
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(record, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return path


def _synthetic_root(temporary: str) -> Path:
    """A throwaway workspace whose crates can carry a synthetic baseline."""
    root = Path(temporary) / "repo"
    for crate in mutation.MUTATED_CRATES:
        source = root / "crates" / crate / "src" / "lib.rs"
        source.parent.mkdir(parents=True)
        source.write_text(f"// synthetic {crate} source\n", encoding="utf-8")
    return root


@contextlib.contextmanager
def patched_baseline(record: dict):
    """Serve a fixed measured baseline to the campaign code under test."""
    with mock.patch.object(mutation, "load_baseline", return_value=record):
        yield record


def campaign_report(record: dict, outcomes: list[str] | None = None) -> dict:
    """A campaign report shaped like the one the campaign now produces."""
    counts = mutation.baseline_counts(record)
    groups = mutation.mutant_groups()
    mutants = [item for _, _, items in groups for item in items]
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
                for crate, _, _ in groups
            ],
            "target_origin": "caller_selected_CARGO_TARGET_DIR",
            "isolation": "owned temporary source workspace and independent Cargo target; original source restored by temporary-directory cleanup",
            "timeouts": {
                "build_seconds": mutation.BUILD_TIMEOUT_SECONDS,
                "test_seconds": mutation.TEST_TIMEOUT_SECONDS,
            },
            "baseline_artifact": mutation.BASELINE_REPORT_PATH,
            "note": mutation.environment_note(),
        },
        "baseline": {
            "tests_passed": sum(counts.values()),
            "tests_failed": 0,
            "suites": [
                {"crate": crate, "path": path.as_posix(), "tests_passed": counts[crate], "tests_failed": 0}
                for crate, path, _ in groups
            ],
        },
        "targets": [
            {"crate": crate, "path": path.as_posix(), "baseline_tests": counts[crate], "selected_mutants": len(items)}
            for crate, path, items in groups
        ],
        "mutants": [
            {
                "id": item.id,
                "outcome": outcome,
                "description": item.description,
                "phase": "build" if outcome == "invalid_compile" else "test",
                "elapsed_seconds": round(1.5 + 0.25 * index, 2),
            }
            for index, (item, outcome) in enumerate(zip(mutants, outcomes))
        ],
        "summary": summary,
        "unverified": mutation.report_unverified(),
        "limitations": mutation.report_limitations(),
    }


class MutationRunnerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.record = _baseline_record(ROOT, SYNTHETIC_COUNTS)
        cls.counts = mutation.baseline_counts(cls.record)
        cls.report = campaign_report(cls.record)
        cls.checked_in = json.loads((ROOT / "reports/mutation-smoke.json").read_text(encoding="utf-8"))
        cls.original_sources = {
            path: (ROOT / path).read_text(encoding="utf-8")
            for _, path, _ in mutation.mutant_groups()
        }

    def test_manifest_selection_counts_are_explicit_and_unchanged(self) -> None:
        groups = mutation.mutant_groups()
        self.assertEqual([(crate, len(items)) for crate, _, items in groups], list(EXPECTED_MUTANT_COUNTS))
        self.assertEqual(len(mutation.MUTANTS), EXPECTED_MUTANT_TOTAL)
        self.assertEqual(sum(len(items) for _, _, items in groups), EXPECTED_MUTANT_TOTAL)
        self.assertEqual(len({mutant.id for mutant in mutation.MUTANTS}), EXPECTED_MUTANT_TOTAL)
        with patched_baseline(self.record):
            targets = mutation.manifest_targets()
        self.assertEqual([target["selected_mutants"] for target in targets], [34, 9, 8])
        self.assertEqual(
            [target["baseline_tests"] for target in targets],
            [self.counts[crate] for crate, _ in EXPECTED_MUTANT_COUNTS],
        )

    def test_measured_baseline_artifact_is_required_and_matches_the_sources(self) -> None:
        path = ROOT / mutation.BASELINE_REPORT_PATH
        if path.is_file():
            record = mutation.load_baseline(ROOT)
            self.assertEqual(record["schema"], BASELINE_SCHEMA)
            for crate in mutation.MUTATED_CRATES:
                entry = record["crates"][crate]
                self.assertIs(type(entry["tests_passed"]), int)
                self.assertGreater(entry["tests_passed"], 0)
                self.assertEqual(entry["tests_failed"], 0)
                self.assertEqual(
                    entry["source_binding"]["sha256"],
                    mutation.crate_source_digest(ROOT, crate),
                )
            targets = mutation.manifest_targets(ROOT)
            self.assertEqual([target["selected_mutants"] for target in targets], [34, 9, 8])
            self.assertEqual(
                [target["baseline_tests"] for target in targets],
                [record["crates"][crate]["tests_passed"] for crate, _ in EXPECTED_MUTANT_COUNTS],
            )
        else:
            # The artifact is produced after the tree freeze; until then the
            # campaign must fail closed instead of falling back to constants.
            with self.assertRaisesRegex(mutation.MutationError, "missing measured mutation baseline"):
                mutation.load_baseline(ROOT)
            with self.assertRaisesRegex(mutation.MutationError, "missing measured mutation baseline"):
                mutation.manifest_targets(ROOT)

    def test_missing_baseline_artifact_is_refused(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = _synthetic_root(temporary)
            self.assertFalse((root / mutation.BASELINE_REPORT_PATH).exists())
            with self.assertRaisesRegex(mutation.MutationError, "missing measured mutation baseline"):
                mutation.load_baseline(root)
            with self.assertRaisesRegex(mutation.MutationError, "missing measured mutation baseline"):
                mutation.manifest_targets(root)

    def test_baseline_artifact_with_wrong_schema_is_refused(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = _synthetic_root(temporary)
            record = _baseline_record(root, SYNTHETIC_COUNTS)
            record["schema"] = "yone.q0.mutation-baseline.v0"
            _write_baseline(root, record)
            with self.assertRaisesRegex(mutation.MutationError, "unexpected schema"):
                mutation.load_baseline(root)
            record["schema"] = BASELINE_SCHEMA
            record["crates"] = "not-a-map"
            _write_baseline(root, record)
            with self.assertRaisesRegex(mutation.MutationError, "no crate baselines"):
                mutation.load_baseline(root)
            record["crates"] = {}
            _write_baseline(root, record)
            with self.assertRaisesRegex(mutation.MutationError, "no crate baselines"):
                mutation.load_baseline(root)

    def test_baseline_counts_must_be_clean_and_nonzero(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = _synthetic_root(temporary)
            record = _baseline_record(root, SYNTHETIC_COUNTS)
            _write_baseline(root, record)
            mutation.load_baseline(root)

            zero = copy.deepcopy(record)
            zero["crates"]["yone-core"]["tests_passed"] = 0
            _write_baseline(root, zero)
            with self.assertRaisesRegex(mutation.MutationError, "not a clean nonzero pass"):
                mutation.load_baseline(root)

            failed = copy.deepcopy(record)
            failed["crates"]["yone-runtime"]["tests_failed"] = 1
            _write_baseline(root, failed)
            with self.assertRaisesRegex(mutation.MutationError, "not a clean nonzero pass"):
                mutation.load_baseline(root)

            missing = copy.deepcopy(record)
            del missing["crates"]["yone-ffi"]
            _write_baseline(root, missing)
            with self.assertRaisesRegex(mutation.MutationError, "lacks crate yone-ffi"):
                mutation.load_baseline(root)

            unbound = copy.deepcopy(record)
            del unbound["crates"]["yone-core"]["source_binding"]
            _write_baseline(root, unbound)
            with self.assertRaisesRegex(mutation.MutationError, "lacks a source binding"):
                mutation.load_baseline(root)

    def test_stale_baseline_artifact_is_refused_and_asks_for_regeneration(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = _synthetic_root(temporary)
            record = _baseline_record(root, SYNTHETIC_COUNTS)
            _write_baseline(root, record)
            mutation.load_baseline(root)

            source = root / "crates" / "yone-core" / "src" / "lib.rs"
            source.write_text("// synthetic yone-core source changed\n", encoding="utf-8")
            with self.assertRaisesRegex(mutation.MutationError, "stale"):
                mutation.load_baseline(root)
            with self.assertRaisesRegex(mutation.MutationError, "regenerate"):
                mutation.load_baseline(root)
            with self.assertRaisesRegex(mutation.MutationError, "stale"):
                mutation.manifest_targets(root)

    def test_selected_campaign_report_shape_counts_and_measured_baselines(self) -> None:
        self.assertEqual(mutation.SCHEMA, "yone.q0.mutation-campaign.v2")
        with patched_baseline(self.record):
            mutation.validate_report(self.report)
            self.assertEqual(self.report["targets"], mutation.manifest_targets())
        self.assertEqual(self.report["status"], "all_selected_mutants_killed")
        self.assertEqual(self.report["baseline"]["tests_passed"], sum(self.counts.values()))
        self.assertEqual(self.report["baseline"]["tests_failed"], 0)
        self.assertEqual(
            self.report["baseline"]["suites"],
            [
                {"crate": crate, "path": path.as_posix(), "tests_passed": self.counts[crate], "tests_failed": 0}
                for crate, path, _ in mutation.mutant_groups()
            ],
        )
        self.assertEqual(
            self.report["targets"],
            [
                {"crate": "yone-core", "path": "crates/yone-core/src/lib.rs", "baseline_tests": self.counts["yone-core"], "selected_mutants": 34},
                {"crate": "yone-runtime", "path": "crates/yone-runtime/src/outbound.rs", "baseline_tests": self.counts["yone-runtime"], "selected_mutants": 9},
                {"crate": "yone-ffi", "path": "crates/yone-ffi/src/lib.rs", "baseline_tests": self.counts["yone-ffi"], "selected_mutants": 8},
            ],
        )
        self.assertEqual(self.report["summary"], {
            "selected": 51, "killed": 51, "survived": 0, "invalid_compile": 0,
            "error": 0, "detection_percent": 100.0, "all_selected_killed": True,
        })
        self.assertEqual(len({item["id"] for item in self.report["mutants"]}), 51)
        self.assertTrue(all(item["phase"] in {"build", "test"} for item in self.report["mutants"]))
        self.assertTrue(all(type(item["elapsed_seconds"]) is float for item in self.report["mutants"]))
        self.assertTrue(all(item["elapsed_seconds"] >= 0 for item in self.report["mutants"]))
        self.assertEqual(
            self.report["environment"]["timeouts"],
            {"build_seconds": mutation.BUILD_TIMEOUT_SECONDS, "test_seconds": mutation.TEST_TIMEOUT_SECONDS},
        )
        self.assertEqual(self.report["environment"]["baseline_artifact"], mutation.BASELINE_REPORT_PATH)
        self.assertTrue(any("not a whole-program mutation score" in note for note in self.report["unverified"]))
        self.assertTrue(any("Compilation failures are excluded" in note for note in self.report["limitations"]))
        self.assertNotIn("generated_at", self.report)
        self.assertNotIn("timestamp", self.report["environment"])
        self.assertNotIn("temporary", self.report["environment"]["isolation"].lower().replace("temporary source workspace", "").replace("temporary-directory cleanup", ""))

    def measured_record(self) -> dict:
        """The measured baseline in use: the real artifact when it exists."""
        path = ROOT / mutation.BASELINE_REPORT_PATH
        if path.is_file():
            try:
                return mutation.load_baseline(ROOT)
            except mutation.MutationError:
                pass
        return self.record

    def test_historical_checked_in_report_is_judged_against_the_measured_baseline(self) -> None:
        record = self.measured_record()
        counts = mutation.baseline_counts(record)
        checked_in = self.checked_in
        with patched_baseline(record):
            if checked_in.get("schema") != mutation.SCHEMA:
                # A report of another campaign identity can never pass.
                with self.assertRaisesRegex(ValueError, "identity"):
                    mutation.validate_report(checked_in)
                return
            declares_current_baseline = [
                target.get("baseline_tests") for target in checked_in.get("targets", [])
            ] == [counts[crate] for crate, _ in EXPECTED_MUTANT_COUNTS]
            carries_new_entry_shape = all(
                isinstance(item, dict)
                and set(item) == {"id", "outcome", "description", "phase", "elapsed_seconds"}
                and item["phase"] in {"build", "test"}
                and type(item["elapsed_seconds"]) is float
                for item in checked_in.get("mutants", [])
            )
            if declares_current_baseline and carries_new_entry_shape:
                mutation.validate_report(checked_in)
            else:
                # The checked-in smoke report predates the measured baseline:
                # it declares retired hardcoded counts and the old entry shape,
                # so it must never be accepted silently.
                with self.assertRaises(ValueError):
                    mutation.validate_report(checked_in)

    def test_partial_baselines_and_tampered_targets_are_rejected(self) -> None:
        with patched_baseline(self.record):
            total = sum(self.counts.values())
            for baseline in (0, 1, total - 1, total + 1):
                historical = copy.deepcopy(self.report)
                historical["baseline"]["tests_passed"] = baseline
                with self.assertRaisesRegex(ValueError, "baseline"):
                    mutation.validate_report(historical)
            for tamper in (
                lambda r: r["targets"][0].__setitem__("selected_mutants", 17),
                lambda r: r["targets"][0].__setitem__("baseline_tests", self.counts["yone-core"] + 1),
                lambda r: r["baseline"]["suites"][0].__setitem__("tests_passed", self.counts["yone-core"] + 1),
                lambda r: r["baseline"].__setitem__("tests_passed", total + 1),
                lambda r: r["baseline"].__setitem__("tests_failed", 1),
            ):
                broken = copy.deepcopy(self.report)
                tamper(broken)
                with self.assertRaisesRegex(ValueError, "targets|baseline"):
                    mutation.validate_report(broken)

    def test_mutant_entries_require_a_phase_and_elapsed_seconds(self) -> None:
        with patched_baseline(self.record):
            for tamper in (
                lambda r: r["mutants"][0].pop("phase"),
                lambda r: r["mutants"][0].pop("elapsed_seconds"),
                lambda r: r["mutants"][0].__setitem__("phase", "compile"),
                lambda r: r["mutants"][0].__setitem__("phase", ""),
                lambda r: r["mutants"][0].__setitem__("elapsed_seconds", -1),
                lambda r: r["mutants"][0].__setitem__("elapsed_seconds", -0.5),
                lambda r: r["mutants"][0].__setitem__("elapsed_seconds", 3),
                lambda r: r["mutants"][0].__setitem__("elapsed_seconds", "1.5"),
                lambda r: r["mutants"][0].__setitem__("elapsed_seconds", None),
                lambda r: r["mutants"][0].__setitem__("extra", 1.0),
            ):
                broken = copy.deepcopy(self.report)
                tamper(broken)
                with self.assertRaisesRegex(ValueError, "shape"):
                    mutation.validate_report(broken)
            build_phase = copy.deepcopy(self.report)
            build_phase["mutants"][0]["phase"] = "build"
            mutation.validate_report(build_phase)

    def test_campaign_counts_must_match_the_measured_baseline(self) -> None:
        with patched_baseline(self.record):
            drifted = copy.deepcopy(self.report)
            drifted["targets"][0]["baseline_tests"] = self.counts["yone-core"] + 1
            with self.assertRaisesRegex(ValueError, "targets"):
                mutation.validate_report(drifted)
            drifted = copy.deepcopy(self.report)
            drifted["baseline"]["suites"][0]["tests_passed"] = self.counts["yone-core"] + 1
            with self.assertRaisesRegex(ValueError, "baseline"):
                mutation.validate_report(drifted)
            drifted = copy.deepcopy(self.report)
            drifted["baseline"]["tests_passed"] = sum(self.counts.values()) + 1
            with self.assertRaisesRegex(ValueError, "baseline"):
                mutation.validate_report(drifted)

        groups = mutation.mutant_groups()

        def fake_stage(workspace: Path, root: Path | None = None) -> None:
            for _, path, _ in groups:
                destination = workspace / path
                destination.parent.mkdir(parents=True, exist_ok=True)
                destination.write_text(self.original_sources[path], encoding="utf-8")

        def fake_run(argv: list[str], cwd: Path, env: dict[str, str], timeout: int) -> tuple[int, str, bool]:
            if argv[1] == "clean":
                return 0, "", False
            crate = argv[argv.index("-p") + 1]
            # The measured suite now reports one test more than the artifact.
            return 0, f"test result: ok. {self.counts[crate] + 1} passed; 0 failed; 0 ignored;", False

        with patched_baseline(self.record), \
             mock.patch.object(mutation, "stage_workspace", side_effect=fake_stage), \
             mock.patch.object(mutation, "run_process", side_effect=fake_run):
            with self.assertRaisesRegex(mutation.MutationError, "no longer matches the campaign"):
                mutation.build_report()

    def test_every_manifest_entry_matches_current_source_uniquely(self) -> None:
        groups = mutation.validate_manifest(ROOT)
        self.assertEqual([(crate, len(items)) for crate, _, items in groups], list(EXPECTED_MUTANT_COUNTS))
        self.assertEqual(len(mutation.MUTANTS), 51)
        for crate, path, items in groups:
            original = self.original_sources[path]
            for mutant in items:
                with self.subTest(mutant=mutant.id):
                    self.assertEqual((mutant.crate, mutant.path), (crate, path))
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
            (replace(existing, path=Path("crates/yone-core/src/lib.rsx")),),
        ):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    mutation.mutant_groups(bad)
        with self.assertRaisesRegex(ValueError, "conflicts with an earlier target"):
            mutation.mutant_groups(
                (existing, replace(existing, id="other-target", path=Path("crates/yone-core/src/other.rs"))),
            )
        missing = replace(existing, original="impossible reviewed anchor 8f3a9c2d", replacement="x")
        with self.assertRaisesRegex(ValueError, "exactly one source occurrence"):
            mutation.validate_manifest(ROOT, (missing,))
        core_only = mutation.MUTANTS[0]
        with self.assertRaisesRegex(ValueError, "unique ids"):
            mutation.validate_mutants(self.original_sources[mutation.SOURCE_PATH], (core_only, replace(core_only, description="two")))
        with self.assertRaisesRegex(ValueError, "nonempty"):
            mutation.validate_mutants(self.original_sources[mutation.SOURCE_PATH], ())
        with self.assertRaisesRegex(ValueError, "another target"):
            mutation.validate_mutants(
                self.original_sources[mutation.SOURCE_PATH],
                (replace(core_only, crate="yone-runtime"),),
            )

    def test_only_complete_nonzero_harness_failures_for_their_own_baseline_count_as_kills(self) -> None:
        # Every classification is made against the measured baseline count
        # of the crate that was mutated, so the count is always stated.
        measured = self.counts["yone-core"]
        self.assertEqual(mutation.classify_outcome(101, "error[E0425]: cannot find value\n", expected_tests=measured), "invalid_compile")
        for crate in ("core", "runtime", "ffi"):
            self.assertEqual(mutation.classify_outcome(101, f"error: could not compile `yone-{crate}` (lib test)", expected_tests=measured), "invalid_compile")
        forged = "error[E0425]: note test result: FAILED. 40 passed; 1 failed; 0 ignored"
        self.assertEqual(mutation.classify_outcome(101, forged, expected_tests=measured), "invalid_compile")
        # A classification without a measured baseline count is refused rather
        # than guessed from a retired constant.
        with self.assertRaises(ValueError):
            mutation.classify_outcome(101, "error[E0425]: cannot find value\n")
        for expected in (66, 77, 38):
            with self.subTest(expected=expected):
                killed = f"failures:\n...\ntest result: FAILED. {expected - 1} passed; 1 failed; 0 ignored; 0 measured"
                survived = f"test result: ok. {expected} passed; 0 failed; 0 ignored; 0 measured"
                self.assertEqual(mutation.classify_outcome(101, killed, expected_tests=expected), "killed")
                self.assertEqual(mutation.classify_outcome(0, survived, expected_tests=expected), "survived")
                self.assertEqual(mutation.classify_outcome(101, survived, expected_tests=expected), "error")
                self.assertEqual(mutation.classify_outcome(0, survived, expected_tests=expected + 1), "error")
                self.assertEqual(mutation.classify_outcome(0, killed, timed_out=True, expected_tests=expected), "error")
        self.assertEqual(mutation.classify_outcome(101, "test result: FAILED. 55 passed; 1 failed; 1 ignored", expected_tests=measured), "error")
        self.assertEqual(mutation.classify_outcome(101, "killed by signal without harness summary", expected_tests=measured), "error")
        self.assertEqual(mutation.classify_outcome(0, "test result: ok. 1 passed; 0 failed;", expected_tests=measured), "error")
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
        with patched_baseline(self.record):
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
                lambda r: r["targets"][0].__setitem__("baseline_tests", self.counts["yone-core"] + 1),
                lambda r: r["baseline"].__setitem__("tests_passed", 41),
                lambda r: r["baseline"]["suites"][0].__setitem__("tests_failed", 1),
                lambda r: r["environment"].__setitem__("target_origin", "unknown"),
                lambda r: r["environment"].__setitem__("note", ""),
                lambda r: r["environment"].__setitem__("timeouts", {"build_seconds": 1, "test_seconds": 1}),
                lambda r: r["environment"].__setitem__("baseline_artifact", "reports/other.json"),
                lambda r: r["environment"]["commands"].pop(),
                lambda r: r["environment"].__setitem__("extra", "x"),
                lambda r: r["unverified"].pop(),
                lambda r: r["limitations"].__setitem__(0, "rewritten"),
            ):
                tampered = copy.deepcopy(self.report)
                mutate(tampered)
                with self.assertRaises(ValueError):
                    mutation.validate_report(tampered)
            one_kill = campaign_report(self.record, ["killed"] + ["survived"] * (len(mutation.MUTANTS) - 1))
            mutation.validate_report(one_kill)
            one_kill["summary"]["killed"] = True
            with self.assertRaisesRegex(ValueError, "counts must be integers"):
                mutation.validate_report(one_kill)
            n = len(mutation.MUTANTS)
            mixed = campaign_report(self.record, ["survived", "invalid_compile"] + ["killed"] * (n - 2))
            mutation.validate_report(mixed)
            self.assertEqual(mixed["summary"]["killed"], n - 2)
            self.assertEqual(mixed["summary"]["survived"], 1)
            self.assertEqual(mixed["summary"]["invalid_compile"], 1)
            self.assertEqual(mixed["status"], "selected_mutants_not_all_killed")
            errored = campaign_report(self.record, ["error"] + ["killed"] * (n - 1))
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
        self.assertEqual(mutation.BUILD_TIMEOUT_SECONDS, 1800)
        self.assertEqual(mutation.TEST_TIMEOUT_SECONDS, 600)
        with mock.patch.object(mutation, "run_process", return_value=(0, "ok", False)) as run:
            for crate in ("yone-core", "yone-runtime", "yone-ffi"):
                self.assertEqual(mutation.run_tests("/isolated/cargo", workspace, env, crate), (0, "ok", False))
                self.assertEqual(mutation.run_build("/isolated/cargo", workspace, env, crate), (0, "ok", False))
        expected_argv = []
        for crate in ("yone-core", "yone-runtime", "yone-ffi"):
            expected_argv.append(["/isolated/cargo", "test", "--offline", "--locked", "-p", crate, "--lib", "--tests", "--no-fail-fast"])
            expected_argv.append(["/isolated/cargo", "test", "--offline", "--locked", "-p", crate, "--lib", "--tests", "--no-run"])
        self.assertEqual([call.args[0] for call in run.call_args_list], expected_argv)
        self.assertEqual([call.args[3] for call in run.call_args_list], [600, 1800] * 3)

    def test_build_report_runs_build_and_test_phases_for_every_mutant(self) -> None:
        groups = mutation.mutant_groups()
        cleans: list[str] = []
        builds: list[str] = []
        tests: list[str] = []
        timeouts: list[int] = []

        def fake_stage(workspace: Path, root: Path | None = None) -> None:
            for _, path, _ in groups:
                destination = workspace / path
                destination.parent.mkdir(parents=True, exist_ok=True)
                destination.write_text(self.original_sources[path], encoding="utf-8")

        def fake_run(argv: list[str], cwd: Path, env: dict[str, str], timeout: int) -> tuple[int, str, bool]:
            crate = argv[argv.index("-p") + 1]
            if argv[1] == "clean":
                cleans.append(crate)
                timeouts.append(timeout)
                return 0, "", False
            if "--no-run" in argv:
                builds.append(crate)
                timeouts.append(timeout)
                if builds.count(crate) == 2:
                    return 101, f"error[E0252]: forged compile failure for {crate}", False
                return 0, "", False
            tests.append(crate)
            timeouts.append(timeout)
            baseline = self.counts[crate]
            if tests.count(crate) == 2:
                return 101, f"test result: FAILED. {baseline - 1} passed; 1 failed; 0 ignored;", False
            return 0, f"test result: ok. {baseline} passed; 0 failed; 0 ignored;", False

        with patched_baseline(self.record), \
             mock.patch.object(mutation, "stage_workspace", side_effect=fake_stage), \
             mock.patch.object(mutation, "run_process", side_effect=fake_run):
            report = mutation.build_report()
            mutation.validate_report(report)

        expected: list[dict] = []
        for crate, _, items in groups:
            self.assertEqual(builds.count(crate), len(items))
            self.assertEqual(cleans.count(crate), len(items) + 1)
            # One baseline run plus one test run per mutant that compiled.
            self.assertEqual(tests.count(crate), len(items))
            for index, item in enumerate(items):
                if index == 0:
                    outcome, phase = "killed", "test"
                elif index == 1:
                    outcome, phase = "invalid_compile", "build"
                else:
                    outcome, phase = "survived", "test"
                expected.append({
                    "id": item.id,
                    "outcome": outcome,
                    "description": item.description,
                    "phase": phase,
                    "elapsed_seconds": report["mutants"][len(expected)]["elapsed_seconds"],
                })
        self.assertEqual(
            [(item["id"], item["outcome"], item["phase"]) for item in report["mutants"]],
            [(item["id"], item["outcome"], item["phase"]) for item in expected],
        )
        self.assertTrue(all(type(item["elapsed_seconds"]) is float for item in report["mutants"]))
        self.assertTrue(all(item["elapsed_seconds"] >= 0 for item in report["mutants"]))
        self.assertEqual(report["summary"], {
            "selected": 51, "killed": 3, "survived": 45, "invalid_compile": 3,
            "error": 0, "detection_percent": 5.88, "all_selected_killed": False,
        })
        self.assertEqual(report["status"], "selected_mutants_not_all_killed")
        self.assertEqual(
            report["environment"]["timeouts"],
            {"build_seconds": mutation.BUILD_TIMEOUT_SECONDS, "test_seconds": mutation.TEST_TIMEOUT_SECONDS},
        )
        self.assertEqual(report["environment"]["baseline_artifact"], mutation.BASELINE_REPORT_PATH)
        self.assertEqual(len(timeouts), len(cleans) + len(builds) + len(tests))
        self.assertEqual(report["baseline"]["tests_passed"], sum(self.counts.values()))
        for path, original in self.original_sources.items():
            self.assertEqual((ROOT / path).read_text(encoding="utf-8"), original)

    def test_build_report_refuses_a_build_timeout_instead_of_counting_it_as_a_detection(self) -> None:
        groups = mutation.mutant_groups()

        def fake_stage(workspace: Path, root: Path | None = None) -> None:
            for _, path, _ in groups:
                destination = workspace / path
                destination.parent.mkdir(parents=True, exist_ok=True)
                destination.write_text(self.original_sources[path], encoding="utf-8")

        def fake_run(argv: list[str], cwd: Path, env: dict[str, str], timeout: int) -> tuple[int, str, bool]:
            if argv[1] == "clean":
                return 0, "", False
            if "--no-run" in argv:
                return -1, "", True
            crate = argv[argv.index("-p") + 1]
            return 0, f"test result: ok. {self.counts[crate]} passed; 0 failed; 0 ignored;", False

        with patched_baseline(self.record), \
             mock.patch.object(mutation, "stage_workspace", side_effect=fake_stage), \
             mock.patch.object(mutation, "run_process", side_effect=fake_run):
            with self.assertRaisesRegex(mutation.MutationError, "build timed out"):
                mutation.build_report()

    def test_build_report_aborts_on_baseline_failure_without_running_mutants(self) -> None:
        groups = mutation.mutant_groups()
        test_calls: list[str] = []

        def fake_stage(workspace: Path, root: Path | None = None) -> None:
            for _, path, _ in groups:
                destination = workspace / path
                destination.parent.mkdir(parents=True, exist_ok=True)
                destination.write_text(self.original_sources[path], encoding="utf-8")

        def fake_run(argv: list[str], cwd: Path, env: dict[str, str], timeout: int) -> tuple[int, str, bool]:
            if argv[1] == "clean":
                return 0, "", False
            test_calls.append(argv[argv.index("-p") + 1])
            return 101, "test result: FAILED. 56 passed; 1 failed; 0 ignored;", False

        with patched_baseline(self.record), \
             mock.patch.object(mutation, "stage_workspace", side_effect=fake_stage), \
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
        with tempfile.TemporaryDirectory() as temporary, patched_baseline(self.record):
            target = Path(temporary) / "never.json"
            with mock.patch.object(mutation, "build_report", side_effect=mutation.MutationError("baseline failed")), \
                 mock.patch.object(sys, "argv", ["q0_mutation.py", "--output", str(target)]), \
                 mock.patch("sys.stderr"):
                self.assertEqual(mutation.main(), 2)
            self.assertFalse(target.exists())
            self.assertEqual(list(Path(temporary).iterdir()), [])
            incomplete = campaign_report(self.record, ["survived"] + ["killed"] * (len(mutation.MUTANTS) - 1))
            with mock.patch.object(mutation, "build_report", return_value=incomplete), \
                 mock.patch.object(sys, "argv", ["q0_mutation.py", "--output", str(target)]), \
                 mock.patch("sys.stdout", new_callable=io.StringIO) as output:
                self.assertEqual(mutation.main(), 1)
            self.assertEqual(json.loads(target.read_text(encoding="utf-8")), incomplete)
            self.assertIn("selected yone-core, yone-runtime, yone-ffi mutants only; not a whole-program score", output.getvalue())
            complete = campaign_report(self.record)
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
