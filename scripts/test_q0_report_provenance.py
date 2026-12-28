#!/usr/bin/env python3
"""Provenance regressions for the Q0 mutation evidence gate.

Every case decides one question: which artifact may be compared with the
checked-in reference, which must be refused, and what the committable report
may record. No real cargo campaign is executed - the campaign process is
replaced by a stub - and the checked-in reference is only ever read.
"""

from __future__ import annotations

import hashlib
import json
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

SCRIPTS = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPTS))
import q0_mutation  # noqa: E402
import q0_report  # noqa: E402

ROOT = SCRIPTS.parent
REFERENCE = ROOT / "reports" / "mutation-smoke.json"


def reference_report() -> dict:
    """Read the checked-in reference; it is never written by these tests."""
    return json.loads(REFERENCE.read_text(encoding="utf-8"))


def independent_report(directory: Path, name: str = "mutation-smoke.json", *, elapsed: float = 42.0, survived: bool = False) -> Path:
    """Write an independent artifact that carries the reference's meaning.

    Only the measured duration differs, so the file is a different artifact
    with the same semantics. With survived=True one mutant is reported as
    survived, which is a material difference.
    """
    report = reference_report()
    for mutant in report["mutants"]:
        mutant["elapsed_seconds"] = elapsed
    if survived:
        report["mutants"][0]["outcome"] = "survived"
        report["summary"] = q0_mutation.summarize_outcomes([item["outcome"] for item in report["mutants"]])
        report["status"] = (
            "all_selected_mutants_killed"
            if report["summary"]["all_selected_killed"]
            else "selected_mutants_not_all_killed"
        )
    path = directory / name
    path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    return path


def string_values(value: object):
    """Yield every string inside a nested structure."""
    if isinstance(value, dict):
        for item in value.values():
            yield from string_values(item)
    elif isinstance(value, list):
        for item in value:
            yield from string_values(item)
    elif isinstance(value, str):
        yield value




def handoff_for(artifact: Path) -> Path:
    """Write the per-run handoff credential that makes an artifact this round's."""
    import hashlib
    credential = artifact.parent / "mutation-handoff.json"
    credential.write_text(
        json.dumps(
            {
                "schema": "yone.q0.mutation-handoff.v1",
                "run_id": os.environ.get("YONE_MUTATION_RUN_ID", "run-fixture"),
                "artifact": artifact.name,
                "artifact_sha256": hashlib.sha256(artifact.read_bytes()).hexdigest(),
                "campaign_status": "passed",
            }
        ),
        encoding="utf-8",
    )
    return credential


class ArtifactReads:
    """Record every artifact read so "refused before it is read" is provable."""

    def __enter__(self) -> "ArtifactReads":
        self.paths: list[str] = []
        originals = {"read_text": Path.read_text, "read_bytes": Path.read_bytes}
        recorder = self

        def wrap(name: str):
            original = originals[name]

            def recording(self_path, *args, **kwargs):
                recorder.paths.append(f"{name}:{self_path}")
                return original(self_path, *args, **kwargs)

            return recording

        self._patchers = [
            mock.patch.object(Path, "read_text", wrap("read_text")),
            mock.patch.object(Path, "read_bytes", wrap("read_bytes")),
        ]
        for patcher in self._patchers:
            patcher.start()
        return self

    def __exit__(self, *exc_info) -> bool:
        for patcher in self._patchers:
            patcher.stop()
        return False


class MutationProvenanceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.reference_bytes = REFERENCE.read_bytes()
        self.reference_digest = hashlib.sha256(self.reference_bytes).hexdigest()
        directory = tempfile.TemporaryDirectory(prefix="yone-q0-provenance-")
        self.addCleanup(directory.cleanup)
        self.workdir = Path(directory.name)
        self._saved_environment = {
            name: os.environ.pop(name, None)
            for name in (
                "YONE_MUTATION_REPORT_PATH", "YONE_MUTATION_RUN_MARKER",
                "YONE_MUTATION_HANDOFF", "YONE_MUTATION_RUN_ID",
            )
        }
        self.addCleanup(self._restore_environment)

    def _restore_environment(self) -> None:
        for name, value in self._saved_environment.items():
            if value is None:
                os.environ.pop(name, None)
            else:
                os.environ[name] = value

    def tearDown(self) -> None:
        # The checked-in reference is evidence: no case may change a byte.
        self.assertEqual(REFERENCE.read_bytes(), self.reference_bytes, "the checked-in reference was modified")

    # --- the reference itself is never this round's result -----------------

    def test_the_reference_itself_is_rejected_before_it_is_read(self) -> None:
        with ArtifactReads() as reads, mock.patch.object(q0_report, "run_combined") as campaign:
            gate = q0_report.mutation_smoke_gate({}, REFERENCE)
        self.assertEqual(gate["status"], "fail", gate)
        self.assertIn("must not be the checked-in reference itself", gate["reason"])
        self.assertIn("are the same file", gate["reason"])
        self.assertIn("alias", gate["reason"])
        self.assertEqual(reads.paths, [], "the artifact must be refused before it is read")
        campaign.assert_not_called()
        self.assertNotIn("matches_checked_in_report", gate)

    def test_a_symlink_to_the_reference_is_rejected(self) -> None:
        link = self.workdir / "linked-smoke.json"
        link.symlink_to(REFERENCE)
        with ArtifactReads() as reads, mock.patch.object(q0_report, "run_combined") as campaign:
            gate = q0_report.mutation_smoke_gate({}, link)
        self.assertEqual(gate["status"], "fail", gate)
        self.assertIn("are the same file", gate["reason"])
        self.assertIn("alias", gate["reason"])
        self.assertEqual(reads.paths, [], "the artifact must be refused before it is read")
        campaign.assert_not_called()

    def test_a_realpath_alias_of_the_reference_is_rejected(self) -> None:
        alias_directory = self.workdir / "reports-alias"
        alias_directory.symlink_to(REFERENCE.parent, target_is_directory=True)
        alias = alias_directory / REFERENCE.name
        gate = q0_report.mutation_smoke_gate({}, alias)
        self.assertEqual(gate["status"], "fail", gate)
        self.assertIn("are the same file", gate["reason"])
        self.assertIn("alias", gate["reason"])

    def test_a_traversal_alias_of_the_reference_is_rejected(self) -> None:
        traversal = REFERENCE.parent / ".." / REFERENCE.parent.name / REFERENCE.name
        gate = q0_report.mutation_smoke_gate({}, traversal)
        self.assertEqual(gate["status"], "fail", gate)
        self.assertIn("are the same file", gate["reason"])

    def test_a_hardlink_of_the_reference_is_rejected(self) -> None:
        link = self.workdir / "hard-linked-smoke.json"
        try:
            os.link(REFERENCE, link)
        except OSError as exc:
            self.skipTest(f"hard links are unavailable in this workspace: {exc}")
        gate = q0_report.mutation_smoke_gate({}, link)
        self.assertEqual(gate["status"], "fail", gate)
        self.assertIn("are the same file", gate["reason"])

    def test_the_reference_bytes_are_never_modified(self) -> None:
        before = hashlib.sha256(REFERENCE.read_bytes()).hexdigest()
        fresh = independent_report(self.workdir, name="fresh-smoke.json")
        handoff_for(fresh)
        q0_report.mutation_smoke_gate({}, fresh)
        alias = self.workdir / "alias.json"
        alias.symlink_to(REFERENCE)
        q0_report.mutation_smoke_gate({}, alias)
        q0_report.mutation_smoke_gate({}, REFERENCE)
        after = hashlib.sha256(REFERENCE.read_bytes()).hexdigest()
        self.assertEqual(before, after)
        self.assertEqual(before, self.reference_digest)

    # --- a leftover from an earlier round is not this round's result --------

    def test_a_leftover_report_is_not_this_round_result(self) -> None:
        leftover = independent_report(self.workdir, name="leftover-smoke.json")
        handoff_for(leftover)
        # This round produced nothing while an earlier report is still in the
        # directory: the missing artifact fails the gate.
        missing = self.workdir / "this-round-smoke.json"
        with ArtifactReads() as reads:
            gate = q0_report.mutation_smoke_gate({}, missing)
        self.assertEqual(gate["status"], "fail", gate)
        self.assertIn("missing or invalid", gate["reason"])
        self.assertNotIn(str(leftover), " ".join(reads.paths))
        self.assertNotIn("matches_checked_in_report", gate)
        # The leftover sits at the expected path but predates this round's
        # marker: it is a leftover, not this round's result.
        marker = self.workdir / "run-start"
        marker.write_text("", encoding="utf-8")
        stale_time = time.time() - 3600
        os.utime(leftover, (stale_time, stale_time))
        os.utime(marker, (stale_time + 60, stale_time + 60))
        gate = q0_report.mutation_smoke_gate({}, leftover)
        self.assertEqual(gate["status"], "fail", gate)
        self.assertIn("leftover", gate["reason"])

    def test_the_campaign_branch_never_falls_back_to_a_leftover(self) -> None:
        def fake_run(argv, env):
            output = Path(argv[argv.index("--output") + 1])
            report = reference_report()
            report["mutants"][0]["outcome"] = "survived"
            report["summary"] = q0_mutation.summarize_outcomes([item["outcome"] for item in report["mutants"]])
            report["status"] = "selected_mutants_not_all_killed"
            output.write_text(json.dumps(report), encoding="utf-8")
            # A valid report from an earlier round sits next to the output.
            (output.parent / "leftover-smoke.json").write_text(json.dumps(reference_report()), encoding="utf-8")
            return 0, ""

        with mock.patch.object(q0_report, "run_combined", side_effect=fake_run):
            gate = q0_report.mutation_smoke_gate({})
        # The campaign's own artifact decided; the valid leftover was not used.
        self.assertEqual(gate["status"], "fail", gate)
        self.assertIn("did not kill every selected mutant", gate["reason"])
        self.assertNotIn("matches_checked_in_report", gate)

    # --- a failed or missing campaign fails the round -----------------------

    def test_a_failed_campaign_fails_the_whole_round(self) -> None:
        def fake_run(argv, env):
            output = Path(argv[argv.index("--output") + 1])
            output.write_text(json.dumps(reference_report()), encoding="utf-8")
            return 1, "error: the campaign aborted"

        with mock.patch.object(q0_report, "run_combined", side_effect=fake_run):
            gate = q0_report.mutation_smoke_gate({})
        self.assertEqual(gate["status"], "fail", gate)
        self.assertIn("mutation runner exited nonzero", gate["reason"])
        self.assertEqual(q0_report.overall_status([gate], q0_report.UNVERIFIED), "failed")

    def test_a_campaign_without_an_artifact_fails_the_whole_round(self) -> None:
        def fake_run(argv, env):
            return 0, ""

        with mock.patch.object(q0_report, "run_combined", side_effect=fake_run):
            gate = q0_report.mutation_smoke_gate({})
        self.assertEqual(gate["status"], "fail", gate)
        self.assertIn("no usable report", gate["reason"])
        self.assertEqual(q0_report.overall_status([gate], q0_report.UNVERIFIED), "failed")

    def test_a_missing_artifact_fails(self) -> None:
        missing = self.workdir / "absent-smoke.json"
        gate = q0_report.mutation_smoke_gate({}, missing)
        self.assertEqual(gate["status"], "fail", gate)
        self.assertIn("missing or invalid", gate["reason"])
        self.assertNotIn("matches_checked_in_report", gate)

    # --- two independent reports decide by meaning --------------------------

    def test_two_independent_but_equivalent_reports_pass(self) -> None:
        fresh = independent_report(self.workdir, name="fresh-smoke.json")
        credential = handoff_for(fresh)
        self.assertNotEqual(fresh.read_bytes(), self.reference_bytes)
        with mock.patch.dict(os.environ, {
            "YONE_MUTATION_HANDOFF": str(credential),
            "YONE_MUTATION_RUN_ID": "run-fixture",
        }):
            gate = q0_report.mutation_smoke_gate({}, fresh)
        self.assertEqual(gate["status"], "pass", gate)
        self.assertTrue(gate["matches_checked_in_report"])
        self.assertEqual(gate["new_report_source"], "fresh_artifact")

    def test_a_material_difference_fails_and_names_the_difference(self) -> None:
        # The reference used for this comparison records a survivor, so this
        # round's all-killed campaign differs in meaning, not in duration.
        alternative = self.workdir / "alternative-reference.json"
        report = reference_report()
        report["mutants"][0]["outcome"] = "survived"
        report["summary"] = q0_mutation.summarize_outcomes([item["outcome"] for item in report["mutants"]])
        report["status"] = "selected_mutants_not_all_killed"
        alternative.write_text(json.dumps(report), encoding="utf-8")
        fresh = independent_report(self.workdir, name="fresh-smoke.json")
        credential = handoff_for(fresh)
        with mock.patch.object(q0_report, "MUTATION_REFERENCE_RELPATH", str(alternative)), \
             mock.patch.dict(os.environ, {
                 "YONE_MUTATION_HANDOFF": str(credential),
                 "YONE_MUTATION_RUN_ID": "run-fixture",
             }):
            gate = q0_report.mutation_smoke_gate({}, fresh)
        self.assertEqual(gate["status"], "fail", gate)
        self.assertIn("differs from the unchanged checked-in reference", gate["reason"])
        self.assertIn("$.mutants[0].outcome", gate["reason"])

    def test_only_the_measured_duration_is_ignored(self) -> None:
        fresh = reference_report()
        for mutant in fresh["mutants"]:
            mutant["elapsed_seconds"] = 99.0
        equal, differences = q0_report.compare_mutation_reports(fresh, reference_report())
        self.assertTrue(equal, differences)
        self.assertEqual(differences, [])
        changed = reference_report()
        changed["mutants"][3]["phase"] = "build"
        equal, differences = q0_report.compare_mutation_reports(changed, reference_report())
        self.assertFalse(equal)
        self.assertIn("$.mutants[3].phase", differences)

    # --- the committable report carries no local absolute path --------------

    def test_the_committable_gate_records_no_absolute_path(self) -> None:
        fresh = independent_report(self.workdir, name="fresh-smoke.json")
        credential = handoff_for(fresh)
        with mock.patch.dict(os.environ, {
            "YONE_MUTATION_HANDOFF": str(credential),
            "YONE_MUTATION_RUN_ID": "run-fixture",
        }):
            gate = q0_report.mutation_smoke_gate({}, fresh)
        self.assertEqual(gate["status"], "pass", gate)
        rendered = json.dumps(gate, ensure_ascii=False)
        self.assertNotIn(str(self.workdir), rendered)
        self.assertNotIn("/Users/", rendered)
        self.assertNotIn("/var/folders/", rendered)
        self.assertNotIn("/tmp/", rendered)
        for text in string_values(gate):
            self.assertFalse(text.startswith("/"), text)
            self.assertNotIn(str(self.workdir), text)
        self.assertEqual(gate["new_report_logical_path"], "fresh-smoke.json")
        self.assertEqual(gate["reference_path"], "reports/mutation-smoke.json")
        self.assertEqual(gate["new_report_sha256"], hashlib.sha256(fresh.read_bytes()).hexdigest())
        self.assertEqual(gate["reference_sha256"], self.reference_digest)

    def test_the_default_campaign_path_still_passes(self) -> None:
        def fake_run(argv, env):
            output = Path(argv[argv.index("--output") + 1])
            output.write_text(json.dumps(reference_report()), encoding="utf-8")
            return 0, ""

        with mock.patch.object(q0_report, "run_combined", side_effect=fake_run):
            gate = q0_report.mutation_smoke_gate({})
        self.assertEqual(gate["status"], "pass", gate)
        self.assertTrue(gate["matches_checked_in_report"])
        self.assertEqual(gate["new_report_source"], "campaign_run")
        self.assertEqual(gate["new_report_logical_path"], "smoke.json")
        self.assertEqual(gate["reference_path"], "reports/mutation-smoke.json")

    # --- the non-claim keeps the history and states the current baseline ----

    def test_the_mutation_non_claim_keeps_history_and_states_the_current_baseline(self) -> None:
        reasons = dict(q0_report.UNVERIFIED)
        text = reasons["mutation-fault-detection"]
        # The historical record stays exactly as it was written.
        self.assertIn("122 core, 138 runtime and 45 FFI baseline tests; 305 total", text)
        # The current measured baseline is stated next to it, not in place of it.
        baseline = reference_report()["baseline"]
        suites = {suite["crate"]: suite["tests_passed"] for suite in baseline["suites"]}
        self.assertIn(
            f"{suites['yone-core']} core, {suites['yone-runtime']} runtime and {suites['yone-ffi']} FFI",
            text,
        )
        self.assertIn(f"({baseline['tests_passed']} total)", text)
        self.assertIn("the earlier recorded run", text)
        self.assertIn("current measured baseline", text)


if __name__ == "__main__":
    unittest.main()
