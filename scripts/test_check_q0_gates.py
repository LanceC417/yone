#!/usr/bin/env python3
"""Negative tests for the Q0 gate integrity checker.

The checker must work from a pinned list of the gates that have to run, never
from the report it audits. These tests pin the cases that used to pass: a
report with only one gate, a report missing one gate, a report whose first
gate was renamed to another identifier, and a report that repeats one of the
static non-claims. They also pin provenance consistency: missing or
contradictory origin markers, fresh lists and handoff identities are rejected.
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
import check_q0_gates as checker  # noqa: E402

REPORTS = SCRIPTS.parent / "reports"
MUTATION_GATE = "bounded-selected-workspace-mutation-smoke"
COVERAGE_GATE = "coverage-baseline-audit"


def valid_report() -> dict:
    report = json.loads((REPORTS / "q0-report.json").read_text(encoding="utf-8"))
    gates = []
    for identifier in checker.REQUIRED_GATES:
        gate = {
            "id": identifier,
            "status": "pass",
            "evidence_origin": (
                "checked_in_local_measurement" if identifier == COVERAGE_GATE else "current_run"
            ),
        }
        if identifier == MUTATION_GATE:
            gate["new_report_source"] = "campaign_run"
        gates.append(gate)
    report["gates"] = gates
    report["unverified"] = [
        {"id": identifier, "status": "unverified", "reason": "historical"}
        for identifier in checker.ESTABLISHED_UNVERIFIED
    ]
    report["evidence_model"] = {
        "fresh_this_invocation": [
            gate["id"] for gate in gates if gate["evidence_origin"] == "current_run"
        ],
        "checked_in_local_measurement_only": [COVERAGE_GATE],
        "note": "test fixture for provenance consistency",
    }
    report["status"] = "incomplete"
    return report


class GateIntegrityTests(unittest.TestCase):
    def write(self, report: dict) -> Path:
        directory = tempfile.mkdtemp(prefix="yone-gate-check-")
        path = Path(directory) / "q0-report.json"
        path.write_text(json.dumps(report), encoding="utf-8")
        self.addCleanup(lambda: path.unlink(missing_ok=True))
        return path

    def audit(self, report: dict) -> tuple[str, list[str]]:
        return checker.check(self.write(report))

    def test_complete_report_with_the_established_non_claims_is_accepted(self) -> None:
        status, problems = self.audit(valid_report())
        self.assertEqual(problems, [])
        self.assertEqual(status, "incomplete")

    def test_a_report_with_only_one_gate_is_rejected(self) -> None:
        report = valid_report()
        report["gates"] = report["gates"][:1]
        status, problems = self.audit(report)
        self.assertEqual(status, "FAIL")
        self.assertTrue(any("required gates missing" in problem for problem in problems))

    def test_a_report_missing_one_gate_is_rejected(self) -> None:
        report = valid_report()
        report["gates"] = [
            gate for gate in report["gates"]
            if gate["id"] != MUTATION_GATE
        ]
        status, problems = self.audit(report)
        self.assertEqual(status, "FAIL")
        self.assertTrue(any(MUTATION_GATE in problem for problem in problems))

    def test_a_renamed_first_gate_is_rejected(self) -> None:
        report = valid_report()
        report["gates"][0]["id"] = report["gates"][1]["id"]
        status, problems = self.audit(report)
        self.assertEqual(status, "FAIL")
        self.assertTrue(any("more than once" in problem for problem in problems))
        self.assertTrue(any("required gates missing" in problem for problem in problems))

    def test_a_duplicated_static_non_claim_is_rejected(self) -> None:
        report = valid_report()
        report["unverified"].append(dict(report["unverified"][0]))
        status, problems = self.audit(report)
        self.assertEqual(status, "FAIL")
        self.assertTrue(any("unverified items reported more than once" in problem for problem in problems))

    def test_an_unknown_gate_is_rejected(self) -> None:
        report = valid_report()
        report["gates"].append({"id": "made-up-gate", "status": "pass"})
        status, problems = self.audit(report)
        self.assertEqual(status, "FAIL")
        self.assertTrue(any("unknown gates" in problem for problem in problems))

    def test_a_skipped_gate_is_rejected(self) -> None:
        report = valid_report()
        report["gates"][3]["status"] = "skipped"
        status, problems = self.audit(report)
        self.assertEqual(status, "FAIL")
        self.assertTrue(any("did not pass" in problem for problem in problems))

    def test_a_failed_gate_is_rejected(self) -> None:
        report = valid_report()
        report["gates"][5]["status"] = "fail"
        report["gates"][5]["evidence_origin"] = "failed_this_invocation"
        status, problems = self.audit(report)
        self.assertEqual(status, "FAIL")
        self.assertTrue(any("did not pass" in problem for problem in problems))

    def test_a_missing_static_non_claim_is_rejected(self) -> None:
        report = valid_report()
        report["unverified"] = report["unverified"][:-1]
        status, problems = self.audit(report)
        self.assertEqual(status, "FAIL")
        self.assertTrue(any("established unverified items missing" in problem for problem in problems))

    def test_a_wrong_top_level_status_is_rejected(self) -> None:
        report = valid_report()
        report["status"] = "failed"
        status, problems = self.audit(report)
        self.assertEqual(status, "FAIL")
        self.assertTrue(any("status is" in problem for problem in problems))

    def test_a_corrupted_report_is_rejected(self) -> None:
        directory = tempfile.mkdtemp(prefix="yone-gate-broken-")
        path = Path(directory) / "q0-report.json"
        path.write_text("{not json", encoding="utf-8")
        self.addCleanup(lambda: path.unlink(missing_ok=True))
        status, problems = checker.check(path)
        self.assertEqual(status, "FAIL")
        self.assertTrue(problems)

    def test_the_pinned_lists_do_not_come_from_the_report(self) -> None:
        self.assertEqual(len(checker.REQUIRED_GATES), 16)
        self.assertEqual(len(set(checker.REQUIRED_GATES)), 16)
        self.assertEqual(len(checker.ESTABLISHED_UNVERIFIED), 10)
        self.assertEqual(len(set(checker.ESTABLISHED_UNVERIFIED)), 10)

    def test_missing_evidence_model_is_rejected(self) -> None:
        report = valid_report()
        report.pop("evidence_model")
        status, problems = self.audit(report)
        self.assertEqual(status, "FAIL")
        self.assertTrue(any("evidence_model" in problem for problem in problems))

    def test_wrongly_typed_evidence_model_is_rejected(self) -> None:
        for broken in (None, [], "current_run", 1):
            with self.subTest(evidence_model=broken):
                report = valid_report()
                report["evidence_model"] = broken
                status, problems = self.audit(report)
                self.assertEqual(status, "FAIL")
                self.assertTrue(any("evidence_model" in problem for problem in problems))

    def test_missing_fresh_list_or_wrong_type_is_rejected(self) -> None:
        for value in (None, "all", {}, [1], ["unknown-gate"]):
            with self.subTest(value=value):
                report = valid_report()
                if value is None:
                    report["evidence_model"].pop("fresh_this_invocation")
                else:
                    report["evidence_model"]["fresh_this_invocation"] = value
                status, problems = self.audit(report)
                self.assertEqual(status, "FAIL", problems)

    def test_fresh_list_must_agree_with_gate_origins(self) -> None:
        report = valid_report()
        report["evidence_model"]["fresh_this_invocation"].remove(MUTATION_GATE)
        status, problems = self.audit(report)
        self.assertEqual(status, "FAIL")
        self.assertTrue(any("fresh_this_invocation" in problem for problem in problems))

        report = valid_report()
        report["evidence_model"]["fresh_this_invocation"].append("rustfmt")
        status, problems = self.audit(report)
        self.assertEqual(status, "FAIL")
        self.assertTrue(any("fresh_this_invocation" in problem for problem in problems))

        report = valid_report()
        report["evidence_model"]["fresh_this_invocation"].append(COVERAGE_GATE)
        status, problems = self.audit(report)
        self.assertEqual(status, "FAIL")
        self.assertTrue(any("fresh_this_invocation" in problem for problem in problems))

    def test_checked_in_measurement_list_must_agree_with_gate_origins(self) -> None:
        for value in (None, "coverage", [], ["rustfmt"]):
            with self.subTest(value=value):
                report = valid_report()
                if value is None:
                    report["evidence_model"].pop("checked_in_local_measurement_only")
                else:
                    report["evidence_model"]["checked_in_local_measurement_only"] = value
                status, problems = self.audit(report)
                self.assertEqual(status, "FAIL", problems)

    def test_a_missing_or_invalid_gate_origin_is_rejected(self) -> None:
        for value in (None, "", "trusted_magic", 7):
            with self.subTest(origin=value):
                report = valid_report()
                if value is None:
                    report["gates"][0].pop("evidence_origin")
                else:
                    report["gates"][0]["evidence_origin"] = value
                status, problems = self.audit(report)
                self.assertEqual(status, "FAIL", problems)

    def test_a_passing_gate_cannot_claim_non_current_provenance(self) -> None:
        report = valid_report()
        report["gates"][0]["evidence_origin"] = "external_review"
        status, problems = self.audit(report)
        self.assertEqual(status, "FAIL", problems)

    def test_a_failing_gate_cannot_claim_fresh_current_run_evidence(self) -> None:
        report = valid_report()
        report["gates"][0]["status"] = "fail"
        status, problems = self.audit(report)
        self.assertEqual(status, "FAIL")
        self.assertTrue(any("fresh current_run" in problem for problem in problems))

    def test_mutation_gate_markers_must_be_consistent(self) -> None:
        report = valid_report()
        mutation = next(gate for gate in report["gates"] if gate["id"] == MUTATION_GATE)
        mutation["new_report_source"] = "external_review"
        status, problems = self.audit(report)
        self.assertEqual(status, "FAIL")
        self.assertTrue(any("source marker" in problem for problem in problems))

        report = valid_report()
        mutation = next(gate for gate in report["gates"] if gate["id"] == MUTATION_GATE)
        mutation["evidence_origin"] = "external_review"
        report["evidence_model"]["fresh_this_invocation"].remove(MUTATION_GATE)
        status, problems = self.audit(report)
        self.assertEqual(status, "FAIL", problems)

    def test_external_review_mutation_is_never_credited_as_fresh(self) -> None:
        report = valid_report()
        mutation = next(gate for gate in report["gates"] if gate["id"] == MUTATION_GATE)
        mutation.update({
            "status": "unverified",
            "evidence_origin": "external_review",
            "new_report_source": "external_review",
        })
        report["evidence_model"]["fresh_this_invocation"].remove(MUTATION_GATE)
        status, problems = self.audit(report)
        self.assertEqual(status, "FAIL")
        self.assertTrue(any("mutation" in problem for problem in problems))

        report = valid_report()
        mutation = next(gate for gate in report["gates"] if gate["id"] == MUTATION_GATE)
        mutation.update({
            "status": "unverified",
            "evidence_origin": "external_review",
            "new_report_source": "external_review",
            "fresh_this_invocation": [],
        })
        status, problems = self.audit(report)
        self.assertEqual(status, "FAIL")

    def test_coverage_gate_origin_is_pinned_to_checked_in_measurement(self) -> None:
        report = valid_report()
        coverage = next(gate for gate in report["gates"] if gate["id"] == COVERAGE_GATE)
        coverage["evidence_origin"] = "current_run"
        report["evidence_model"]["fresh_this_invocation"].append(COVERAGE_GATE)
        report["evidence_model"]["checked_in_local_measurement_only"] = []
        status, problems = self.audit(report)
        self.assertEqual(status, "FAIL", problems)

    def test_missing_or_contradictory_source_marker_on_a_failed_gate_is_rejected(self) -> None:
        report = valid_report()
        report["gates"][0]["status"] = "fail"
        report["gates"][0]["evidence_origin"] = "failed_this_invocation"
        report["evidence_model"]["fresh_this_invocation"].remove("rustfmt")
        report["gates"][1]["evidence_origin"] = "current_run"
        status, problems = self.audit(report)
        self.assertEqual(status, "FAIL", problems)


class RunArtifactTests(unittest.TestCase):
    def setUp(self) -> None:
        self.directory = tempfile.TemporaryDirectory(prefix="yone-run-artifact-")
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        self.marker = self.root / "run-start"
        self.marker.write_text("start", encoding="utf-8")
        self.artifact = self.root / "mutation-smoke.json"
        self.handoff = self.root / "mutation-handoff.json"
        patcher = mock.patch.dict(os.environ, {"YONE_MUTATION_RUN_ID": "run-fixture"})
        patcher.start()
        self.addCleanup(patcher.stop)

    def write_handoff(self, target_artifact: Path | None = None, **overrides) -> Path:
        target = target_artifact or self.artifact
        credential = {
            "schema": "yone.q0.mutation-handoff.v1",
            "run_id": "run-fixture",
            "artifact": "mutation-smoke.json",
            "artifact_sha256": (
                hashlib.sha256(target.read_bytes()).hexdigest()
                if target.is_file() else "0" * 64
            ),
            "campaign_status": "passed",
        }
        credential.update(overrides)
        self.handoff.write_text(json.dumps(credential), encoding="utf-8")
        return self.handoff

    def test_a_fresh_artifact_is_accepted(self) -> None:
        self.artifact.write_text("{}", encoding="utf-8")
        status, problems = checker.check_run_artifact(self.artifact, self.marker, "passed", self.write_handoff())
        self.assertEqual(problems, [])
        self.assertEqual(status, "fresh")

    def test_a_missing_artifact_is_rejected(self) -> None:
        status, problems = checker.check_run_artifact(self.artifact, self.marker, "passed", self.write_handoff())
        self.assertEqual(status, "FAIL")
        self.assertTrue(any("missing" in problem for problem in problems))

    def test_an_artifact_without_a_handoff_credential_is_rejected(self) -> None:
        self.artifact.write_text("{}", encoding="utf-8")
        status, problems = checker.check_run_artifact(self.artifact, self.marker, "passed")
        self.assertEqual(status, "FAIL")
        self.assertTrue(any("handoff credential" in problem for problem in problems))

    def test_a_credential_for_another_artifact_is_rejected(self) -> None:
        self.artifact.write_text("{}", encoding="utf-8")
        other = self.root / "other.json"
        other.write_text(chr(123) + chr(34) + "different" + chr(34) + chr(125), encoding="utf-8")
        handoff = self.write_handoff(target_artifact=other)
        status, problems = checker.check_run_artifact(self.artifact, self.marker, "passed", handoff)
        self.assertEqual(status, "FAIL")
        self.assertTrue(any("does not describe this artifact" in problem for problem in problems))

    def test_a_credential_with_the_same_bytes_but_wrong_name_is_rejected(self) -> None:
        self.artifact.write_text("{}", encoding="utf-8")
        handoff = self.write_handoff(artifact="other.json")
        status, problems = checker.check_run_artifact(self.artifact, self.marker, "passed", handoff)
        self.assertEqual(status, "FAIL")
        self.assertTrue(any("does not describe this artifact" in problem for problem in problems))

    def test_a_missing_or_empty_current_run_id_or_credential_run_id_is_rejected(self) -> None:
        self.artifact.write_text("{}", encoding="utf-8")
        handoff = self.write_handoff()
        with mock.patch.dict(os.environ, {}, clear=True):
            status, problems = checker.check_run_artifact(self.artifact, self.marker, "passed", handoff)
        self.assertEqual(status, "FAIL")
        self.assertTrue(any("run identity" in problem for problem in problems))
        with mock.patch.dict(os.environ, {"YONE_MUTATION_RUN_ID": ""}):
            status, problems = checker.check_run_artifact(self.artifact, self.marker, "passed", handoff)
        self.assertEqual(status, "FAIL")
        self.assertTrue(any("run identity" in problem for problem in problems))
        for value in (None, "", "   ", "run-other"):
            with self.subTest(run_id=value):
                credential = json.loads(handoff.read_text(encoding="utf-8"))
                if value is None:
                    credential.pop("run_id")
                else:
                    credential["run_id"] = value
                handoff.write_text(json.dumps(credential), encoding="utf-8")
                status, problems = checker.check_run_artifact(self.artifact, self.marker, "passed", handoff)
                self.assertEqual(status, "FAIL", problems)

    def test_a_leftover_artifact_is_rejected(self) -> None:
        self.artifact.write_text("{}", encoding="utf-8")
        older = time.time() - 600
        os.utime(self.artifact, (older, older))
        status, problems = checker.check_run_artifact(self.artifact, self.marker, "passed", self.write_handoff())
        self.assertEqual(status, "FAIL")
        self.assertTrue(any("leftover" in problem for problem in problems))

    def test_a_failed_campaign_is_rejected(self) -> None:
        self.artifact.write_text("{}", encoding="utf-8")
        status, problems = checker.check_run_artifact(self.artifact, self.marker, "failed", self.write_handoff())
        self.assertEqual(status, "FAIL")
        self.assertTrue(any("campaign" in problem for problem in problems))

    def test_a_campaign_that_did_not_run_is_rejected(self) -> None:
        self.artifact.write_text("{}", encoding="utf-8")
        status, problems = checker.check_run_artifact(self.artifact, self.marker, "not-run", self.write_handoff())
        self.assertEqual(status, "FAIL")
        self.assertTrue(any("campaign" in problem for problem in problems))

    def test_the_artifact_may_not_be_an_alias_of_the_checked_in_reference(self) -> None:
        reference = REPORTS / "mutation-smoke.json"
        if not reference.is_file():
            self.skipTest("no checked-in mutation reference")
        self.artifact.symlink_to(reference)
        handoff = self.write_handoff()
        status, problems = checker.check_run_artifact(self.artifact, self.marker, "passed", handoff)
        self.assertEqual(status, "FAIL")
        self.assertTrue(any("reference itself" in problem for problem in problems))


if __name__ == "__main__":
    unittest.main()
