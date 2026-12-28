#!/usr/bin/env python3
"""Permanent equivalents of the external 01-R3 regression checks.

An artifact that merely exists next to a marker, has a plausible timestamp or
equals the checked-in reference is an external review. Only a handoff
credential written for this run makes it this round's evidence, and the
assembled report must never carry a local absolute path.
"""

from __future__ import annotations

import contextlib
import copy
import hashlib
import json
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

USER_PATH = os.sep + "Users" + os.sep + "fixture" + os.sep + "project" + os.sep + "source.rs"

SCRIPTS = Path(__file__).resolve().parent
ROOT = SCRIPTS.parent
sys.path.insert(0, str(SCRIPTS))
import check_q0_gates as checker  # noqa: E402
import q0_report as report  # noqa: E402


def assemble(
    artifact: Path, diagnostic: bool = False, handoff: Path | None = None,
    run_id: str | None = None,
) -> dict:
    """Assemble a report through the real build_report with stubbed commands."""
    with contextlib.ExitStack() as stack:
        stack.enter_context(patch.dict(os.environ, {"YONE_MUTATION_REPORT_PATH": str(artifact)}))
        os.environ.pop("YONE_MUTATION_RUN_MARKER", None)
        os.environ.pop("YONE_MUTATION_RUN_ID", None)
        if handoff is None:
            os.environ.pop("YONE_MUTATION_HANDOFF", None)
        else:
            os.environ["YONE_MUTATION_HANDOFF"] = str(handoff)
        if run_id is not None:
            os.environ["YONE_MUTATION_RUN_ID"] = run_id
        stack.enter_context(patch.object(report, "version_line", return_value="fixture"))
        stack.enter_context(
            patch.object(
                report,
                "run_combined",
                return_value=((1, "format failure " + USER_PATH) if diagnostic else (0, "")),
            )
        )
        for fn, gate in zip(
            [
                "tests_gate", "docs_gate", "selftests_gate", "fuzz_selftests_gate",
                "coverage_selftests_gate", "mutation_selftests_gate", "semantic_selftests_gate",
                "interop_selftests_gate", "corpus_selftests_gate", "fuzz_smoke_gate",
                "semantic_smoke_gate", "interop_smoke_gate", "corpus_smoke_gate",
            ],
            checker.REQUIRED_GATES[1:-2],
        ):
            stack.enter_context(patch.object(report, fn, return_value={"id": gate, "status": "pass"}))
        stack.enter_context(
            patch.object(
                report,
                "coverage_audit_gate",
                return_value={
                    "id": "coverage-baseline-audit",
                    "status": "pass",
                    "evidence_origin": "checked_in_local_measurement",
                },
            )
        )
        return report.build_report()


class HandoffEvidenceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.directory = tempfile.TemporaryDirectory(prefix="yone-handoff-")
        self.addCleanup(self.directory.cleanup)
        self.folder = Path(self.directory.name)
        self.artifact = self.folder / "previous.json"
        shutil.copyfile(ROOT / "reports" / "mutation-smoke.json", self.artifact)
        os.utime(self.artifact, (1600000100, 1600000100))

    def mutation_gate(self, assembled: dict) -> dict:
        return next(gate for gate in assembled["gates"] if gate["id"] == report.MUTATION_GATE_ID)

    def test_an_external_artifact_without_a_credential_is_not_this_round_s_evidence(self) -> None:
        assembled = assemble(self.artifact)
        gate = self.mutation_gate(assembled)
        self.assertNotEqual(gate["status"], "pass")
        self.assertNotEqual(gate.get("new_report_source"), "fresh_artifact")
        self.assertNotEqual(gate.get("evidence_origin"), "current_run")
        fresh = assembled["evidence_model"]["fresh_this_invocation"]
        self.assertNotIn(report.MUTATION_GATE_ID, fresh)

    def test_an_old_marker_with_an_old_artifact_is_not_this_round_s_evidence(self) -> None:
        marker = self.folder / "run-start"
        marker.touch()
        os.utime(marker, (1600000000, 1600000000))
        assembled = assemble(self.artifact)
        gate = self.mutation_gate(assembled)
        self.assertNotEqual(gate["status"], "pass")
        self.assertNotEqual(gate.get("evidence_origin"), "current_run")
        self.assertNotIn(
            report.MUTATION_GATE_ID, assembled["evidence_model"]["fresh_this_invocation"]
        )

    def test_the_strict_checker_rejects_an_external_only_report(self) -> None:
        assembled = assemble(self.artifact)
        target = self.folder / "assembled.json"
        target.write_text(json.dumps(assembled), encoding="utf-8")
        status, problems = checker.check(target)
        self.assertEqual(status, "FAIL")
        self.assertTrue(problems)

    def test_a_credential_for_this_run_makes_the_artifact_this_round_s_evidence(self) -> None:
        credential = self.folder / "mutation-handoff.json"
        run_id = "run-fixture"
        credential.write_text(
            json.dumps(
                {
                    "schema": "yone.q0.mutation-handoff.v1",
                    "run_id": run_id,
                    "artifact": "previous.json",
                    "artifact_sha256": hashlib.sha256(self.artifact.read_bytes()).hexdigest(),
                    "campaign_status": "passed",
                }
            ),
            encoding="utf-8",
        )
        assembled = assemble(self.artifact, handoff=credential, run_id=run_id)
        gate = self.mutation_gate(assembled)
        self.assertEqual(gate["status"], "pass")
        self.assertEqual(gate.get("new_report_source"), "fresh_artifact")
        self.assertIn(report.MUTATION_GATE_ID, assembled["evidence_model"]["fresh_this_invocation"])

    def test_the_assembled_report_never_carries_a_local_path(self) -> None:
        assembled = assemble(self.artifact, diagnostic=True)
        rendered = json.dumps(assembled)
        self.assertNotIn(USER_PATH, rendered)
        self.assertIn("rustfmt", rendered)

    def write_credential(self, target: Path, **overrides) -> Path:
        credential = {
            "schema": "yone.q0.mutation-handoff.v1",
            "run_id": "run-fixture",
            "artifact": target.name,
            "artifact_sha256": hashlib.sha256(target.read_bytes()).hexdigest(),
            "campaign_status": "passed",
        }
        credential.update(overrides)
        path = self.folder / "explicit-handoff.json"
        path.write_text(json.dumps(credential), encoding="utf-8")
        return path

    def test_a_sibling_credential_is_not_an_explicit_handoff(self) -> None:
        sibling = self.folder / "mutation-handoff.json"
        sibling.write_text(
            json.dumps({
                "schema": "yone.q0.mutation-handoff.v1",
                "run_id": "run-fixture",
                "artifact": self.artifact.name,
                "artifact_sha256": hashlib.sha256(self.artifact.read_bytes()).hexdigest(),
                "campaign_status": "passed",
            }),
            encoding="utf-8",
        )
        # Even with the right-looking run id in the environment, a credential
        # that already sits next to an old artifact is not an explicit handoff.
        assembled = assemble(self.artifact, run_id="run-fixture")
        gate = self.mutation_gate(assembled)
        self.assertEqual(gate["status"], "unverified")
        self.assertEqual(gate.get("new_report_source"), "external_review")
        self.assertEqual(gate.get("evidence_origin"), "external_review")
        self.assertNotIn(
            report.MUTATION_GATE_ID, assembled["evidence_model"]["fresh_this_invocation"]
        )

    def test_an_explicit_handoff_without_a_current_run_id_is_not_fresh(self) -> None:
        credential = self.write_credential(self.artifact)
        for run_id in (None, "", "   "):
            assembled = assemble(self.artifact, handoff=credential, run_id=run_id)
            gate = self.mutation_gate(assembled)
            self.assertNotEqual(gate["status"], "pass", run_id)
            self.assertEqual(gate.get("evidence_origin"), "external_review", run_id)
            self.assertNotIn(
                report.MUTATION_GATE_ID,
                assembled["evidence_model"]["fresh_this_invocation"],
            )

    def test_mismatched_run_id_and_artifact_name_are_not_fresh(self) -> None:
        for overrides in (
            {"run_id": "run-other"},
            {"artifact": "other.json"},
            {"artifact_sha256": "0" * 64},
            {"campaign_status": "failed"},
        ):
            credential = self.write_credential(self.artifact, **overrides)
            assembled = assemble(self.artifact, handoff=credential, run_id="run-fixture")
            gate = self.mutation_gate(assembled)
            self.assertNotEqual(gate["status"], "pass", overrides)
            self.assertEqual(gate.get("evidence_origin"), "external_review", overrides)
            self.assertNotIn(
                report.MUTATION_GATE_ID,
                assembled["evidence_model"]["fresh_this_invocation"],
            )

    def test_a_stale_artifact_is_rejected_even_with_explicit_handoff(self) -> None:
        marker = self.folder / "run-start"
        marker.write_text("start", encoding="utf-8")
        os.utime(marker, (1600000200, 1600000200))
        credential = self.write_credential(self.artifact)
        assembled = assemble(self.artifact, handoff=credential, run_id="run-fixture")
        gate = self.mutation_gate(assembled)
        self.assertEqual(gate["status"], "fail")
        self.assertEqual(gate.get("evidence_origin"), "rejected_artifact")
        self.assertNotIn(
            report.MUTATION_GATE_ID, assembled["evidence_model"]["fresh_this_invocation"]
        )

    def test_spaced_paths_nested_in_build_report_and_cli_json_are_fully_redacted(self) -> None:
        diagnostics = "failure \"/Users/someone/Work Folder/USER_PATH_SENTINEL/main.rs\""
        nested = {
            "id": "workspace-rust-tests", "status": "fail",
            "packages": [{
                "output_tail": "error /private/tmp/test run/NESTED_PATH_SENTINEL/x.rs",
                "error": "failed /private/tmp/work space/ERROR_PATH_SENTINEL/y.rs",
                "relative": "crates/yone-core/src/lib.rs", "count": 51,
            }],
        }
        output = self.folder / "cli-report.json"
        with patch.dict(os.environ, {}, clear=False):
            os.environ["YONE_MUTATION_REPORT_PATH"] = str(self.artifact)
            for name in ("YONE_MUTATION_RUN_MARKER", "YONE_MUTATION_RUN_ID", "YONE_MUTATION_HANDOFF"):
                os.environ.pop(name, None)
            with patch.object(report, "version_line", return_value="fixture"), \
                 patch.object(report, "run_combined", return_value=(1, diagnostics)), \
                 patch.object(report, "tests_gate", return_value=nested), \
                 patch.object(report, "format_gate", return_value={"id": "rustfmt", "status": "fail", "error": diagnostics, "packages": [nested]}), \
                 patch.object(report, "docs_gate", return_value={"id": "documentation-structure", "status": "fail", "error": diagnostics}), \
                 patch.object(report, "selftests_gate", return_value={"id": "report-generator-self-tests", "status": "pass"}), \
                 patch.object(report, "fuzz_selftests_gate", return_value={"id": "fuzz-runner-self-tests", "status": "pass"}), \
                 patch.object(report, "coverage_selftests_gate", return_value={"id": "coverage-runner-self-tests", "status": "pass"}), \
                 patch.object(report, "mutation_selftests_gate", return_value={"id": "mutation-runner-self-tests", "status": "pass"}), \
                 patch.object(report, "semantic_selftests_gate", return_value={"id": "semantic-runner-self-tests", "status": "pass"}), \
                 patch.object(report, "interop_selftests_gate", return_value={"id": "interop-runner-self-tests", "status": "pass"}), \
                 patch.object(report, "corpus_selftests_gate", return_value={"id": "corpus-runner-self-tests", "status": "pass"}), \
                 patch.object(report, "fuzz_smoke_gate", return_value={"id": "bounded-config-fuzz-smoke", "status": "pass"}), \
                 patch.object(report, "semantic_smoke_gate", return_value={"id": "bounded-semantic-config-fuzz-smoke", "status": "pass"}), \
                 patch.object(report, "interop_smoke_gate", return_value={"id": "bounded-live-independent-peer-smoke", "status": "pass"}), \
                 patch.object(report, "corpus_smoke_gate", return_value={"id": "bounded-persistent-corpus-smoke", "status": "pass"}), \
                 patch.object(report, "coverage_audit_gate", return_value={"id": "coverage-baseline-audit", "status": "pass", "evidence_origin": "checked_in_local_measurement"}):
                with patch.object(sys, "argv", ["q0_report.py", "--output", str(output)]):
                    self.assertEqual(report.main(), 1)
        raw = output.read_text(encoding="utf-8")
        for sentinel in ("USER_PATH_SENTINEL", "NESTED_PATH_SENTINEL", "ERROR_PATH_SENTINEL"):
            self.assertNotIn(sentinel, raw)
        parsed = json.loads(raw)
        self.assertEqual(parsed["status"], "failed")
        tests_gate = next(gate for gate in parsed["gates"] if gate["id"] == "workspace-rust-tests")
        self.assertEqual(tests_gate["status"], "fail")
        self.assertEqual(tests_gate["packages"][0]["relative"], "crates/yone-core/src/lib.rs")
        self.assertEqual(tests_gate["packages"][0]["count"], 51)
        self.assertIn("error", tests_gate["packages"][0]["output_tail"])
        self.assertIn("failed", tests_gate["packages"][0]["error"])
        self.assertIn("rustfmt", raw)

    def test_a_static_non_claim_with_the_wrong_status_is_rejected(self) -> None:
        gates = []
        for gate in checker.REQUIRED_GATES:
            origin = "checked_in_local_measurement" if gate == "coverage-baseline-audit" else "current_run"
            entry = {"id": gate, "status": "pass", "evidence_origin": origin}
            if gate == "bounded-selected-workspace-mutation-smoke":
                entry["new_report_source"] = "campaign_run"
            gates.append(entry)
        positive = {
            "status": "incomplete",
            "skipped": [],
            "gates": gates,
            "evidence_model": {
                "fresh_this_invocation": [
                    gate["id"] for gate in gates if gate["evidence_origin"] == "current_run"
                ],
                "checked_in_local_measurement_only": ["coverage-baseline-audit"],
                "note": "fixture",
            },
            "unverified": [
                {"id": item, "status": "unverified", "reason": "fixture"}
                for item in checker.ESTABLISHED_UNVERIFIED
            ],
        }
        target = self.folder / "static.json"
        target.write_text(json.dumps(positive), encoding="utf-8")
        self.assertEqual(checker.check(target)[0], "incomplete")
        for status in ("pass", "verified", None):
            changed = copy.deepcopy(positive)
            if status is None:
                changed["unverified"][0].pop("status")
            else:
                changed["unverified"][0]["status"] = status
            target.write_text(json.dumps(changed), encoding="utf-8")
            self.assertEqual(checker.check(target)[0], "FAIL", status)


if __name__ == "__main__":
    unittest.main()
