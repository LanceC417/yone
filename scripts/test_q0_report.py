#!/usr/bin/env python3
"""Standard-library regression tests for the Q0 report renderer/parsers."""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import shutil
import sys
import tempfile
import unittest
from copy import deepcopy
from pathlib import Path
from unittest import mock

SCRIPTS = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPTS))
import q0_coverage  # noqa: E402
import q0_report  # noqa: E402
import q0_mutation  # noqa: E402


def valid_mutation_report(outcomes: list[str] | None = None) -> dict:
    """Build a deterministic v2 report without running the real campaign."""
    groups = q0_mutation.mutant_groups()
    counts = q0_mutation.baseline_counts(q0_mutation.load_baseline())
    targets = q0_mutation.manifest_targets()
    suites = [
        {"crate": crate, "path": group_path.as_posix(), "tests_passed": counts[crate], "tests_failed": 0}
        for crate, group_path, _ in groups
    ]
    if outcomes is None:
        outcomes = ["killed"] * len(q0_mutation.MUTANTS)
    summary = q0_mutation.summarize_outcomes(outcomes)
    status = "all_selected_mutants_killed" if summary["all_selected_killed"] else "selected_mutants_not_all_killed"
    return {
        "schema": q0_mutation.SCHEMA,
        "generated_by": q0_mutation.GENERATED_BY,
        "status": status,
        "environment": {
            "commands": [f"cargo test --offline --locked -p {target['crate']} --lib --tests --no-fail-fast" for target in targets],
            "target_origin": "owned_workspace_target",
            "isolation": "owned temporary source workspace and independent Cargo target; original source restored by temporary-directory cleanup",
            "note": q0_mutation.environment_note(),
            "timeouts": {
                "build_seconds": q0_mutation.BUILD_TIMEOUT_SECONDS,
                "test_seconds": q0_mutation.TEST_TIMEOUT_SECONDS,
            },
            "baseline_artifact": q0_mutation.BASELINE_REPORT_PATH,
        },
        "baseline": {"tests_passed": sum(item["tests_passed"] for item in suites), "tests_failed": 0, "suites": suites},
        "targets": targets,
        "mutants": [
            {
                "id": mutant.id,
                "outcome": outcome,
                "description": mutant.description,
                "phase": "test",
                "elapsed_seconds": 1.0,
            }
            for mutant, outcome in zip(q0_mutation.MUTANTS, outcomes)
        ],
        "summary": summary,
        "unverified": q0_mutation.report_unverified(),
        "limitations": q0_mutation.report_limitations(),
    }


class ReportParsingTests(unittest.TestCase):
    def test_parses_unit_integration_doc_suites_and_ignored(self) -> None:
        sample = "\n".join([
            "   Compiling yone-core v0.1.0",
            "     Running unittests src/lib.rs (target/debug/deps/yone_core-abc)",
            "",
            "running 2 tests",
            "test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s",
            "     Running tests/rules.rs (target/debug/deps/rules-def)",
            "",
            "running 3 tests",
            "test result: ok. 2 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out; finished in 0.01s",
            "   Doc-tests yone_core",
            "",
            "running 0 tests",
            "test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s",
        ])
        parsed = q0_report.parse_package_test_output("yone-core", sample)
        self.assertEqual(parsed["parse_errors"], [])
        self.assertEqual([s["id"] for s in parsed["suites"]], [
            "yone-core::unit:src/lib.rs", "yone-core::integration:tests/rules.rs", "yone-core::doc:yone_core"
        ])
        self.assertEqual(parsed["totals"], {"passed": 4, "failed": 0, "ignored": 1, "measured": 0, "filtered_out": 0})
        self.assertTrue(all(s["status"] == "pass" for s in parsed["suites"]))

    def test_failure_and_truncated_suite_are_not_silently_green(self) -> None:
        failed = "\n".join([
            "     Running tests/bad.rs (target/debug/deps/bad-1)",
            "test result: FAILED. 1 passed; 2 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.02s",
        ])
        parsed = q0_report.parse_package_test_output("pkg", failed)
        self.assertEqual(parsed["suites"][0]["status"], "fail")
        self.assertEqual(parsed["totals"]["passed"], 1)
        self.assertEqual(parsed["totals"]["failed"], 2)
        truncated = q0_report.parse_package_test_output("pkg", "     Running tests/bad.rs (target/debug/deps/bad-1)\n")
        self.assertEqual(truncated["suites"], [])
        self.assertEqual(truncated["parse_errors"], ["suite pkg::integration:tests/bad.rs has no test result line"])
        orphan = q0_report.parse_package_test_output("pkg", "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s\n")
        self.assertTrue(orphan["parse_errors"])

    def test_docs_counts_are_extracted_from_gate_line(self) -> None:
        text = "Documentation gate passed: 13 paired documents, 182 local links, 2 external links (not fetched)\nScope: structural only\n"
        self.assertEqual(q0_report.parse_doc_counts(text), {
            "paired documents": 13, "local links": 182, "external links (not fetched)": 2,
        })
        self.assertEqual(q0_report.parse_doc_counts("Documentation gate FAILED: 1 issue(s)\n"), {})

    def test_failed_incomplete_skipped_and_verified_are_distinct(self) -> None:
        pass_gate = {"status": "pass"}
        self.assertEqual(q0_report.overall_status([pass_gate], [{"status": "unverified"}]), "incomplete")
        self.assertEqual(q0_report.overall_status([{"status": "fail"}], [{"status": "unverified"}]), "failed")
        self.assertEqual(q0_report.overall_status([{"status": "skipped"}], []), "incomplete")
        self.assertEqual(q0_report.overall_status([{"status": "unverified"}], []), "incomplete")
        self.assertEqual(q0_report.overall_status([pass_gate], []), "verified")

    def test_coverage_baseline_and_mutation_stay_unverified(self) -> None:
        reasons = dict(q0_report.UNVERIFIED)
        for expected in ("coverage-line-branch", "mutation-fault-detection", "qf05-probes-and-race-rollback", "qf09-remote-interop-and-persistent-fuzz"):
            self.assertIn(expected, reasons)
        self.assertIn("Four development-only cases", reasons["qf05-probes-and-race-rollback"])
        self.assertIn("ADR-0014 strict pre-dial HTTP request-validation", reasons["qf05-probes-and-race-rollback"])
        coverage_reason = reasons["coverage-line-branch"]
        # Numbers are derived from the checked-in record instead of hardcoded:
        # the baseline moves whenever coverage is re-measured, and a stale
        # literal here would silently pass against a changed artifact.
        coverage_path = q0_report.ROOT / q0_report.COVERAGE_REPORT_PATH
        artifact = q0_report.json.loads(coverage_path.read_text(encoding="utf-8"))
        scopes = artifact["scopes"]
        file_count = sum(scopes[name]["file_count"] for name in scopes if name != "production")
        production = scopes["production"]["summary"]
        testkit = scopes["testkit_dev"]["summary"]
        digest = q0_report.hashlib.sha256(coverage_path.read_bytes()).hexdigest()
        for expected in (
            "reports/q0-coverage.json", "fresh local raw-src coverage baseline",
            "eight of the workspace's nine crates", "experimental yone-packet crate is not included", "Rust/Cargo 1.88.0", "LLVM 20.1.5",
            f"{file_count} workspace src files",
            f"{production['lines']['covered']}/{production['lines']['count']} lines ({production['lines']['percent']}%)",
            f"{production['functions']['percent']}% functions",
            f"{production['regions']['percent']}% regions",
            f"dev-only testkit {testkit['lines']['covered']}/{testkit['lines']['count']} lines ({testkit['lines']['percent']}%)",
            digest,
            "lower bound on union coverage", "never mixed across executables",
            "raw profiles from child processes are dropped",
            "no instrumented code are recorded with zero counters",
            "does not rerun coverage", "Branch coverage remains unmeasured",
            "includes inline #[cfg(test)] modules", "makes no production-only subtraction",
        ):
            self.assertIn(expected, coverage_reason)
        self.assertNotIn("90f14270dbef6603f4af547fbd59d531b3e4fcc92daa60713861232f24f728dd", coverage_reason)
        self.assertNotIn("94.18%", coverage_reason)
        self.assertIn("testkit-only rules", reasons["qf05-probes-and-race-rollback"])
        self.assertIn("per-handle lifecycle serialization and permanent retirement", reasons["qf05-probes-and-race-rollback"])
        self.assertIn("Cancellation-safe engine lifecycle completion", reasons["qf05-probes-and-race-rollback"])
        self.assertIn("cancelled:1", reasons["qf02-retries-library-waits-real-clock"])
        self.assertIn("ADR-0015", reasons["qf02-retries-library-waits-real-clock"])
        self.assertIn("ten-second advance", reasons["qf02-retries-library-waits-real-clock"])
        self.assertIn("ADR-0016 authority-consistent Host-forwarding or two ADR-0017 Connection-option cases", reasons["qf02-retries-library-waits-real-clock"])
        self.assertIn("two ADR-0016 authority-consistent Host-forwarding tests", reasons["qf05-probes-and-race-rollback"])
        self.assertIn("ADR-0017 Connection-option forwarding/rejection regressions", reasons["qf08-wrapper-logs-panic-crash-output"])
        self.assertIn("absolute-form forwarding derives and replaces or inserts Host", reasons["qf09-remote-interop-and-persistent-fuzz"])
        self.assertIn("ADR-0017", reasons["qf09-remote-interop-and-persistent-fuzz"])
        self.assertIn("Connection-nominated custom fields", reasons["qf09-remote-interop-and-persistent-fuzz"])
        self.assertIn("ADR-0017 Connection-option regressions", reasons["qf05-probes-and-race-rollback"])
        self.assertIn("handshake-timeout scope", reasons["qf05-probes-and-race-rollback"])
        self.assertIn("ten injected binding/accept error kinds", reasons["qf01-resource-budgets-and-sink"])
        self.assertIn("not production fault injection", reasons["qf01-resource-budgets-and-sink"])
        self.assertIn("reports/mutation-smoke.json", reasons["mutation-fault-detection"])
        self.assertIn("51/51 selected semantic mutations", reasons["mutation-fault-detection"])
        self.assertIn("34 core, 9 runtime, 8 FFI", reasons["mutation-fault-detection"])
        self.assertIn("122 core, 138 runtime and 45 FFI baseline tests; 305 total", reasons["mutation-fault-detection"])
        # The current baseline is derived from the measured artifact, with the
        # earlier 305- and 553-item campaigns preserved as explicitly historical.
        mutation_artifact = q0_report.json.loads(
            (q0_report.ROOT / "reports" / "mutation-smoke.json").read_text(encoding="utf-8")
        )
        suites = {suite["crate"]: suite["tests_passed"] for suite in mutation_artifact["baseline"]["suites"]}
        current_total = mutation_artifact["baseline"]["tests_passed"]
        self.assertEqual(sum(suites.values()), current_total)
        self.assertIn(
            f"{suites['yone-core']} core, {suites['yone-runtime']} runtime and {suites['yone-ffi']} FFI ({current_total} total)",
            reasons["mutation-fault-detection"],
        )
        self.assertIn("the earlier recorded run", reasons["mutation-fault-detection"])
        self.assertIn("intermediate 188 core, 306 runtime and 59 FFI (553 total) baseline is also historical", reasons["mutation-fault-detection"])
        self.assertIn("14 tool self-tests", reasons["mutation-fault-detection"])
        self.assertIn("not a whole-program mutation score", reasons["mutation-fault-detection"])
        self.assertIn("continuous CI measurement", reasons["mutation-fault-detection"])
        self.assertNotIn("17/17", reasons["mutation-fault-detection"])
        self.assertNotIn("57-test existing core suite", reasons["mutation-fault-detection"])
        self.assertNotIn("333eddabebde9765867e6a1d5e76aa1ecf010eb9fde28c13f81ae1d13ecc3de7", coverage_reason)
        self.assertIn("not a whole-program mutation score", reasons["mutation-fault-detection"])
        self.assertIn("ADR-0013", reasons["qf08-wrapper-logs-panic-crash-output"])
        self.assertIn("no longer reflects unknown methods", reasons["qf08-wrapper-logs-panic-crash-output"])
        self.assertIn("raw panic/stderr payloads", reasons["qf08-wrapper-logs-panic-crash-output"])
        self.assertIn("exact 400 before origin dial", reasons["qf09-remote-interop-and-persistent-fuzz"])
        self.assertEqual(q0_report.SCHEMA, "yone.q0.evidence-report.v1")


    def test_fuzz_smoke_summary_is_strict_about_clean_claims(self) -> None:
        clean = {
            "schema": q0_report.FUZZ_REPORT_SCHEMA,
            "kind": "bounded_run",
            "outcome": "no_findings_observed",
            "seed": 0x594F4E45,
            "rounds_requested": 256,
            "rounds_completed": 256,
            "max_bytes": 8192,
            "timeout_seconds": 2.0,
            "failures": [],
            "limits": dict(q0_report.FUZZ_PUBLIC_LIMITS),
            "probe_origin": "trusted_local_build",
            "probe_provenance": "offline local cargo build of yone-core example config_probe",
            "not_proven": ["No coverage measurement was performed."],
            "disclaimer": "No finding observed. NOT proof of absence.",
            "statistics": {
                "responses": {"ok": 39, "err": 156, "invalid_utf8": 61},
                "mutation_kind_counts": {"byte": 107, "line": 99, "structured": 106, "truncate": 99, "unicode_boundary": 100},
                "min_generated_bytes": 0, "max_generated_bytes": 626,
            },
        }
        passed = q0_report.summarize_fuzz_run(0, clean)
        self.assertEqual(passed["status"], "pass")
        self.assertEqual(passed["rounds_completed"], 256)
        self.assertEqual(passed["probe_origin"], "trusted_local_build")
        finding = {"schema": "yone.q0-fuzz.replay.v1", "kind": "replay", "outcome": "finding", "failure_category": "rust_panic"}
        failed = q0_report.summarize_fuzz_run(1, finding)
        self.assertEqual((failed["status"], failed["failure_category"]), ("fail", "rust_panic"))
        for tampered in (
            {**clean, "rounds_completed": 255},
            {**clean, "failures": ["nonzero exit"]},
            {**clean, "disclaimer": "clean"},
            {**clean, "schema": "other"},
            {**clean, "statistics": {**clean["statistics"], "responses": {"ok": 255}}},
            {**clean, "probe_origin": "untrusted_external_build"},
            {**clean, "probe_provenance": ""},
            {**clean, "limits": {**clean["limits"], "max_rounds": 999999}},
            {**clean, "not_proven": []},
            {**clean, "command": "cargo test"},
            {**clean, "statistics": {**clean["statistics"], "failure_detail": "raw bytes"}},
            {**clean, "rounds_completed": True},
            {**clean, "raw_stdout": "anything"},
            {**clean, "unexpected": "extra"},
            {**clean, "probe_provenance": "offline build in /Users/someone/private"},
        ):
            with self.subTest(tampered=tampered):
                self.assertEqual(q0_report.summarize_fuzz_run(0, tampered)["status"], "fail")
        self.assertEqual(q0_report.summarize_fuzz_run(0, [])["status"], "fail")
        self.assertEqual(q0_report.summarize_fuzz_run(0, {})["status"], "fail")

    def test_public_fuzz_finding_summary_retains_sanitized_diagnostics(self) -> None:
        finding = {
            "schema": "yone.q0-fuzz.report.v1", "kind": "finding", "outcome": "finding_observed",
            "seed": 1498369605, "round": 1, "rounds_requested": 256, "rounds_completed": 0,
            "max_bytes": 8192, "timeout_seconds": 2.0, "failure_category": "timeout",
            "timeout_stage": "request_read", "original_length": 116, "minimized_length": 116,
            "original_sha256": "a" * 64, "minimized_sha256": "b" * 64,
            "reduction": {
                "complete": True, "one_minimal_byte_deletion": False,
                "reason": "original_failure_not_reproduced_in_fresh_process",
                "line_phase_complete": True, "byte_phase_complete": False,
                "attempt_budget": 0, "fresh_predicate_evaluations": 2, "cache_hits": 0,
                "original_reproduced_in_fresh_process": False, "minimized_reproduced_in_fresh_process": False,
                "original_fresh_category": None, "minimized_fresh_category": None,
                "original_fresh_timeout_stage": None, "minimized_fresh_timeout_stage": None,
                "original_hex": "raw-bytes-must-not-leak", "command": ["private-command-must-not-leak"],
            },
            "fresh_process_reproduction": {
                "original_reproduced_in_fresh_process": False, "minimized_reproduced_in_fresh_process": False,
                "original_fresh_category": None, "minimized_fresh_category": None,
                "original_fresh_timeout_stage": None, "minimized_fresh_timeout_stage": None,
                "failure_detail": "raw-detail-must-not-leak",
            },
            "original_hex": "raw-hex-must-not-leak", "command": ["private-command-must-not-leak"],
            "failure_detail": "raw-detail-must-not-leak",
        }
        summary = q0_report.summarize_fuzz_run(1, finding)
        self.assertEqual((summary["status"], summary["exit_code"]), ("fail", 1))
        self.assertEqual((summary["failure_category"], summary["timeout_stage"]), ("timeout", "request_read"))
        self.assertEqual((summary["round"], summary["rounds_requested"], summary["rounds_completed"]), (1, 256, 0))
        self.assertEqual((summary["seed"], summary["original_length"], summary["timeout_seconds"]), (1498369605, 116, 2.0))
        self.assertEqual((summary["original_sha256"], summary["minimized_sha256"]), ("a" * 64, "b" * 64))
        self.assertEqual(summary["fresh_process_reproduction"]["original_reproduced_in_fresh_process"], False)
        self.assertIsNone(summary["fresh_process_reproduction"]["original_fresh_category"])
        self.assertNotIn("original_hex", summary["reduction"])
        self.assertNotIn("command", summary["reduction"])
        serialized = json.dumps(summary)
        for secret in ("raw-hex-must-not-leak", "raw-bytes-must-not-leak", "private-command-must-not-leak", "raw-detail-must-not-leak"):
            self.assertNotIn(secret, serialized)
        malformed = dict(finding, timeout_stage="after_unknown_stage", command=["private-malformed-must-not-leak"])
        failed = q0_report.summarize_fuzz_run(1, malformed)
        self.assertEqual((failed["status"], failed["failure_category"]), ("fail", "timeout"))
        self.assertIsNone(failed["timeout_stage"])
        self.assertIn("timeout_stage", failed["reason"])
        self.assertNotIn("private-malformed-must-not-leak", json.dumps(failed))
        missing = dict(finding)
        missing.pop("original_sha256")
        missing.pop("failure_category")
        absent = q0_report.summarize_fuzz_run(1, missing)
        self.assertEqual(absent["status"], "fail")
        self.assertIsNone(absent["failure_category"])
        self.assertIsNone(absent["original_sha256"])
        self.assertIn("failure_category", absent["reason"])
        wrong_counts = dict(finding, round=9, rounds_requested=256, rounds_completed=0)
        self.assertIn("round_counts", q0_report.summarize_fuzz_run(1, wrong_counts)["reason"])
        forged_clean = dict(finding, outcome="no_findings_observed")
        self.assertEqual(q0_report.summarize_fuzz_run(1, forged_clean)["status"], "fail")
        self.assertEqual(q0_report.summarize_fuzz_run(0, finding)["status"], "fail")

    def test_fuzz_smoke_gate_exposes_public_finding_diagnostics(self) -> None:
        finding = {
            "schema": "yone.q0-fuzz.report.v1", "kind": "finding", "outcome": "finding_observed",
            "seed": 1498369605, "round": 1, "rounds_requested": 256, "rounds_completed": 0,
            "max_bytes": 8192, "timeout_seconds": 2.0, "failure_category": "timeout",
            "timeout_stage": "startup_readiness_read", "original_length": 116, "minimized_length": 116,
            "original_sha256": "c" * 64, "minimized_sha256": "d" * 64,
            "reduction": {"complete": False, "original_reproduced_in_fresh_process": False},
            "fresh_process_reproduction": {"original_reproduced_in_fresh_process": False},
            "original_hex": "raw-gate-must-not-leak",
        }
        def fake_run(argv: list[str], env: dict[str, str]) -> tuple[int, str]:
            output_path = Path(argv[argv.index("--output") + 1])
            output_path.write_text(json.dumps(finding), encoding="utf-8")
            return 1, "finding timeout at round 1; minimized 116 -> 116 bytes; public report: <private-dir>/smoke.json"
        with mock.patch.object(q0_report, "run_combined", side_effect=fake_run):
            gate = q0_report.fuzz_smoke_gate({})
        self.assertEqual(gate["id"], "bounded-config-fuzz-smoke")
        self.assertEqual(gate["status"], "fail")
        self.assertEqual((gate["failure_category"], gate["timeout_stage"]), ("timeout", "startup_readiness_read"))
        self.assertEqual((gate["original_sha256"], gate["round"]), ("c" * 64, 1))
        self.assertEqual(gate["fresh_process_reproduction"]["original_reproduced_in_fresh_process"], False)
        self.assertIn("output_tail", gate)
        self.assertNotIn("raw-gate-must-not-leak", json.dumps(gate))

    def test_semantic_smoke_summary_rejects_malformed_and_overclaiming_reports(self) -> None:
        clean = q0_report.json.loads((SCRIPTS.parent / "reports" / "semantic-fuzz.json").read_text(encoding="utf-8"))
        passed = q0_report.summarize_semantic_run(0, clean)
        self.assertEqual((passed["status"], passed["configs"], passed["requests"]), ("pass", 64, 7729))
        self.assertIn("not proof of absence", passed["scope"])
        for tampered in (
            {**clean, "status": "passed"},
            {**clean, "oracle": "production-reimplementation"},
            {**clean, "configs": 63},
            {**clean, "requests": 64},
            {**clean, "requests": True},
            {**clean, "bounded": False},
            {**clean, "limitations": []},
            {**clean, "seed": 1},
            {**clean, "scope": "full proof"},
            {**clean, "generator": "other.py"},
            {**clean, "timeout_seconds": True},
            {**clean, "command": "cargo test"},
            {**clean, "raw_stdout": "anything"},
            {**clean, "scope": "/Users/someone/private"},
            [],
        ):
            with self.subTest(tampered=tampered):
                self.assertEqual(q0_report.summarize_semantic_run(0, tampered)["status"], "fail")
        for missing in tuple(clean):
            altered = deepcopy(clean)
            del altered[missing]
            self.assertEqual(q0_report.summarize_semantic_run(0, altered)["status"], "fail", missing)
        altered = deepcopy(clean)
        altered["limitations"][0] = "proven complete"
        self.assertEqual(q0_report.summarize_semantic_run(0, altered)["status"], "fail")
        self.assertEqual(q0_report.summarize_semantic_run(1, clean)["status"], "fail")
        self.assertIn("semantic oracle", dict(q0_report.UNVERIFIED)["qf06-persistent-fuzz-and-minimizer"])


    def test_interop_smoke_summary_rejects_malformed_and_unbounded_reports(self) -> None:
        clean = q0_report.json.loads((SCRIPTS.parent / "reports" / "interop-smoke.json").read_text(encoding="utf-8"))
        passed = q0_report.summarize_interop_run(0, clean)
        self.assertEqual((passed["status"], passed["case_count"]), ("pass", 4))
        self.assertIn("not proof of absence", passed["scope"])
        for tampered in (
            {**clean, "status": "passed"},
            {**clean, "generated_by": "other"},
            {**clean, "case_count": 3},
            {**clean, "case_count": True},
            {**clean, "cases": clean["cases"][:3]},
            {**clean, "cases": list(reversed(clean["cases"]))},
            {**clean, "cases": clean["cases"][:3] + [{"id": clean["cases"][3]["id"], "status": "skip"}],},
            {**clean, "bounded": False},
            {**clean, "limitations": []},
            {**clean, "limitations": ["not proof of absence"]},
            {**clean, "peer": "claimed third party"},
            {**clean, "production_data_plane": "aspirational"},
            {**clean, "scope": "full protocol coverage"},
            {**clean, "command": "cargo test"},
            {**clean, "raw_stdout": "anything"},
            {**clean, "peer": "/Users/someone/private"},
            [],
        ):
            with self.subTest(tampered=tampered):
                self.assertEqual(q0_report.summarize_interop_run(0, tampered)["status"], "fail")
        for missing in tuple(clean):
            altered = deepcopy(clean)
            del altered[missing]
            self.assertEqual(q0_report.summarize_interop_run(0, altered)["status"], "fail", missing)
        self.assertEqual(q0_report.summarize_interop_run(1, clean)["status"], "fail")
        self.assertIn("independently implemented Python", dict(q0_report.UNVERIFIED)["qf09-remote-interop-and-persistent-fuzz"])
        self.assertIn("no independent remote HTTP/SOCKS", dict(q0_report.UNVERIFIED)["qf09-remote-interop-and-persistent-fuzz"])


    @staticmethod
    def _clean_corpus_report() -> dict:
        seeds = [
            int.from_bytes(__import__("hashlib").sha256(
                f"{q0_report.CORPUS_BATCH_DOMAIN}:{q0_report.CORPUS_DEFAULT_SEED}:{index}".encode("ascii")
            ).digest()[:8], "big")
            for index in range(1, 9)
        ]
        batches = [
            {
                "batch": index,
                "seed": seeds[index - 1],
                "rounds_completed": 512,
                "responses": {"err": 340 + index, "invalid_utf8": 100, "ok": 72 - index},
                "mutation_kind_counts": {"byte": 200, "line": 200, "structured": 200, "truncate": 200, "unicode_boundary": 200},
                "min_generated_bytes": 0,
                "max_generated_bytes": 700 + index,
            }
            for index in range(1, 9)
        ]
        entries = [
            {
                "id": f"gen-{index:016x}", "seed": seeds[0], "round": index, "max_bytes": 8192,
                "mutations": ["byte:flip"],
                "config_hex_sha256": f"{index:064x}", "config_length": index,
            }
            for index in range(1, 12)
        ]
        return {
            "schema": q0_report.CORPUS_REPORT_SCHEMA,
            "kind": "bounded_corpus_campaign",
            "status": "no-findings-observed",
            "campaign": {
                "master_seed": q0_report.CORPUS_DEFAULT_SEED,
                "batches_requested": 8, "batches_completed": 8, "rounds_per_batch": 512,
                "rounds_requested": 4096, "rounds_generated": 4096, "rounds_completed": 4096,
                "max_bytes": 8192, "timeout_seconds": 2.0, "batch_seeds": seeds, "batches": batches,
            },
            "corpus": {
                "entries_replayed": 11, "entries_passed": 11, "entries_failed": 0,
                "findings_replayed": 0, "findings_reproduced": 0,
                "entries_newly_persisted": 0, "entries_capacity_skipped": 0,
                "state_updated": False, "entries": entries,
            },
            "totals": {
                "generated_rounds": 4096, "corpus_entry_replays": 11,
                "stored_finding_replays": 0, "checks_total": 4107, "digest_checks": 11,
            },
            "findings": [], "errors": [],
            "scope": {"coverage_measured": False, "semantic_conformance_judged": False, "report_policy": "no raw bytes"},
            "limits": {"not_proven": ["not continuous fuzzing"]},
            "disclaimer": "A clean run is not proof of absence of defects and does not close Q0.",
        }

    def test_corpus_smoke_summary_accepts_only_strict_bounded_clean_evidence(self) -> None:
        clean = self._clean_corpus_report()
        passed = q0_report.summarize_corpus_run(0, clean)
        self.assertEqual((passed["status"], passed["generated_rounds"], passed["corpus_entry_replays"], passed["checks_total"]), ("pass", 4096, 11, 4107))
        self.assertIn("not proof of absence", passed["scope"])
        self.assertEqual(q0_report.summarize_corpus_run(1, clean)["status"], "fail")
        self.assertEqual(q0_report.summarize_corpus_run(0, [])["status"], "fail")
        self.assertEqual(q0_report.summarize_corpus_run(0, {})["status"], "fail")

        def changed(path, value):
            def mutate(report):
                target = report
                for key in path[:-1]:
                    target = target[key]
                target[path[-1]] = value
            return mutate

        def batch_change(key, value):
            def mutate(report):
                report["campaign"]["batches"][3][key] = value
            return mutate

        def batch_remove_response(report):
            del report["campaign"]["batches"][0]["responses"]["ok"]

        def duplicate_entry(report):
            report["corpus"]["entries"][1]["id"] = report["corpus"]["entries"][0]["id"]

        def raw_entry_key(report):
            report["corpus"]["entries"][0]["config_hex"] = "aa"

        mutations = [
            changed(["schema"], "other"), changed(["kind"], "other"), changed(["status"], "passed"),
            changed(["findings"], [{"id": "finding"}]), changed(["errors"], [{"code": "err"}]),
            changed(["campaign", "master_seed"], 1), changed(["campaign", "batches_requested"], 7),
            changed(["campaign", "batches_completed"], 7), changed(["campaign", "rounds_per_batch"], 511),
            changed(["campaign", "rounds_requested"], 4095), changed(["campaign", "rounds_generated"], 4095),
            changed(["campaign", "rounds_completed"], 4095), changed(["campaign", "max_bytes"], 65536),
            changed(["campaign", "timeout_seconds"], 30.0), changed(["campaign", "batch_seeds"], [0] * 8),
            lambda report: report["campaign"].pop("batches"), batch_change("batch", 2),
            batch_change("seed", 1), batch_change("rounds_completed", 511),
            batch_change("responses", {"err": 512}), batch_remove_response,
            batch_change("responses", {"err": 513, "invalid_utf8": 0, "ok": -1}),
            batch_change("responses", {"err": True, "invalid_utf8": 0, "ok": 511}),
            batch_change("responses", {"err": 256, "invalid_utf8": 0, "ok": 256, "extra": 0}),
            batch_change("mutation_kind_counts", {"byte": 512, "line": 0, "structured": 0, "truncate": 0, "unicode_boundary": 0}),
            batch_change("mutation_kind_counts", {key: 0 for key in q0_report.CORPUS_MUTATION_KINDS}),
            batch_change("min_generated_bytes", 8193), batch_change("max_generated_bytes", -1),
            changed(["corpus", "state_updated"], True), changed(["corpus", "entries_replayed"], 10),
            changed(["corpus", "entries_passed"], 10), changed(["corpus", "entries_failed"], 1),
            changed(["corpus", "findings_replayed"], 1), changed(["corpus", "findings_reproduced"], 1),
            changed(["corpus", "entries_newly_persisted"], 1), changed(["corpus", "entries_capacity_skipped"], 1),
            lambda report: report["corpus"]["entries"].pop(), duplicate_entry, raw_entry_key,
            changed(["corpus", "entries", 0, "id"], "gen-xyz"),
            changed(["corpus", "entries", 0, "config_hex_sha256"], "ABC"),
            changed(["corpus", "entries", 0, "config_length"], 8193),
            changed(["corpus", "entries", 0, "mutations"], []),
            changed(["corpus", "entries", 0, "max_bytes"], 4096),
            changed(["totals", "checks_total"], 4096), changed(["totals", "digest_checks"], 0),
            changed(["scope", "coverage_measured"], True), changed(["scope", "semantic_conformance_judged"], True),
            changed(["scope", "report_policy"], ""), changed(["limits", "not_proven"], []),
            changed(["limits", "not_proven"], [""]), changed(["disclaimer"], "clean"),
            lambda report: report["campaign"].update(rounds_requested=True),
            lambda report: report.update(raw_stdout="anything"),
            lambda report: report.update(unexpected="extra"),
            lambda report: report["campaign"].update(unexpected="extra"),
            lambda report: report["corpus"].update(unexpected="extra"),
            lambda report: report["scope"].update(unexpected="extra"),
            lambda report: report["limits"].update(unexpected="extra"),
            lambda report: report["scope"].update(entry_point=7, generator="other"),
            lambda report: report["scope"].update(mutation_families=[]),
            lambda report: report["limits"].update(bounds={}),
            lambda report: report.update(disclaimer="leaks /Users/someone/private/report.json"),
        ]
        for index, mutate in enumerate(mutations):
            report = deepcopy(clean)
            mutate(report)
            with self.subTest(tamper=index):
                self.assertEqual(q0_report.summarize_corpus_run(0, report)["status"], "fail")

    def test_mutation_v2_summary_reports_measured_target_counts(self) -> None:
        report = valid_mutation_report()
        summary = q0_report.summarize_mutation_run(0, report)
        groups = q0_mutation.mutant_groups()
        counts = q0_mutation.baseline_counts(q0_mutation.load_baseline())
        expected_baseline = sum(counts.values())
        self.assertEqual(summary["id"], q0_report.MUTATION_GATE_ID)
        self.assertEqual(summary["status"], "pass")
        self.assertEqual(summary["report_status"], "all_selected_mutants_killed")
        self.assertEqual(summary["baseline_tests_passed"], expected_baseline)
        self.assertEqual(summary["selected_mutants"], len(q0_mutation.MUTANTS))
        self.assertEqual((summary["killed"], summary["survived"], summary["invalid_compile"], summary["runner_errors"]), (len(q0_mutation.MUTANTS), 0, 0, 0))
        self.assertIs(summary["all_selected_killed"], True)
        self.assertEqual(list(summary["by_crate"]), [crate for crate, _, _ in groups])
        for crate, _, items in groups:
            row = summary["by_crate"][crate]
            self.assertEqual(row["baseline_tests"], counts[crate])
            self.assertEqual(row["selected_mutants"], len(items))
            self.assertEqual(row["killed"], len(items))
            self.assertEqual((row["survived"], row["invalid_compile"]), (0, 0))
        self.assertEqual([item["path"] for item in summary["baselines"]], [path.as_posix() for _, path, _ in groups])
        self.assertIn("not a whole-program mutation score", summary["scope"])
        self.assertIn("never counted as killed", summary["note"])
        self.assertNotIn("reason", summary)

    def test_mutation_survived_and_invalid_compile_are_never_kills(self) -> None:
        total = len(q0_mutation.MUTANTS)
        for outcome in ("survived", "invalid_compile"):
            with self.subTest(outcome=outcome):
                outcomes = ["killed"] * (total - 1) + [outcome]
                report = valid_mutation_report(outcomes)
                q0_mutation.validate_report(report)
                summary = q0_report.summarize_mutation_run(0, report)
                self.assertEqual(summary["status"], "fail")
                self.assertEqual(summary["report_status"], "selected_mutants_not_all_killed")
                self.assertEqual(summary["killed"], total - 1)
                self.assertEqual(summary["survived"], 1 if outcome == "survived" else 0)
                self.assertEqual(summary["invalid_compile"], 1 if outcome == "invalid_compile" else 0)
                self.assertIs(summary["all_selected_killed"], False)
                self.assertIn("not kills", summary["reason"])
                self.assertLess(summary["detection_percent"], 100.0)
                last_crate = q0_mutation.MUTANTS[-1].crate
                self.assertEqual(summary["by_crate"][last_crate][outcome], 1)
                # Promoting either non-kill outcome while leaving a stale summary
                # must fail the manifest/outcome validator as well.
                forged = deepcopy(report)
                forged["mutants"][-1]["outcome"] = "killed"
                self.assertEqual(q0_report.summarize_mutation_run(0, forged)["status"], "fail")

    def test_mutation_v2_report_rejects_tampering_and_legacy_schema(self) -> None:
        clean = valid_mutation_report()
        mutations = [
            lambda report: report.update(schema="yone.q0.mutation-campaign.v1"),
            lambda report: report.update(generated_by="other"),
            lambda report: report.update(status="partial"),
            lambda report: report.update(baseline={**report["baseline"], "tests_passed": report["baseline"]["tests_passed"] + 1}),
            lambda report: report.update(baseline={**report["baseline"], "tests_failed": 1}),
            lambda report: report["baseline"]["suites"][0].update(tests_passed=report["baseline"]["suites"][0]["tests_passed"] + 1),
            lambda report: report["baseline"]["suites"].pop(),
            lambda report: report["targets"][0].update(selected_mutants=report["targets"][0]["selected_mutants"] + 1),
            lambda report: report["targets"][0].update(path="crates/yone-core/src/lib.rs\n"),
            lambda report: report["targets"].pop(),
            lambda report: report["environment"].update(target_origin="inherited_uncontrolled_target"),
            lambda report: report["environment"].update(commands=["cargo test"]),
            lambda report: report["environment"].update(note="elapsed seconds recorded"),
            lambda report: report["environment"].pop("isolation"),
            lambda report: report["mutants"][0].update(outcome="survived"),
            lambda report: report["mutants"][0].update(outcome="compile_error"),
            lambda report: report["mutants"][0].update(outcome="error"),
            lambda report: report["mutants"][1].update(id=report["mutants"][0]["id"]),
            lambda report: report["mutants"][0].update(description=""),
            lambda report: report["mutants"][0].update(raw_stdout="anything"),
            lambda report: report["mutants"].pop(),
            lambda report: report["summary"].update(killed=report["summary"]["killed"] - 1),
            lambda report: report["summary"].update(selected=True),
            lambda report: report["summary"].update(detection_percent="100"),
            lambda report: report["summary"].update(all_selected_killed=1),
            lambda report: report["summary"].update(error=1),
            lambda report: report["unverified"].pop(),
            lambda report: report["limitations"].pop(),
            lambda report: report.update(raw_stdout="anything"),
            lambda report: report.update(extra=True),
        ]
        for index, mutate in enumerate(mutations):
            report = deepcopy(clean)
            mutate(report)
            with self.subTest(tamper=index):
                self.assertEqual(q0_report.summarize_mutation_run(0, report)["status"], "fail")
        self.assertEqual(q0_report.summarize_mutation_run(1, clean)["status"], "fail")
        self.assertEqual(q0_report.summarize_mutation_run(0, [])["status"], "fail")
        historical = {"schema": "yone.q0.mutation-campaign.v1", "baseline": {"tests_passed": 57, "tests_failed": 0}}
        old = q0_report.summarize_mutation_run(0, historical)
        self.assertEqual(old["status"], "fail")
        self.assertIn("historical fixed-core reports", old["reason"])

    def test_mutation_v2_public_boundary_rejects_paths_even_if_runner_accepts(self) -> None:
        report = valid_mutation_report()
        report["environment"]["note"] += " /Users/someone/workspace"
        with mock.patch.object(q0_mutation, "validate_report", return_value=None):
            gate = q0_report.summarize_mutation_run(0, report)
        self.assertEqual(gate["status"], "fail")
        self.assertIn("absolute local path", gate["reason"])
        clean = valid_mutation_report()
        self.assertEqual(q0_report.summarize_mutation_run(0, clean)["status"], "pass")
        for key in ("raw_stdout", "command", "argv", "failure_detail"):
            forged = valid_mutation_report()
            forged["environment"][key] = "safe-looking text"
            with mock.patch.object(q0_mutation, "validate_report", return_value=None), self.subTest(key=key):
                gate = q0_report.summarize_mutation_run(0, forged)
            self.assertEqual(gate["status"], "fail")
            self.assertIn("forbidden raw command/diagnostic field", gate["reason"])

    def test_nested_mutation_campaign_always_owns_its_cargo_target(self) -> None:
        checked_in = json.loads((SCRIPTS.parent / "reports" / "mutation-smoke.json").read_text(encoding="utf-8"))
        captured = {}
        def fake_run(argv, env):
            captured["argv"] = list(argv)
            captured["env"] = dict(env)
            Path(argv[argv.index("--output") + 1]).write_text(json.dumps(checked_in), encoding="utf-8")
            return 0, ""
        outer = {"CARGO_TARGET_DIR": "/tmp/outer-test-target", "LLVM_PROFILE_FILE": "/tmp/outer/%p.profraw"}
        # The nested-campaign behaviour is only observed when the campaign
        # reuse switch is off, whatever the surrounding environment says.
        environment = dict(os.environ)
        environment.pop("YONE_MUTATION_REPORT_PATH", None)
        with mock.patch.dict(os.environ, environment, clear=True):
            with mock.patch.object(q0_report, "run_combined", side_effect=fake_run):
                gate = q0_report.mutation_smoke_gate(outer)
        self.assertEqual(gate["status"], "pass", gate)
        self.assertNotIn("CARGO_TARGET_DIR", captured["env"])
        self.assertEqual(captured["env"]["LLVM_PROFILE_FILE"], outer["LLVM_PROFILE_FILE"])
        self.assertEqual(outer["CARGO_TARGET_DIR"], "/tmp/outer-test-target")

    def test_checked_in_deterministic_reports_pass_public_validators(self) -> None:
        reports = SCRIPTS.parent / "reports"
        validators = {
            "fuzz-smoke.json": lambda report: q0_report.summarize_fuzz_run(0, report),
            "semantic-fuzz.json": lambda report: q0_report.summarize_semantic_run(0, report),
            "interop-smoke.json": lambda report: q0_report.summarize_interop_run(0, report),
            "corpus-fuzz.json": lambda report: q0_report.summarize_corpus_run(0, report),
            "mutation-smoke.json": lambda report: q0_report.summarize_mutation_run(0, report),
        }
        for name, validate in validators.items():
            with self.subTest(report=name):
                checked_in = q0_report.json.loads((reports / name).read_text(encoding="utf-8"))
                report = checked_in
                if name == "mutation-smoke.json" and checked_in.get("schema") != q0_mutation.SCHEMA:
                    # Old fixed-core records remain readable but never green.
                    self.assertEqual(validate(checked_in)["status"], "fail")
                    continue
                self.assertEqual(validate(report)["status"], "pass")
                equal, differences = q0_report.compare_reports(report, deepcopy(report))
                self.assertTrue(equal)
                self.assertEqual(differences, [])
        coverage = q0_report.coverage_audit_gate()
        self.assertEqual(coverage["evidence_origin"], "checked_in_local_measurement")
        self.assertIs(coverage["fresh_measurement"], False)
        self.assertTrue(coverage["sha256_matches_recorded"])
        # Expectations are derived from the checked-in record and the current
        # workspace, never hardcoded: file counts and percentages move with the
        # tree, and a stale record must never be able to fake a pass.
        artifact = q0_report.json.loads((reports / "q0-coverage.json").read_text(encoding="utf-8"))
        recorded_paths = {
            entry["path"]
            for scope, body in artifact["scopes"].items()
            if scope != "production" and isinstance(body, dict)
            for entry in body.get("files", [])
        }
        current_paths = {
            path
            for files in q0_report.q0_coverage.source_inventory(SCRIPTS.parent).values()
            for path in files
        }
        self.assertEqual(coverage["recomputed"]["file_count"], len(recorded_paths))
        production_scopes = {
            scope
            for scope, (_prefix, kind) in q0_report.q0_coverage.SOURCE_SCOPES.items()
            if kind == "production"
        }
        self.assertEqual(
            coverage["recomputed"]["production_file_count"],
            sum(
                len(body.get("files", []))
                for scope, body in artifact["scopes"].items()
                if scope in production_scopes and isinstance(body, dict)
            ),
        )
        if recorded_paths == current_paths:
            # The checked-in artifact still describes this workspace: digest,
            # toolchain provenance, recomputed metrics and source inventory all
            # match, so the audit gate passes without rerunning coverage.
            self.assertEqual(coverage["status"], "pass", coverage.get("issues"))
            self.assertNotIn("issues", coverage)
            self.assertNotIn("caveats", coverage)
            self.assertNotIn("source_inventory_drift", coverage)
            self.assertIn("does not rerun coverage", coverage["reason"])
            self.assertIn("not a production-only claim", coverage["reason"])
            self.assertEqual(q0_report.overall_status([coverage], []), "verified")
        else:
            # Temporal drift: the audit must refuse to call a stale record a
            # pass, and it must name exactly the paths that moved.
            self.assertNotEqual(coverage["status"], "pass")
            self.assertIn("source_inventory_drift", coverage)
            moved = {
                path
                for entry in coverage["source_inventory_drift"].values()
                for key in ("not_in_export", "not_on_disk")
                for path in entry[key]
            }
            self.assertEqual(moved, recorded_paths ^ current_paths)
            self.assertNotEqual(q0_report.overall_status([coverage], []), "verified")
        self.assertEqual(q0_report.overall_status([coverage], q0_report.UNVERIFIED), "incomplete")


class ReportComparisonTests(unittest.TestCase):
    def test_only_justified_volatile_fields_are_ignored(self) -> None:
        fresh = {
            "status": "pass", "counts": {"passed": 3, "elapsed_seconds": 1.25},
            "timestamp": "2026-01-01T00:00:00Z", "temporary_directory": "/tmp/fresh",
            "environment": {"command": "cargo test --offline", "temp_path": "/tmp/fresh-home"},
            "disclaimer": "NOT proof of absence", "unverified": ["line/branch threshold"],
            "limitations": ["selected smoke only"], "scope": "one bounded run", "not_proven": ["coverage"],
        }
        checked_in = deepcopy(fresh)
        checked_in.update(timestamp="2025-01-01T00:00:00Z", temporary_directory="/elsewhere/run", generated_at="earlier", duration_seconds=9.0)
        checked_in["counts"]["elapsed_seconds"] = 8.5
        checked_in["environment"]["temp_path"] = "/elsewhere/home"
        equal, differences = q0_report.compare_reports(fresh, checked_in)
        self.assertTrue(equal)
        self.assertEqual(differences, [])
        normalized = q0_report.normalize_report_for_comparison(fresh)
        self.assertNotIn("timestamp", normalized)
        self.assertNotIn("temporary_directory", normalized)
        self.assertNotIn("temp_path", normalized["environment"])
        self.assertIn("disclaimer", normalized)
        self.assertEqual(normalized["environment"]["command"], "cargo test --offline")
        self.assertIn("timestamp", fresh)

    def test_semantic_and_non_declaration_differences_are_retained(self) -> None:
        base = {
            "status": "pass", "counts": {"passed": 3}, "environment": {"command": "cargo test"},
            "disclaimer": "NOT proof of absence", "unverified": ["a"], "limitations": ["b"],
            "scope": "bounded", "not_proven": ["c"],
        }
        mutations = [
            lambda report: report.update(status="fail"),
            lambda report: report["counts"].update(passed=4),
            lambda report: report["environment"].update(command="cargo test --quiet"),
            lambda report: report.update(disclaimer="clean"),
            lambda report: report.update(unverified=[]),
            lambda report: report.update(limitations=["no caveat"]),
            lambda report: report.update(scope="full proof"),
            lambda report: report.update(not_proven=[]),
            lambda report: report.update(extra=True),
        ]
        for index, mutate in enumerate(mutations):
            expected = deepcopy(base)
            mutate(expected)
            with self.subTest(case=index):
                equal, differences = q0_report.compare_reports(base, expected)
                self.assertFalse(equal)
                self.assertTrue(differences)
        equal, differences = q0_report.compare_reports({"count": True}, {"count": 1})
        self.assertFalse(equal)
        self.assertEqual(differences, ["$.count"])


class CoverageAuditTests(unittest.TestCase):
    @staticmethod
    def _counters(scale: int) -> dict:
        return {
            "lines": {"count": 100 * scale, "covered": 90 * scale},
            "functions": {"count": 10 * scale, "covered": 9 * scale},
            "regions": {"count": 20 * scale, "covered": 18 * scale},
            "branches": {"count": 0, "covered": 0},
        }

    def _make(self) -> tuple[Path, Path, dict, str]:
        temporary = tempfile.TemporaryDirectory(prefix="q0-report-audit-test-")
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        spec = {
            "core": [("crates/yone-core/src/lib.rs", 1)],
            "runtime": [("crates/yone-runtime/src/budget.rs", 2), ("crates/yone-runtime/src/lib.rs", 1)],
            "ffi": [("crates/yone-ffi/src/lib.rs", 1)],
            "cli": [("crates/yone-cli/src/main.rs", 1)],
            "dns": [("crates/yone-dns/src/lib.rs", 1)],
            "import": [("crates/yone-import/src/lib.rs", 1)],
            "transport": [("crates/yone-transport/src/lib.rs", 1)],
            "testkit_dev": [("crates/yone-testkit/src/lib.rs", 1)],
        }
        scopes = {}
        production_entries = []
        for scope, rows in spec.items():
            entries = []
            for relative, scale in rows:
                destination = root / relative
                destination.parent.mkdir(parents=True, exist_ok=True)
                destination.write_text("// fixture source only\n", encoding="utf-8")
                content = destination.read_bytes()
                entries.append({
                    "path": relative,
                    "sha256": hashlib.sha256(content).hexdigest(),
                    "bytes": len(content),
                    "summary": self._counters(scale),
                })
            prefix, kind = q0_coverage.SOURCE_SCOPES[scope]
            scopes[scope] = {
                "kind": kind, "source_prefix": prefix, "file_count": len(entries),
                "summary": q0_coverage.aggregate_files(entries), "files": entries,
            }
            if kind == "production":
                production_entries.extend(entries)
        scopes["production"] = {
            "kind": "production_total",
            "included_scopes": [name for name, (_prefix, kind) in q0_coverage.SOURCE_SCOPES.items() if kind == "production"],
            "file_count": len(production_entries), "summary": q0_coverage.aggregate_files(production_entries),
        }
        report = {
            "schema": q0_coverage.SCHEMA, "generated_by": "scripts/q0_coverage.py", "status": q0_coverage.STATUS,
            "environment": {
                "os": "fixture-os", "machine": "fixture-arch", "cargo": "cargo fixture", "rustc": "rustc fixture",
                "rustc_verbose": "rustc fixture\nLLVM version: 22.1.2\n", "llvm_cov": "LLVM version 22.1.2",
                "llvm_profdata": "LLVM version 22.1.2", "command": q0_coverage.COMMAND, "note": "fixture provenance only",
            },
            "scopes": scopes, "unverified": list(q0_coverage.UNVERIFIED), "limitations": list(q0_coverage.LIMITATIONS),
        }
        path = root / q0_report.COVERAGE_REPORT_PATH
        path.parent.mkdir(parents=True, exist_ok=True)
        digest = self._write(path, report)
        return root, path, report, digest

    @staticmethod
    def _write(path: Path, report: dict) -> str:
        raw = (json.dumps(report, indent=2) + "\n").encode("utf-8")
        path.write_bytes(raw)
        return hashlib.sha256(raw).hexdigest()

    def test_valid_baseline_recomputes_metrics_from_files_and_matches_digest(self) -> None:
        root, _path, _report, digest = self._make()
        gate = q0_report.coverage_audit_gate(root, digest)
        self.assertEqual(gate["status"], "pass", gate.get("issues"))
        self.assertEqual(gate["evidence_origin"], "checked_in_local_measurement")
        self.assertEqual(gate["path"], "reports/q0-coverage.json")
        self.assertEqual(gate["sha256"], digest)
        self.assertEqual(gate["recorded_sha256"], digest)
        self.assertTrue(gate["sha256_matches_recorded"])
        self.assertEqual(gate["recomputed"]["file_count"], 9)
        self.assertEqual(gate["recomputed"]["production_file_count"], 8)
        self.assertEqual(gate["recomputed"]["scopes"]["core"]["lines"], {"count": 100, "covered": 90, "available": True, "percent": 90.0})
        self.assertEqual(gate["recomputed"]["scopes"]["production"]["lines"]["count"], 900)
        self.assertFalse(gate["recomputed"]["scopes"]["production"]["branches"]["available"])

    def test_digest_and_missing_or_malformed_files_fail_closed(self) -> None:
        root, path, _report, digest = self._make()
        drift = q0_report.coverage_audit_gate(root, "0" * 64)
        self.assertEqual(drift["status"], "fail")
        self.assertFalse(drift["sha256_matches_recorded"])
        self.assertTrue(any("SHA-256" in issue for issue in drift["issues"]))
        path.write_bytes(b"{not valid json")
        invalid = q0_report.coverage_audit_gate(root, hashlib.sha256(path.read_bytes()).hexdigest())
        self.assertEqual(invalid["status"], "fail")
        self.assertTrue(any("JSON" in issue for issue in invalid["issues"]))
        path.unlink()
        missing = q0_report.coverage_audit_gate(root, digest)
        self.assertEqual(missing["status"], "fail")
        self.assertIsNone(missing["sha256"])
        self.assertTrue(any("cannot read" in issue for issue in missing["issues"]))

    def test_toolchain_limitations_provenance_and_metrics_tampering_fail(self) -> None:
        cases = [
            (lambda report: report["environment"].update(llvm_cov="LLVM version 21.0.0"), "unverified", "LLVM toolchain mismatch"),
            (lambda report: report["environment"].update(llvm_profdata="unknown"), "unverified", "cannot determine LLVM major version"),
            (lambda report: report["environment"].update(command="cargo test"), "fail", "command differs"),
            (lambda report: report.update(limitations=report["limitations"] + ["tests excluded"]), "unverified", "limitations differ"),
            (lambda report: report.update(unverified=[]), "fail", "unverified non-claims differ"),
            (lambda report: report.update(generated_by="other"), "fail", "generated_by"),
            (lambda report: report.update(status="complete"), "fail", "status differs"),
            (lambda report: report.update(schema="other"), "fail", "schema differs"),
            (lambda report: report["scopes"]["core"]["summary"]["lines"].update(covered=91), "fail", "does not equal counters recomputed"),
            (lambda report: report["scopes"]["production"]["summary"]["lines"].update(covered=1), "fail", "production scope summary"),
            (lambda report: report["scopes"]["runtime"]["files"][0]["summary"]["lines"].update(covered=True), "fail", "invalid per-file counters"),
            (lambda report: report["scopes"]["core"].update(file_count=2), "fail", "file_count"),
            (lambda report: report["scopes"]["production"].update(included_scopes=["core"]), "fail", "included_scopes"),
            (lambda report: report["scopes"]["core"].update(source_prefix="crates/elsewhere/src"), "fail", "wrong source prefix"),
            (lambda report: report["environment"].pop("rustc_verbose"), "fail", "environment.rustc_verbose"),
            (lambda report: report["scopes"]["runtime"]["files"][1].update(path=report["scopes"]["runtime"]["files"][0]["path"]), "fail", "not unique and sorted"),
        ]
        for index, (mutate, expected_status, needle) in enumerate(cases):
            root, path, report, _digest = self._make()
            mutate(report)
            digest = self._write(path, report)
            with self.subTest(case=index):
                gate = q0_report.coverage_audit_gate(root, digest)
                self.assertEqual(gate["status"], expected_status, gate.get("reason"))
                self.assertTrue(gate["sha256_matches_recorded"])
                self.assertIs(gate["fresh_measurement"], False)
                if expected_status == "fail":
                    self.assertTrue(any(needle in issue for issue in gate["issues"]), gate["issues"])
                    self.assertNotIn("caveats", gate)
                else:
                    self.assertNotIn("issues", gate)
                    self.assertTrue(any(needle in caveat for caveat in gate["caveats"]), gate["caveats"])
                    self.assertIn("not a valid current baseline", gate["reason"])

    def test_inventory_drift_is_an_explicit_historical_unverified_caveat(self) -> None:
        root, _path, _report, digest = self._make()
        added = "crates/yone-core/src/extra_unmeasured.rs"
        (root / added).write_text("// drift\n", encoding="utf-8")
        gate = q0_report.coverage_audit_gate(root, digest)
        self.assertEqual(gate["status"], "unverified")
        self.assertEqual(gate["evidence_origin"], "checked_in_local_measurement")
        self.assertIs(gate["fresh_measurement"], False)
        self.assertTrue(gate["sha256_matches_recorded"])
        self.assertNotIn("issues", gate)
        self.assertEqual(gate["recomputed"]["file_count"], 9)
        self.assertEqual(gate["source_inventory_drift"], {
            "core": {
                "not_in_export": [added], "not_on_disk": [],
                "recorded_file_count": 1, "current_disk_file_count": 2,
            },
        })
        caveat = gate["caveats"][-1]
        self.assertIn("source inventory drift after recorded measurement", caveat)
        self.assertIn(added, caveat)
        self.assertIn("recorded inventory has 9 files, current disk has 10", caveat)
        self.assertIn("does not remeasure changed existing files", caveat)
        self.assertIn("not a valid current baseline", gate["reason"])
        self.assertEqual(q0_report.overall_status([gate], []), "incomplete")
        # A deleted recorded file is the other direction of the same temporal drift.
        (root / added).unlink()
        removed = "crates/yone-runtime/src/budget.rs"
        (root / removed).unlink()
        gone = q0_report.coverage_audit_gate(root, digest)
        self.assertEqual(gone["status"], "unverified")
        self.assertEqual(gone["source_inventory_drift"]["runtime"]["not_in_export"], [])
        self.assertEqual(gone["source_inventory_drift"]["runtime"]["not_on_disk"], [removed])
        self.assertIn("recorded inventory has 9 files, current disk has 8", gone["caveats"][-1])
        # Drift explains why the historical metrics are stale; it never excuses
        # a digest or internal-accounting integrity failure.
        bad_digest = q0_report.coverage_audit_gate(root, "0" * 64)
        self.assertEqual(bad_digest["status"], "fail")
        self.assertTrue(any("SHA-256" in issue for issue in bad_digest["issues"]))
        (root / "crates/yone-ffi/src/lib.rs").unlink()
        unavailable = q0_report.coverage_audit_gate(root, digest)
        self.assertEqual(unavailable["status"], "unverified")
        self.assertNotIn("issues", unavailable)
        self.assertEqual(unavailable["source_inventory_comparison"]["status"], "unavailable")
        self.assertIn("empty workspace source tree for scope ffi", unavailable["source_inventory_comparison"]["reason"])
        self.assertIn("source inventory comparison unavailable after recorded measurement", unavailable["caveats"][-1])


class SelfTestGateTests(unittest.TestCase):
    def test_selftest_parser_accepts_only_nonempty_clean_ok(self) -> None:
        good = "----------------------------------------------------------------------\nRan 12 tests in 0.013s\n\nOK\n"
        gate = q0_report.summarize_selftest_output(0, good, "fixture-self-tests")
        self.assertEqual((gate["status"], gate["tests_run"]), ("pass", 12))
        failures = [
            (1, good, "nonzero"),
            (0, "Ran 0 tests in 0.000s\n\nOK\n", "zero"),
            (0, "Ran 12 tests in 0.013s\n\nOK (skipped=1)\n", "skipped"),
            (0, "Ran 12 tests in 0.013s\n\nFAILED (failures=1)\n", "failures"),
            (0, "Ran 12 tests in 0.013s\n", "parse failure"),
            (0, "garbage output\nOK\n", "parse failure"),
            (0, "Ran 2 tests in 0.1s\nOK\nRan 3 tests in 0.1s\nOK\n", "multiple"),
        ]
        for returncode, output, label in failures:
            with self.subTest(label=label):
                self.assertEqual(q0_report.summarize_selftest_output(returncode, output, "fixture-self-tests")["status"], "fail")

    def test_every_runner_selftest_gate_uses_strict_parser(self) -> None:
        wrappers = [
            "selftests_gate", "fuzz_selftests_gate", "coverage_selftests_gate", "mutation_selftests_gate",
            "semantic_selftests_gate", "interop_selftests_gate", "corpus_selftests_gate",
        ]
        good = (0, "Ran 9 tests in 0.020s\n\nOK\n")
        for name in wrappers:
            with self.subTest(gate=name):
                with mock.patch.object(q0_report, "run_combined", return_value=good):
                    gate = getattr(q0_report, name)({})
                self.assertEqual((gate["status"], gate["tests_run"]), ("pass", 9))
        for name in wrappers:
            with self.subTest(skipped_gate=name):
                with mock.patch.object(q0_report, "run_combined", return_value=(0, "Ran 9 tests in 0.020s\n\nOK (skipped=2)\n")):
                    gate = getattr(q0_report, name)({})
                self.assertEqual(gate["status"], "fail")
                self.assertIn("skipped", gate["reason"])


class WorkspaceGateAndCliTests(unittest.TestCase):
    def test_metadata_failure_has_no_keyerror_and_is_not_green(self) -> None:
        with mock.patch.object(q0_report, "workspace_packages", return_value=([], "metadata unavailable")), mock.patch.object(q0_report, "run_combined") as runner:
            gate = q0_report.tests_gate(Path("Cargo.toml"), {})
        runner.assert_not_called()
        self.assertEqual(gate["status"], "fail")
        self.assertEqual(gate["packages"], [])
        self.assertNotIn("totals", gate)
        summary = q0_report.console_summary({"status": "failed", "gates": [gate], "unverified": []})
        self.assertEqual(summary, "Q0 report status=failed rust_tests_passed=unavailable rust_tests_failed=unavailable unverified=0")

    def test_ignored_or_zero_workspace_tests_do_not_pass(self) -> None:
        skipped = (
            "     Running unittests src/lib.rs (target/debug/deps/example)\n\n"
            "running 2 tests\ntest result: ok. 1 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out; finished in 0.00s\n"
        )
        with mock.patch.object(q0_report, "workspace_packages", return_value=(["yone-core"], None)), mock.patch.object(q0_report, "run_combined", return_value=(0, skipped)):
            gate = q0_report.tests_gate(Path("Cargo.toml"), {})
        self.assertEqual(gate["status"], "fail")
        self.assertEqual(gate["packages"][0]["status"], "fail")
        self.assertEqual(gate["totals"]["ignored"], 1)
        zero = (
            "     Running unittests src/lib.rs (target/debug/deps/example)\n\n"
            "running 0 tests\ntest result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s\n"
        )
        with mock.patch.object(q0_report, "workspace_packages", return_value=(["yone-core"], None)), mock.patch.object(q0_report, "run_combined", return_value=(0, zero)):
            gate = q0_report.tests_gate(Path("Cargo.toml"), {})
        self.assertEqual(gate["status"], "fail")
        self.assertEqual(gate["totals"]["passed"], 0)

    def test_main_metadata_failure_writes_report_without_second_keyerror(self) -> None:
        report = {
            "status": "failed", "gates": [{"id": "workspace-rust-tests", "status": "fail", "error": "metadata unavailable", "packages": []}],
            "unverified": [],
        }
        temporary = tempfile.TemporaryDirectory(prefix="q0-report-cli-test-")
        self.addCleanup(temporary.cleanup)
        output = Path(temporary.name) / "nested" / "report.json"
        captured = io.StringIO()
        with mock.patch.object(q0_report, "build_report", return_value=report), \
                mock.patch.object(sys, "argv", ["q0_report.py", "--output", str(output)]), \
                contextlib.redirect_stdout(captured):
            returncode = q0_report.main()
        self.assertEqual(returncode, 1)
        self.assertEqual(captured.getvalue().strip(), "Q0 report status=failed rust_tests_passed=unavailable rust_tests_failed=unavailable unverified=0")
        self.assertEqual(json.loads(output.read_text(encoding="utf-8")), report)


if __name__ == "__main__":
    unittest.main()


class CoverageContentBindingTests(unittest.TestCase):
    """The coverage artifact is bound to the content it measured, not only to names.

    A file whose bytes changed under the same name, a file that appeared and a
    file that disappeared must all make the audit refuse to call the record
    current evidence. The historical completeness of the record and its
    applicability to the present tree are reported separately.
    """

    def _copy_workspace(self, directory: str) -> Path:
        root = Path(directory)
        shutil.copytree(SCRIPTS.parent / "crates", root / "crates")
        (root / "reports").mkdir()
        shutil.copy(
            SCRIPTS.parent / "reports" / "q0-coverage.json",
            root / "reports" / "q0-coverage.json",
        )
        return root

    def test_unmodified_copy_is_current_evidence(self) -> None:
        with tempfile.TemporaryDirectory(prefix="yone-coverage-current-") as directory:
            root = self._copy_workspace(directory)
            gate = q0_report.coverage_audit_gate(root=root)
            self.assertEqual(gate["historical_completeness"], "complete", gate.get("issues"))
            self.assertEqual(gate["current_applicability"], "current", gate.get("caveats"))
            self.assertEqual(gate["status"], "pass", gate.get("issues"))

    def test_changed_file_content_makes_the_record_stale(self) -> None:
        with tempfile.TemporaryDirectory(prefix="yone-coverage-changed-") as directory:
            root = self._copy_workspace(directory)
            target = root / "crates" / "yone-runtime" / "src" / "budget.rs"
            target.write_text(
                target.read_text(encoding="utf-8") + "\nfn review_probe() -> u8 { 0 }\n",
                encoding="utf-8",
            )
            gate = q0_report.coverage_audit_gate(root=root)
            self.assertNotEqual(gate["status"], "pass")
            self.assertEqual(gate["historical_completeness"], "complete")
            self.assertEqual(gate["current_applicability"], "stale")
            self.assertIn("source_content_drift", gate)
            self.assertIn(
                "crates/yone-runtime/src/budget.rs",
                gate["source_content_drift"]["runtime"],
            )

    def test_added_and_removed_files_are_reported(self) -> None:
        with tempfile.TemporaryDirectory(prefix="yone-coverage-added-") as directory:
            root = self._copy_workspace(directory)
            added = root / "crates" / "yone-runtime" / "src" / "review_added.rs"
            added.write_text("pub fn added() {}\n", encoding="utf-8")
            gate = q0_report.coverage_audit_gate(root=root)
            self.assertNotEqual(gate["status"], "pass")
            self.assertEqual(gate["current_applicability"], "stale")
            self.assertIn("source_inventory_drift", gate)
            self.assertIn(
                "crates/yone-runtime/src/review_added.rs",
                gate["source_inventory_drift"]["runtime"]["not_in_export"],
            )
        with tempfile.TemporaryDirectory(prefix="yone-coverage-removed-") as directory:
            root = self._copy_workspace(directory)
            (root / "crates" / "yone-runtime" / "src" / "budget.rs").unlink()
            gate = q0_report.coverage_audit_gate(root=root)
            self.assertNotEqual(gate["status"], "pass")
            self.assertEqual(gate["current_applicability"], "stale")
            self.assertIn("source_inventory_drift", gate)
            self.assertIn(
                "crates/yone-runtime/src/budget.rs",
                gate["source_inventory_drift"]["runtime"]["not_on_disk"],
            )

    def test_tampered_record_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory(prefix="yone-coverage-tampered-") as directory:
            root = self._copy_workspace(directory)
            path = root / "reports" / "q0-coverage.json"
            record = json.loads(path.read_text(encoding="utf-8"))
            record["scopes"]["core"]["summary"]["lines"]["percent"] = 99.99
            path.write_text(json.dumps(record, indent=2), encoding="utf-8")
            gate = q0_report.coverage_audit_gate(root=root)
            self.assertNotEqual(gate["status"], "pass")
            self.assertFalse(gate["sha256_matches_recorded"])
