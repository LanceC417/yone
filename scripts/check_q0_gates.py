#!/usr/bin/env python3
"""Check a Q0 evidence report gate by gate, and prove a run artifact is fresh.

The top level status alone is not an acceptance signal: a report that is merely
"incomplete" may still have a failed, skipped, missing or duplicated gate.
This checker therefore works from a pinned list of the gates that must run,
never from the report under test.

Exit codes: 0 the checks pass, 1 at least one check failed, 2 usage error.
"""

from __future__ import annotations

import os
import argparse
import hashlib
import json
import sys
from pathlib import Path

# The gates that must run in every round. This list is pinned here and is
# never derived from the report being audited.
REQUIRED_GATES = (
    "rustfmt",
    "workspace-rust-tests",
    "documentation-structure",
    "report-generator-self-tests",
    "fuzz-runner-self-tests",
    "coverage-runner-self-tests",
    "mutation-runner-self-tests",
    "semantic-runner-self-tests",
    "interop-runner-self-tests",
    "corpus-runner-self-tests",
    "bounded-config-fuzz-smoke",
    "bounded-semantic-config-fuzz-smoke",
    "bounded-live-independent-peer-smoke",
    "bounded-persistent-corpus-smoke",
    "bounded-selected-workspace-mutation-smoke",
    "coverage-baseline-audit",
)

# The static non-claims that may keep Q0 from exiting. Each must appear once.
ESTABLISHED_UNVERIFIED = (
    "qf01-resource-budgets-and-sink",
    "qf02-retries-library-waits-real-clock",
    "qf05-probes-and-race-rollback",
    "qf06-persistent-fuzz-and-minimizer",
    "qf08-wrapper-logs-panic-crash-output",
    "qf09-remote-interop-and-persistent-fuzz",
    "coverage-line-branch",
    "mutation-fault-detection",
    "release-ci-and-clean-host",
    "real-device-external-host",
)


def check(report_path: Path) -> tuple[str, list[str]]:
    """Audit a Q0 evidence report against the pinned expectations."""
    try:
        report = json.loads(report_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        return "FAIL", [f"the report could not be read: {exc}"]
    if not isinstance(report, dict):
        return "FAIL", ["the report root is not an object"]
    problems: list[str] = []

    gates = report.get("gates")
    if not isinstance(gates, list):
        return "FAIL", ["the report carries no gate list"]
    seen: list[str] = []
    parsed_gates: list[dict] = []
    for gate in gates:
        if not isinstance(gate, dict):
            problems.append("a gate entry is not an object")
            continue
        identifier = gate.get("id")
        if not isinstance(identifier, str):
            problems.append("a gate entry has no identifier")
            continue
        seen.append(identifier)
        parsed_gates.append(gate)
        status = gate.get("status")
        if status != "pass":
            problems.append(f"gate {identifier} did not pass: {status!r}")
    counts: dict[str, int] = {}
    for identifier in seen:
        counts[identifier] = counts.get(identifier, 0) + 1
    duplicates = sorted(name for name, count in counts.items() if count > 1)
    if duplicates:
        problems.append("gates reported more than once: " + ", ".join(duplicates))
    missing = sorted(set(REQUIRED_GATES) - set(seen))
    if missing:
        problems.append("required gates missing from the report: " + ", ".join(missing))
    unknown = sorted(set(seen) - set(REQUIRED_GATES))
    if unknown:
        problems.append("unknown gates in the report: " + ", ".join(unknown))

    unverified = report.get("unverified")
    if not isinstance(unverified, list):
        problems.append("the report carries no unverified list")
        unverified_ids: list[str] = []
    else:
        unverified_ids = []
        for item in unverified:
            if not isinstance(item, dict) or not isinstance(item.get("id"), str):
                problems.append("an unverified entry is malformed")
                continue
            if item.get("status") != "unverified":
                problems.append(
                    f"static non-claim {item['id']} has status {item.get('status')!r}, expected 'unverified'"
                )
            unverified_ids.append(item["id"])
    unverified_counts: dict[str, int] = {}
    for identifier in unverified_ids:
        unverified_counts[identifier] = unverified_counts.get(identifier, 0) + 1
    repeated = sorted(name for name, count in unverified_counts.items() if count > 1)
    if repeated:
        problems.append("unverified items reported more than once: " + ", ".join(repeated))
    extra = sorted(set(unverified_ids) - set(ESTABLISHED_UNVERIFIED))
    if extra:
        problems.append("unverified items beyond the established set: " + ", ".join(extra))
    absent = sorted(set(ESTABLISHED_UNVERIFIED) - set(unverified_ids))
    if absent:
        problems.append("established unverified items missing from the report: " + ", ".join(absent))

    allowed_origins = {
        "current_run", "checked_in_local_measurement", "external_review",
        "rejected_artifact", "failed_this_invocation",
    }
    evidence_model = report.get("evidence_model")
    fresh: list[str] | None = None
    checked_local: list[str] | None = None
    if not isinstance(evidence_model, dict):
        problems.append("the report carries no evidence_model object")
    else:
        fresh_raw = evidence_model.get("fresh_this_invocation")
        if not isinstance(fresh_raw, list) or not all(isinstance(item, str) and item for item in fresh_raw):
            problems.append("evidence_model.fresh_this_invocation must be a list of gate ids")
        elif len(set(fresh_raw)) != len(fresh_raw):
            problems.append("evidence_model.fresh_this_invocation lists a gate more than once")
        else:
            fresh = fresh_raw
        checked_raw = evidence_model.get("checked_in_local_measurement_only")
        if not isinstance(checked_raw, list) or not all(isinstance(item, str) and item for item in checked_raw):
            problems.append("evidence_model.checked_in_local_measurement_only must be a list of gate ids")
        elif len(set(checked_raw)) != len(checked_raw):
            problems.append("evidence_model.checked_in_local_measurement_only lists a gate more than once")
        else:
            checked_local = checked_raw
        if fresh is not None:
            for identifier in sorted(set(fresh) - set(seen)):
                problems.append(f"fresh_this_invocation names an unknown gate: {identifier}")
        if checked_local is not None:
            for identifier in sorted(set(checked_local) - set(seen)):
                problems.append(f"checked_in_local_measurement_only names an unknown gate: {identifier}")

    expected_fresh: list[str] = []
    expected_checked: list[str] = []
    mutation_gate = "bounded-selected-workspace-mutation-smoke"
    coverage_gate = "coverage-baseline-audit"
    for gate in parsed_gates:
        identifier = gate.get("id")
        if not isinstance(identifier, str):
            continue
        status = gate.get("status")
        origin = gate.get("evidence_origin")
        if not isinstance(origin, str) or origin not in allowed_origins:
            problems.append(f"gate {identifier} carries no valid evidence_origin: {origin!r}")
            continue
        if identifier == coverage_gate:
            if origin != "checked_in_local_measurement":
                problems.append(
                    f"gate {identifier} must record checked_in_local_measurement evidence, not {origin!r}"
                )
        elif identifier == mutation_gate:
            source = gate.get("new_report_source")
            if status == "pass":
                if origin != "current_run":
                    problems.append(f"gate {identifier} is not marked as this invocation's evidence: {origin!r}")
                if source not in {"fresh_artifact", "campaign_run"}:
                    problems.append(f"gate {identifier} passed with no valid current-run source marker: {source!r}")
            elif status == "unverified":
                if origin != "external_review" or source != "external_review":
                    problems.append(
                        f"gate {identifier} is unverified without a matching external_review provenance marker"
                    )
            elif status == "fail":
                if origin not in {"rejected_artifact", "failed_this_invocation", "external_review"}:
                    problems.append(f"gate {identifier} failed but carries contradictory origin {origin!r}")
                if source not in {
                    "fresh_artifact", "campaign_run", "rejected_artifact", "external_review",
                }:
                    problems.append(f"gate {identifier} failed with no valid source marker: {source!r}")
                if source == "fresh_artifact" and origin not in {"rejected_artifact", "failed_this_invocation"}:
                    problems.append(f"gate {identifier} has contradictory provenance markers")
                if source == "rejected_artifact" and origin != "rejected_artifact":
                    problems.append(f"gate {identifier} has contradictory provenance markers")
                if source == "external_review" and origin != "external_review":
                    problems.append(f"gate {identifier} has contradictory provenance markers")
            elif origin == "current_run":
                problems.append(f"gate {identifier} has contradictory origin {origin!r} for status {status!r}")
        elif status == "pass":
            if origin != "current_run":
                problems.append(f"gate {identifier} passed without current_run evidence origin: {origin!r}")
        elif origin == "current_run":
            problems.append(f"gate {identifier} did not pass but claims fresh current_run evidence")
        if origin == "current_run":
            expected_fresh.append(identifier)
        elif origin == "checked_in_local_measurement":
            expected_checked.append(identifier)

    if fresh is not None:
        if set(fresh) != set(expected_fresh) or len(fresh) != len(expected_fresh):
            problems.append("evidence_model.fresh_this_invocation disagrees with the gates' evidence_origin markers")
        if mutation_gate not in fresh:
            problems.append(
                "the mutation gate is not evidence from this invocation; an external review "
                "cannot sign this round"
            )
    if checked_local is not None:
        if set(checked_local) != set(expected_checked) or len(checked_local) != len(expected_checked):
            problems.append(
                "evidence_model.checked_in_local_measurement_only disagrees with the gates' evidence_origin markers"
            )

    status = report.get("status")
    if status not in {"verified", "incomplete"}:
        problems.append(f"the Q0 report status is {status!r}")
    elif status == "verified" and (unverified_ids or any(gate.get("status") != "pass" for gate in parsed_gates)):
        problems.append("the report claims verified while static non-claims or non-passing gates remain")
    elif status == "incomplete" and not unverified_ids:
        problems.append("the report claims incomplete without a static non-claim")

    if problems:
        return "FAIL", problems
    return status, []


HANDOFF_SCHEMA = "yone.q0.mutation-handoff.v1"


def check_run_artifact(
    artifact: Path,
    run_start: Path,
    campaign_status: str,
    handoff: Path | None = None,
) -> tuple[str, list[str]]:
    """Prove that an artifact was produced by this run and not left over.

    The artifact must exist, be newer than the run marker and come from a
    campaign layer that actually succeeded in this run. A stale file from an
    earlier run must never be counted as this round's result.
    """
    problems: list[str] = []
    if campaign_status != "passed":
        problems.append(f"the mutation campaign did not succeed in this run: {campaign_status!r}")
    if not run_start.is_file():
        problems.append(f"the run marker is missing: {run_start}")
    if not artifact.is_file():
        problems.append(f"the run artifact is missing: {artifact}")
    if problems:
        return "FAIL", problems
    reference = Path(__file__).resolve().parent.parent / "reports" / "mutation-smoke.json"
    try:
        same_path = artifact.resolve() == reference.resolve()
    except OSError:
        same_path = False
    try:
        artifact_stat = artifact.stat()
        reference_stat = reference.stat()
        same_inode = (artifact_stat.st_dev, artifact_stat.st_ino) == (reference_stat.st_dev, reference_stat.st_ino)
    except OSError:
        same_inode = False
    if same_path or same_inode:
        problems.append("the run artifact must not be the checked-in mutation reference itself")
        return "FAIL", problems
    if handoff is None or not handoff.is_file():
        problems.append("no handoff credential proves this artifact belongs to this run")
        return "FAIL", problems
    try:
        credential = json.loads(handoff.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        problems.append(f"the handoff credential could not be read: {exc}")
        return "FAIL", problems
    if not isinstance(credential, dict) or credential.get("schema") != HANDOFF_SCHEMA:
        problems.append("the handoff credential has an unexpected schema")
    elif credential.get("campaign_status") != "passed":
        problems.append("the handoff credential does not report a passed campaign")
    else:
        credential_artifact = credential.get("artifact")
        if not isinstance(credential_artifact, str) or not credential_artifact or credential_artifact != artifact.name:
            problems.append("the handoff credential does not describe this artifact")
        elif credential.get("artifact_sha256") != hashlib.sha256(artifact.read_bytes()).hexdigest():
            problems.append("the handoff credential does not describe this artifact")
        else:
            run_id = os.environ.get("YONE_MUTATION_RUN_ID")
            if not isinstance(run_id, str) or not run_id.strip():
                problems.append("no current run identity is present; the artifact cannot be credited to this invocation")
            else:
                credential_run_id = credential.get("run_id")
                if not isinstance(credential_run_id, str) or not credential_run_id.strip():
                    problems.append("the handoff credential has no run identity")
                elif credential_run_id != run_id:
                    problems.append("the handoff credential belongs to a different run")
    if problems:
        return "FAIL", problems
    produced = artifact.stat().st_mtime
    started = run_start.stat().st_mtime
    if produced < started:
        problems.append("the artifact predates this run and is a leftover from an earlier run")
    if problems:
        return "FAIL", problems
    return "fresh", []


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report", nargs="?", type=Path, help="the Q0 evidence report to audit")
    parser.add_argument("--run-artifact", type=Path, help="an artifact that must come from this run")
    parser.add_argument("--run-start", type=Path, help="the marker written when this run started")
    parser.add_argument("--campaign-status", default="", help="the campaign layer status of this run")
    parser.add_argument("--handoff", type=Path, help="the per-run handoff credential for the artifact")
    args = parser.parse_args(argv)

    if args.run_artifact is not None:
        if args.run_start is None:
            print("FAIL|--run-start is required with --run-artifact")
            return 2
        status, problems = check_run_artifact(
            args.run_artifact, args.run_start, args.campaign_status, args.handoff
        )
        if problems:
            print("FAIL|" + "; ".join(problems))
            return 1
        print(f"OK|{status}")
        return 0

    if args.report is None:
        print("FAIL|a report path is required")
        return 2
    if not args.report.is_file():
        print(f"FAIL|the Q0 evidence report is missing: {args.report}")
        return 1
    status, problems = check(args.report)
    if problems:
        print("FAIL|" + "; ".join(problems))
        return 1
    print(f"OK|{status}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
