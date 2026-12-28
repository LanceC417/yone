#!/usr/bin/env python3
"""Measure the unmutated baseline the mutation campaign must reproduce.

The mutation campaign refuses to accept a mutant run whose executed test count
differs from the baseline, so that baseline has to be a real measurement of the
same command, the same toolchain and the same source that the campaign uses.
This script produces that measurement as a reviewable artifact: per crate it
records the command, the toolchain, the harness-by-harness test inventory, the
totals and a per-file content binding of the measured crate sources.

Usage:
  python3 scripts/q0_mutation_baseline.py --output reports/mutation-baseline.json
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(HERE))
import q0_mutation  # noqa: E402

SCHEMA = "yone.q0.mutation-baseline.v1"
GENERATED_BY = "scripts/q0_mutation_baseline.py"
SOURCE_ALGORITHM = "yone.mutation-source.v1"
HARNESS_RE = re.compile(r"^\s+(?:Running|Doc-tests)\s+(?P<name>\S+)")
RESULT_RE = re.compile(r"^test result: \w+\. (?P<passed>\d+) passed; (?P<failed>\d+) failed;")


def crate_source_manifest(crate: str, root: Path = ROOT) -> list[dict]:
    """Per-file identity and content digest of the crate sources the baseline measured."""
    base = root / "crates" / crate
    if not base.is_dir():
        raise q0_mutation.MutationError(f"missing crate source tree: {base}")
    files: list[dict] = []
    for path in sorted(base.rglob("*.rs")):
        if not path.is_file():
            continue
        data = path.read_bytes()
        files.append({
            "path": path.relative_to(root).as_posix(),
            "sha256": hashlib.sha256(data).hexdigest(),
            "bytes": len(data),
        })
    if not files:
        raise q0_mutation.MutationError(f"crate {crate} has no Rust source files")
    return files


def manifest_digest(files: list[dict]) -> str:
    """Digest of a recorded per-file source manifest, shared with the campaign."""
    return q0_mutation.source_manifest_digest(files)


def parse_harness_inventory(output: str) -> list[dict]:
    """Map every executed harness to the number of tests it reported."""
    inventory: list[dict] = []
    current: str | None = None
    for line in output.splitlines():
        harness = HARNESS_RE.match(line)
        if harness is not None:
            current = harness.group("name")
            continue
        result = RESULT_RE.match(line.strip())
        if result is not None:
            inventory.append({
                "harness": current or "unknown",
                "tests_passed": int(result.group("passed")),
                "tests_failed": int(result.group("failed")),
            })
            current = None
    if not inventory:
        raise q0_mutation.MutationError("baseline output contains no test result summary")
    return inventory


def tool_versions(cargo: str) -> dict[str, str]:
    """The rustc and cargo versions this baseline is measured with.

    The campaign compares the recorded toolchain with the toolchain it runs
    with, so both sides must read the same strings from the same probe.
    """
    return q0_mutation.toolchain_versions(cargo)


def measure_crate(cargo: str, workspace: Path, env: dict[str, str], crate: str) -> dict:
    code, output, timed_out = q0_mutation.run_tests(cargo, workspace, env, crate)
    if timed_out:
        raise q0_mutation.MutationError(f"baseline {crate} run timed out")
    if code != 0:
        raise q0_mutation.MutationError(f"baseline {crate} run failed with exit {code}:\n{output[-3000:]}")
    inventory = parse_harness_inventory(output)
    passed = sum(item["tests_passed"] for item in inventory)
    failed = sum(item["tests_failed"] for item in inventory)
    if failed:
        raise q0_mutation.MutationError(f"baseline {crate} reported {failed} failing tests")
    if passed <= 0:
        raise q0_mutation.MutationError(f"baseline {crate} executed no test")
    return {
        "command": f"cargo test --offline --locked -p {crate} --lib --tests --no-fail-fast",
        "tests_passed": passed,
        "tests_failed": failed,
        "harnesses": inventory,
    }


def build_report(root: Path | None = None) -> dict:
    root = ROOT if root is None else root
    cargo = os.environ.get("CARGO", "cargo")
    crates: dict[str, dict] = {}
    with tempfile.TemporaryDirectory(prefix="yone-q0-mutation-baseline-") as temporary:
        workspace = Path(temporary) / "workspace"
        workspace.mkdir()
        q0_mutation.stage_workspace(workspace, root)
        # The baseline measures this run's own target directory. A caller's
        # CARGO_TARGET_DIR is never inherited and never cleaned.
        env = q0_mutation.command_env(workspace, workspace / "target")
        differences = q0_mutation.staged_input_diff(workspace, root)
        if differences:
            raise q0_mutation.MutationError(
                "the baseline workspace is not pristine: "
                + json.dumps(differences[:5], ensure_ascii=False)
            )
        for crate in q0_mutation.MUTATED_CRATES:
            measured = measure_crate(cargo, workspace, env, crate)
            files = crate_source_manifest(crate, root)
            measured["source_binding"] = {
                "algorithm": SOURCE_ALGORITHM,
                "sha256": manifest_digest(files),
                "files": files,
            }
            crates[crate] = measured
    return {
        "schema": SCHEMA,
        "generated_by": GENERATED_BY,
        "status": "measured_unmutated_baseline",
        "environment": tool_versions(cargo),
        "isolation": (
            "owned temporary source workspace and independent Cargo target; the host checkout and the "
            "caller's Cargo target directory are never cleaned or reused"
        ),
        "crates": crates,
        "scope": (
            "Unmutated baseline for the selected mutation campaign: the same command, the same toolchain and "
            "the same source the campaign uses. The campaign refuses any mutant run that does not execute the "
            "recorded number of tests, so a mutant can never be accepted because fewer tests ran."
        ),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=ROOT / "reports" / "mutation-baseline.json")
    args = parser.parse_args(argv)
    try:
        report = build_report()
    except q0_mutation.MutationError as error:
        print(f"Q0 mutation baseline failed: {error}", file=sys.stderr)
        return 1
    destination = args.output if args.output.is_absolute() else ROOT / args.output
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    summary = ", ".join(
        f"{crate}={record['tests_passed']}" for crate, record in sorted(report["crates"].items())
    )
    print(f"Q0 mutation baseline recorded: {summary}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())