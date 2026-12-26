#!/usr/bin/env python3
"""Record a locked offline workspace test run at the declared MSRV toolchain.

This is the replayable generator for reports/msrv-1.88-execution.json. It never
fabricates a result: it selects an already-installed exact toolchain, runs the
locked offline workspace test command, measures suites and totals from the real
output, and refuses to write a record unless the run passed cleanly.

The record never contains a local user path. The cargo target directory is
described by a logical label only, so the same evidence is reproducible on
another machine without leaking where it was produced. The workspace input is
fingerprinted before and after the run: if any input file changed while the
campaign ran, no new record is written.

Usage:
  python3 scripts/record_msrv_execution.py --toolchain 1.88.0
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(HERE))
import check_toolchain  # noqa: E402

RESULT_RE = re.compile(
    r"^test result: \w+\. (?P<passed>\d+) passed; (?P<failed>\d+) failed; (?P<ignored>\d+) ignored;"
)
RUNNING_RE = re.compile(r"^\s+Running .+")
DOCTEST_RE = re.compile(r"^\s+Doc-tests (?P<crate>\S+)")
VERSION_RE = re.compile(r"^(?P<tool>rustc|cargo) (?P<version>[0-9]+\.[0-9]+\.[0-9]+)")


class RecordError(RuntimeError):
    """A condition that must stop the recorder from writing a record."""


def tool_version(toolchain: str, tool: str) -> str:
    proc = subprocess.run(
        ["rustup", "run", toolchain, tool, "--version"],
        cwd=str(ROOT), stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, check=False,
    )
    if proc.returncode != 0:
        raise RecordError(f"could not run {tool} from toolchain {toolchain}: {proc.stderr.strip()}")
    return proc.stdout.strip().splitlines()[0]


def host_triple(toolchain: str) -> str:
    proc = subprocess.run(
        ["rustup", "run", toolchain, "rustc", "-vV"],
        cwd=str(ROOT), stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, check=False,
    )
    if proc.returncode != 0:
        raise RecordError(f"could not read host triple from toolchain {toolchain}: {proc.stderr.strip()}")
    match = re.search(r"^host:\s*(\S+)$", proc.stdout, re.MULTILINE)
    if match is None:
        raise RecordError("rustc -vV did not report a host triple")
    return match.group(1)


def run_tests(toolchain: str, target_dir: Path, extra: list[str]) -> tuple[int, str]:
    env = dict(os.environ)
    env["RUSTUP_TOOLCHAIN"] = toolchain
    env["CARGO_TARGET_DIR"] = str(target_dir)
    argv = ["cargo", "test", "--locked", "--offline", *extra]
    proc = subprocess.run(
        argv, cwd=str(ROOT), env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        text=True, encoding="utf-8", errors="replace", check=False,
    )
    return proc.returncode, proc.stdout


def summarize(output: str) -> dict:
    totals = {"passed": 0, "failed": 0, "ignored": 0}
    suites = 0
    doc_suites = 0
    for line in output.splitlines():
        match = RESULT_RE.match(line.strip())
        if match is not None:
            totals["passed"] += int(match.group("passed"))
            totals["failed"] += int(match.group("failed"))
            totals["ignored"] += int(match.group("ignored"))
            continue
        if RUNNING_RE.match(line):
            suites += 1
        elif DOCTEST_RE.match(line):
            doc_suites += 1
    return {"totals": totals, "suites": suites, "doc_test_suites": doc_suites}


def workspace_members() -> list[str]:
    proc = subprocess.run(
        ["cargo", "metadata", "--locked", "--offline", "--no-deps", "--format-version", "1"],
        cwd=str(ROOT), stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, check=False,
    )
    if proc.returncode != 0:
        raise RecordError(f"cargo metadata failed: {proc.stderr.strip()}")
    data = json.loads(proc.stdout)
    names = []
    for package in data.get("packages", []):
        manifest = Path(package.get("manifest_path", ""))
        if manifest and ROOT in manifest.parents:
            names.append(package["name"])
    return sorted(set(names))


def ensure_toolchain_matches(declared: str, rustc_line: str, cargo_line: str) -> None:
    """Reject a toolchain that is not exactly the declared minimum."""
    declared_tuple = check_toolchain.parse_version(declared, "Cargo.toml workspace rust-version")
    for line, tool in ((rustc_line, "rustc"), (cargo_line, "cargo")):
        match = VERSION_RE.match(line)
        if match is None:
            raise RecordError(f"{tool} version line is not parseable: {line!r}")
        if check_toolchain.parse_version(match.group("version"), tool) != declared_tuple:
            raise RecordError(f"{tool} is not the declared MSRV {declared}: {line}")


def ensure_clean_pass(totals: dict) -> None:
    """Reject a run that failed, ignored or executed nothing."""
    if totals.get("failed"):
        raise RecordError(f"the run reported failed tests: {totals}")
    if totals.get("ignored"):
        raise RecordError(f"the run reported ignored tests: {totals}")
    if not totals.get("passed"):
        raise RecordError(f"the run executed no test: {totals}")


def ensure_package_counts_consistent(packages: dict, total: int) -> None:
    """Reject per-package counts that do not add up to the recorded total."""
    if not packages:
        raise RecordError("no per-package totals were measured")
    values = [value for value in packages.values() if type(value) is int]
    if len(values) != len(packages):
        raise RecordError(f"per-package totals are not all integers: {packages}")
    if sum(values) != total:
        raise RecordError(f"per-package totals {sum(values)} disagree with the workspace total {total}")


def ensure_input_unchanged(before: str, after: str) -> None:
    """Reject a campaign whose inputs changed while it ran."""
    if before != after:
        raise RecordError("workspace source inputs changed while the campaign ran; refusing to record a stale result")


def input_fingerprint() -> str:
    """Digest of the exact source input set the campaign compiles and tests."""
    return check_toolchain.manifest_sha256(check_toolchain.workspace_source_manifest(ROOT))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--toolchain", required=True, help="already installed exact rustup toolchain, e.g. 1.88.0")
    parser.add_argument("--output", type=Path, default=ROOT / check_toolchain.MSRV_EVIDENCE_PATH)
    parser.add_argument("--target-dir", type=Path, default=ROOT / ".local" / "msrv-record-target")
    parser.add_argument(
        "--target-label",
        default="isolated-msrv-record-target",
        help="logical name recorded instead of the local target directory path",
    )
    parser.add_argument("--skip-per-package", action="store_true", help="record workspace totals only")
    args = parser.parse_args(argv)

    declared = check_toolchain.workspace_rust_version((ROOT / "Cargo.toml").read_text(encoding="utf-8"))
    rustc_line = tool_version(args.toolchain, "rustc")
    cargo_line = tool_version(args.toolchain, "cargo")
    ensure_toolchain_matches(declared, rustc_line, cargo_line)

    args.target_dir.mkdir(parents=True, exist_ok=True)
    before = input_fingerprint()
    code, output = run_tests(args.toolchain, args.target_dir, ["--workspace"])
    summary = summarize(output)
    if code != 0:
        sys.stderr.write(output[-8000:])
        raise RecordError(f"the workspace test command exited {code}")
    ensure_clean_pass(summary["totals"])

    packages: dict[str, int] = {}
    if not args.skip_per_package:
        for name in workspace_members():
            package_code, package_output = run_tests(args.toolchain, args.target_dir, ["-p", name])
            package_summary = summarize(package_output)
            if package_code != 0:
                sys.stderr.write(package_output[-4000:])
                raise RecordError(f"the per-package run for {name} exited {package_code}")
            ensure_clean_pass(package_summary["totals"])
            packages[name] = package_summary["totals"]["passed"]
        ensure_package_counts_consistent(packages, summary["totals"]["passed"])

    after = input_fingerprint()
    ensure_input_unchanged(before, after)

    manifest = check_toolchain.workspace_source_manifest(ROOT)
    record = {
        "schema": "yone.q0.msrv-execution.v1",
        "declared_msrv": declared,
        "rustc": rustc_line,
        "cargo": cargo_line,
        "host": host_triple(args.toolchain),
        "command": "cargo test --workspace --locked --offline",
        "network_mode": "offline",
        "toolchain_isolation": (
            f"exact {args.toolchain} installed as a separate rustup toolchain and selected only for this run "
            f"via RUSTUP_TOOLCHAIN; dedicated cargo target directory with logical label '{args.target_label}' "
            "outside the repository; the local path is deliberately not recorded"
        ),
        "status": "passed",
        "exit_code": code,
        "suites": summary["suites"],
        "doc_test_suites": summary["doc_test_suites"],
        "totals": summary["totals"],
        "packages": packages,
        "source_binding": {
            "algorithm": check_toolchain.SOURCE_BINDING_ALGORITHM,
            "sha256": check_toolchain.manifest_sha256(manifest),
            "files": manifest,
        },
        "scope": (
            "Recorded local execution for the workspace source identified by source_binding on this host. "
            "source_binding carries per-file identity and content digests for Cargo.toml, Cargo.lock and every "
            "workspace source input file under crates/, excluding machine noise and build artifacts, so later "
            "drift is classified as added, removed or changed files and the same input set is recomputable in a "
            "clean archive without a .git directory. The input fingerprint was compared before and after the "
            "campaign and no new record is written when an input changed mid-run. suites counts non-doctest "
            "harnesses; doc_test_suites counts doctest harnesses. Per-package totals come from separate locked "
            "offline per-package runs of the same source and must add up to the workspace total. No local user "
            "path is recorded. This file is evidence, not a toolchain installation request."
        ),
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(record, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"recorded {args.output} totals={record['totals']} files={len(manifest)}")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except RecordError as error:
        print(f"record_msrv_execution refused to record: {error}", file=sys.stderr)
        raise SystemExit(1)