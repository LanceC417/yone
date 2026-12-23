#!/usr/bin/env python3
"""Measure a bounded local Rust coverage baseline with stdlib orchestration.

This instruments workspace tests with the stable compiler flag
-C instrument-coverage, runs them offline, merges raw LLVM profiles with the
installed llvm-profdata/llvm-cov, and reports workspace crates/*/src files.
Those files include inline #[cfg(test)] modules and unit-test helpers; no
production-only extraction or subtraction is attempted. It is a measurement
tool, not a threshold gate and not proof of correctness.
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import tempfile
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
SCHEMA = "yone.q0.coverage-baseline.v1"
STATUS = "measured_baseline_only"
SOURCE_SCOPES = {
    "core": ("crates/yone-core/src", "production"),
    "runtime": ("crates/yone-runtime/src", "production"),
    "ffi": ("crates/yone-ffi/src", "production"),
    "cli": ("crates/yone-cli/src", "production"),
    "dns": ("crates/yone-dns/src", "production"),
    "import": ("crates/yone-import/src", "production"),
    "transport": ("crates/yone-transport/src", "production"),
    "testkit_dev": ("crates/yone-testkit/src", "development_only"),
}
METRICS = ("lines", "functions", "regions", "branches")
COMMAND = "RUSTFLAGS='-C instrument-coverage' CARGO_INCREMENTAL=0 cargo test --offline --workspace --no-fail-fast -- --test-threads=1"
UNVERIFIED = [
    "Branch counters were not emitted by the stable compiler invocation; branch coverage is unmeasured.",
    "This is one local baseline without enforced line/critical-path thresholds, trajectory coverage, mutation detection or clean-host CI.",
]
LIMITATIONS = [
    "Line, region and function percentages are summed covered/count rows from llvm-cov export for crates/*/src files only. These raw src trees include inline #[cfg(test)] modules and unit-test helpers; no production-only extraction is performed. Separate tests/ directories, dependencies and build scripts are excluded.",
    "The production scope is a raw src-tree aggregate for core, runtime, ffi, cli, dns, import and transport; it is not a production-only coverage claim because inline tests remain included. testkit_dev is reported separately as development_only.",
    "Branch counters are unavailable in this stable invocation; zero available branch counters is not 100% or 0% branch coverage.",
    "Coverage of executed tests does not establish oracle quality, mutation detection, conformance completeness or absence of defects.",
]


class CoverageError(RuntimeError):
    """A measurement prerequisite or subprocess failed; no report is valid."""


def classify_source(filename: str, root: Path = ROOT) -> tuple[str, str] | None:
    """Return (scope, workspace-relative POSIX path) only for production/dev src."""
    try:
        relative = Path(filename).resolve(strict=False).relative_to(root.resolve(strict=False)).as_posix()
    except ValueError:
        return None
    if not relative.endswith(".rs"):
        return None
    for scope, (prefix, _kind) in SOURCE_SCOPES.items():
        if relative.startswith(prefix + "/"):
            return scope, relative
    return None


def _counter(summary: dict[str, Any], metric: str) -> dict[str, int]:
    value = summary.get(metric)
    if not isinstance(value, dict):
        raise ValueError(f"coverage summary lacks object {metric!r}")
    count = value.get("count")
    covered = value.get("covered")
    if isinstance(count, bool) or isinstance(covered, bool) or not isinstance(count, int) or not isinstance(covered, int):
        raise ValueError(f"{metric} count/covered must be integers")
    if count < 0 or covered < 0 or covered > count:
        raise ValueError(f"invalid {metric} counters: covered={covered} count={count}")
    return {"count": count, "covered": covered}


def normalize_file(entry: Any) -> tuple[str, dict[str, dict[str, int]]]:
    if not isinstance(entry, dict) or not isinstance(entry.get("filename"), str):
        raise ValueError("coverage file entry lacks a filename")
    summary = entry.get("summary")
    if not isinstance(summary, dict):
        raise ValueError("coverage file {!r} lacks summary".format(entry["filename"]))
    return entry["filename"], {metric: _counter(summary, metric) for metric in METRICS}


def aggregate_files(entries: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    totals = {metric: {"count": 0, "covered": 0} for metric in METRICS}
    for entry in entries:
        for metric in METRICS:
            totals[metric]["count"] += entry["summary"][metric]["count"]
            totals[metric]["covered"] += entry["summary"][metric]["covered"]
    result: dict[str, dict[str, Any]] = {}
    for metric in METRICS:
        count = totals[metric]["count"]
        covered = totals[metric]["covered"]
        result[metric] = {
            "count": count,
            "covered": covered,
            "available": count > 0,
            "percent": round(100.0 * covered / count, 2) if count else None,
        }
    return result


def summarize_export(export: Any, root: Path = ROOT) -> dict[str, Any]:
    """Validate llvm-cov JSON and aggregate workspace src scopes only."""
    if not isinstance(export, dict):
        raise ValueError("llvm-cov export root is not an object")
    data = export.get("data")
    if not isinstance(data, list) or len(data) != 1 or not isinstance(data[0], dict):
        raise ValueError("expected exactly one merged llvm-cov data entry")
    raw_files = data[0].get("files")
    if not isinstance(raw_files, list):
        raise ValueError("llvm-cov data entry lacks a files list")
    grouped: dict[str, list[dict[str, Any]]] = {scope: [] for scope in SOURCE_SCOPES}
    seen: set[str] = set()
    for raw in raw_files:
        filename, counters = normalize_file(raw)
        classified = classify_source(filename, root)
        if classified is None:
            continue
        scope, relative = classified
        if relative in seen:
            raise ValueError(f"duplicate workspace coverage file {relative}")
        seen.add(relative)
        grouped[scope].append({"path": relative, "summary": counters})
    for entries in grouped.values():
        entries.sort(key=lambda item: item["path"])
    scopes: dict[str, Any] = {}
    production: list[dict[str, Any]] = []
    for scope, (prefix, kind) in SOURCE_SCOPES.items():
        entries = grouped[scope]
        scopes[scope] = {
            "kind": kind,
            "source_prefix": prefix,
            "file_count": len(entries),
            "summary": aggregate_files(entries),
            "files": entries,
        }
        if kind == "production":
            production.extend(entries)
    scopes["production"] = {
        "kind": "production_total",
        "included_scopes": [scope for scope, (_prefix, kind) in SOURCE_SCOPES.items() if kind == "production"],
        "file_count": len(production),
        "summary": aggregate_files(production),
    }
    return scopes


def locate_tool(env_name: str, executable: str) -> str:
    override = os.environ.get(env_name)
    if override:
        path = Path(override)
        if path.is_file() and os.access(path, os.X_OK):
            return str(path)
        raise CoverageError(f"{env_name} does not name an executable file: {override}")
    found = shutil.which(executable)
    if found:
        return found
    candidates = [
        Path("/Library/Developer/CommandLineTools/usr/bin") / executable,
        Path("/Applications/Xcode.app/Contents/Developer/Toolchains/XcodeDefault.xctoolchain/usr/bin") / executable,
    ]
    for candidate in candidates:
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return str(candidate)
    raise CoverageError(f"cannot locate {executable}; install LLVM coverage tools or set {env_name}")


def command_env() -> dict[str, str]:
    env = os.environ.copy()
    cache = ROOT.parent / ".cargo-home"
    if cache.is_dir():
        env["CARGO_HOME"] = str(cache)
    return env


def run_checked(argv: list[str], env: dict[str, str], label: str, *, strict_diagnostics: bool = False) -> subprocess.CompletedProcess[str]:
    result = subprocess.run(argv, cwd=ROOT, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, encoding="utf-8", errors="replace")
    diagnostics = (result.stderr or "").strip()
    if result.returncode != 0:
        tail = diagnostics[-4000:]
        raise CoverageError(f"{label} failed with exit code {result.returncode}:\n{tail}")
    if strict_diagnostics and diagnostics:
        raise CoverageError(f"{label} emitted LLVM diagnostics despite exit 0; refusing to trust possibly mismatched coverage data:\n{diagnostics[-4000:]}")
    return result


def tool_version(argv: list[str], env: dict[str, str]) -> str:
    result = subprocess.run(argv + ["--version"], cwd=ROOT, env=env, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, encoding="utf-8", errors="replace")
    lines = result.stdout.splitlines()
    if result.returncode != 0 or not lines:
        return ""
    # rustup's llvm-tools build prints a distribution banner before the
    # version line; retain the line that actually identifies LLVM rather than
    # rejecting a matching tool just because its first line has no number.
    for line in lines:
        if llvm_major(line) is not None:
            return line.strip()
    return lines[0]


def llvm_major(text: str) -> int | None:
    """Extract the LLVM major version printed by rustc or LLVM tools."""
    if not isinstance(text, str):
        return None
    match = re.search(r"(?:LLVM version|LLVM version:|clang version)\s*(\d+)(?:\.\d+)*", text)
    return int(match.group(1)) if match else None


def validate_toolchain(rustc_verbose: str, llvm_cov_version: str, llvm_profdata_version: str) -> None:
    """Fail closed unless both LLVM tools have the compiler's LLVM major version."""
    compiler = llvm_major(rustc_verbose)
    if compiler is None:
        raise CoverageError("cannot determine LLVM major version from rustc -vV; refusing unverified coverage")
    for label, version in (("llvm-cov", llvm_cov_version), ("llvm-profdata", llvm_profdata_version)):
        tool_major = llvm_major(version)
        if tool_major is None:
            raise CoverageError(f"cannot determine LLVM major version from {label} --version ({version!r}); refusing unverified coverage")
        if tool_major != compiler:
            raise CoverageError(
                f"LLVM toolchain mismatch: rustc uses LLVM {compiler}, {label} reports {version!r} (LLVM {tool_major}); "
                "install matching llvm-tools-preview/llvm-cov/llvm-profdata or select compatible tools; no coverage report was written"
            )


def source_inventory(root: Path = ROOT) -> dict[str, list[str]]:
    """Enumerate the actual workspace crates/*/src Rust files; empty trees are errors."""
    inventory: dict[str, list[str]] = {}
    for scope, (prefix, _kind) in SOURCE_SCOPES.items():
        base = root / prefix
        if not base.is_dir():
            raise CoverageError(f"missing workspace source tree for scope {scope}: {prefix}")
        files = sorted(path.resolve().relative_to(root.resolve()).as_posix() for path in base.rglob("*.rs") if path.is_file())
        if not files:
            raise CoverageError(f"empty workspace source tree for scope {scope}: {prefix}")
        inventory[scope] = files
    return inventory


def validate_inventory(scopes: dict[str, Any], root: Path = ROOT) -> None:
    """Require the measured export to cover exactly the current source inventory."""
    expected = source_inventory(root)
    for scope, files in expected.items():
        measured = sorted(item["path"] for item in scopes[scope]["files"])
        not_in_export = sorted(set(files) - set(measured))
        not_on_disk = sorted(set(measured) - set(files))
        if not_in_export or not_on_disk:
            raise CoverageError(f"coverage source drift in scope {scope}: not_in_export={not_in_export}, not_on_disk={not_on_disk}")
        if scopes[scope]["file_count"] != len(files):
            raise CoverageError(f"coverage file_count drift in scope {scope}")
        for metric in ("lines", "functions", "regions"):
            if scopes[scope]["summary"][metric]["count"] <= 0:
                raise CoverageError(f"coverage export has no measurable {metric} counters for scope {scope}")


def build_report() -> dict[str, Any]:
    llvm_cov = locate_tool("YONE_LLVM_COV", "llvm-cov")
    llvm_profdata = locate_tool("YONE_LLVM_PROFDATA", "llvm-profdata")
    env = command_env()
    cargo = env.get("CARGO", "cargo")
    rustc = env.get("RUSTC", "rustc")
    rustc_verbose = subprocess.run([rustc, "-vV"], cwd=ROOT, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, encoding="utf-8", errors="replace")
    if rustc_verbose.returncode != 0:
        raise CoverageError(f"rustc -vV failed: {rustc_verbose.stderr[-2000:]}")
    cargo_version = tool_version([cargo], env)
    rustc_version = tool_version([rustc], env)
    llvm_cov_version = tool_version([llvm_cov], env)
    llvm_profdata_version = tool_version([llvm_profdata], env)
    validate_toolchain(rustc_verbose.stdout, llvm_cov_version, llvm_profdata_version)
    # Instrumentation scratch space lives outside the repository; the report records no path.
    with tempfile.TemporaryDirectory(prefix="q0-coverage-") as temporary:
        work = Path(temporary)
        target = work / "target"
        build_profiles = work / "build-profiles"
        test_profiles = work / "test-profiles"
        build_profiles.mkdir()
        test_profiles.mkdir()
        test_env = env.copy()
        test_env["RUSTFLAGS"] = "-C instrument-coverage"
        test_env["RUSTDOCFLAGS"] = ""
        test_env["CARGO_INCREMENTAL"] = "0"
        test_env["CARGO_TARGET_DIR"] = str(target)
        test_env["LLVM_PROFILE_FILE"] = str(build_profiles / "build-%p-%m.profraw")
        build = run_checked([cargo, "test", "--offline", "--workspace", "--tests", "--no-run", "--message-format=json"], test_env, "instrumented cargo test --no-run")
        binaries: set[str] = set()
        for line in build.stdout.splitlines():
            try:
                message = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(message, dict) and message.get("reason") == "compiler-artifact" and message.get("executable"):
                profile = message.get("profile")
                if isinstance(profile, dict) and profile.get("test") is True:
                    binaries.add(message["executable"])
        if not binaries:
            raise CoverageError("cargo produced no instrumented test executables")
        test_env["LLVM_PROFILE_FILE"] = str(test_profiles / "test-%p-%m.profraw")
        run_checked([cargo, "test", "--offline", "--workspace", "--no-fail-fast", "--", "--test-threads=1"], test_env, "instrumented workspace tests")
        raw = sorted(test_profiles.glob("test-*.profraw"))
        if not raw:
            raise CoverageError("instrumented tests produced no raw profiles")
        merged = work / "merged.profdata"
        run_checked([llvm_profdata, "merge", "-sparse", "-o", str(merged), *[str(path) for path in raw]], env, "llvm-profdata merge", strict_diagnostics=True)
        export_command = [llvm_cov, "export", "-format=text", f"-instr-profile={merged}"]
        for binary in sorted(binaries):
            export_command.extend(["--object", binary])
        exported = run_checked(export_command, env, "llvm-cov export", strict_diagnostics=True)
        try:
            export_data = json.loads(exported.stdout)
        except json.JSONDecodeError as error:
            raise CoverageError(f"invalid llvm-cov JSON: {error}") from error
        scopes = summarize_export(export_data)
        if scopes["production"]["file_count"] == 0:
            raise CoverageError("coverage export contains no production workspace source files")
        validate_inventory(scopes)
        return {
            "schema": SCHEMA,
            "generated_by": "scripts/q0_coverage.py",
            "status": STATUS,
            "environment": {
                "os": sys.platform,
                "machine": platform.machine(),
                "cargo": cargo_version,
                "rustc": rustc_version,
                "rustc_verbose": rustc_verbose.stdout.strip(),
                "llvm_cov": llvm_cov_version,
                "llvm_profdata": llvm_profdata_version,
                "command": COMMAND,
                "note": "no timestamp or temporary path is recorded; wording is a point-in-time local baseline",
            },
            "scopes": scopes,
            "unverified": UNVERIFIED,
            "limitations": list(LIMITATIONS),
        }


def write_atomic(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix=path.name + ".", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
        os.replace(temporary, path)
    except BaseException:
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass
        raise


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, help="write the measured baseline atomically instead of stdout")
    args = parser.parse_args()
    try:
        report = build_report()
    except (CoverageError, ValueError, OSError) as error:
        print(f"Q0 coverage baseline failed: {error}", file=sys.stderr)
        return 1
    rendered = json.dumps(report, indent=2, ensure_ascii=False) + "\n"
    if args.output is None:
        sys.stdout.write(rendered)
    else:
        destination = args.output if args.output.is_absolute() else ROOT / args.output
        write_atomic(destination, rendered)
        scopes = report["scopes"]
        parts = []
        for name in (*SOURCE_SCOPES, "production"):
            percent = scopes[name]["summary"]["lines"]["percent"]
            parts.append("{}_lines={}%".format(name, percent))
        print("Q0 coverage baseline: " + " ".join(parts) + " (raw src including inline tests; branch counters unavailable; baseline only, thresholds unverified)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
