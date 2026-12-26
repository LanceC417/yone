#!/usr/bin/env python3
"""Offline consistency check for the declared workspace MSRV and policy docs.

This never installs or selects a toolchain and never claims that the declared
minimum was executed. It reads Cargo.toml, Cargo.lock-backed metadata, the
actual active rustc/cargo versions and all scoped bilingual policy documents.
The maximum rust-version declared by resolved locked dependencies and the
Waker::noop source requirement establish the computed floor. Recorded
verification versions in documentation are historical and are never compared
with the active tools.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
# Tokio Waker::noop, used by real runtime/testkit wait tests, was stabilized in
# Tokio Waker::noop used by the testkit still requires Rust 1.85. The effective
# workspace floor is now 1.88 because the locked DNS/URL dependency graph
# (ICU 2.4 packages) declares that MSRV. Keep the source floor explicit too.
SOURCE_FEATURE_MINIMUM = (1, 85, 0)
SEMVER_RE = re.compile(r"^([0-9]+)\.([0-9]+)(?:\.([0-9]+))?$")
RUSTC_RE = re.compile(r"^rustc\s+([0-9]+\.[0-9]+\.[0-9]+)")
CARGO_RE = re.compile(r"^cargo\s+([0-9]+\.[0-9]+\.[0-9]+)")
HOST_RE = re.compile(r"^host:\s*([A-Za-z0-9_.-]+)\s*$", re.MULTILINE)
# Do not reuse the historical 1.85.0 execution record for a newer floor.
# The evidence path may only be redirected for self-tests, and only when the
# explicit override switch is present: an operator cannot silently point the
# declaration gate at a different record.
MSRV_EVIDENCE_PATH = Path(
    os.environ.get("YONE_MSRV_EVIDENCE_PATH", "reports/msrv-1.88-execution.json")
    if os.environ.get("YONE_ALLOW_EVIDENCE_OVERRIDE") == "1"
    else "reports/msrv-1.88-execution.json"
)
SOURCE_BINDING_ALGORITHM = "yone.workspace-source.v1"
RUST_VERSION_RE = re.compile(r'^\s*rust-version\s*=\s*"([^"]+)"\s*(?:#.*)?$')
SECTION_RE = re.compile(r"^\s*\[([^\]]+)\]\s*(?:#.*)?$")

_VERSION_CAPTURE = r"(?P<version>[0-9]+\.[0-9]+(?:\.[0-9]+)?)(?![0-9A-Za-z-]|\.[0-9])"
MSRV_CLAIM_PATTERNS = {
    "en": {
        "toolchain_requirement": re.compile(
            r"Building and testing requires Cargo and Rust " + _VERSION_CAPTURE + r" or later"
        ),
        "declared_minimum": re.compile(r"The declared MSRV is Rust " + _VERSION_CAPTURE),
    },
    "zh-CN": {
        "toolchain_requirement": re.compile(
            r"构建与测试需要 Cargo 和 Rust " + _VERSION_CAPTURE + r" 或更高版本"
        ),
        "declared_minimum": re.compile(r"声明的 MSRV 是 Rust " + _VERSION_CAPTURE),
    },
}

# Every document that states the Rust version policy must agree with
# Cargo.toml. Recorded verification versions are historical and deliberately
# have no required relationship to the active rustc/cargo versions.
MSRV_DOCUMENTS = {
    "README.md": {
        "language": "en",
        "required_claims": ("toolchain_requirement", "declared_minimum"),
        "unverified_marker": "exact-minimum execution remains unverified here",
    },
    "README.zh-CN.md": {
        "language": "zh-CN",
        "required_claims": ("toolchain_requirement", "declared_minimum"),
        "unverified_marker": "最低版本精确执行尚未验证",
    },
    "docs/en/testing.md": {"language": "en", "required_claims": ("declared_minimum",)},
    "docs/zh-CN/testing.md": {"language": "zh-CN", "required_claims": ("declared_minimum",)},
    "docs/en/test-foundation.md": {"language": "en", "required_claims": ("declared_minimum",)},
    "docs/zh-CN/test-foundation.md": {"language": "zh-CN", "required_claims": ("declared_minimum",)},
    "docs/en/compatibility.md": {"language": "en", "required_claims": ("declared_minimum",)},
    "docs/zh-CN/compatibility.md": {"language": "zh-CN", "required_claims": ("declared_minimum",)},
}


class ToolchainError(RuntimeError):
    pass


def parse_version(text: str, label: str = "version") -> tuple[int, int, int]:
    match = SEMVER_RE.fullmatch(text.strip()) if isinstance(text, str) else None
    if match is None:
        raise ToolchainError(f"{label} must be a stable major.minor[.patch] version: {text!r}")
    return (int(match.group(1)), int(match.group(2)), int(match.group(3) or 0))


def format_version(version: tuple[int, int, int]) -> str:
    if version[2] == 0:
        return f"{version[0]}.{version[1]}"
    return f"{version[0]}.{version[1]}.{version[2]}"


def workspace_rust_version(cargo_toml: str) -> str:
    """Read only the [workspace.package] rust-version declaration."""
    section = None
    found = []
    for raw in cargo_toml.splitlines():
        line = raw.strip()
        if line.startswith("#") or not line:
            continue
        if line.startswith("["):
            header = SECTION_RE.fullmatch(raw)
            if header is not None:
                section = header.group(1).strip()
            continue
        if section != "workspace.package":
            continue
        match = RUST_VERSION_RE.fullmatch(raw)
        if match is not None:
            found.append(match.group(1))
    if len(found) != 1:
        raise ToolchainError("Cargo.toml must declare exactly one [workspace.package] rust-version")
    parse_version(found[0], "Cargo.toml workspace rust-version")
    return found[0]


def command_output(argv: list[str], root: Path) -> str:
    try:
        proc = subprocess.run(argv, cwd=str(root), stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                             text=True, encoding="utf-8", errors="replace", check=False)
    except OSError as exc:
        raise ToolchainError(f"could not execute {argv[0]}: {exc}") from exc
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout).strip().splitlines()
        reason = detail[-1] if detail else "no diagnostic"
        raise ToolchainError(f"command failed ({proc.returncode}): {argv[0]} {argv[1]}: {reason}")
    return proc.stdout


def host_triple(root: Path, rustc: str = "rustc") -> str:
    """Read the active compiler's host triple for target-filtered metadata."""
    text = command_output([rustc, "-vV"], root)
    match = HOST_RE.search(text)
    if match is None:
        raise ToolchainError("rustc -vV did not report a parseable host triple")
    host = match.group(1)
    if host.startswith("-") or host.startswith("."):
        raise ToolchainError(f"invalid rustc host triple: {host!r}")
    return host


def cargo_metadata(root: Path, cargo: str, host: str) -> dict:
    # An isolated offline CARGO_HOME intentionally lacks optional dependencies
    # for foreign targets (for example wasi). Restrict resolution to the active
    # host so dependency rust-version evidence is available without downloads.
    text = command_output([cargo, "metadata", "--locked", "--offline", "--format-version", "1",
                           "--filter-platform", host,
                           "--manifest-path", str(root / "Cargo.toml")], root)
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ToolchainError(f"cargo metadata did not return valid JSON: {exc}") from exc
    if not isinstance(data, dict) or not isinstance(data.get("packages"), list) or not isinstance(data.get("workspace_members"), list):
        raise ToolchainError("cargo metadata is missing packages or workspace_members")
    return data


def dependency_floor(metadata: dict, declared: str, declared_tuple: tuple[int, int, int]) -> tuple[tuple[int, int, int], list[tuple[str, str, str]]]:
    members = set(metadata.get("workspace_members", []))
    if not members:
        raise ToolchainError("cargo metadata reported no workspace members")
    highest = SOURCE_FEATURE_MINIMUM
    witnesses = []
    for package in metadata["packages"]:
        if not isinstance(package, dict) or "id" not in package or "name" not in package:
            raise ToolchainError("cargo metadata contains an invalid package record")
        rust_version = package.get("rust_version")
        if package["id"] in members:
            if rust_version != declared:
                raise ToolchainError(
                    f"workspace package {package['name']} metadata rust_version {rust_version!r} differs from Cargo.toml {declared!r}"
                )
            continue
        if rust_version is None:
            continue
        version = parse_version(rust_version, f"{package['name']} rust_version")
        if version > highest:
            highest = version
            witnesses = [(str(package["name"]), str(package.get("version", "?")), rust_version)]
        elif version == highest:
            witnesses.append((str(package["name"]), str(package.get("version", "?")), rust_version))
    if declared_tuple < highest:
        raise ToolchainError(
            f"declared MSRV {declared} is below required {format_version(highest)} from locked dependencies/source features"
        )
    if declared_tuple > highest:
        raise ToolchainError(
            f"declared MSRV {declared} is above computed minimum {format_version(highest)}; align Cargo.toml or the documented requirement policy"
        )
    return highest, sorted(set(witnesses))


def active_versions(root: Path, rustc: str = "rustc", cargo: str = "cargo") -> tuple[str, str]:
    rustc_line = command_output([rustc, "--version"], root).strip().splitlines()
    cargo_line = command_output([cargo, "--version"], root).strip().splitlines()
    rustc_match = RUSTC_RE.match(rustc_line[0]) if rustc_line else None
    cargo_match = CARGO_RE.match(cargo_line[0]) if cargo_line else None
    if rustc_match is None or cargo_match is None:
        raise ToolchainError("could not parse active rustc/cargo versions")
    rustc_version = rustc_match.group(1)
    cargo_version = cargo_match.group(1)
    parse_version(rustc_version, "rustc version")
    parse_version(cargo_version, "cargo version")
    if rustc_version != cargo_version:
        raise ToolchainError(f"active rustc {rustc_version} and cargo {cargo_version} differ; record a coherent verification toolchain")
    return rustc_version, cargo_version


def check_msrv_document(path: Path, relative: str, declared: str, spec: dict, recorded_evidence: bool = False) -> None:
    """Require every version claim in a policy document to match Cargo.toml."""
    if not path.is_file():
        raise ToolchainError(f"missing required toolchain-policy document: {relative}")
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as exc:
        raise ToolchainError(f"could not read toolchain-policy document {relative}: {exc}") from exc
    patterns = MSRV_CLAIM_PATTERNS[spec["language"]]
    for claim in spec["required_claims"]:
        matches = list(patterns[claim].finditer(text))
        if not matches:
            raise ToolchainError(f"{relative}: missing MSRV claim {claim!r} naming Rust {declared}")
        for match in matches:
            found = match.group("version")
            if found != declared:
                raise ToolchainError(
                    f"{relative}: MSRV claim {claim!r} names Rust {found}, expected {declared} from Cargo.toml"
                )
    marker = spec.get("unverified_marker")
    if marker is not None and marker not in text and not recorded_evidence:
        raise ToolchainError(f"{relative}: missing unverified-minimum disclosure {marker!r}")


# Machine noise and build artifacts that must never take part in the recorded
# workspace source binding. The list mirrors the repository .gitignore entries
# that can appear under crates/ plus the usual desktop metadata, so the same
# rule holds in a clean archive that has no .git directory and matches the
# tracked-plus-untracked file set a copy would carry.
EXCLUDED_FILE_NAMES = frozenset({
    ".DS_Store", "Thumbs.db", "local.properties", ".hvigor", ".idea",
})
EXCLUDED_FILE_SUFFIXES = (
    ".rs.bk", ".p12", ".p7b", ".cer", ".csr", ".hap", ".swp", ".swo", "~",
)
EXCLUDED_DIRECTORY_NAMES = frozenset({
    ".idea", ".hvigor", "oh_modules", "__pycache__", ".git",
})
EXCLUDED_FILE_PREFIXES = ("._",)


def is_excluded_source_input(relative: str) -> bool:
    """True for machine noise or build artifacts that are not workspace source."""
    parts = relative.split("/")
    if any(part in EXCLUDED_DIRECTORY_NAMES for part in parts[:-1]):
        return True
    name = parts[-1]
    if name in EXCLUDED_FILE_NAMES:
        return True
    if name.startswith(EXCLUDED_FILE_PREFIXES):
        return True
    return name.endswith(EXCLUDED_FILE_SUFFIXES)


def workspace_source_manifest(root: Path) -> list[dict]:
    """Per-file identity and content digest for manifests, lock and every crate file.

    The manifest is what drift detection compares: a path that appears, disappears
    or changes content is classified individually instead of collapsing into one
    opaque digest mismatch. The file set is the reproducible workspace source
    input: tracked and untracked source files under crates/ take part, while
    machine noise and build artifacts are excluded by name, so the same list is
    recomputable inside an archive that carries no .git directory.
    """
    paths = [root / "Cargo.toml", root / "Cargo.lock"]
    crates = root / "crates"
    if not all(path.is_file() for path in paths) or not crates.is_dir():
        raise ToolchainError("cannot bind MSRV evidence: workspace manifests or crates directory missing")
    for path in sorted(crates.rglob("*")):
        if path.is_symlink():
            raise ToolchainError(f"cannot bind MSRV evidence across symlink: {path.relative_to(root)}")
        if not path.is_file():
            continue
        relative = path.relative_to(root).as_posix()
        if is_excluded_source_input(relative):
            continue
        paths.append(path)
    manifest: list[dict] = []
    for path in sorted(paths, key=lambda item: item.relative_to(root).as_posix()):
        relative = path.relative_to(root).as_posix()
        try:
            data = path.read_bytes()
        except OSError as exc:
            raise ToolchainError(f"could not read source for MSRV evidence: {relative}: {exc}") from exc
        manifest.append({
            "path": relative,
            "sha256": hashlib.sha256(data).hexdigest(),
            "bytes": len(data),
        })
    return manifest


def manifest_sha256(manifest: list[dict]) -> str:
    """Aggregate digest over an identity manifest (path, NUL, content digest, LF)."""
    digest = hashlib.sha256()
    for entry in manifest:
        digest.update((str(entry["path"]) + "\0" + str(entry["sha256"]) + "\n").encode("utf-8"))
    return digest.hexdigest()


def workspace_source_sha256(root: Path) -> str:
    """Bind recorded execution to manifests and every crate source/test file."""
    return manifest_sha256(workspace_source_manifest(root))


def source_binding_drift(recorded: list[dict], current: list[dict]) -> dict:
    """Classify how a recorded identity manifest differs from the current tree."""
    recorded_by_path = {str(entry["path"]): str(entry["sha256"]) for entry in recorded}
    current_by_path = {str(entry["path"]): str(entry["sha256"]) for entry in current}
    added = sorted(set(current_by_path) - set(recorded_by_path))
    removed = sorted(set(recorded_by_path) - set(current_by_path))
    changed = sorted(
        path for path in set(recorded_by_path) & set(current_by_path)
        if recorded_by_path[path] != current_by_path[path]
    )
    return {"added": added, "removed": removed, "changed": changed}


def describe_drift(drift: dict, limit: int = 5) -> str:
    """Human-readable drift summary; counts are measured, never hardcoded."""
    parts = [
        f"{len(drift['added'])} added",
        f"{len(drift['removed'])} removed",
        f"{len(drift['changed'])} changed",
    ]
    examples: list[str] = []
    for label, key in (("added", "added"), ("removed", "removed"), ("changed", "changed")):
        for path in drift[key][:limit]:
            examples.append(f"{label}: {path}")
    summary = ", ".join(parts)
    if examples:
        summary += "; examples: " + ", ".join(examples)
    return summary


def _load_recorded_evidence(root: Path, declared: str) -> dict | None:
    """Read and validate the recorded exact-minimum execution evidence.

    Every structural rule is checked here except the comparison against the
    current workspace, so the freshness classification reuses exactly the same
    rules and can never disagree with the strict gate.
    """
    path = root / MSRV_EVIDENCE_PATH
    if not path.is_file():
        return None
    try:
        record = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise ToolchainError(f"invalid recorded MSRV execution evidence: {exc}") from exc
    if not isinstance(record, dict) or record.get("schema") != "yone.q0.msrv-execution.v1":
        raise ToolchainError("recorded MSRV execution evidence has an unexpected schema")
    if record.get("declared_msrv") != declared:
        raise ToolchainError(
            f"recorded MSRV execution evidence is for {record.get('declared_msrv')!r}, expected {declared!r}"
        )
    rustc_match = RUSTC_RE.match(str(record.get("rustc", "")))
    cargo_match = CARGO_RE.match(str(record.get("cargo", "")))
    declared_tuple = parse_version(declared, "Cargo.toml workspace rust-version")
    if rustc_match is None or cargo_match is None or parse_version(rustc_match.group(1), "recorded rustc") != declared_tuple or parse_version(cargo_match.group(1), "recorded cargo") != declared_tuple:
        raise ToolchainError("recorded MSRV execution evidence must name rustc and cargo at the declared version")
    if record.get("command") != "cargo test --workspace --locked --offline" or record.get("network_mode") != "offline":
        raise ToolchainError("recorded MSRV evidence must be the locked offline workspace test command")
    if record.get("status") != "passed" or record.get("exit_code") != 0 or type(record.get("exit_code")) is not int:
        raise ToolchainError("recorded MSRV execution did not pass")
    totals = record.get("totals")
    if not isinstance(totals, dict) or type(totals.get("passed")) is not int or totals.get("passed", 0) <= 0 or totals.get("failed") != 0 or totals.get("ignored") != 0:
        raise ToolchainError("recorded MSRV execution totals are not a clean nonzero pass")
    packages = record.get("packages")
    if isinstance(packages, dict) and packages:
        per_package = [value for value in packages.values() if type(value) is int]
        if len(per_package) != len(packages) or sum(per_package) != totals["passed"]:
            raise ToolchainError(
                "recorded MSRV execution totals disagree with its own per-package totals; "
                "the record was edited after it was written"
            )
    binding = record.get("source_binding")
    if not isinstance(binding, dict) or binding.get("algorithm") != SOURCE_BINDING_ALGORITHM:
        raise ToolchainError("recorded MSRV execution evidence lacks a supported source binding")
    return record


def _binding_state(root: Path, record: dict) -> dict:
    """Compare a validated record against the current workspace source."""
    binding = record["source_binding"]
    current = workspace_source_manifest(root)
    recorded_files = binding.get("files")
    if recorded_files is None:
        # Aggregate-only record: identity per file was never stored, so drift
        # cannot be classified. It is still rejected when it does not match.
        if binding.get("sha256") != manifest_sha256(current):
            raise ToolchainError(
                "recorded MSRV execution evidence source binding does not match the current workspace "
                "(aggregate-only binding without per-file identity; regenerate it with "
                "scripts/record_msrv_execution.py to classify the drift)"
            )
        return {"state": "current", "drift": {"added": [], "removed": [], "changed": []}}
    if not isinstance(recorded_files, list) or any(
        not isinstance(entry, dict) or "path" not in entry or "sha256" not in entry
        for entry in recorded_files
    ):
        raise ToolchainError("recorded MSRV execution evidence has a malformed source binding file list")
    normalized = [{"path": str(entry["path"]), "sha256": str(entry["sha256"])} for entry in recorded_files]
    if binding.get("sha256") != manifest_sha256(normalized):
        raise ToolchainError(
            "recorded MSRV execution evidence source binding is internally inconsistent: its digest does not "
            "match its own file list, so the record was edited after it was written"
        )
    drift = source_binding_drift(normalized, current)
    if drift["added"] or drift["removed"] or drift["changed"]:
        raise ToolchainError(
            "recorded MSRV execution evidence source binding does not match the current workspace: "
            + describe_drift(drift)
        )
    return {"state": "current", "drift": drift}


def minimum_execution_evidence(root: Path, declared: str) -> dict | None:
    """Read optional recorded exact-minimum execution evidence; never rerun it here."""
    record = _load_recorded_evidence(root, declared)
    if record is None:
        return None
    _binding_state(root, record)
    totals = record["totals"]
    return {
        "path": MSRV_EVIDENCE_PATH.as_posix(),
        "rustc": record["rustc"],
        "cargo": record["cargo"],
        "passed": totals["passed"],
    }


def classify_evidence_freshness(root: Path, declared: str) -> dict:
    """Classify the recorded evidence without raising.

    "current" means the record binds exactly the workspace source that exists
    now, so it is evidence for this tree. "historical" means the record is
    internally valid but binds an older source: traceable history, never
    evidence for the current tree. Ordinary development can tell the two
    apart; strict acceptance must never accept a historical record as current.
    """
    try:
        record = _load_recorded_evidence(root, declared)
    except ToolchainError as exc:
        return {"state": "invalid", "reason": str(exc)}
    if record is None:
        return {"state": "missing", "reason": "no recorded MSRV execution evidence"}
    binding = record["source_binding"]
    current = workspace_source_manifest(root)
    recorded_files = binding.get("files")
    if recorded_files is None:
        matched = binding.get("sha256") == manifest_sha256(current)
        drift = {"added": [], "removed": [], "changed": []}
        reason = "recorded evidence binds the current workspace source"
        if not matched:
            reason = (
                "aggregate-only binding without per-file identity does not match the current workspace "
                "and is history for an older source, not current evidence"
            )
    else:
        try:
            normalized = [{"path": str(entry["path"]), "sha256": str(entry["sha256"])} for entry in recorded_files]
        except (KeyError, TypeError):
            return {"state": "invalid", "reason": "malformed source binding file list"}
        drift = source_binding_drift(normalized, current)
        matched = not (drift["added"] or drift["removed"] or drift["changed"])
        reason = "recorded evidence binds the current workspace source"
        if not matched:
            reason = (
                "recorded evidence is valid history for an older source and is not current evidence: "
                + describe_drift(drift)
            )
    if matched:
        return {"state": "current", "reason": reason, "drift": drift}
    return {"state": "historical", "reason": reason, "drift": drift}


def validate(root: Path = ROOT, cargo: str = "cargo", rustc: str = "rustc") -> dict:
    cargo_toml = root / "Cargo.toml"
    if not cargo_toml.is_file():
        raise ToolchainError(f"missing {cargo_toml}")
    declared = workspace_rust_version(cargo_toml.read_text(encoding="utf-8"))
    declared_tuple = parse_version(declared, "Cargo.toml workspace rust-version")
    host = host_triple(root, rustc)
    metadata = cargo_metadata(root, cargo, host)
    floor, witnesses = dependency_floor(metadata, declared, declared_tuple)
    active_rustc, active_cargo = active_versions(root, rustc, cargo)
    active_tuple = parse_version(active_rustc, "rustc version")
    if active_tuple < declared_tuple:
        raise ToolchainError(f"active rustc {active_rustc} is older than declared MSRV {declared}")
    evidence = minimum_execution_evidence(root, declared)
    for relative, spec in MSRV_DOCUMENTS.items():
        check_msrv_document(root / relative, relative, declared, spec, recorded_evidence=evidence is not None)
    return {
        "declared": declared,
        "computed_floor": format_version(floor),
        "witnesses": witnesses,
        "active_rustc": active_rustc,
        "active_cargo": active_cargo,
        "minimum_exercised_by_active_toolchain": active_tuple == declared_tuple,
        "minimum_execution_evidence": evidence,
        "minimum_exercised_by_recorded_evidence": evidence is not None,
    }


def report_text(result: dict) -> str:
    witnesses = ", ".join(f"{name} {version} requires {floor}" for name, version, floor in result["witnesses"]) or "no dependency at the floor"
    if result["minimum_exercised_by_active_toolchain"]:
        minimum_note = "active rustc equals the declared minimum; exact-minimum behavior is exercised by the same verification run"
    elif result.get("minimum_execution_evidence"):
        minimum_note = "the active toolchain differs; recorded isolated-toolchain evidence shows rustc/cargo at the declared minimum passed the locked offline workspace tests (this check did not rerun them)"
    else:
        minimum_note = "the declared minimum is not the active toolchain; exact-minimum execution remains unverified here"
    return (f"Toolchain declaration check passed: Cargo.toml rust-version {result['declared']} equals computed floor "
            f"{result['computed_floor']} ({witnesses}); active rustc/cargo {result['active_rustc']}; {minimum_note}. "
            f"No toolchain was installed, downloaded or selected; {len(MSRV_DOCUMENTS)} toolchain-policy documents "
            "declare the same MSRV. Recorded verification versions are historical and need not match the active tools.")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify declared MSRV alignment without installing a toolchain.")
    parser.add_argument("--root", type=Path, default=ROOT, help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    try:
        result = validate(args.root)
    except ToolchainError as exc:
        print(f"Toolchain declaration check failed: {exc}", file=sys.stderr)
        return 1
    print(report_text(result))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
