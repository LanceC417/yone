#!/usr/bin/env python3
"""Offline release metadata checks for the Yone workspace.

This is a release-governance gate, not a cargo replacement. It verifies:
  * one canonical semantic version and SPDX license declaration in the
    workspace manifest, resolved across every workspace member;
  * Cargo.lock format 3/4 records for all and only workspace-local packages;
  * full MIT/Apache-2.0 texts, contribution/security files, and policy headings;
  * CHANGELOG headings, dates, categories, ordering, and workspace version;
  * optional --tag vMAJOR.MINOR.PATCH syntax and equality to the version.

`cargo test --workspace --locked` remains responsible for proving that the
lockfile resolves all third-party dependencies exactly. This script does not
execute builds, fetch network data, inspect Git history, or publish anything.
It uses only the Python 3.9+ standard library.
"""

from __future__ import annotations

import argparse
import datetime as dt
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple


ROOT = Path(__file__).resolve().parent.parent
WORKSPACE_LICENSE = "MIT OR Apache-2.0"
SEMVER_CORE = r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)"
SEMVER_RE = re.compile(SEMVER_CORE)
TAG_RE = re.compile(r"v" + SEMVER_CORE)
# Third-party Cargo packages may legitimately carry prerelease/build metadata.
CARGO_SEMVER_RE = re.compile(
    SEMVER_CORE + r"(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?"
)
CATEGORIES = ("Added", "Changed", "Deprecated", "Removed", "Fixed", "Security")
REQUIRED_POLICY_HEADINGS = (
    "Versioning policy",
    "Version bump rules",
    "Release checklist",
    "Automation boundaries",
)


class ReleaseError(ValueError):
    """Release metadata that cannot be parsed or does not satisfy policy."""


def _version_key(version: str) -> Tuple[int, int, int]:
    major, minor, patch = version.split(".")
    return int(major), int(minor), int(patch)


class _TomlSubset:
    """Small dependency-free TOML reader for Cargo manifests.

    Python 3.9 and 3.10 ship no tomllib, so this reader keeps results identical
    across supported Python versions. It supports the manifest constructs used
    by this workspace: tables, dotted keys, basic/literal strings, integers,
    booleans, arrays, and inline tables. Unsupported TOML is rejected explicitly.
    """

    def __init__(self, text: str, label: str) -> None:
        self.text = text
        self.label = label
        self.i = 0
        self.n = len(text)

    def _fail(self, message: str) -> None:
        line = self.text.count("\n", 0, self.i) + 1
        column = self.i - (self.text.rfind("\n", 0, self.i) + 1) + 1
        raise ReleaseError(f"{self.label}:{line}:{column}: {message}")

    def _skip(self) -> None:
        while self.i < self.n:
            ch = self.text[self.i]
            if ch in " \t\r\n":
                self.i += 1
            elif ch == "#":
                end = self.text.find("\n", self.i)
                self.i = self.n if end == -1 else end + 1
            else:
                return

    def _end_of_line(self) -> None:
        while self.i < self.n and self.text[self.i] in " \t\r":
            self.i += 1
        if self.i < self.n and self.text[self.i] == "#":
            end = self.text.find("\n", self.i)
            self.i = self.n if end == -1 else end + 1
            return
        if self.i < self.n:
            if self.text[self.i] == "\n":
                self.i += 1
                return
            self._fail("expected end of line after value")

    def _basic_string(self) -> str:
        if self.text.startswith('"""', self.i):
            self._fail("multi-line basic strings are unsupported by the manifest reader")
        self.i += 1
        out: List[str] = []
        escapes = {"b": "\b", "t": "\t", "n": "\n", "f": "\f", "r": "\r", '"': '"', "\\": "\\"}
        while self.i < self.n:
            ch = self.text[self.i]
            if ch == '"':
                self.i += 1
                return "".join(out)
            if ch in "\r\n":
                self._fail("unterminated basic string")
            if ch != "\\":
                out.append(ch)
                self.i += 1
                continue
            self.i += 1
            if self.i >= self.n:
                self._fail("unterminated escape sequence")
            esc = self.text[self.i]
            self.i += 1
            if esc in escapes:
                out.append(escapes[esc])
            elif esc in ("u", "U"):
                width = 4 if esc == "u" else 8
                digits = self.text[self.i:self.i + width]
                if len(digits) != width or not re.fullmatch(r"[0-9a-fA-F]+", digits):
                    self._fail("invalid Unicode escape")
                codepoint = int(digits, 16)
                if codepoint > 0x10FFFF or 0xD800 <= codepoint <= 0xDFFF:
                    self._fail("invalid Unicode scalar value")
                out.append(chr(codepoint))
                self.i += width
            else:
                self._fail(f"unsupported escape sequence: \\{esc}")
        self._fail("unterminated basic string")
        raise AssertionError("unreachable")

    def _literal_string(self) -> str:
        if self.text.startswith("'''", self.i):
            self._fail("multi-line literal strings are unsupported by the manifest reader")
        self.i += 1
        end = self.text.find("'", self.i)
        if end == -1:
            self._fail("unterminated literal string")
        value = self.text[self.i:end]
        if "\n" in value or "\r" in value:
            self._fail("newline in literal string")
        self.i = end + 1
        return value

    def _keys(self) -> List[str]:
        parts: List[str] = []
        while True:
            self._skip()
            if self.i >= self.n:
                self._fail("expected key")
            ch = self.text[self.i]
            if ch == '"':
                parts.append(self._basic_string())
            elif ch == "'":
                parts.append(self._literal_string())
            else:
                match = re.match(r"[A-Za-z0-9_-]+", self.text[self.i:])
                if match is None:
                    self._fail("expected key")
                parts.append(match.group(0))
                self.i += len(match.group(0))
            self._skip()
            if self.i < self.n and self.text[self.i] == ".":
                self.i += 1
                continue
            return parts

    @staticmethod
    def _assign(target: Dict[str, Any], keys: Sequence[str], value: Any) -> None:
        current = target
        for key in keys[:-1]:
            existing = current.get(key)
            if existing is None:
                existing = {}
                current[key] = existing
            if not isinstance(existing, dict):
                raise ReleaseError(f"key {key!r} redefines a non-table value")
            current = existing
        if keys[-1] in current:
            raise ReleaseError(f"duplicate key {keys[-1]!r}")
        current[keys[-1]] = value

    def _array(self) -> List[Any]:
        self.i += 1
        values: List[Any] = []
        while True:
            self._skip()
            if self.i >= self.n:
                self._fail("unterminated array")
            if self.text[self.i] == "]":
                self.i += 1
                return values
            values.append(self._value())
            self._skip()
            if self.i >= self.n:
                self._fail("unterminated array")
            if self.text[self.i] == ",":
                self.i += 1
                continue
            if self.text[self.i] == "]":
                self.i += 1
                return values
            self._fail("expected comma or closing bracket in array")

    def _inline_table(self) -> Dict[str, Any]:
        self.i += 1
        table: Dict[str, Any] = {}
        while True:
            self._skip()
            if self.i >= self.n:
                self._fail("unterminated inline table")
            if self.text[self.i] == "}":
                self.i += 1
                return table
            keys = self._keys()
            self._skip()
            if self.i >= self.n or self.text[self.i] != "=":
                self._fail("expected equals after inline-table key")
            self.i += 1
            value = self._value()
            try:
                self._assign(table, keys, value)
            except ReleaseError as exc:
                self._fail(str(exc))
            self._skip()
            if self.i < self.n and self.text[self.i] == ",":
                self.i += 1
                continue
            if self.i < self.n and self.text[self.i] == "}":
                self.i += 1
                return table
            self._fail("expected comma or closing brace in inline table")

    def _value(self) -> Any:
        self._skip()
        if self.i >= self.n:
            self._fail("expected value")
        ch = self.text[self.i]
        if ch == '"':
            return self._basic_string()
        if ch == "'":
            return self._literal_string()
        if ch == "[":
            return self._array()
        if ch == "{":
            return self._inline_table()
        start = self.i
        while self.i < self.n and self.text[self.i] not in " \t\r\n,]}#":
            self.i += 1
        token = self.text[start:self.i]
        if token == "true":
            return True
        if token == "false":
            return False
        if re.fullmatch(r"[+-]?(?:0|[1-9](?:_?[0-9])*)", token):
            return int(token.replace("_", ""))
        self._fail(f"unsupported value token {token!r}")

    def parse(self) -> Dict[str, Any]:
        root: Dict[str, Any] = {}
        current = root
        self._skip()
        while self.i < self.n:
            if self.text[self.i] == "[":
                self.i += 1
                array_table = self.i < self.n and self.text[self.i] == "["
                if array_table:
                    self.i += 1
                keys = self._keys()
                if self.i >= self.n or self.text[self.i] != "]":
                    self._fail("expected closing bracket after table name")
                self.i += 1
                if array_table:
                    if self.i >= self.n or self.text[self.i] != "]":
                        self._fail("expected closing double bracket after array-table name")
                    self.i += 1
                target = root
                for key in keys[:-1]:
                    existing = target.get(key)
                    if existing is None:
                        existing = {}
                        target[key] = existing
                    if not isinstance(existing, dict):
                        self._fail(f"table {key!r} redefines a non-table value")
                    target = existing
                if array_table:
                    existing = target.get(keys[-1])
                    if existing is None:
                        existing = []
                        target[keys[-1]] = existing
                    if not isinstance(existing, list):
                        self._fail(f"array table {keys[-1]!r} redefines a non-array value")
                    current = {}
                    existing.append(current)
                else:
                    existing = target.get(keys[-1])
                    if existing is None:
                        existing = {}
                        target[keys[-1]] = existing
                    if not isinstance(existing, dict):
                        self._fail(f"table {keys[-1]!r} redefines a non-table value")
                    current = existing
                self._end_of_line()
                continue
            keys = self._keys()
            if self.i >= self.n or self.text[self.i] != "=":
                self._fail("expected equals after key")
            self.i += 1
            value = self._value()
            try:
                self._assign(current, keys, value)
            except ReleaseError as exc:
                self._fail(str(exc))
            self._end_of_line()
            self._skip()
        return root


def load_toml_manifest(path: Path, label: str) -> Dict[str, Any]:
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as exc:
        raise ReleaseError(f"{label}: cannot read manifest: {exc}") from exc
    return _TomlSubset(text, label).parse()


@dataclass
class ChangelogEntry:
    heading: str
    kind: str
    version: Optional[str]
    date: Optional[str]
    categories: List[str] = field(default_factory=list)
    body: Dict[str, List[str]] = field(default_factory=dict)


def inspect_changelog(path: Path, label: str) -> Tuple[Optional[List[ChangelogEntry]], List[str]]:
    """Parse the documented changelog heading/category structure."""
    errors: List[str] = []
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as exc:
        return None, [f"{label}: cannot read changelog: {exc}"]
    entries: List[ChangelogEntry] = []
    current: Optional[ChangelogEntry] = None
    category: Optional[str] = None
    h1_count = 0
    fence: Optional[str] = None
    for number, raw in enumerate(text.splitlines(), 1):
        stripped = raw.lstrip()
        fence_match = re.match(r"(`{3,}|~{3,})", stripped)
        if fence_match:
            marker = fence_match.group(1)[0]
            if fence is None:
                fence = marker
            elif fence == marker:
                fence = None
            continue
        if fence is not None:
            continue
        if raw.startswith("# "):
            h1_count += 1
            if raw[2:].strip() == "":
                errors.append(f"{label}:{number}: empty heading")
            continue
        if raw.startswith("## "):
            category = None
            title = raw[3:].strip()
            if title == "[Unreleased]":
                current = ChangelogEntry(title, "unreleased", None, None)
            else:
                match = re.fullmatch(r"\[(" + SEMVER_CORE + r")\] - (Unreleased|[0-9]{4}-[0-9]{2}-[0-9]{2})", title)
                if match is None:
                    errors.append(f"{label}:{number}: heading {title!r} must be [Unreleased] or [X.Y.Z] - YYYY-MM-DD or Unreleased")
                    current = None
                    continue
                version, suffix = match.groups()
                if suffix == "Unreleased":
                    current = ChangelogEntry(title, "planned", version, None)
                else:
                    try:
                        dt.date.fromisoformat(suffix)
                    except ValueError:
                        errors.append(f"{label}:{number}: invalid calendar date {suffix!r}")
                    current = ChangelogEntry(title, "released", version, suffix)
            entries.append(current)
            continue
        if raw.startswith("### "):
            if current is None:
                errors.append(f"{label}:{number}: category heading without a recognized version entry")
                category = None
                continue
            name = raw[4:].strip()
            if name not in CATEGORIES:
                errors.append(f"{label}:{number}: unknown changelog category {name!r}; expected one of {CATEGORIES}")
                category = None
                continue
            if name in current.categories:
                errors.append(f"{label}:{number}: duplicate category {name!r} in [{current.heading}]")
                category = None
                continue
            current.categories.append(name)
            current.body[name] = []
            category = name
            continue
        if current is not None and category is not None:
            current.body[category].append(raw)
    if h1_count != 1:
        errors.append(f"{label}: expected exactly one level-1 title, found {h1_count}")
    unreleased = [entry for entry in entries if entry.kind == "unreleased"]
    if len(unreleased) != 1:
        errors.append(f"{label}: expected exactly one [Unreleased] entry, found {len(unreleased)}")
    elif entries[0] is not unreleased[0]:
        errors.append(f"{label}: [Unreleased] must be the first version section")
    for entry in entries:
        if not entry.categories:
            errors.append(f"{label}: [{entry.heading}] needs at least one recognized category heading")
            continue
        if entry.kind in ("unreleased", "planned"):
            missing = [name for name in CATEGORIES if name not in entry.categories]
            if missing:
                errors.append(f"{label}: [{entry.heading}] is missing placeholder categories: {missing}")
            elif entry.categories != list(CATEGORIES):
                errors.append(f"{label}: [{entry.heading}] categories must be in canonical order {list(CATEGORIES)}")
        if entry.kind == "released":
            visible = "\n".join(line for lines in entry.body.values() for line in lines)
            visible = re.sub(r"<!--.*?-->", "", visible, flags=re.S)
            if not any(re.match(r"\s*- \S", line) for line in visible.splitlines()):
                errors.append(f"{label}: [{entry.heading}] is dated as released but has no visible bullet content")
    seen_versions: Dict[str, str] = {}
    versioned: List[ChangelogEntry] = []
    for entry in entries:
        if entry.version is None:
            continue
        if entry.version in seen_versions:
            errors.append(f"{label}: version {entry.version} appears in both [{seen_versions[entry.version]}] and [{entry.heading}]")
        else:
            seen_versions[entry.version] = entry.heading
        versioned.append(entry)
    for older, newer in zip(versioned, versioned[1:]):
        assert older.version is not None and newer.version is not None
        if _version_key(older.version) <= _version_key(newer.version):
            errors.append(f"{label}: versions must be in newest-first order; [{older.version}] precedes [{newer.version}]")
    return entries, errors


def _read_required_text(root: Path, relative: str, errors: List[str]) -> Optional[str]:
    path = root / relative
    if not path.is_file():
        errors.append(f"{relative}: required release-governance file is missing")
        return None
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as exc:
        errors.append(f"{relative}: cannot read file: {exc}")
        return None
    if not text.strip():
        errors.append(f"{relative}: file is empty")
        return None
    return text


def _check_governance_files(root: Path, errors: List[str]) -> None:
    mit = _read_required_text(root, "LICENSE-MIT", errors)
    if mit is not None:
        if "MIT License" not in mit or "Permission is hereby granted, free of charge" not in mit:
            errors.append("LICENSE-MIT: expected the complete standard MIT License text")
        if not re.search(r"Copyright \(c\) [0-9]{4}(?:-[0-9]{4})? \S", mit):
            errors.append("LICENSE-MIT: copyright notice is missing or still a placeholder")
    apache = _read_required_text(root, "LICENSE-APACHE", errors)
    if apache is not None:
        for marker in ("Apache License", "Version 2.0, January 2004", "END OF TERMS AND CONDITIONS"):
            if marker not in apache:
                errors.append(f"LICENSE-APACHE: complete Apache-2.0 text is missing marker {marker!r}")
    for relative in ("SECURITY.md", "CONTRIBUTING.md", ".github/workflows/ci.yml", ".github/workflows/release.yml"):
        _read_required_text(root, relative, errors)
    policy = _read_required_text(root, ".github/RELEASING.md", errors)
    if policy is not None:
        normalized = policy.replace("\r\n", "\n")
        headings = {match.group(1).strip() for match in re.finditer(r"^## (.+)$", normalized, flags=re.M)}
        for heading in REQUIRED_POLICY_HEADINGS:
            if heading not in headings:
                errors.append(f".github/RELEASING.md: required section heading missing: ## {heading}")


def _read_lock(path: Path, label: str) -> Tuple[List[Dict[str, Any]], List[str]]:
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as exc:
        return [], [f"{label}: cannot read lockfile: {exc}"]
    errors: List[str] = []
    packages: List[Dict[str, Any]] = []
    current: Optional[Dict[str, Any]] = None
    lock_version: Optional[int] = None
    for number, raw in enumerate(text.splitlines(), 1):
        stripped = raw.strip()
        if not stripped or raw.lstrip().startswith("#"):
            continue
        if stripped == "[[package]]":
            current = {"_line": number}
            packages.append(current)
            continue
        if stripped.startswith("[["):
            errors.append(f"{label}:{number}: only [[package]] array tables are supported")
            current = None
            continue
        if stripped.startswith("["):
            current = None
            continue
        if current is None:
            match = re.fullmatch(r"version\s*=\s*([0-9]+)", stripped)
            if match:
                if lock_version is not None:
                    errors.append(f"{label}:{number}: duplicate lockfile format version")
                lock_version = int(match.group(1))
            continue
        match = re.fullmatch(r'(name|version|source)\s*=\s*"([^"\\]*)"', raw)
        if match:
            key, value = match.groups()
            if key in current:
                errors.append(f"{label}:{number}: duplicate {key} in package block starting at line {current['_line']}")
            current[key] = value
    if lock_version not in (3, 4):
        errors.append(f"{label}: expected Cargo.lock format version 3 or 4, found {lock_version!r}")
    for package in packages:
        missing = [key for key in ("name", "version") if not package.get(key)]
        if missing:
            errors.append(f"{label}:{package['_line']}: [[package]] is missing {missing}")
        if package.get("source") == "":
            errors.append(f"{label}:{package['_line']}: package source must be omitted or non-empty")
    return packages, errors


def validate(root: Path, tag: Optional[str] = None) -> Dict[str, Any]:
    """Return a summary for valid release metadata, or raise ReleaseError."""
    root = Path(root).resolve()
    errors: List[str] = []
    _check_governance_files(root, errors)

    root_data: Optional[Dict[str, Any]] = None
    try:
        root_data = load_toml_manifest(root / "Cargo.toml", "Cargo.toml")
    except ReleaseError as exc:
        errors.append(str(exc))

    workspace: Dict[str, Any] = {}
    workspace_package: Dict[str, Any] = {}
    if root_data is not None:
        raw_workspace = root_data.get("workspace")
        if not isinstance(raw_workspace, dict):
            errors.append("Cargo.toml: missing [workspace] table")
        else:
            workspace = raw_workspace
        raw_package = workspace.get("package")
        if not isinstance(raw_package, dict):
            errors.append("Cargo.toml: missing [workspace.package] table")
        else:
            workspace_package = raw_package

    workspace_version: Optional[str] = None
    raw_version = workspace_package.get("version")
    if not isinstance(raw_version, str):
        errors.append("Cargo.toml: [workspace.package].version must be a string")
    elif SEMVER_RE.fullmatch(raw_version) is None:
        errors.append(f"Cargo.toml: workspace version {raw_version!r} must be strict MAJOR.MINOR.PATCH without a v prefix, zero-padded identifiers, or suffixes")
    else:
        workspace_version = raw_version
    raw_license = workspace_package.get("license")
    if raw_license != WORKSPACE_LICENSE:
        errors.append(f"Cargo.toml: [workspace.package].license must be exactly {WORKSPACE_LICENSE!r}, got {raw_license!r}")

    member_names: List[str] = []
    member_dirs: List[Tuple[str, Path]] = []
    raw_members = workspace.get("members") if workspace else None
    if not isinstance(raw_members, list) or not raw_members:
        if workspace:
            errors.append("Cargo.toml: [workspace].members must be a non-empty array")
    else:
        seen_dirs: set[str] = set()
        for index, raw_member in enumerate(raw_members):
            label = f"Cargo.toml: workspace.members[{index}]"
            if not isinstance(raw_member, str) or not raw_member:
                errors.append(f"{label}: member path must be a non-empty string")
                continue
            relative = Path(raw_member)
            if relative.is_absolute() or ".." in relative.parts or "\\" in raw_member:
                errors.append(f"{label}: member path {raw_member!r} must be a normalized relative path inside the repository")
                continue
            normalized = relative.as_posix().rstrip("/")
            if normalized in seen_dirs:
                errors.append(f"{label}: duplicate member path {raw_member!r}")
                continue
            seen_dirs.add(normalized)
            member_dirs.append((normalized, root / relative))

    for directory, member_root in member_dirs:
        manifest_label = f"{directory}/Cargo.toml"
        manifest_path = (member_root / "Cargo.toml").resolve()
        try:
            manifest_path.relative_to(root)
        except ValueError:
            errors.append(f"{manifest_label}: member escapes the repository")
            continue
        try:
            data = load_toml_manifest(manifest_path, manifest_label)
        except ReleaseError as exc:
            errors.append(str(exc))
            continue
        package = data.get("package")
        if not isinstance(package, dict):
            errors.append(f"{manifest_label}: missing [package] table")
            continue
        name = package.get("name")
        if not isinstance(name, str) or not name:
            errors.append(f"{manifest_label}: [package].name must be a non-empty string")
            name = None
        else:
            member_names.append(name)
        for field_name, expected in (("version", workspace_version), ("license", WORKSPACE_LICENSE)):
            node = package.get(field_name)
            value: Any = None
            if isinstance(node, str):
                value = node
            elif isinstance(node, dict) and node.get("workspace") is True:
                value = expected
            else:
                errors.append(f"{manifest_label}: package.{field_name} must be a string or inherit with {field_name}.workspace = true")
                continue
            if value is not None and value != expected:
                errors.append(f"{manifest_label}: package.{field_name} resolves to {value!r}, expected {expected!r}")
            if field_name == "version" and isinstance(value, str) and SEMVER_RE.fullmatch(value) is None:
                errors.append(f"{manifest_label}: package.version {value!r} is not strict MAJOR.MINOR.PATCH")
    duplicate_names = sorted({name for name in member_names if member_names.count(name) > 1})
    for name in duplicate_names:
        errors.append(f"Cargo.toml: workspace member package name {name!r} is duplicated")
    if not member_dirs and workspace and isinstance(raw_members, list) and raw_members:
        errors.append("Cargo.toml: no readable workspace members")

    packages, lock_errors = _read_lock(root / "Cargo.lock", "Cargo.lock")
    errors.extend(lock_errors)
    if packages or not lock_errors:
        local_packages: Dict[str, List[Dict[str, Any]]] = {}
        external_seen: Dict[Tuple[str, str, str], int] = {}
        for package in packages:
            name = package.get("name")
            version = package.get("version")
            if not isinstance(name, str) or not isinstance(version, str):
                continue
            if "source" in package:
                key = (name, version, str(package["source"]))
                if key in external_seen:
                    errors.append(f"Cargo.lock:{package['_line']}: duplicate sourced package record {name} {version} (first at line {external_seen[key]})")
                else:
                    external_seen[key] = package["_line"]
                if CARGO_SEMVER_RE.fullmatch(version) is None:
                    errors.append(f"Cargo.lock:{package['_line']}: package {name} has an invalid semantic version {version!r}")
            else:
                local_packages.setdefault(name, []).append(package)
        expected_names = set(member_names)
        for name in sorted(expected_names):
            records = local_packages.get(name, [])
            if len(records) != 1:
                errors.append(f"Cargo.lock: expected exactly one workspace-local record for {name!r}, found {len(records)}")
                continue
            package = records[0]
            if workspace_version is not None and package.get("version") != workspace_version:
                errors.append(f"Cargo.lock:{package['_line']}: workspace package {name!r} has version {package.get('version')!r}, expected {workspace_version!r}")
        for name in sorted(local_packages):
            if name not in expected_names:
                for package in local_packages[name]:
                    errors.append(f"Cargo.lock:{package['_line']}: source-less package {name!r} is not a workspace member; update the lockfile")

    changelog: Optional[List[ChangelogEntry]] = None
    changelog_entries, changelog_errors = inspect_changelog(root / "CHANGELOG.md", "CHANGELOG.md")
    errors.extend(changelog_errors)
    changelog = changelog_entries
    translated = False
    zh_path = root / "CHANGELOG.zh-CN.md"
    if zh_path.is_file():
        zh_entries, zh_errors = inspect_changelog(zh_path, "CHANGELOG.zh-CN.md")
        errors.extend(zh_errors)
        if changelog is not None and zh_entries is not None:
            translated = True
            def signature(entries: Iterable[ChangelogEntry]) -> List[Tuple[Any, ...]]:
                return [(entry.kind, entry.version, entry.date, entry.heading, entry.categories) for entry in entries]
            if signature(changelog) != signature(zh_entries):
                errors.append("CHANGELOG.zh-CN.md: version headings, dates, kinds, or category structure differ from CHANGELOG.md")
    if changelog is not None and workspace_version is not None:
        released = [entry.version for entry in changelog if entry.kind == "released" and entry.version is not None]
        if workspace_version not in released:
            errors.append(f"CHANGELOG.md: missing a dated released entry for workspace version [{workspace_version}] - YYYY-MM-DD")
        elif _version_key(released[0]) != _version_key(workspace_version):
            errors.append(f"CHANGELOG.md: newest dated released entry is {released[0]}, expected workspace version {workspace_version}")

    if tag is not None:
        if TAG_RE.fullmatch(tag) is None:
            errors.append(f"tag {tag!r}: expected vMAJOR.MINOR.PATCH with no leading zeroes, prefixes, prerelease identifiers, or build metadata")
        elif workspace_version is not None and tag != "v" + workspace_version:
            errors.append(f"tag {tag!r}: does not match workspace version; expected v{workspace_version}")

    if errors:
        raise ReleaseError("\n".join(errors))
    assert changelog is not None and workspace_version is not None
    return {
        "workspace_version": workspace_version,
        "members": sorted(member_names),
        "released": [entry.version for entry in changelog if entry.kind == "released"],
        "planned": [entry.version for entry in changelog if entry.kind == "planned"],
        "translated": translated,
        "tag": tag,
    }


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Verify Yone release metadata without building or publishing.")
    parser.add_argument("--root", type=Path, default=ROOT, help="repository root to inspect (default: this script's parent workspace)")
    parser.add_argument("--tag", help="proposed release tag to verify as vMAJOR.MINOR.PATCH and match to the workspace version")
    args = parser.parse_args(argv)
    try:
        report = validate(args.root, tag=args.tag)
    except ReleaseError as exc:
        print("Release policy check FAILED:", file=sys.stderr)
        for problem in str(exc).splitlines():
            print(f"  - {problem}", file=sys.stderr)
        return 1
    planned = ", ".join(report["planned"]) or "none"
    translation = " + CHANGELOG.zh-CN.md structure" if report["translated"] else ""
    tag_note = f"; proposed tag {report['tag']} matches" if report["tag"] else ""
    print(f"Release policy check passed: workspace version {report['workspace_version']}{tag_note}; "
          f"{len(report['members'])} member crates and Cargo.lock agree; "
          f"CHANGELOG.md{translation} records released {report['released']} and planned draft(s) {planned}; "
          "MIT/Apache texts and governance policy present.")
    print("Scope: local metadata and documented structure only; does not prove legal validity, security, acceptance, or public release.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
