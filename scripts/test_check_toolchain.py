#!/usr/bin/env python3
"""Focused offline regression tests for scripts/check_toolchain.py."""
from __future__ import annotations

import io
import json
import os
import re
import stat
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import check_toolchain as checker


class Fixture:
    """Synthetic repository, metadata and fake tool binaries for unit tests."""

    def __init__(self, declared: str = "1.85", active_rustc: str = "1.98.1",
                 active_cargo: str | None = None, recorded: str = "1.95.0",
                 dependencies=None, cargo_fails: bool = False,
                 workspace_metadata_rust_version: str | None = None):
        self.declared = declared
        self.active_rustc = active_rustc
        self.active_cargo = active_rustc if active_cargo is None else active_cargo
        self.recorded = recorded
        self.dependencies = list([("tokio", "1.55.0", "1.85"), ("serde", "1.0.230", "1.71")]) if dependencies is None else list(dependencies)
        self.cargo_fails = cargo_fails
        self.workspace_metadata_rust_version = declared if workspace_metadata_rust_version is None else workspace_metadata_rust_version
        self._temp = tempfile.TemporaryDirectory(prefix="yone-toolchain-test-")
        self.root = Path(self._temp.name)
        self.repo = self.root / "repo"
        self.bin = self.root / "bin"
        self.repo.mkdir()
        self.bin.mkdir()
        self.cargo = self.bin / "cargo"
        self.rustc = self.bin / "rustc"
        self._write_fixture()

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, traceback):
        self.close()

    def close(self):
        self._temp.cleanup()

    @staticmethod
    def _write_executable(path: Path, text: str) -> None:
        path.write_text(text, encoding="utf-8")
        path.chmod(path.stat().st_mode | stat.S_IXUSR)

    def _write_fixture(self) -> None:
        (self.repo / "Cargo.toml").write_text("\n".join([
            "[workspace]",
            'members = ["crates/demo"]',
            'resolver = "2"',
            "",
            "[workspace.package]",
            f'rust-version = "{self.declared}"',
            'edition = "2021"',
            "",
        ]), encoding="utf-8")
        workspace_id = "path+file:///fixture/repo/crates/demo#0.1.0"
        packages = [{
            "id": workspace_id,
            "name": "demo",
            "version": "0.1.0",
            "rust_version": self.workspace_metadata_rust_version,
        }]
        for name, version, rust_version in self.dependencies:
            packages.append({
                "id": f"registry+https://fixture.invalid/{name}#{version}",
                "name": name,
                "version": version,
                "rust_version": rust_version,
            })
        metadata = {"packages": packages, "workspace_members": [workspace_id]}
        metadata_path = self.repo / "metadata.json"
        metadata_path.write_text(json.dumps(metadata), encoding="utf-8")
        rustc_script = "\n".join([
            "#!" + sys.executable,
            "import sys",
            f"VERSION = {self.active_rustc!r}",
            "args = sys.argv[1:]",
            "if args == ['--version']:",
            "    print(f'rustc {VERSION} (fake test toolchain)')",
            "elif args == ['-vV']:",
            "    print(f'rustc {VERSION} (fake test toolchain)')",
            "    print('release: ' + VERSION)",
            "    print('host: aarch64-unknown-test')",
            "else:",
            "    print('unexpected rustc arguments: ' + repr(args), file=sys.stderr)",
            "    sys.exit(64)",
            "",
        ])
        cargo_script = "\n".join([
            "#!" + sys.executable,
            "import json, sys",
            "from pathlib import Path",
            f"VERSION = {self.active_cargo!r}",
            f"METADATA = {str(metadata_path)!r}",
            f"FAIL = {self.cargo_fails!r}",
            "args = sys.argv[1:]",
            "if args == ['--version']:",
            "    print(f'cargo {VERSION} (fake test toolchain)')",
            "elif args and args[0] == 'metadata':",
            "    required = {'--locked', '--offline', '--format-version', '1', '--filter-platform', 'aarch64-unknown-test', '--manifest-path'}",
            "    if not required.issubset(args):",
            "        print('fake cargo refused metadata without offline locked host-filtered invocation', file=sys.stderr)",
            "        sys.exit(65)",
            "    pairs = {'--format-version': '1', '--filter-platform': 'aarch64-unknown-test'}",
            "    if any(flag not in args or args[args.index(flag) + 1] != value for flag, value in pairs.items()):",
            "        print('fake cargo refused malformed option values', file=sys.stderr)",
            "        sys.exit(65)",
            "    if FAIL:",
            "        print('error: the lock file needs to be updated', file=sys.stderr)",
            "        sys.exit(101)",
            "    print(json.dumps(json.loads(Path(METADATA).read_text(encoding='utf-8'))))",
            "else:",
            "    print('unexpected cargo arguments: ' + repr(args), file=sys.stderr)",
            "    sys.exit(64)",
            "",
        ])
        self._write_executable(self.rustc, rustc_script)
        self._write_executable(self.cargo, cargo_script)
        for relative in checker.MSRV_DOCUMENTS:
            self.write_document(relative, self.document_text(relative))

    def document_text(self, relative: str) -> str:
        spec = checker.MSRV_DOCUMENTS[relative]
        if spec["language"] == "en":
            if "toolchain_requirement" in spec["required_claims"]:
                return (f"Building and testing requires Cargo and Rust {self.declared} or later (edition 2021). "
                        f"The declared MSRV is Rust {self.declared}; {spec['unverified_marker']}. "
                        f"Recorded verification used rustc/cargo {self.recorded}.")
            return (f"The declared MSRV is Rust {self.declared}. "
                    "Exact execution on that minimum is unverified on this host. "
                    f"Recorded verification used rustc/cargo {self.recorded}.")
        if "toolchain_requirement" in spec["required_claims"]:
            return (f"构建与测试需要 Cargo 和 Rust {self.declared} 或更高版本（edition 2021）。"
                    f"声明的 MSRV 是 Rust {self.declared}；{spec['unverified_marker']}。"
                    f"记录的验证使用 rustc/cargo {self.recorded}。")
        return (f"声明的 MSRV 是 Rust {self.declared}。"
                "该最低版本的精确执行在本机未验证。"
                f"记录的验证使用 rustc/cargo {self.recorded}。")

    def document_path(self, relative: str) -> Path:
        return self.repo / relative

    def write_document(self, relative: str, text: str) -> None:
        path = self.document_path(relative)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")

    def read_document(self, relative: str) -> str:
        return self.document_path(relative).read_text(encoding="utf-8")

    def path_env(self) -> dict:
        return {"PATH": str(self.bin) + os.pathsep + os.environ.get("PATH", "")}

    def validate(self) -> dict:
        return checker.validate(self.repo, cargo=str(self.cargo), rustc=str(self.rustc))


class ToolchainValidationTests(unittest.TestCase):
    def test_active_newer_than_readme_history_passes_and_preserves_records(self):
        with Fixture(declared="1.85", active_rustc="1.98.1", active_cargo="1.98.1", recorded="1.95.0") as fixture:
            before = {relative: fixture.read_document(relative) for relative in checker.MSRV_DOCUMENTS}
            result = fixture.validate()
            after = {relative: fixture.read_document(relative) for relative in checker.MSRV_DOCUMENTS}
        self.assertEqual("1.85", result["declared"])
        self.assertEqual("1.85", result["computed_floor"])
        self.assertEqual([("tokio", "1.55.0", "1.85")], result["witnesses"])
        self.assertEqual("1.98.1", result["active_rustc"])
        self.assertEqual("1.98.1", result["active_cargo"])
        self.assertFalse(result["minimum_exercised_by_active_toolchain"])
        self.assertNotIn("observed_rustc", result)
        report = checker.report_text(result)
        self.assertIn("active rustc/cargo 1.98.1", report)
        self.assertIn("tokio 1.55.0 requires 1.85", report)
        self.assertIn("the declared minimum is not the active toolchain", report)
        self.assertIn("exact-minimum execution remains unverified here", report)
        self.assertIn("No toolchain was installed, downloaded or selected", report)
        self.assertIn("8 toolchain-policy documents declare the same MSRV", report)
        self.assertIn("Recorded verification versions are historical", report)
        self.assertEqual(before, after)
        for text in after.values():
            self.assertIn("rustc/cargo 1.95.0", text)

    def test_active_equal_to_declared_is_reported_as_exercised(self):
        with Fixture(active_rustc="1.85.0", active_cargo="1.85.0", recorded="1.95.0") as fixture:
            result = fixture.validate()
        self.assertTrue(result["minimum_exercised_by_active_toolchain"])
        self.assertEqual("1.85.0", result["active_rustc"])
        report = checker.report_text(result)
        self.assertIn("active rustc/cargo 1.85.0", report)
        self.assertIn("exact-minimum behavior is exercised by the same verification run", report)

    def test_declaration_below_dependency_floor_fails(self):
        with Fixture(declared="1.80") as fixture:
            with self.assertRaisesRegex(checker.ToolchainError, r"declared MSRV 1\.80 is below required 1\.85 from locked dependencies/source features"):
                fixture.validate()

    def test_declaration_above_computed_minimum_fails(self):
        with Fixture(declared="1.86") as fixture:
            with self.assertRaisesRegex(checker.ToolchainError, r"declared MSRV 1\.86 is above computed minimum 1\.85; align Cargo\.toml or the documented requirement policy"):
                fixture.validate()

    def test_newer_locked_dependency_raises_required_floor(self):
        dependencies = [("tokio", "1.55.0", "1.85"), ("indexmap", "2.15.0", "1.87")]
        with Fixture(declared="1.85", dependencies=dependencies) as fixture:
            with self.assertRaisesRegex(checker.ToolchainError, r"declared MSRV 1\.85 is below required 1\.87 from locked dependencies/source features"):
                fixture.validate()

    def test_equal_highest_dependency_witnesses_are_all_reported(self):
        dependencies = [("tokio", "1.55.0", "1.85"), ("alpha", "1.0.0", "1.87"), ("beta", "2.0.0", "1.87")]
        with Fixture(declared="1.87", active_rustc="1.98.1", dependencies=dependencies) as fixture:
            result = fixture.validate()
        self.assertEqual("1.87", result["computed_floor"])
        self.assertEqual([("alpha", "1.0.0", "1.87"), ("beta", "2.0.0", "1.87")], result["witnesses"])
        report = checker.report_text(result)
        self.assertIn("alpha 1.0.0 requires 1.87, beta 2.0.0 requires 1.87", report)

    def test_source_feature_floor_applies_with_old_dependencies(self):
        dependencies = [("serde", "1.0.230", "1.71")]
        with Fixture(declared="1.85", dependencies=dependencies) as fixture:
            result = fixture.validate()
        self.assertEqual("1.85", result["computed_floor"])
        self.assertEqual([], result["witnesses"])
        self.assertIn("no dependency at the floor", checker.report_text(result))
        with Fixture(declared="1.84", dependencies=dependencies) as fixture:
            with self.assertRaisesRegex(checker.ToolchainError, r"declared MSRV 1\.84 is below required 1\.85"):
                fixture.validate()

    def test_workspace_package_mismatch_and_missing_declaration_fail(self):
        with Fixture(declared="1.85", workspace_metadata_rust_version="1.80") as fixture:
            with self.assertRaisesRegex(checker.ToolchainError, r"workspace package demo metadata rust_version '1\.80' differs from Cargo\.toml '1\.85'"):
                fixture.validate()
        self.assertEqual("1.85", checker.workspace_rust_version('[package]\nrust-version = "1.70"\n[workspace.package]\nrust-version = "1.85" # comment\n'))
        for text in ['[workspace.package]\nedition = "2021"\n',
                     '[workspace.package]\nrust-version = "1.85"\nrust-version = "1.85"\n']:
            with self.subTest(text=text):
                with self.assertRaisesRegex(checker.ToolchainError, r"exactly one \[workspace\.package\] rust-version"):
                    checker.workspace_rust_version(text)

    def test_version_parser_rejects_ranges_and_nonstable_forms(self):
        self.assertEqual((1, 85, 0), checker.parse_version("1.85"))
        self.assertEqual((1, 85, 3), checker.parse_version("1.85.3"))
        for bad in ["1", "1.85.*", "^1.85", ">=1.85", "1.85-beta", "1.85.0-beta.1",
                    "1.85.0+build", "1.85, <2", ""]:
            with self.subTest(bad=bad):
                with self.assertRaises(checker.ToolchainError):
                    checker.parse_version(bad)

    def test_active_toolchain_older_than_declared_fails(self):
        for old_version in ["1.84.9", "1.84.0", "1.80.0"]:
            with self.subTest(old_version=old_version):
                with Fixture(declared="1.85", active_rustc=old_version) as fixture:
                    with self.assertRaisesRegex(checker.ToolchainError, r"active rustc " + re.escape(old_version) + r" is older than declared MSRV 1\.85"):
                        fixture.validate()

    def test_rustc_cargo_mismatch_fails(self):
        with Fixture(active_rustc="1.98.1", active_cargo="1.95.0") as fixture:
            with self.assertRaisesRegex(checker.ToolchainError, r"active rustc 1\.98\.1 and cargo 1\.95\.0 differ; record a coherent verification toolchain"):
                fixture.validate()

    def test_stale_msrv_claim_is_rejected_in_every_policy_document(self):
        for relative in checker.MSRV_DOCUMENTS:
            with self.subTest(relative=relative):
                with Fixture(declared="1.85") as fixture:
                    original = fixture.read_document(relative)
                    self.assertIn("Rust 1.85", original)
                    fixture.write_document(relative, original.replace("Rust 1.85", "Rust 1.84"))
                    with self.assertRaisesRegex(checker.ToolchainError, re.escape(relative) + r": MSRV claim '[^']+' names Rust 1\.84, expected 1\.85 from Cargo\.toml"):
                        fixture.validate()

    def test_missing_msrv_claim_is_rejected_in_every_policy_document(self):
        for relative, spec in checker.MSRV_DOCUMENTS.items():
            with self.subTest(relative=relative):
                with Fixture(declared="1.85") as fixture:
                    original = fixture.read_document(relative)
                    if spec["language"] == "en":
                        needle = "The declared MSRV is Rust 1.85"
                        replacement = "The declared MSRV is documented elsewhere"
                    else:
                        needle = "声明的 MSRV 是 Rust 1.85"
                        replacement = "声明的 MSRV 见别处"
                    self.assertIn(needle, original)
                    fixture.write_document(relative, original.replace(needle, replacement))
                    with self.assertRaisesRegex(checker.ToolchainError, re.escape(relative) + r": missing MSRV claim 'declared_minimum' naming Rust 1\.85"):
                        fixture.validate()

    def test_readme_requirement_sentence_must_also_match_declared_msrv(self):
        for relative, old, new in [
            ("README.md", "Rust 1.85 or later", "Rust 1.84 or later"),
            ("README.zh-CN.md", "Rust 1.85 或更高版本", "Rust 1.84 或更高版本"),
        ]:
            with self.subTest(relative=relative):
                with Fixture(declared="1.85") as fixture:
                    original = fixture.read_document(relative)
                    self.assertIn(old, original)
                    fixture.write_document(relative, original.replace(old, new))
                    with self.assertRaisesRegex(checker.ToolchainError, re.escape(relative) + r": MSRV claim 'toolchain_requirement' names Rust 1\.84, expected 1\.85"):
                        fixture.validate()

    def test_contradictory_extra_msrv_claim_is_rejected(self):
        for relative, spec in checker.MSRV_DOCUMENTS.items():
            with self.subTest(relative=relative):
                with Fixture(declared="1.85") as fixture:
                    extra = "The declared MSRV is Rust 1.84." if spec["language"] == "en" else "声明的 MSRV 是 Rust 1.84。"
                    fixture.write_document(relative, fixture.read_document(relative) + "\n" + extra + "\n")
                    with self.assertRaisesRegex(checker.ToolchainError, re.escape(relative) + r": MSRV claim 'declared_minimum' names Rust 1\.84, expected 1\.85"):
                        fixture.validate()

    def test_missing_policy_document_file_is_rejected(self):
        for relative in checker.MSRV_DOCUMENTS:
            with self.subTest(relative=relative):
                with Fixture(declared="1.85") as fixture:
                    fixture.document_path(relative).unlink()
                    with self.assertRaisesRegex(checker.ToolchainError, r"missing required toolchain-policy document: " + re.escape(relative)):
                        fixture.validate()

    def test_readme_unverified_disclosure_is_required_in_both_languages(self):
        for relative in ["README.md", "README.zh-CN.md"]:
            with self.subTest(relative=relative):
                with Fixture(declared="1.85") as fixture:
                    marker = checker.MSRV_DOCUMENTS[relative]["unverified_marker"]
                    original = fixture.read_document(relative)
                    self.assertIn(marker, original)
                    fixture.write_document(relative, original.replace(marker, "verification completed"))
                    with self.assertRaisesRegex(checker.ToolchainError, re.escape(relative) + r": missing unverified-minimum disclosure"):
                        fixture.validate()

    def test_workspace_source_binding_covers_manifests_lock_and_every_crate_file(self):
        with tempfile.TemporaryDirectory(prefix="yone-source-binding-") as directory:
            root = Path(directory)
            (root / "Cargo.toml").write_text("[workspace]\n", encoding="utf-8")
            (root / "Cargo.lock").write_text("version = 3\n", encoding="utf-8")
            source = root / "crates" / "demo" / "src" / "main.rs"
            source.parent.mkdir(parents=True)
            source.write_text("fn main() {}\n", encoding="utf-8")
            initial = checker.workspace_source_sha256(root)
            self.assertRegex(initial, r"^[0-9a-f]{64}$")
            self.assertEqual(initial, checker.workspace_source_sha256(root))
            source.write_text("fn main() { let _ = 1; }\n", encoding="utf-8")
            edited = checker.workspace_source_sha256(root)
            self.assertNotEqual(initial, edited)
            (source.parent / "extra.rs").write_text("", encoding="utf-8")
            added = checker.workspace_source_sha256(root)
            self.assertNotEqual(edited, added)
            (root / "Cargo.lock").write_text("version = 4\n", encoding="utf-8")
            self.assertNotEqual(added, checker.workspace_source_sha256(root))
            (root / "crates" / "demo" / "src" / "escape").symlink_to(source)
            with self.assertRaisesRegex(checker.ToolchainError, "cannot bind MSRV evidence across symlink"):
                checker.workspace_source_sha256(root)

    def test_recorded_msrv_evidence_requires_matching_source_binding(self):
        with tempfile.TemporaryDirectory(prefix="yone-msrv-binding-") as directory:
            root = Path(directory)
            (root / "Cargo.toml").write_text("[workspace]\n", encoding="utf-8")
            (root / "Cargo.lock").write_text("version = 3\n", encoding="utf-8")
            crate = root / "crates" / "demo" / "src"
            crate.mkdir(parents=True)
            source = crate / "lib.rs"
            source.write_text("pub fn value() -> i32 { 1 }\n", encoding="utf-8")
            record_path = root / checker.MSRV_EVIDENCE_PATH
            record_path.parent.mkdir(parents=True)
            record = {
                "schema": "yone.q0.msrv-execution.v1", "declared_msrv": "1.88",
                "rustc": "rustc 1.88.0 (6b00bc388 2025-06-23)",
                "cargo": "cargo 1.88.0 (873a06493 2025-05-10)",
                "command": "cargo test --workspace --locked --offline", "network_mode": "offline",
                "status": "passed", "exit_code": 0, "totals": {"passed": 567, "failed": 0, "ignored": 0},
                "source_binding": {"algorithm": checker.SOURCE_BINDING_ALGORITHM, "sha256": checker.workspace_source_sha256(root)},
            }
            record_path.write_text(json.dumps(record), encoding="utf-8")
            evidence = checker.minimum_execution_evidence(root, "1.88")
            self.assertEqual(567, evidence["passed"])
            source.write_text("pub fn value() -> i32 { 2 }\n", encoding="utf-8")
            with self.assertRaisesRegex(checker.ToolchainError, "source binding does not match the current workspace"):
                checker.minimum_execution_evidence(root, "1.88")
            record["source_binding"]["sha256"] = checker.workspace_source_sha256(root)
            del record["source_binding"]["algorithm"]
            record_path.write_text(json.dumps(record), encoding="utf-8")
            with self.assertRaisesRegex(checker.ToolchainError, "lacks a supported source binding"):
                checker.minimum_execution_evidence(root, "1.88")

    def test_metadata_failure_is_reported_without_traceback(self):
        with Fixture(cargo_fails=True) as fixture:
            with self.assertRaisesRegex(checker.ToolchainError, r"command failed \(101\).*lock file needs to be updated"):
                fixture.validate()

    def test_cli_uses_path_tools_and_reports_actual_active_versions(self):
        with Fixture(active_rustc="1.98.1", active_cargo="1.98.1", recorded="1.95.0") as fixture:
            stdout, stderr = io.StringIO(), io.StringIO()
            with mock.patch.dict(os.environ, fixture.path_env()):
                with redirect_stdout(stdout), redirect_stderr(stderr):
                    code = checker.main(["--root", str(fixture.repo)])
        self.assertEqual(0, code)
        self.assertEqual("", stderr.getvalue())
        output = stdout.getvalue()
        self.assertIn("Toolchain declaration check passed", output)
        self.assertIn("active rustc/cargo 1.98.1", output)
        self.assertIn("8 toolchain-policy documents declare the same MSRV", output)
        self.assertIn("Recorded verification versions are historical", output)

    def test_cli_metadata_failure_is_concise_on_stderr(self):
        with Fixture(cargo_fails=True) as fixture:
            stdout, stderr = io.StringIO(), io.StringIO()
            with mock.patch.dict(os.environ, fixture.path_env()):
                with redirect_stdout(stdout), redirect_stderr(stderr):
                    code = checker.main(["--root", str(fixture.repo)])
        self.assertEqual(1, code)
        self.assertEqual("", stdout.getvalue())
        error = stderr.getvalue()
        self.assertIn("Toolchain declaration check failed", error)
        self.assertRegex(error, r"command failed \(101\).*lock file needs to be updated")
        self.assertNotIn("Traceback", error)


class CurrentRepositoryTests(unittest.TestCase):
    def test_repository_declaration_matches_locked_metadata_and_policy_documents(self):
        result = checker.validate(checker.ROOT)
        self.assertEqual("1.88", result["declared"])
        self.assertEqual("1.88", result["computed_floor"])
        self.assertEqual([
            ("icu_collections", "2.4.0", "1.88"),
            ("icu_locale_core", "2.4.0", "1.88"),
            ("icu_normalizer", "2.4.0", "1.88"),
            ("icu_normalizer_data", "2.4.0", "1.88"),
            ("icu_properties", "2.4.0", "1.88"),
            ("icu_properties_data", "2.4.0", "1.88"),
            ("icu_provider", "2.4.0", "1.88"),
            ("sha2", "0.11.3", "1.88"),
        ], result["witnesses"])
        active_rustc = checker.parse_version(result["active_rustc"], "active rustc")
        active_cargo = checker.parse_version(result["active_cargo"], "active cargo")
        self.assertGreaterEqual(active_rustc, (1, 88, 0))
        self.assertEqual(active_rustc, active_cargo)
        self.assertEqual(active_rustc == (1, 88, 0), result["minimum_exercised_by_active_toolchain"])
        self.assertTrue(result["minimum_exercised_by_recorded_evidence"])
        # The recorded totals move whenever the evidence is regenerated, so the
        # expectation is derived from the checked-in record instead of a literal.
        record = json.loads((checker.ROOT / checker.MSRV_EVIDENCE_PATH).read_text(encoding="utf-8"))
        self.assertEqual({
            "path": "reports/msrv-1.88-execution.json",
            "rustc": record["rustc"],
            "cargo": record["cargo"],
            "passed": record["totals"]["passed"],
        }, result["minimum_execution_evidence"])
        self.assertGreater(record["totals"]["passed"], 0)
        self.assertEqual(record["totals"]["failed"], 0)
        self.assertIn("files", record["source_binding"], "recorded evidence must carry per-file identity")
        # A record whose own totals were edited after the run is rejected, not
        # accepted because the self-test reads the same edited file.
        tampered = json.loads((checker.ROOT / checker.MSRV_EVIDENCE_PATH).read_text(encoding="utf-8"))
        tampered["totals"]["passed"] = tampered["totals"]["passed"] + 1
        evidence_path = checker.ROOT / checker.MSRV_EVIDENCE_PATH
        original = evidence_path.read_text(encoding="utf-8")
        evidence_path.write_text(json.dumps(tampered), encoding="utf-8")
        try:
            with self.assertRaisesRegex(checker.ToolchainError, "disagree with its own per-package totals"):
                checker.minimum_execution_evidence(checker.ROOT, "1.88")
        finally:
            evidence_path.write_text(original, encoding="utf-8")
        report = checker.report_text(result)
        if active_rustc == (1, 88, 0):
            self.assertIn("exact-minimum behavior is exercised by the same verification run", report)
            self.assertNotIn("exact-minimum execution remains unverified here", report)
        else:
            self.assertIn("recorded isolated-toolchain evidence", report)
            self.assertIn("this check did not rerun them", report)
        self.assertIn(f"active rustc/cargo {result['active_rustc']}", report)
        self.assertIn("8 toolchain-policy documents declare the same MSRV", report)
        self.assertEqual(8, len(checker.MSRV_DOCUMENTS))

    def test_repository_policy_documents_retain_recorded_verification_history(self):
        for relative in checker.MSRV_DOCUMENTS:
            with self.subTest(relative=relative):
                text = (checker.ROOT / relative).read_text(encoding="utf-8")
                self.assertIn("rustc/cargo 1.95.0", text)


if __name__ == "__main__":
    unittest.main(verbosity=2)


class SourceBindingDriftTests(unittest.TestCase):
    """Per-file identity drift classification for recorded MSRV evidence."""

    @staticmethod
    def _root(directory: str) -> tuple[Path, Path]:
        root = Path(directory)
        (root / "Cargo.toml").write_text("[workspace]\n", encoding="utf-8")
        (root / "Cargo.lock").write_text("version = 3\n", encoding="utf-8")
        crate = root / "crates" / "demo" / "src"
        crate.mkdir(parents=True)
        (crate / "lib.rs").write_text("pub fn value() -> i32 { 1 }\n", encoding="utf-8")
        return root, crate

    @staticmethod
    def _write_record(root: Path, binding: dict) -> None:
        record = {
            "schema": "yone.q0.msrv-execution.v1",
            "declared_msrv": "1.88",
            "rustc": "rustc 1.88.0 (6b00bc388 2025-06-23)",
            "cargo": "cargo 1.88.0 (873a06493 2025-05-10)",
            "command": "cargo test --workspace --locked --offline",
            "network_mode": "offline",
            "status": "passed",
            "exit_code": 0,
            "totals": {"passed": 826, "failed": 0, "ignored": 0},
            "source_binding": binding,
        }
        path = root / checker.MSRV_EVIDENCE_PATH
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(record), encoding="utf-8")

    def _binding(self, root: Path) -> dict:
        manifest = checker.workspace_source_manifest(root)
        return {
            "algorithm": checker.SOURCE_BINDING_ALGORITHM,
            "sha256": checker.manifest_sha256(manifest),
            "files": manifest,
        }

    def test_fresh_per_file_binding_is_accepted(self):
        with tempfile.TemporaryDirectory(prefix="yone-drift-fresh-") as directory:
            root, _ = self._root(directory)
            self._write_record(root, self._binding(root))
            evidence = checker.minimum_execution_evidence(root, "1.88")
            self.assertEqual(826, evidence["passed"])

    def test_changed_existing_file_is_classified(self):
        with tempfile.TemporaryDirectory(prefix="yone-drift-changed-") as directory:
            root, crate = self._root(directory)
            self._write_record(root, self._binding(root))
            (crate / "lib.rs").write_text("pub fn value() -> i32 { 2 }\n", encoding="utf-8")
            with self.assertRaisesRegex(checker.ToolchainError, r"does not match the current workspace: 0 added, 0 removed, 1 changed"):
                checker.minimum_execution_evidence(root, "1.88")

    def test_added_file_is_classified(self):
        with tempfile.TemporaryDirectory(prefix="yone-drift-added-") as directory:
            root, crate = self._root(directory)
            self._write_record(root, self._binding(root))
            (crate / "extra.rs").write_text("pub fn extra() {}\n", encoding="utf-8")
            with self.assertRaisesRegex(checker.ToolchainError, r"1 added, 0 removed, 0 changed"):
                checker.minimum_execution_evidence(root, "1.88")

    def test_missing_file_is_classified(self):
        with tempfile.TemporaryDirectory(prefix="yone-drift-removed-") as directory:
            root, crate = self._root(directory)
            self._write_record(root, self._binding(root))
            (crate / "lib.rs").unlink()
            with self.assertRaisesRegex(checker.ToolchainError, r"0 added, 1 removed, 0 changed"):
                checker.minimum_execution_evidence(root, "1.88")

    def test_historical_valid_but_stale_record_is_rejected(self):
        with tempfile.TemporaryDirectory(prefix="yone-drift-stale-") as directory:
            root, crate = self._root(directory)
            binding = self._binding(root)
            self._write_record(root, binding)
            # The record was valid when written; the tree then moved on in two
            # independent ways.
            (crate / "lib.rs").write_text("pub fn value() -> i32 { 3 }\n", encoding="utf-8")
            (crate / "later.rs").write_text("pub fn later() {}\n", encoding="utf-8")
            with self.assertRaisesRegex(checker.ToolchainError, r"1 added, 0 removed, 1 changed"):
                checker.minimum_execution_evidence(root, "1.88")

    def test_tampered_file_list_is_rejected(self):
        with tempfile.TemporaryDirectory(prefix="yone-drift-tampered-") as directory:
            root, _ = self._root(directory)
            binding = self._binding(root)
            binding["files"][-1]["sha256"] = "0" * 64
            self._write_record(root, binding)
            with self.assertRaisesRegex(checker.ToolchainError, "internally inconsistent"):
                checker.minimum_execution_evidence(root, "1.88")

    def test_malformed_file_list_is_rejected(self):
        with tempfile.TemporaryDirectory(prefix="yone-drift-malformed-") as directory:
            root, _ = self._root(directory)
            binding = self._binding(root)
            binding["files"] = [{"path": "Cargo.toml"}]
            self._write_record(root, binding)
            with self.assertRaisesRegex(checker.ToolchainError, "malformed source binding file list"):
                checker.minimum_execution_evidence(root, "1.88")

    def test_aggregate_only_record_cannot_classify_drift_but_still_fails(self):
        with tempfile.TemporaryDirectory(prefix="yone-drift-aggregate-") as directory:
            root, crate = self._root(directory)
            self._write_record(root, {
                "algorithm": checker.SOURCE_BINDING_ALGORITHM,
                "sha256": checker.workspace_source_sha256(root),
            })
            checker.minimum_execution_evidence(root, "1.88")
            (crate / "lib.rs").write_text("pub fn value() -> i32 { 4 }\n", encoding="utf-8")
            with self.assertRaisesRegex(checker.ToolchainError, "aggregate-only binding"):
                checker.minimum_execution_evidence(root, "1.88")
