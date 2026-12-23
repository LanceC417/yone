#!/usr/bin/env python3
"""Self-tests for the offline release-governance checker (stdlib only)."""

from __future__ import annotations

import io
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check_release as release  # noqa: E402


def write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def make_changelog(language: str) -> str:
    if language == "en":
        title = "# Changelog"
        planned_comment = "<!-- fixture draft addition -->"
    else:
        title = "# 变更日志"
        planned_comment = "<!-- 中文草稿新增 -->"
    lines = [
        title,
        "",
        "## [Unreleased]",
        "",
    ]
    for category in release.CATEGORIES:
        lines.extend([f"### {category}", f"<!-- fixture unreleased {category} -->", ""])
    lines.extend(["## [0.2.0] - Unreleased", "", "> Fixture planning draft only.", ""])
    for category in release.CATEGORIES:
        comment = planned_comment if category == "Added" else f"<!-- fixture draft {category} -->"
        lines.extend([f"### {category}", comment, ""])
    lines.extend(["## [0.1.0] - 2026-12-23", "", "Fixture dated baseline.", "", "### Added"])
    if language == "en":
        lines.extend(["- Fixture baseline capability.", "", "### Security", "- No audit is claimed.", ""])
    else:
        lines.extend(["- 测试基线能力。", "", "### Security", "- 不声称已审计。", ""])
    return "\n".join(lines)


class ReleaseCheckerTests(unittest.TestCase):
    def setUp(self) -> None:
        self._temp = tempfile.TemporaryDirectory(prefix="yone-release-policy-")
        self.addCleanup(self._temp.cleanup)
        self.repo = Path(self._temp.name)
        self._write_valid_fixture()

    def _write_valid_fixture(self) -> None:
        write_text(self.repo / "Cargo.toml", "\n".join([
            "# Fixture virtual workspace.",
            "[workspace]",
            'resolver = "2"',
            "members = [",
            '    "crates/yone-a", # trailing comment',
            '    "crates/yone-b",',
            "]",
            "",
            "[workspace.package]",
            'version = "0.1.0"',
            'license = "MIT OR Apache-2.0"',
            'edition = "2021"',
            "",
            "[workspace.dependencies]",
            'serde = { version = "1", features = ["derive",], optional = false }',
            "",
        ]))
        for suffix in ("a", "b"):
            write_text(self.repo / "crates" / ("yone-" + suffix) / "Cargo.toml", "\n".join([
                "[package]",
                f'name = "yone-{suffix}"',
                "version.workspace = true",
                "license.workspace = true",
                "edition.workspace = true",
                "",
                "[package.metadata.fixture]",
                "enabled = true",
                "",
            ]))
        write_text(self.repo / "Cargo.lock", "\n".join([
            "# Fixture lockfile.",
            "version = 3",
            "",
            "[[package]]",
            'name = "third-party"',
            'version = "2.0.0+fixture.build"',
            'source = "registry+https://github.com/rust-lang/crates.io-index"',
            'checksum = "fixture"',
            "",
            "[[package]]",
            'name = "yone-a"',
            'version = "0.1.0"',
            "dependencies = [",
            ' "third-party",',
            "]",
            "",
            "[[package]]",
            'name = "yone-b"',
            'version = "0.1.0"',
            "",
        ]))
        write_text(self.repo / "CHANGELOG.md", make_changelog("en"))
        write_text(self.repo / "CHANGELOG.zh-CN.md", make_changelog("zh"))
        write_text(self.repo / "LICENSE-MIT", "MIT License\n\nCopyright (c) 2026 Yone contributors\n\nPermission is hereby granted, free of charge, to any person obtaining a copy.\n")
        write_text(self.repo / "LICENSE-APACHE", "Apache License\nVersion 2.0, January 2004\nEND OF TERMS AND CONDITIONS\n")
        write_text(self.repo / "SECURITY.md", "# Security\nFixture policy.\n")
        write_text(self.repo / "CONTRIBUTING.md", "# Contributing\nFixture policy.\n")
        write_text(
            self.repo / ".github" / "RELEASING.md",
            "# Policy\n" + "".join(f"\n## {heading}\n\nFixture.\n" for heading in release.REQUIRED_POLICY_HEADINGS),
        )
        write_text(self.repo / ".github" / "workflows" / "ci.yml", "name: Fixture CI\n")
        write_text(self.repo / ".github" / "workflows" / "release.yml", "name: Fixture release draft\n")

    def assert_fails(self, needle: str, tag: str | None = None) -> None:
        with self.assertRaises(release.ReleaseError) as caught:
            release.validate(self.repo, tag=tag)
        self.assertIn(needle, str(caught.exception))

    def replace_both(self, old: str, new: str) -> None:
        for name in ("CHANGELOG.md", "CHANGELOG.zh-CN.md"):
            path = self.repo / name
            text = path.read_text(encoding="utf-8")
            self.assertIn(old, text)
            path.write_text(text.replace(old, new), encoding="utf-8")

    def bump_workspace_and_local_locks(self, new: str) -> None:
        cargo = self.repo / "Cargo.toml"
        cargo.write_text(cargo.read_text(encoding="utf-8").replace('version = "0.1.0"', f'version = "{new}"'), encoding="utf-8")
        lock = self.repo / "Cargo.lock"
        lock.write_text(lock.read_text(encoding="utf-8").replace('version = "0.1.0"', f'version = "{new}"'), encoding="utf-8")

    def test_valid_fixture_passes_with_matching_tag(self) -> None:
        report = release.validate(self.repo, tag="v0.1.0")
        self.assertEqual(report["workspace_version"], "0.1.0")
        self.assertEqual(report["members"], ["yone-a", "yone-b"])
        self.assertEqual(report["released"], ["0.1.0"])
        self.assertEqual(report["planned"], ["0.2.0"])
        self.assertTrue(report["translated"])

    def test_real_repository_metadata_and_draft_structure(self) -> None:
        # The workspace advances between releases; the real-repository smoke
        # test follows its declared version instead of pinning a past tag.
        manifest = release.load_toml_manifest(release.ROOT / "Cargo.toml", "Cargo.toml")
        version = manifest["workspace"]["package"]["version"]
        report = release.validate(release.ROOT, tag=f"v{version}")
        self.assertEqual(report["workspace_version"], version)
        self.assertEqual(report["tag"], f"v{version}")
        self.assertEqual(report["members"], sorted(report["members"]))
        self.assertTrue({"yone-cli", "yone-core", "yone-ffi", "yone-runtime", "yone-testkit"}.issubset(set(report["members"])))
        self.assertEqual(report["released"][0], version)
        self.assertIn("0.1.0", report["released"])  # historical tag/version retained
        self.assertIsInstance(report["planned"], list)
        self.assertNotIn(version, report["planned"])
        self.assertTrue(report["translated"])

    def test_cli_returns_zero_for_success_and_one_for_failure(self) -> None:
        stdout, stderr = io.StringIO(), io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            code = release.main(["--root", str(self.repo), "--tag", "v0.1.0"])
        self.assertEqual(code, 0)
        self.assertIn("Release policy check passed", stdout.getvalue())
        self.assertIn("does not prove legal validity", stdout.getvalue())
        stdout, stderr = io.StringIO(), io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            code = release.main(["--root", str(self.repo), "--tag", "v0.2.0"])
        self.assertEqual(code, 1)
        self.assertIn("FAILED", stderr.getvalue())
        self.assertIn("does not match workspace version", stderr.getvalue())

    def test_tag_format_is_strict_and_matches_version(self) -> None:
        for bad in ("0.1.0", "v0.1", "v0.1.0.0", "v01.1.0", "v0.01.0", "v0.1.00", "v0.1.0-rc.1", "v0.1.0+build", "V0.1.0", "v0.1.0\n"):
            with self.subTest(tag=bad):
                self.assert_fails("expected vMAJOR.MINOR.PATCH", tag=bad)
        self.assert_fails("does not match workspace version", tag="v0.2.0")
        self.assertEqual(release.validate(self.repo, tag="v0.1.0")["tag"], "v0.1.0")

    def test_workspace_version_rejects_non_semver_forms(self) -> None:
        for bad in ("v0.1.0", "0.1", "01.0.0", "0.01.0", "0.1.00", "0.1.0-rc.1", "0.1.0+build"):
            with self.subTest(version=bad):
                cargo = self.repo / "Cargo.toml"
                original = cargo.read_text(encoding="utf-8")
                cargo.write_text(original.replace('version = "0.1.0"', f'version = "{bad}"', 1), encoding="utf-8")
                self.assert_fails("workspace version")
                cargo.write_text(original, encoding="utf-8")

    def test_workspace_version_and_license_are_required(self) -> None:
        cargo = self.repo / "Cargo.toml"
        text = cargo.read_text(encoding="utf-8")
        cargo.write_text(text.replace('license = "MIT OR Apache-2.0"', 'license = "MIT"', 1), encoding="utf-8")
        self.assert_fails("must be exactly 'MIT OR Apache-2.0'")

    def test_member_explicit_mismatched_version_is_rejected(self) -> None:
        member = self.repo / "crates" / "yone-a" / "Cargo.toml"
        member.write_text(member.read_text(encoding="utf-8").replace("version.workspace = true", 'version = "0.2.0"'), encoding="utf-8")
        self.assert_fails("package.version resolves to '0.2.0', expected '0.1.0'")

    def test_member_missing_version_is_rejected(self) -> None:
        member = self.repo / "crates" / "yone-a" / "Cargo.toml"
        member.write_text(member.read_text(encoding="utf-8").replace("version.workspace = true\n", ""), encoding="utf-8")
        self.assert_fails("package.version must be a string or inherit")

    def test_member_license_mismatch_is_rejected(self) -> None:
        member = self.repo / "crates" / "yone-b" / "Cargo.toml"
        member.write_text(member.read_text(encoding="utf-8").replace("license.workspace = true", 'license = "MIT"'), encoding="utf-8")
        self.assert_fails("package.license resolves to 'MIT'")

    def test_explicit_equal_member_version_is_consistent_but_inheritance_is_preferred(self) -> None:
        member = self.repo / "crates" / "yone-a" / "Cargo.toml"
        member.write_text(member.read_text(encoding="utf-8").replace("version.workspace = true", 'version = "0.1.0"'), encoding="utf-8")
        self.assertEqual(release.validate(self.repo)["members"], ["yone-a", "yone-b"])

    def test_duplicate_member_package_names_are_rejected(self) -> None:
        member = self.repo / "crates" / "yone-b" / "Cargo.toml"
        member.write_text(member.read_text(encoding="utf-8").replace('name = "yone-b"', 'name = "yone-a"'), encoding="utf-8")
        self.assert_fails("package name 'yone-a' is duplicated")

    def test_member_path_cannot_escape_workspace(self) -> None:
        cargo = self.repo / "Cargo.toml"
        cargo.write_text(cargo.read_text(encoding="utf-8").replace('"crates/yone-b",', '"../outside",'), encoding="utf-8")
        self.assert_fails("normalized relative path inside the repository")

    def test_lock_must_contain_every_member(self) -> None:
        lock = self.repo / "Cargo.lock"
        text = lock.read_text(encoding="utf-8")
        lock.write_text(text[:text.index('[[package]]\nname = "yone-b"')], encoding="utf-8")
        self.assert_fails("expected exactly one workspace-local record for 'yone-b', found 0")

    def test_lock_member_version_must_match_workspace(self) -> None:
        lock = self.repo / "Cargo.lock"
        lock.write_text(lock.read_text(encoding="utf-8").replace('name = "yone-a"\nversion = "0.1.0"', 'name = "yone-a"\nversion = "0.1.1"'), encoding="utf-8")
        self.assert_fails("workspace package 'yone-a' has version '0.1.1', expected '0.1.0'")

    def test_lock_rejects_extra_source_less_package(self) -> None:
        lock = self.repo / "Cargo.lock"
        lock.write_text(lock.read_text(encoding="utf-8") + '\n[[package]]\nname = "stale-local"\nversion = "0.1.0"\n', encoding="utf-8")
        self.assert_fails("source-less package 'stale-local' is not a workspace member")

    def test_lock_rejects_duplicate_external_record_but_allows_build_metadata(self) -> None:
        lock = self.repo / "Cargo.lock"
        original = lock.read_text(encoding="utf-8")
        duplicate = '\n[[package]]\nname = "third-party"\nversion = "2.0.0+fixture.build"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\n'
        lock.write_text(original + duplicate, encoding="utf-8")
        self.assert_fails("duplicate sourced package record third-party 2.0.0+fixture.build")

    def test_lock_requires_supported_format_version(self) -> None:
        lock = self.repo / "Cargo.lock"
        lock.write_text(lock.read_text(encoding="utf-8").replace("version = 3", "version = 2", 1), encoding="utf-8")
        self.assert_fails("expected Cargo.lock format version 3 or 4")

    def test_license_and_security_files_are_governed(self) -> None:
        write_text(self.repo / "LICENSE-MIT", "MIT License\n")
        write_text(self.repo / "LICENSE-APACHE", "Apache License\nVersion 2.0, January 2004\n")
        (self.repo / "SECURITY.md").unlink()
        with self.assertRaises(release.ReleaseError) as caught:
            release.validate(self.repo)
        message = str(caught.exception)
        self.assertIn("LICENSE-MIT: expected the complete standard MIT License text", message)
        self.assertIn("LICENSE-MIT: copyright notice is missing", message)
        self.assertIn("LICENSE-APACHE: complete Apache-2.0 text is missing marker 'END OF TERMS AND CONDITIONS'", message)
        self.assertIn("SECURITY.md: required release-governance file is missing", message)

    def test_policy_document_must_keep_required_sections(self) -> None:
        policy = self.repo / ".github" / "RELEASING.md"
        policy.write_text(policy.read_text(encoding="utf-8").replace("## Version bump rules\n", ""), encoding="utf-8")
        self.assert_fails("required section heading missing: ## Version bump rules")

    def test_unreleased_and_full_category_scaffold_are_required(self) -> None:
        self.replace_both("## [Unreleased]\n", "")
        self.assert_fails("expected exactly one [Unreleased] entry, found 0")

    def test_drafts_require_all_six_placeholders(self) -> None:
        self.replace_both("### Security\n<!-- fixture unreleased Security -->\n", "")
        self.assert_fails("missing placeholder categories: ['Security']")

    def test_invalid_calendar_date_and_misordered_versions_are_rejected(self) -> None:
        self.replace_both("## [0.1.0] - 2026-12-23", "## [0.1.0] - 2026-02-30")
        self.assert_fails("invalid calendar date '2026-02-30'")
        self.replace_both("## [0.1.0] - 2026-02-30", "## [0.1.0] - 2026-12-23")
        self.replace_both("## [0.1.0] - 2026-12-23", "## [0.1.0] - 2026-12-23\n\n## [0.1.1] - 2026-12-22")
        self.assert_fails("versions must be in newest-first order")

    def test_duplicate_released_version_is_rejected(self) -> None:
        self.replace_both("## [0.1.0] - 2026-12-23", "## [0.1.0] - 2026-12-23\n\n## [0.1.0] - 2026-12-20")
        self.assert_fails("appears in both")

    def test_released_entry_needs_visible_bullet_content(self) -> None:
        for name in ("CHANGELOG.md", "CHANGELOG.zh-CN.md"):
            path = self.repo / name
            text = path.read_text(encoding="utf-8")
            text = text.replace("- Fixture baseline capability.\n", "").replace("- No audit is claimed.\n", "")
            text = text.replace("- 测试基线能力。\n", "").replace("- 不声称已审计。\n", "")
            path.write_text(text, encoding="utf-8")
        self.assert_fails("is dated as released but has no visible bullet content")

    def test_translation_must_mirror_structure_and_status(self) -> None:
        zh = self.repo / "CHANGELOG.zh-CN.md"
        zh.write_text(zh.read_text(encoding="utf-8").replace("## [0.1.0] - 2026-12-23", "## [0.1.0] - 2026-12-22"), encoding="utf-8")
        self.assert_fails("structure differ from CHANGELOG.md")

    def test_planned_undated_draft_never_satisfies_a_bumped_workspace(self) -> None:
        self.bump_workspace_and_local_locks("0.2.0")
        self.assert_fails("missing a dated released entry for workspace version [0.2.0]")

    def test_dated_approved_bump_passes_only_after_changing_both_changelogs(self) -> None:
        self.bump_workspace_and_local_locks("0.2.0")
        self.replace_both("## [0.2.0] - Unreleased", "## [0.2.0] - 2026-12-24")
        en = self.repo / "CHANGELOG.md"
        en.write_text(en.read_text(encoding="utf-8").replace("<!-- fixture draft addition -->", "- Additive fixture capability."), encoding="utf-8")
        zh = self.repo / "CHANGELOG.zh-CN.md"
        zh.write_text(zh.read_text(encoding="utf-8").replace("<!-- 中文草稿新增 -->", "- 测试新增能力。"), encoding="utf-8")
        report = release.validate(self.repo, tag="v0.2.0")
        self.assertEqual(report["workspace_version"], "0.2.0")
        self.assertEqual(report["released"], ["0.2.0", "0.1.0"])
        self.assertEqual(report["planned"], [])

    def test_toml_subset_handles_supported_manifest_constructs(self) -> None:
        text = "# comment\n[workspace]\nmembers = [\n  \"a\", # inline\n  'b',\n]\n[workspace.package]\nversion = \"0.1.0\"\nlicense = 'MIT OR Apache-2.0' # trailing\n[workspace.dependencies]\nserde = { version = \"1\", features = [\"derive\",], optional = false }\nnumber = 42\n"
        parsed = release._TomlSubset(text, "fixture.toml").parse()
        self.assertEqual(parsed["workspace"]["members"], ["a", "b"])
        self.assertEqual(parsed["workspace"]["package"]["version"], "0.1.0")
        self.assertEqual(parsed["workspace"]["dependencies"]["serde"]["optional"], False)
        self.assertEqual(parsed["workspace"]["dependencies"]["number"], 42)
        with self.assertRaises(release.ReleaseError):
            release._TomlSubset("[workspace\n", "broken.toml").parse()

    def test_toml_subset_reads_repeated_array_tables_for_cli_targets(self) -> None:
        text = "[package]\nname = \"demo\"\n[[bin]]\nname = \"one\"\npath = \"src/main.rs\"\n[[bin]]\nname = \"two\"\npath = \"src/two.rs\"\n"
        parsed = release._TomlSubset(text, "fixture.toml").parse()
        self.assertEqual(parsed["package"]["name"], "demo")
        self.assertEqual([entry["name"] for entry in parsed["bin"]], ["one", "two"])
        with self.assertRaises(release.ReleaseError):
            release._TomlSubset("[[bin]\nname = \"one\"\n", "broken.toml").parse()


if __name__ == "__main__":
    unittest.main(verbosity=2)
