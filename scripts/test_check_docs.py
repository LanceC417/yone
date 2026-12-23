#!/usr/bin/env python3
"""Self-tests for the structural documentation repository-path and C-header gate."""

import sys
import tempfile
import unittest
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPTS))
import check_docs  # noqa: E402

TICK = chr(96)


class RepositoryPathGateTests(unittest.TestCase):
    def setUp(self) -> None:
        check_docs.errors.clear()
        check_docs.counts.clear()
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        for rel, text in {
            "crates/yone-ffi/include/yone.h": "#ifndef YONE_H\nint yone_probe(void);\n#endif\n",
            "crates/demo/src/lib.rs": "pub fn probe() {}\n",
            "reports/sample.json": "{}\n",
            "README.md": "root readme\n",
        }.items():
            path = self.root / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")

    def inspect(self, markdown: str) -> None:
        path = self.root / "docs/en/example.md"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(markdown + "\n", encoding="utf-8")
        doc = check_docs.inspect_markdown(path, "docs/en/example.md")
        check_docs.check_repo_paths("docs/en/example.md", doc, root=self.root)

    def test_existing_inline_plain_root_and_placeholder_references_pass(self) -> None:
        markdown = "\n".join([
            "Header " + TICK + "crates/yone-ffi/include/yone.h" + TICK + ", source " + TICK + "crates/demo/src/lib.rs" + TICK + " and report " + TICK + "reports/sample.json" + TICK + ".",
            "Plain prose source crates/demo/src/lib.rs; alternatives crates/protocols/security and tests/documentation are not paths.",
            "Root README.md; planned " + TICK + "docs/en/adr/NNNN-short-title.md" + TICK + " and " + TICK + "docs/zh-CN/adr/NNNN-short-title.md" + TICK + ".",
        ])
        self.inspect(markdown)
        self.assertEqual(check_docs.errors, [])
        self.assertEqual(check_docs.counts["public C header references checked"], 1)
        self.assertEqual(check_docs.counts["repository paths checked"], 3)
        self.assertEqual(check_docs.counts["root file references checked"], 1)
        self.assertEqual(check_docs.counts["documented path placeholders"], 2)

    def test_missing_inline_repo_path_is_reported(self) -> None:
        self.inspect("See " + TICK + "crates/demo/src/missing.rs" + TICK + ".")
        self.assertEqual(len(check_docs.errors), 1)
        self.assertIn("missing repository path: crates/demo/src/missing.rs", check_docs.errors[0])

    def test_missing_plain_file_path_is_reported(self) -> None:
        self.inspect("Superseded crates/demo/src/missing.rs in prose.")
        self.assertEqual(len(check_docs.errors), 1)
        self.assertIn("missing repository path: crates/demo/src/missing.rs", check_docs.errors[0])

    def test_public_c_header_must_be_canonical_and_present(self) -> None:
        for reference in ("include/yone.h", "crates/protocols/include/yone.h", "crates/yone-ffi/include/old.h"):
            with self.subTest(reference=reference):
                check_docs.errors.clear()
                self.inspect("Header " + TICK + reference + TICK + ".")
                self.assertEqual(len(check_docs.errors), 1)
                if reference.endswith("/yone.h"):
                    self.assertIn("stale or noncanonical public C header path", check_docs.errors[0])
                else:
                    self.assertIn("missing repository path", check_docs.errors[0])
        check_docs.errors.clear()
        (self.root / check_docs.PUBLIC_C_HEADER).unlink()
        self.inspect("Header " + TICK + check_docs.PUBLIC_C_HEADER + TICK + ".")
        self.assertEqual(len(check_docs.errors), 1)
        self.assertIn("missing public C header referenced by documentation", check_docs.errors[0])

    def test_missing_root_file_and_parent_escape_are_reported(self) -> None:
        self.inspect("Root CONTRIBUTING.md; escape " + TICK + "docs/../../outside" + TICK + ".")
        self.assertEqual(len(check_docs.errors), 2)
        self.assertTrue(any("missing root file: CONTRIBUTING.md" in error for error in check_docs.errors))
        self.assertTrue(any("escapes documentation root: docs/../../outside" in error for error in check_docs.errors))

    def test_public_source_hygiene_covers_crate_readmes_and_scripts(self) -> None:
        root = self.root / "public-sources"
        files = {
            "crates/demo/README.md": "Run cargo test --offline against http://127.0.0.1.\n",
            "scripts/helper.py": ("Sample /Users/" + "demo-account-zw9/cache for a redactor test.\n"),
            "scripts/helper.sh": "set -eu\n",
        }
        for rel, text in files.items():
            path = root / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")
        check_docs.hygiene_public_sources(root)
        self.assertEqual(check_docs.errors, [])
        self.assertEqual(check_docs.counts["public text files hygiene checked"], 3)
        for rel, text in {
            "crates/demo/README.md": "Leaked /" + "Users/real-account/work\n",
            "scripts/helper.py": "Leaked /" + "Users/real-account/work\n",
            "scripts/helper.sh": "worker " + check_docs.PRIVATE_MARKERS[1] + "\n",
        }.items():
            (root / rel).write_text(text, encoding="utf-8")
            check_docs.errors.clear()
            check_docs.counts.clear()
            check_docs.hygiene_public_sources(root)
            self.assertEqual(len(check_docs.errors), 1, check_docs.errors)
            self.assertTrue(check_docs.errors[0].startswith(rel + ":"), check_docs.errors)
            (root / rel).write_text(files[rel], encoding="utf-8")

    def test_fenced_examples_are_not_scanned(self) -> None:
        markdown = "Example:\n" + TICK * 3 + "text\ncrates/ghost/src/lib.rs\ninclude/yone.h\n" + TICK * 3 + "\nEnd."
        self.inspect(markdown)
        self.assertEqual(check_docs.errors, [])
        self.assertEqual(dict(check_docs.counts), {})


if __name__ == "__main__":
    unittest.main()
