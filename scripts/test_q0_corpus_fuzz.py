#!/usr/bin/env python3
"""Stdlib-only self-tests for scripts/q0_corpus_fuzz.py.

Run from the workspace root with bytecode writing disabled:

  CARGO_HOME="$PWD/../.cargo-home" python3 -B scripts/test_q0_corpus_fuzz.py

Synthetic failures come only from a deliberately faulty local Python oracle
written into a temporary directory. It is never the Rust config_probe and no
production fault is injected or claimed. The real-probe cases build the
development-only example through q0_fuzz.build_probe (offline) and exercise
only bounded campaigns/corpus replay.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import shlex
import stat
import subprocess
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
import q0_corpus_fuzz as corpus  # noqa: E402
import q0_fuzz as fuzz  # noqa: E402

SCRIPT = HERE / "q0_corpus_fuzz.py"
MARKER = b"Q0CORPUS_FAULT_MARKER_9c1f"
SYNTHETIC_PASSWORD = "synthetic-corpus-password-not-a-real-credential-7d3a"
SYNTHETIC_FIXTURE = (
    "# synthetic corpus fixture caf\u00e9\n"
    "mode: direct\n"
    f"password: {SYNTHETIC_PASSWORD}\n"
    "noise: alpha\n"
    "noise: beta\n"
    f"{MARKER.decode('ascii')}\n"
    "noise: gamma\n"
    "noise: delta\n"
    "noise: epsilon\n"
    "rules:\n"
    "  - MATCH,DIRECT\n"
).encode("utf-8")


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _write_oracle(root: Path) -> tuple[Path, dict[str, Path]]:
    """Create a planted-failure oracle plus executable --probe wrappers.

    Modes: healthy; panic_marker / nonzero_marker trigger on MARKER; token
    triggers on bytes read from sibling trigger.bin (written only by the CLI
    failure test). All stderr deliberately includes a synthetic password-like
    sentinel so tests can assert it never reaches reports, artifacts or CLI text.
    """
    source = "\n".join([
        "import sys",
        "from pathlib import Path",
        f"MARKER = {MARKER!r}",
        f"PASSWORD = {SYNTHETIC_PASSWORD!r}",
        "MODE = sys.argv[1]",
        "TRIGGER = b''",
        "if MODE == 'token':",
        "    TRIGGER = Path(__file__).with_name('trigger.bin').read_bytes()",
        "for line in sys.stdin.buffer:",
        "    parts = line.rstrip(b'\\n').split(b' ')",
        "    if len(parts) != 2:",
        "        raise SystemExit(2)",
        "    request_id, hex_payload = parts",
        "    raw = bytes.fromhex(hex_payload.decode('ascii'))",
        "    hit = (MODE in ('panic_marker', 'nonzero_marker') and MARKER in raw) or (MODE == 'token' and TRIGGER in raw)",
        "    if hit:",
        "        if MODE in ('panic_marker', 'token'):",
        "            sys.stderr.write(\"thread 'main' panicked at synthetic corpus test oracle: \" + PASSWORD + '\\n')",
        "            sys.stderr.flush()",
        "            raise SystemExit(101)",
        "        sys.stderr.write('synthetic corpus test oracle planted nonzero exit: ' + PASSWORD + '\\n')",
        "        sys.stderr.flush()",
        "        raise SystemExit(7)",
        "    sys.stdout.write(request_id.decode('ascii') + ' err SYNTHETIC_ORACLE -\\n')",
        "    sys.stdout.flush()",
        "",
    ])
    oracle = root / "synthetic_oracle.py"
    oracle.write_text(source, encoding="utf-8")
    wrappers: dict[str, Path] = {}
    for mode in ("healthy", "panic_marker", "nonzero_marker", "token"):
        wrapper = root / f"probe_{mode}.sh"
        wrapper.write_text(
            "#!/bin/sh\n"
            f"exec {shlex.quote(os.path.abspath(sys.executable))} {shlex.quote(str(oracle))} {mode} \"$@\"\n",
            encoding="utf-8",
        )
        os.chmod(wrapper, 0o755)
        wrappers[mode] = wrapper
    return oracle, wrappers


class PinnedCorpusAndScheduleTests(unittest.TestCase):
    def test_checked_in_corpus_is_pinned_bounded_and_covers_five_families(self):
        recipes = corpus._checked_in_recipes()
        self.assertGreaterEqual(len(recipes), 8)
        self.assertEqual(len({item["id"] for item in recipes}), len(recipes))
        self.assertEqual([item["round"] for item in recipes], sorted(item["round"] for item in recipes))
        families: set[str] = set()
        regenerator = corpus.RecipeRegenerator()
        for recipe in recipes:
            self.assertEqual(corpus.validate_recipe(recipe), recipe)
            self.assertNotIn("config_hex", recipe)
            self.assertEqual(set(recipe), {"id", "seed", "round", "max_bytes", "mutations", "config_hex_sha256", "config_length"})
            case = regenerator.case_for(recipe)
            self.assertLessEqual(len(case.data), recipe["max_bytes"])
            self.assertLessEqual(recipe["max_bytes"], fuzz.MAX_GENERATED_BYTES)
            self.assertEqual(len(case.data), recipe["config_length"])
            self.assertEqual(_sha(case.data), recipe["config_hex_sha256"])
            self.assertEqual(list(case.mutations), recipe["mutations"])
            families.update(mutation.split(":", 1)[0] for mutation in recipe["mutations"])
        self.assertEqual(families, set(corpus._MUTATION_FAMILIES))
        serialized = json.dumps(recipes, ensure_ascii=False)
        self.assertNotIn(fuzz.FUZZ_PASSWORD_SENTINEL, serialized)
        self.assertNotIn("mixed-port", serialized)
        self.assertNotIn("mode:", serialized)
        first = recipes[0]
        with self.assertRaises(corpus.CorpusError):
            corpus.validate_recipe(dict(first, id="gen-0000000000000000"))
        with self.assertRaises(corpus.CorpusError):
            regenerator.case_for(dict(first, config_length=first["config_length"] + 1))
        with self.assertRaises(corpus.CorpusError):
            regenerator.case_for(dict(first, config_hex_sha256="0" * 64))
        with self.assertRaises(corpus.CorpusError):
            corpus.validate_recipe(dict(first, mutations=["Byte:insert"]))

    def test_batch_derivation_is_deterministic_sensitive_and_prefix_stable(self):
        first = corpus.derive_batch_seeds(0x594F4E45, 5)
        second = corpus.derive_batch_seeds(0x594F4E45, 5)
        longer = corpus.derive_batch_seeds(0x594F4E45, 8)
        other = corpus.derive_batch_seeds(0x594F4E46, 5)
        self.assertEqual(first, second)
        self.assertEqual(longer[:5], first)
        self.assertEqual(len(first), 5)
        self.assertEqual(len(set(first)), 5)
        self.assertNotEqual(first, other)
        for value in longer:
            self.assertIs(type(value), int)
            self.assertGreaterEqual(value, 0)
            self.assertLessEqual(value, corpus.U64_MAX)
        self.assertEqual(len(corpus.derive_batch_seeds(0, 1)), 1)
        for bad_seed in (-1, corpus.U64_MAX + 1, True, 1.0, "1"):
            with self.subTest(bad_seed=bad_seed), self.assertRaises(ValueError):
                corpus.derive_batch_seeds(bad_seed, 1)
        for bad_batches in (0, corpus.MAX_BATCHES + 1, True, 1.0, -1):
            with self.subTest(bad_batches=bad_batches), self.assertRaises(ValueError):
                corpus.derive_batch_seeds(1, bad_batches)

    def test_campaign_settings_reject_out_of_bound_values(self):
        good = dict(seed=7, batches=4, rounds=32, max_bytes=128, timeout=0.5, max_entries=12)
        normalized = corpus.validate_campaign_settings(**good)
        self.assertEqual(normalized, dict(good, timeout=0.5))
        self.assertEqual(corpus.validate_campaign_settings(batches=16, rounds=512)["rounds"], 512)
        self.assertEqual(corpus.validate_campaign_settings(batches=1, rounds=4096)["rounds"], 4096)
        bad_overrides = (
            {"seed": -1}, {"seed": corpus.U64_MAX + 1}, {"seed": True}, {"seed": 1.5},
            {"batches": 0}, {"batches": corpus.MAX_BATCHES + 1}, {"batches": True},
            {"rounds": 0}, {"rounds": fuzz.MAX_ROUNDS + 1}, {"rounds": False},
            {"batches": 16, "rounds": 1024},  # 16384 > MAX_TOTAL_ROUNDS
            {"max_bytes": 0}, {"max_bytes": fuzz.MAX_GENERATED_BYTES + 1}, {"max_bytes": True},
            {"timeout": 0.0}, {"timeout": -1.0}, {"timeout": float("nan")}, {"timeout": float("inf")},
            {"timeout": fuzz.MAX_TIMEOUT_SECONDS + 0.01}, {"timeout": True},
            {"max_entries": -1}, {"max_entries": corpus.MAX_CORPUS_ENTRIES + 1}, {"max_entries": True},
        )
        for overrides in bad_overrides:
            with self.subTest(overrides=overrides), self.assertRaises(ValueError):
                corpus.validate_campaign_settings(**dict(good, **overrides))
        for bad_command in ([], [""], [123], "not-a-command"):
            with self.subTest(bad_command=bad_command), self.assertRaises((ValueError, TypeError)):
                corpus._require_probe_command(bad_command)  # type: ignore[arg-type]


class ManifestArtifactValidationTests(unittest.TestCase):
    def _artifact(self) -> dict:
        return {
            "schema": corpus.ARTIFACT_SCHEMA,
            "kind": "minimized_counterexample",
            "id": corpus.finding_id("rust_panic", _sha(MARKER)),
            "failure_category": "rust_panic",
            "minimized_hex": MARKER.hex(),
            "minimized_length": len(MARKER),
            "minimized_sha256": _sha(MARKER),
            "config_hex_sha256": _sha(SYNTHETIC_FIXTURE),
            "config_length": len(SYNTHETIC_FIXTURE),
            "source": {"kind": "corpus_entry", "batch": None, "seed": 1, "round": 1, "mutations": ["byte:insert"]},
            "reduction": {
                "complete": True,
                "one_minimal_byte_deletion": True,
                "reason": "fixed_point_reached",
                "line_phase_complete": True,
                "byte_phase_complete": True,
                "attempt_budget": fuzz.MAX_REDUCE_ATTEMPTS,
                "fresh_predicate_evaluations": 5,
                "cache_hits": 0,
                "original_reproduced_in_fresh_process": True,
                "minimized_reproduced_in_fresh_process": True,
            },
        }

    def test_state_manifest_rejects_malformed_and_tampered_content(self):
        recipe = corpus._checked_in_recipes()[0]
        valid = {"schema": corpus.STATE_SCHEMA, "entries": [recipe], "findings": []}
        self.assertEqual(corpus.validate_state_manifest(valid), valid)
        artifact = corpus.validate_artifact(self._artifact())
        metadata = corpus.metadata_from_artifact(artifact, "state")
        valid_with_finding = {"schema": corpus.STATE_SCHEMA, "entries": [recipe], "findings": [metadata]}
        self.assertEqual(corpus.validate_state_manifest(valid_with_finding), valid_with_finding)

        bad_values: list[tuple[str, object]] = [
            ("wrong schema", dict(valid, schema="other")),
            ("missing entries", {"schema": corpus.STATE_SCHEMA, "findings": []}),
            ("unexpected field", dict(valid, extra=True)),
            ("entries not list", dict(valid, entries={})),
            ("entries over bound", dict(valid, entries=[recipe] * (corpus.MAX_CORPUS_ENTRIES + 1))),
            ("entry wrong round", dict(valid, entries=[dict(recipe, round=0)])),
            ("entry bool round", dict(valid, entries=[dict(recipe, round=True)])),
            ("entry uppercase digest", dict(valid, entries=[dict(recipe, config_hex_sha256=recipe["config_hex_sha256"].upper())])),
            ("entry unknown field", dict(valid, entries=[dict(recipe, raw_config="x")])),
            ("duplicate entries", dict(valid, entries=[recipe, recipe])),
            ("findings not list", dict(valid, findings={})),
            ("finding report root in state", dict(valid, findings=[dict(metadata, artifact_root="report", artifact_file=f"corpus-fuzz-counterexamples/{metadata['id']}.json")])),
            ("finding traversal artifact", dict(valid, findings=[dict(metadata, artifact_file="../counterexamples/x.json")])),
            ("finding invalid category", dict(valid, findings=[dict(metadata, failure_category="planted_magic")])),
            ("finding incomplete flag mismatch", dict(valid, findings=[dict(metadata, one_minimal_byte_deletion=False)])),
            ("finding bool as int", dict(valid, findings=[dict(metadata, fresh_predicate_evaluations=True)])),
        ]
        for name, value in bad_values:
            with self.subTest(case=name), self.assertRaises(corpus.CorpusError):
                corpus.validate_state_manifest(value)

        with tempfile.TemporaryDirectory(prefix="q0-corpus-state-bad-") as tmp:
            root = Path(tmp)
            manifest = root / "manifest.json"
            for raw in (b"{", b"[]", b'{"schema":"x","schema":"y"}', b'{"schema": NaN}', b"\xff\xfe"):
                manifest.write_bytes(raw)
                with self.subTest(raw=raw), self.assertRaises(corpus.CorpusError):
                    corpus._load_state_directory(root, must_exist=True)
            manifest.write_bytes(b" " * (corpus.MAX_MANIFEST_BYTES + 1))
            with self.assertRaises(corpus.CorpusError):
                corpus._load_state_directory(root, must_exist=True)
            manifest.write_text(json.dumps(valid), encoding="utf-8")
            self.assertEqual(corpus._load_state_directory(root, must_exist=True), valid)
            missing = root / "missing"
            with self.assertRaises(corpus.CorpusError):
                corpus._load_state_directory(missing, must_exist=True)
            nonempty = root / "nonempty"
            nonempty.mkdir()
            (nonempty / "junk").write_text("x", encoding="utf-8")
            with self.assertRaises(corpus.CorpusError):
                corpus._load_state_directory(nonempty, must_exist=False)
            file_as_dir = root / "file"
            file_as_dir.write_text("x", encoding="utf-8")
            with self.assertRaises(corpus.CorpusError):
                corpus._load_state_directory(file_as_dir, must_exist=True)

    def test_artifact_validation_rejects_tampering_without_echoing_payload(self):
        artifact = corpus.validate_artifact(self._artifact())
        self.assertEqual(artifact, self._artifact())
        metadata = corpus.metadata_from_artifact(artifact, "state")
        self.assertEqual(corpus.validate_finding_metadata(metadata), metadata)
        self.assertEqual(corpus.metadata_from_artifact(artifact, "report")["artifact_file"], f"corpus-fuzz-counterexamples/{artifact['id']}.json")

        def altered(**changes: object) -> dict:
            updated = json.loads(json.dumps(self._artifact()))
            updated.update(changes)
            return updated

        def altered_reduction(**changes: object) -> dict:
            updated = json.loads(json.dumps(self._artifact()))
            updated["reduction"].update(changes)
            return updated

        bad_artifacts = [
            altered(schema="wrong"),
            altered(kind="raw_counterexample"),
            altered(id="finding-0000000000000000"),
            altered(failure_category="planted_magic"),
            altered(minimized_hex=MARKER.hex().upper()),
            altered(minimized_hex=MARKER.hex()[:-1]),
            altered(minimized_hex="zz"),
            altered(minimized_length=len(MARKER) + 1),
            altered(minimized_sha256="0" * 64),
            altered(config_hex_sha256="A" * 64),
            altered(config_length=1),
            altered(source={"kind": "generated_batch", "batch": 0, "seed": 1, "round": 1, "mutations": ["byte:insert"]}),
            altered(source={"kind": "corpus_entry", "batch": 1, "seed": 1, "round": 1, "mutations": ["byte:insert"]}),
            altered(extra="unexpected"),
            {key: value for key, value in self._artifact().items() if key != "reduction"},
            altered_reduction(complete=False),
            altered_reduction(one_minimal_byte_deletion=False),
            altered_reduction(reason="original_failure_not_reproduced_in_fresh_process"),
            altered_reduction(attempt_budget=fuzz.MAX_REDUCE_ATTEMPTS - 1),
            altered_reduction(fresh_predicate_evaluations=fuzz.MAX_REDUCE_ATTEMPTS + 1),
            altered_reduction(cache_hits=-1),
            altered_reduction(byte_phase_complete=False),
            altered_reduction(original_reproduced_in_fresh_process=False),
            altered_reduction(extra=True),
        ]
        for index, bad in enumerate(bad_artifacts):
            with self.subTest(index=index), self.assertRaises(corpus.CorpusError) as caught:
                corpus.validate_artifact(bad)
            message = str(caught.exception)
            self.assertNotIn(MARKER.decode("ascii"), message)
            self.assertNotIn(MARKER.hex(), message)
            self.assertNotIn(SYNTHETIC_PASSWORD, message)
        for changes in (
            {"minimized_length": len(SYNTHETIC_FIXTURE) + 1},
            {"minimized_sha256": "0" * 64},
            {"artifact_root": "elsewhere"},
            {"artifact_file": "../outside.json"},
            {"fresh_predicate_evaluations": 0},
            {"failure_category": "timeout"},
        ):
            with self.subTest(metadata_change=changes), self.assertRaises(corpus.CorpusError):
                corpus.validate_finding_metadata(dict(metadata, **changes))

    def test_corpus_sources_reject_conflicts_and_unusable_references(self):
        recipe = corpus._checked_in_recipes()[0]
        artifact = corpus.validate_artifact(self._artifact())
        state_meta = corpus.metadata_from_artifact(artifact, "state")
        report_meta = corpus.metadata_from_artifact(artifact, "report")
        with tempfile.TemporaryDirectory(prefix="q0-corpus-sources-") as tmp:
            root = Path(tmp)
            with self.assertRaises(corpus.CorpusError):
                corpus.load_corpus_source(root / "missing")
            empty_dir = root / "empty_state"
            empty_dir.mkdir()
            with self.assertRaises(corpus.CorpusError):
                corpus.load_corpus_source(empty_dir)
            wrong = root / "wrong.json"
            wrong.write_text(json.dumps({"schema": "wrong"}), encoding="utf-8")
            with self.assertRaises(corpus.CorpusError):
                corpus.load_corpus_source(wrong)
            wrong_report = root / "wrong-report.json"
            wrong_report.write_text(json.dumps({"schema": corpus.REPORT_SCHEMA, "corpus": {"entries": []}}), encoding="utf-8")
            with self.assertRaises(corpus.CorpusError):
                corpus.load_corpus_source(wrong_report)
            # A state-rooted finding in a report cannot be resolved from the report alone.
            state_rooted_report = root / "state-rooted-report.json"
            state_rooted_report.write_text(json.dumps({
                "schema": corpus.REPORT_SCHEMA,
                "corpus": {"entries": []},
                "findings": [state_meta],
            }), encoding="utf-8")
            with self.assertRaises(corpus.CorpusError):
                corpus.load_corpus_source(state_rooted_report)
            # Missing artifact referenced by a well-formed manifest is explicit.
            missing_state = root / "missing_artifacts"
            missing_state.mkdir()
            (missing_state / "manifest.json").write_text(json.dumps({
                "schema": corpus.STATE_SCHEMA, "entries": [], "findings": [state_meta],
            }), encoding="utf-8")
            with self.assertRaises(corpus.CorpusError):
                corpus.load_corpus_source(missing_state)
            # Metadata that disagrees with its artifact is rejected by cross-check.
            tampered_state = root / "tampered_state"
            (tampered_state / "counterexamples").mkdir(parents=True)
            (tampered_state / "counterexamples" / f"{artifact['id']}.json").write_text(json.dumps(artifact), encoding="utf-8")
            tampered_meta = dict(state_meta, minimized_length=len(MARKER) - 1)
            (tampered_state / "manifest.json").write_text(json.dumps({
                "schema": corpus.STATE_SCHEMA, "entries": [], "findings": [tampered_meta],
            }), encoding="utf-8")
            with self.assertRaises(corpus.CorpusError):
                corpus.load_corpus_source(tampered_state)
            # Report-rooted artifact round-trips only when present at its canonical relative path.
            report_dir = root / "report_with_finding"
            (report_dir / "corpus-fuzz-counterexamples").mkdir(parents=True)
            (report_dir / "corpus-fuzz-counterexamples" / f"{artifact['id']}.json").write_text(
                json.dumps(artifact), encoding="utf-8"
            )
            report_file = report_dir / "report.json"
            report_file.write_text(json.dumps({
                "schema": corpus.REPORT_SCHEMA,
                "corpus": {"entries": []},
                "findings": [report_meta],
            }), encoding="utf-8")
            entries, findings = corpus.load_corpus_source(report_file)
            self.assertEqual(entries, [])
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0].data, MARKER)
            self.assertEqual(findings[0].metadata["minimized_sha256"], _sha(MARKER))
            # Conflicting duplicate recipe ids across corpus files fail before probing.
            first = {"schema": corpus.STATE_SCHEMA, "entries": [recipe], "findings": []}
            second_recipe = dict(recipe, config_length=recipe["config_length"] + 1)
            second = {"schema": corpus.STATE_SCHEMA, "entries": [second_recipe], "findings": []}
            path_a = root / "a.json"
            path_b = root / "b.json"
            path_a.write_text(json.dumps(first), encoding="utf-8")
            path_b.write_text(json.dumps(second), encoding="utf-8")
            with self.assertRaises(corpus.CorpusError):
                corpus.check_corpus(["unused-probe"], corpus_paths=[path_a, path_b], include_builtin=False, timeout=0.5)


class SyntheticOracleTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory(prefix="q0-corpus-synthetic-")
        cls._root = Path(cls._tmp.name)
        cls.oracle_path, cls.wrappers = _write_oracle(cls._root)

    @classmethod
    def tearDownClass(cls):
        cls._tmp.cleanup()

    def oracle(self, mode: str) -> list[str]:
        return [os.path.abspath(sys.executable), str(self.oracle_path), mode]

    def probe(self, mode: str) -> str:
        return str(self.wrappers[mode])

    def run_cli(self, *args: object, cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
        env = os.environ.copy()
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        return subprocess.run(
            [sys.executable, "-B", str(SCRIPT), *[str(arg) for arg in args]],
            cwd=str(cwd or self._root),
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=60,
        )

    def _master_for_first_case(self, predicate) -> tuple[int, int, object]:
        for master in range(1, 200):
            batch_seed = corpus.derive_batch_seeds(master, 1)[0]
            cases = fuzz.generate_cases(seed=batch_seed, rounds=32, max_bytes=256, seeds=[SYNTHETIC_FIXTURE])
            hits = [case.round_index + 1 for case in cases if predicate(case.data)]
            if hits:
                return master, hits[0], cases[hits[0] - 1]
        self.fail("synthetic fixture never reached the planted marker in the searched seeds")

    def test_api_clean_campaign_is_deterministic_bounded_and_sanitized(self):
        with tempfile.TemporaryDirectory(prefix="q0-corpus-api-clean-") as tmp:
            root = Path(tmp)
            first = corpus.run_campaign(
                self.oracle("healthy"), seed=0xABCDEF, batches=3, rounds=5,
                max_bytes=128, timeout=0.5, output_parent=root / "one",
            )
            second = corpus.run_campaign(
                self.oracle("healthy"), seed=0xABCDEF, batches=3, rounds=5,
                max_bytes=128, timeout=0.5, output_parent=root / "two",
            )
            self.assertEqual(first, second)
            self.assertEqual(first["schema"], corpus.REPORT_SCHEMA)
            self.assertEqual(first["kind"], "bounded_corpus_campaign")
            self.assertEqual(first["status"], corpus.STATUS_CLEAN)
            campaign = first["campaign"]
            expected_seeds = corpus.derive_batch_seeds(0xABCDEF, 3)
            self.assertEqual(campaign["batch_seeds"], expected_seeds)
            self.assertEqual(campaign["master_seed"], 0xABCDEF)
            self.assertEqual(campaign["batches_requested"], 3)
            self.assertEqual(campaign["batches_completed"], 3)
            self.assertEqual(campaign["rounds_requested"], 15)
            self.assertEqual(campaign["rounds_generated"], 15)
            self.assertEqual(campaign["rounds_completed"], 15)
            self.assertEqual(campaign["max_bytes"], 128)
            self.assertEqual(campaign["timeout_seconds"], 0.5)
            self.assertNotIn("skipped_reason", campaign)
            self.assertEqual([item["batch"] for item in campaign["batches"]], [1, 2, 3])
            self.assertEqual(len(campaign["batches"]), len(expected_seeds))
            for item, seed in zip(campaign["batches"], expected_seeds):
                self.assertEqual(item["seed"], seed)
                self.assertEqual(item["rounds_completed"], 5)
                self.assertEqual(item["responses"], {"err": 5})
                self.assertEqual(set(item["mutation_kind_counts"]) <= set(corpus._MUTATION_FAMILIES), True)
                self.assertGreater(sum(item["mutation_kind_counts"].values()), 0)
                self.assertGreaterEqual(item["min_generated_bytes"], 0)
                self.assertLessEqual(item["max_generated_bytes"], 128)
            checked_in = corpus._checked_in_recipes()
            self.assertEqual(first["corpus"]["entries"], checked_in)
            self.assertEqual(first["corpus"]["entries_replayed"], len(checked_in))
            self.assertEqual(first["corpus"]["entries_passed"], len(checked_in))
            self.assertEqual(first["corpus"]["entries_failed"], 0)
            self.assertEqual(first["corpus"]["findings_replayed"], 0)
            self.assertEqual(first["corpus"]["entries_newly_persisted"], 0)
            self.assertEqual(first["corpus"]["entries_capacity_skipped"], 0)
            self.assertFalse(first["corpus"]["state_updated"])
            self.assertEqual(first["totals"], {
                "generated_rounds": 15,
                "corpus_entry_replays": len(checked_in),
                "stored_finding_replays": 0,
                "checks_total": 15 + len(checked_in),
                "digest_checks": len(checked_in),
            })
            self.assertEqual(first["findings"], [])
            self.assertEqual(first["errors"], [])
            self.assertFalse(first["scope"]["coverage_measured"])
            self.assertFalse(first["scope"]["semantic_conformance_judged"])
            self.assertIn("not proof", first["disclaimer"])
            self.assertTrue(first["limits"]["not_proven"])
            text = json.dumps(first, ensure_ascii=False)
            self.assertNotIn(fuzz.FUZZ_PASSWORD_SENTINEL, text)
            self.assertNotIn(str(root), text)
            self.assertNotIn(str(self._root), text)
            self.assertNotIn("mixed-port", text)
            self.assertNotIn("mode:", text)
            self.assertNotIn("traceback", text.lower())
            for seed in expected_seeds:
                for case in fuzz.generate_cases(seed=seed, rounds=5, max_bytes=128):
                    if case.data:
                        self.assertNotIn(case.data.hex(), text)
            other = corpus.run_campaign(
                self.oracle("healthy"), seed=0xABCDEE, batches=3, rounds=5,
                max_bytes=128, timeout=0.5,
            )
            self.assertNotEqual(other["campaign"]["batch_seeds"], expected_seeds)
            self.assertEqual(other["status"], corpus.STATUS_CLEAN)

    def test_corpus_entry_failure_is_minimized_and_persisted_in_state(self):
        trigger_file = self.oracle_path.with_name("trigger.bin")
        trigger_file.write_bytes(b"mode:")
        try:
            with tempfile.TemporaryDirectory(prefix="q0-corpus-entry-failure-") as tmp:
                root = Path(tmp)
                state = root / "state"
                checked_in = corpus._checked_in_recipes()
                recipe = checked_in[0]
                report = corpus.run_campaign(
                    self.oracle("token"), seed=11, batches=1, rounds=2, max_bytes=128,
                    timeout=0.5, state_dir=state, output_parent=root / "out",
                )
                self.assertEqual(report["status"], corpus.STATUS_FINDINGS)
                self.assertEqual(len(report["findings"]), 1)
                meta = report["findings"][0]
                self.assertEqual(meta["source"], {
                    "kind": "corpus_entry", "batch": None, "seed": recipe["seed"],
                    "round": recipe["round"], "mutations": list(recipe["mutations"]),
                })
                self.assertEqual(meta["config_hex_sha256"], recipe["config_hex_sha256"])
                self.assertEqual(meta["config_length"], recipe["config_length"])
                self.assertEqual(report["campaign"]["skipped_reason"], "corpus_entry_failure")
                self.assertEqual(report["campaign"]["rounds_generated"], 0)
                self.assertEqual(report["campaign"]["batches_completed"], 0)
                self.assertEqual(report["corpus"]["entries_replayed"], 1)
                self.assertEqual(report["corpus"]["entries_passed"], 0)
                self.assertEqual(report["corpus"]["entries_failed"], 1)
                self.assertEqual(report["corpus"]["findings_replayed"], 0)
                self.assertEqual(report["corpus"]["entries_newly_persisted"], 0)
                self.assertTrue(report["corpus"]["state_updated"])
                self.assertEqual(report["totals"]["checks_total"], 1)
                self.assertEqual(len(report["corpus"]["entries"]), len(checked_in))
                artifact_path = state / meta["artifact_file"]
                artifact = corpus.validate_artifact(json.loads(artifact_path.read_text(encoding="utf-8")))
                self.assertEqual(bytes.fromhex(artifact["minimized_hex"]), b"mode:")
                self.assertTrue(artifact["reduction"]["complete"])
                self.assertEqual(artifact["config_hex_sha256"], recipe["config_hex_sha256"])
                self.assertEqual(artifact["config_length"], recipe["config_length"])
                manifest = json.loads((state / "manifest.json").read_text(encoding="utf-8"))
                self.assertEqual(manifest["findings"], [meta])
                self.assertEqual(manifest["entries"], checked_in)
                for text in (json.dumps(report, ensure_ascii=False), artifact_path.read_text(encoding="utf-8")):
                    self.assertNotIn(SYNTHETIC_PASSWORD, text)
                    self.assertNotIn(fuzz.FUZZ_PASSWORD_SENTINEL, text)
                    self.assertNotIn("panicked at", text)
                self.assertFalse((root / "out" / "corpus-fuzz-counterexamples").exists())
        finally:
            trigger_file.unlink(missing_ok=True)

    def test_state_corpus_grows_with_bounded_recipes_and_roundtrips(self):
        with tempfile.TemporaryDirectory(prefix="q0-corpus-state-roundtrip-") as tmp:
            root = Path(tmp)
            state = root / "state"
            checked_in = corpus._checked_in_recipes()
            max_entries = len(checked_in) + 3
            settings = dict(seed=0x51A7E, batches=2, rounds=4, max_bytes=256, timeout=0.5, max_entries=max_entries)
            first = corpus.run_campaign(self.oracle("healthy"), state_dir=state, output_parent=root, **settings)
            self.assertEqual(first["status"], corpus.STATUS_CLEAN)
            self.assertTrue(first["corpus"]["state_updated"])
            self.assertEqual(first["corpus"]["entries_replayed"], len(checked_in))
            self.assertEqual(first["corpus"]["entries_newly_persisted"], 3)
            self.assertEqual(first["corpus"]["entries_capacity_skipped"], 5)
            self.assertEqual(len(first["corpus"]["entries"]), max_entries)
            self.assertEqual(first["totals"]["generated_rounds"], 8)
            self.assertEqual(first["totals"]["checks_total"], 8 + len(checked_in))
            manifest_path = state / "manifest.json"
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            self.assertEqual(corpus.validate_state_manifest(manifest), manifest)
            self.assertEqual(manifest["entries"], first["corpus"]["entries"])
            self.assertEqual(manifest["findings"], [])
            self.assertEqual(manifest["entries"][: len(checked_in)], checked_in)
            self.assertEqual(stat.S_IMODE(manifest_path.stat().st_mode), 0o644)
            self.assertFalse((state / "counterexamples").exists())
            manifest_bytes = manifest_path.read_bytes()
            new_entries = manifest["entries"][len(checked_in):]
            self.assertEqual(len(new_entries), 3)
            self.assertEqual(len({item["id"] for item in manifest["entries"]}), max_entries)
            regenerator = corpus.RecipeRegenerator()
            for recipe in new_entries:
                regenerator.case_for(recipe)

            second = corpus.run_campaign(self.oracle("healthy"), state_dir=state, output_parent=root, **settings)
            self.assertEqual(second["status"], corpus.STATUS_CLEAN)
            self.assertEqual(second["corpus"]["entries_replayed"], max_entries)
            self.assertEqual(second["corpus"]["entries_passed"], max_entries)
            self.assertEqual(second["corpus"]["entries_newly_persisted"], 0)
            self.assertEqual(second["corpus"]["entries_capacity_skipped"], 5)
            self.assertEqual(second["totals"]["checks_total"], 8 + max_entries)
            self.assertEqual(second["corpus"]["entries"], manifest["entries"])
            third = corpus.run_campaign(self.oracle("healthy"), state_dir=state, output_parent=root, **settings)
            self.assertEqual(second, third)
            self.assertEqual(manifest_path.read_bytes(), manifest_bytes)
            # A read-only --check replays the persisted corpus and never rewrites state.
            checked = corpus.check_corpus(self.oracle("healthy"), state_dir=state, timeout=0.5)
            self.assertEqual(checked["status"], corpus.STATUS_CLEAN)
            self.assertEqual(checked["kind"], "corpus_check")
            self.assertIsNone(checked["campaign"])
            self.assertEqual(checked["corpus"]["entries_replayed"], max_entries)
            self.assertEqual(checked["totals"]["checks_total"], max_entries)
            self.assertFalse(checked["corpus"]["state_updated"])
            self.assertEqual(manifest_path.read_bytes(), manifest_bytes)

            # Explicit operator removal of one generated recipe frees exactly one slot.
            edited = json.loads(manifest_bytes.decode("utf-8"))
            removed = edited["entries"].pop()
            manifest_path.write_text(json.dumps(edited, indent=2) + "\n", encoding="utf-8")
            fourth = corpus.run_campaign(self.oracle("healthy"), state_dir=state, output_parent=root, **settings)
            self.assertEqual(fourth["status"], corpus.STATUS_CLEAN)
            self.assertEqual(fourth["corpus"]["entries_replayed"], max_entries - 1)
            self.assertEqual(fourth["corpus"]["entries_newly_persisted"], 1)
            self.assertEqual(fourth["corpus"]["entries_capacity_skipped"], 5)
            self.assertEqual(len(fourth["corpus"]["entries"]), max_entries)
            self.assertEqual(fourth["corpus"]["entries"][-1]["id"], removed["id"])
            # Replaying editable state via --corpus directory matches check mode.
            via_dir = corpus.check_corpus(self.oracle("healthy"), corpus_paths=[state], include_builtin=True, timeout=0.5)
            self.assertEqual(via_dir["status"], corpus.STATUS_CLEAN)
            self.assertEqual(via_dir["corpus"]["entries_replayed"], max_entries)

    def test_zero_entry_capacity_persists_findings_only_and_counts_skips(self):
        with tempfile.TemporaryDirectory(prefix="q0-corpus-state-zero-") as tmp:
            root = Path(tmp)
            state = root / "state"
            settings = dict(seed=9, batches=1, rounds=2, max_bytes=64, timeout=0.5, max_entries=0)
            first = corpus.run_campaign(self.oracle("healthy"), state_dir=state, output_parent=root, **settings)
            self.assertEqual(first["status"], corpus.STATUS_CLEAN)
            self.assertEqual(first["corpus"]["entries_replayed"], len(corpus._checked_in_recipes()))
            self.assertEqual(first["corpus"]["entries_newly_persisted"], 0)
            self.assertEqual(first["corpus"]["entries_capacity_skipped"], 2)
            self.assertEqual(len(first["corpus"]["entries"]), len(corpus._checked_in_recipes()))
            manifest = json.loads((state / "manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(manifest, {"schema": corpus.STATE_SCHEMA, "entries": [], "findings": []})
            second = corpus.run_campaign(self.oracle("healthy"), state_dir=state, output_parent=root, **settings)
            self.assertEqual(first, second)

    def test_synthetic_failure_is_minimized_redacted_and_replayable(self):
        master, fail_round, original = self._master_for_first_case(lambda data: MARKER in data)
        batch_seed = corpus.derive_batch_seeds(master, 1)[0]
        with tempfile.TemporaryDirectory(prefix="q0-corpus-minimize-") as tmp:
            root = Path(tmp)
            first = corpus.run_campaign(
                self.oracle("panic_marker"), seed=master, batches=1, rounds=fail_round,
                max_bytes=256, timeout=0.5, seeds=[SYNTHETIC_FIXTURE], output_parent=root / "one",
            )
            self.assertEqual(first["status"], corpus.STATUS_FINDINGS)
            self.assertEqual(first["schema"], corpus.REPORT_SCHEMA)
            self.assertEqual(first["kind"], "bounded_corpus_campaign")
            self.assertEqual(first["errors"], [])
            self.assertEqual(len(first["findings"]), 1)
            meta = first["findings"][0]
            self.assertEqual(meta["failure_category"], "rust_panic")
            self.assertTrue(meta["minimization_complete"])
            self.assertTrue(meta["one_minimal_byte_deletion"])
            self.assertEqual(meta["reducer_reason"], "fixed_point_reached")
            self.assertEqual(meta["config_hex_sha256"], _sha(original.data))
            self.assertEqual(meta["config_length"], len(original.data))
            self.assertEqual(meta["minimized_sha256"], _sha(MARKER))
            self.assertEqual(meta["minimized_length"], len(MARKER))
            self.assertEqual(meta["source"], {
                "kind": "generated_batch", "batch": 1, "seed": batch_seed,
                "round": fail_round, "mutations": list(original.mutations),
            })
            self.assertEqual(meta["artifact_root"], "report")
            self.assertEqual(meta["artifact_file"], f"corpus-fuzz-counterexamples/{meta['id']}.json")
            self.assertEqual(first["campaign"]["rounds_requested"], fail_round)
            self.assertEqual(first["campaign"]["rounds_generated"], fail_round)
            self.assertEqual(first["campaign"]["rounds_completed"], fail_round - 1)
            self.assertEqual(first["campaign"]["batches_completed"], 0)
            self.assertEqual(first["campaign"]["batch_seeds"], [batch_seed])
            checked_in_count = len(corpus._checked_in_recipes())
            self.assertEqual(first["corpus"]["entries_replayed"], checked_in_count)
            self.assertEqual(first["corpus"]["findings_replayed"], 0)
            self.assertEqual(first["totals"]["checks_total"], fail_round + checked_in_count)
            artifact_path = root / "one" / meta["artifact_file"]
            self.assertTrue(artifact_path.is_file())
            self.assertEqual(stat.S_IMODE(artifact_path.stat().st_mode), 0o644)
            artifact = corpus.validate_artifact(json.loads(artifact_path.read_text(encoding="utf-8")))
            self.assertEqual(artifact["minimized_hex"], MARKER.hex())
            self.assertEqual(bytes.fromhex(artifact["minimized_hex"]), MARKER)
            self.assertGreater(len(original.data), len(MARKER))
            self.assertEqual(artifact["minimized_length"], len(MARKER))
            self.assertIn(artifact["reduction"]["fresh_predicate_evaluations"], range(1, fuzz.MAX_REDUCE_ATTEMPTS + 1))
            artifact_text = artifact_path.read_text(encoding="utf-8")
            report_text = json.dumps(first, ensure_ascii=False)
            for text in (report_text, artifact_text):
                self.assertNotIn(SYNTHETIC_PASSWORD, text)
                self.assertNotIn(fuzz.FUZZ_PASSWORD_SENTINEL, text)
                self.assertNotIn("panicked at", text)
                self.assertNotIn("SYNTHETIC_ORACLE", text)
                self.assertNotIn("original_hex", text)
            self.assertNotIn(MARKER.decode("ascii"), report_text)
            self.assertNotIn(MARKER.hex(), report_text)
            self.assertNotIn(original.data.hex(), report_text)
            self.assertNotIn(original.data.hex(), artifact_text)
            self.assertEqual(artifact_text.count(MARKER.hex()), 1)

            # Byte-deletion fixed point against fresh synthetic-oracle processes.
            for index in range(len(MARKER)):
                removed = MARKER[:index] + MARKER[index + 1 :]
                observation = fuzz.observe_once(self.oracle("panic_marker"), removed, timeout=0.5)
                self.assertIsNone(observation.category)

            second = corpus.run_campaign(
                self.oracle("panic_marker"), seed=master, batches=1, rounds=fail_round,
                max_bytes=256, timeout=0.5, seeds=[SYNTHETIC_FIXTURE], output_parent=root / "two",
            )
            self.assertEqual(first, second)
            self.assertEqual(artifact_path.read_bytes(), (root / "two" / meta["artifact_file"]).read_bytes())

            # A saved report is itself a self-contained corpus for report-rooted artifacts.
            report_path = root / "one" / "report.json"
            corpus._write_json_atomic(report_path, first)
            replayed = corpus.check_corpus(self.oracle("panic_marker"), corpus_paths=[report_path], include_builtin=False, timeout=0.5)
            self.assertEqual(replayed["status"], corpus.STATUS_FINDINGS)
            self.assertEqual(replayed["kind"], "corpus_check")
            self.assertEqual(replayed["findings"], [meta])
            self.assertEqual(replayed["corpus"]["findings_replayed"], 1)
            self.assertEqual(replayed["corpus"]["findings_reproduced"], 1)
            self.assertEqual(replayed["corpus"]["entries_replayed"], checked_in_count)
            self.assertEqual(replayed["errors"], [])
            # Artifact replay via a standalone file works and is nonzero when the fault is gone or changes.
            standalone = corpus.replay_counterexample(self.oracle("panic_marker"), artifact_path, timeout=0.5)
            self.assertEqual(standalone["status"], corpus.STATUS_FINDINGS)
            self.assertEqual(standalone["kind"], "counterexample_replay")
            self.assertEqual(standalone["totals"]["stored_finding_replays"], 1)
            self.assertEqual(standalone["totals"]["checks_total"], 1)
            gone = corpus.replay_counterexample(self.oracle("healthy"), artifact_path, timeout=0.5)
            self.assertEqual(gone["status"], corpus.STATUS_CORPUS_ERROR)
            self.assertEqual(gone["findings"], [])
            self.assertEqual(gone["errors"][0]["code"], "counterexample_not_reproduced")
            self.assertEqual(gone["errors"][0]["expected_category"], "rust_panic")
            self.assertIsNone(gone["errors"][0]["observed_category"])
            drifted = corpus.replay_counterexample(self.oracle("nonzero_marker"), artifact_path, timeout=0.5)
            self.assertEqual(drifted["status"], corpus.STATUS_CORPUS_ERROR)
            self.assertEqual(drifted["errors"][0]["code"], "counterexample_category_changed")
            self.assertEqual(drifted["errors"][0]["observed_category"], "nonzero_exit")

    def test_state_persists_findings_and_reports_reproduction_and_drift(self):
        master = None
        original = None
        for candidate in range(1, 200):
            batch_seed = corpus.derive_batch_seeds(candidate, 2)[0]
            case = fuzz.CaseGenerator(batch_seed, 256, seeds=[SYNTHETIC_FIXTURE]).next_case()
            if MARKER in case.data:
                master = candidate
                original = case
                break
        self.assertIsNotNone(master)
        self.assertIsNotNone(original)
        assert master is not None and original is not None
        with tempfile.TemporaryDirectory(prefix="q0-corpus-state-finding-") as tmp:
            root = Path(tmp)
            state = root / "state"
            settings = dict(seed=master, batches=2, rounds=6, max_bytes=256, timeout=0.5, seeds=[SYNTHETIC_FIXTURE])
            first = corpus.run_campaign(self.oracle("panic_marker"), state_dir=state, output_parent=root / "out1", **settings)
            self.assertEqual(first["status"], corpus.STATUS_FINDINGS)
            self.assertEqual(len(first["findings"]), 1)
            meta = first["findings"][0]
            self.assertEqual(meta["source"], {
                "kind": "generated_batch", "batch": 1,
                "seed": corpus.derive_batch_seeds(master, 2)[0],
                "round": 1, "mutations": list(original.mutations),
            })
            self.assertEqual(meta["config_hex_sha256"], _sha(original.data))
            self.assertEqual(meta["minimized_sha256"], _sha(MARKER))
            self.assertEqual(meta["failure_category"], "rust_panic")
            self.assertEqual(meta["artifact_root"], "state")
            self.assertEqual(meta["artifact_file"], f"counterexamples/{meta['id']}.json")
            self.assertTrue(first["corpus"]["state_updated"])
            self.assertEqual(first["campaign"]["rounds_generated"], 1)
            self.assertEqual(first["campaign"]["rounds_completed"], 0)
            self.assertEqual(first["corpus"]["entries_newly_persisted"], 0)
            artifact_path = state / meta["artifact_file"]
            self.assertTrue(artifact_path.is_file())
            self.assertEqual(stat.S_IMODE(artifact_path.stat().st_mode), 0o644)
            artifact = corpus.validate_artifact(json.loads(artifact_path.read_text(encoding="utf-8")))
            self.assertEqual(bytes.fromhex(artifact["minimized_hex"]), MARKER)
            self.assertTrue(artifact["reduction"]["complete"])
            self.assertEqual(artifact["config_length"], len(original.data))
            self.assertGreater(len(original.data), len(MARKER))
            self.assertEqual(json.dumps(first, ensure_ascii=False).count(MARKER.hex()), 0)
            for text in (json.dumps(first, ensure_ascii=False), artifact_path.read_text(encoding="utf-8")):
                self.assertNotIn(SYNTHETIC_PASSWORD, text)
                self.assertNotIn("fuzz-placeholder-not-a-real-password", text)
                self.assertNotIn("panicked at", text)
            self.assertFalse((root / "out1" / "corpus-fuzz-counterexamples").exists())
            manifest_path = state / "manifest.json"
            manifest_bytes = manifest_path.read_bytes()
            manifest = json.loads(manifest_bytes)
            self.assertEqual(manifest["findings"], [meta])
            self.assertEqual(len(manifest["entries"]), len(corpus._checked_in_recipes()))

            # Persisted finding reproduces: nonzero report, generation is skipped, state untouched.
            second = corpus.run_campaign(self.oracle("panic_marker"), state_dir=state, output_parent=root / "out2", **settings)
            self.assertEqual(second["status"], corpus.STATUS_FINDINGS)
            self.assertEqual(second["campaign"]["skipped_reason"], "stored_findings_reproduced")
            self.assertEqual(second["campaign"]["rounds_generated"], 0)
            self.assertEqual(second["campaign"]["rounds_completed"], 0)
            self.assertEqual(second["campaign"]["batches_completed"], 0)
            self.assertEqual(second["campaign"]["batches_requested"], 2)
            self.assertEqual(second["corpus"]["findings_replayed"], 1)
            self.assertEqual(second["corpus"]["findings_reproduced"], 1)
            self.assertEqual(second["corpus"]["entries_replayed"], len(corpus._checked_in_recipes()))
            self.assertFalse(second["corpus"]["state_updated"])
            self.assertEqual(second["findings"], [meta])
            self.assertEqual(second["errors"], [])
            self.assertEqual(manifest_path.read_bytes(), manifest_bytes)
            checked = corpus.check_corpus(self.oracle("panic_marker"), state_dir=state, timeout=0.5)
            self.assertEqual(checked["status"], corpus.STATUS_FINDINGS)
            self.assertEqual(checked["findings"], [meta])
            self.assertEqual(checked["errors"], [])
            self.assertEqual(manifest_path.read_bytes(), manifest_bytes)

            # A fixed finding no longer reproduces: explicit corpus-error, never silently dropped.
            fixed = corpus.run_campaign(self.oracle("healthy"), state_dir=state, output_parent=root / "out3", **settings)
            self.assertEqual(fixed["status"], corpus.STATUS_CORPUS_ERROR)
            self.assertEqual(fixed["campaign"]["skipped_reason"], "stored_finding_replay_failed")
            self.assertEqual(fixed["campaign"]["rounds_generated"], 0)
            self.assertEqual(fixed["corpus"]["findings_replayed"], 1)
            self.assertEqual(fixed["corpus"]["findings_reproduced"], 0)
            self.assertFalse(fixed["corpus"]["state_updated"])
            self.assertEqual(fixed["findings"], [])
            self.assertEqual(fixed["errors"], [{
                "code": "stored_finding_not_reproduced", "id": meta["id"],
                "expected_category": "rust_panic", "observed_category": None,
            }])
            self.assertEqual(manifest_path.read_bytes(), manifest_bytes)
            checked_fixed = corpus.check_corpus(self.oracle("healthy"), state_dir=state, timeout=0.5)
            self.assertEqual(checked_fixed["status"], corpus.STATUS_CORPUS_ERROR)
            self.assertEqual(checked_fixed["errors"], fixed["errors"])
            self.assertEqual(manifest_path.read_bytes(), manifest_bytes)
            # Drift to another failure category is also an explicit mismatch.
            drifted = corpus.check_corpus(self.oracle("nonzero_marker"), state_dir=state, timeout=0.5)
            self.assertEqual(drifted["status"], corpus.STATUS_CORPUS_ERROR)
            self.assertEqual(drifted["errors"][0]["code"], "stored_finding_category_changed")
            self.assertEqual(drifted["errors"][0]["observed_category"], "nonzero_exit")
            self.assertEqual(manifest_path.read_bytes(), manifest_bytes)

    def test_stale_recipe_digest_fails_explicitly_without_rewriting_state(self):
        recipe = corpus._checked_in_recipes()[0]
        stale = dict(recipe, config_length=recipe["config_length"] + 1)
        with tempfile.TemporaryDirectory(prefix="q0-corpus-stale-") as tmp:
            root = Path(tmp)
            state = root / "state"
            state.mkdir()
            manifest_path = state / "manifest.json"
            original_manifest = json.dumps({"schema": corpus.STATE_SCHEMA, "entries": [stale], "findings": []}, indent=2) + "\n"
            manifest_path.write_text(original_manifest, encoding="utf-8")
            with self.assertRaises(corpus.CorpusError):
                corpus.run_campaign(self.oracle("healthy"), state_dir=state, rounds=1, batches=1, max_bytes=32, timeout=0.5, output_parent=root)
            self.assertEqual(manifest_path.read_text(encoding="utf-8"), original_manifest)
            with self.assertRaises(corpus.CorpusError):
                corpus.check_corpus(self.oracle("healthy"), state_dir=state, timeout=0.5)
            self.assertEqual(manifest_path.read_text(encoding="utf-8"), original_manifest)

    def test_cli_clean_campaign_check_and_byte_stable_report(self):
        with tempfile.TemporaryDirectory(prefix="q0-corpus-cli-clean-") as tmp:
            root = Path(tmp)
            out1 = root / "report1.json"
            out2 = root / "report2.json"
            common = [
                "--probe", self.probe("healthy"), "--seed", "123", "--batches", "2",
                "--rounds", "4", "--max-bytes", "128", "--timeout", "2",
            ]
            first = self.run_cli(*common, "--output", out1, cwd=root)
            self.assertEqual(first.returncode, 0, first.stderr)
            self.assertTrue(first.stdout.startswith("no-findings-observed:"), first.stdout)
            self.assertEqual(first.stderr, "")
            second = self.run_cli(*common, "--output", out2, cwd=root)
            self.assertEqual(second.returncode, 0, second.stderr)
            self.assertEqual(out1.read_bytes(), out2.read_bytes())
            self.assertEqual(stat.S_IMODE(out1.stat().st_mode), 0o644)
            report = json.loads(out1.read_text(encoding="utf-8"))
            self.assertEqual(report["status"], corpus.STATUS_CLEAN)
            self.assertEqual(report["totals"]["generated_rounds"], 8)
            self.assertEqual(report["totals"]["checks_total"], 8 + len(corpus._checked_in_recipes()))
            combined = first.stdout + first.stderr + out1.read_text(encoding="utf-8")
            self.assertNotIn(SYNTHETIC_PASSWORD, combined)
            self.assertNotIn(fuzz.FUZZ_PASSWORD_SENTINEL, combined)
            self.assertNotIn(str(root), out1.read_text(encoding="utf-8"))
            check_out = root / "check.json"
            checked = self.run_cli("--check", "--corpus", out1, "--probe", self.probe("healthy"), "--timeout", "2", "--output", check_out, cwd=root)
            self.assertEqual(checked.returncode, 0, checked.stderr)
            self.assertTrue(checked.stdout.startswith("no-findings-observed:"), checked.stdout)
            check_report = json.loads(check_out.read_text(encoding="utf-8"))
            self.assertEqual(check_report["kind"], "corpus_check")
            self.assertEqual(check_report["status"], corpus.STATUS_CLEAN)
            self.assertIsNone(check_report["campaign"])
            self.assertEqual(check_report["totals"]["generated_rounds"], 0)
            self.assertEqual(check_report["totals"]["checks_total"], len(corpus._checked_in_recipes()))
            self.assertEqual(check_report["totals"]["digest_checks"], len(corpus._checked_in_recipes()))
            self.assertEqual(check_report["findings"], [])
            self.assertEqual(check_report["errors"], [])
            # --check with --state is a read-only replay of persisted recipes.
            state = root / "state"
            campaign = self.run_cli(
                "--probe", self.probe("healthy"), "--state", state, "--max-corpus-entries", str(len(corpus._checked_in_recipes()) + 1),
                "--seed", "123", "--batches", "1", "--rounds", "2", "--max-bytes", "64", "--timeout", "2",
                "--output", root / "state-campaign.json", cwd=root,
            )
            self.assertEqual(campaign.returncode, 0, campaign.stderr)
            state_manifest = state / "manifest.json"
            before = state_manifest.read_bytes()
            self.assertEqual(len(json.loads(before)["entries"]), len(corpus._checked_in_recipes()) + 1)
            checked_state = self.run_cli("--check", "--state", state, "--probe", self.probe("healthy"), "--timeout", "2", "--output", root / "state-check.json", cwd=root)
            self.assertEqual(checked_state.returncode, 0, checked_state.stderr)
            state_check = json.loads((root / "state-check.json").read_text(encoding="utf-8"))
            self.assertEqual(state_check["status"], corpus.STATUS_CLEAN)
            self.assertEqual(state_check["corpus"]["entries_replayed"], len(corpus._checked_in_recipes()) + 1)
            self.assertFalse(state_check["corpus"]["state_updated"])
            self.assertEqual(state_manifest.read_bytes(), before)

    def test_cli_synthetic_failure_artifact_replay_exit_codes_and_no_echo(self):
        # Pick a token from a real generated default-seed case that occurs in no
        # checked-in corpus entry, plant it as the synthetic oracle's only fault
        # trigger, and write it to the oracle's local trigger file.
        regenerator = corpus.RecipeRegenerator()
        builtin_cases = [regenerator.case_for(recipe) for recipe in corpus._checked_in_recipes()]
        master = original = trigger = None
        for candidate in range(1, 200):
            batch_seed = corpus.derive_batch_seeds(candidate, 1)[0]
            case = fuzz.CaseGenerator(batch_seed, 256).next_case()
            for line in fuzz._lf_lines(case.data):
                token = line.rstrip(b"\n")
                if len(token) >= 6 and all(token not in builtin.data for builtin in builtin_cases):
                    master, original, trigger = candidate, case, token
                    break
            if trigger is not None:
                break
        self.assertIsNotNone(master)
        self.assertIsNotNone(original)
        self.assertIsNotNone(trigger)
        assert master is not None and original is not None and trigger is not None
        trigger_file = self.oracle_path.with_name("trigger.bin")
        trigger_file.write_bytes(trigger)
        with tempfile.TemporaryDirectory(prefix="q0-corpus-cli-fail-") as tmp:
            root = Path(tmp)
            out = root / "fail.json"
            result = self.run_cli(
                "--probe", self.probe("token"), "--seed", str(master), "--batches", "1",
                "--rounds", "4", "--max-bytes", "256", "--timeout", "2", "--output", out, cwd=root,
            )
            self.assertEqual(result.returncode, 1, result.stderr)
            self.assertTrue(result.stdout.startswith("findings-observed:"), result.stdout)
            report = json.loads(out.read_text(encoding="utf-8"))
            self.assertEqual(report["status"], corpus.STATUS_FINDINGS)
            self.assertEqual(len(report["findings"]), 1)
            meta = report["findings"][0]
            self.assertEqual(meta["source"], {
                "kind": "generated_batch", "batch": 1,
                "seed": corpus.derive_batch_seeds(master, 1)[0],
                "round": 1, "mutations": list(original.mutations),
            })
            self.assertEqual(meta["config_length"], len(original.data))
            self.assertEqual(meta["config_hex_sha256"], _sha(original.data))
            self.assertEqual(meta["minimized_length"], len(trigger))
            self.assertEqual(meta["minimized_sha256"], _sha(trigger))
            self.assertEqual(report["campaign"]["rounds_generated"], 1)
            self.assertEqual(report["campaign"]["rounds_completed"], 0)
            artifact_path = root / meta["artifact_file"]
            self.assertTrue(artifact_path.is_file())
            artifact = corpus.validate_artifact(json.loads(artifact_path.read_text(encoding="utf-8")))
            self.assertEqual(bytes.fromhex(artifact["minimized_hex"]), trigger)
            artifact_text = artifact_path.read_text(encoding="utf-8")
            report_text = out.read_text(encoding="utf-8")
            for text in (result.stdout, result.stderr, report_text, artifact_text):
                self.assertNotIn(SYNTHETIC_PASSWORD, text)
                self.assertNotIn(fuzz.FUZZ_PASSWORD_SENTINEL, text)
                self.assertNotIn("panicked at", text)
            for text in (result.stdout, report_text):
                self.assertNotIn(trigger.hex(), text)
                self.assertNotIn(original.data.hex(), text)
                self.assertNotIn("mixed-port", text)
            self.assertNotIn(original.data.hex(), artifact_text)
            self.assertEqual(artifact_text.count(trigger.hex()), 1)

            replay_out = root / "replay.json"
            replay = self.run_cli("--replay", artifact_path, "--probe", self.probe("token"), "--timeout", "2", "--output", replay_out, cwd=root)
            self.assertEqual(replay.returncode, 1, replay.stderr)
            replay_report = json.loads(replay_out.read_text(encoding="utf-8"))
            self.assertEqual(replay_report["status"], corpus.STATUS_FINDINGS)
            self.assertEqual(replay_report["kind"], "counterexample_replay")
            self.assertEqual(replay_report["errors"], [])
            self.assertEqual(replay_report["corpus"]["findings_replayed"], 1)
            self.assertEqual(replay_report["corpus"]["findings_reproduced"], 1)

            gone_out = root / "gone.json"
            gone = self.run_cli("--replay", artifact_path, "--probe", self.probe("healthy"), "--timeout", "2", "--output", gone_out, cwd=root)
            self.assertEqual(gone.returncode, 1, gone.stderr)
            self.assertTrue(gone.stdout.startswith("corpus-error:"), gone.stdout)
            gone_report = json.loads(gone_out.read_text(encoding="utf-8"))
            self.assertEqual(gone_report["status"], corpus.STATUS_CORPUS_ERROR)
            self.assertEqual(gone_report["errors"][0]["code"], "counterexample_not_reproduced")
            self.assertEqual(gone_report["findings"], [])
            self.assertNotIn(trigger.hex(), gone_out.read_text(encoding="utf-8"))

            # Replay a whole corpus directory and the checked-in report via --replay PATH.
            dir_out = root / "dir-replay.json"
            dir_replay = self.run_cli("--replay", out.parent, "--probe", self.probe("healthy"), "--timeout", "2", "--output", dir_out, cwd=root)
            self.assertEqual(dir_replay.returncode, 2, dir_replay.stderr)  # a plain directory has no manifest.json
            copied = root / "corpus_dir"
            copied.mkdir()
            (copied / "manifest.json").write_text(json.dumps({"schema": corpus.STATE_SCHEMA, "entries": corpus._checked_in_recipes(), "findings": []}), encoding="utf-8")
            copied_out = root / "copied-replay.json"
            copied_replay = self.run_cli("--replay", copied, "--probe", self.probe("healthy"), "--timeout", "2", "--output", copied_out, cwd=root)
            self.assertEqual(copied_replay.returncode, 0, copied_replay.stderr)
            self.assertEqual(json.loads(copied_out.read_text(encoding="utf-8"))["corpus"]["entries_replayed"], len(corpus._checked_in_recipes()))

    def test_cli_rejects_bad_arguments_manifests_and_missing_probe(self):
        with tempfile.TemporaryDirectory(prefix="q0-corpus-cli-errors-") as tmp:
            root = Path(tmp)
            probe = self.probe("healthy")
            never = root / "never.json"
            bad_invocations = [
                ("--batches", "0"),
                ("--batches", str(corpus.MAX_BATCHES + 1)),
                ("--rounds", "0"),
                ("--rounds", str(fuzz.MAX_ROUNDS + 1)),
                ("--batches", "16", "--rounds", "1024"),
                ("--max-bytes", "0"),
                ("--seed", "-1"),
                ("--timeout", "nan"),
                ("--timeout", "inf"),
                ("--max-corpus-entries", "-1"),
                ("--check", "--batches", "2"),
                ("--replay", str(never), "--batches", "2"),
                ("--check", "--replay", str(never)),
                ("--replay", str(never), "--state", str(root / "state")),
                ("--replay", str(never), "--corpus", str(root)),
            ]
            for extra in bad_invocations:
                with self.subTest(extra=extra):
                    result = self.run_cli(*extra, "--probe", probe, "--output", never, cwd=root)
                    self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
                    self.assertFalse(never.exists())
            missing_probe = self.run_cli("--batches", "1", "--rounds", "1", "--probe", str(root / "no-such-probe"), "--output", never, cwd=root)
            self.assertEqual(missing_probe.returncode, 2)
            self.assertIn("error", missing_probe.stderr.lower())
            self.assertFalse(never.exists())
            # Malformed JSON manifest and unsupported schema never produce a green report.
            for index, content in enumerate(("{not json", json.dumps({"schema": "alien"}), json.dumps([1, 2]), "{}")):
                bad = root / f"bad-{index}.json"
                bad.write_text(content, encoding="utf-8")
                result = self.run_cli("--check", "--corpus", bad, "--probe", probe, "--output", never, cwd=root)
                self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
                self.assertIn("q0_corpus_fuzz: error:", result.stderr)
                self.assertFalse(never.exists())
            # Malformed existing state is not overwritten or treated as a new empty state.
            state = root / "state"
            state.mkdir()
            junk = state / "keep.txt"
            junk.write_text("do-not-delete", encoding="utf-8")
            result = self.run_cli("--batches", "1", "--rounds", "1", "--probe", probe, "--state", state, "--output", never, cwd=root)
            self.assertEqual(result.returncode, 2)
            self.assertFalse(never.exists())
            self.assertFalse((state / "manifest.json").exists())
            self.assertEqual(junk.read_text(encoding="utf-8"), "do-not-delete")
            # Tampered artifact is rejected before any replay result is written.
            artifact = {
                "schema": corpus.ARTIFACT_SCHEMA, "kind": "minimized_counterexample",
                "id": corpus.finding_id("rust_panic", _sha(MARKER)), "failure_category": "rust_panic",
                "minimized_hex": MARKER.hex()[:-2], "minimized_length": len(MARKER),
                "minimized_sha256": _sha(MARKER), "config_hex_sha256": _sha(SYNTHETIC_FIXTURE),
                "config_length": len(SYNTHETIC_FIXTURE),
                "source": {"kind": "corpus_entry", "batch": None, "seed": 1, "round": 1, "mutations": ["byte:insert"]},
                "reduction": {
                    "complete": True, "one_minimal_byte_deletion": True, "reason": "fixed_point_reached",
                    "line_phase_complete": True, "byte_phase_complete": True,
                    "attempt_budget": fuzz.MAX_REDUCE_ATTEMPTS, "fresh_predicate_evaluations": 5,
                    "cache_hits": 0, "original_reproduced_in_fresh_process": True,
                    "minimized_reproduced_in_fresh_process": True,
                },
            }
            bad_artifact = root / "bad-artifact.json"
            bad_artifact.write_text(json.dumps(artifact), encoding="utf-8")
            result = self.run_cli("--replay", bad_artifact, "--probe", probe, "--output", never, cwd=root)
            self.assertEqual(result.returncode, 2)
            self.assertFalse(never.exists())
            self.assertNotIn(SYNTHETIC_PASSWORD, result.stderr)
            self.assertNotIn(MARKER.decode("ascii"), result.stderr)


class RealProbeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        env = os.environ.copy()
        local_cargo = ROOT.parent / ".cargo-home"
        if "CARGO_HOME" not in env and local_cargo.is_dir():
            env["CARGO_HOME"] = str(local_cargo)
        probe, _build = fuzz.build_probe(root=ROOT, env=env)
        cls.probe_path = probe
        cls.probe = [str(probe)]

    def test_real_probe_bounded_multi_batch_campaign_is_clean_and_deterministic(self):
        kwargs = dict(seed=corpus.DEFAULT_SEED, batches=2, rounds=48, max_bytes=512, timeout=10.0)
        first = corpus.run_campaign(self.probe, **kwargs)
        second = corpus.run_campaign(self.probe, **kwargs)
        self.assertEqual(first, second)
        self.assertEqual(first["schema"], corpus.REPORT_SCHEMA)
        self.assertEqual(first["kind"], "bounded_corpus_campaign")
        self.assertEqual(first["status"], corpus.STATUS_CLEAN)
        self.assertEqual(first["findings"], [])
        self.assertEqual(first["errors"], [])
        campaign = first["campaign"]
        expected_seeds = corpus.derive_batch_seeds(corpus.DEFAULT_SEED, 2)
        self.assertEqual(campaign["master_seed"], corpus.DEFAULT_SEED)
        self.assertEqual(campaign["batch_seeds"], expected_seeds)
        self.assertEqual(campaign["batches_requested"], 2)
        self.assertEqual(campaign["batches_completed"], 2)
        self.assertEqual(campaign["rounds_requested"], 96)
        self.assertEqual(campaign["rounds_generated"], 96)
        self.assertEqual(campaign["rounds_completed"], 96)
        self.assertEqual(campaign["max_bytes"], 512)
        self.assertEqual(campaign["timeout_seconds"], 10.0)
        combined_responses: dict[str, int] = {}
        combined_mutations: dict[str, int] = {}
        self.assertEqual(len(campaign["batches"]), len(expected_seeds))
        for item, seed in zip(campaign["batches"], expected_seeds):
            self.assertEqual(item["seed"], seed)
            self.assertEqual(item["rounds_completed"], 48)
            self.assertEqual(sum(item["responses"].values()), 48)
            self.assertLessEqual(set(item["responses"]), {"ok", "err", "invalid_utf8", "protocol_error"})
            self.assertLessEqual(set(item["mutation_kind_counts"]), set(corpus._MUTATION_FAMILIES))
            self.assertGreaterEqual(item["min_generated_bytes"], 0)
            self.assertLessEqual(item["max_generated_bytes"], 512)
            for key, value in item["responses"].items():
                combined_responses[key] = combined_responses.get(key, 0) + value
            for key, value in item["mutation_kind_counts"].items():
                combined_mutations[key] = combined_mutations.get(key, 0) + value
        self.assertEqual(sum(combined_responses.values()), 96)
        self.assertGreater(combined_responses.get("ok", 0), 0)
        self.assertGreater(combined_responses.get("err", 0), 0)
        self.assertGreater(combined_responses.get("invalid_utf8", 0), 0)
        self.assertEqual(set(combined_mutations), set(corpus._MUTATION_FAMILIES))
        self.assertTrue(all(value > 0 for value in combined_mutations.values()))
        self.assertEqual(first["corpus"]["entries_replayed"], len(corpus._checked_in_recipes()))
        self.assertEqual(first["corpus"]["entries_passed"], len(corpus._checked_in_recipes()))
        self.assertEqual(first["corpus"]["entries"], corpus._checked_in_recipes())
        self.assertEqual(first["totals"]["checks_total"], 96 + len(corpus._checked_in_recipes()))
        text = json.dumps(first, ensure_ascii=False)
        self.assertNotIn(str(ROOT), text)
        self.assertNotIn(fuzz.FUZZ_PASSWORD_SENTINEL, text)
        self.assertNotIn("mixed-port", text)

    def test_real_probe_replays_checked_in_report_and_entries_without_findings(self):
        self.assertTrue(corpus.DEFAULT_CHECKED_IN_PATH.is_file(), "checked-in reports/corpus-fuzz.json must exist")
        report = json.loads(corpus.DEFAULT_CHECKED_IN_PATH.read_text(encoding="utf-8"))
        self.assertEqual(report["schema"], corpus.REPORT_SCHEMA)
        self.assertEqual(report["kind"], "bounded_corpus_campaign")
        self.assertEqual(report["status"], corpus.STATUS_CLEAN)
        checked_in = corpus._checked_in_recipes()
        self.assertEqual(report["corpus"]["entries"], checked_in)
        self.assertEqual(report["campaign"]["batches_requested"], corpus.DEFAULT_BATCHES)
        self.assertEqual(report["campaign"]["batches_completed"], corpus.DEFAULT_BATCHES)
        self.assertEqual(report["campaign"]["rounds_per_batch"], corpus.DEFAULT_ROUNDS)
        self.assertEqual(report["campaign"]["rounds_generated"], corpus.DEFAULT_BATCHES * corpus.DEFAULT_ROUNDS)
        self.assertEqual(report["campaign"]["batch_seeds"], corpus.derive_batch_seeds(corpus.DEFAULT_SEED, corpus.DEFAULT_BATCHES))
        self.assertEqual(report["totals"]["checks_total"], corpus.DEFAULT_BATCHES * corpus.DEFAULT_ROUNDS + len(checked_in))
        self.assertEqual(report["findings"], [])
        self.assertEqual(report["errors"], [])
        report_text = json.dumps(report, ensure_ascii=False)
        self.assertNotIn(str(ROOT), report_text)
        self.assertNotIn(fuzz.FUZZ_PASSWORD_SENTINEL, report_text)
        self.assertNotIn("mixed-port", report_text)

        # Default --check source (the checked-in report) replays every entry through the real probe.
        via_report = corpus.check_corpus(
            self.probe, include_builtin=True, allow_default_checked_in=True, timeout=10.0
        )
        self.assertEqual(via_report["kind"], "corpus_check")
        self.assertEqual(via_report["status"], corpus.STATUS_CLEAN)
        self.assertIsNone(via_report["campaign"])
        self.assertEqual(via_report["corpus"]["entries"], checked_in)
        self.assertEqual(via_report["corpus"]["entries_replayed"], len(checked_in))
        self.assertEqual(via_report["corpus"]["entries_passed"], len(checked_in))
        self.assertEqual(via_report["corpus"]["findings_replayed"], 0)
        self.assertEqual(via_report["totals"]["generated_rounds"], 0)
        self.assertEqual(via_report["totals"]["checks_total"], len(checked_in))
        self.assertEqual(via_report["totals"]["digest_checks"], len(checked_in))
        self.assertEqual(via_report["findings"], [])
        self.assertEqual(via_report["errors"], [])
        # Built-in-only replay produces the same report (deduplicated IDs).
        via_builtin = corpus.check_corpus(self.probe, include_builtin=True, timeout=10.0)
        self.assertEqual(via_report, via_builtin)


if __name__ == "__main__":
    unittest.main()
