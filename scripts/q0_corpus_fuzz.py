#!/usr/bin/env python3
"""Deterministic persistent corpus and multi-batch parser fuzz harness for Yone.

This is a development-only, standard-library-only layer over scripts/q0_fuzz.py.
It reuses q0_fuzz's seed corpus, five mutation families, persistent config_probe
client, failure oracle and delta debugger; it never reimplements the parser.

Typical use (offline Cargo cache supplied by the caller):

  CARGO_HOME="$PWD/../.cargo-home" python3 -B scripts/q0_corpus_fuzz.py \
      --output reports/corpus-fuzz.json

  # Replay the checked-in corpus only; no new mutations are generated.
  CARGO_HOME="$PWD/../.cargo-home" python3 -B scripts/q0_corpus_fuzz.py --check

  # Persist generated regression recipes and minimized findings in a local
  # state directory (never in the report):
  python3 -B scripts/q0_corpus_fuzz.py --state /tmp/q0-corpus-state \
      --probe target/debug/examples/config_probe --output /tmp/report.json

  # Replay one minimized counterexample:
  python3 -B scripts/q0_corpus_fuzz.py --replay /tmp/q0-corpus-state/counterexamples/<id>.json \
      --probe target/debug/examples/config_probe

Report redaction and persistence model
--------------------------------------
* The report written to --output contains no raw configuration bytes, no hex
  encoding of an input, and no probe stdout/stderr diagnostics. It contains
  only counts, fixed status/tool/scope labels, recipe coordinates (generator
  seed, 1-based round, byte cap, mutation names), SHA-256 digests and lengths.
  Generated configurations are synthetic, but treating their bytes as
  non-reportable keeps the report format safe even if a future generator or a
  real bug involves credential-like fields.
* Healthy regression entries are stored as recipes: q0_fuzz.CaseGenerator is
  re-run from the pinned seed/round/max_bytes and the resulting bytes must
  match the pinned SHA-256, length and mutation list before they reach the
  probe. Generator drift or a corrupted manifest is an explicit error.
* Minimized counterexample bytes exist only in local artifacts under
  <state>/counterexamples/<id>.json or
  <output-parent>/corpus-fuzz-counterexamples/<id>.json. The report records
  only the artifact's relative path, digest and length. Artifacts are for
  local triage and are never uploaded by this script.
* A stored finding is expected to keep reproducing its recorded failure
  category. If it stops reproducing (or changes category), the run exits
  nonzero with status "corpus-error"; nothing is silently removed or fixed.
  Retiring a fixed finding from a local state directory is an explicit manual
  triage action.

Exit codes: 0 = status no-findings-observed; 1 = findings-observed or
corpus-error (report written when --output is supplied); 2 = usage, setup,
build, manifest, artifact or other input error. A clean bounded run is not
proof of absence of defects, semantics or coverage, and Q0 does not exit.
"""

from __future__ import annotations

import argparse
from collections import Counter
from dataclasses import dataclass
import hashlib
import json
import math
import os
from pathlib import Path
import re
import sys
import tempfile
from typing import Any, Iterable, Sequence

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
import q0_fuzz as fuzz  # noqa: E402

ROOT = HERE.parent
DEFAULT_CHECKED_IN_PATH = ROOT / "reports" / "corpus-fuzz.json"

REPORT_SCHEMA = "yone.q0-corpus-fuzz.report.v1"
STATE_SCHEMA = "yone.q0-corpus-fuzz.state.v1"
ARTIFACT_SCHEMA = "yone.q0-corpus-fuzz.counterexample.v1"
STATE_FILENAME = "manifest.json"

STATUS_CLEAN = "no-findings-observed"
STATUS_FINDINGS = "findings-observed"
STATUS_CORPUS_ERROR = "corpus-error"

DEFAULT_SEED = fuzz.DEFAULT_SEED
DEFAULT_BATCHES = 8
DEFAULT_ROUNDS = 512
MAX_BATCHES = 16
MAX_TOTAL_ROUNDS = 8192
MAX_CORPUS_ENTRIES = 128
MAX_FINDINGS = 16
MAX_MANIFEST_BYTES = 524_288
MAX_CORPUS_FILE_BYTES = 2_097_152
MAX_ARTIFACT_BYTES = 262_144
MAX_AUX_JSON_BYTES = 4_096

U64_MAX = 0xFFFF_FFFF_FFFF_FFFF
FAILURE_CATEGORIES = frozenset(("protocol_anomaly", "rust_panic", "nonzero_exit", "timeout"))
REDUCER_REASONS = frozenset((
    "fixed_point_reached",
    "original_failure_not_reproduced_in_fresh_process",
    "reduction_attempt_budget_exhausted",
    "minimized_input_not_reproduced",
))
ARTIFACT_ROOTS = frozenset(("state", "report", "working_directory"))
BATCH_DOMAIN = "yone.q0-corpus-fuzz.batch.v1"
RECIPE_DOMAIN = "yone.q0-corpus-fuzz.recipe.v1"
FINDING_DOMAIN = "yone.q0-corpus-fuzz.finding.v1"

_HEX64_RE = re.compile(r"[0-9a-f]{64}\Z")
_HEX_RE = re.compile(r"[0-9a-f]*\Z")
_RECIPE_ID_RE = re.compile(r"gen-[0-9a-f]{16}\Z")
_FINDING_ID_RE = re.compile(r"finding-[0-9a-f]{16}\Z")
_MUTATION_RE = re.compile(r"[a-z_]+:[a-z_]+\Z")

# Checked-in regression corpus. Each entry is only a regeneration recipe and
# pinned digest; no configuration bytes are stored here. Rounds were selected
# deterministically from q0_fuzz's default seed to cover all five mutation
# families, truncation, invalid UTF-8 boundaries, structured edits and both
# small and larger inputs. Replay regenerates and verifies every digest.
CHECKED_IN_RECIPES: tuple[dict[str, Any], ...] = (
    {"id": "gen-03a7de70a8e528a7", "seed": 1498369605, "round": 1, "max_bytes": 8192, "mutations": ["line:join", "structured:append_fragment", "structured:insert_snippet"], "config_hex_sha256": "2dd507589d7cc04e4fc48e9534c55f1539827681825bd1c1bf9cbaec055aef52", "config_length": 116},
    {"id": "gen-ea5ed586f4e66822", "seed": 1498369605, "round": 2, "max_bytes": 8192, "mutations": ["line:duplicate"], "config_hex_sha256": "ffd5bbecc51aa0ccb663e30ecc5731505df007466faaaddaa7ce493b18832f22", "config_length": 137},
    {"id": "gen-a8b941c41af0b0a7", "seed": 1498369605, "round": 6, "max_bytes": 8192, "mutations": ["structured:indent_dedent", "truncate:cut", "unicode_boundary:insert_boundary_token"], "config_hex_sha256": "f7aeb81d0a3f23aa398192c482fb338b90e52ac894454937462eb16baf4d4487", "config_length": 40},
    {"id": "gen-aebbdccb45779953", "seed": 1498369605, "round": 7, "max_bytes": 8192, "mutations": ["truncate:cut"], "config_hex_sha256": "0362016ac5f952199d7d2149f48a1c5669806937ea87dbe4c21a0073ff9e866e", "config_length": 7},
    {"id": "gen-438e141941f02e77", "seed": 1498369605, "round": 9, "max_bytes": 8192, "mutations": ["unicode_boundary:cut_inside_multibyte", "structured:append_fragment"], "config_hex_sha256": "3551564c3d1ed9082c050f6dd9dafbee88a43769d959bb1448b080f021c71877", "config_length": 98},
    {"id": "gen-a85d7f026f6c8464", "seed": 1498369605, "round": 11, "max_bytes": 8192, "mutations": ["structured:indent_dedent", "byte:delete_range"], "config_hex_sha256": "8f21e0f6b2cbd68f76ce112f8ee758522eb0a3458dba1f5137b962d4467b86c0", "config_length": 58},
    {"id": "gen-c9313af0c4d37d53", "seed": 1498369605, "round": 12, "max_bytes": 8192, "mutations": ["unicode_boundary:replace_multibyte_byte", "truncate:cut", "unicode_boundary:insert_boundary_token"], "config_hex_sha256": "86e29fa8df7a9818bddc67b0799f507fa4e4ea636ed252a7b906ca7e7d33a843", "config_length": 24},
    {"id": "gen-e53f379fd8cc1f10", "seed": 1498369605, "round": 19, "max_bytes": 8192, "mutations": ["byte:insert", "unicode_boundary:cut_inside_multibyte", "line:delete"], "config_hex_sha256": "3ee1a6f83425ee34de8078e7597aee745145465c72e2b5e157dc3179e03a4e8a", "config_length": 61},
    {"id": "gen-38295b863f923571", "seed": 1498369605, "round": 21, "max_bytes": 8192, "mutations": ["byte:bit_flip", "structured:indent_dedent", "byte:overwrite"], "config_hex_sha256": "42ea8c16e30bf9511d0330f7209e7175b4f6abbcd2fe4167b864f99303ccc053", "config_length": 67},
    {"id": "gen-1546ce9e22d24d74", "seed": 1498369605, "round": 23, "max_bytes": 8192, "mutations": ["byte:delete_range"], "config_hex_sha256": "dc974e8a134742edc611d42cfed7fdb79973cad057b7627e11832c525db6b9ab", "config_length": 579},
    {"id": "gen-ad1b877d9629cf93", "seed": 1498369605, "round": 160, "max_bytes": 8192, "mutations": ["structured:indent_dedent", "unicode_boundary:insert_boundary_token", "structured:perturb_sequence"], "config_hex_sha256": "2692cdfa0a1481070a5f09ac102a315ce9df53dc5914f6dffe0c45dcc470e32a", "config_length": 317},
)

_MUTATION_FAMILIES = ("structured", "byte", "line", "unicode_boundary", "truncate")

DISCLAIMER = (
    "Bounded fixed-seed generated batches plus corpus replay only. No coverage "
    "is measured, only the q0_fuzz failure categories are checked, semantic "
    "conformance is not judged, and the report omits raw inputs by design. "
    "A clean run is not proof of absence of defects, not continuous fuzzing, "
    "and does not close QF-06, QF-09 or Q0."
)

_NOT_PROVEN = (
    "No source or branch coverage is measured; mutation adequacy is not established.",
    "Only Rust panic, nonzero exit, per-request timeout and response-protocol anomalies reported by q0_fuzz are detected; semantic correctness and secret reflection by future bugs are not judged.",
    "Generated inputs are bounded by batch count, rounds, max_bytes and timeout; checked-in entries are a curated fixed set, not evidence of broad corpus coverage.",
    "Delta debugging is deterministic deletion-only minimization (1-minimal-ish under its line-then-byte fixed point), not global minimality; reduction may stop at its attempt budget.",
    "Only the configuration parser via the development-only config_probe example is exercised; no protocol peers, network, FFI, runtime, CI scheduling or long-running fuzzing are covered.",
)


class CorpusError(ValueError):
    """Malformed manifest/artifact or a replay invariant violation."""


@dataclass(frozen=True)
class LoadedFinding:
    metadata: dict[str, Any]
    artifact_path: Path
    data: bytes


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _copy_recipe(recipe: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": recipe["id"],
        "seed": recipe["seed"],
        "round": recipe["round"],
        "max_bytes": recipe["max_bytes"],
        "mutations": list(recipe["mutations"]),
        "config_hex_sha256": recipe["config_hex_sha256"],
        "config_length": recipe["config_length"],
    }


def recipe_id(seed: int, round_number: int, max_bytes: int) -> str:
    material = f"{RECIPE_DOMAIN}:{seed}:{round_number}:{max_bytes}".encode("ascii")
    return "gen-" + hashlib.sha256(material).hexdigest()[:16]


def finding_id(failure_category: str, minimized_sha256: str) -> str:
    material = f"{FINDING_DOMAIN}:{failure_category}:{minimized_sha256}".encode("ascii")
    return "finding-" + hashlib.sha256(material).hexdigest()[:16]


def _artifact_relpath(artifact_id: str, artifact_root: str) -> str:
    if artifact_root == "state":
        return f"counterexamples/{artifact_id}.json"
    return f"corpus-fuzz-counterexamples/{artifact_id}.json"


def _checked_in_recipes() -> list[dict[str, Any]]:
    return [_copy_recipe(recipe) for recipe in CHECKED_IN_RECIPES]


# ---------------------------------------------------------------------------
# Strict validation and bounded JSON I/O


def _fail(path: str, message: str) -> None:
    raise CorpusError(f"{path}: {message}")


def _expect_object(value: Any, path: str, required: Sequence[str], optional: Sequence[str] = ()) -> None:
    if type(value) is not dict:
        _fail(path, "expected a JSON object")
    keys = set(value)
    missing = [key for key in required if key not in keys]
    if missing:
        _fail(path, "missing required field(s): " + ", ".join(missing))
    if keys - set(required) - set(optional):
        # Deliberately do not echo unknown field names or values.
        _fail(path, "contains unexpected field(s)")


def _check_int(value: Any, low: int, high: int, path: str) -> int:
    if type(value) is not int or not low <= value <= high:
        _fail(path, f"expected an integer in [{low}, {high}]")
    return value


def _check_bool(value: Any, path: str) -> bool:
    if type(value) is not bool:
        _fail(path, "expected a boolean")
    return value


def _check_str(value: Any, path: str, pattern: re.Pattern[str], what: str) -> str:
    if type(value) is not str or pattern.fullmatch(value) is None:
        _fail(path, f"expected {what}")
    return value


def _check_enum(value: Any, allowed: frozenset[str], path: str, what: str) -> str:
    if type(value) is not str or value not in allowed:
        _fail(path, f"expected {what}")
    return value


def _sha_field(value: Any, path: str) -> str:
    return _check_str(value, path, _HEX64_RE, "a lowercase 64-hex SHA-256 digest")


def _reject_constant(token: str) -> None:
    raise CorpusError("non-finite JSON number")


def _no_duplicate_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise CorpusError("duplicate JSON object key")
        result[key] = value
    return result


def _read_json(path: Path, max_bytes: int, what: str) -> Any:
    try:
        if not path.is_file():
            raise CorpusError(f"{what}: missing or not a regular file")
        size = path.stat().st_size
        if size > max_bytes:
            raise CorpusError(f"{what}: file exceeds the {max_bytes}-byte limit")
        raw = path.read_bytes()
    except OSError as exc:
        raise CorpusError(f"{what}: cannot read file ({type(exc).__name__})") from exc
    if len(raw) > max_bytes:
        raise CorpusError(f"{what}: file exceeds the {max_bytes}-byte limit")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise CorpusError(f"{what}: not valid UTF-8 JSON") from exc
    try:
        return json.loads(
            text,
            object_pairs_hook=_no_duplicate_pairs,
            parse_constant=_reject_constant,
        )
    except CorpusError as exc:
        raise CorpusError(f"{what}: invalid JSON ({exc})") from exc
    except (json.JSONDecodeError, RecursionError, ValueError) as exc:
        raise CorpusError(f"{what}: invalid JSON") from exc


def _write_json_atomic(path: Path, data: dict[str, Any], mode: int = 0o644) -> None:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(data, indent=2, ensure_ascii=False) + "\n"
    fd, tmp_name = tempfile.mkstemp(prefix=".q0-corpus-", suffix=".tmp", dir=str(target.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp_name, mode)
        os.replace(tmp_name, target)
        os.chmod(target, mode)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


# ---------------------------------------------------------------------------
# Validation of recipes, findings, artifacts and manifests


def validate_recipe(value: Any, path: str = "recipe") -> dict[str, Any]:
    _expect_object(
        value,
        path,
        ("id", "seed", "round", "max_bytes", "mutations", "config_hex_sha256", "config_length"),
    )
    artifact_id = _check_str(value["id"], f"{path}.id", _RECIPE_ID_RE, "a recipe id")
    seed = _check_int(value["seed"], 0, U64_MAX, f"{path}.seed")
    round_number = _check_int(value["round"], 1, fuzz.MAX_ROUNDS, f"{path}.round")
    max_bytes = _check_int(value["max_bytes"], fuzz.MIN_MAX_BYTES, fuzz.MAX_GENERATED_BYTES, f"{path}.max_bytes")
    if artifact_id != recipe_id(seed, round_number, max_bytes):
        _fail(f"{path}.id", "does not match the recipe coordinates")
    mutations = value["mutations"]
    if type(mutations) is not list or not 1 <= len(mutations) <= 3:
        _fail(f"{path}.mutations", "expected a list of 1..3 mutation names")
    checked_mutations: list[str] = []
    for index, mutation in enumerate(mutations):
        checked_mutations.append(
            _check_str(mutation, f"{path}.mutations[{index}]", _MUTATION_RE, "a mutation name like family:detail")
        )
    digest = _sha_field(value["config_hex_sha256"], f"{path}.config_hex_sha256")
    length = _check_int(value["config_length"], 0, max_bytes, f"{path}.config_length")
    return {
        "id": artifact_id,
        "seed": seed,
        "round": round_number,
        "max_bytes": max_bytes,
        "mutations": checked_mutations,
        "config_hex_sha256": digest,
        "config_length": length,
    }


def validate_source(value: Any, path: str) -> dict[str, Any]:
    _expect_object(value, path, ("kind", "batch", "seed", "round", "mutations"))
    kind = _check_enum(value["kind"], frozenset(("generated_batch", "corpus_entry")), f"{path}.kind", "a known source kind")
    seed = _check_int(value["seed"], 0, U64_MAX, f"{path}.seed")
    round_number = _check_int(value["round"], 1, fuzz.MAX_ROUNDS, f"{path}.round")
    if kind == "generated_batch":
        batch: int | None = _check_int(value["batch"], 1, MAX_BATCHES, f"{path}.batch")
    else:
        if value["batch"] is not None:
            _fail(f"{path}.batch", "must be null for a corpus_entry source")
        batch = None
    mutations = value["mutations"]
    if type(mutations) is not list or not 1 <= len(mutations) <= 3:
        _fail(f"{path}.mutations", "expected a list of 1..3 mutation names")
    checked = [
        _check_str(m, f"{path}.mutations[{index}]", _MUTATION_RE, "a mutation name like family:detail")
        for index, m in enumerate(mutations)
    ]
    return {"kind": kind, "batch": batch, "seed": seed, "round": round_number, "mutations": checked}


def _check_reduction_consistency(
    *,
    complete: bool,
    one_minimal: bool,
    reason: str,
    line_complete: bool | None = None,
    byte_complete: bool | None = None,
    orig_reproduced: bool | None = None,
    mini_reproduced: bool | None = None,
    path: str,
) -> None:
    if one_minimal and not complete:
        _fail(path, "one_minimal_byte_deletion cannot be true when reduction is incomplete")
    if complete and not one_minimal:
        _fail(path, "a complete line-then-byte reduction must record one_minimal_byte_deletion")
    if complete and reason != "fixed_point_reached":
        _fail(path, "complete reduction must record fixed_point_reached")
    if not complete and reason == "fixed_point_reached":
        _fail(path, "fixed_point_reached requires a complete reduction")
    if complete and orig_reproduced is False:
        _fail(path, "complete reduction requires the original failure to reproduce")
    if complete and mini_reproduced is False:
        _fail(path, "complete reduction requires the minimized failure to reproduce")
    if line_complete is not None and byte_complete is not None and orig_reproduced is not None and mini_reproduced is not None:
        expected_complete = bool(line_complete and byte_complete and orig_reproduced and mini_reproduced)
        if complete != expected_complete:
            _fail(path, "complete flag disagrees with its component facts")
        expected_one_minimal = bool(byte_complete and complete)
        if one_minimal != expected_one_minimal:
            _fail(path, "one_minimal_byte_deletion disagrees with byte-phase facts")
    if not one_minimal and complete and byte_complete is True:
        _fail(path, "complete byte-phase reduction should be one-minimal")


def validate_finding_metadata(
    value: Any,
    path: str = "finding",
    allowed_roots: frozenset[str] = ARTIFACT_ROOTS,
) -> dict[str, Any]:
    _expect_object(
        value,
        path,
        (
            "id", "failure_category", "config_hex_sha256", "config_length",
            "minimized_sha256", "minimized_length", "minimization_complete",
            "one_minimal_byte_deletion", "reducer_reason", "fresh_predicate_evaluations",
            "source", "artifact_root", "artifact_file",
        ),
    )
    artifact_id = _check_str(value["id"], f"{path}.id", _FINDING_ID_RE, "a finding id")
    category = _check_enum(value["failure_category"], FAILURE_CATEGORIES, f"{path}.failure_category", "a known failure category")
    config_digest = _sha_field(value["config_hex_sha256"], f"{path}.config_hex_sha256")
    config_length = _check_int(value["config_length"], 0, fuzz.MAX_GENERATED_BYTES, f"{path}.config_length")
    mini_digest = _sha_field(value["minimized_sha256"], f"{path}.minimized_sha256")
    mini_length = _check_int(value["minimized_length"], 0, config_length, f"{path}.minimized_length")
    if artifact_id != finding_id(category, mini_digest):
        _fail(f"{path}.id", "does not match failure category and minimized digest")
    complete = _check_bool(value["minimization_complete"], f"{path}.minimization_complete")
    one_minimal = _check_bool(value["one_minimal_byte_deletion"], f"{path}.one_minimal_byte_deletion")
    reason = _check_enum(value["reducer_reason"], REDUCER_REASONS, f"{path}.reducer_reason", "a known reducer reason")
    evals = _check_int(value["fresh_predicate_evaluations"], 1, fuzz.MAX_REDUCE_ATTEMPTS, f"{path}.fresh_predicate_evaluations")
    source = validate_source(value["source"], f"{path}.source")
    root = _check_enum(value["artifact_root"], allowed_roots, f"{path}.artifact_root", "an allowed artifact root")
    expected_rel = _artifact_relpath(artifact_id, root)
    if value["artifact_file"] != expected_rel or type(value["artifact_file"]) is not str:
        _fail(f"{path}.artifact_file", "must be the canonical relative path for its artifact root")
    _check_reduction_consistency(complete=complete, one_minimal=one_minimal, reason=reason, path=path)
    return {
        "id": artifact_id,
        "failure_category": category,
        "config_hex_sha256": config_digest,
        "config_length": config_length,
        "minimized_sha256": mini_digest,
        "minimized_length": mini_length,
        "minimization_complete": complete,
        "one_minimal_byte_deletion": one_minimal,
        "reducer_reason": reason,
        "fresh_predicate_evaluations": evals,
        "source": source,
        "artifact_root": root,
        "artifact_file": expected_rel,
    }


def validate_artifact(value: Any, path: str = "artifact") -> dict[str, Any]:
    _expect_object(
        value,
        path,
        (
            "schema", "kind", "id", "failure_category", "minimized_hex",
            "minimized_length", "minimized_sha256", "config_hex_sha256",
            "config_length", "source", "reduction",
        ),
    )
    if value["schema"] != ARTIFACT_SCHEMA or type(value["schema"]) is not str:
        _fail(f"{path}.schema", "unsupported artifact schema")
    if value["kind"] != "minimized_counterexample" or type(value["kind"]) is not str:
        _fail(f"{path}.kind", "expected minimized_counterexample")
    artifact_id = _check_str(value["id"], f"{path}.id", _FINDING_ID_RE, "a finding id")
    category = _check_enum(value["failure_category"], FAILURE_CATEGORIES, f"{path}.failure_category", "a known failure category")
    hex_text = value["minimized_hex"]
    if type(hex_text) is not str or len(hex_text) > 2 * fuzz.MAX_GENERATED_BYTES:
        _fail(f"{path}.minimized_hex", "expected bounded lowercase hex text")
    if len(hex_text) % 2 != 0 or _HEX_RE.fullmatch(hex_text) is None:
        _fail(f"{path}.minimized_hex", "expected even-length lowercase hex")
    mini_bytes = bytes.fromhex(hex_text)
    mini_digest = _sha_field(value["minimized_sha256"], f"{path}.minimized_sha256")
    if _sha256_hex(mini_bytes) != mini_digest:
        _fail(f"{path}.minimized_sha256", "does not match minimized_hex bytes")
    mini_length = _check_int(value["minimized_length"], 0, fuzz.MAX_GENERATED_BYTES, f"{path}.minimized_length")
    if mini_length != len(mini_bytes):
        _fail(f"{path}.minimized_length", "does not match minimized_hex length")
    if artifact_id != finding_id(category, mini_digest):
        _fail(f"{path}.id", "does not match failure category and minimized digest")
    config_digest = _sha_field(value["config_hex_sha256"], f"{path}.config_hex_sha256")
    config_length = _check_int(value["config_length"], 0, fuzz.MAX_GENERATED_BYTES, f"{path}.config_length")
    if mini_length > config_length:
        _fail(f"{path}.minimized_length", "cannot exceed original configuration length")
    source = validate_source(value["source"], f"{path}.source")
    reduction = value["reduction"]
    rpath = f"{path}.reduction"
    _expect_object(
        reduction,
        rpath,
        (
            "complete", "one_minimal_byte_deletion", "reason", "line_phase_complete",
            "byte_phase_complete", "attempt_budget", "fresh_predicate_evaluations",
            "cache_hits", "original_reproduced_in_fresh_process",
            "minimized_reproduced_in_fresh_process",
        ),
    )
    complete = _check_bool(reduction["complete"], f"{rpath}.complete")
    one_minimal = _check_bool(reduction["one_minimal_byte_deletion"], f"{rpath}.one_minimal_byte_deletion")
    reason = _check_enum(reduction["reason"], REDUCER_REASONS, f"{rpath}.reason", "a known reducer reason")
    line_complete = _check_bool(reduction["line_phase_complete"], f"{rpath}.line_phase_complete")
    byte_complete = _check_bool(reduction["byte_phase_complete"], f"{rpath}.byte_phase_complete")
    budget = _check_int(reduction["attempt_budget"], 1, fuzz.MAX_REDUCE_ATTEMPTS, f"{rpath}.attempt_budget")
    if budget != fuzz.MAX_REDUCE_ATTEMPTS:
        _fail(f"{rpath}.attempt_budget", "does not match the q0_fuzz reducer budget")
    evals = _check_int(reduction["fresh_predicate_evaluations"], 1, budget, f"{rpath}.fresh_predicate_evaluations")
    _check_int(reduction["cache_hits"], 0, 1_000_000, f"{rpath}.cache_hits")
    orig_ok = _check_bool(reduction["original_reproduced_in_fresh_process"], f"{rpath}.original_reproduced_in_fresh_process")
    mini_ok = _check_bool(reduction["minimized_reproduced_in_fresh_process"], f"{rpath}.minimized_reproduced_in_fresh_process")
    _check_reduction_consistency(
        complete=complete,
        one_minimal=one_minimal,
        reason=reason,
        line_complete=line_complete,
        byte_complete=byte_complete,
        orig_reproduced=orig_ok,
        mini_reproduced=mini_ok,
        path=path,
    )
    return {
        "schema": ARTIFACT_SCHEMA,
        "kind": "minimized_counterexample",
        "id": artifact_id,
        "failure_category": category,
        "minimized_hex": hex_text,
        "minimized_length": mini_length,
        "minimized_sha256": mini_digest,
        "config_hex_sha256": config_digest,
        "config_length": config_length,
        "source": source,
        "reduction": {
            "complete": complete,
            "one_minimal_byte_deletion": one_minimal,
            "reason": reason,
            "line_phase_complete": line_complete,
            "byte_phase_complete": byte_complete,
            "attempt_budget": budget,
            "fresh_predicate_evaluations": evals,
            "cache_hits": reduction["cache_hits"],
            "original_reproduced_in_fresh_process": orig_ok,
            "minimized_reproduced_in_fresh_process": mini_ok,
        },
    }


def metadata_from_artifact(artifact: dict[str, Any], artifact_root: str, path: str = "artifact") -> dict[str, Any]:
    reduction = artifact["reduction"]
    metadata = {
        "id": artifact["id"],
        "failure_category": artifact["failure_category"],
        "config_hex_sha256": artifact["config_hex_sha256"],
        "config_length": artifact["config_length"],
        "minimized_sha256": artifact["minimized_sha256"],
        "minimized_length": artifact["minimized_length"],
        "minimization_complete": reduction["complete"],
        "one_minimal_byte_deletion": reduction["one_minimal_byte_deletion"],
        "reducer_reason": reduction["reason"],
        "fresh_predicate_evaluations": reduction["fresh_predicate_evaluations"],
        "source": artifact["source"],
        "artifact_root": artifact_root,
        "artifact_file": _artifact_relpath(artifact["id"], artifact_root),
    }
    return validate_finding_metadata(metadata, path)


def validate_state_manifest(value: Any, path: str = "state manifest") -> dict[str, Any]:
    _expect_object(value, path, ("schema", "entries", "findings"))
    if value["schema"] != STATE_SCHEMA or type(value["schema"]) is not str:
        _fail(f"{path}.schema", "unsupported state manifest schema")
    entries = value["entries"]
    if type(entries) is not list or len(entries) > MAX_CORPUS_ENTRIES:
        _fail(f"{path}.entries", f"expected a list of at most {MAX_CORPUS_ENTRIES} recipes")
    checked_entries: list[dict[str, Any]] = []
    seen_entries: set[str] = set()
    for index, raw in enumerate(entries):
        recipe = validate_recipe(raw, f"{path}.entries[{index}]")
        if recipe["id"] in seen_entries:
            _fail(f"{path}.entries[{index}].id", "duplicate recipe id")
        seen_entries.add(recipe["id"])
        checked_entries.append(recipe)
    findings = value["findings"]
    if type(findings) is not list or len(findings) > MAX_FINDINGS:
        _fail(f"{path}.findings", f"expected a list of at most {MAX_FINDINGS} findings")
    checked_findings: list[dict[str, Any]] = []
    seen_findings: set[str] = set()
    for index, raw in enumerate(findings):
        finding = validate_finding_metadata(raw, f"{path}.findings[{index}]", frozenset(("state",)))
        if finding["id"] in seen_findings:
            _fail(f"{path}.findings[{index}].id", "duplicate finding id")
        seen_findings.add(finding["id"])
        checked_findings.append(finding)
    return {"schema": STATE_SCHEMA, "entries": checked_entries, "findings": checked_findings}


def _resolve_inside(root_dir: Path, relative: str) -> Path:
    root = root_dir.resolve()
    target = (root_dir / relative).resolve()
    if not target.is_relative_to(root):
        raise CorpusError("manifest artifact path escapes its corpus directory")
    return target


def _load_artifact(root_dir: Path, metadata: dict[str, Any]) -> tuple[Path, dict[str, Any], bytes]:
    artifact_path = _resolve_inside(root_dir, metadata["artifact_file"])
    artifact = validate_artifact(_read_json(artifact_path, MAX_ARTIFACT_BYTES, "counterexample artifact"))
    derived = metadata_from_artifact(artifact, metadata["artifact_root"], "derived finding")
    if derived != metadata:
        raise CorpusError("counterexample artifact does not match manifest metadata")
    data = bytes.fromhex(artifact["minimized_hex"])
    return artifact_path, artifact, data


def _findings_from_manifest(manifest: dict[str, Any], root_dir: Path) -> list[LoadedFinding]:
    loaded: list[LoadedFinding] = []
    for metadata in manifest["findings"]:
        artifact_path, _artifact, data = _load_artifact(root_dir, metadata)
        loaded.append(LoadedFinding(metadata=metadata, artifact_path=artifact_path, data=data))
    return loaded


def _load_state_directory(state_dir: Path, *, must_exist: bool) -> dict[str, Any] | None:
    if not state_dir.exists():
        if must_exist:
            raise CorpusError("state/corpus directory does not exist")
        return None
    if not state_dir.is_dir():
        raise CorpusError("state/corpus path is not a directory")
    manifest_path = state_dir / STATE_FILENAME
    if not manifest_path.exists():
        try:
            empty = not any(state_dir.iterdir())
        except OSError as exc:
            raise CorpusError("cannot inspect state/corpus directory") from exc
        if empty and not must_exist:
            return None
        if empty and must_exist:
            raise CorpusError("state/corpus directory has no manifest.json")
        raise CorpusError("state/corpus directory is non-empty but has no manifest.json")
    return validate_state_manifest(_read_json(manifest_path, MAX_MANIFEST_BYTES, "state manifest"))


def _validate_report_corpus(obj: dict[str, Any], path: str) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    if obj.get("schema") != REPORT_SCHEMA or type(obj.get("schema")) is not str:
        _fail(f"{path}.schema", "unsupported corpus report schema")
    corpus = obj.get("corpus")
    if type(corpus) is not dict:
        _fail(f"{path}.corpus", "expected a JSON object")
    entries_raw = corpus.get("entries")
    if type(entries_raw) is not list or len(entries_raw) > MAX_CORPUS_ENTRIES:
        _fail(f"{path}.corpus.entries", f"expected a list of at most {MAX_CORPUS_ENTRIES} recipes")
    entries: list[dict[str, Any]] = []
    seen: set[str] = set()
    for index, raw in enumerate(entries_raw):
        recipe = validate_recipe(raw, f"{path}.corpus.entries[{index}]")
        if recipe["id"] in seen:
            _fail(f"{path}.corpus.entries[{index}].id", "duplicate recipe id")
        seen.add(recipe["id"])
        entries.append(recipe)
    findings_raw = obj.get("findings")
    if type(findings_raw) is not list or len(findings_raw) > MAX_FINDINGS:
        _fail(f"{path}.findings", f"expected a list of at most {MAX_FINDINGS} findings")
    findings: list[dict[str, Any]] = []
    seen_findings: set[str] = set()
    for index, raw in enumerate(findings_raw):
        finding = validate_finding_metadata(raw, f"{path}.findings[{index}]", frozenset(("report",)))
        if finding["id"] in seen_findings:
            _fail(f"{path}.findings[{index}].id", "duplicate finding id")
        seen_findings.add(finding["id"])
        findings.append(finding)
    return entries, findings


def load_corpus_source(path: str | os.PathLike[str]) -> tuple[list[dict[str, Any]], list[LoadedFinding]]:
    source = Path(path)
    if source.is_dir():
        manifest = _load_state_directory(source, must_exist=True)
        assert manifest is not None
        return manifest["entries"], _findings_from_manifest(manifest, source)
    if not source.exists():
        raise CorpusError("corpus source does not exist")
    if not source.is_file():
        raise CorpusError("corpus source is neither a regular file nor a directory")
    obj = _read_json(source, MAX_CORPUS_FILE_BYTES, "corpus source")
    if type(obj) is not dict:
        raise CorpusError("corpus source: expected a JSON object")
    schema = obj.get("schema")
    if schema == STATE_SCHEMA:
        manifest = validate_state_manifest(obj)
        return manifest["entries"], _findings_from_manifest(manifest, source.parent)
    if schema == REPORT_SCHEMA:
        entries, findings_meta = _validate_report_corpus(obj, "corpus report")
        findings: list[LoadedFinding] = []
        for metadata in findings_meta:
            artifact_path, _artifact, data = _load_artifact(source.parent, metadata)
            findings.append(LoadedFinding(metadata=metadata, artifact_path=artifact_path, data=data))
        return entries, findings
    raise CorpusError("corpus source: unsupported schema (expected state manifest or report)")


# ---------------------------------------------------------------------------
# Scheduling, recipe regeneration and report construction


def validate_campaign_settings(
    *,
    seed: int = DEFAULT_SEED,
    batches: int = DEFAULT_BATCHES,
    rounds: int = DEFAULT_ROUNDS,
    max_bytes: int = fuzz.DEFAULT_MAX_BYTES,
    timeout: float = fuzz.DEFAULT_TIMEOUT_SECONDS,
    max_entries: int = MAX_CORPUS_ENTRIES,
) -> dict[str, Any]:
    if type(seed) is not int or not 0 <= seed <= U64_MAX:
        raise ValueError("seed must be an integer in [0, 2**64-1]")
    if type(batches) is not int or not 1 <= batches <= MAX_BATCHES:
        raise ValueError(f"batches must be an integer in [1, {MAX_BATCHES}]")
    if type(rounds) is not int or not 1 <= rounds <= fuzz.MAX_ROUNDS:
        raise ValueError(f"rounds per batch must be an integer in [1, {fuzz.MAX_ROUNDS}]")
    if batches * rounds > MAX_TOTAL_ROUNDS:
        raise ValueError(f"batches * rounds must not exceed {MAX_TOTAL_ROUNDS}")
    if type(max_bytes) is not int or not fuzz.MIN_MAX_BYTES <= max_bytes <= fuzz.MAX_GENERATED_BYTES:
        raise ValueError(f"max_bytes must be an integer in [{fuzz.MIN_MAX_BYTES}, {fuzz.MAX_GENERATED_BYTES}]")
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
        raise ValueError("timeout must be a finite number")
    if not math.isfinite(float(timeout)) or not 0 < float(timeout) <= fuzz.MAX_TIMEOUT_SECONDS:
        raise ValueError(f"timeout must be in (0, {fuzz.MAX_TIMEOUT_SECONDS:g}] seconds")
    if type(max_entries) is not int or not 0 <= max_entries <= MAX_CORPUS_ENTRIES:
        raise ValueError(f"max_corpus_entries must be an integer in [0, {MAX_CORPUS_ENTRIES}]")
    return {
        "seed": seed,
        "batches": batches,
        "rounds": rounds,
        "max_bytes": max_bytes,
        "timeout": float(timeout),
        "max_entries": max_entries,
    }


def derive_batch_seeds(master_seed: int, batches: int) -> list[int]:
    if type(master_seed) is not int or not 0 <= master_seed <= U64_MAX:
        raise ValueError("master seed must be an integer in [0, 2**64-1]")
    if type(batches) is not int or not 1 <= batches <= MAX_BATCHES:
        raise ValueError(f"batches must be an integer in [1, {MAX_BATCHES}]")
    seeds: list[int] = []
    for index in range(1, batches + 1):
        material = f"{BATCH_DOMAIN}:{master_seed}:{index}".encode("ascii")
        seeds.append(int.from_bytes(hashlib.sha256(material).digest()[:8], "big"))
    return seeds


def build_recipe(case: "fuzz.GeneratedCase", seed: int, max_bytes: int) -> dict[str, Any]:
    round_number = case.round_index + 1
    recipe = {
        "id": recipe_id(seed, round_number, max_bytes),
        "seed": seed,
        "round": round_number,
        "max_bytes": max_bytes,
        "mutations": list(case.mutations),
        "config_hex_sha256": _sha256_hex(case.data),
        "config_length": len(case.data),
    }
    return validate_recipe(recipe)


class RecipeRegenerator:
    """Regenerate pinned recipes with q0_fuzz.CaseGenerator and verify them."""

    def __init__(self) -> None:
        self._cache: dict[tuple[int, int], tuple[Any, int]] = {}

    def case_for(self, recipe: dict[str, Any], seeds: Iterable[bytes] | None = None) -> Any:
        key = (recipe["seed"], recipe["max_bytes"])
        cached = self._cache.get(key)
        if cached is None or cached[1] >= recipe["round"] or seeds is not None:
            generator = fuzz.CaseGenerator(recipe["seed"], recipe["max_bytes"], seeds=seeds)
            current = 0
        else:
            generator, current = cached
        case = None
        while current < recipe["round"]:
            case = generator.next_case()
            current += 1
        if seeds is None:
            self._cache[key] = (generator, current)
        assert case is not None
        matches = (
            case.round_index + 1 == recipe["round"]
            and list(case.mutations) == recipe["mutations"]
            and len(case.data) == recipe["config_length"]
            and _sha256_hex(case.data) == recipe["config_hex_sha256"]
            and len(case.data) <= recipe["max_bytes"] <= fuzz.MAX_GENERATED_BYTES
        )
        if not matches:
            raise CorpusError(
                f"corpus entry {recipe['id']} does not regenerate to its pinned digest, length and mutation shape"
            )
        return case


def _scope() -> dict[str, Any]:
    return {
        "entry_point": "yone_core::parse_config via development-only config_probe line protocol",
        "generator": "scripts/q0_fuzz.py CaseGenerator",
        "mutation_families": list(_MUTATION_FAMILIES),
        "failure_oracle": "q0_fuzz.ProbeSession/observe_once: Rust panic, nonzero exit, timeout, protocol anomaly",
        "coverage_measured": False,
        "semantic_conformance_judged": False,
        "generated_inputs": "synthetic schema-boundary configurations and mutations; no real subscriptions or credentials are accepted as CLI inputs",
        "report_policy": "no raw configuration bytes, no input hex, no probe stdout/stderr diagnostics, no timestamps or workspace absolute paths",
    }


def _limits() -> dict[str, Any]:
    return {
        "defaults": {
            "master_seed": DEFAULT_SEED,
            "batches": DEFAULT_BATCHES,
            "rounds_per_batch": DEFAULT_ROUNDS,
            "max_bytes": fuzz.DEFAULT_MAX_BYTES,
            "timeout_seconds": fuzz.DEFAULT_TIMEOUT_SECONDS,
        },
        "bounds": {
            "max_batches": MAX_BATCHES,
            "max_rounds_per_batch": fuzz.MAX_ROUNDS,
            "max_total_rounds": MAX_TOTAL_ROUNDS,
            "max_generated_bytes": fuzz.MAX_GENERATED_BYTES,
            "max_corpus_entries": MAX_CORPUS_ENTRIES,
            "max_findings": MAX_FINDINGS,
            "max_reduce_attempts": fuzz.MAX_REDUCE_ATTEMPTS,
            "max_manifest_bytes": MAX_MANIFEST_BYTES,
            "max_artifact_bytes": MAX_ARTIFACT_BYTES,
        },
        "not_proven": list(_NOT_PROVEN),
    }


def _new_report(
    *,
    kind: str,
    status: str,
    campaign: dict[str, Any] | None,
    entries: list[dict[str, Any]],
    entries_replayed: int,
    entries_passed: int,
    entries_failed: int,
    findings_replayed: int,
    findings_reproduced: int,
    entries_newly_persisted: int = 0,
    entries_capacity_skipped: int = 0,
    state_updated: bool = False,
    findings: Sequence[dict[str, Any]] = (),
    errors: Sequence[dict[str, Any]] = (),
) -> dict[str, Any]:
    generated_rounds = int(campaign["rounds_generated"]) if campaign is not None else 0
    checks_total = generated_rounds + entries_replayed + findings_replayed
    return {
        "schema": REPORT_SCHEMA,
        "kind": kind,
        "status": status,
        "campaign": campaign,
        "corpus": {
            "entries_replayed": entries_replayed,
            "entries_passed": entries_passed,
            "entries_failed": entries_failed,
            "findings_replayed": findings_replayed,
            "findings_reproduced": findings_reproduced,
            "entries_newly_persisted": entries_newly_persisted,
            "entries_capacity_skipped": entries_capacity_skipped,
            "state_updated": state_updated,
            "entries": [dict(entry, mutations=list(entry["mutations"])) for entry in entries],
        },
        "totals": {
            "generated_rounds": generated_rounds,
            "corpus_entry_replays": entries_replayed,
            "stored_finding_replays": findings_replayed,
            "checks_total": checks_total,
            "digest_checks": entries_replayed,
        },
        "findings": [dict(item) for item in findings],
        "errors": [dict(item) for item in errors],
        "scope": _scope(),
        "limits": _limits(),
        "disclaimer": DISCLAIMER,
    }


def _campaign_summary(
    *,
    seed: int,
    batches: int,
    rounds: int,
    max_bytes: int,
    timeout: float,
    batch_seeds: Sequence[int],
    batches_summary: Sequence[dict[str, Any]],
    rounds_generated: int,
    rounds_completed: int,
    skipped_reason: str | None = None,
) -> dict[str, Any]:
    summary: dict[str, Any] = {
        "master_seed": seed,
        "batches_requested": batches,
        "batches_completed": len(batches_summary),
        "rounds_per_batch": rounds,
        "rounds_requested": batches * rounds,
        "rounds_generated": rounds_generated,
        "rounds_completed": rounds_completed,
        "max_bytes": max_bytes,
        "timeout_seconds": float(timeout),
        "batch_seeds": list(batch_seeds),
        "batches": [dict(item) for item in batches_summary],
    }
    if skipped_reason is not None:
        summary["skipped_reason"] = skipped_reason
    return summary


# ---------------------------------------------------------------------------
# Probe replay, minimization and local artifact writing


def _require_probe_command(probe_command: Sequence[str]) -> list[str]:
    if isinstance(probe_command, (str, bytes, bytearray)):
        raise TypeError("probe command must be a sequence of strings, not a single string")
    command = list(probe_command)
    if not command or any(type(part) is not str or not part for part in command):
        raise ValueError("probe command must be a nonempty sequence of strings")
    return command


def _replay_entries(probe_command: Sequence[str], entries: Sequence[dict[str, Any]], timeout: float) -> dict[str, Any]:
    regenerator = RecipeRegenerator()
    replayed = 0
    passed = 0
    failure: tuple[dict[str, Any], Any, Any] | None = None
    session = fuzz.ProbeSession(list(probe_command), float(timeout))
    try:
        for index, recipe in enumerate(entries, start=1):
            case = regenerator.case_for(recipe)
            observation = session.request(index, case.data)
            replayed += 1
            if observation.category is not None:
                failure = (recipe, case, observation)
                break
            passed += 1
    finally:
        session.close()
    return {
        "replayed": replayed,
        "passed": passed,
        "failed": 1 if failure is not None else 0,
        "failure": failure,
    }


def _replay_findings(probe_command: Sequence[str], findings: Sequence[LoadedFinding], timeout: float) -> dict[str, Any]:
    reproduced: list[dict[str, Any]] = []
    mismatches: list[dict[str, Any]] = []
    replayed = 0
    for loaded in findings:
        observation = fuzz.observe_once(list(probe_command), loaded.data, float(timeout))
        replayed += 1
        expected = loaded.metadata["failure_category"]
        if observation.category == expected:
            reproduced.append(dict(loaded.metadata))
        else:
            mismatches.append({
                "code": "stored_finding_not_reproduced" if observation.category is None else "stored_finding_category_changed",
                "id": loaded.metadata["id"],
                "expected_category": expected,
                "observed_category": observation.category,
            })
    return {"replayed": replayed, "reproduced": reproduced, "mismatches": mismatches}


def _artifact_base(output_parent: str | os.PathLike[str] | None, state_dir: Path | None) -> tuple[str, Path]:
    if state_dir is not None:
        return "state", state_dir
    if output_parent is not None:
        return "report", Path(output_parent)
    return "working_directory", Path.cwd()


def _minimize_and_write(
    probe_command: Sequence[str],
    case: Any,
    observation: Any,
    *,
    source: dict[str, Any],
    timeout: float,
    seed: int,
    round_number: int,
    artifact_root: str,
    artifact_base_dir: Path,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Use q0_fuzz's ddmin, emit a bounded local artifact, return safe metadata."""
    result = fuzz.minimize_failure(
        case,
        observation,
        list(probe_command),
        float(timeout),
        seed=seed,
        round_number=round_number,
        build_command=None,
    )
    if not isinstance(result, dict) or result.get("outcome") != "finding":
        raise RuntimeError("unexpected reducer result shape")
    try:
        original = bytes.fromhex(result["original_hex"])
        minimized_hex = result["minimized_hex"]
        minimized = bytes.fromhex(minimized_hex)
        reduction = result["reduction"]
    except (KeyError, TypeError, ValueError) as exc:
        raise RuntimeError("malformed reducer result") from exc
    if original != case.data:
        raise RuntimeError("reducer original input does not match the generated case")
    artifact_id = finding_id(str(result["failure_category"]), _sha256_hex(minimized))
    artifact = {
        "schema": ARTIFACT_SCHEMA,
        "kind": "minimized_counterexample",
        "id": artifact_id,
        "failure_category": result["failure_category"],
        "minimized_hex": minimized_hex,
        "minimized_length": len(minimized),
        "minimized_sha256": _sha256_hex(minimized),
        "config_hex_sha256": _sha256_hex(original),
        "config_length": len(original),
        "source": validate_source(source, "finding source"),
        "reduction": {
            "complete": bool(reduction["complete"]),
            "one_minimal_byte_deletion": bool(reduction["one_minimal_byte_deletion"]),
            "reason": reduction["reason"],
            "line_phase_complete": bool(reduction["line_phase_complete"]),
            "byte_phase_complete": bool(reduction["byte_phase_complete"]),
            "attempt_budget": reduction["attempt_budget"],
            "fresh_predicate_evaluations": reduction["fresh_predicate_evaluations"],
            "cache_hits": reduction["cache_hits"],
            "original_reproduced_in_fresh_process": bool(reduction["original_reproduced_in_fresh_process"]),
            "minimized_reproduced_in_fresh_process": bool(reduction["minimized_reproduced_in_fresh_process"]),
        },
    }
    checked = validate_artifact(artifact)
    metadata = metadata_from_artifact(checked, artifact_root)
    _write_json_atomic(artifact_base_dir / metadata["artifact_file"], checked)
    return metadata, checked


def _write_state(state_dir: Path, entries: list[dict[str, Any]], findings: list[dict[str, Any]]) -> None:
    manifest = validate_state_manifest({"schema": STATE_SCHEMA, "entries": entries, "findings": findings})
    _write_json_atomic(state_dir / STATE_FILENAME, manifest)


# ---------------------------------------------------------------------------
# Public runners


def run_campaign(
    probe_command: Sequence[str],
    *,
    seed: int = DEFAULT_SEED,
    batches: int = DEFAULT_BATCHES,
    rounds: int = DEFAULT_ROUNDS,
    max_bytes: int = fuzz.DEFAULT_MAX_BYTES,
    timeout: float = fuzz.DEFAULT_TIMEOUT_SECONDS,
    max_entries: int = MAX_CORPUS_ENTRIES,
    corpus_paths: Sequence[str | os.PathLike[str]] = (),
    state_dir: str | os.PathLike[str] | None = None,
    seeds: Iterable[bytes] | None = None,
    output_parent: str | os.PathLike[str] | None = None,
    checked_in_recipes: Sequence[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Replay persistent entries, then run deterministic derived batches.

    The report is self-contained and sanitized. When state_dir is supplied,
    healthy generated recipes and new findings are persisted there (bounded);
    raw minimized bytes exist only in local artifact files.
    """
    settings = validate_campaign_settings(
        seed=seed, batches=batches, rounds=rounds, max_bytes=max_bytes, timeout=timeout, max_entries=max_entries
    )
    command = _require_probe_command(probe_command)
    master_seed = settings["seed"]
    batches_count = settings["batches"]
    rounds_per_batch = settings["rounds"]
    max_bytes = settings["max_bytes"]
    timeout_value = settings["timeout"]
    effective_max_entries = settings["max_entries"]

    checked_in = (
        _checked_in_recipes()
        if checked_in_recipes is None
        else [validate_recipe(recipe, f"checked_in[{index}]") for index, recipe in enumerate(checked_in_recipes)]
    )
    if len(checked_in) > MAX_CORPUS_ENTRIES:
        raise ValueError(f"checked-in corpus exceeds {MAX_CORPUS_ENTRIES} entries")

    state_path = Path(state_dir) if state_dir is not None else None
    existing_state: dict[str, Any] | None = None
    if state_path is not None:
        existing_state = _load_state_directory(state_path, must_exist=False)

    entries: list[dict[str, Any]] = []
    entries_by_id: dict[str, dict[str, Any]] = {}
    loaded_findings: list[LoadedFinding] = []
    findings_by_id: dict[str, dict[str, Any]] = {}

    def add_entries(items: Iterable[dict[str, Any]]) -> None:
        for recipe in items:
            normalized = validate_recipe(recipe)
            prior = entries_by_id.get(normalized["id"])
            if prior is None:
                entries_by_id[normalized["id"]] = normalized
                entries.append(normalized)
            elif prior != normalized:
                raise CorpusError("conflicting duplicate corpus entry id")

    def add_findings(items: Iterable[LoadedFinding]) -> None:
        for loaded in items:
            prior = findings_by_id.get(loaded.metadata["id"])
            if prior is None:
                findings_by_id[loaded.metadata["id"]] = loaded.metadata
                loaded_findings.append(loaded)
            elif prior != loaded.metadata:
                raise CorpusError("conflicting duplicate finding id")

    add_entries(checked_in)
    for corpus_path in corpus_paths:
        source_entries, source_findings = load_corpus_source(corpus_path)
        add_entries(source_entries)
        add_findings(source_findings)
    if existing_state is not None:
        assert state_path is not None
        add_entries(existing_state["entries"])
        add_findings(_findings_from_manifest(existing_state, state_path))

    # State mutation is explicit: built-ins seed a brand-new state; generated
    # healthy recipes extend it only while under the configured bound.
    if existing_state is None:
        state_entries: list[dict[str, Any]] = []
        state_findings: list[dict[str, Any]] = []
        if state_path is not None:
            for recipe in checked_in:
                if len(state_entries) >= effective_max_entries:
                    break
                state_entries.append(_copy_recipe(recipe))
    else:
        state_entries = [dict(item, mutations=list(item["mutations"])) for item in existing_state["entries"]]
        state_findings = [dict(item) for item in existing_state["findings"]]

    newly_persisted = 0
    capacity_skipped = 0
    findings_replayed = 0
    findings_reproduced = 0
    stored_reproduced: list[dict[str, Any]] = []
    stored_mismatches: list[dict[str, Any]] = []
    entries_replayed = 0
    entries_passed = 0
    entries_failed = 0
    rounds_generated = 0
    rounds_completed = 0
    batches_summary: list[dict[str, Any]] = []
    batch_seeds = derive_batch_seeds(master_seed, batches_count)
    kind = "bounded_corpus_campaign"

    def campaign_obj(skipped_reason: str | None = None) -> dict[str, Any]:
        return _campaign_summary(
            seed=master_seed, batches=batches_count, rounds=rounds_per_batch,
            max_bytes=max_bytes, timeout=timeout_value, batch_seeds=batch_seeds,
            batches_summary=batches_summary, rounds_generated=rounds_generated,
            rounds_completed=rounds_completed, skipped_reason=skipped_reason,
        )

    # 1. Healthy regression entries: regenerate, verify digests, probe.
    replay = _replay_entries(command, entries, timeout_value)
    entries_replayed = replay["replayed"]
    entries_passed = replay["passed"]
    entries_failed = replay["failed"]
    if replay["failure"] is not None:
        recipe, case, observation = replay["failure"]
        artifact_root, artifact_base = _artifact_base(output_parent, state_path)
        metadata, _artifact = _minimize_and_write(
            command, case, observation,
            source={"kind": "corpus_entry", "batch": None, "seed": recipe["seed"], "round": recipe["round"], "mutations": list(recipe["mutations"])},
            timeout=timeout_value, seed=recipe["seed"], round_number=recipe["round"],
            artifact_root=artifact_root, artifact_base_dir=artifact_base,
        )
        state_updated = False
        if state_path is not None:
            if metadata["id"] not in {item["id"] for item in state_findings}:
                if len(state_findings) >= MAX_FINDINGS:
                    raise CorpusError(f"state finding capacity ({MAX_FINDINGS}) is full; resolve findings before adding more")
                state_findings.append(metadata)
            _write_state(state_path, state_entries, state_findings)
            state_updated = True
        return _new_report(
            kind=kind, status=STATUS_FINDINGS, campaign=campaign_obj("corpus_entry_failure"),
            entries=entries, entries_replayed=entries_replayed, entries_passed=entries_passed,
            entries_failed=entries_failed, findings_replayed=0, findings_reproduced=0,
            entries_newly_persisted=newly_persisted, entries_capacity_skipped=capacity_skipped,
            state_updated=state_updated, findings=[metadata], errors=[],
        )

    # 2. Persisted minimized findings must still reproduce their recorded category.
    finding_replay = _replay_findings(command, loaded_findings, timeout_value)
    findings_replayed = finding_replay["replayed"]
    stored_reproduced = finding_replay["reproduced"]
    stored_mismatches = finding_replay["mismatches"]
    findings_reproduced = len(stored_reproduced)
    if stored_mismatches:
        return _new_report(
            kind=kind, status=STATUS_CORPUS_ERROR, campaign=campaign_obj("stored_finding_replay_failed"),
            entries=entries, entries_replayed=entries_replayed, entries_passed=entries_passed,
            entries_failed=0, findings_replayed=findings_replayed, findings_reproduced=findings_reproduced,
            entries_newly_persisted=0, entries_capacity_skipped=0, state_updated=False,
            findings=stored_reproduced, errors=stored_mismatches,
        )
    if stored_reproduced:
        return _new_report(
            kind=kind, status=STATUS_FINDINGS, campaign=campaign_obj("stored_findings_reproduced"),
            entries=entries, entries_replayed=entries_replayed, entries_passed=entries_passed,
            entries_failed=0, findings_replayed=findings_replayed, findings_reproduced=findings_reproduced,
            entries_newly_persisted=0, entries_capacity_skipped=0, state_updated=False,
            findings=stored_reproduced, errors=[],
        )

    # 3. Deterministic derived batches.
    new_finding: tuple[int, int, int, Any, Any] | None = None
    session = fuzz.ProbeSession(command, timeout_value)
    try:
        for batch_index, batch_seed in enumerate(batch_seeds, start=1):
            generator = fuzz.CaseGenerator(batch_seed, max_bytes, seeds=seeds)
            response_counts: Counter = Counter()
            mutation_counts: Counter = Counter()
            min_len: int | None = None
            max_len: int | None = None
            batch_failed = False
            for round_number in range(1, rounds_per_batch + 1):
                case = generator.next_case()
                observation = session.request(rounds_generated + 1, case.data)
                rounds_generated += 1
                if observation.category is not None:
                    new_finding = (batch_index, batch_seed, round_number, case, observation)
                    batch_failed = True
                    break
                rounds_completed += 1
                min_len = len(case.data) if min_len is None else min(min_len, len(case.data))
                max_len = len(case.data) if max_len is None else max(max_len, len(case.data))
                response_counts[observation.response_kind or "unknown"] += 1
                for mutation in case.mutations:
                    mutation_counts[mutation.split(":", 1)[0]] += 1
                if state_path is not None:
                    recipe = build_recipe(case, batch_seed, max_bytes)
                    known = entries_by_id.get(recipe["id"])
                    if known is None:
                        if len(state_entries) >= effective_max_entries:
                            capacity_skipped += 1
                        else:
                            entries_by_id[recipe["id"]] = recipe
                            entries.append(recipe)
                            state_entries.append(_copy_recipe(recipe))
                            newly_persisted += 1
                    elif known != recipe:
                        raise CorpusError("generated recipe conflicts with an existing corpus entry id")
            if batch_failed:
                break
            batches_summary.append({
                "batch": batch_index,
                "seed": batch_seed,
                "rounds_completed": rounds_per_batch,
                "responses": dict(sorted(response_counts.items())),
                "mutation_kind_counts": dict(sorted(mutation_counts.items())),
                "min_generated_bytes": min_len,
                "max_generated_bytes": max_len,
            })
    finally:
        session.close()

    if new_finding is not None:
        batch_index, batch_seed, round_number, case, observation = new_finding
        artifact_root, artifact_base = _artifact_base(output_parent, state_path)
        metadata, _artifact = _minimize_and_write(
            command, case, observation,
            source={"kind": "generated_batch", "batch": batch_index, "seed": batch_seed, "round": round_number, "mutations": list(case.mutations)},
            timeout=timeout_value, seed=batch_seed, round_number=round_number,
            artifact_root=artifact_root, artifact_base_dir=artifact_base,
        )
        state_updated = False
        if state_path is not None:
            if metadata["id"] not in {item["id"] for item in state_findings}:
                if len(state_findings) >= MAX_FINDINGS:
                    raise CorpusError(f"state finding capacity ({MAX_FINDINGS}) is full; resolve findings before adding more")
                state_findings.append(metadata)
            _write_state(state_path, state_entries, state_findings)
            state_updated = True
        return _new_report(
            kind=kind, status=STATUS_FINDINGS, campaign=campaign_obj(),
            entries=entries, entries_replayed=entries_replayed, entries_passed=entries_passed,
            entries_failed=0, findings_replayed=0, findings_reproduced=0,
            entries_newly_persisted=newly_persisted, entries_capacity_skipped=capacity_skipped,
            state_updated=state_updated, findings=[metadata], errors=[],
        )

    state_updated = False
    if state_path is not None:
        _write_state(state_path, state_entries, state_findings)
        state_updated = True
    return _new_report(
        kind=kind, status=STATUS_CLEAN, campaign=campaign_obj(),
        entries=entries, entries_replayed=entries_replayed, entries_passed=entries_passed,
        entries_failed=0, findings_replayed=0, findings_reproduced=0,
        entries_newly_persisted=newly_persisted, entries_capacity_skipped=capacity_skipped,
        state_updated=state_updated, findings=[], errors=[],
    )


def check_corpus(
    probe_command: Sequence[str],
    *,
    timeout: float = fuzz.DEFAULT_TIMEOUT_SECONDS,
    corpus_paths: Sequence[str | os.PathLike[str]] = (),
    state_dir: str | os.PathLike[str] | None = None,
    include_builtin: bool = True,
    allow_default_checked_in: bool = False,
    output_parent: str | os.PathLike[str] | None = None,
    checked_in_recipes: Sequence[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Replay stored healthy recipes and minimized findings without new mutations."""
    settings = validate_campaign_settings(batches=1, rounds=1, timeout=timeout)
    timeout_value = settings["timeout"]
    command = _require_probe_command(probe_command)
    checked_in = (
        _checked_in_recipes()
        if checked_in_recipes is None
        else [validate_recipe(recipe, f"checked_in[{index}]") for index, recipe in enumerate(checked_in_recipes)]
    )
    sources = list(corpus_paths)
    use_builtin = include_builtin
    if allow_default_checked_in and not sources and state_dir is None:
        sources = [DEFAULT_CHECKED_IN_PATH]
        use_builtin = False

    entries: list[dict[str, Any]] = []
    entries_by_id: dict[str, dict[str, Any]] = {}
    loaded_findings: list[LoadedFinding] = []
    findings_by_id: dict[str, dict[str, Any]] = {}

    def add_entries(items: Iterable[dict[str, Any]]) -> None:
        for recipe in items:
            normalized = validate_recipe(recipe)
            prior = entries_by_id.get(normalized["id"])
            if prior is None:
                entries_by_id[normalized["id"]] = normalized
                entries.append(normalized)
            elif prior != normalized:
                raise CorpusError("conflicting duplicate corpus entry id")

    def add_findings(items: Iterable[LoadedFinding]) -> None:
        for loaded in items:
            prior = findings_by_id.get(loaded.metadata["id"])
            if prior is None:
                findings_by_id[loaded.metadata["id"]] = loaded.metadata
                loaded_findings.append(loaded)
            elif prior != loaded.metadata:
                raise CorpusError("conflicting duplicate finding id")

    if use_builtin:
        add_entries(checked_in)
    for corpus_path in sources:
        source_entries, source_findings = load_corpus_source(corpus_path)
        add_entries(source_entries)
        add_findings(source_findings)
    state_path = Path(state_dir) if state_dir is not None else None
    if state_path is not None:
        manifest = _load_state_directory(state_path, must_exist=True)
        assert manifest is not None
        add_entries(manifest["entries"])
        add_findings(_findings_from_manifest(manifest, state_path))

    replay = _replay_entries(command, entries, timeout_value)
    entries_replayed = replay["replayed"]
    entries_passed = replay["passed"]
    entries_failed = replay["failed"]
    kind = "corpus_check"
    if replay["failure"] is not None:
        recipe, case, observation = replay["failure"]
        artifact_root, artifact_base = _artifact_base(output_parent, None)
        metadata, _artifact = _minimize_and_write(
            command, case, observation,
            source={"kind": "corpus_entry", "batch": None, "seed": recipe["seed"], "round": recipe["round"], "mutations": list(recipe["mutations"])},
            timeout=timeout_value, seed=recipe["seed"], round_number=recipe["round"],
            artifact_root=artifact_root, artifact_base_dir=artifact_base,
        )
        return _new_report(
            kind=kind, status=STATUS_FINDINGS, campaign=None, entries=entries,
            entries_replayed=entries_replayed, entries_passed=entries_passed, entries_failed=entries_failed,
            findings_replayed=0, findings_reproduced=0, findings=[metadata], errors=[],
        )
    finding_replay = _replay_findings(command, loaded_findings, timeout_value)
    stored_reproduced = finding_replay["reproduced"]
    stored_mismatches = finding_replay["mismatches"]
    if stored_mismatches:
        status = STATUS_CORPUS_ERROR
    elif stored_reproduced:
        status = STATUS_FINDINGS
    else:
        status = STATUS_CLEAN
    return _new_report(
        kind=kind, status=status, campaign=None, entries=entries,
        entries_replayed=entries_replayed, entries_passed=entries_passed, entries_failed=0,
        findings_replayed=finding_replay["replayed"], findings_reproduced=len(stored_reproduced),
        findings=stored_reproduced, errors=stored_mismatches,
    )


def replay_counterexample(
    probe_command: Sequence[str],
    artifact_path: str | os.PathLike[str],
    *,
    timeout: float = fuzz.DEFAULT_TIMEOUT_SECONDS,
) -> dict[str, Any]:
    """Replay one local minimized counterexample JSON against a fresh probe."""
    settings = validate_campaign_settings(batches=1, rounds=1, timeout=timeout)
    timeout_value = settings["timeout"]
    command = _require_probe_command(probe_command)
    path = Path(artifact_path)
    artifact = validate_artifact(_read_json(path, MAX_ARTIFACT_BYTES, "counterexample artifact"))
    data = bytes.fromhex(artifact["minimized_hex"])
    observation = fuzz.observe_once(command, data, timeout_value)
    expected = artifact["failure_category"]
    reproduced = observation.category == expected
    # The artifact directory name identifies the local store convention.
    root = "state" if path.parent.name == "counterexamples" else "report"
    metadata = metadata_from_artifact(artifact, root)
    findings = [metadata] if reproduced else []
    errors: list[dict[str, Any]] = []
    if not reproduced:
        errors.append({
            "code": "counterexample_not_reproduced" if observation.category is None else "counterexample_category_changed",
            "id": artifact["id"],
            "expected_category": expected,
            "observed_category": observation.category,
        })
    return _new_report(
        kind="counterexample_replay",
        status=STATUS_FINDINGS if reproduced else STATUS_CORPUS_ERROR,
        campaign=None,
        entries=[],
        entries_replayed=0,
        entries_passed=0,
        entries_failed=0,
        findings_replayed=1,
        findings_reproduced=1 if reproduced else 0,
        findings=findings,
        errors=errors,
    )


# ---------------------------------------------------------------------------
# CLI


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Offline deterministic persistent-corpus replay and derived-batch parser fuzzing via q0_fuzz.py. "
            "Exit 0: no-findings-observed; 1: findings-observed or corpus-error; 2: usage/setup/manifest error."
        ),
        epilog=(
            "Checked-in corpus replay: --check (defaults to reports/corpus-fuzz.json) or --replay PATH. "
            "A state/corpus directory contains manifest.json (recipe-only entries plus finding metadata); "
            "raw minimized bytes live only in <state>/counterexamples/<id>.json or "
            "<output-parent>/corpus-fuzz-counterexamples/<id>.json, never in reports. "
            "A clean run is bounded evidence only and does not close Q0."
        ),
    )
    parser.add_argument("--seed", type=fuzz._seed_argument, default=None, help=f"master PRNG seed for derived batch seeds (default {DEFAULT_SEED} / {hex(DEFAULT_SEED)})")
    parser.add_argument("--batches", type=int, default=None, help=f"number of derived batches, 1..{MAX_BATCHES} (default {DEFAULT_BATCHES})")
    parser.add_argument("--rounds", type=int, default=None, help=f"rounds per batch, 1..{fuzz.MAX_ROUNDS} (default {DEFAULT_ROUNDS}); batches*rounds <= {MAX_TOTAL_ROUNDS}")
    parser.add_argument("--max-bytes", type=int, default=None, help=f"per-input byte cap, {fuzz.MIN_MAX_BYTES}..{fuzz.MAX_GENERATED_BYTES} (default {fuzz.DEFAULT_MAX_BYTES})")
    parser.add_argument("--timeout", type=float, default=None, help=f"per-request timeout seconds, <= {fuzz.MAX_TIMEOUT_SECONDS:g} (default {fuzz.DEFAULT_TIMEOUT_SECONDS:g})")
    parser.add_argument("--max-corpus-entries", type=int, default=None, help=f"bound for newly persisted state entries, 0..{MAX_CORPUS_ENTRIES} (default {MAX_CORPUS_ENTRIES})")
    parser.add_argument("--output", type=Path, help="write the sanitized machine-readable report JSON here (stdout if omitted)")
    parser.add_argument("--probe", type=Path, help="use this existing config_probe executable instead of building offline")
    parser.add_argument("--state", type=Path, metavar="DIR", help="persistent local state directory (manifest.json + counterexamples/); read-only under --check")
    parser.add_argument("--corpus", type=Path, action="append", default=None, metavar="PATH", help="extra read-only corpus source: report/state JSON file or state-style directory (repeatable)")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="replay stored corpus entries/findings only; no new mutations")
    mode.add_argument("--replay", type=Path, metavar="PATH", help="replay one counterexample artifact, or one corpus report/state file or directory")
    return parser


def _summary_line(report: dict[str, Any], output_label: str | os.PathLike[str]) -> str:
    status = report["status"]
    totals = report["totals"]
    if status == STATUS_CLEAN:
        return (
            f"no-findings-observed: {totals['generated_rounds']} generated round(s), "
            f"{totals['corpus_entry_replays']} corpus entry replay(s), "
            f"{totals['stored_finding_replays']} stored finding replay(s), "
            f"{totals['checks_total']} check(s); report: {output_label}"
        )
    if status == STATUS_FINDINGS:
        categories = sorted({item["failure_category"] for item in report["findings"]})
        return f"findings-observed: {len(report['findings'])} recorded finding(s) [{', '.join(categories)}]; report: {output_label}"
    codes = sorted({item["code"] for item in report["errors"]})
    return f"corpus-error: {len(report['errors'])} stored finding mismatch(es) [{', '.join(codes)}]; report: {output_label}"


def main(argv: Sequence[str] | None = None) -> int:
    parser = _parser()
    args = parser.parse_args(argv)
    campaign_only = {
        "--seed": args.seed,
        "--batches": args.batches,
        "--rounds": args.rounds,
        "--max-bytes": args.max_bytes,
        "--max-corpus-entries": args.max_corpus_entries,
    }
    check_mode = bool(args.check or args.replay is not None)
    if check_mode:
        misused = [flag for flag, value in campaign_only.items() if value is not None]
        if misused:
            parser.error(f"{', '.join(misused)} not allowed with --check/--replay")
        if args.replay is not None and (args.corpus or args.state is not None):
            parser.error("--replay cannot be combined with --corpus or --state")
    timeout_arg = fuzz.DEFAULT_TIMEOUT_SECONDS if args.timeout is None else args.timeout
    if not math.isfinite(float(timeout_arg)) or not 0 < float(timeout_arg) <= fuzz.MAX_TIMEOUT_SECONDS:
        parser.error(f"--timeout must be finite and in (0, {fuzz.MAX_TIMEOUT_SECONDS:g}] seconds")

    try:
        schema: Any = None
        replay_path: Path | None = None
        if args.replay is not None:
            replay_path = args.replay
            if replay_path.exists():
                if replay_path.is_file():
                    peek = _read_json(replay_path, max(MAX_CORPUS_FILE_BYTES, MAX_ARTIFACT_BYTES), "replay source")
                    if type(peek) is not dict:
                        raise CorpusError("replay source: expected a JSON object")
                    schema = peek.get("schema")
                    if schema not in (ARTIFACT_SCHEMA, STATE_SCHEMA, REPORT_SCHEMA):
                        raise CorpusError("replay source: unsupported schema")
                elif not replay_path.is_dir():
                    raise CorpusError("replay path is neither a regular file nor a directory")
            # A missing replay path is rejected by the loader below.

        # Resolve the probe (build offline when --probe is omitted).
        if args.probe is not None:
            probe_path = args.probe.expanduser().resolve()
            if not probe_path.is_file():
                raise RuntimeError(f"probe executable does not exist or is not a file: {args.probe}")
            command = [str(probe_path)]
        else:
            built, _build_command = fuzz.build_probe(root=ROOT)
            command = [str(built)]

        if args.replay is not None:
            if replay_path.is_dir():
                report = check_corpus(
                    command, timeout=timeout_arg, corpus_paths=[replay_path],
                    include_builtin=False, allow_default_checked_in=False,
                    output_parent=args.output.parent if args.output is not None else None,
                )
            elif schema == ARTIFACT_SCHEMA:
                report = replay_counterexample(command, replay_path, timeout=timeout_arg)
            else:
                report = check_corpus(
                    command, timeout=timeout_arg, corpus_paths=[replay_path],
                    include_builtin=False, allow_default_checked_in=False,
                    output_parent=args.output.parent if args.output is not None else None,
                )
        elif args.check:
            report = check_corpus(
                command, timeout=timeout_arg,
                corpus_paths=list(args.corpus or ()), state_dir=args.state,
                include_builtin=True, allow_default_checked_in=True,
                output_parent=args.output.parent if args.output is not None else None,
            )
        else:
            settings = validate_campaign_settings(
                seed=DEFAULT_SEED if args.seed is None else args.seed,
                batches=DEFAULT_BATCHES if args.batches is None else args.batches,
                rounds=DEFAULT_ROUNDS if args.rounds is None else args.rounds,
                max_bytes=fuzz.DEFAULT_MAX_BYTES if args.max_bytes is None else args.max_bytes,
                timeout=timeout_arg,
                max_entries=MAX_CORPUS_ENTRIES if args.max_corpus_entries is None else args.max_corpus_entries,
            )
            report = run_campaign(
                command,
                seed=settings["seed"], batches=settings["batches"], rounds=settings["rounds"],
                max_bytes=settings["max_bytes"], timeout=settings["timeout"], max_entries=settings["max_entries"],
                corpus_paths=list(args.corpus or ()), state_dir=args.state,
                output_parent=args.output.parent if args.output is not None else None,
            )
        if args.output is not None:
            _write_json_atomic(args.output, report)
    except (CorpusError, ValueError, TypeError, RuntimeError, OSError) as exc:
        print(f"q0_corpus_fuzz: error: {exc}", file=sys.stderr)
        return 2

    if args.output is None:
        print(json.dumps(report, indent=2, ensure_ascii=False))
    else:
        print(_summary_line(report, args.output))
    return 0 if report["status"] == STATUS_CLEAN else 1


if __name__ == "__main__":
    raise SystemExit(main())
