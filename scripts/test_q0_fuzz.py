#!/usr/bin/env python3
"""Stdlib-only unit and synthetic-oracle tests for the Q0 config fuzz runner.

Run with the caller-provided offline Cargo cache, for example:
  CARGO_HOME="${CARGO_HOME:?set to an offline Cargo cache}" \
    python3 -m unittest -v scripts/test_q0_fuzz.py

No production fault is injected or required. Synthetic fault responses come
from a clearly named Python test oracle, never from yone-core.
"""

from __future__ import annotations

from collections import Counter
import hashlib
import json
import math
import os
from pathlib import Path
import random
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
import q0_fuzz as fuzz  # noqa: E402


def _is_utf8(data: bytes) -> bool:
    try:
        data.decode("utf-8")
    except UnicodeDecodeError:
        return False
    return True


SYNTHETIC_MARKER = b"FUZZ_FAULT_MARKER"
SYNTHETIC_FIXTURE = (
    "# synthetic oracle fixture caf\u00e9\n"
    "noise: alpha\n"
    "noise: beta\n"
    "FUZZ_FAULT_MARKER\n"
    "noise: gamma\n"
    "noise: delta\n"
    "noise: epsilon\n"
).encode("utf-8")
SYNTHETIC_TIMEOUT = 0.5

# A deliberately faulty oracle used only to exercise the harness. It speaks the
# probe's line framing but is NOT the Rust probe and has no configuration parser.
SYNTHETIC_ORACLE_SOURCE = """import sys
import os
import time

MODE = sys.argv[1]
MARKER = b"FUZZ_FAULT_MARKER"

if MODE == "startup_delay_once":
    # Delay only the first process (O_EXCL marker); later fresh processes serve normally.
    try:
        fd = os.open(sys.argv[2], os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    except FileExistsError:
        pass
    else:
        os.write(fd, str(os.getpid()).encode("ascii"))
        os.close(fd)
        time.sleep(30)

for line in sys.stdin.buffer:
    parts = line.rstrip(b"\\n").split(b" ")
    if len(parts) != 2:
        raise SystemExit(2)
    request_id, hex_payload = parts
    raw = bytes.fromhex(hex_payload.decode("ascii"))
    if MARKER in raw and MODE != "startup_delay_once":
        if MODE == "rust_panic":
            sys.stderr.write("thread 'main' panicked at synthetic test oracle: injected panic\\n")
            sys.stderr.flush()
            raise SystemExit(101)
        if MODE == "nonzero_exit":
            sys.stderr.write("synthetic oracle: injected non-panic exit\\n")
            sys.stderr.flush()
            raise SystemExit(7)
        if MODE == "timeout":
            if len(sys.argv) > 2:
                with open(sys.argv[2], "w", encoding="ascii") as handle:
                    handle.write(str(os.getpid()))
            time.sleep(30)
            continue
        if MODE == "protocol_anomaly":
            sys.stdout.write(request_id.decode("ascii") + " SYNTHETIC_NONCE_BROKEN_RESPONSE\\n")
            sys.stdout.flush()
            continue
        raise SystemExit(2)
    if raw.strip() == b"VALID":
        sys.stdout.write(request_id.decode("ascii") + " ok\\n")
    else:
        sys.stdout.write(request_id.decode("ascii") + " err SYNTHETIC_ERR -\\n")
    sys.stdout.flush()
"""


class SeedAndMutationTests(unittest.TestCase):
    def test_corpus_is_deterministic_utf8_and_covers_config_edges(self):
        first = fuzz.build_seed_corpus()
        self.assertEqual(first, fuzz.build_seed_corpus())
        self.assertEqual(len(first), 5)
        self.assertEqual(len(set(first)), 5)
        for seed in first:
            self.assertIsInstance(seed, bytes)
            self.assertTrue(_is_utf8(seed))
            self.assertLessEqual(len(seed), fuzz.DEFAULT_MAX_BYTES)
        corpus = b"\n".join(first)
        self.assertIn(fuzz.FUZZ_PASSWORD_SENTINEL.encode(), corpus)
        self.assertIn("fuzz-placeholder", fuzz.FUZZ_PASSWORD_SENTINEL)
        self.assertIn("caf\u00e9".encode(), corpus)
        self.assertIn("\U0001f600".encode(), corpus)
        self.assertIn(b"mixed-port: 0\n", corpus)
        self.assertIn(b"mixed-port: 65535\n", corpus)
        self.assertIn(b'bind-address: "::1"', corpus)
        self.assertIn(b"IP-CIDR6,2001:db8::/32", corpus)
        self.assertIn(b"mode: RULE", corpus)
        self.assertIn(b"mode: rule\nmixed-port: 0", first[0])

    def test_defaults_are_fixed_and_bounds_reject_invalid_settings(self):
        self.assertEqual(fuzz.DEFAULT_SEED, 0x594F4E45)
        self.assertEqual(fuzz.DEFAULT_ROUNDS, 256)
        self.assertEqual(fuzz.MAX_ROUNDS, 4096)
        self.assertEqual(fuzz.DEFAULT_MAX_BYTES, 8192)
        self.assertEqual(fuzz.MAX_GENERATED_BYTES, 65536)
        self.assertEqual(fuzz.DEFAULT_TIMEOUT_SECONDS, 2.0)
        self.assertEqual(fuzz.MAX_TIMEOUT_SECONDS, 30.0)
        self.assertLessEqual(fuzz.MAX_GENERATED_BYTES, fuzz.PROBE_MAX_REQUEST_BYTES)
        bad_settings = (
            {"seed": -1}, {"seed": 2**64}, {"seed": True}, {"seed": 1.5},
            {"rounds": 0}, {"rounds": fuzz.MAX_ROUNDS + 1}, {"rounds": False},
            {"max_bytes": 0}, {"max_bytes": fuzz.MAX_GENERATED_BYTES + 1}, {"max_bytes": True},
        )
        for overrides in bad_settings:
            with self.subTest(overrides=overrides), self.assertRaises(ValueError):
                fuzz.generate_cases(**overrides)
        for timeout in (0.0, -1.0, math.nan, math.inf, fuzz.MAX_TIMEOUT_SECONDS + 0.01, True):
            with self.subTest(timeout=timeout), self.assertRaises(ValueError):
                fuzz.run_campaign(["unused-probe"], rounds=1, timeout=timeout)
            with self.subTest(probe_session_timeout=timeout), self.assertRaises(ValueError):
                fuzz.ProbeSession(["unused-probe"], timeout=timeout)
        with self.assertRaises(ValueError):
            fuzz.run_campaign([], rounds=1)
        with self.assertRaises(ValueError):
            fuzz.generate_cases(seeds=[])
        with self.assertRaises(TypeError):
            fuzz.generate_cases(seeds=["not-bytes"])

    def test_generated_cases_are_reproducible_seed_sensitive_and_prefix_stable(self):
        first = fuzz.generate_cases(seed=0x594F4E45, rounds=96)
        second = fuzz.generate_cases(seed=0x594F4E45, rounds=96)
        self.assertEqual(first, second)
        other = fuzz.generate_cases(seed=0x594F4E46, rounds=96)
        self.assertNotEqual([case.data for case in first], [case.data for case in other])
        self.assertEqual(fuzz.generate_cases(seed=0x594F4E45, rounds=13), first[:13])
        self.assertEqual([case.round_index for case in first], list(range(96)))
        for case in first:
            self.assertTrue(1 <= len(case.mutations) <= 3)
            self.assertIn(case.base_index, range(len(fuzz.build_seed_corpus())))

    def test_default_generated_stream_hits_every_family_and_boundary_class(self):
        cases = fuzz.generate_cases(rounds=fuzz.DEFAULT_ROUNDS)
        self.assertEqual(len(cases), fuzz.DEFAULT_ROUNDS)
        for case in cases:
            self.assertLessEqual(len(case.data), fuzz.DEFAULT_MAX_BYTES)
            self.assertTrue(1 <= len(case.mutations) <= 3)
        families = Counter(m.split(":", 1)[0] for case in cases for m in case.mutations)
        self.assertEqual(
            set(families),
            {"structured", "byte", "line", "unicode_boundary", "truncate"},
        )
        for family in families:
            self.assertGreater(families[family], 0)
        payloads = [case.data for case in cases]
        self.assertGreater(sum(not _is_utf8(data) for data in payloads), 0)
        self.assertGreater(sum(b"\x00" in data for data in payloads), 0)
        self.assertGreater(sum(data.startswith(b"\xef\xbb\xbf") or b"\xef\xbb\xbf" in data for data in payloads), 0)
        self.assertGreater(sum(b"\r" in data for data in payloads), 0)
        self.assertGreater(sum(not data.endswith(b"\n") for data in payloads), 0)
        self.assertIn(0, [len(data) for data in payloads])
        self.assertGreater(sum(_is_utf8(data) for data in payloads), 0)

    def test_generated_cases_never_exceed_any_max_bytes_edge(self):
        oversized = b"mode: direct\n" + b"x" * 100_000 + b"\xff\x00"
        for cap in (1, 7, 64, fuzz.DEFAULT_MAX_BYTES, fuzz.MAX_GENERATED_BYTES):
            with self.subTest(max_bytes=cap):
                cases = fuzz.generate_cases(
                    seed=0xDECAFBAD, rounds=24, max_bytes=cap,
                    seeds=[oversized, b"\xff" * 333, b"", b"caf\xc3\xa9\n"],
                )
                self.assertEqual(len(cases), 24)
                for case in cases:
                    self.assertLessEqual(len(case.data), cap)
                self.assertGreater(max(len(case.data) for case in cases), 0)

    def test_byte_and_unicode_mutators_make_hostile_bytes_within_cap(self):
        base = fuzz.build_seed_corpus()[2]
        unicode_base = fuzz.build_seed_corpus()[1]
        rng = random.Random(0xC0DE)
        byte_ops: Counter = Counter()
        byte_invalid = byte_nul = 0
        for _ in range(240):
            out, op = fuzz.mutate_byte(base, rng, 128)
            self.assertLessEqual(len(out), 128)
            byte_ops[op] += 1
            byte_invalid += not _is_utf8(out)
            byte_nul += b"\x00" in out
        self.assertEqual(set(byte_ops), {"overwrite", "insert", "delete_range", "bit_flip"})
        self.assertGreater(byte_invalid, 0)
        self.assertGreater(byte_nul, 0)
        tokens = fuzz.UNICODE_BOUNDARY_TOKENS
        for token in ("\ufeff".encode(), "\u2028".encode(), "\U0001f600".encode(), b"\xc0\x80", b"\xed\xa0\x80", b"\xf0\x9f\x98"):
            self.assertIn(token, tokens)
        unicode_ops: Counter = Counter()
        unicode_invalid = unicode_nul = 0
        for _ in range(240):
            out, op = fuzz.mutate_unicode_boundary(unicode_base, rng, 128)
            self.assertLessEqual(len(out), 128)
            unicode_ops[op] += 1
            unicode_invalid += not _is_utf8(out)
            unicode_nul += b"\x00" in out
        self.assertEqual(set(unicode_ops), {"insert_boundary_token", "replace_multibyte_byte", "cut_inside_multibyte"})
        self.assertGreater(unicode_invalid, 0)
        self.assertGreater(unicode_nul, 0)

    def test_line_and_truncate_mutators_preserve_lf_semantics_and_cap(self):
        self.assertEqual(fuzz._lf_lines(b"a\rb\r\nc\nlast"), [b"a\rb\r\n", b"c\n", b"last"])
        self.assertEqual(fuzz._lf_lines(b""), [])
        self.assertEqual(b"".join(fuzz._lf_lines(b"a\r\nb\nc")), b"a\r\nb\nc")
        base = fuzz.build_seed_corpus()[2]
        rng = random.Random(0xC0DE)
        line_ops: Counter = Counter()
        for _ in range(240):
            out, op = fuzz.mutate_line(base, rng, 128)
            self.assertLessEqual(len(out), 128)
            line_ops[op] += 1
        self.assertEqual(set(line_ops), {"delete", "duplicate", "swap", "join", "split"})
        sample = b"one\ntwo\nthree\n"
        seen_cuts = set()
        for _ in range(80):
            out, op = fuzz.mutate_truncate(sample, rng, 7)
            self.assertEqual(op, "cut")
            self.assertLessEqual(len(out), 7)
            self.assertEqual(out, sample[: len(out)])
            seen_cuts.add(len(out))
        self.assertGreater(len(seen_cuts), 1)
        self.assertIn(7, seen_cuts)
        self.assertLessEqual(len(fuzz.mutate_truncate(sample, rng, 5)[0]), 5)
        self.assertEqual(fuzz.mutate_truncate(b"", rng, 7), (b"", "empty"))

    def test_every_mutator_handles_empty_input_small_cap_and_structured_ops(self):
        base = fuzz.build_seed_corpus()[2]
        rng = random.Random(0xC0DE)
        structured_ops: Counter = Counter()
        for name, mutate in fuzz._MUTATORS:
            for cap in (1, 2, 8):
                for sample in (b"", b"a\n", base):
                    with self.subTest(mutator=name, cap=cap, sample_len=len(sample)):
                        out, detail = mutate(sample, rng, cap)
                        self.assertIsInstance(out, bytes)
                        self.assertLessEqual(len(out), cap)
                        self.assertTrue(detail)
            if name == "structured":
                for _ in range(240):
                    out, detail = fuzz.mutate_structured(base, rng, 128)
                    self.assertLessEqual(len(out), 128)
                    structured_ops[detail] += 1
        self.assertEqual(set(structured_ops), {"insert_snippet", "append_fragment", "perturb_colon", "perturb_sequence", "indent_dedent"})


class ProtocolAndReducerUnitTests(unittest.TestCase):
    def test_response_grammar_accepts_only_exact_ascii_shapes(self):
        valid = {
            b"7 ok\n": "ok",
            b"7 err CONFIG_YAML_INVALID -\n": "err",
            b"7 err UNKNOWN_TARGET 12\n": "err",
            b"7 err A_1 -\n": "err",
            b"7 err " + b"A" * 64 + b" -\n": "err",
            b"7 invalid_utf8\n": "invalid_utf8",
            b"7 protocol_error malformed_request\n": "protocol_error",
            b"7 protocol_error invalid_hex\n": "protocol_error",
            b"7 protocol_error request_too_large\n": "protocol_error",
        }
        for raw, kind in valid.items():
            with self.subTest(valid=raw):
                observation = fuzz.validate_response_line(raw, 7)
                self.assertIsNone(observation.category)
                self.assertEqual(observation.response_kind, kind)
        malformed = (
            b"", b"7 ok", b"7 ok\n\n", b"8 ok\n", b"007 ok\n", b"7 ok extra\n", b"7  ok\n",
            b"7 ok\r\n", b"7 \xff\n", b"7 err bad -\n", b"7 err CODE 0\n", b"7 err CODE -1\n",
            b"7 err CODE 1 extra\n", b"7 protocol_error unknown\n", b"7 protocol_error\n",
            b"7 invalid_utf8 extra\n", b"7 unknown\n", b"7 err " + b"A" * 300 + b" -\n",
            b"7 err A" + b"A" * 64 + b" -\n",
        )
        for raw in malformed:
            with self.subTest(malformed=raw[:30]):
                observation = fuzz.validate_response_line(raw, 7)
                self.assertEqual(observation.category, "protocol_anomaly")
                self.assertTrue(observation.detail)
                self.assertLessEqual(len(observation.detail), 320)

    def test_ddmin_is_deterministic_and_reaches_one_minimal_deletion_fixed_point(self):
        units = [b"meta: alpha\n", b"KEEP-1\n", b"noise: x\n", b"KEEP-2\n", b"tail\n"]

        def fails(parts):
            joined = b"".join(parts)
            return b"KEEP-1" in joined and b"KEEP-2" in joined

        first, complete_first = fuzz.ddmin_units(units, fails)
        second, complete_second = fuzz.ddmin_units(units, fails)
        self.assertTrue(complete_first)
        self.assertTrue(complete_second)
        self.assertEqual(first, [b"KEEP-1\n", b"KEEP-2\n"])
        self.assertEqual(first, second)
        for index in range(len(first)):
            self.assertFalse(fails(first[:index] + first[index + 1 :]))
        empty, complete = fuzz.ddmin_units([b"a", b"b"], lambda parts: True)
        self.assertEqual(empty, [])
        self.assertTrue(complete)

    def test_ddmin_reports_incomplete_when_evaluation_budget_is_exhausted(self):
        calls = 0
        original = list(range(8))

        def fails(parts):
            nonlocal calls
            calls += 1
            return False

        result, complete = fuzz.ddmin_units(original, fails, lambda: calls >= 2)
        self.assertFalse(complete)
        self.assertEqual(result, original)
        self.assertEqual(calls, 2)


class RealProbeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # Inherits CARGO_HOME from the invoking test command; --offline is fixed.
        cls.probe, cls.build_command = fuzz.build_probe()

    def raw_once(self, payload: bytes, timeout: float = 5.0) -> subprocess.CompletedProcess:
        return subprocess.run(
            [str(self.probe)], input=payload, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            timeout=timeout, check=False,
        )

    def test_probe_was_built_offline_locked_from_example(self):
        self.assertTrue(self.probe.is_file())
        self.assertIn("--offline", self.build_command)
        self.assertIn("--locked", self.build_command)
        self.assertEqual(self.build_command[self.build_command.index("--example") + 1], "config_probe")

    def test_all_default_seeds_are_accepted_by_real_probe(self):
        # Generous per-request deadline: process/thread startup can be delayed on a loaded host.
        session = fuzz.ProbeSession([str(self.probe)], timeout=10.0)
        try:
            for index, seed in enumerate(fuzz.build_seed_corpus(), start=1):
                observation = session.request(index, seed)
                self.assertIsNone(observation.category)
                self.assertEqual(observation.response_kind, "ok", f"default seed #{index} was rejected")
                # The next request still uses the same persistent process.
                self.assertIsNotNone(session._proc)
                self.assertIsNone(session._proc.poll())
        finally:
            session.close()

    def test_probe_never_reflects_yaml_password_or_diagnostic_message(self):
        valid_seed = fuzz.build_seed_corpus()[2]
        self.assertIn(fuzz.FUZZ_PASSWORD_SENTINEL.encode(), valid_seed)
        raw_ok = self.raw_once(b"1 " + valid_seed.hex().encode() + b"\n")
        self.assertEqual(raw_ok.returncode, 0)
        self.assertEqual(raw_ok.stderr, b"")
        self.assertEqual(raw_ok.stdout, b"1 ok\n")
        # Even a rejected rule naming the sentinel produces only the stable enum.
        rejected = (
            "mode: rule\nmixed-port: 7890\nrules:\n"
            "  - DOMAIN,example.test,fuzz-placeholder-not-a-real-password\n"
            "  - MATCH,DIRECT\n"
        ).encode()
        raw_error = self.raw_once(b"2 " + rejected.hex().encode() + b"\n")
        self.assertEqual(raw_error.returncode, 0)
        self.assertEqual(raw_error.stderr, b"")
        self.assertEqual(raw_error.stdout.count(b"\n"), 1)
        parsed = fuzz.validate_response_line(raw_error.stdout, 2)
        self.assertIsNone(parsed.category)
        self.assertEqual(parsed.response_kind, "err")
        self.assertNotIn(fuzz.FUZZ_PASSWORD_SENTINEL.encode(), raw_error.stdout)
        self.assertNotIn(b"password", raw_error.stdout.lower())
        self.assertNotIn(b"rules", raw_error.stdout.lower())
        self.assertNotIn(b"example.test", raw_error.stdout.lower())

    def test_invalid_utf8_is_deterministic_and_session_stays_usable(self):
        invalid_payloads = [b"\xff\xfe", b"\x80", b"\xed\xa0\x80", b"\xf0\x9f\x98", b"caf\xc3", b"a\xffb"]
        # Generous per-request deadline: process/thread startup can be delayed on a loaded host.
        session = fuzz.ProbeSession([str(self.probe)], timeout=10.0)
        try:
            for index, payload in enumerate(invalid_payloads, start=1):
                observation = session.request(index, payload)
                self.assertIsNone(observation.category)
                self.assertEqual(observation.response_kind, "invalid_utf8")
            after = session.request(99, fuzz.build_seed_corpus()[0])
            self.assertEqual(after.response_kind, "ok")
            self.assertIsNone(session._proc.poll())
        finally:
            session.close()
        raw_a = self.raw_once(b"3 " + invalid_payloads[0].hex().encode() + b"\n")
        raw_b = self.raw_once(b"3 " + invalid_payloads[0].hex().encode() + b"\n")
        self.assertEqual((raw_a.returncode, raw_a.stdout, raw_a.stderr), (0, b"3 invalid_utf8\n", b""))
        self.assertEqual((raw_b.returncode, raw_b.stdout, raw_b.stderr), (raw_a.returncode, raw_a.stdout, raw_a.stderr))

    def test_real_probe_bounded_request_limit_and_recovery(self):
        huge = b"x" * (fuzz.PROBE_MAX_REQUEST_BYTES + 1)
        session = fuzz.ProbeSession([str(self.probe)], timeout=5.0)
        try:
            observation = session.request(1, huge)
            self.assertEqual(observation.response_kind, "protocol_error")
            self.assertIsNone(observation.category)
            # The exact cap is allowed through framing and reaches parse_config.
            allowed = session.request(2, b"#" * fuzz.PROBE_MAX_REQUEST_BYTES)
            self.assertEqual(allowed.response_kind, "err")
            self.assertIsNone(allowed.category)
            healthy = session.request(3, fuzz.build_seed_corpus()[0])
            self.assertEqual(healthy.response_kind, "ok")
            self.assertIsNone(session._proc.poll())
        finally:
            session.close()

    def test_real_probe_fixed_seed_smoke_is_reproducible_and_bounded(self):
        # The tool's documented default remains 2s; this regression gives a loaded host headroom.
        with tempfile.TemporaryDirectory(prefix="q0-fuzz-public-") as tmp:
            public_path = Path(tmp) / "smoke.json"
            first = fuzz.run_campaign([str(self.probe)], seed=fuzz.DEFAULT_SEED, rounds=32, max_bytes=fuzz.DEFAULT_MAX_BYTES, timeout=10.0, output_path=public_path)
            self.assertEqual(json.loads(public_path.read_text(encoding="utf-8")), first)
            self.assertNotIn(str(self.probe), public_path.read_text(encoding="utf-8"))
        second = fuzz.run_campaign([str(self.probe)], seed=fuzz.DEFAULT_SEED, rounds=32, max_bytes=fuzz.DEFAULT_MAX_BYTES, timeout=10.0)
        self.assertEqual(first, second)
        self.assertEqual(first["schema"], fuzz.REPORT_SCHEMA)
        self.assertEqual(first["kind"], "bounded_run")
        self.assertEqual(first["outcome"], "no_findings_observed")
        self.assertEqual(first["rounds_requested"], 32)
        self.assertEqual(first["rounds_completed"], 32)
        self.assertEqual(first["seed"], fuzz.DEFAULT_SEED)
        self.assertEqual(first["failures"], [])
        stats = first["statistics"]
        self.assertEqual(sum(stats["responses"].values()), 32)
        self.assertTrue(set(stats["responses"]) <= {"ok", "err", "invalid_utf8", "protocol_error"})
        self.assertGreater(stats["responses"].get("err", 0), 0)
        self.assertGreater(stats["responses"].get("invalid_utf8", 0), 0)
        self.assertEqual(set(stats["mutation_kind_counts"]), {"byte", "structured", "line", "unicode_boundary", "truncate"})
        self.assertTrue(all(count > 0 for count in stats["mutation_kind_counts"].values()))
        self.assertGreaterEqual(stats["min_generated_bytes"], 0)
        self.assertLessEqual(stats["max_generated_bytes"], fuzz.DEFAULT_MAX_BYTES)
        self.assertIn("NOT proof", first["disclaimer"])
        self.assertTrue(first["not_proven"])
        self.assertEqual(first["probe_origin"], "explicit_local_probe")
        self.assertIn("not built by this runner", first["probe_provenance"])
        for leaked_key in ("command", "build_command", "original_hex", "minimized_hex", "failure_detail"):
            self.assertNotIn(leaked_key, first)
        with self.assertRaises(ValueError):
            fuzz.run_campaign([str(self.probe)], rounds=1, timeout=1.0, probe_origin="unknown")
        with self.assertRaises(ValueError):
            fuzz.run_campaign([str(self.probe)], rounds=1, timeout=1.0, replay_path=fuzz.ROOT / "reports" / "private-replay-must-not-be-written.json")


class SyntheticOracleTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory(prefix="q0-fuzz-synthetic-")
        cls.oracle = Path(cls._tmp.name) / "fault_oracle.py"
        cls.oracle.write_text(SYNTHETIC_ORACLE_SOURCE, encoding="utf-8")
        cls.python = os.path.abspath(sys.executable)

    @classmethod
    def tearDownClass(cls):
        cls._tmp.cleanup()

    def oracle_command(self, mode: str, *extra: str) -> list[str]:
        return [self.python, str(self.oracle), mode, *extra]

    def _assert_pid_reaped(self, pid: int) -> None:
        if os.name != "posix":
            return
        deadline = time.monotonic() + 1.0
        while time.monotonic() < deadline:
            try:
                os.kill(pid, 0)
            except ProcessLookupError:
                return
            time.sleep(0.01)
        self.fail(f"probe process {pid} is still alive after timeout cleanup")

    def _assert_no_new_threads(self, baseline: set[threading.Thread]) -> None:
        deadline = time.monotonic() + 1.0
        while time.monotonic() < deadline:
            extra = [thread for thread in threading.enumerate() if thread not in baseline and thread.is_alive()]
            if not extra:
                return
            time.sleep(0.01)
        self.fail(f"probe threads leaked after timeout cleanup: {extra!r}")

    def test_normal_first_round_control_completes_one_request(self):
        healthy_fixture = SYNTHETIC_FIXTURE.replace(SYNTHETIC_MARKER, b"noise: benign")
        self.assertNotIn(SYNTHETIC_MARKER, healthy_fixture)
        report = fuzz.run_campaign(
            self.oracle_command("rust_panic"), seed=1, rounds=1,
            seeds=[healthy_fixture], timeout=SYNTHETIC_TIMEOUT,
            probe_origin="synthetic_test_oracle",
        )
        self.assertEqual(report["kind"], "bounded_run")
        self.assertEqual(report["outcome"], "no_findings_observed")
        self.assertEqual(report["rounds_completed"], 1)
        self.assertEqual(report["failures"], [])
        self.assertEqual(sum(report["statistics"]["responses"].values()), 1)

    def test_startup_delay_times_out_before_first_request_and_recovers(self):
        baseline = set(threading.enumerate())
        with tempfile.TemporaryDirectory(prefix="q0-fuzz-startup-") as tmp:
            marker = Path(tmp) / "started-once"
            command = self.oracle_command("startup_delay_once", str(marker))
            session = fuzz.ProbeSession(command, timeout=0.3)
            try:
                started = time.monotonic()
                observation = session.request(1, SYNTHETIC_MARKER + b"\n")
                elapsed = time.monotonic() - started
            finally:
                session.close()
            self.assertEqual(observation.category, "timeout")
            self.assertEqual(observation.timeout_stage, "startup_readiness_read")
            self.assertIn("startup readiness", observation.detail)
            self.assertGreaterEqual(elapsed, 0.25)
            self.assertLess(elapsed, 2.0, "startup readiness timeout must stay bounded")
            self.assertIsNone(session._proc)
            self.assertFalse(session._ready)
            first_pid = int(marker.read_text(encoding="ascii"))
            self._assert_pid_reaped(first_pid)
            self._assert_no_new_threads(baseline)

            # The next request starts a new process; the exclusive marker makes
            # that fresh process healthy, proving recovery without retrying the timed-out round.
            session = fuzz.ProbeSession(command, timeout=0.5)
            try:
                recovered = session.request(2, b"mode: rule\n")
                self.assertIsNone(recovered.category)
                self.assertEqual(recovered.response_kind, "err")
                self.assertTrue(session._ready)
                self.assertIsNotNone(session._proc)
            finally:
                session.close()
            self.assertEqual(int(marker.read_text(encoding="ascii")), first_pid)
            self._assert_no_new_threads(baseline)

    def test_request_stall_after_arrival_times_out_in_read_and_reclaims_child(self):
        baseline = set(threading.enumerate())
        with tempfile.TemporaryDirectory(prefix="q0-fuzz-stall-") as tmp:
            pid_file = Path(tmp) / "request-arrived-pid"
            session = fuzz.ProbeSession(self.oracle_command("timeout", str(pid_file)), timeout=0.3)
            try:
                started = time.monotonic()
                observation = session.request(1, SYNTHETIC_MARKER + b"\n")
                elapsed = time.monotonic() - started
            finally:
                session.close()
            self.assertEqual(observation.category, "timeout")
            self.assertEqual(observation.timeout_stage, "request_read")
            self.assertIn("request response", observation.detail)
            self.assertGreaterEqual(elapsed, 0.25)
            self.assertLess(elapsed, 2.0, "request read timeout must stay bounded")
            # The child wrote its pid only after reading the full fuzz request,
            # so arrival is observed and the hang is strictly post-arrival.
            child_pid = int(pid_file.read_text(encoding="ascii"))
            self.assertIsNone(session._proc)
            self._assert_pid_reaped(child_pid)
            self._assert_no_new_threads(baseline)

    def test_startup_timeout_is_reported_publicly_without_flaky_fresh_reproduction(self):
        expected_original = fuzz.generate_cases(
            seed=1, rounds=8, max_bytes=fuzz.DEFAULT_MAX_BYTES, seeds=[SYNTHETIC_FIXTURE]
        )[0]
        with tempfile.TemporaryDirectory(prefix="q0-fuzz-startup-public-") as tmp:
            marker = Path(tmp) / "started-once"
            public_path = Path(tmp) / "public" / "finding.json"
            replay_path = Path(tmp) / "private" / "replay.json"
            report = fuzz.run_campaign(
                self.oracle_command("startup_delay_once", str(marker)), seed=1, rounds=8,
                seeds=[SYNTHETIC_FIXTURE], timeout=0.3,
                build_command=["synthetic-test-oracle", "--not-produced-by-cargo"],
                output_path=public_path, replay_path=replay_path,
                probe_origin="synthetic_test_oracle",
            )
            text = public_path.read_text(encoding="utf-8")
            self.assertEqual(json.loads(text), report)
            self.assertEqual(report["kind"], "finding")
            self.assertEqual(report["failure_category"], "timeout")
            self.assertEqual(report["timeout_stage"], "startup_readiness_read")
            self.assertEqual(report["round"], 1)
            self.assertEqual(report["original_sha256"], hashlib.sha256(expected_original.data).hexdigest())
            fresh = report["fresh_process_reproduction"]
            self.assertFalse(fresh["original_reproduced_in_fresh_process"])
            self.assertIsNone(fresh["original_fresh_category"])
            self.assertIsNone(fresh["original_fresh_timeout_stage"])
            self.assertNotIn(str(marker), text)
            self.assertNotIn(tmp, text)
            self.assertNotIn(SYNTHETIC_MARKER.hex(), text)
            self.assertNotIn("--not-produced-by-cargo", text)
            for leaked_key in ("command", "build_command", "original_hex", "minimized_hex", "failure_detail", "reducer_detail"):
                self.assertNotIn(leaked_key, report)

    def test_control_faulty_oracle_is_healthy_without_marker(self):
        for mode in ("rust_panic", "nonzero_exit", "timeout", "protocol_anomaly"):
            with self.subTest(mode=mode):
                observation = fuzz.observe_once(self.oracle_command(mode), b"mode: rule\n", timeout=SYNTHETIC_TIMEOUT)
                self.assertIsNone(observation.category)
                self.assertEqual(observation.response_kind, "err")

    def test_synthetic_faults_are_detected_minimized_persisted_and_reproduced(self):
        modes = ("rust_panic", "nonzero_exit", "timeout", "protocol_anomaly")
        expected_original = fuzz.generate_cases(
            seed=1, rounds=8, max_bytes=fuzz.DEFAULT_MAX_BYTES, seeds=[SYNTHETIC_FIXTURE]
        )[0]
        self.assertEqual(expected_original.round_index, 0)
        self.assertIn(SYNTHETIC_MARKER, expected_original.data)
        self.assertGreater(len(expected_original.data), len(SYNTHETIC_MARKER))
        for mode in modes:
            with self.subTest(mode=mode), tempfile.TemporaryDirectory(prefix="q0-fuzz-replay-") as tmp:
                command = self.oracle_command(mode)
                public_path = Path(tmp) / "public" / "report.json"
                replay_path = Path(tmp) / "private" / "replay.json"
                report = fuzz.run_campaign(
                    command,
                    seed=1,
                    rounds=8,
                    max_bytes=fuzz.DEFAULT_MAX_BYTES,
                    timeout=SYNTHETIC_TIMEOUT,
                    seeds=[SYNTHETIC_FIXTURE],
                    build_command=["synthetic-test-oracle", "--not-produced-by-cargo"],
                    output_path=public_path,
                    replay_path=replay_path,
                    probe_origin="synthetic_test_oracle",
                )
                self.assertEqual(json.loads(public_path.read_text(encoding="utf-8")), report)
                self.assertTrue(replay_path.is_file(), "private replay must be saved outside public report path")
                public_text = public_path.read_text(encoding="utf-8")
                private_text = replay_path.read_text(encoding="utf-8")
                self.assertNotIn(str(self.oracle), public_text)
                self.assertNotIn(tmp, public_text)
                self.assertNotIn(SYNTHETIC_MARKER.hex(), public_text)
                self.assertNotIn("--not-produced-by-cargo", public_text)
                self.assertIn(str(self.oracle), private_text)
                self.assertEqual(report["schema"], fuzz.REPORT_SCHEMA)
                self.assertEqual(report["kind"], "finding")
                self.assertEqual(report["outcome"], "finding_observed")
                self.assertEqual(report["probe_origin"], "synthetic_test_oracle")
                self.assertIn("synthetic test fixture", report["probe_provenance"])
                self.assertEqual(report["seed"], 1)
                self.assertEqual(report["round"], 1)
                self.assertEqual(report["mutations"], list(expected_original.mutations))
                self.assertEqual(report["timeout_seconds"], SYNTHETIC_TIMEOUT)
                self.assertEqual(report["reducer"], fuzz.REDUCER_NAME)
                self.assertEqual(report["reducer"], "ddmin-lines-then-bytes-v1")
                self.assertEqual(report["failure_category"], mode)
                expected_stage = "request_read" if mode == "timeout" else None
                self.assertEqual(report["timeout_stage"], expected_stage)
                self.assertEqual(report["fresh_process_reproduction"]["original_reproduced_in_fresh_process"], True)
                self.assertEqual(report["fresh_process_reproduction"]["original_fresh_category"], mode)
                self.assertEqual(report["fresh_process_reproduction"]["original_fresh_timeout_stage"], expected_stage)
                self.assertEqual(report["fresh_process_reproduction"]["minimized_fresh_timeout_stage"], expected_stage)
                self.assertEqual(report["fresh_process_reproduction"]["original_fresh_category_match"], True)
                self.assertEqual(report["fresh_process_reproduction"]["original_fresh_timeout_stage_match"],
                                 True if mode == "timeout" else None)
                self.assertEqual(report["fresh_process_reproduction"]["minimized_fresh_category_match"], True)
                self.assertEqual(report["fresh_process_reproduction"]["minimized_fresh_timeout_stage_match"],
                                 True if mode == "timeout" else None)
                self.assertEqual(report["fresh_process_reproduction"]["reproduction_match_scope"],
                                 "category_and_timeout_stage" if mode == "timeout" else "category_only")
                self.assertEqual(report["statistics"]["responses"], {})
                for leaked_key in ("command", "build_command", "original_hex", "minimized_hex", "failure_detail", "reducer_detail"):
                    self.assertNotIn(leaked_key, report)
                loaded = json.loads(private_text)
                self.assertEqual(loaded["schema"], fuzz.REPLAY_SCHEMA)
                self.assertEqual(loaded["kind"], "replay")
                self.assertEqual(loaded["outcome"], "finding")
                self.assertEqual(loaded["timeout_stage"], expected_stage)
                self.assertEqual(loaded["command"], command)
                self.assertEqual(loaded["build_command"], ["synthetic-test-oracle", "--not-produced-by-cargo"])
                self.assertEqual(loaded["probe_origin"], "synthetic_test_oracle")
                self.assertEqual(loaded["statistics"]["responses"], {})
                self.assertEqual(loaded["timeout_seconds"], SYNTHETIC_TIMEOUT)
                self.assertIn("line-block", loaded["reducer_detail"])
                self.assertIn("byte-block", loaded["reducer_detail"])
                self.assertTrue(loaded["failure_detail"])
                original = bytes.fromhex(loaded["original_hex"])
                minimized = bytes.fromhex(loaded["minimized_hex"])
                self.assertEqual(loaded["original_hex"], loaded["original_hex"].lower())
                self.assertEqual(loaded["minimized_hex"], loaded["minimized_hex"].lower())
                self.assertEqual(original, expected_original.data)
                self.assertEqual(loaded["original_length"], len(original))
                self.assertEqual(loaded["minimized_length"], len(minimized))
                self.assertEqual(report["original_length"], len(original))
                self.assertEqual(report["minimized_length"], len(minimized))
                self.assertEqual(report["minimized_sha256"], hashlib.sha256(minimized).hexdigest())
                self.assertGreater(len(original), len(minimized))
                self.assertEqual(minimized, SYNTHETIC_MARKER)
                reduction = loaded["reduction"]
                self.assertTrue(reduction["complete"])
                self.assertTrue(reduction["one_minimal_byte_deletion"])
                self.assertEqual(reduction["reason"], "fixed_point_reached")
                self.assertTrue(reduction["line_phase_complete"])
                self.assertTrue(reduction["byte_phase_complete"])
                self.assertTrue(reduction["original_reproduced_in_fresh_process"])
                self.assertTrue(reduction["minimized_reproduced_in_fresh_process"])
                self.assertEqual(reduction["original_fresh_category"], mode)
                self.assertEqual(reduction["minimized_fresh_category"], mode)
                self.assertEqual(reduction["original_fresh_timeout_stage"], expected_stage)
                self.assertEqual(reduction["minimized_fresh_timeout_stage"], expected_stage)
                self.assertEqual(reduction["reproduction_match_scope"],
                                 "category_and_timeout_stage" if mode == "timeout" else "category_only")
                self.assertEqual(reduction["original_fresh_category_match"], True)
                self.assertEqual(reduction["minimized_fresh_category_match"], True)
                self.assertEqual(reduction["original_fresh_timeout_stage_match"],
                                 True if mode == "timeout" else None)
                self.assertEqual(reduction["minimized_fresh_timeout_stage_match"],
                                 True if mode == "timeout" else None)
                self.assertTrue(reduction["minimized_fresh_detail"])
                self.assertEqual(reduction["attempt_budget"], fuzz.MAX_REDUCE_ATTEMPTS)
                self.assertGreater(reduction["fresh_predicate_evaluations"], 1)
                self.assertLessEqual(reduction["fresh_predicate_evaluations"], fuzz.MAX_REDUCE_ATTEMPTS)
                self.assertNotIn("minimized_fresh_detail", report["reduction"])
                # A separate API entry point, reading the saved artifact, proves
                # the recorded failure on a fresh process rather than trusting JSON.
                reproduction = fuzz.reproduce_failure(replay_path, command=command)
                self.assertTrue(reproduction.reproduced)
                self.assertEqual(reproduction.expected_category, mode)
                self.assertEqual(reproduction.observed_category, mode)
                self.assertEqual(reproduction.timeout_stage, expected_stage)
                self.assertEqual(reproduction.expected_timeout_stage, expected_stage)
                self.assertTrue(reproduction.category_match)
                self.assertEqual(reproduction.timeout_stage_match,
                                 True if mode == "timeout" else None)
                self.assertEqual(reproduction.match_scope,
                                 "category_and_timeout_stage" if mode == "timeout" else "category_only")
                self.assertEqual(reproduction.minimized_hex, SYNTHETIC_MARKER.hex())
                self.assertTrue(reproduction.detail)
                # Byte-deletion fixed point: removing any one remaining byte
                # removes the synthetic fault; the healthy control still speaks.
                for index in range(len(minimized)):
                    variant = minimized[:index] + minimized[index + 1 :]
                    check = fuzz.observe_once(command, variant, SYNTHETIC_TIMEOUT)
                    self.assertIsNone(check.category)
                    self.assertEqual(check.response_kind, "err")

    def test_reproduce_failure_rejects_drift_and_malformed_artifacts(self):
        replay = {
            "schema": fuzz.REPLAY_SCHEMA,
            "kind": "replay",
            "failure_category": "rust_panic",
            "minimized_hex": SYNTHETIC_FIXTURE.hex(),
            "command": self.oracle_command("rust_panic"),
            "timeout_seconds": SYNTHETIC_TIMEOUT,
        }
        # Saved argv is inert data: without an explicit trusted command the API
        # builds the trusted local probe rather than executing replay['command'].
        with mock.patch.object(fuzz, "build_probe", side_effect=RuntimeError("trusted build requested")):
            with self.assertRaisesRegex(RuntimeError, "trusted build requested"):
                fuzz.reproduce_failure(replay)
        good = fuzz.reproduce_failure(replay, command=self.oracle_command("rust_panic"))
        self.assertTrue(good.reproduced)
        self.assertEqual(good.observed_category, "rust_panic")
        wrong_mode = fuzz.reproduce_failure(replay, command=self.oracle_command("nonzero_exit"))
        self.assertFalse(wrong_mode.reproduced)
        self.assertEqual(wrong_mode.expected_category, "rust_panic")
        self.assertEqual(wrong_mode.observed_category, "nonzero_exit")
        benign = dict(replay, minimized_hex=b"no marker here\n".hex())
        clean = fuzz.reproduce_failure(benign, command=self.oracle_command("rust_panic"))
        self.assertFalse(clean.reproduced)
        self.assertIsNone(clean.observed_category)
        spoofed = {
            "schema": fuzz.REPLAY_SCHEMA, "kind": "replay", "failure_category": "nonzero_exit",
            "minimized_hex": SYNTHETIC_MARKER.hex(), "command": self.oracle_command("rust_panic"),
            "timeout_seconds": SYNTHETIC_TIMEOUT,
        }
        explicit = fuzz.reproduce_failure(spoofed, command=self.oracle_command("nonzero_exit"))
        self.assertTrue(explicit.reproduced, "explicit trusted command must be used; replay argv ignored")
        self.assertEqual(explicit.observed_category, "nonzero_exit")
        for malformed in (
            dict(replay, schema="wrong"),
            dict(replay, kind="clean"),
            dict(replay, minimized_hex="not hex"),
            dict(replay, minimized_hex="abc"),
            dict(replay, minimized_hex="00 " * 4),
            dict(replay, minimized_hex="00" * (fuzz.MAX_GENERATED_BYTES + 1)),
            dict(replay, failure_category="unknown"),
            dict(replay, timeout_seconds=0),
            dict(replay, timeout_seconds=fuzz.MAX_TIMEOUT_SECONDS + 1),
            dict(replay, timeout_seconds=True),
            dict(replay, timeout_stage="not_a_stage"),
            dict(replay, timeout_stage=True),
            dict(replay, failure_category="nonzero_exit", timeout_stage="request_read"),
        ):
            with self.subTest(malformed=malformed), self.assertRaises(ValueError):
                fuzz.reproduce_failure(malformed, command=self.oracle_command("rust_panic"))
        with self.subTest(malformed="explicit command invalid"), self.assertRaises(ValueError):
            fuzz.reproduce_failure(replay, command=[])
        with self.subTest(malformed="explicit timeout invalid"), self.assertRaises(ValueError):
            fuzz.reproduce_failure(replay, command=self.oracle_command("rust_panic"), timeout=fuzz.MAX_TIMEOUT_SECONDS + 1)
        with tempfile.TemporaryDirectory(prefix="q0-fuzz-bounded-") as tmp:
            oversized = Path(tmp) / "oversized.json"
            oversized.write_bytes(b"{" + b" " * fuzz.MAX_REPLAY_FILE_BYTES + b"}")
            with self.subTest(malformed="oversized file"), self.assertRaisesRegex(ValueError, "exceeds"):
                fuzz.reproduce_failure(oversized, command=self.oracle_command("rust_panic"))

    def test_reproduction_distinguishes_timeout_stages_and_legacy_records(self):
        replay = {
            "schema": fuzz.REPLAY_SCHEMA,
            "kind": "replay",
            "failure_category": "timeout",
            "timeout_stage": "request_read",
            "minimized_hex": SYNTHETIC_MARKER.hex(),
            "command": self.oracle_command("timeout"),
            "timeout_seconds": 0.3,
        }
        same_stage = fuzz.reproduce_failure(replay, command=self.oracle_command("timeout"))
        self.assertTrue(same_stage.reproduced)
        self.assertTrue(same_stage.category_match)
        self.assertTrue(same_stage.timeout_stage_match)
        self.assertEqual(same_stage.expected_timeout_stage, "request_read")
        self.assertEqual(same_stage.timeout_stage, "request_read")
        self.assertEqual(same_stage.match_scope, "category_and_timeout_stage")

        with tempfile.TemporaryDirectory(prefix="q0-fuzz-stage-") as tmp:
            delayed = self.oracle_command("startup_delay_once", str(Path(tmp) / "first"))
            cross_stage = fuzz.reproduce_failure(replay, command=delayed)
            self.assertFalse(cross_stage.reproduced,
                             "same category at a different timeout stage is not same-stage reproduction")
            self.assertTrue(cross_stage.category_match)
            self.assertFalse(cross_stage.timeout_stage_match)
            self.assertEqual(cross_stage.observed_category, "timeout")
            self.assertEqual(cross_stage.timeout_stage, "startup_readiness_read")
            self.assertEqual(cross_stage.match_scope, "category_and_timeout_stage")

            legacy = dict(replay)
            del legacy["timeout_stage"]
            legacy_delayed = self.oracle_command("startup_delay_once", str(Path(tmp) / "legacy"))
            legacy_result = fuzz.reproduce_failure(legacy, command=legacy_delayed)
            self.assertTrue(legacy_result.reproduced, "legacy records keep category-level compatibility")
            self.assertTrue(legacy_result.category_match)
            self.assertIsNone(legacy_result.expected_timeout_stage)
            self.assertIsNone(legacy_result.timeout_stage_match)
            self.assertEqual(legacy_result.observed_category, "timeout")
            self.assertEqual(legacy_result.timeout_stage, "startup_readiness_read")
            self.assertEqual(legacy_result.match_scope, "category_only_legacy")

    def test_minimization_checks_matching_timeout_stage_at_each_fresh_check(self):
        case = fuzz.GeneratedCase(0, 0, (), b"x")
        observed = fuzz.Observation(category="timeout", timeout_stage="request_read")

        with mock.patch.object(
            fuzz, "observe_once",
            return_value=fuzz.Observation(category="timeout", timeout_stage="startup_readiness_read"),
        ):
            initial = fuzz.minimize_failure(
                case, observed, ["probe"], 2.0, seed=1, round_number=1,
            )
        initial_reduction = initial["reduction"]
        self.assertFalse(initial_reduction["original_reproduced_in_fresh_process"])
        self.assertTrue(initial_reduction["original_fresh_category_match"])
        self.assertFalse(initial_reduction["original_fresh_timeout_stage_match"])
        self.assertEqual(initial_reduction["reproduction_match_scope"], "category_and_timeout_stage")
        self.assertEqual(initial_reduction["reason"], "original_fresh_timeout_stage_mismatch")
        self.assertFalse(initial_reduction["complete"])

        calls: list[bytes] = []

        def check(command, data, timeout):
            calls.append(data)
            if data == b"":
                return fuzz.Observation(response_kind="err")
            if len(calls) == 1:
                return fuzz.Observation(category="timeout", timeout_stage="request_read")
            return fuzz.Observation(category="timeout", timeout_stage="startup_readiness_read")

        with mock.patch.object(fuzz, "observe_once", side_effect=check):
            final = fuzz.minimize_failure(
                case, observed, ["probe"], 2.0, seed=1, round_number=1,
            )
        final_reduction = final["reduction"]
        self.assertTrue(final_reduction["original_reproduced_in_fresh_process"])
        self.assertTrue(final_reduction["original_fresh_timeout_stage_match"])
        self.assertFalse(final_reduction["minimized_reproduced_in_fresh_process"])
        self.assertTrue(final_reduction["minimized_fresh_category_match"])
        self.assertFalse(final_reduction["minimized_fresh_timeout_stage_match"])
        self.assertEqual(final_reduction["reason"], "minimized_fresh_timeout_stage_mismatch")
        self.assertFalse(final_reduction["complete"])

        decisions = iter((
            fuzz.Observation(category="timeout", timeout_stage="startup_readiness_read"),
            fuzz.Observation(category="timeout", timeout_stage="request_read"),
        ))
        with mock.patch.object(fuzz, "observe_once", side_effect=lambda *args: next(decisions)):
            oracle = fuzz._DeletionOracle(["probe"], 2.0, "timeout", "request_read")
            self.assertFalse(oracle.fails(b"a"))
            self.assertTrue(oracle.fails(b"b"))


if __name__ == "__main__":
    unittest.main()
