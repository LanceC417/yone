#!/usr/bin/env python3
"""Focused standard-library self-tests for the offline S5 config oracle.

Run with: python3 -B -m unittest scripts/test_s5_config_oracle_fuzz.py
These tests never invoke a Rust probe or network service.  Fake executables in
a temporary directory exercise the real subprocess runner, failure reporting,
and credential redaction end to end.
"""
from __future__ import annotations

import contextlib
import io
import json
import pathlib
import sys
import tempfile
import time
import unittest
from unittest import mock

sys.dont_write_bytecode = True
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import s5_config_oracle_fuzz as oracle  # noqa: E402


def candidate(*, rules=None, proxies=None, mode="rule", **options):
    doc = {"s5-outbound": oracle.PROFILE}
    if mode is not None:
        doc["mode"] = mode
    if rules is not None:
        doc["rules"] = rules
    if proxies is not None:
        doc["proxies"] = proxies
    doc.update(options)
    return doc


def http_node(**overrides):
    node = {"name": "alpha", "type": "http", "server": "127.0.0.1", "port": 8080}
    node.update(overrides)
    return node


class OracleBoundaryTests(unittest.TestCase):
    def assert_refused(self, result, code, index=None):
        self.assertFalse(result.parse_ok)
        self.assertEqual(result.parse_code, code)
        self.assertEqual(result.parse_rule_index, index)
        self.assertIsNone(result.decision)

    def test_existing_options_null_defaults_and_canonicalization(self):
        # ADR-0023 preserves the pre-existing nullable option behavior.  These
        # are observations of the old engine recorded in the compatibility
        # evidence, not a proposal to change the parser.
        doc = candidate(rules=["MATCH,DIRECT"], mode="RULE", **{
            "mixed-port": 7890, "bind-address": " 127.0.0.1 ", "log-level": "WaRnInG",
            "allow-lan": None, "ipv6": None,
        })
        result = oracle.evaluate(doc)
        self.assertTrue(result.parse_ok)
        self.assertEqual(result.summary["mode"], "rule")
        self.assertEqual(result.summary["mixed_port"], 7890)
        self.assertEqual(result.summary["bind_address"], "127.0.0.1")
        self.assertEqual(result.summary["log_level"], "warning")
        self.assertEqual(result.summary["rules"][0]["action"], "DIRECT")
        explicit_nulls = candidate(rules=["MATCH,DIRECT"], **{
            "mode": None, "mixed-port": None, "bind-address": None,
            "allow-lan": None, "log-level": None, "ipv6": None,
        })
        defaults = oracle.evaluate(explicit_nulls)
        self.assertTrue(defaults.parse_ok)
        self.assertEqual((defaults.summary["mode"], defaults.summary["mixed_port"],
                          defaults.summary["bind_address"], defaults.summary["log_level"]),
                         ("rule", 7890, "127.0.0.1", "info"))

    def test_existing_option_error_precedence_and_no_bind_alias(self):
        base_rules = ["MATCH,DIRECT"]
        cases = [
            ({"mode": " rule"}, "UNSUPPORTED_MODE"),
            ({"mode": "global"}, "UNSUPPORTED_MODE"),
            ({"mode": 1}, "INVALID_CONFIG"),
            ({"allow-lan": True}, "UNSUPPORTED_FIELD"),
            ({"allow-lan": 0}, "INVALID_CONFIG"),
            ({"log-level": "warn"}, "INVALID_CONFIG"),
            ({"bind-address": "localhost"}, "INVALID_BIND_ADDRESS"),
            ({"bind-address": "1.2.3.4"}, "NON_LOOPBACK_BIND"),
            ({"bind-address": "::ffff:1.2.3.4"}, "NON_LOOPBACK_BIND"),
            ({"mixed-port": 65536}, "INVALID_PORT"),
            ({"log-level": False}, "INVALID_CONFIG"),
        ]
        for options, expected in cases:
            with self.subTest(options=options):
                self.assert_refused(oracle.evaluate(candidate(rules=base_rules, **options)), expected)
        for literal in ("::1", "127.0.0.2"):
            with self.subTest(bind=literal):
                result = oracle.evaluate(candidate(rules=base_rules, **{"bind-address": literal}))
                self.assertTrue(result.parse_ok)
                self.assertEqual(result.summary["bind_address"], literal)

    def test_yaml_transport_integer_boundary_is_separate_from_field_validation(self):
        cases = [
            (65535, True, None),
            (0, False, "INVALID_PORT"),
            (65536, False, "INVALID_PORT"),
            ((1 << 64) - 1, False, "INVALID_PORT"),
            (-(1 << 63), False, "INVALID_PORT"),
            (1 << 64, False, "CONFIG_YAML_INVALID"),
            (-(1 << 63) - 1, False, "CONFIG_YAML_INVALID"),
        ]
        for port, accepted, code in cases:
            with self.subTest(port=port):
                doc = candidate(proxies=[http_node(port=port)], rules=["MATCH,alpha"])
                result = oracle.evaluate(doc)
                self.assertEqual(result.parse_ok, accepted)
                self.assertEqual(result.parse_code, code)
        nested = candidate(rules=["MATCH,DIRECT"], **{"mixed-port": 1 << 64})
        self.assert_refused(oracle.evaluate(nested), "CONFIG_YAML_INVALID")
        self.assert_refused(oracle.evaluate(candidate(rules=["MATCH,DIRECT"], **{"mixed-port": 65536})), "INVALID_PORT")

    def test_yaml_writer_escapes_all_c1_controls_and_keeps_opaque_credentials_out_of_summary(self):
        c1 = "".join(chr(code) for code in range(0x80, 0xA0))
        quoted = oracle._yaml_string("A" + c1 + "\u2028\u2029")
        self.assertTrue(quoted.startswith('"A'))
        for code in list(range(0x80, 0xA0)) + [0x2028, 0x2029]:
            self.assertIn("\\u%04x" % code, quoted)
        self.assertNotIn("\u2028", quoted)
        password = "synthetic-password-\u009f-tail"
        self.assertNotIn("\u009f", oracle.to_yaml({"password": password}))
        doc = candidate(proxies=[http_node(username="synthetic-user", password=password)], rules=["MATCH,alpha"])
        result = oracle.evaluate(doc)
        self.assertTrue(result.parse_ok)
        self.assertNotIn(password, repr(result))
        self.assertNotIn("synthetic-user", repr(result))
        self.assertNotIn(password, json.dumps(result.summary))
        self.assertEqual(result.route_plan["variant"], "NamedProxy")
        self.assertEqual(result.route_plan["endpoint"]["credentials"]["password"], password)
        safe = oracle.redacted_plan(result.route_plan)
        self.assertNotIn(password, json.dumps(safe))
        self.assertEqual(safe["endpoint"]["credentials"], "<redacted synthetic credential>")

    def test_domain_keyword_uses_lowercased_canonical_destination_without_literal_type_gate(self):
        doc = candidate(proxies=[http_node()], rules=["DOMAIN-KEYWORD,.DB8,alpha", "MATCH,DIRECT"])
        result = oracle.evaluate(doc, "[2001:DB8::1]", 443)
        self.assertTrue(result.parse_ok)
        self.assertEqual(result.summary["rules"][0]["value"], "db8")
        self.assertEqual(result.decision["ok"], {
            "action": "NAMED_PROXY", "target": "alpha", "rule": "DOMAIN-KEYWORD,db8,alpha",
            "rule_index": 1, "host": "2001:db8::1", "port": 443,
        })
        self.assertEqual(result.route_plan["variant"], "NamedProxy")

    def test_raw_unicode_is_not_punycoded_but_existing_ascii_a_label_is_accepted(self):
        rules = ["DOMAIN-KEYWORD,xn--fsqu00a,alpha", "MATCH,DIRECT"]
        result = oracle.evaluate(candidate(proxies=[http_node()], rules=rules), "XN--FSQU00A.TEST.", 80)
        self.assertTrue(result.parse_ok)
        self.assertEqual(result.decision["ok"]["action"], "NAMED_PROXY")
        self.assertEqual(result.decision["ok"]["host"], "xn--fsqu00a.test")
        raw_unicode = oracle.evaluate(candidate(proxies=[http_node()], rules=rules), "例子.test", 80)
        self.assertTrue(raw_unicode.parse_ok)
        self.assertEqual(raw_unicode.decision, {"error": "INVALID_HOST"})
        self.assertEqual(raw_unicode.route_plan, {"error": "INVALID_HOST"})
        for bad in ("bad host", "a..b", "a/b", ""):
            with self.subTest(host=bad):
                self.assertEqual(oracle.evaluate(candidate(proxies=[http_node()], rules=rules), bad, 80).decision, {"error": "INVALID_HOST"})

    def test_domain_suffix_observes_label_boundary(self):
        doc = candidate(proxies=[http_node()], rules=["DOMAIN-SUFFIX,example.test,alpha", "MATCH,DIRECT"])
        matched = oracle.evaluate(doc, "A.Example.Test.", 80)
        self.assertEqual(matched.decision["ok"]["rule_index"], 1)
        self.assertEqual(matched.decision["ok"]["host"], "a.example.test")
        lookalike = oracle.evaluate(doc, "notexample.test", 80)
        self.assertEqual(lookalike.decision["ok"]["action"], "DIRECT")
        self.assertEqual(lookalike.decision["ok"]["rule_index"], 2)

    def test_ip_literals_match_only_explicit_cidr_rules_and_keyword_does_not_resolve(self):
        v6 = oracle.evaluate(candidate(proxies=[http_node()], rules=["IP-CIDR6,2001:db8::/32,alpha,no-resolve", "MATCH,DIRECT"]), "[2001:DB8::1]", 80)
        self.assertEqual(v6.decision["ok"]["action"], "NAMED_PROXY")
        self.assertEqual(v6.decision["ok"]["rule"], "IP-CIDR6,2001:db8::/32,alpha")
        self.assertEqual(v6.summary["rules"][0], {"action": "NAMED_PROXY", "index": 1, "kind": "IP-CIDR6",
                                                  "no_resolve": True, "target": "alpha", "value": "2001:db8::/32"})
        v4 = oracle.evaluate(candidate(proxies=[http_node()], rules=["IP-CIDR,192.0.2.0/24,alpha,no-resolve", "MATCH,DIRECT"]), "192.0.2.9", 80)
        self.assertEqual(v4.decision["ok"]["rule_index"], 1)
        hostname = oracle.evaluate(candidate(proxies=[http_node()], rules=["IP-CIDR,192.0.2.0/24,alpha,no-resolve", "MATCH,DIRECT"]), "example.test", 80)
        self.assertEqual(hostname.decision["ok"]["action"], "DIRECT")
        self.assertEqual(hostname.decision["ok"]["rule_index"], 2)
        self.assert_refused(oracle.evaluate(candidate(proxies=[http_node()], rules=["IP-CIDR,192.0.2.0/24,alpha"])), "INVALID_RULE", 1)
        self.assert_refused(oracle.evaluate(candidate(proxies=[http_node()], rules=["IP-CIDR,192.0.2.0/24,alpha,resolve"])), "UNSUPPORTED_RULE_OPTION", 1)

    def test_direct_mode_skips_rule_walk_but_not_destination_or_port_validation(self):
        doc = candidate(rules=["MATCH,alpha"], proxies=[http_node()], mode="DiReCt")
        ok = oracle.evaluate(doc, "EXAMPLE.test.", 80)
        self.assertTrue(ok.parse_ok)
        self.assertEqual(ok.decision["ok"], {"action": "DIRECT", "target": "DIRECT", "rule": "mode:direct",
                                             "rule_index": None, "host": "example.test", "port": 80})
        self.assertEqual(oracle.evaluate(doc, "例子.test", 80).decision, {"error": "INVALID_HOST"})
        self.assertEqual(oracle.evaluate(doc, "example.test", 0).decision, {"error": "INVALID_PORT"})

    def test_legacy_absent_or_null_is_declaration_only_and_strict_target_is_named(self):
        proxies = [http_node()]
        groups = [{"name": "group-one", "type": "URLTEST"}]
        for profile in (oracle.OMIT, None):
            with self.subTest(profile=profile):
                doc = {"mode": "rule", "proxies": proxies, "proxy-groups": groups, "zeta": 1, "alpha-x": 2,
                       "rules": ["MATCH,alpha"]}
                if profile is not oracle.OMIT:
                    doc["s5-outbound"] = profile
                result = oracle.evaluate(doc)
                self.assertTrue(result.parse_ok)
                self.assertEqual(result.summary["ignored_sections"], ["alpha-x", "zeta"])
                self.assertEqual(result.summary["declared_outbounds"], [
                    {"group": False, "kind": "http", "name": "alpha"},
                    {"group": True, "kind": "urltest", "name": "group-one"},
                ])
                self.assertEqual(result.decision["ok"]["action"], "UNSUPPORTED_TARGET")
                self.assertEqual(result.route_plan, {"error": "UNSUPPORTED_TARGET"})
        strict = oracle.evaluate(candidate(proxies=proxies, rules=["MATCH,alpha"]))
        self.assertEqual(strict.decision["ok"]["action"], "NAMED_PROXY")
        self.assertEqual(strict.route_plan["variant"], "NamedProxy")
        self.assert_refused(oracle.evaluate(candidate(rules=["MATCH,unknown"])), "UNKNOWN_TARGET", 1)


class CorpusTests(unittest.TestCase):
    def test_default_corpus_is_deterministic_indexed_and_fully_predictable(self):
        first = oracle.generate_cases()
        second = oracle.generate_cases(oracle.DEFAULT_SEED)
        self.assertEqual(len(first), 898)
        self.assertEqual(oracle.corpus_digest(first), "e66f9adc25ce5a877cf9abcfdcb045dcae578864f8da843a1ca571242cad1736")
        self.assertEqual(oracle.corpus_digest(first), oracle.corpus_digest(second))
        self.assertEqual(len({case.case_id for case in first}), len(first))
        self.assertNotEqual(oracle.corpus_digest(first), oracle.corpus_digest(oracle.generate_cases(oracle.DEFAULT_SEED ^ 1)))
        for case in first:
            prediction = oracle.evaluate(case.doc, case.host, case.port)
            self.assertIsInstance(prediction, oracle.OracleResult)
            self.assertTrue(all(isinstance(marker, str) for marker in case.secret_markers))
            rendered = repr(case)
            self.assertEqual(rendered, f"Case(case_id={case.case_id!r}, group={case.group!r}, port={case.port!r})")
            for marker in case.secret_markers:
                if marker not in case.case_id:
                    self.assertNotIn(marker, rendered)
        self.assertIn("\\u009f", next(case.yaml for case in first if case.case_id.startswith("c0372-")))


class RunnerTests(unittest.TestCase):
    def setUp(self):
        self._temporary = tempfile.TemporaryDirectory(prefix="yone-oracle-selftest-")
        self.addCleanup(self._temporary.cleanup)
        self.tmp = pathlib.Path(self._temporary.name)
        self.case = next(case for case in oracle.generate_cases()
                         if case.group == "credentials" and case.secret_markers
                         and oracle.evaluate(case.doc, case.host, case.port).parse_ok)
        self.assertTrue(self.case.secret_markers)
        self.expected_decision = oracle._expected_decision(1, oracle.evaluate(self.case.doc, self.case.host, self.case.port))

    def probe(self, name, body):
        path = self.tmp / name
        prelude = "import json, sys, time\nraw = sys.stdin.buffer.read()\nrid = raw.split(b' ', 1)[0].decode('ascii')\n"
        path.write_text("#!/usr/bin/env python3\n" + prelude + body, encoding="utf-8")
        path.chmod(0o755)
        return path

    def ok_config(self):
        # This simple successful control only echoes the protocol line, so use
        # a tiny shell script instead of paying Python startup for each probe.
        path = self.tmp / "ok-config"
        path.write_text("#!/bin/sh\nIFS=' ' read -r rid rest\nprintf '%s ok\\n' \"$rid\"\n", encoding="utf-8")
        path.chmod(0o755)
        return path

    def ok_decision(self):
        return self.probe("ok-decision", "payload = json.loads(" + repr(json.dumps(self.expected_decision)) + ")\npayload['id'] = int(rid)\nsys.stdout.write(json.dumps(payload, separators=(',', ':')) + '\\n')\n")

    def assert_sanitized(self, report):
        text = json.dumps(report, ensure_ascii=False)
        for marker in self.case.secret_markers:
            self.assertNotIn(marker, text)

    def test_passing_report_has_both_surfaces_and_never_compares_contract_only_plan(self):
        report = oracle.run_corpus([self.case], self.ok_decision(), self.ok_config(), 2)
        self.assertTrue(report["passed"])
        self.assertEqual(report["case_count"], 1)
        self.assertEqual(report["checks"]["both_surfaces"], {"passed": 1, "failed": 0})
        self.assertEqual(report["checks"]["credential_marker_reflections"]["leaking_cases"], 0)
        self.assertGreaterEqual(report["checks"]["credential_marker_reflections"]["cases_with_markers"], 1)
        self.assertEqual(report["failures"], [])
        contract = report["route_plan_contract_only"]
        self.assertFalse(contract["observed"])
        self.assertFalse(contract["compared_to_probe"])
        self.assertEqual(contract["predicted_variants"], {"NamedProxy": 1})
        self.assertEqual(report["corpus_sha256"], oracle.corpus_digest([self.case]))
        self.assert_sanitized(report)

    def test_value_mismatch_is_reported_per_surface_without_leaking_expected_inputs(self):
        bad_config = self.probe("bad-config", "print(rid + ' err INVALID_CONFIG -')\n")
        report = oracle.run_corpus([self.case], self.ok_decision(), bad_config, 2)
        self.assertFalse(report["passed"])
        self.assertEqual(len(report["failures"]), 1)
        failure = report["failures"][0]
        self.assertEqual((failure["surface"], failure["classification"], failure["credential_marker_in_actual"]),
                         ("config_probe", "value_mismatch", False))
        self.assertEqual(failure["expected"], {"id": 1, "ok": True})
        self.assertEqual(failure["actual"], {"id": 1, "error": "INVALID_CONFIG", "rule_index": None})
        self.assertEqual(report["checks"]["decision_surface"], {"passed": 1, "failed": 0})
        self.assert_sanitized(report)

    def test_structured_and_raw_reflection_fail_even_when_other_surface_passes(self):
        marker = self.case.secret_markers[0]
        # Replace the decoded-expected output with a valid, wrong payload that
        # deliberately reflects one synthetic marker.
        leaking = self.tmp / "leaking-decision"
        leaking.write_text("#!/usr/bin/env python3\nimport json, sys\nrid = sys.stdin.buffer.read().split(b' ', 1)[0].decode('ascii')\n"
                           + "sys.stdout.write(json.dumps({'id': int(rid), 'leaked': " + repr(marker) + "}) + '\\n')\n",
                           encoding="utf-8")
        leaking.chmod(0o755)
        outcome = oracle._observe_decision(leaking, 1, self.case, 2)
        self.assertEqual(outcome.kind, "value")
        self.assertTrue(outcome.raw_marker_leaks)
        report = oracle.run_corpus([self.case], leaking, self.ok_config(), 2)
        self.assertFalse(report["passed"])
        self.assertEqual(report["checks"]["credential_marker_reflections"]["leaking_cases"], 1)
        self.assertEqual(report["checks"]["config_surface"], {"passed": 1, "failed": 0})
        classifications = [(item["surface"], item["classification"]) for item in report["failures"]]
        self.assertEqual(classifications, [("decision_probe", "value_mismatch"), ("decision_probe", "credential_marker_in_raw_stdout")])
        mismatch = report["failures"][0]
        self.assertTrue(mismatch["credential_marker_in_actual"])
        self.assertEqual(mismatch["actual"]["leaked"], "<redacted>")
        self.assertTrue(report["failures"][1]["raw_marker_reflected"])
        self.assert_sanitized(report)

    def test_raw_marker_in_malformed_config_stdout_is_a_leak_and_report_is_redacted(self):
        leaking = self.probe("leaking-config", "sys.stdout.write(" + repr(self.case.secret_markers[0] + "\nunexpected-extra-line") + ")\n")
        outcome = oracle._observe_config(leaking, 1, self.case, 2)
        self.assertEqual(outcome.kind, "protocol_error")
        self.assertTrue(outcome.raw_marker_leaks)
        report = oracle.run_corpus([self.case], self.ok_decision(), leaking, 2)
        self.assertFalse(report["passed"])
        self.assertEqual(report["checks"]["decision_surface"], {"passed": 1, "failed": 0})
        self.assertEqual(report["checks"]["credential_marker_reflections"]["leaking_cases"], 1)
        classifications = [(item["surface"], item["classification"]) for item in report["failures"]]
        self.assertEqual(classifications, [("config_probe", "protocol_error"), ("config_probe", "credential_marker_in_raw_stdout")])
        self.assert_sanitized(report)

    def test_timeout_is_finite_and_retains_only_the_boolean_partial_stdout_leak(self):
        slow = self.probe("slow-decision", "sys.stdout.write(" + repr(self.case.secret_markers[0]) + ")\nsys.stdout.flush()\ntime.sleep(3)\n")
        started = time.monotonic()
        outcome = oracle._observe_decision(slow, 1, self.case, 0.8)
        elapsed = time.monotonic() - started
        self.assertEqual(outcome.kind, "timeout")
        self.assertIsNone(outcome.value)
        self.assertTrue(outcome.raw_marker_leaks)
        self.assertLess(elapsed, 2.5)
        started = time.monotonic()
        # The slow decision probe is real. Stub only the unrelated passing
        # config surface so scheduler delays cannot turn the control into a
        # second timeout while we assert the deadline of the slow probe.
        with mock.patch.object(oracle, "_observe_config", return_value=oracle.ProbeOutcome("value", {"id": 1, "ok": True})) as observe_config:
            report = oracle.run_corpus([self.case], slow, self.ok_config(), 0.8)
        observe_config.assert_called_once()
        self.assertLess(time.monotonic() - started, 3.2)
        self.assertFalse(report["passed"])
        self.assertEqual(report["checks"]["credential_marker_reflections"]["leaking_cases"], 1)
        classifications = [(item["surface"], item["classification"]) for item in report["failures"]]
        self.assertEqual(classifications, [("decision_probe", "timeout"), ("decision_probe", "credential_marker_in_raw_stdout")])
        mismatch = report["failures"][0]
        self.assertEqual(mismatch["actual"], {"probe_failure": "timeout"})
        self.assertFalse(mismatch["credential_marker_in_actual"])
        self.assert_sanitized(report)

    def test_marker_detection_handles_control_bytes_and_launch_error_does_not_crash(self):
        marker = "synthetic\x00control-marker"
        self.assertTrue(oracle._raw_marker_leaks(b"prefix" + marker.encode("utf-8") + b"suffix", (marker,)))
        self.assertFalse(oracle._raw_marker_leaks(b"prefix only", (marker,)))
        self.assertTrue(oracle._contains_marker({"nested": ["x" + marker]}, (marker,)))
        missing = self.tmp / "not-executable"
        missing.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        missing.chmod(0o644)
        outcome = oracle._observe_config(missing, 1, self.case, 0.5)
        self.assertEqual(outcome.kind, "launch_error")
        self.assertFalse(outcome.raw_marker_leaks)
        # Both surfaces point at the non-executable file: each must fail at
        # launch immediately, without spawning an interpreter or sleeping.
        report = oracle.run_corpus([self.case], missing, missing, 0.5)
        self.assertFalse(report["passed"])
        self.assertEqual([(item["surface"], item["classification"]) for item in report["failures"]],
                         [("config_probe", "launch_error"), ("decision_probe", "launch_error")])
        self.assert_sanitized(report)

    def test_runner_rejects_empty_corpus_and_non_finite_timeout_arguments(self):
        decision, config = self.ok_decision(), self.ok_config()
        with self.assertRaises(ValueError):
            oracle.run_corpus([], decision, config, 1)
        for timeout in (0, -1, True, 61, float("nan"), float("inf")):
            with self.subTest(timeout=timeout), self.assertRaises(ValueError):
                oracle.run_corpus([self.case], decision, config, timeout)
        self.assertEqual(oracle._positive_timeout("1.5"), 1.5)
        with contextlib.redirect_stderr(io.StringIO()), contextlib.redirect_stdout(io.StringIO()):
            for text in ("0", "-1", "61", "nan", "inf"):
                with self.subTest(cli_timeout=text), self.assertRaises(SystemExit):
                    oracle.main(["--timeout", text])

    def test_cli_missing_probe_returns_usage_error_without_creating_report(self):
        stderr = io.StringIO()
        report = self.tmp / "missing-probe-report.json"
        with contextlib.redirect_stderr(stderr):
            code = oracle.main(["--decision-probe", str(self.tmp / "absent-decision"),
                                "--config-probe", str(self.ok_config()), "--report", str(report)])
        self.assertEqual(code, 2)
        self.assertIn("probe missing or not executable", stderr.getvalue())
        self.assertFalse(report.exists())


if __name__ == "__main__":
    unittest.main()
