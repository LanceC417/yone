#!/usr/bin/env python3
"""Self-tests for the independent semantic oracle and its bounded protocol."""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import q0_semantic_fuzz as sf  # noqa: E402


def sample_model(**overrides):
    model = {
        "mode": "rule",
        "mixed-port": 7890,
        "bind-address": "127.0.0.1",
        "log-level": "info",
        "proxies": [
            {"name": "NodeAlpha", "type": "Trojan", "password": "SENTINEL_PROXY"},
            {"name": "nodebeta", "type": "SS", "password": "SENTINEL_PROXY"},
        ],
        "proxy-groups": [{"name": "GroupOne", "type": "Select", "proxies": ["NodeAlpha"], "secret": "SENTINEL_PROXY"}],
        "rules": [
            "DOMAIN, .Exact.Example. , direct",
            "DOMAIN-SUFFIX, Track.Example., NodeAlpha",
            "DOMAIN-KEYWORD, ..AdS , REJECT",
            "IP-CIDR, 192.0.2.129/25 , NodeAlpha, NO-RESOLVE",
            "IP-CIDR6, 2001:db8::1/32, NodeAlpha, no-resolve",
            "MATCH, nodebeta",
        ],
        "dns": {"password": "SENTINEL_PROXY"},
        "_ignored": ["dns"],
        "_sentinel": "SENTINEL_PROXY",
    }
    model.update(overrides)
    return model


class SemanticOracleTests(unittest.TestCase):
    def test_normalize_host_and_validation_order(self):
        self.assertEqual(sf.normalize_host("  EXAMPLE.Test.  "), "example.test")
        self.assertEqual(sf.normalize_host("[2001:DB8:0:0::1]"), "2001:db8::1")
        self.assertEqual(sf.normalize_host("192.0.2.1."), "192.0.2.1")
        self.assertEqual(sf.normalize_host("010.0.0.1"), "010.0.0.1")
        for bad in ("", " ", ".a", "a..b", "a..", "[192.0.2.1]", "[::1", "::1]",
                    "bad host", "bad/host", "é.test", "a" * 254, "a\x00.test"):
            with self.subTest(bad=repr(bad)):
                with self.assertRaises(ValueError) as caught:
                    sf.normalize_host(bad)
                self.assertEqual(str(caught.exception), "INVALID_HOST")

    def test_compile_preserves_summary_and_first_match_order(self):
        compiled = sf.oracle_compile(sample_model())
        view = sf.parsed_view(compiled)
        self.assertEqual(view["mode"], "rule")
        self.assertEqual(view["declared_outbounds"], [
            {"name": "NodeAlpha", "kind": "trojan", "group": False},
            {"name": "nodebeta", "kind": "ss", "group": False},
            {"name": "GroupOne", "kind": "select", "group": True},
        ])
        self.assertEqual([r["kind"] for r in view["rules"]],
                         ["DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "IP-CIDR", "IP-CIDR6", "MATCH"])
        self.assertEqual(view["rules"][0]["value"], "exact.example")
        self.assertEqual(view["rules"][1]["target"], "NodeAlpha")
        self.assertEqual(view["rules"][1]["action"], "UNSUPPORTED_TARGET")
        self.assertEqual(view["rules"][2]["value"], "ads")
        self.assertEqual(view["rules"][3]["value"], "192.0.2.128/25")
        self.assertTrue(view["rules"][3]["no_resolve"])
        self.assertEqual(view["ignored_sections"], ["dns"])
        d = sf.oracle_decision(compiled, "EXACT.example", 443)
        self.assertEqual(d["ok"]["action"], "DIRECT")
        self.assertEqual(d["ok"]["rule"], "DOMAIN,exact.example,DIRECT")
        self.assertEqual(d["ok"]["rule_index"], 1)

    def test_suffix_keyword_cidr_boundaries_and_unsupported_targets(self):
        model = sample_model(rules=[
            "DOMAIN-SUFFIX,ads.test,REJECT",
            "DOMAIN-KEYWORD,metric,DIRECT",
            "IP-CIDR,192.0.2.129/25,nodebeta,no-resolve",
            "IP-CIDR6,2001:db8::1/32, DIRECT,no-resolve",
            "MATCH,GroupOne",
        ])
        compiled = sf.oracle_compile(model)
        cases = [
            ("ads.test", 1, "REJECT", 1),
            ("DEEP.ADS.TEST.", 1, "REJECT", 1),
            ("xads.test", 1, "UNSUPPORTED_TARGET", 5),
            ("telemetry.metric.example", 1, "DIRECT", 2),
            ("192.0.2.255", 1, "UNSUPPORTED_TARGET", 3),
            ("192.0.2.255.", 1, "UNSUPPORTED_TARGET", 3),
            ("192.0.2.1", 1, "UNSUPPORTED_TARGET", 5),
            ("2001:DB8:abcd::1", 1, "DIRECT", 4),
            ("[2001:db8::2]", 1, "DIRECT", 4),
            ("198.51.100.1", 1, "UNSUPPORTED_TARGET", 5),
            ("010.0.0.1", 1, "UNSUPPORTED_TARGET", 5),
        ]
        for host, port, action, index in cases:
            with self.subTest(host=host):
                observed = sf.oracle_decision(compiled, host, port)
                self.assertEqual(observed["ok"]["action"], action)
                self.assertEqual(observed["ok"]["rule_index"], index)
        direct = sf.oracle_compile(sample_model(mode="direct", rules=["DOMAIN-SUFFIX,ads.test,NodeAlpha"]))
        observed = sf.oracle_decision(direct, "deep.ads.test", 80)["ok"]
        self.assertEqual((observed["action"], observed["rule"], observed["rule_index"]),
                         ("DIRECT", "mode:direct", None))
        self.assertEqual(sf.oracle_decision(direct, ".bad", 0), {"error": "INVALID_HOST"})
        self.assertEqual(sf.oracle_decision(direct, "valid.test", 0), {"error": "INVALID_PORT"})

    def test_direct_mode_host_and_port_validation_still_apply(self):
        compiled = sf.oracle_compile(sample_model(mode="direct", rules=[]))
        self.assertEqual(sf.oracle_decision(compiled, "EXAMPLE.Test.", 443)["ok"]["host"], "example.test")
        self.assertEqual(sf.oracle_decision(compiled, "", 443), {"error": "INVALID_HOST"})
        self.assertEqual(sf.oracle_decision(compiled, "example.test", 0), {"error": "INVALID_PORT"})

    def test_missing_match_and_invalid_rule_values_fail_closed(self):
        with self.assertRaises(ValueError) as caught:
            sf.oracle_compile(sample_model(rules=["DOMAIN,a.test,DIRECT"]))
        self.assertEqual(str(caught.exception), "MISSING_MATCH")
        with self.assertRaises(ValueError):
            sf.oracle_compile(sample_model(rules=["MATCH,DIRECT", "MATCH,DIRECT"]))
        with self.assertRaises(ValueError):
            sf.compile_rule("DOMAIN,a..b,DIRECT", [], 0)
        with self.assertRaises(ValueError):
            sf.compile_rule("DOMAIN-KEYWORD,a b,DIRECT", [], 0)
        with self.assertRaises(ValueError):
            sf.compile_rule("IP-CIDR,192.0.2.0/24,DIRECT", [], 0)
        with self.assertRaises(ValueError):
            sf.compile_rule("IP-CIDR,2001:db8::/32,DIRECT,no-resolve", [], 0)
        with self.assertRaises(ValueError):
            sf.compile_rule("DOMAIN,ok.test,Missing", [], 0)

    def test_seeded_models_are_reproducible_bounded_and_do_not_emit_secrets(self):
        first, second, other = sf.SplitMix64(7), sf.SplitMix64(7), sf.SplitMix64(8)
        models = [sf.generate_model(first, i) for i in range(40)]
        repeat = [sf.generate_model(second, i) for i in range(40)]
        self.assertEqual(models, repeat)
        self.assertNotEqual(first.next_u64(), other.next_u64())
        modes = {m["mode"] for m in models}
        self.assertEqual(modes, {"rule", "direct"})
        for iteration, model in enumerate(models):
            compiled = sf.oracle_compile(model)
            config = sf.render_config(model)
            rendered = json.dumps(sf.parsed_view(compiled))
            self.assertNotIn(model["_sentinel"], rendered)
            self.assertLessEqual(len(config.encode("utf-8")), sf.MAX_CONFIG_BYTES)
            names = [item["name"] for item in compiled["declared_outbounds"]]
            self.assertEqual(len(names), len(set(names)))
            for name in names:
                self.assertIn(name, rendered)
            probes = sf.generate_probes(sf.SplitMix64(iteration + 100), compiled)
            self.assertGreater(len(probes), 20)
            self.assertLessEqual(len(probes), sf.MAX_PROBES)
            for host, port in probes:
                expected = sf.expected_response(compiled, sf.parsed_view(compiled), 1, host, port)
                self.assertNotIn(model["_sentinel"], json.dumps(expected))
                self.assertTrue(0 <= port <= 65535)

    def test_request_protocol_is_bounded_hex_and_sequential_ids(self):
        lines = sf.request_lines("hello: 世界", [("EXAMPLE.test.", 443), ("", 0)], first_id=11)
        self.assertEqual(len(lines), 2)
        self.assertTrue(lines[0].startswith("11 68656c6c6f3a20e4b896e7958c 4558414d504c452e746573742e 443\n"))
        self.assertTrue(lines[1].startswith("12 68656c6c6f3a20e4b896e7958c  0\n"))
        with self.assertRaises(ValueError):
            sf.request_lines("x", [("a" * (sf.MAX_HOST_BYTES + 1), 80)])

    def test_response_validator_rejects_leaks_malformed_and_mismatch(self):
        expected = {"id": 1, "parsed": {"mode": "direct"}, "decision": {"ok": {"port": 80}}}
        good = json.dumps(expected).encode("utf-8")
        sf.validate_response(good, expected, "sentinel-must-not-occur")
        with self.assertRaises(sf.OracleMismatch) as leak:
            sf.validate_response(b'{"leak":"sentinel-must-not-occur"}', expected, "sentinel-must-not-occur")
        self.assertNotIn("sentinel-must-not-occur", str(leak.exception))
        with self.assertRaises(sf.OracleMismatch):
            sf.validate_response(b"not json", expected, "sentinel")
        with self.assertRaises(sf.OracleMismatch):
            sf.validate_response(b'{"id":1}', expected, "sentinel")
        with self.assertRaises(sf.OracleMismatch):
            sf.validate_response(b"x" * (sf.MAX_RESPONSE_BYTES + 1), expected, "")
        with self.assertRaises(UnicodeDecodeError):
            sf.validate_response(b"\xff", expected, "")

    def test_bounds_fail_closed_before_launch_and_generator_seed_range(self):
        for seed in (-1, 1 << 64, True):
            with self.subTest(seed=seed):
                with self.assertRaises(ValueError):
                    sf.SplitMix64(seed)
        with self.assertRaises(ValueError):
            sf.run_campaign(Path("unused-probe"), seed=1, rounds=0)
        with self.assertRaises(ValueError):
            sf.run_campaign(Path("unused-probe"), seed=1, rounds=sf.MAX_ROUNDS + 1)
        with self.assertRaises(ValueError):
            sf.run_campaign(Path("unused-probe"), seed=1, rounds=1, timeout=0)

    def test_checked_in_smoke_report_has_bounded_honest_shape(self):
        report = json.loads((ROOT / "reports" / "semantic-fuzz.json").read_text(encoding="utf-8"))
        self.assertEqual(report["schema"], sf.SCHEMA)
        self.assertEqual(report["oracle"], sf.ORACLE_NAME)
        self.assertEqual(report["status"], "no-findings-observed")
        self.assertEqual(report["seed"], sf.DEFAULT_SEED)
        self.assertGreaterEqual(report["configs"], sf.DEFAULT_ROUNDS)
        self.assertGreater(report["requests"], report["configs"])
        self.assertTrue(report["bounded"])
        self.assertIn("not proof of absence", report["limitations"])
        self.assertNotIn("no bugs", json.dumps(report).lower())


if __name__ == "__main__":
    unittest.main()
