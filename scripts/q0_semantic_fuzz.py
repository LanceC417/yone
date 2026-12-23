#!/usr/bin/env python3
"""Bounded seeded configuration/decision fuzz oracle for Yone Q0.

The Python side authors structured configurations and independently predicts
normalization, ordered rule selection and decisions. The Rust probe supplies
only public parse/summary/decision observations as JSON. A disagreement is a
finding, not a request to relax the oracle or production logic. This offline
campaign is bounded evidence and does not prove the absence of defects.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any, Sequence

ROOT = Path(__file__).resolve().parent.parent
SCHEMA = "yone.q0.semantic-fuzz.report.v1"
REPLAY_SCHEMA = "yone.q0.semantic-fuzz.replay.v1"
DEFAULT_SEED = 0x594F4E45
DEFAULT_ROUNDS = 64
MAX_ROUNDS = 4096
MAX_CONFIG_BYTES = 1_048_576
MAX_HOST_BYTES = 4096
MAX_RESPONSE_BYTES = 2_000_000
MAX_PROBES = 512
ORACLE_NAME = "independent-structured-policy-v1"
MASK64 = (1 << 64) - 1


class OracleMismatch(AssertionError):
    """The production observation differs from the independent model."""


class SplitMix64:
    def __init__(self, seed: int) -> None:
        if isinstance(seed, bool) or not isinstance(seed, int) or not 0 <= seed <= MASK64:
            raise ValueError("seed must be an unsigned 64-bit integer")
        self.state = seed

    def next_u64(self) -> int:
        self.state = (self.state + 0x9E3779B97F4A7C15) & MASK64
        z = self.state
        z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & MASK64
        z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & MASK64
        return (z ^ (z >> 31)) & MASK64

    def below(self, bound: int) -> int:
        if bound <= 0:
            raise ValueError("bound must be positive")
        return self.next_u64() % bound

    def pick(self, values: Sequence[Any]) -> Any:
        return values[self.below(len(values))]

    def coin(self) -> bool:
        return bool(self.next_u64() & 1)


def normalize_host(text: str) -> str:
    trimmed = text.strip()
    if not trimmed or len(trimmed.encode("utf-8")) > 255:
        raise ValueError("INVALID_HOST")
    if trimmed.startswith("[") or trimmed.endswith("]"):
        if not (trimmed.startswith("[") and trimmed.endswith("]")):
            raise ValueError("INVALID_HOST")
        try:
            return str(ipaddress.IPv6Address(trimmed[1:-1]))
        except ValueError as exc:
            raise ValueError("INVALID_HOST") from exc
    try:
        return str(ipaddress.ip_address(trimmed))
    except ValueError:
        pass
    lowered = trimmed.lower()
    if lowered.endswith("."):
        domain = lowered[:-1]
    else:
        domain = lowered
    if not domain or len(domain.encode("utf-8")) > 253:
        raise ValueError("INVALID_HOST")
    allowed = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_.")
    if any(ch not in allowed for ch in domain):
        raise ValueError("INVALID_HOST")
    if lowered.endswith("..") or ".." in domain or domain.startswith("."):
        raise ValueError("INVALID_HOST")
    return domain


def normalize_domain_value(raw: str) -> str:
    value = raw.strip().strip(".").lower()
    if not value or len(value.encode("utf-8")) > 253 or ".." in value:
        raise ValueError("INVALID_RULE")
    if any(not (ch.isascii() and (ch.isalnum() or ch in "-_.")) for ch in value):
        raise ValueError("INVALID_RULE")
    return value


def split_rule(raw: str) -> list[str]:
    parts = [part.strip() for part in raw.split(",")]
    if any(not part for part in parts):
        raise ValueError("INVALID_RULE")
    return parts


def compile_rule(raw: str, declared: list[dict[str, Any]], index: int) -> dict[str, Any]:
    parts = split_rule(raw)
    kind = parts[0].upper()
    target_raw = parts[1] if kind == "MATCH" else parts[2] if kind in {
        "DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "IP-CIDR", "IP-CIDR6"
    } else None
    if kind == "MATCH" and len(parts) != 2:
        raise ValueError("INVALID_RULE")
    if kind in {"DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD"} and len(parts) != 3:
        raise ValueError("INVALID_RULE")
    if kind in {"IP-CIDR", "IP-CIDR6"}:
        if len(parts) != 4 or parts[3].lower() != "no-resolve":
            raise ValueError("UNSUPPORTED_RULE_OPTION")
    if target_raw is None:
        raise ValueError("UNSUPPORTED_RULE")
    upper = target_raw.upper()
    if upper == "DIRECT":
        target, action = "DIRECT", "DIRECT"
    elif upper == "REJECT":
        target, action = "REJECT", "REJECT"
    elif any(item["name"] == target_raw for item in declared):
        target, action = target_raw, "UNSUPPORTED_TARGET"
    else:
        raise ValueError("UNKNOWN_TARGET")
    matcher: dict[str, Any] | None = None
    value: str | None = None
    if kind == "MATCH":
        matcher = {"kind": "MATCH"}
    elif kind in {"DOMAIN", "DOMAIN-SUFFIX"}:
        value = normalize_domain_value(parts[1])
        matcher = {"kind": kind, "value": value}
    elif kind == "DOMAIN-KEYWORD":
        value = parts[1].lstrip(".").lower()
        if not value or any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in value):
            raise ValueError("INVALID_RULE")
        matcher = {"kind": kind, "value": value}
    else:
        try:
            network = ipaddress.ip_network(parts[1], strict=False)
        except ValueError as exc:
            raise ValueError("INVALID_RULE") from exc
        expected_version = 4 if kind == "IP-CIDR" else 6
        if network.version != expected_version:
            raise ValueError("INVALID_RULE")
        value = str(network)
        matcher = {"kind": kind, "value": value, "network": network}
    return {
        "index": index + 1,
        "kind": kind,
        "value": value,
        "target": target,
        "action": action,
        "no_resolve": kind in {"IP-CIDR", "IP-CIDR6"},
        "matcher": matcher,
    }


def oracle_compile(model: dict[str, Any]) -> dict[str, Any]:
    declared: list[dict[str, Any]] = []
    for proxy in model["proxies"]:
        declared.append({"name": proxy["name"], "kind": proxy["type"].lower(), "group": False})
    for group in model["proxy-groups"]:
        declared.append({"name": group["name"], "kind": group["type"].lower(), "group": True})
    rules = [compile_rule(raw, declared, i) for i, raw in enumerate(model["rules"])]
    if model["mode"] == "rule":
        if not rules or rules[-1]["kind"] != "MATCH" or any(r["kind"] == "MATCH" for r in rules[:-1]):
            raise ValueError("MISSING_MATCH")
    bind = str(ipaddress.ip_address(model["bind-address"]))
    return {
        "mode": model["mode"].lower(),
        "mixed_port": model["mixed-port"],
        "bind_address": bind,
        "log_level": model["log-level"],
        "rules": rules,
        "declared_outbounds": declared,
        "ignored_sections": sorted(model["_ignored"]),
    }


def parsed_view(compiled: dict[str, Any]) -> dict[str, Any]:
    return {
        "mode": compiled["mode"],
        "mixed_port": compiled["mixed_port"],
        "bind_address": compiled["bind_address"],
        "log_level": compiled["log_level"],
        "rules": [
            {key: rule[key] for key in ("index", "kind", "value", "target", "action", "no_resolve")}
            for rule in compiled["rules"]
        ],
        "declared_outbounds": compiled["declared_outbounds"],
        "ignored_sections": compiled["ignored_sections"],
    }


def oracle_decision(compiled: dict[str, Any], host: str, port: int) -> dict[str, Any]:
    try:
        normalized = normalize_host(host)
    except ValueError:
        return {"error": "INVALID_HOST"}
    if port == 0:
        return {"error": "INVALID_PORT"}
    if compiled["mode"] == "direct":
        return {"ok": {"action": "DIRECT", "target": "DIRECT", "rule": "mode:direct",
                       "rule_index": None, "host": normalized, "port": port}}
    try:
        literal: ipaddress.IPv4Address | ipaddress.IPv6Address | None = ipaddress.ip_address(normalized)
    except ValueError:
        literal = None
    for rule in compiled["rules"]:
        matcher = rule["matcher"]
        kind = matcher["kind"]
        matched = False
        if kind == "DOMAIN":
            matched = normalized == matcher["value"]
        elif kind == "DOMAIN-SUFFIX":
            suffix = matcher["value"]
            matched = normalized == suffix or normalized.endswith("." + suffix)
        elif kind == "DOMAIN-KEYWORD":
            matched = matcher["value"] in normalized
        elif kind in {"IP-CIDR", "IP-CIDR6"}:
            matched = literal is not None and literal.version == matcher["network"].version and literal in matcher["network"]
        elif kind == "MATCH":
            matched = True
        else:
            raise ValueError("unknown oracle matcher")
        if matched:
            if rule["value"] is None:
                description = "MATCH," + rule["target"]
            else:
                description = ",".join((rule["kind"], rule["value"], rule["target"]))
            return {"ok": {"action": rule["action"], "target": rule["target"], "rule": description,
                           "rule_index": rule["index"], "host": normalized, "port": port}}
    return {"error": "NO_MATCHING_RULE"}


def generate_cidr(rng: SplitMix64, version: int) -> tuple[str, ipaddress.IPv4Network | ipaddress.IPv6Network]:
    if version == 4:
        prefix = rng.pick([0, 1, 7, 8, 12, 16, 23, 24, 30, 31, 32, rng.below(33)])
        raw = rng.next_u64() & 0xFFFFFFFF
        network = ipaddress.ip_network(f"{ipaddress.IPv4Address(raw)}/{prefix}", strict=False)
    else:
        prefix = rng.pick([0, 1, 8, 16, 32, 48, 56, 64, 96, 120, 127, 128, rng.below(129)])
        raw = (rng.next_u64() << 64) | rng.next_u64()
        raw |= 0x20010DB8 << 96
        network = ipaddress.ip_network(f"{ipaddress.IPv6Address(raw)}/{prefix}", strict=False)
    return f"{ipaddress.ip_address(rng.next_u64() & ((1 << (32 if version == 4 else 128)) - 1))}/{prefix}", network


def random_domain(rng: SplitMix64) -> str:
    curated = ["example.test", "ads.example.test", "track.example.test", "cdn.example.test",
               "example", "ads", "track", "telemetry", "api.example.test", "t.co",
               "metrics.edge.example", "static-assets.example.test"]
    if rng.below(100) < 55:
        return rng.pick(curated)
    labels = []
    for _ in range(1 + rng.below(3)):
        head = rng.pick(["d", "s", "n", "svc"])
        tail = rng.pick(["", "-edge", "_service"])
        labels.append(f"{head}{rng.next_u64() & 0xFFFFFF:x}{tail}")
    return ".".join(labels)


def random_keyword(rng: SplitMix64) -> str:
    curated = ["ads", "track", "telemetry", "cdn", "api", "example", "example.test",
               "edge", "metrics", "svc", "s", "t.co"]
    if rng.below(100) < 60:
        return rng.pick(curated)
    return f"kw{rng.next_u64() & 0xFFFFFFFFFF:x}"


def generate_model(rng: SplitMix64, iteration: int) -> dict[str, Any]:
    mode = "direct" if rng.below(100) < 20 else "rule"
    token = f"{rng.next_u64() & 0xFFFFFFFF:08x}"
    sentinel = f"q0-sentinel-{token}-{rng.next_u64():016x}"
    proxies: list[dict[str, Any]] = []
    groups: list[dict[str, Any]] = []
    names: list[str] = []
    proxy_count = rng.below(4)
    for i in range(proxy_count):
        name = f"Node{rng.pick(['A', 'b'])}{iteration}-{i}-{token}"
        kind = rng.pick(["http", "socks5", "mixed", "Trojan", "SS"])
        proxies.append({"name": name, "type": kind, "server": "203.0.113.10", "port": 443,
                        "username": "user-" + sentinel, "password": sentinel,
                        "headers": {"Proxy-Authorization": "Bearer " + sentinel}})
        names.append(name)
    group_count = rng.below(3)
    for i in range(group_count):
        name = f"Group{rng.pick(['X', 'y'])}{iteration}-{i}-{token}"
        kind = rng.pick(["select", "url-test", "fallback", "Load-Balance"])
        groups.append({"name": name, "type": kind,
                       "proxies": (names[:1] if names else ["DIRECT"]),
                       "url": "https://probe.invalid/check?token=" + sentinel,
                       "password": sentinel})
        names.append(name)

    def target() -> str:
        if names and rng.below(100) < 35:
            return rng.pick(names)
        return rng.pick(["DIRECT", "REJECT", "direct", "reject", "DiReCt", "rEjEcT"])

    def spec() -> str:
        roll = rng.below(100)
        if roll < 20:
            base = random_domain(rng)
            variant = rng.below(5)
            if variant == 1:
                base = base.upper()
            elif variant == 2:
                base = "." + base
            elif variant == 3:
                base = base + "."
            elif variant == 4:
                base = "  ." + base.upper() + ".  "
            return f"{rng.pick(['DOMAIN', 'domain', 'Domain'])}, {base} , {target()}"
        if roll < 45:
            base = random_domain(rng)
            variant = rng.below(4)
            if variant == 1:
                base = base.upper() + "."
            elif variant == 2:
                base = "." + base
            elif variant == 3:
                base = " ." + base.upper() + ". "
            return f"{rng.pick(['DOMAIN-SUFFIX', 'domain-suffix', 'Domain-Suffix'])}, {base} , {target()}"
        if roll < 62:
            base = random_keyword(rng)
            variant = rng.below(4)
            if variant == 1:
                base = base.upper()
            elif variant == 2:
                base = "." + base
            elif variant == 3:
                base = ".." + base.upper()
            return f"{rng.pick(['DOMAIN-KEYWORD', 'domain-keyword', 'Domain-Keyword'])}, {base} , {target()}"
        cidr, _ = generate_cidr(rng, 4 if roll < 82 else 6)
        kind = "IP-CIDR" if roll < 82 else "IP-CIDR6"
        option = rng.pick(["no-resolve", "NO-RESOLVE", " no-resolve "])
        return f"{kind.lower() if rng.coin() else kind}, {cidr} , {target()} , {option}"

    rules: list[str] = []
    if mode == "rule":
        for _ in range(1 + rng.below(9)):
            rules.append(spec())
        rules.append(f"{'MATCH' if rng.coin() else 'match'}, {target()}")
    else:
        for _ in range(rng.below(7)):
            rules.append(spec())

    ignored: list[str] = []
    ignored_map: dict[str, Any] = {}
    for section in ("dns", "tun", "sniffer", "custom-tuning"):
        if rng.below(100) < 28:
            ignored.append(section)
            ignored_map[section] = {"enabled": False, "secret": sentinel}
    model: dict[str, Any] = {
        "mode": mode,
        "mixed-port": rng.pick([0, 7890, 1080, 443, 65535, rng.below(65536)]),
        "bind-address": rng.pick(["127.0.0.1", "127.1.2.3", "127.255.255.254", "::1"]),
        "log-level": rng.pick(["silent", "error", "warning", "info", "debug"]),
        "proxies": proxies,
        "proxy-groups": groups,
        "rules": rules,
        "_ignored": ignored,
        "_sentinel": sentinel,
    }
    model.update(ignored_map)
    return model


def render_config(model: dict[str, Any]) -> str:
    config = {key: value for key, value in model.items() if not key.startswith("_")}
    text = json.dumps(config, ensure_ascii=True, separators=(",", ":"))
    if len(text.encode("utf-8")) > MAX_CONFIG_BYTES:
        raise ValueError("generated config exceeds production input bound")
    return text


def generate_probes(rng: SplitMix64, compiled: dict[str, Any]) -> list[tuple[str, int]]:
    hosts: list[str] = [
        "example.test", "www.example.test", "ads.example.test", "CDN.Example.Test.",
        "  spaced.example.test  ", "127.0.0.1", "127.1", "010.0.0.1", "192.0.2.1",
        "192.0.2.1.", "255.255.255.255", "2001:db8::1", "2001:DB8:0:0:0:0:0:1",
        "[2001:db8::1]", "  [2001:DB8::1]  ", "::1", "::", "_service.internal",
        "hyphen-host.example", "a_b.example", "a" * 253, "a" * 253 + ".",
        "xads.example.test", "ads.example.test.evil", "example.test.evil",
    ]
    for rule in compiled["rules"]:
        matcher = rule["matcher"]
        kind = matcher["kind"]
        if kind == "DOMAIN":
            value = matcher["value"]
            hosts.extend([value, value.upper(), "." + value, value + ".", " " + value.upper() + "  ",
                          "sub." + value, "x" + value])
        elif kind == "DOMAIN-SUFFIX":
            value = matcher["value"]
            hosts.extend([value, "sub." + value, "DEEP.SUB." + value.upper() + ".", "x" + value,
                          value + ".evil"])
        elif kind == "DOMAIN-KEYWORD":
            value = matcher["value"]
            hosts.extend([value, value.upper(), "pre." + value + ".example", "x" + value + "y",
                          "unrelated.example"])
        elif kind in {"IP-CIDR", "IP-CIDR6"}:
            network = matcher["network"]
            members = [int(network.network_address), int(network.broadcast_address),
                       int(network.network_address) + 1, int(network.broadcast_address) - 1]
            for raw in members:
                address = ipaddress.ip_address(raw & ((1 << (32 if network.version == 4 else 128)) - 1))
                if network.version == 4:
                    hosts.extend([str(address), str(address) + ".", "  " + str(address) + "  "])
                else:
                    hosts.extend([str(address), str(address).upper(), "[" + str(address) + "]",
                                  " [" + str(address).upper() + "] "])
            if network.version == 4:
                outside = ipaddress.IPv4Address(int(network.network_address) ^ (1 << 31))
                hosts.extend([str(outside), "2001:db8::1"])
            else:
                outside = ipaddress.IPv6Address((int(network.network_address) ^ (1 << 127)) & ((1 << 128) - 1))
                hosts.extend([str(outside), "192.0.2.1"])
    invalid = ["", "   ", ".leading.example", "double..dot.example", "bad host.example",
               "bad/host", "[192.0.2.1]", "[2001:db8::1", "2001:db8::1]", "é.example",
               "a" * 254, "bad:host", "bad\\host", "[::1::2]", "[]", "example..", "nul\x00.example"]
    valid_unique: list[str] = []
    seen: set[str] = set()
    for host in hosts:
        if host not in seen:
            seen.add(host)
            valid_unique.append(host)
    probes: list[tuple[str, int]] = []
    for i, host in enumerate(valid_unique):
        port = rng.pick([1, 53, 80, 443, 8080, 65535, rng.below(65536)])
        probes.append((host, port))
        if i < 12:
            probes.append((host, rng.pick([0, 1, 65535, 53])))
    for host in invalid:
        for port in (0, 80, 65535):
            probes.append((host, port))
    if len(probes) > MAX_PROBES:
        raise ValueError("probe count exceeds bound")
    return probes


def request_lines(config: str, probes: Sequence[tuple[str, int]], first_id: int = 1) -> list[str]:
    encoded = config.encode("utf-8").hex()
    lines = []
    for offset, (host, port) in enumerate(probes):
        host_bytes = host.encode("utf-8")
        if len(host_bytes) > MAX_HOST_BYTES:
            raise ValueError("host exceeds probe bound")
        lines.append(f"{first_id + offset} {encoded} {host_bytes.hex()} {port}\n")
    return lines


def build_probe(*, root: Path = ROOT, env: dict[str, str] | None = None) -> tuple[Path, list[str]]:
    merged = os.environ.copy() if env is None else dict(env)
    cargo = merged.get("CARGO", "cargo")
    manifest = (Path(root) / "Cargo.toml").resolve()
    command = [cargo, "build", "--offline", "--locked", "--quiet", "--manifest-path", str(manifest),
               "-p", "yone-core", "--example", "decision_probe"]
    completed = subprocess.run(command, cwd=str(root), env=merged, stdin=subprocess.DEVNULL,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                               encoding="utf-8", errors="replace")
    if completed.returncode != 0:
        diagnostic = (completed.stderr or completed.stdout).strip()
        raise RuntimeError(f"offline decision_probe build failed (exit {completed.returncode}):\n{diagnostic[-4000:]}")
    target = Path(merged.get("CARGO_TARGET_DIR", str(Path(root) / "target")))
    if not target.is_absolute():
        target = Path(root) / target
    binary = target / "debug" / "examples" / ("decision_probe.exe" if os.name == "nt" else "decision_probe")
    if not binary.is_file():
        raise RuntimeError(f"cargo succeeded but probe binary is missing: {binary}")
    return binary.resolve(), command


def validate_response(raw: bytes, expected: dict[str, Any], sentinel: str) -> None:
    if len(raw) > MAX_RESPONSE_BYTES:
        raise OracleMismatch("probe response exceeded diagnostic bound")
    text = raw.decode("utf-8")
    if sentinel and sentinel in text:
        raise OracleMismatch("configuration credential sentinel appeared in probe response")
    try:
        observed = json.loads(text)
    except json.JSONDecodeError as exc:
        raise OracleMismatch(f"probe response was not JSON: {exc}") from exc
    if observed != expected:
        # Never echo the full input/config or credential. Field-level mismatch is enough to reproduce.
        keys = sorted(set(observed) | set(expected)) if isinstance(observed, dict) else ["<root>"]
        raise OracleMismatch("probe observation disagreed with independent oracle; differing keys: " + ",".join(keys))


def expected_response(compiled: dict[str, Any], parsed: dict[str, Any], case_id: int,
                      host: str, port: int) -> dict[str, Any]:
    return {"id": case_id, "parsed": parsed, "decision": oracle_decision(compiled, host, port)}


def run_campaign(binary: Path, *, seed: int = DEFAULT_SEED, rounds: int = DEFAULT_ROUNDS,
                 timeout: float = 10.0) -> tuple[dict[str, Any], dict[str, Any] | None]:
    if not 1 <= rounds <= MAX_ROUNDS:
        raise ValueError(f"rounds must be between 1 and {MAX_ROUNDS}")
    if not 0 < timeout <= 60:
        raise ValueError("timeout must be within (0, 60] seconds")
    rng = SplitMix64(seed)
    requests = 0
    configs = 0
    for iteration in range(rounds):
        model = generate_model(rng, iteration)
        config = render_config(model)
        compiled = oracle_compile(model)
        probes = generate_probes(rng, compiled)
        sentinel = model["_sentinel"]
        lines = request_lines(config, probes)
        payload = "".join(lines).encode("ascii")
        try:
            completed = subprocess.run([str(binary)], input=payload, stdout=subprocess.PIPE,
                                       stderr=subprocess.PIPE, timeout=timeout, check=False)
        except subprocess.TimeoutExpired as exc:
            failure = {"schema": REPLAY_SCHEMA, "kind": "failure", "category": "probe_timeout",
                       "seed": seed, "round": iteration, "requests": requests}
            return failure, failure
        if sentinel in completed.stderr.decode("utf-8", errors="replace"):
            failure = {"schema": REPLAY_SCHEMA, "kind": "failure", "category": "secret_in_stderr",
                       "seed": seed, "round": iteration, "requests": requests}
            return failure, failure
        if completed.returncode != 0:
            failure = {"schema": REPLAY_SCHEMA, "kind": "failure", "category": "probe_exit",
                       "seed": seed, "round": iteration, "exit_code": completed.returncode,
                       "requests": requests}
            return failure, failure
        output_lines = completed.stdout.splitlines()
        if len(output_lines) != len(probes):
            failure = {"schema": REPLAY_SCHEMA, "kind": "failure", "category": "response_count",
                       "seed": seed, "round": iteration, "expected": len(probes),
                       "observed": len(output_lines), "requests": requests}
            return failure, failure
        parsed = parsed_view(compiled)
        for offset, ((host, port), line) in enumerate(zip(probes, output_lines)):
            case_id = offset + 1
            expected = expected_response(compiled, parsed, case_id, host, port)
            try:
                validate_response(line, expected, sentinel)
            except (OracleMismatch, UnicodeDecodeError) as exc:
                failure = {"schema": REPLAY_SCHEMA, "kind": "failure",
                           "category": "oracle_mismatch", "seed": seed, "round": iteration,
                           "case_id": case_id, "host": host, "port": port,
                           "reason": str(exc), "requests": requests + offset}
                return failure, failure
            requests += 1
        configs += 1
    report = {"schema": SCHEMA, "generator": "scripts/q0_semantic_fuzz.py",
              "oracle": ORACLE_NAME, "status": "no-findings-observed", "seed": seed,
              "configs": configs, "requests": requests, "timeout_seconds": timeout,
              "bounded": True, "scope": "generated valid configs, normalize/rule order/action and invalid hosts/ports",
              "limitations": ["not proof of absence", "not parser syntax fuzzing",
                              "generated inputs are valid configurations",
                              "does not measure line/branch coverage or mutation detection"]}
    return report, None


def write_json(path: str | os.PathLike[str], value: dict[str, Any]) -> None:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    temporary = target.with_name(target.name + ".tmp")
    temporary.write_text(json.dumps(value, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    os.replace(temporary, target)


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seed", type=lambda text: int(text, 0), default=DEFAULT_SEED)
    parser.add_argument("--rounds", type=int, default=DEFAULT_ROUNDS)
    parser.add_argument("--timeout", type=float, default=10.0)
    parser.add_argument("--probe", type=Path, help="use an existing decision_probe executable")
    parser.add_argument("--output", type=Path)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        if args.probe is not None:
            binary = args.probe.expanduser().resolve()
            if not binary.is_file():
                raise ValueError(f"probe executable does not exist: {binary}")
        else:
            binary, _ = build_probe()
        report, _failure = run_campaign(binary, seed=args.seed, rounds=args.rounds, timeout=args.timeout)
        if args.output is not None:
            write_json(args.output, report)
        if report["kind"] == "failure" if "kind" in report else report["schema"] == REPLAY_SCHEMA:
            print(f"semantic fuzz finding: {report['category']} at seed=0x{args.seed:016x} round={report.get('round')}",
                  file=sys.stderr)
            return 1
        print(f"no semantic oracle disagreement observed in {report['configs']} configs / "
              f"{report['requests']} requests (seed=0x{args.seed:016x}); bounded evidence only.")
        if args.output is not None:
            print(f"report: {args.output}")
        return 0
    except (ValueError, RuntimeError, OSError) as exc:
        print(f"q0_semantic_fuzz: error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
