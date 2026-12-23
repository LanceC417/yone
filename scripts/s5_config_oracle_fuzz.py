#!/usr/bin/env python3
"""Independent reference oracle and deterministic boundary corpus for named-tcp-v1.

This file is an offline test artifact.  It does NOT import, generate, or execute
Rust code to decide expected values: the typed model below is derived from the
public contract in docs/en/adr/0023-explicit-named-tcp-v1-outbound-candidate.md
and docs/en/compatibility.md.  The real development probes are separate black
boxes.  Only Python standard-library modules are used.
"""
from __future__ import annotations

import argparse
import collections
import dataclasses
import hashlib
import ipaddress
import json
import os
import pathlib
import random
import re
import subprocess
import sys
import time
from typing import Any, Iterable, Mapping


PROFILE = "named-tcp-v1"
MAX_NAMED_OUTBOUNDS = 256
DEFAULT_SEED = 0x53354E414D454431
DEFAULT_PROBE_TIMEOUT = 2.0
DEFAULT_TARGET_DIR = pathlib.Path("/tmp/yone-full-acceptance-20261223/target-core-e")
ROOT = pathlib.Path(__file__).resolve().parent.parent
ALLOWED_TOP_LEVEL = frozenset({
    "mixed-port", "bind-address", "allow-lan", "mode", "log-level", "ipv6",
    "proxies", "proxy-groups", "rules", "s5-outbound",
})
RESERVED_NAMES = frozenset({"DIRECT", "REJECT", "REJECT-DROP", "PASS", "COMPATIBLE", "GLOBAL"})
ALLOWED_NODE_FIELDS = frozenset({"name", "type", "server", "port", "username", "password"})
LOG_LEVELS = frozenset({"silent", "error", "warning", "info", "debug"})
_ASCII_LOWER = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz")


@dataclasses.dataclass(frozen=True)
class OracleResult:
    """Predicted observable result plus a contract-only route_plan prediction."""
    parse_ok: bool
    parse_code: str | None = None
    parse_rule_index: int | None = None
    summary: dict[str, Any] | None = dataclasses.field(default=None, repr=False)
    decision: dict[str, Any] | None = None
    # May contain synthetic credential values.  Never repr() this field in logs.
    route_plan: dict[str, Any] | None = dataclasses.field(default=None, repr=False)

    def __repr__(self) -> str:
        return (f"OracleResult(parse_ok={self.parse_ok!r}, parse_code={self.parse_code!r}, "
                f"parse_rule_index={self.parse_rule_index!r}, decision={self.decision!r}, "
                "route_plan=<contract-only prediction withheld>)")


class OracleModelError(Exception):
    """A corpus document was outside the reference model's own typed subset."""


class _Refusal(Exception):
    def __init__(self, code: str, rule_index: int | None = None) -> None:
        super().__init__(code)
        self.code = code
        self.rule_index = rule_index


@dataclasses.dataclass(frozen=True)
class _Node:
    name: str
    kind: str
    server: str
    port: int
    credentials: tuple[str, str] | None
    @property
    def protocol(self) -> str:
        return "HttpConnect" if self.kind == "http" else "Socks5"
    def endpoint(self) -> dict[str, Any]:
        return {"name": self.name, "protocol": self.protocol, "host": self.server,
                "port": self.port,
                "credentials": (None if self.credentials is None else
                                {"username": self.credentials[0], "password": self.credentials[1]})}


@dataclasses.dataclass(frozen=True)
class _Rule:
    index: int
    kind: str
    value: str | None
    target: str
    action: str
    no_resolve: bool = False
    network: ipaddress.IPv4Network | ipaddress.IPv6Network | None = dataclasses.field(default=None, compare=False)
    def view(self) -> dict[str, Any]:
        return {"action": self.action, "index": self.index, "kind": self.kind,
                "no_resolve": self.no_resolve, "target": self.target, "value": self.value}
    def description(self) -> str:
        if self.kind == "MATCH":
            return f"MATCH,{self.target}"
        return f"{self.kind},{self.value},{self.target}"


@dataclasses.dataclass(frozen=True)
class _Model:
    mode: str
    mixed_port: int
    bind_address: str
    log_level: str
    rules: tuple[_Rule, ...]
    declared_outbounds: tuple[dict[str, Any], ...]
    ignored_sections: tuple[str, ...]
    nodes: dict[str, _Node]
    legacy: bool
    def summary(self) -> dict[str, Any]:
        return {"mode": self.mode, "mixed_port": self.mixed_port, "bind_address": self.bind_address,
                "log_level": self.log_level, "rules": [r.view() for r in self.rules],
                "declared_outbounds": [dict(d) for d in self.declared_outbounds],
                "ignored_sections": list(self.ignored_sections)}


def _ascii_lower(text: str) -> str:
    return text.translate(_ASCII_LOWER)


def _common_options(doc: Mapping[str, Any]) -> tuple[str, int, str, str]:
    # ADR-0023 explicitly preserves the existing option semantics.  The
    # engine models these five optional fields as nullable/defaulted, and mode
    # is ASCII-case-insensitive (the canonical summary is lowercase).  This is
    # pre-existing engine behavior, not new tolerance introduced by the S5
    # profile.  Typed non-null errors keep their existing documented codes.
    mode_raw = doc.get("mode")
    if mode_raw is None:
        mode = "rule"
    elif type(mode_raw) is not str:
        raise _Refusal("INVALID_CONFIG")
    else:
        mode = _ascii_lower(mode_raw)
        if mode not in {"rule", "direct"}:
            raise _Refusal("UNSUPPORTED_MODE")
    mixed = doc.get("mixed-port")
    if mixed is None:
        mixed = 7890
    elif type(mixed) is not int or not 0 <= mixed <= 65535:
        raise _Refusal("INVALID_PORT")
    bind_raw = doc.get("bind-address")
    if bind_raw is None:
        bind_addr = "127.0.0.1"
    elif type(bind_raw) is not str:
        raise _Refusal("INVALID_CONFIG")
    else:
        # The existing option trims surrounding ASCII/Unicode spaces before
        # parsing the literal.  A hostname is never resolved or aliased here.
        literal = bind_raw.strip()
        if "%" in literal:
            raise _Refusal("INVALID_BIND_ADDRESS")
        try:
            parsed_bind = ipaddress.ip_address(literal)
        except ValueError:
            raise _Refusal("INVALID_BIND_ADDRESS") from None
        bind_addr = str(parsed_bind)
    if not ipaddress.ip_address(bind_addr).is_loopback:
        raise _Refusal("NON_LOOPBACK_BIND")
    allow_lan = doc.get("allow-lan")
    if allow_lan is None:
        allow_lan = False
    if type(allow_lan) is not bool:
        raise _Refusal("INVALID_CONFIG")
    if allow_lan:
        raise _Refusal("UNSUPPORTED_FIELD")
    log_raw = doc.get("log-level")
    if log_raw is None:
        log_raw = "info"
    elif type(log_raw) is not str:
        raise _Refusal("INVALID_CONFIG")
    log_level = _ascii_lower(log_raw)
    if log_level not in LOG_LEVELS:
        raise _Refusal("INVALID_CONFIG")
    if "ipv6" in doc:
        ipv6 = doc["ipv6"]
        if ipv6 is not None and type(ipv6) is not bool:
            raise _Refusal("INVALID_CONFIG")
    return mode, mixed, bind_addr, log_level


def _valid_outbound_name(raw: Any) -> bool:
    return (type(raw) is str and 1 <= len(raw.encode("utf-8")) <= 64
            and all(0x21 <= ord(ch) <= 0x7E and ch != "," for ch in raw))


def _canonical_named_server(raw: Any) -> str | None:
    if type(raw) is not str or not raw or "%" in raw:
        return None
    # IP literals are parsed before the DNS spelling is considered.
    try:
        return str(ipaddress.ip_address(raw))
    except ValueError:
        pass
    raw_bytes = raw.encode("utf-8")
    if len(raw_bytes) > 253 or any(b >= 0x80 for b in raw_bytes):
        return None
    labels = raw.split(".")
    for label in labels:
        if not 1 <= len(label) <= 63:
            return None
        if not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?", label):
            return None
    # A final all-numeric label is reserved for IP parsing; other numeric
    # interior labels (for example 1.example) are ordinary DNS spellings.
    if not any("A" <= ch <= "Z" or "a" <= ch <= "z" for ch in labels[-1]):
        return None
    return _ascii_lower(raw)


def _valid_credentials(raw: Any) -> bool:
    return (type(raw) is str and bool(raw) and len(raw.encode("utf-8")) <= 255
            and not any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw))


def _parse_named_outbounds(doc: Mapping[str, Any]) -> tuple[list[_Node], list[dict[str, Any]]]:
    proxies = doc.get("proxies", None)
    if proxies is None:
        proxies = []
    if type(proxies) is not list:
        raise _Refusal("INVALID_CONFIG")
    if len(proxies) > MAX_NAMED_OUTBOUNDS:
        raise _Refusal("TOO_MANY_NAMED_OUTBOUNDS")
    nodes: list[_Node] = []
    declared: list[dict[str, Any]] = []
    seen: set[str] = set()
    for item in proxies:
        if type(item) is not dict:
            raise _Refusal("INVALID_NAMED_OUTBOUND")
        if any(type(k) is not str or k not in ALLOWED_NODE_FIELDS for k in item):
            raise _Refusal("UNSUPPORTED_OUTBOUND_FIELD")
        name = item.get("name")
        if not _valid_outbound_name(name):
            raise _Refusal("INVALID_OUTBOUND_NAME")
        if name.upper() in RESERVED_NAMES:
            raise _Refusal("RESERVED_OUTBOUND_NAME")
        if name in seen:
            raise _Refusal("DUPLICATE_OUTBOUND")
        kind = item.get("type")
        if type(kind) is not str or kind not in {"http", "socks5"}:
            raise _Refusal("UNSUPPORTED_OUTBOUND_TYPE")
        server = _canonical_named_server(item.get("server"))
        if server is None:
            raise _Refusal("INVALID_OUTBOUND_SERVER")
        port = item.get("port")
        if type(port) is not int or not 1 <= port <= 65535:
            raise _Refusal("INVALID_PORT")
        has_user, has_pass = "username" in item, "password" in item
        credentials: tuple[str, str] | None = None
        if has_user != has_pass:
            raise _Refusal("INVALID_NAMED_CREDENTIALS")
        if has_user:
            username, password = item["username"], item["password"]
            if not _valid_credentials(username) or not _valid_credentials(password):
                raise _Refusal("INVALID_NAMED_CREDENTIALS")
            credentials = (username, password)
        nodes.append(_Node(name, kind, server, port, credentials))
        declared.append({"group": False, "kind": kind, "name": name})
        seen.add(name)
    return nodes, declared


def _valid_rule_domain(raw: str) -> str | None:
    # The corpus only uses classic ASCII DNS rule values.  Normalize case/root
    # dots as documented; invalid-rule fuzzing is outside this assignment.
    value = _ascii_lower(raw.strip().strip("."))
    if not value or len(value) > 253:
        return None
    for label in value.split("."):
        if not re.fullmatch(r"[a-z0-9_](?:[a-z0-9_-]*[a-z0-9_])?", label):
            return None
    return value


def _parse_rules(doc: Mapping[str, Any], strict: bool, nodes: list[_Node],
                 declared: list[dict[str, Any]], mode: str) -> list[_Rule]:
    raw_rules = doc.get("rules", [])
    if type(raw_rules) is not list:
        raise _Refusal("INVALID_CONFIG")
    node_names = {node.name for node in nodes}
    legacy_names = {entry["name"] for entry in declared}
    rules: list[_Rule] = []
    for index, raw in enumerate(raw_rules, start=1):
        if type(raw) is not str:
            raise _Refusal("INVALID_RULE", index)
        fields = [field.strip() for field in raw.split(",")]
        kind = fields[0].upper() if fields else ""
        if kind == "MATCH":
            if len(fields) != 2 or index != len(raw_rules):
                raise _Refusal("INVALID_RULE", index)
            raw_target, raw_value, value = fields[1], None, None
        elif kind in {"DOMAIN", "DOMAIN-SUFFIX"}:
            if len(fields) != 3:
                raise _Refusal("INVALID_RULE", index)
            raw_target, raw_value = fields[2], fields[1]
            value = _valid_rule_domain(raw_value)
            if value is None:
                raise _Refusal("INVALID_RULE", index)
        elif kind == "DOMAIN-KEYWORD":
            if len(fields) != 3:
                raise _Refusal("INVALID_RULE", index)
            raw_target, raw_value = fields[2], fields[1]
            value = _ascii_lower(raw_value.lstrip("."))
            if not value or any(ord(ch) <= 0x20 or ord(ch) == 0x7F for ch in value):
                raise _Refusal("INVALID_RULE", index)
        elif kind in {"IP-CIDR", "IP-CIDR6"}:
            if len(fields) != 4:
                raise _Refusal("INVALID_RULE" if len(fields) < 4 else "UNSUPPORTED_RULE_OPTION", index)
            raw_target, raw_value = fields[2], fields[1]
            if _ascii_lower(fields[3]) != "no-resolve":
                raise _Refusal("UNSUPPORTED_RULE_OPTION", index)
            try:
                net = ipaddress.ip_network(raw_value, strict=True)
            except ValueError:
                net = None
            if net is None or (kind == "IP-CIDR" and net.version != 4) or (kind == "IP-CIDR6" and net.version != 6):
                raise _Refusal("INVALID_RULE", index)
            value = str(net)
        else:
            raise _Refusal("UNSUPPORTED_RULE", index)
        canonical = raw_target.upper()
        if canonical == "DIRECT":
            action, target = "DIRECT", "DIRECT"
        elif canonical == "REJECT":
            action, target = "REJECT", "REJECT"
        elif strict:
            if raw_target not in node_names:
                raise _Refusal("UNKNOWN_TARGET", index)
            action, target = "NAMED_PROXY", raw_target
        else:
            if raw_target not in legacy_names:
                raise _Refusal("UNKNOWN_TARGET", index)
            action, target = "UNSUPPORTED_TARGET", raw_target
        net_obj = net if kind in {"IP-CIDR", "IP-CIDR6"} else None
        rules.append(_Rule(index, kind, value, target, action, kind in {"IP-CIDR", "IP-CIDR6"}, net_obj))
    if mode == "rule" and (not rules or rules[-1].kind != "MATCH"):
        raise _Refusal("MISSING_MATCH")
    return rules


def _parse_legacy_declarations(doc: Mapping[str, Any]) -> tuple[list[_Node], list[dict[str, Any]], tuple[str, ...]]:
    # Declarations are diagnostics only.  The oracle generates well-formed
    # legacy nodes/groups, not arbitrary malformed legacy declarations.
    proxies, declared = _parse_named_outbounds(doc)
    groups = doc.get("proxy-groups", None)
    if groups is not None:
        if type(groups) is not list:
            raise _Refusal("INVALID_CONFIG")
        for group in groups:
            if type(group) is not dict or type(group.get("name")) is not str or type(group.get("type")) is not str:
                raise _Refusal("INVALID_CONFIG")
            name, kind = group["name"], _ascii_lower(group["type"])
            if name.upper() in RESERVED_NAMES:
                raise _Refusal("RESERVED_OUTBOUND_NAME")
            if any(entry["name"] == name for entry in declared):
                raise _Refusal("DUPLICATE_OUTBOUND")
            declared.append({"group": True, "kind": kind, "name": name})
    ignored = tuple(sorted(str(key) for key in doc if key not in ALLOWED_TOP_LEVEL))
    return proxies, declared, ignored


def _yaml_transport_representable(value: Any) -> bool:
    """Whether the YAML value layer can represent these Python numeric values.

    This is an existing YAML transport boundary, separate from S5 field
    validation: the parser stores signed 64-bit or unsigned 64-bit integers.
    A literal above u64::MAX (or below i64::MIN) is refused as
    CONFIG_YAML_INVALID before the typed node port check can return
    INVALID_PORT.  Every integer inside that representable range still goes
    through the ordinary field validation (for example 65536 through u64::MAX
    are INVALID_PORT for a named outbound port).
    """
    if type(value) is int:
        return -(1 << 63) <= value <= (1 << 64) - 1
    if type(value) is dict:
        return all(_yaml_transport_representable(k) and _yaml_transport_representable(v) for k, v in value.items())
    if type(value) is list:
        return all(_yaml_transport_representable(item) for item in value)
    return True


def _parse_model(doc: Any) -> _Model:
    if type(doc) is not dict or not doc:
        raise _Refusal("CONFIG_YAML_INVALID")
    if "s5-outbound" in doc:
        profile = doc["s5-outbound"]
        if profile is None:
            strict = False
        elif type(profile) is str and profile == PROFILE:
            strict = True
        else:
            raise _Refusal("UNSUPPORTED_S5_OUTBOUND_PROFILE")
    else:
        strict = False
    if strict:
        if any(type(k) is not str for k in doc):
            raise _Refusal("INVALID_CONFIG")
        if any(k not in ALLOWED_TOP_LEVEL for k in doc):
            raise _Refusal("UNKNOWN_TOP_LEVEL_SECTION")
        mode, mixed, bind_addr, log_level = _common_options(doc)
        nodes, declared = _parse_named_outbounds(doc)
        groups = doc.get("proxy-groups", None)
        if groups is not None:
            if type(groups) is not list:
                raise _Refusal("INVALID_CONFIG")
            if groups:
                raise _Refusal("UNSUPPORTED_PROXY_GROUPS")
        ignored: tuple[str, ...] = ()
    else:
        mode, mixed, bind_addr, log_level = _common_options(doc)
        nodes, declared, ignored = _parse_legacy_declarations(doc)
    rules = _parse_rules(doc, strict, nodes, declared, mode)
    return _Model(mode, mixed, bind_addr, log_level, tuple(rules), tuple(declared), ignored,
                  {node.name: node for node in nodes}, not strict)


def _normalize_destination(raw: Any) -> str:
    if type(raw) is not str:
        raise _Refusal("INVALID_HOST")
    # Rust str::trim and Python str.strip agree for the ASCII/Unicode spaces
    # intentionally generated here (ASCII whitespace and U+00A0).
    text = raw.strip()
    if not text or len(text.encode("utf-8")) > 255:
        raise _Refusal("INVALID_HOST")
    if text.startswith("[") or text.endswith("]"):
        if not (text.startswith("[") and text.endswith("]")):
            raise _Refusal("INVALID_HOST")
        inner = text[1:-1]
        if not inner or "%" in inner:
            raise _Refusal("INVALID_HOST")
        try:
            parsed_v6 = ipaddress.IPv6Address(inner)
        except ValueError:
            raise _Refusal("INVALID_HOST") from None
        return str(parsed_v6)
    if "%" not in text:
        try:
            return str(ipaddress.ip_address(text))
        except ValueError:
            pass
    if any(ord(ch) >= 0x80 for ch in text):
        raise _Refusal("INVALID_HOST")
    host = _ascii_lower(text)
    if host.endswith("."):
        host = host[:-1]
    if not 1 <= len(host) <= 253 or any(ch not in "abcdefghijklmnopqrstuvwxyz0123456789-_." for ch in host):
        raise _Refusal("INVALID_HOST")
    if any(not label for label in host.split(".")):
        raise _Refusal("INVALID_HOST")
    return host


def _decide(model: _Model, host: str, port: int) -> tuple[dict[str, Any], _Rule | None, str | None]:
    normalized = _normalize_destination(host)
    if type(port) is not int or not 1 <= port <= 65535:
        return {"error": "INVALID_PORT"}, None, normalized
    if model.mode == "direct":
        return {"ok": {"action": "DIRECT", "target": "DIRECT", "rule": "mode:direct",
                       "rule_index": None, "host": normalized, "port": port}}, None, normalized
    literal: ipaddress.IPv4Address | ipaddress.IPv6Address | None
    try:
        # Reuse the already canonical text.  Bracketed input is canonical now.
        literal = ipaddress.ip_address(normalized)
    except ValueError:
        literal = None
    for rule in model.rules:
        matched = False
        if rule.kind == "MATCH":
            matched = True
        elif rule.kind == "DOMAIN":
            matched = normalized == rule.value
        elif rule.kind == "DOMAIN-SUFFIX":
            matched = normalized == rule.value or normalized.endswith("." + str(rule.value))
        elif rule.kind == "DOMAIN-KEYWORD":
            # No literal-type gate and no domain whitelist: plain substring on
            # the normalized destination, including canonical IPv6/IPv4 text.
            matched = rule.value is not None and rule.value in normalized
        elif rule.kind in {"IP-CIDR", "IP-CIDR6"}:
            assert rule.network is not None
            matched = literal is not None and literal.version == rule.network.version and literal in rule.network
        if matched:
            return {"ok": {"action": rule.action, "target": rule.target, "rule": rule.description(),
                           "rule_index": rule.index, "host": normalized, "port": port}}, rule, normalized
    raise OracleModelError("validated rule-mode model reached its end without MATCH")


def _route_plan_prediction(model: _Model, decision: dict[str, Any], matched: _Rule | None) -> dict[str, Any]:
    if "error" in decision:
        return {"error": decision["error"]}
    ok = decision["ok"]
    action = ok["action"]
    if action == "DIRECT":
        return {"variant": "Direct"}
    if action == "REJECT":
        return {"variant": "Reject"}
    if action == "UNSUPPORTED_TARGET":
        return {"error": "UNSUPPORTED_TARGET"}
    if action == "NAMED_PROXY" and not model.legacy and matched is not None and ok["target"] in model.nodes:
        return {"variant": "NamedProxy", "endpoint": model.nodes[ok["target"]].endpoint()}
    raise OracleModelError("unexpected decision/action while predicting route_plan")


def evaluate(doc: Any, host: str = "example.test", port: int = 80) -> OracleResult:
    """Independently predict config_probe + decision_probe and contract route_plan."""
    try:
        if not _yaml_transport_representable(doc):
            raise _Refusal("CONFIG_YAML_INVALID")
        model = _parse_model(doc)
    except _Refusal as refusal:
        return OracleResult(False, refusal.code, refusal.rule_index)
    try:
        decision, matched, _ = _decide(model, host, port)
    except _Refusal as refusal:
        # Decision input errors are not parser errors.  route_plan propagates
        # the ordinary re-evaluation input error.
        return OracleResult(True, summary=model.summary(), decision={"error": refusal.code},
                            route_plan={"error": refusal.code})
    plan = _route_plan_prediction(model, decision, matched)
    return OracleResult(True, summary=model.summary(), decision=decision, route_plan=plan)


def redacted_plan(plan: dict[str, Any] | None) -> dict[str, Any] | None:
    """Contract-only plan with any opaque credential text removed."""
    if plan is None or "endpoint" not in plan:
        return plan
    copy = json.loads(json.dumps(plan))
    endpoint = copy["endpoint"]
    if endpoint.get("credentials") is not None:
        endpoint["credentials"] = "<redacted synthetic credential>"
    return copy


# ---- Deterministic YAML writer for the typed corpus -----------------------

class _Omitted:
    pass


OMIT: Any = _Omitted()


def _yaml_string(text: str) -> str:
    out = ['"']
    for ch in text:
        code = ord(ch)
        if ch == '"': out.append('\\"')
        elif ch == "\\": out.append("\\\\")
        elif ch == "\n": out.append("\\n")
        elif ch == "\r": out.append("\\r")
        elif ch == "\t": out.append("\\t")
        elif code < 0x20 or 0x7F <= code <= 0x9F or ch in {"\u2028", "\u2029"}: out.append(f"\\u{code:04x}")
        elif code > 0xFFFF: out.append(f"\\U{code:08x}")
        else: out.append(ch)
    out.append('"')
    return "".join(out)


def _yaml_scalar(value: Any) -> str:
    if value is None: return "null"
    if type(value) is bool: return "true" if value else "false"
    if type(value) is int: return str(value)
    if type(value) is float: return repr(value)
    if type(value) is str: return _yaml_string(value)
    raise OracleModelError(f"corpus emitter cannot represent scalar type {type(value).__name__}")


def _yaml_key(key: Any) -> str:
    if type(key) is str and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_-]*", key): return key
    if type(key) is str: return _yaml_string(key)
    if type(key) is bool: return "true" if key else "false"
    if type(key) is int: return str(key)
    if type(key) is float: return repr(key)
    if key is None: return "null"
    raise OracleModelError(f"corpus emitter cannot represent key type {type(key).__name__}")


def _yaml_inline(value: Any) -> str:
    if type(value) is dict:
        return "{" + ", ".join(f"{_yaml_key(k)}: {_yaml_inline(v)}" for k, v in value.items()) + "}"
    if type(value) is list:
        return "[" + ", ".join(_yaml_inline(v) for v in value) + "]"
    return _yaml_scalar(value)


def _yaml_mapping(mapping: Mapping[Any, Any], indent: int) -> list[str]:
    lines: list[str] = []
    prefix = " " * indent
    for key, value in mapping.items():
        name = _yaml_key(key)
        if type(value) is dict and value:
            lines.append(prefix + name + ":")
            lines.extend(_yaml_mapping(value, indent + 2))
        elif type(value) is dict:
            lines.append(prefix + name + ": {}")
        elif type(value) is list and value:
            lines.append(prefix + name + ":")
            for item in value:
                if type(item) is dict and item:
                    nested = _yaml_mapping(item, indent + 4)
                    lines.append(" " * (indent + 2) + "- " + nested[0].lstrip())
                    lines.extend(nested[1:])
                elif type(item) is dict:
                    lines.append(" " * (indent + 2) + "- {}")
                else:
                    lines.append(" " * (indent + 2) + "- " + _yaml_inline(item))
        elif type(value) is list:
            lines.append(prefix + name + ": []")
        else:
            lines.append(prefix + name + ": " + _yaml_inline(value))
    return lines


def to_yaml(mapping: Mapping[Any, Any]) -> str:
    return "\n".join(_yaml_mapping(mapping, 0)) + "\n"

# ---- Fixed-seed boundary corpus -------------------------------------------

@dataclasses.dataclass(frozen=True)
class Case:
    case_id: str
    group: str
    doc: Mapping[Any, Any] = dataclasses.field(repr=False)
    yaml: str = dataclasses.field(repr=False)
    host: str = dataclasses.field(repr=False)
    port: int
    # Synthetic credential / rejected-value markers that must never appear in
    # diagnostics or reports.  Kept out of repr on purpose.
    secret_markers: tuple[str, ...] = dataclasses.field(default=(), repr=False)


def _node(name: Any = "alpha", kind: Any = "http", server: Any = "127.0.0.1",
          port: Any = 8080, username: Any = OMIT, password: Any = OMIT,
          extra: Mapping[Any, Any] | None = None) -> dict[Any, Any]:
    node: dict[Any, Any] = {"name": name, "type": kind, "server": server, "port": port}
    if username is not OMIT:
        node["username"] = username
    if password is not OMIT:
        node["password"] = password
    if extra:
        node.update(extra)
    return node


def _candidate(proxies: Any = OMIT, rules: Any = OMIT, mode: Any = "rule", **extra: Any) -> dict[Any, Any]:
    doc: dict[Any, Any] = {"s5-outbound": PROFILE, "mode": mode}
    if proxies is not OMIT:
        doc["proxies"] = proxies
    if rules is not OMIT:
        doc["rules"] = rules
    doc.update(extra)
    return doc


def _collect_markers(doc: Any, extra: Iterable[str]) -> tuple[str, ...]:
    found = {marker for marker in extra if isinstance(marker, str) and len(marker) >= 4}
    if type(doc) is dict:
        proxies = doc.get("proxies")
        if type(proxies) is list:
            for item in proxies:
                if type(item) is dict:
                    for field in ("username", "password"):
                        value = item.get(field)
                        if type(value) is str and len(value) >= 4:
                            found.add(value)
    # Longest first gives deterministic containment replacement in diagnostics.
    return tuple(sorted(found, key=lambda value: (-len(value), value)))


class _Corpus:
    def __init__(self) -> None:
        self.cases: list[Case] = []

    def add(self, group: str, label: str, doc: Mapping[Any, Any], host: str = "hit.test",
            port: int = 80, secrets: Iterable[str] = ()) -> None:
        number = len(self.cases) + 1
        marker_tuple = _collect_markers(doc, secrets)
        self.cases.append(Case(f"c{number:04d}-{group}-{label}", group, doc, to_yaml(doc),
                               host, port, marker_tuple))


def _profile_cases(c: _Corpus) -> None:
    c.add("profile_and_legacy", "legacy_absent_direct", {"mode": "rule", "rules": ["MATCH,DIRECT"]})
    c.add("profile_and_legacy", "legacy_absent_default_mode", {"rules": ["MATCH,DIRECT"]}, host="Example.TEST.", port=8080)
    legacy = {"mode": "rule", "proxies": [_node("alpha", "socks5", "127.0.0.1", 1080)],
              "proxy-groups": [{"name": "g", "type": "select", "proxies": ["alpha"]}],
              "rules": ["DOMAIN,legacy.example,alpha", "DOMAIN,legacy-group.example,g", "MATCH,DIRECT"]}
    c.add("profile_and_legacy", "absent_with_named_declarations", legacy, host="LEGACY.EXAMPLE.")
    c.add("profile_and_legacy", "absent_group_target", legacy, host="legacy-group.example")
    c.add("profile_and_legacy", "null_keeps_legacy", {"s5-outbound": None, **legacy}, host="legacy.example")
    c.add("profile_and_legacy", "null_direct", {"s5-outbound": None, "mode": "direct"}, host="hit.test")
    c.add("profile_and_legacy", "null_mixed_unknown_sorted",
          {"s5-outbound": None, "zeta": 1, "dns": {}, "alpha": 2, "mode": "rule", "rules": ["MATCH,DIRECT"]})
    c.add("profile_and_legacy", "exact_profile_minimal", _candidate(mode="direct", rules=[]))
    c.add("profile_and_legacy", "exact_profile_rule", _candidate(rules=["MATCH,DIRECT"]))
    invalid_profiles: list[tuple[str, Any]] = [
        ("empty", ""), ("trailing_space", "named-tcp-v1 "), ("leading_space", " named-tcp-v1"),
        ("newline", "named-tcp-v1\n"), ("upper", "NAMED-TCP-V1"), ("title", "Named-Tcp-V1"),
        ("v2", "named-tcp-v2"), ("versioned", "named-tcp-v1.0"), ("http", "http"), ("direct", "direct"),
        ("true", True), ("false", False), ("zero", 0), ("one", 1), ("negative", -1), ("one_float", 1.0),
        ("sequence", ["named-tcp-v1"]), ("mapping", {"profile": "named-tcp-v1"}), ("empty_mapping", {}),
        ("sentinel", "do-not-reflect-profile-7Q9x"),
    ]
    for label, value in invalid_profiles:
        secrets = (value,) if isinstance(value, str) and len(value) >= 8 else ()
        doc = {"s5-outbound": value, "mode": "rule", "rules": ["MATCH,DIRECT"]}
        c.add("invalid_profile", label, doc, secrets=secrets)


def _top_level_cases(c: _Corpus) -> None:
    for index, key in enumerate([
        "foo", "dns", "tun", "sniffer", "tls", "external-controller", "proxy-providers",
        "rule-providers", "hosts", "profile", "s5_outbound", "S5-OUTBOUND", " mixed-port",
        "unknownSectionSentinelZx81",
    ]):
        value: Any = {"nested": ["opaque"]} if index % 2 == 0 else "sentinel-value-not-reflected-Zx81"
        c.add("top_level_unknown", f"unknown_{index}", _candidate(rules=["MATCH,DIRECT"], **{key: value}),
              secrets=(key, value) if len(key) >= 8 else ((value,) if isinstance(value, str) else ()))
    for label, key in [("int_key", 7), ("bool_key", True), ("false_key", False), ("null_key", None), ("float_key", 1.5)]:
        doc = _candidate(rules=["MATCH,DIRECT"])
        doc[key] = "opaque"
        c.add("top_level_nonstring", label, doc)
    doc = _candidate(
        proxies=[_node("alpha", "socks5", "2001:db8::10", 1080, "syn-user-options", "syn-pass-options")],
        rules=["DOMAIN,Options.Example,alpha"], mode="rule")
    doc.update({"mixed-port": 1080, "bind-address": "::1", "allow-lan": False,
                "log-level": "debug", "ipv6": True, "proxy-groups": []})
    c.add("top_level_allowed_all", "all_ten_keys", doc, host="options.example")


def _existing_option_cases(c: _Corpus) -> None:
    # Existing option guards exercised through the explicit candidate opt-in.
    def add(label: str, expected_key: str, value: Any) -> None:
        doc = _candidate(rules=["MATCH,DIRECT"])
        doc[expected_key] = value
        c.add("existing_option_guards", label, doc)

    for label, value in [("zero", 0), ("one", 1), ("typical", 1080), ("max", 65535)]:
        add(f"mixed_valid_{label}", "mixed-port", value)
    for label, value in [("negative", -1), ("over", 65536), ("float", 1080.0), ("string", "1080"),
                         ("bool", True)]:
        add(f"mixed_invalid_{label}", "mixed-port", value)
    # Existing nullable fields: explicit YAML null is treated like omission.
    add("mixed_null_default", "mixed-port", None)
    for label, value in [("v4_loopback", "127.0.0.1"), ("v4_other_loopback", "127.0.0.2"),
                         ("v6_loopback", "::1"), ("v6_expanded", "0:0:0:0:0:0:0:1")]:
        add(f"bind_valid_{label}", "bind-address", value)
    add("bind_null_default", "bind-address", None)
    add("bind_valid_outer_spaces", "bind-address", " 127.0.0.1 ")
    # A hostname alias is not an IP literal; the bind option never resolves it.
    add("bind_invalid_localhost_hostname", "bind-address", "localhost")
    for label, value in [("any_v4", "0.0.0.0"), ("doc_v4", "192.0.2.1"), ("doc_v6", "2001:db8::1")]:
        add(f"bind_nonloop_{label}", "bind-address", value)
    for label, value in [("hostname", "not-an-ip"), ("bracket", "[::1]"), ("empty", ""), ("number", 1)]:
        add(f"bind_invalid_{label}", "bind-address", value)
    for label, value in [("false", False), ("true", True), ("string", "true"), ("number", 1)]:
        add(f"allow_lan_{label}", "allow-lan", value)
    add("allow_lan_null_default", "allow-lan", None)
    for label, value in [("silent", "silent"), ("error", "error"), ("warning", "warning"), ("info", "info"),
                         ("debug", "debug"), ("upper_info", "INFO")]:
        add(f"log_valid_{label}", "log-level", value)
    for label, value in [("warn", "warn"), ("trace", "trace"), ("verbose", "verbose"), ("empty", ""), ("number", 1)]:
        add(f"log_invalid_{label}", "log-level", value)
    add("log_null_default", "log-level", None)
    for label, value in [("true", True), ("false", False), ("null", None)]:
        add(f"ipv6_valid_{label}", "ipv6", value)
    for label, value in [("string", "true"), ("number", 1), ("zero", 0), ("list", []), ("mapping", {})]:
        add(f"ipv6_invalid_{label}", "ipv6", value)
    for label, value in [("title_rule", "Rule"), ("upper_direct", "DIRECT"), ("mixed_rule", "rUlE")]:
        add(f"mode_valid_{label}", "mode", value)
    for label, value in [("global", "global"), ("empty", ""), ("sentence", "rule mode"), ("padded", " rule")]:
        add(f"mode_invalid_{label}", "mode", value)
    for label, value in [("number", 1), ("true", True), ("list", [])]:
        add(f"mode_type_{label}", "mode", value)
    add("mode_null_default", "mode", None)


def _proxies_collection_cases(c: _Corpus) -> None:
    for label, value in [("absent", OMIT), ("null", None), ("empty", [])]:
        kw: dict[str, Any] = {} if value is OMIT else {"proxies": value}
        c.add("proxies_collection", f"empty_{label}", _candidate(rules=["MATCH,DIRECT"], **kw))
    many = [_node(f"n{i:03d}", "http" if i % 2 == 0 else "socks5", "127.0.0.1", 8000 + i) for i in range(256)]
    c.add("proxies_collection", "max_256_last_named", _candidate(proxies=many, rules=["MATCH,n255"]), host="hit.test", port=8080)
    c.add("proxies_collection", "over_257", _candidate(proxies=many + [_node("n256")], rules=["MATCH,DIRECT"]))
    c.add("proxies_collection", "over_300", _candidate(
        proxies=[_node(f"x{i}", "socks5", "localhost", 9000) for i in range(300)], rules=["MATCH,DIRECT"]))
    for label, value in [("nonempty_string", "alpha"), ("empty_string", ""), ("mapping", {"name": "alpha"}),
                         ("int", 1), ("bool", True), ("float", 1.0)]:
        c.add("proxies_collection", f"nonlist_{label}", _candidate(proxies=value, rules=["MATCH,DIRECT"]))
    for label, item in [("empty_string", ""), ("string", "alpha"), ("null", None), ("int", 3), ("list", [])]:
        c.add("proxies_collection", f"nonmapping_{label}", _candidate(proxies=[item], rules=["MATCH,DIRECT"]))
    c.add("proxies_collection", "nonmapping_middle", _candidate(proxies=[_node("alpha"), "bad", _node("beta")], rules=["MATCH,DIRECT"]))


def _name_cases(c: _Corpus) -> None:
    valid_names = ["a", "A", "alpha", "Alpha", "ALPHA", "node-1", "node_1", "node.1", "node:1",
                   "node@1", "node+1", "node=1", "node#1", "node!1", "node~1", "node/1", "node?1",
                   "node*1", "node[1]", "node]1", "node{1}", "node}1", "node!@#$%^&*()", "a b"[:1] * 1,
                   "n" * 64]
    for index, name in enumerate(valid_names):
        c.add("names_valid", f"valid_{index}", _candidate(proxies=[_node(name)], rules=["MATCH,DIRECT"]))
    for label, name in [("lower_direct", "direct"), ("mixed_direct", "DiReCt"), ("upper_reject", "REJECT"),
                        ("mixed_reject", "rEjEcT"), ("lower_reject_drop", "reject-drop"), ("upper_pass", "PASS"),
                        ("mixed_compatible", "CoMpAtIbLe"), ("global", "GLOBAL"), ("title_global", "Global")]:
        c.add("names_reserved", label, _candidate(proxies=[_node(name)], rules=["MATCH,DIRECT"]))
    for label, name in [("direct2", "DIRECT2"), ("reject_drop_underscore", "REJECT_DROP"),
                        ("direct_dot_example", "direct.example"), ("direct_dash_a", "direct-a"),
                        ("passes", "passes"), ("compatiblex", "compatiblex")]:
        c.add("names_valid_lookalikes", label, _candidate(proxies=[_node(name)], rules=["MATCH,DIRECT"]))
    c.add("names_duplicates", "exact_duplicate", _candidate(proxies=[_node("alpha"), _node("alpha")], rules=["MATCH,DIRECT"]))
    c.add("names_valid_distinct_case", "alpha_and_Alpha", _candidate(
        proxies=[_node("alpha"), _node("Alpha", "socks5", "localhost", 1081)], rules=["MATCH,Alpha"]))
    c.add("names_valid_distinct_case", "select_lower_exact", _candidate(
        proxies=[_node("alpha"), _node("Alpha", "socks5", "localhost", 1081)], rules=["MATCH,alpha"]))
    c.add("names_duplicates", "exact_upper_duplicate", _candidate(
        proxies=[_node("alpha"), _node("Beta"), _node("Beta")], rules=["MATCH,DIRECT"]))
    invalid_names: list[tuple[str, Any]] = [
        ("empty", ""), ("leading_space", " alpha"), ("trailing_space", "alpha "), ("tab", "alpha\tbeta"),
        ("newline", "alpha\nbeta"), ("internal_space", "alpha beta"), ("leading_comma", ",alpha"),
        ("comma", "alpha,beta"), ("only_comma", ","), ("nul", "syn-name-NUL\x00tail"),
        ("soh", "syn-name-SOH\x01tail"), ("unit_separator", "syn-name-US\x1ftail"),
        ("del", "syn-name-DEL\x7ftail"), ("nonascii_greek", "αlpha"), ("nonascii_cjk", "节点"),
        ("nonascii_latin", "éclair"), ("nonascii_nbsp", "syn-name\u00a0tail"), ("astral", "node-🔒"),
        ("too_long_65", "n" * 65), ("missing", OMIT), ("null", None), ("int", 7), ("float", 7.0),
        ("bool", True), ("list", ["alpha"]), ("mapping", {"x": 1}),
    ]
    for label, name in invalid_names:
        kwargs: dict[str, Any] = {} if name is OMIT else {"name": name}
        base = _node()
        base.pop("name")
        base.update(kwargs)
        markers = (name,) if isinstance(name, str) and len(name) >= 8 else ()
        c.add("names_invalid", label, _candidate(proxies=[base], rules=["MATCH,DIRECT"]), secrets=markers)


def _type_cases(c: _Corpus) -> None:
    for kind in ["http", "socks5"]:
        c.add("types_valid", kind, _candidate(proxies=[_node("alpha", kind)], rules=["MATCH,alpha"]), host="typed.example")
    for label, kind in [("upper_http", "HTTP"), ("title_http", "Http"), ("upper_socks5", "SOCKS5"),
                        ("title_socks5", "Socks5"), ("socks", "socks"), ("https", "https"),
                        ("http_connect", "http-connect"), ("empty", ""), ("trailing_space", "socks5 "),
                        ("leading_space", " http"), ("other", "wireguard"), ("missing", OMIT),
                        ("null", None), ("bool", True), ("int", 1), ("float", 1.0), ("list", []), ("mapping", {})]:
        base = _node()
        base.pop("type")
        if kind is not OMIT:
            base["type"] = kind
        c.add("types_invalid", label, _candidate(proxies=[base], rules=["MATCH,DIRECT"]))


def _server_ip_cases(c: _Corpus) -> None:
    valid_v4 = ["127.0.0.1", "0.0.0.0", "192.0.2.10", "10.0.0.1", "255.255.255.255", "1.2.3.4", "8.8.8.8"]
    for i, server in enumerate(valid_v4):
        c.add("servers_ip_valid", f"v4_{i}", _candidate(proxies=[_node("alpha", "http", server, 8080)], rules=["MATCH,alpha"]))
    valid_v6 = ["::", "::1", "2001:db8::1", "2001:0DB8:0000:0000:0000:0000:0000:0001",
                "::ffff:192.0.2.1", "::ffff:c000:0201", "::192.0.2.1", "2001:db8::192.0.2.1",
                "fe80::1", "fd00::abcd", "FE80::ABCD", "2001:db8:0:0:1:0:0:1"]
    for i, server in enumerate(valid_v6):
        c.add("servers_ip_valid", f"v6_{i}", _candidate(proxies=[_node("alpha", "socks5", server, 1080)], rules=["MATCH,alpha"]))
    invalid: list[tuple[str, Any]] = [
        ("v4_leading_zero", "01.2.3.4"), ("v4_leading_zero_second", "1.02.3.4"), ("v4_trailing_zero", "1.2.3.004"),
        ("v4_octet_over", "256.1.1.1"), ("v4_short3", "1.2.3"), ("v4_short1", "127.1"), ("v4_long", "1.2.3.4.5"),
        ("v4_port", "1.2.3.4:80"), ("v4_leading_space", " 1.2.3.4"), ("v4_trailing_space", "1.2.3.4 "),
        ("v4_plus", "+1.2.3.4"), ("v4_negative", "1.2.3.-1"), ("v4_hex", "0x7f.0.0.1"),
        ("v4_cidr", "1.2.3.4/24"), ("v4_commas", "1,2,3,4"), ("v4_newline", "1.2.3.4\n"),
        ("v6_zone_name", "fe80::1%eth0"), ("v6_zone_num", "fe80::1%1"), ("v6_bracket", "[::1]"),
        ("v6_bracket_port", "[2001:db8::1]:8080"), ("v6_triple_colon", "2001:db8:::1"),
        ("v6_two_compress", "2001:db8::1::2"), ("v6_bad_hex", "2001:db8::gg"), ("v6_nine_groups", "2001:db8:0:0:0:0:0:0:1"),
        ("v6_seven_groups", "2001:db8:0:0:0:0:0"), ("v6_bad_v4_in_v6", "::ffff:192.0.2.999"),
        ("v6_zero_v4_in_v6", "::ffff:192.168.001.1"), ("v6_leading_space", " ::1"), ("v6_trailing_space", "::1 "),
        ("v6_fullwidth_colon", "2001:db8：：1"), ("v6_prefix", "2001:db8::/32"), ("v6_url", "http://[::1]"),
        ("empty", ""), ("missing", OMIT), ("null", None), ("int", 2130706433), ("float", 1.0),
        ("bool", True), ("list", ["127.0.0.1"]), ("mapping", {"ip": "127.0.0.1"}),
    ]
    for label, server in invalid:
        base = _node()
        if server is OMIT:
            base.pop("server")
        else:
            base["server"] = server
        markers = (server,) if isinstance(server, str) and len(server) >= 8 else ()
        c.add("servers_ip_invalid", label, _candidate(proxies=[base], rules=["MATCH,DIRECT"]), secrets=markers)


def _server_dns_cases(c: _Corpus) -> None:
    long_label = "l" * 63 + ".example.test"
    # 63 + 1 + 63 + 1 + 63 + 1 + 61 = 253 bytes.
    total253 = "a" * 63 + "." + "b" * 63 + "." + "c" * 63 + "." + "d" * 61
    total254 = "a" * 63 + "." + "b" * 63 + "." + "c" * 63 + "." + "d" * 62
    valid = ["localhost", "example", "example.com", "example.test", "sub.example.test",
             "EXAMPLE.COM", "a.b.c", "a-1.b-2.example", "1.example", "123.example", "a1.b2.example",
             "xn--bcher-kva.example", "xn--bcher-kva.Example", long_label, total253,
             "192.168.1.abc", "1.2.3.4a", "double--hyphen.example"]
    for i, server in enumerate(valid):
        c.add("servers_dns_valid", f"dns_{i}", _candidate(proxies=[_node("alpha", "http", server, 8080)], rules=["MATCH,alpha"]))
    invalid = ["", "example.com.", "example..com", ".example.com", "-example.com", "example-.com",
               "exa_mple.com", "exa mple.com", " example.com", "example.com ", "http://example.com",
               "example.com:8080", "user@example.com", "example.com/path", "example.com?x=1",
               "*.example.com", "xn--例え.com", "bücher.example", "例え.example", "example。com",
               "a" * 64 + ".com", total254, "123", "1.2.3.999", "01.2.3.4", "1.2.3.4.5",
               "127.0.0.01", "999.999.999.999", "example.123", "foo_bar.example", "foo/bar.example",
               "foo\\bar.example", "example.com\nnext", "a..b", "a.-b", "a.b-", "-", ".", "localhost:80",
               "a" * 64, "a." + "b" * 64 + ".com", "tabs\t.example"]
    for i, server in enumerate(invalid):
        c.add("servers_dns_invalid", f"dns_bad_{i}", _candidate(
            proxies=[_node("alpha", "http", server, 8080)], rules=["MATCH,DIRECT"]),
              secrets=(server,) if len(server) >= 8 else ())


def _port_cases(c: _Corpus) -> None:
    for port in [1, 80, 443, 1080, 8080, 65535]:
        c.add("ports_valid", f"port_{port}", _candidate(proxies=[_node("alpha", "socks5", "localhost", port)], rules=["MATCH,alpha"]),
              host="port.example", port=port)
    invalid: list[tuple[str, Any]] = [
        ("zero", 0), ("negative", -1), ("over", 65536), ("large", 70000),
        ("u32_max", 2**32 - 1), ("u64_max", 2**64 - 1), ("yaml_over_u64", 2**64),
        ("float", 1080.0), ("float_fraction", 8080.5), ("string", "80"), ("zero_string", "080"),
        ("empty_string", ""), ("null", None), ("missing", OMIT), ("true", True), ("false", False),
        ("empty_list", []), ("empty_mapping", {}),
    ]
    for label, port in invalid:
        base = _node("alpha", "socks5")
        if port is OMIT:
            base.pop("port")
        else:
            base["port"] = port
        c.add("ports_invalid", label, _candidate(proxies=[base], rules=["MATCH,DIRECT"]),
              secrets=(port,) if isinstance(port, str) and len(port) >= 8 else ())


def _credential_cases(c: _Corpus) -> None:
    def add(label: str, username: Any = OMIT, password: Any = OMIT, kind: str = "http") -> None:
        node = _node("alpha", kind, "127.0.0.1", 8080)
        if username is not OMIT:
            node["username"] = username
        if password is not OMIT:
            node["password"] = password
        c.add("credentials", label, _candidate(proxies=[node], rules=["MATCH,alpha"]), host="credentials.example", port=443)

    add("absent_both")
    add("basic_ascii", "synth-user-alpha", "synth-pass-alpha")
    add("both_kinds_socks5", "synth-user-socks", "synth-pass-socks", "socks5")
    add("both_spaces_allowed", " synth-user-lead-space ", " synth-pass-trail-space ")
    add("both_unicode", "synth-USÉR-é-秘密", "synth-PÄSS-密码-é")
    add("max_ascii_255", "u" * 255, "p" * 255)
    add("two_byte_254_255", "é" * 127, "é" * 127 + "a")
    add("cjk_254_255", "密" * 85, "密" * 85 + "a")
    add("mixed_bytes_255", "a" * 253 + "é", "p" * 250 + "密é")
    add("opaque_punctuation", "synth-user-!@#$%^&*()_+-=[]{}|;':\",./<>?\\",
        "synth-pass-!@#$%^&*()_+-=[]{}|;':\",./<>?\\")
    add("both_equal", "synth-same-value", "synth-same-value")
    add("c1_control_allowed_not_ascii", "synth-user-C1-\u0085-end", "synth-pass-C1-\u009f-end")
    add("nbsp_allowed", "synth-user\u00a0internal", "synth-pass\u00a0internal")
    add("astral_allowed", "synth-user-🔐-α", "synth-pass-🗝-β")

    add("missing_password", "synth-user-only-no-pass")
    add("missing_username", password="synth-pass-only-no-user")
    add("username_null", None, "synth-pass-valid-user-null")
    add("password_null", "synth-user-valid-pass-null", None)
    add("both_null", None, None)
    add("empty_username", "", "synth-pass-valid-empty-user")
    add("empty_password", "synth-user-valid-empty-pass", "")
    add("both_empty", "", "")
    invalid_types: list[tuple[str, Any]] = [("null", None), ("int", 7), ("bool", True), ("float", 7.0),
                                             ("list", ["x"]), ("mapping", {"x": 1})]
    for label, bad in invalid_types:
        add(f"username_type_{label}", bad, "synth-pass-valid-type-user")
        add(f"password_type_{label}", "synth-user-valid-type-pass", bad)
    add("username_256_ascii", "u" * 256, "synth-pass-valid-len-user")
    add("password_256_ascii", "synth-user-valid-len-pass", "p" * 256)
    add("username_256_multibyte", "é" * 128, "synth-pass-valid-len-user")
    add("password_258_multibyte", "synth-user-valid-len-pass", "密" * 86)
    add("username_255_then_extra", "a" * 253 + "é" + "x", "synth-pass-valid-len-user")
    add("password_257_mixed", "synth-user-valid-len-pass", "a" * 254 + "é")
    controls: list[tuple[str, str]] = [("nul", "\x00"), ("tab", "\t"), ("lf", "\n"), ("cr", "\r"),
                                       ("soh", "\x01"), ("unit_separator", "\x1f"), ("del", "\x7f")]
    for label, ch in controls:
        add(f"username_control_{label}", "synth-user-control-" + ch + "-tail", "synth-pass-valid-control")
        add(f"password_control_{label}", "synth-user-valid-control", "synth-pass-control-" + ch + "-tail")


def _field_cases(c: _Corpus) -> None:
    allowed_combos = [
        ("minimal", _node()),
        ("http_with_auth", _node("alpha", "http", "example.test", 8080, "synth-field-user-a", "synth-field-pass-a")),
        ("socks_with_auth", _node("alpha", "socks5", "[unused]", 1080)),
    ]
    # The bracket value above is deliberately invalid; do not classify it as valid.
    allowed_combos.pop()
    allowed_combos.append(("socks_with_auth", _node("alpha", "socks5", "::1", 1080, "synth-field-user-b", "synth-field-pass-b")))
    for label, node in allowed_combos:
        c.add("fields_allowed", label, _candidate(proxies=[node], rules=["MATCH,alpha"]), host="fields.example")
    unknown_fields: list[tuple[str, Any]] = [
        ("tls", True), ("sni", "proxy.example"), ("skip-cert-verify", True), ("udp", True),
        ("flow", "xtls-rprx-vision"), ("ws-opts", {"path": "/ws"}), ("dialer-proxy", "DIRECT"),
        ("Name", "alpha"), ("TYPE", "http"), ("Port", 8080), ("username_", "x"), ("password ", "y"),
        (" extra", "z"), ("", "empty-key"), (0, "zero-key"), (True, "bool-key"), (None, "null-key"),
        ("unknownFieldSentinelR7m2", "opaque"),
    ]
    for label, value in unknown_fields:
        # Build a fresh valid node without confusing Python truthiness for key 0.
        node = _node()
        node[label] = value
        marker = label if isinstance(label, str) and len(label) >= 8 else ()
        c.add("fields_unknown", label or "empty", _candidate(proxies=[node], rules=["MATCH,DIRECT"]), secrets=(marker,) if marker else ())
    c.add("fields_unknown", "unknown_with_valid_creds",
          _candidate(proxies=[_node("alpha", "http", "127.0.0.1", 8080, "synth-field-user-c", "synth-field-pass-c", {"tls": False})],
                     rules=["MATCH,DIRECT"]))
    c.add("fields_unknown", "empty_node", _candidate(proxies=[{}], rules=["MATCH,DIRECT"]))
    c.add("fields_unknown", "only_name", _candidate(proxies=[{"name": "alpha"}], rules=["MATCH,DIRECT"]))


def _group_cases(c: _Corpus) -> None:
    for label, value in [("absent", OMIT), ("null", None), ("empty", [])]:
        kw: dict[str, Any] = {} if value is OMIT else {"proxy-groups": value}
        c.add("groups_valid", label, _candidate(proxies=[_node()], rules=["MATCH,alpha"], **kw))
    for label, value in [("select_mapping", [{"name": "g", "type": "select", "proxies": ["alpha"]}]),
                         ("string_item", ["g"]), ("null_item", [None]), ("empty_mapping_item", [{}]),
                         ("single_object", [{"name": "g"}])]:
        c.add("groups_nonempty", label, _candidate(proxies=[_node()], rules=["DOMAIN,g.example,alpha", "MATCH,DIRECT"], **{"proxy-groups": value}))
    for label, value in [("string", "g"), ("mapping", {"name": "g"}), ("int", 1), ("true", True), ("float", 1.0), ("empty_mapping", {})]:
        c.add("groups_invalid_config", label, _candidate(proxies=[_node()], rules=["MATCH,DIRECT"], **{"proxy-groups": value}))


def _rules_cases(c: _Corpus) -> None:
    strict_nodes = [_node("alpha", "http", "127.0.0.1", 8080, "synth-rule-user", "synth-rule-pass"),
                    _node("beta", "socks5", "localhost", 1080)]
    def add(label: str, rules: list[str], host: str = "example.test", port: int = 80,
            nodes: Any = strict_nodes, mode: str = "rule") -> None:
        c.add("rules_policy", label, _candidate(proxies=nodes, rules=rules, mode=mode), host=host, port=port)
    add("domain_exact_named", ["DOMAIN,Exact.Example,alpha", "MATCH,DIRECT"], host="EXACT.EXAMPLE.")
    add("domain_exact_not_subdomain", ["DOMAIN,exact.example,alpha", "MATCH,DIRECT"], host="sub.exact.example")
    add("domain_suffix_boundary", ["DOMAIN-SUFFIX,suffix.example,beta", "MATCH,DIRECT"], host="a.b.SUFFIX.EXAMPLE.")
    for keyword, host, label in [
        ("KW", "my-kw-host.example", "ascii_upper_lowercased"), (".Alpha", "my-alpha-host.example", "one_leading_dot"),
        ("..ALPHA", "alpha-host.example", "many_leading_dots"), ("...DOTS", "x.dots.test", "dots_literal"),
        ("trail.", "trail.example", "trailing_dot_significant_no_match"),
        ("a.b", "xa.bz.example", "internal_dot_literal"), ("2001:DB8", "2001:DB8::CAFE", "ipv6_hex_lowercase"),
        ("::", "2001:db8::1", "colon_run_matches_ipv6"), ("::1", "::1", "loopback_ipv6_literal"),
        ("2.1", "::ffff:192.0.2.1", "mapped_ipv6_substring"), ("*?", "star.example", "wildcard_chars_no_match"),
        ("/", "slash.example", "slash_no_match"), ("[::1]", "2001:db8::1", "brackets_never_match_raw_host"),
        ("例え", "xn--r8jz45g.example", "unicode_value_parses_no_match"),
        ("a\u3000b", "a.example", "ideographic_space_value_parses"),
        ("：", "ipv6.example", "fullwidth_colon_no_match"), ("%", "percent.example", "zone_percent_no_match"),
    ]:
        add(f"keyword_{label}", [f"DOMAIN-KEYWORD,{keyword},alpha", "MATCH,DIRECT"], host=host)
    add("keyword_one_char_matches_ipv4", ["DOMAIN-KEYWORD,1,beta", "MATCH,DIRECT"], host="192.0.2.1")
    add("keyword_literal_before_ip_rule", ["DOMAIN-KEYWORD,::1,alpha", "IP-CIDR6,::1/128,DIRECT,no-resolve", "MATCH,DIRECT"], host="[2001:DB8:0:0:0:0:0:1]", port=65535)
    add("keyword_after_ip_rule_not_reached", ["IP-CIDR6,2001:db8::/32,beta,no-resolve", "DOMAIN-KEYWORD,::1,alpha", "MATCH,DIRECT"], host="2001:DB8::1")
    add("keyword_direct_reject_case", ["DOMAIN-KEYWORD,ReJeCtMe,dIrEcT", "MATCH,DIRECT"], host="prefix-rejectme-suffix.example")
    add("ipv4_cidr_named_hit", ["IP-CIDR,192.0.2.0/24,alpha,NO-RESOLVE", "MATCH,DIRECT"], host="192.0.2.77")
    add("ipv4_cidr_miss", ["IP-CIDR,192.0.2.0/24,alpha,no-resolve", "MATCH,DIRECT"], host="192.0.3.77")
    add("ipv4_cidr_domain_no_resolve", ["IP-CIDR,192.0.2.0/24,alpha,no-resolve", "MATCH,DIRECT"], host="192.0.2.77.example")
    add("ipv4_cidr_ipv6_family_mismatch", ["IP-CIDR,192.0.2.0/24,alpha,no-resolve", "MATCH,DIRECT"], host="::ffff:192.0.2.1")
    add("ipv6_cidr_named_hit", ["IP-CIDR6,2001:DB8::/32,beta,no-resolve", "MATCH,DIRECT"], host="2001:db8::CAFE")
    add("ipv6_cidr_miss", ["IP-CIDR6,2001:db8::/32,beta,no-resolve", "MATCH,DIRECT"], host="2001:db9::1")
    add("ipv6_cidr_domain_no_resolve", ["IP-CIDR6,2001:db8::/32,beta,no-resolve", "MATCH,DIRECT"], host="2001.db8.example")
    add("ipv6_cidr_ipv4_family_mismatch", ["IP-CIDR6,2001:db8::/32,beta,no-resolve", "MATCH,DIRECT"], host="192.0.2.1")
    add("ipv4_network_first_address", ["IP-CIDR,192.0.2.0/24,alpha,no-resolve", "MATCH,DIRECT"], host="192.0.2.0")
    add("ipv4_network_broadcast", ["IP-CIDR,192.0.2.0/24,alpha,no-resolve", "MATCH,DIRECT"], host="192.0.2.255")
    add("ipv4_cidr_reject_literal", ["IP-CIDR,198.51.100.0/24,REJECT,no-resolve", "MATCH,DIRECT"], host="198.51.100.42")
    add("target_direct_mixed_case", ["DOMAIN,case.example,Direct", "MATCH,DIRECT"], host="case.example")
    add("target_reject_mixed_case", ["DOMAIN,case.example,rEjEcT", "MATCH,DIRECT"], host="case.example")
    add("target_reject_upper", ["DOMAIN,reject.example,REJECT", "MATCH,DIRECT"], host="reject.example")
    add("target_named_exact", ["DOMAIN,named.example,alpha", "MATCH,DIRECT"], host="named.example")
    add("target_named_second", ["DOMAIN,named.example,beta", "MATCH,DIRECT"], host="named.example")
    add("target_named_case_choice", ["MATCH,Alpha"], nodes=[_node("alpha"), _node("Alpha", "socks5", "localhost", 1081)])
    add("target_named_case_lower_choice", ["MATCH,alpha"], nodes=[_node("alpha"), _node("Alpha", "socks5", "localhost", 1081)])
    add("target_match_named", ["MATCH,beta"], host="anything.example")
    add("target_match_reject", ["MATCH,ReJeCt"], host="anything.example")
    add("multiple_rules_order_first", ["DOMAIN,a.example,DIRECT", "DOMAIN,a.example,alpha", "DOMAIN,a.example,beta", "MATCH,gamma"], host="a.example")
    add("multiple_rules_order_second", ["DOMAIN,a.example,beta", "DOMAIN,a.example,DIRECT", "MATCH,DIRECT"], host="a.example")
    add("multiple_named_options_only_exact", ["DOMAIN,a.example,gamma", "DOMAIN,a.example,beta", "MATCH,DIRECT"], host="a.example")
    # Validated node names may contain arbitrary ASCII graphics except comma;
    # rule targets are exact, not identifiers restricted to [A-Za-z0-9_].
    for index, name in enumerate(["node:1", "node/1", "node?1", "node*1", "node[1]", "node]1",
                                  "node{1", "node}1", "node\\1", "node!1", "node#1", "node@1",
                                  "node.one", "node-one", "node_one", "UPPER"]):
        add(f"target_punctuation_{index}", [f"MATCH,{name}"], nodes=[_node(name)])
    # Unknown targets are parse errors with the 1-based rule position.
    for index, target in enumerate(["gamma", "ALPHA", "Alpha", "REJECT-DROP", "PASS", "GLOBAL", "COMPATIBLE", "g", "alpha2", "alpha/1"]):
        c.add("rules_unknown_target", f"unknown_{index}", _candidate(proxies=strict_nodes, rules=[f"DOMAIN,example.test,{target}", "MATCH,DIRECT"]),
              secrets=(target,) if len(target) >= 8 else ())
    add("unknown_target_after_direct_rule", ["DOMAIN,first.example,DIRECT", "DOMAIN,second.example,GammaSentinel", "MATCH,DIRECT"])
    c.add("rules_missing_match", "rules_absent", _candidate(proxies=strict_nodes), secrets=())
    c.add("rules_missing_match", "rules_empty", _candidate(proxies=strict_nodes, rules=[]))
    c.add("rules_missing_match", "only_named_rule", _candidate(proxies=strict_nodes, rules=["DOMAIN,example.test,alpha"]))
    c.add("rules_invalid_order", "match_not_last", _candidate(proxies=strict_nodes, rules=["MATCH,DIRECT", "DOMAIN,example.test,DIRECT"]))
    c.add("rules_direct_mode", "direct_ignores_valid_rules", _candidate(proxies=strict_nodes, rules=["DOMAIN,hit.test,alpha", "MATCH,REJECT"], mode="direct"), host="hit.test")
    c.add("rules_direct_mode", "direct_without_match", _candidate(proxies=strict_nodes, rules=["DOMAIN,hit.test,alpha"], mode="direct"), host="hit.test")
    c.add("rules_direct_mode", "direct_no_rules", _candidate(proxies=strict_nodes, rules=OMIT, mode="direct"), host="unmatched.example")
    c.add("rules_direct_mode", "direct_still_validates_unknown_target", _candidate(proxies=strict_nodes, rules=["DOMAIN,hit.test,gamma"], mode="direct"), host="hit.test")
    c.add("rules_direct_mode", "direct_still_validates_node_port", _candidate(proxies=[_node("alpha", "http", "127.0.0.1", 0)], rules=OMIT, mode="direct"), host="hit.test")
    for index, target in enumerate(["zeta", "alpha", "g"]):
        node = _node("alpha", "socks5", "127.0.0.1", 1080)
        rules = ["DOMAIN,legacy.example,alpha", "DOMAIN,group.example,g", "MATCH,DIRECT"]
        c.add("legacy_policy", f"legacy_named_{index}", {"mode": "rule", "proxies": [node],
              "proxy-groups": [{"name": "g", "type": "select", "proxies": ["alpha"]}], "rules": rules}, host="legacy.example" if target == "alpha" else "group.example")
    c.add("legacy_policy", "legacy_reject_still_works", {"mode": "rule", "proxies": strict_nodes,
          "rules": ["DOMAIN,reject.example,ReJeCt", "MATCH,DIRECT"]}, host="REJECT.EXAMPLE.")
    c.add("legacy_policy", "legacy_direct_mode_precedence", {"mode": "direct", "proxies": strict_nodes,
          "rules": ["DOMAIN,hit.test,alpha", "MATCH,REJECT"]}, host="hit.test")
    c.add("legacy_policy", "legacy_ip_named_unsupported", {"mode": "rule", "proxies": strict_nodes,
          "rules": ["IP-CIDR,192.0.2.0/24,alpha,no-resolve", "MATCH,DIRECT"]}, host="192.0.2.5")


def _destination_and_plan_cases(c: _Corpus) -> None:
    matrix_nodes = [_node("alpha", "http", "127.0.0.1", 8080, "synth-policy-user", "synth-policy-pass"),
                    _node("beta", "socks5", "2001:0DB8:0000:0000:0000:0000:0000:0010", 1080)]
    rules = ["DOMAIN,exact.example,alpha", "DOMAIN-SUFFIX,suffix.example,beta",
             "DOMAIN-KEYWORD,magic,alpha", "DOMAIN-KEYWORD,::1,beta",
             "IP-CIDR,192.0.2.0/24,alpha,no-resolve", "IP-CIDR6,2001:db8::/32,beta,no-resolve",
             "DOMAIN,rejectme.example,ReJeCt", "MATCH,DIRECT"]
    doc = _candidate(proxies=matrix_nodes, rules=rules)
    hits = [
        ("exact_upper", "EXACT.EXAMPLE", "alpha"), ("exact_root_dot", "exact.example.", "alpha"),
        ("exact_trim_spaces", "  exact.example  ", "alpha"), ("exact_trim_tab_newline", "\tExact.Example.\n", "alpha"),
        ("exact_not_subdomain", "sub.exact.example", "direct"), ("suffix_exact", "suffix.example", "beta"),
        ("suffix_deep", "deep.sub.SUFFIX.EXAMPLE.", "beta"), ("suffix_label_boundary", "notsuffix.example", "direct"),
        ("keyword_domain", "my-magic-host.example", "alpha"), ("keyword_upper_dest", "MAGIC.EXAMPLE.", "alpha"),
        ("keyword_absent", "nomagictest.example", "direct"), ("ipv6_unbracketed_upper", "2001:DB8:0:0:0:0:0:1", "beta"),
        ("ipv6_bracketed", "[2001:db8::1]", "beta"), ("ipv6_loopback", "::1", "beta"),
        ("ipv4_named_hit", "192.0.2.77", "alpha"), ("ipv4_domain_shape_no_resolve", "192.0.2.77.example", "direct"),
        ("ipv4_network_address", "192.0.2.0", "alpha"), ("ipv4_broadcast", "192.0.2.255", "alpha"),
        ("ipv4_outside_network", "192.0.3.1", "direct"), ("ipv6_iprule_named", "2001:DB8::ABCD", "beta"),
        ("mapped_v6_not_v4", "::ffff:192.0.2.1", "direct"), ("reject_rule", "rejectme.example", "reject"),
        ("reject_upper_root", "REJECTME.EXAMPLE.", "reject"), ("reject_no_subdomain", "sub.rejectme.example", "direct"),
        ("punycode_alabel", "xn--bcher-kva.example", "direct"), ("underscore_dest_allowed", "_svc.example.test", "direct"),
        ("leading_hyphen_dest_allowed", "-dash.example", "direct"), ("single_label_localhost", "localhost", "direct"),
        ("localhost_root_dot", "LocalHost.", "direct"), ("trailing_double_dot_invalid", "example..", "INVALID_HOST"),
        ("empty_host_invalid", "", "INVALID_HOST"), ("whitespace_only_invalid", "   ", "INVALID_HOST"),
        ("raw_unicode_latin_invalid", "bücher.example", "INVALID_HOST"), ("raw_unicode_cjk_invalid", "例え.example", "INVALID_HOST"),
        ("colon_port_invalid", "example.com:80", "INVALID_HOST"), ("userinfo_invalid", "user@example.com", "INVALID_HOST"),
        ("bracket_v4_invalid", "[127.0.0.1]", "INVALID_HOST"), ("empty_label_invalid", "a..b", "INVALID_HOST"),
        ("leading_empty_label_invalid", ".example", "INVALID_HOST"), ("path_invalid", "example.com/path", "INVALID_HOST"),
        ("zone_invalid", "fe80::1%eth0", "INVALID_HOST"), ("unmatched_bracket_invalid", "[::1", "INVALID_HOST"),
    ]
    for label, host, action in hits:
        c.add("policy_destinations", label, doc, host=host, port=443 if label != "whitespace_only_invalid" else 53)
    ports = [0, 1, 53, 80, 443, 8080, 65535]
    for port in ports:
        c.add("policy_ports", f"named_port_{port}", doc, host="exact.example", port=port)
    direct = _candidate(mode="direct")
    c.add("direct_destination", "direct_normalizes_uppercase_root", direct, host=" HIT.EXAMPLE. ", port=8080)
    c.add("direct_destination", "direct_ipv6_bracket_canonical", direct, host="[2001:0DB8::1]", port=443)
    c.add("direct_destination", "direct_port_zero_invalid", direct, host="hit.test", port=0)
    c.add("direct_destination", "direct_invalid_host", direct, host="bad host", port=80)
    for i, (label, port) in enumerate([("1",1),("65535",65535),("0",0)]):
        c.add("policy_legacy_reject_plan", f"legacy_{label}", {"mode": "rule", "rules": ["MATCH,REJECT"]}, host="hit.test", port=port)
    c.add("policy_legacy_named_plan", "legacy_named", {"mode":"rule","proxies":[matrix_nodes[0]],"rules":["MATCH,alpha"]}, host="hit.test")


def _random_valid_cases(c: _Corpus, rng: random.Random, count: int) -> None:
    names_pool = ["alpha", "Beta", "gamma-1", "node_4", "edge.5", "a", "Z9", "q:port", "bravo?9", "delta_6"]
    kinds = ["http", "socks5"]
    servers = ["127.0.0.1", "192.0.2.10", "2001:DB8::0010", "EXAMPLE.TEST", "localhost",
               "::ffff:192.0.2.1", "xn--bcher-kva.example", "a-1.b-2.example"]
    ports = [1, 53, 80, 443, 1080, 8080, 65535]
    cred_pool = [("synth-rnd-user-A", "synth-rnd-pass-A"), (" rand user ", " rand pass "),
                 ("synth-rnd-Üser", "synth-rnd-Päss-密"), ("u" * 255, "p" * 255)]
    for round_index in range(count):
        chosen = rng.sample(names_pool, rng.randint(1, 5))
        proxies = []
        for name in chosen:
            server = rng.choice(servers)
            port = rng.choice(ports)
            if rng.random() < 0.55:
                user, password = rng.choice(cred_pool)
                proxies.append(_node(name, rng.choice(kinds), server, port, user, password))
            else:
                proxies.append(_node(name, rng.choice(kinds), server, port))
        prefix_rules: list[str] = []
        for rid in range(rng.randint(0, 4)):
            target = rng.choice(chosen + ["DIRECT", "REJECT", "dIrEcT", "reject"])
            form = rng.choice(["domain", "suffix", "keyword", "v4", "v6"])
            if form == "domain":
                prefix_rules.append(f"DOMAIN,hit{rid}.example,{target}")
            elif form == "suffix":
                prefix_rules.append(f"DOMAIN-SUFFIX,s{rid}.example,{target}")
            elif form == "keyword":
                prefix_rules.append(f"DOMAIN-KEYWORD,kw{rid},{target}")
            elif form == "v4":
                prefix_rules.append(f"IP-CIDR,192.0.{rid}.0/24,{target},no-resolve")
            else:
                prefix_rules.append(f"IP-CIDR6,2001:db8:{rid:x}::/48,{target},no-resolve")
        mode = "direct" if rng.random() < 0.15 else "rule"
        terminal = "MATCH,DIRECT" if mode == "rule" or rng.random() < 0.6 else f"MATCH,{rng.choice(chosen)}"
        rules = prefix_rules + [terminal]
        doc = _candidate(proxies=proxies, rules=rules, mode=mode)
        if rng.random() < 0.4:
            doc["mixed-port"] = rng.choice([0, 1080, 7890, 65535])
        if rng.random() < 0.35:
            doc["bind-address"] = rng.choice(["127.0.0.1", "127.0.0.2", "::1", "0:0:0:0:0:0:0:1"])
        if rng.random() < 0.3:
            doc["log-level"] = rng.choice(["silent", "error", "warning", "info", "debug"])
        if rng.random() < 0.35:
            doc["ipv6"] = rng.choice([None, True, False])
        if rng.random() < 0.35:
            doc["proxy-groups"] = rng.choice([None, []])
        if rng.random() < 0.25:
            doc["allow-lan"] = False
        hosts = ["hit.test", "HIT.TEST.", " exact.example ", "sub.exact.example", "deep.suffix.example",
                 "magic.destination.example", "192.0.2.77", "2001:DB8::1", "[2001:db8::1]",
                 "2001:DB8:0:0:0:0:0:1", "::ffff:192.0.2.1", "nomatch.example.", "xn--bcher-kva.example"]
        host = rng.choice(hosts)
        port = rng.choice([0] + ports)
        c.add("seeded_valid", f"seed_{round_index:03d}", doc, host=host, port=port)


def _random_invalid_cases(c: _Corpus, rng: random.Random, count: int) -> None:
    invalid_profile = ["", "NAMED-TCP-V1", "named-tcp-v2", True, 7, ["named-tcp-v1"], {"x": 1}]
    invalid_names = ["", "bad name", "alpha,beta", "n" * 65, "direct", "REJECT", "éclair", "alpha\tbeta", None, 9]
    invalid_types = ["HTTP", "Socks5", "socks", "https", "", None, 7, True]
    invalid_servers = ["", "01.2.3.4", "example.com.", "host:80", "exa_mple.com", "bücher.example",
                       "[::1]", "fe80::1%eth0", "256.1.1.1", "123", None, 7]
    invalid_ports = [0, -1, 65536, 70000, 1080.0, "1080", None, True, []]
    invalid_creds = ["only_user", "only_pass", "empty_user", "empty_pass", "null_user", "null_pass",
                     "too_long_user", "too_long_pass", "tab_user", "del_pass", "int_user", "bool_pass"]
    axes = ["profile", "unknown_top", "proxies_nonlist", "name", "reserved", "duplicate", "type", "server",
            "port", "creds", "groups_nonempty", "groups_nonlist", "unknown_field"]
    for round_index in range(count):
        axis = rng.choice(axes)
        node = _node("alpha", "http", "127.0.0.1", 8080)
        doc = _candidate(proxies=[node, _node("beta", "socks5", "localhost", 1080)], rules=["MATCH,DIRECT"])
        label = f"seed_{round_index:03d}_{axis}"
        markers: Iterable[str] = ()
        if axis == "profile":
            doc["s5-outbound"] = rng.choice(invalid_profile)
        elif axis == "unknown_top":
            key = rng.choice(["dns", "tun", "tls", "unknownSentinelRnd", "s5_outbound"])
            doc[key] = rng.choice([True, {"x": 1}, "opaque"])
        elif axis == "proxies_nonlist":
            doc["proxies"] = rng.choice(["alpha", {"name": "alpha"}, 1, True])
        elif axis == "name":
            doc["proxies"] = [_node(rng.choice(invalid_names))]
        elif axis == "reserved":
            doc["proxies"] = [_node(rng.choice(["direct", "Reject", "GLOBAL", "Pass", "compatible", "reject-drop"]))]
        elif axis == "duplicate":
            nm = rng.choice(["alpha", "Beta", "node.4", "Z9"])
            doc["proxies"] = [_node("other"), _node(nm), _node(nm)]
        elif axis == "type":
            doc["proxies"] = [_node("alpha", rng.choice(invalid_types))]
        elif axis == "server":
            doc["proxies"] = [_node("alpha", "http", rng.choice(invalid_servers), 8080)]
        elif axis == "port":
            doc["proxies"] = [_node("alpha", "http", "127.0.0.1", rng.choice(invalid_ports))]
        elif axis == "creds":
            kind = rng.choice(invalid_creds)
            bad = _node()
            if kind == "only_user":
                bad.update(username="synth-rnd-bad-only-user", ); bad.pop("password", None)
                bad = _node(username="synth-rnd-bad-only-user")
            elif kind == "only_pass":
                bad = _node(password="synth-rnd-bad-only-pass")
            elif kind == "empty_user":
                bad = _node(username="", password="synth-rnd-bad-pass-ok")
            elif kind == "empty_pass":
                bad = _node(username="synth-rnd-bad-user-ok", password="")
            elif kind == "null_user":
                bad = _node(username=None, password="synth-rnd-bad-pass-ok")
            elif kind == "null_pass":
                bad = _node(username="synth-rnd-bad-user-ok", password=None)
            elif kind == "too_long_user":
                bad = _node(username="ü" * 128, password="synth-rnd-bad-pass-ok")
            elif kind == "too_long_pass":
                bad = _node(username="synth-rnd-bad-user-ok", password="p" * 256)
            elif kind == "tab_user":
                bad = _node(username="synth-rnd-bad-tab\tuser", password="synth-rnd-bad-pass-ok")
            elif kind == "del_pass":
                bad = _node(username="synth-rnd-bad-user-ok", password="synth-rnd-bad-del\x7fpass")
            elif kind == "int_user":
                bad = _node(username=9, password="synth-rnd-bad-pass-ok")
            elif kind == "bool_pass":
                bad = _node(username="synth-rnd-bad-user-ok", password=True)
            doc["proxies"] = [bad]
        elif axis == "groups_nonempty":
            doc["proxy-groups"] = rng.choice([[{"name": "g", "type": "select", "proxies": ["alpha"]}], ["g"], [None]])
        elif axis == "groups_nonlist":
            doc["proxy-groups"] = rng.choice(["select", {"name": "g"}, 1, True])
        else:
            field = rng.choice(["tls", "sni", "udp", "ws-opts", "Name", "port ", "unknownFieldSentinel"])
            node[field] = rng.choice([True, "opaque", None, {"k": "v"}])
            doc["proxies"] = [node]
        c.add("seeded_invalid", label, doc, secrets=markers)


def generate_cases(seed: int = DEFAULT_SEED) -> list[Case]:
    """Generate the complete fixed-shape corpus; different seeds vary only seeded cases."""
    c = _Corpus()
    _profile_cases(c)
    _top_level_cases(c)
    _existing_option_cases(c)
    _proxies_collection_cases(c)
    _name_cases(c)
    _type_cases(c)
    _server_ip_cases(c)
    _server_dns_cases(c)
    _port_cases(c)
    _credential_cases(c)
    _field_cases(c)
    _group_cases(c)
    _rules_cases(c)
    _destination_and_plan_cases(c)
    _random_valid_cases(c, random.Random(seed ^ 0xA11CE5EED), 180)
    _random_invalid_cases(c, random.Random(seed ^ 0xBAD5EED5), 120)
    return c.cases


def corpus_digest(cases: Iterable[Case]) -> str:
    digest = hashlib.sha256()
    for case in cases:
        for part in (case.case_id, case.group, case.yaml, case.host, str(case.port)):
            raw = part.encode("utf-8")
            digest.update(len(raw).to_bytes(8, "big"))
            digest.update(raw)
    return digest.hexdigest()

# ---- Finite black-box execution and differential reporting -----------------

@dataclasses.dataclass(frozen=True)
class ProbeOutcome:
    # kind is one of value, panic, timeout, launch_error, io_error, protocol_error.
    kind: str
    value: Any = dataclasses.field(default=None, repr=False)
    # Fail-closed raw stdout check, independent of structured output decoding.
    raw_marker_leaks: bool = False


def _run_probe(binary: pathlib.Path, request: bytes, timeout: float) -> tuple[str, bytes, int | None]:
    """Run one fresh probe with a wall-clock limit and no inherited test secrets."""
    environment = {"LC_ALL": "C", "LANG": "C", "PATH": os.environ.get("PATH", "/usr/bin:/bin")}
    try:
        completed = subprocess.run(
            [str(binary)], input=request, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            timeout=timeout, check=False, cwd=str(ROOT), env=environment,
        )
    except subprocess.TimeoutExpired as expired:
        # A timed-out probe may already have emitted a secret prefix.  Keep it
        # only long enough for the boolean raw-marker check; never report it.
        partial = expired.stdout if isinstance(expired.stdout, bytes) else b""
        return "timeout", partial, None
    except OSError:
        return "launch_error", b"", None
    if completed.returncode != 0:
        return "io_error", completed.stdout, completed.returncode
    return "exited", completed.stdout, 0


def _observe_decision(binary: pathlib.Path, request_id: int, case: Case, timeout: float) -> ProbeOutcome:
    request = (f"{request_id} {case.yaml.encode('utf-8').hex()} {case.host.encode('utf-8').hex()} {case.port}\n").encode("ascii")
    status, stdout, returncode = _run_probe(binary, request, timeout)
    leak = _raw_marker_leaks(stdout, case.secret_markers)
    def finish(outcome: ProbeOutcome) -> ProbeOutcome:
        return dataclasses.replace(outcome, raw_marker_leaks=leak)
    if status != "exited":
        return finish(ProbeOutcome(status, {"returncode": returncode} if status == "io_error" else None))
    try:
        text = stdout.decode("utf-8")
        lines = text.splitlines()
        if len(lines) != 1 or text not in (lines[0] + "\n", lines[0]):
            return finish(ProbeOutcome("protocol_error"))
        value = json.loads(lines[0], parse_constant=lambda token: (_ for _ in ()).throw(ValueError(token)))
    except (UnicodeDecodeError, ValueError, json.JSONDecodeError):
        return finish(ProbeOutcome("protocol_error"))
    if type(value) is not dict or value.get("id") != request_id or type(value.get("id")) is not int:
        return finish(ProbeOutcome("protocol_error"))
    if value.get("panic") is True:
        return finish(ProbeOutcome("panic"))
    return finish(ProbeOutcome("value", value))


def _observe_config(binary: pathlib.Path, request_id: int, case: Case, timeout: float) -> ProbeOutcome:
    request = f"{request_id} {case.yaml.encode('utf-8').hex()}\n".encode("ascii")
    status, stdout, returncode = _run_probe(binary, request, timeout)
    leak = _raw_marker_leaks(stdout, case.secret_markers)
    def finish(outcome: ProbeOutcome) -> ProbeOutcome:
        return dataclasses.replace(outcome, raw_marker_leaks=leak)
    if status != "exited":
        return finish(ProbeOutcome(status, {"returncode": returncode} if status == "io_error" else None))
    try:
        text = stdout.decode("ascii")
    except UnicodeDecodeError:
        return finish(ProbeOutcome("protocol_error"))
    line = text[:-1] if text.endswith("\n") else text
    if "\n" in line or "\r" in line:
        return finish(ProbeOutcome("protocol_error"))
    if line == f"{request_id} ok":
        return finish(ProbeOutcome("value", {"id": request_id, "ok": True}))
    prefix = f"{request_id} err "
    if line.startswith(prefix):
        fields = line[len(prefix):].split(" ")
        if len(fields) == 2 and re.fullmatch(r"[A-Z][A-Z0-9_]{0,63}", fields[0]):
            code, index_text = fields
            if index_text == "-":
                return finish(ProbeOutcome("value", {"id": request_id, "error": code, "rule_index": None}))
            if re.fullmatch(r"[1-9][0-9]{0,5}", index_text):
                return finish(ProbeOutcome("value", {"id": request_id, "error": code, "rule_index": int(index_text)}))
    for suffix in (" invalid_utf8", " protocol_error malformed_request", " protocol_error invalid_hex", " protocol_error request_too_large"):
        if line == f"{request_id}{suffix}":
            return finish(ProbeOutcome("protocol_error", {"probe_failed": suffix.strip()}))
    return finish(ProbeOutcome("protocol_error"))


def _expected_decision(request_id: int, prediction: OracleResult) -> dict[str, Any]:
    if not prediction.parse_ok:
        return {"id": request_id, "parse_error": {"code": prediction.parse_code, "rule_index": prediction.parse_rule_index}}
    # prediction.decision is already the inner {"ok": ...} or {"error": ...} envelope.
    return {"id": request_id, "parsed": prediction.summary, "decision": prediction.decision}


def _expected_config(request_id: int, prediction: OracleResult) -> dict[str, Any]:
    if prediction.parse_ok:
        return {"id": request_id, "ok": True}
    return {"id": request_id, "error": prediction.parse_code, "rule_index": prediction.parse_rule_index}


def _actual_payload(outcome: ProbeOutcome) -> Any:
    if outcome.kind == "value":
        return outcome.value
    if outcome.kind == "panic":
        return {"probe_panic": True}
    if outcome.kind == "protocol_error":
        return {"probe_protocol_error": True}
    if outcome.kind in {"timeout", "launch_error"}:
        return {"probe_failure": outcome.kind}
    if outcome.kind == "io_error":
        return {"probe_failure": outcome.kind, "returncode": outcome.value.get("returncode") if isinstance(outcome.value, dict) else None}
    return {"probe_failure": outcome.kind}


def _contains_marker(value: Any, markers: tuple[str, ...]) -> bool:
    if isinstance(value, str):
        return any(marker in value for marker in markers)
    if isinstance(value, dict):
        return any(_contains_marker(key, markers) or _contains_marker(item, markers) for key, item in value.items())
    if isinstance(value, list):
        return any(_contains_marker(item, markers) for item in value)
    return False


def _redact_text(text: str, markers: tuple[str, ...]) -> str:
    for marker in markers:
        text = text.replace(marker, "<redacted>")
    return text


def _redact_for_report(value: Any, markers: tuple[str, ...]) -> Any:
    """Defence in depth: probes should never return credentials at all."""
    if isinstance(value, str):
        return _redact_text(value, markers)
    if isinstance(value, dict):
        clean: dict[Any, Any] = {}
        for key, item in value.items():
            safe_key = _redact_text(key, markers) if isinstance(key, str) else str(key)
            if isinstance(key, str) and key.lower() in {"password", "passwd", "pass", "username", "user", "credentials", "authorization", "proxy-authorization"}:
                clean[safe_key] = "<redacted>"
            else:
                clean[safe_key] = _redact_for_report(item, markers)
        return clean
    if isinstance(value, list):
        return [_redact_for_report(item, markers) for item in value]
    return value


def _raw_marker_leaks(stdout: bytes, markers: tuple[str, ...]) -> bool:
    # This catches literal raw UTF-8/control-byte echoes even when stdout is
    # malformed, truncated, times out, or exits nonzero.  Decoded JSON escapes
    # are handled independently by _contains_marker.
    return any(marker.encode("utf-8") in stdout for marker in markers)


def run_corpus(cases: list[Case], decision_probe: pathlib.Path, config_probe: pathlib.Path,
               timeout: float = DEFAULT_PROBE_TIMEOUT, seed: int = DEFAULT_SEED) -> dict[str, Any]:
    """Execute both probes per case and return a sanitized differential report."""
    if not (isinstance(timeout, (int, float)) and not isinstance(timeout, bool) and 0 < timeout <= 60):
        raise ValueError("timeout must be greater than zero and at most 60 seconds")
    if not cases:
        raise ValueError("corpus must not be empty")
    groups: dict[str, dict[str, int]] = {}
    failures: list[dict[str, Any]] = []
    variants: collections.Counter[str] = collections.Counter()
    config_passed = decision_passed = both_passed = leak_cases = 0
    plan_errors = 0
    for request_id, case in enumerate(cases, 1):
        group = groups.setdefault(case.group, {"cases": 0, "config_passed": 0, "decision_passed": 0, "both_passed": 0})
        group["cases"] += 1
        prediction = evaluate(case.doc, case.host, case.port)
        expected_config = _expected_config(request_id, prediction)
        expected_decision = _expected_decision(request_id, prediction)

        # Run from fresh processes with the encoded inputs; no Rust code informs expectations.
        config_outcome = _observe_config(config_probe, request_id, case, timeout)
        decision_outcome = _observe_decision(decision_probe, request_id, case, timeout)
        actual_config = _actual_payload(config_outcome)
        actual_decision = _actual_payload(decision_outcome)
        config_ok = config_outcome.kind == "value" and actual_config == expected_config
        decision_ok = decision_outcome.kind == "value" and actual_decision == expected_decision
        if config_ok:
            config_passed += 1
            group["config_passed"] += 1
        if decision_ok:
            decision_passed += 1
            group["decision_passed"] += 1
        if config_ok and decision_ok:
            both_passed += 1
            group["both_passed"] += 1

        markers = case.secret_markers
        config_structured_leak = _contains_marker(actual_config, markers)
        decision_structured_leak = _contains_marker(actual_decision, markers)
        config_leak = config_structured_leak or config_outcome.raw_marker_leaks
        decision_leak = decision_structured_leak or decision_outcome.raw_marker_leaks
        if not config_ok:
            failures.append({
                "case_id": case.case_id, "group": case.group, "surface": "config_probe",
                "classification": "value_mismatch" if config_outcome.kind == "value" else config_outcome.kind,
                "expected": _redact_for_report(expected_config, markers),
                "actual": _redact_for_report(actual_config, markers),
                "credential_marker_in_actual": config_structured_leak,
            })
        if config_outcome.raw_marker_leaks:
            failures.append({"case_id": case.case_id, "group": case.group, "surface": "config_probe",
                             "classification": "credential_marker_in_raw_stdout", "raw_marker_reflected": True})
        if not decision_ok:
            failures.append({
                "case_id": case.case_id, "group": case.group, "surface": "decision_probe",
                "classification": "value_mismatch" if decision_outcome.kind == "value" else decision_outcome.kind,
                "expected": _redact_for_report(expected_decision, markers),
                "actual": _redact_for_report(actual_decision, markers),
                "credential_marker_in_actual": decision_structured_leak,
                "route_plan_contract_only": _redact_for_report(redacted_plan(prediction.route_plan), markers),
            })
        if decision_outcome.raw_marker_leaks:
            failures.append({"case_id": case.case_id, "group": case.group, "surface": "decision_probe",
                             "classification": "credential_marker_in_raw_stdout", "raw_marker_reflected": True})
        if decision_leak or config_leak:
            leak_cases += 1
        # Route plans are deliberately never compared with a probe: the public
        # development boundary does not expose routing/cache/protocol state.
        if isinstance(prediction.route_plan, dict):
            if "variant" in prediction.route_plan:
                variants[str(prediction.route_plan["variant"])] += 1
            elif "error" in prediction.route_plan:
                plan_errors += 1
    total = len(cases)
    passed = config_passed == total and decision_passed == total and leak_cases == 0
    return {
        "schema": "yone.s5.config-oracle-differential.v1",
        "oracle": "scripts/s5_config_oracle_fuzz.py",
        "independence": "expectations from Python typed contract model; Rust probes supply observations only",
        "contract": "named-tcp-v1 explicit candidate; legacy absent/null declaration-only controls",
        "seed": seed, "seed_hex": hex(seed),
        "corpus_sha256": corpus_digest(cases), "case_count": total,
        "request_ids": {"first": 1, "last": total, "encoding": "canonical positive decimal"},
        "timeout_seconds": timeout,
        "probes": {
            "decision": {"path": str(decision_probe), "sha256": _file_sha256(decision_probe)},
            "config": {"path": str(config_probe), "sha256": _file_sha256(config_probe)},
        },
        "checks": {
            "config_surface": {"passed": config_passed, "failed": total - config_passed},
            "decision_surface": {"passed": decision_passed, "failed": total - decision_passed},
            "both_surfaces": {"passed": both_passed, "failed": total - both_passed},
            "credential_marker_reflections": {"cases_with_markers": sum(bool(case.secret_markers) for case in cases), "leaking_cases": leak_cases},
        },
        "route_plan_contract_only": {
            "observed": False, "compared_to_probe": False,
            "description": "predicted from ADR/compatibility contract; not an observation of runtime routing, cache, or protocol behavior",
            "predicted_variants": dict(sorted(variants.items())), "predicted_errors": plan_errors,
        },
        "groups": dict(sorted(groups.items())),
        "passed": passed,
        "failures": failures,
    }


def _file_sha256(path: pathlib.Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def _seed_argument(text: str) -> int:
    try:
        value = int(text, 0)
    except ValueError as error:
        raise argparse.ArgumentTypeError("seed must be a decimal or 0x-prefixed integer") from error
    if not 0 <= value <= 0xFFFFFFFFFFFFFFFF:
        raise argparse.ArgumentTypeError("seed must fit in an unsigned 64-bit integer")
    return value


def _positive_timeout(text: str) -> float:
    try:
        value = float(text)
    except ValueError as error:
        raise argparse.ArgumentTypeError("timeout must be a finite number") from error
    if not 0 < value <= 60:
        raise argparse.ArgumentTypeError("timeout must be greater than zero and at most 60 seconds")
    return value


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Offline independent named-tcp-v1 differential oracle; synthetic configs only.")
    parser.add_argument("--seed", type=_seed_argument, default=DEFAULT_SEED, help="unsigned corpus seed (default: fixed acceptance seed)")
    parser.add_argument("--decision-probe", type=pathlib.Path, default=DEFAULT_TARGET_DIR / "debug/examples/decision_probe")
    parser.add_argument("--config-probe", type=pathlib.Path, default=DEFAULT_TARGET_DIR / "debug/examples/config_probe")
    parser.add_argument("--timeout", type=_positive_timeout, default=DEFAULT_PROBE_TIMEOUT, help="per-process wall-clock limit in seconds")
    parser.add_argument("--report", type=pathlib.Path, help="optional sanitized JSON report path (outside the repository)")
    args = parser.parse_args(argv)
    for probe in (args.decision_probe, args.config_probe):
        if not probe.is_file() or not os.access(probe, os.X_OK):
            print(f"s5 oracle: probe missing or not executable: {probe}", file=sys.stderr)
            return 2
    try:
        cases = generate_cases(args.seed)
        # Fail before launching anything if an unchecked malformed case escapes
        # the typed model, rather than masking a model defect as a probe mismatch.
        for case in cases:
            evaluate(case.doc, case.host, case.port)
    except (OracleModelError, ValueError) as error:
        print(f"s5 oracle: corpus/model construction error: {error}", file=sys.stderr)
        return 2
    report = run_corpus(cases, args.decision_probe, args.config_probe, args.timeout, args.seed)
    # JSON report is the public artifact; never include synthetic credentials.
    text = json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    if args.report is not None:
        args.report.write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)
    checks = report["checks"]
    print(f"s5 oracle: {report['case_count']} cases; both surfaces {checks['both_surfaces']['passed']}/{report['case_count']}; "
          f"failures {len(report['failures'])}; leaks {checks['credential_marker_reflections']['leaking_cases']}; "
          f"route plans contract-only (not observed)", file=sys.stderr)
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())

