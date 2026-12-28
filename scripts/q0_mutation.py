#!/usr/bin/env python3
"""Run a bounded local mutation campaign across selected core, runtime and FFI branches.

The campaign copies the workspace into an owned temporary directory, rebuilds
each affected package after applying each reviewed semantic source mutation,
and runs that package's existing suite without retries. It measures only the
selected mutants; it is not a whole-program mutation score and does not replace
independent oracles, coverage thresholds, or clean-host CI.

Every crate group is measured on a pristine copy of the inputs and every
mutation is built from the pristine text, so no baseline and no mutant can
inherit another mutant's edit. The campaign never inherits the caller's Cargo
target directory, so a cargo clean can never delete the caller's artifacts.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
SCHEMA = "yone.q0.mutation-campaign.v2"
GENERATED_BY = "scripts/q0_mutation.py"
TRACE_SCHEMA = "yone.q0.mutation-trace.v1"
SOURCE_PATH = Path("crates/yone-core/src/lib.rs")
TEST_TIMEOUT_SECONDS = 120
BASELINE_REPORT_PATH = (
    os.environ.get("YONE_MUTATION_BASELINE_PATH", "reports/mutation-baseline.json")
    if os.environ.get("YONE_ALLOW_BASELINE_OVERRIDE") == "1"
    else "reports/mutation-baseline.json"
)
MUTATED_CRATES = ("yone-core", "yone-runtime", "yone-ffi")
BUILD_TIMEOUT_SECONDS = 1800
TEST_TIMEOUT_SECONDS = 600
ALLOWED_OUTCOMES = ("killed", "survived", "invalid_compile", "error")
BASELINE_SCHEMA = "yone.q0.mutation-baseline.v1"
BASELINE_GENERATED_BY = "scripts/q0_mutation_baseline.py"
BASELINE_STATUS = "measured_unmutated_baseline"
SOURCE_ALGORITHM = "yone.mutation-source.v1"
CAMPAIGN_COMMAND = "cargo test --offline --locked -p {crate} --lib --tests --no-fail-fast"
RUSTC_VERSION_RE = re.compile(r"^rustc\s+(\d+)\.(\d+)\.(\d+)(?:\s|$)")
CARGO_VERSION_RE = re.compile(r"^cargo\s+(\d+)\.(\d+)\.(\d+)(?:\s|$)")
WORKSPACE_RUST_VERSION_RE = re.compile(r'^\s*rust-version\s*=\s*"([^"]+)"', re.M)
FAILED_TEST_RE = re.compile(r"^\s{4}(?P<name>[A-Za-z0-9_:]+)\s*$")


class MutationError(RuntimeError):
    """The campaign could not produce trustworthy evidence."""


@dataclass(frozen=True)
class Mutant:
    id: str
    description: str
    original: str
    replacement: str
    crate: str = "yone-core"
    path: Path = SOURCE_PATH


MUTANTS: tuple[Mutant, ...] = (
    Mutant(
        "port-zero-validation",
        "Accept destination port zero instead of refusing it.",
        "        if port == 0 {",
        "        if false {",
    ),
    Mutant(
        "direct-mode-bypass",
        "Stop taking the explicit direct-mode decision path.",
        "        if self.mode == Mode::Direct {",
        "        if false {",
    ),
    Mutant(
        "domain-exact-boundary",
        "Turn exact DOMAIN matching into a suffix match.",
        "RuleMatcher::Domain(d) => host == *d,",
        "RuleMatcher::Domain(d) => host.ends_with(d.as_str()),",
    ),
    Mutant(
        "suffix-label-boundary",
        "Drop the label-boundary dot from DOMAIN-SUFFIX matching.",
        'RuleMatcher::DomainSuffix(s) => host == *s || host.ends_with(&format!(".{s}")),',
        "RuleMatcher::DomainSuffix(s) => host.ends_with(s.as_str()),",
    ),
    Mutant(
        "keyword-contains",
        "Replace DOMAIN-KEYWORD substring matching with a prefix test.",
        "RuleMatcher::DomainKeyword(k) => host.contains(k.as_str()),",
        "RuleMatcher::DomainKeyword(k) => host.starts_with(k.as_str()),",
    ),
    Mutant(
        "ipv4-cidr-mask",
        "Ignore the IPv4 network mask during membership comparison.",
        "(u32::from(a) & mask) == (u32::from(b) & mask)",
        "u32::from(a) == u32::from(b)",
    ),
    Mutant(
        "cidr-literal-only",
        "Let non-literal hostnames match IP-CIDR rules without resolution.",
        "literal.map(|ip| network.contains(ip)).unwrap_or(false)",
        "literal.map(|ip| network.contains(ip)).unwrap_or(true)",
    ),
    Mutant(
        "terminal-match-safe",
        "Make the terminal catch-all matcher never match.",
        "RuleMatcher::Match => true,",
        "RuleMatcher::Match => false,",
    ),
    Mutant(
        "non-loopback-bind",
        "Stop refusing non-loopback bind addresses.",
        "            if !ip.is_loopback() {",
        "            if false {",
    ),
    Mutant(
        "terminal-match-required",
        "Accept rule-mode configurations without a final MATCH rule.",
        """        match rules.last().map(|r| &r.matcher) {
            Some(RuleMatcher::Match) => {}
            _ => return Err(ConfigError::new(
                "MISSING_MATCH",
                "rule mode requires a terminal MATCH rule; implicit direct fallback is forbidden",
            )),
        }""",
        "        let _ = rules.last();",
    ),
    Mutant(
        "early-match-unreachable",
        "Stop diagnosing rules placed after an early MATCH.",
        ".position(|r| matches!(r.matcher, RuleMatcher::Match))",
        ".position(|_| false)",
    ),
    Mutant(
        "duplicate-outbound",
        "Stop rejecting duplicate proxy/group names.",
        "        if out.iter().any(|d| d.name == name) {",
        "        if false {",
    ),
    Mutant(
        "named-target-explicit",
        "Turn a named outbound target into direct execution.",
        "(target_raw.to_owned(), Action::UnsupportedTarget)",
        '("DIRECT".to_owned(), Action::Direct)',
    ),
    Mutant(
        "ip-no-resolve-required",
        "Accept IP rules without their explicit no-resolve option.",
        """            if parts.len() == 3 {
                return Err(ConfigError::rule(n, "UNSUPPORTED_RULE_OPTION", format!("{kind} requires no-resolve in Yone v0.1 because DNS resolution is not implemented")));
            }""",
        "            let _ = parts.len();",
    ),
    Mutant(
        "invalid-host-characters",
        "Accept invalid host characters and empty labels.",
        '''    if !valid || lowered.ends_with("..") || domain.contains("..") || domain.starts_with('.') {''',
        "    if false {",
    ),
    Mutant(
        "host-root-dot",
        "Stop stripping one trailing root dot from domain hosts.",
        "    let domain = lowered.strip_suffix('.').unwrap_or(&lowered);",
        "    let domain = &lowered;",
    ),
    Mutant(
        "cidr-leading-zero-prefix",
        "Accept non-canonical CIDR prefixes with leading zeros.",
        "            || (prefix.len() > 1 && prefix.starts_with('0'))",
        "            || false",
    ),
    Mutant(
        "named-duplicate-outbound",
        "Accept duplicate names in the enabled named outbound array.",
        "        if out.iter().any(|earlier| earlier.name == node.name) {",
        "        if false {",
    ),
    Mutant(
        "named-reserved-outbound-name",
        "Accept built-in-reserved names for enabled named outbounds.",
        "    if RESERVED_OUTBOUND_NAMES.contains(&name.to_ascii_uppercase().as_str()) {\n        return Err(ConfigError::new(\n            \"RESERVED_OUTBOUND_NAME\",",
        "    if false {\n        return Err(ConfigError::new(\n            \"RESERVED_OUTBOUND_NAME\",",
    ),
    Mutant(
        "named-profile-prefix-accepted",
        "Accept a profile spelling that merely starts with named-tcp-v1.",
        "        Some(Value::String(value)) if value == NAMED_TCP_V1_PROFILE => Ok(true),",
        "        Some(Value::String(value)) if value.starts_with(NAMED_TCP_V1_PROFILE) => Ok(true),",
    ),
    Mutant(
        "named-unknown-top-level-accepted",
        "Stop rejecting unknown top-level sections in the enabled profile.",
        '        if !KNOWN_TOP_LEVEL_KEYS.contains(&name) && name != S5_SELECT_KEY {\n            return Err(ConfigError::new(\n                "UNKNOWN_TOP_LEVEL_SECTION",',
        '        if false {\n            return Err(ConfigError::new(\n                "UNKNOWN_TOP_LEVEL_SECTION",',
    ),
    Mutant(
        "named-nonempty-proxy-groups-accepted",
        "Accept non-empty proxy-groups in the enabled named profile.",
        '    if !items.is_empty() {\n        return Err(ConfigError::new(\n            "UNSUPPORTED_PROXY_GROUPS",',
        '    if false {\n        return Err(ConfigError::new(\n            "UNSUPPORTED_PROXY_GROUPS",',
    ),
    Mutant(
        "named-unknown-field-accepted",
        "Stop rejecting unknown fields in enabled named outbound maps.",
        '        if !key\n            .as_str()\n            .is_some_and(|field| NAMED_OUTBOUND_FIELDS.contains(&field))',
        '        if false && !key\n            .as_str()\n            .is_some_and(|field| NAMED_OUTBOUND_FIELDS.contains(&field))',
    ),
    Mutant(
        "named-outbound-cap-off-by-one",
        "Raise the enabled named outbound count cap by one entry.",
        "    if items.len() > MAX_NAMED_OUTBOUNDS {",
        "    if items.len() > MAX_NAMED_OUTBOUNDS + 1 {",
    ),
    Mutant(
        "named-type-case-insensitive",
        "Accept case-insensitive HTTP spellings for the enabled outbound type.",
        '        Some("http") => OutboundProtocol::HttpConnect,',
        '        Some(value) if value.eq_ignore_ascii_case("http") => OutboundProtocol::HttpConnect,',
    ),
    Mutant(
        "named-protocol-crosswire",
        "Map the enabled socks5 type to the HTTP CONNECT protocol.",
        '        Some("socks5") => OutboundProtocol::Socks5,',
        '        Some("socks5") => OutboundProtocol::HttpConnect,',
    ),
    Mutant(
        "named-credential-pair-optional",
        "Accept a lone or malformed credential field as unauthenticated.",
        "        _ => return Err(credential_error()),",
        "        _ => None,",
    ),
    Mutant(
        "named-credential-oversize-accepted",
        "Drop the 255-byte limit on enabled named credentials.",
        "    !raw.is_empty() && raw.len() <= 255 && !raw.bytes().any(|byte| byte.is_ascii_control())",
        "    !raw.is_empty() && !raw.bytes().any(|byte| byte.is_ascii_control())",
    ),
    Mutant(
        "named-credential-controls-accepted",
        "Accept ASCII control characters in enabled named credentials.",
        "    !raw.is_empty() && raw.len() <= 255 && !raw.bytes().any(|byte| byte.is_ascii_control())",
        "    !raw.is_empty() && raw.len() <= 255",
    ),
    Mutant(
        "named-credential-debug-leak",
        "Expose configured credential bytes in OutboundCredentials Debug output.",
        '        f.write_str("OutboundCredentials(<redacted>)")',
        '        write!(f, "OutboundCredentials(username={:?}, password={:?})", self.username, self.password)',
    ),
    Mutant(
        "named-port-zero-accepted",
        "Accept YAML port zero for an enabled named outbound.",
        "        .filter(|port| (1..=65535).contains(port))",
        "        .filter(|port| (0..=65535).contains(port))",
    ),
    Mutant(
        "named-reference-case-insensitive",
        "Resolve enabled named rule targets case-insensitively.",
        "            } else if let Some(node) = nodes.iter().find(|node| node.name == target_raw) {",
        "            } else if let Some(node) = nodes.iter().find(|node| node.name.eq_ignore_ascii_case(target_raw)) {",
    ),
    Mutant(
        "named-reference-any-node",
        "Resolve any unknown enabled target to the first configured node.",
        "            } else if let Some(node) = nodes.iter().find(|node| node.name == target_raw) {",
        "            } else if let Some(node) = nodes.iter().find(|_| true) {",
    ),
    Mutant(
        "named-server-empty-label-accepted",
        "Accept empty labels such as a trailing dot in enabled named server names.",
        "        if bytes.is_empty() || bytes.len() > 63 {",
        "        if bytes.len() > 63 {",
    ),
    # Selected runtime outbound handshake mutants, in the production half only.
    Mutant(
        "runtime-http-interim-accepted",
        "Accept a 1xx interim HTTP CONNECT response as an established tunnel.",
        "        100..=199 => Err(OutboundErrorKind::HttpInterimResponse),",
        "        100..=199 => Ok(()),",
        crate="yone-runtime",
        path=Path("crates/yone-runtime/src/outbound.rs"),
    ),
    Mutant(
        "runtime-http-redirect-accepted",
        "Accept a 3xx HTTP CONNECT redirect as an established tunnel.",
        "        300..=399 => Err(OutboundErrorKind::HttpRedirectStatus),",
        "        300..=399 => Ok(()),",
        crate="yone-runtime",
        path=Path("crates/yone-runtime/src/outbound.rs"),
    ),
    Mutant(
        "runtime-http-prefetch-dropped",
        "Drop business bytes coalesced with a validated HTTP CONNECT reply.",
        "            let prefetched = buffer[head_length..].to_vec();",
        "            let prefetched = Vec::new();",
        crate="yone-runtime",
        path=Path("crates/yone-runtime/src/outbound.rs"),
    ),
    Mutant(
        "runtime-http-response-head-not-counted",
        "Lose account of HTTP response head bytes during handshake download metering.",
        "                // Count every received handshake byte immediately, so a later\n                // timeout/cancellation dropping this future loses nothing.\n                meter.add_down(read as u64);",
        "                // Count every received handshake byte immediately, so a later\n                // timeout/cancellation dropping this future loses nothing.\n                meter.add_down(0);",
        crate="yone-runtime",
        path=Path("crates/yone-runtime/src/outbound.rs"),
    ),
    Mutant(
        "runtime-http-upload-bytes-not-counted",
        "Lose account of HTTP CONNECT upload bytes during partial write metering.",
        "                meter.add_up(written as u64);",
        "                meter.add_up(0);",
        crate="yone-runtime",
        path=Path("crates/yone-runtime/src/outbound.rs"),
    ),
    Mutant(
        "runtime-http-head-cap-boundary-shifted",
        "Shift the HTTP response head cap check past the exact maximum buffer size.",
        "        if buffer.len() >= MAX_HTTP_RESPONSE_HEAD {",
        "        if buffer.len() > MAX_HTTP_RESPONSE_HEAD {",
        crate="yone-runtime",
        path=Path("crates/yone-runtime/src/outbound.rs"),
    ),
    Mutant(
        "runtime-socks-auth-downgrade-accepted",
        "Allow a SOCKS upstream to select unauthenticated no-auth when credentials were configured.",
        "        0x00 if auth_request.is_none() => {}",
        "        0x00 => {},",
        crate="yone-runtime",
        path=Path("crates/yone-runtime/src/outbound.rs"),
    ),
    Mutant(
        "runtime-socks-reserved-byte-ignored",
        "Ignore a nonzero reserved byte in a SOCKS5 CONNECT reply.",
        "    if reply_head[2] != 0x00 {",
        "    if reply_head[2] == 0xff {",
        crate="yone-runtime",
        path=Path("crates/yone-runtime/src/outbound.rs"),
    ),
    Mutant(
        "runtime-socks-unknown-reply-generalized",
        "Report an unassigned SOCKS5 reply code as a known general failure.",
        "        _ => OutboundErrorKind::Socks5UnknownReply,",
        "        _ => OutboundErrorKind::Socks5ReplyGeneralFailure,",
        crate="yone-runtime",
        path=Path("crates/yone-runtime/src/outbound.rs"),
    ),
    # Selected FFI request-shape, redaction and C boundary mutants.
    Mutant(
        "ffi-duplicate-method-last-wins",
        "Accept a duplicate JSON envelope method instead of rejecting ambiguous requests.",
        "                            if method.is_some() {\n                                return Err(de::Error::duplicate_field(\"method\"));\n                            }",
        "                            if false {\n                                return Err(de::Error::duplicate_field(\"method\"));\n                            }",
        crate="yone-ffi",
        path=Path("crates/yone-ffi/src/lib.rs"),
    ),
    Mutant(
        "ffi-duplicate-params-last-wins",
        "Accept a duplicate JSON envelope params field instead of rejecting ambiguity.",
        "                            if params.is_some() {\n                                return Err(de::Error::duplicate_field(\"params\"));\n                            }",
        "                            if false {\n                                return Err(de::Error::duplicate_field(\"params\"));\n                            }",
        crate="yone-ffi",
        path=Path("crates/yone-ffi/src/lib.rs"),
    ),
    Mutant(
        "ffi-unknown-request-field-ignored",
        "Consume and ignore unknown top-level JSON envelope fields.",
        "                        _ => return Err(de::Error::custom(\"unknown request field\")),",
        "                        _ => {\n                            let _: Value = map.next_value()?;\n                        }",
        crate="yone-ffi",
        path=Path("crates/yone-ffi/src/lib.rs"),
    ),
    Mutant(
        "ffi-duplicate-param-key-last-wins",
        "Accept duplicate keys inside params by overwriting instead of marking the object ambiguous.",
        "                    if fields.contains_key(&key) {\n                        duplicate = true;\n                    }",
        "                    if false {\n                        duplicate = true;\n                    }",
        crate="yone-ffi",
        path=Path("crates/yone-ffi/src/lib.rs"),
    ),
    Mutant(
        "ffi-create-unknown-fields-ignored",
        "Drop strict extra-field rejection from runtime.create params.",
        "#[serde(deny_unknown_fields)]\nstruct CreateParams {",
        "struct CreateParams {",
        crate="yone-ffi",
        path=Path("crates/yone-ffi/src/lib.rs"),
    ),
    Mutant(
        "ffi-request-size-cap-disabled",
        "Stop enforcing the 2 MiB JSON request size limit at dispatch.",
        "    if input.len() > MAX_REQUEST_BYTES {",
        "    if false {",
        crate="yone-ffi",
        path=Path("crates/yone-ffi/src/lib.rs"),
    ),
    Mutant(
        "ffi-plain-error-invents-rule-index",
        "Attach a fabricated zero rule_index to plain API errors.",
        "        if let (Some(index), Some(object)) = (self.rule_index, error.as_object_mut()) {",
        "        if let (Some(index), Some(object)) = (self.rule_index.or(Some(0)), error.as_object_mut()) {",
        crate="yone-ffi",
        path=Path("crates/yone-ffi/src/lib.rs"),
    ),
    Mutant(
        "ffi-invalid-param-message-leaks-serde-detail",
        "Expose raw Serde diagnostics in the public INVALID_PARAMS message.",
        "    serde_json::from_value(Value::Object(fields))\n        .map_err(|_| ApiError::new(\"INVALID_PARAMS\", \"params do not match the method schema\"))",
        "    serde_json::from_value(Value::Object(fields))\n        .map_err(|error| ApiError::new(\"INVALID_PARAMS\", error.to_string()))",
        crate="yone-ffi",
        path=Path("crates/yone-ffi/src/lib.rs"),
    ),
)


def apply_mutation(source: str, mutant: Mutant) -> str:
    """Apply exactly one unique replacement; refuse ambiguous manifests."""
    occurrences = source.count(mutant.original)
    if occurrences != 1:
        raise ValueError(f"mutant {mutant.id!r} expected exactly one source occurrence, found {occurrences}")
    if mutant.original == mutant.replacement:
        raise ValueError(f"mutant {mutant.id!r} is a no-op")
    return source.replace(mutant.original, mutant.replacement, 1)


def mutant_groups(mutants: tuple[Mutant, ...] = MUTANTS) -> list[tuple[str, Path, list[Mutant]]]:
    """Group an ordered manifest by crate source file.

    The expected test count is not part of the manifest: it comes from the
    measured unmutated baseline artifact, so the manifest can never drift into
    accepting a mutant that ran fewer tests.
    """
    if not mutants:
        raise ValueError("mutation manifest must be nonempty with unique ids")
    ids = [mutant.id for mutant in mutants]
    if len(ids) != len(set(ids)) or any(not isinstance(mutant.id, str) or not mutant.id for mutant in mutants):
        raise ValueError("mutation manifest must be nonempty with unique ids")
    groups: dict[tuple[str, Path, int], list[Mutant]] = {}
    crates: set[str] = set()
    for mutant in mutants:
        path = Path(mutant.path)
        if (
            not mutant.crate
            or not mutant.description
            or path.is_absolute()
            or ".." in path.parts
            or path.parts[:2] != ("crates", mutant.crate)
            or len(path.parts) < 4
            or path.parts[-2] != "src"
            or path.suffix != ".rs"
        ):
            raise ValueError(f"mutation {mutant.id!r} has invalid identity, description or crate source path")
        if mutant.crate in crates and (mutant.crate, path) not in groups:
            raise ValueError(f"mutation {mutant.id!r} conflicts with an earlier target for {mutant.crate}")
        crates.add(mutant.crate)
        groups.setdefault((mutant.crate, path), []).append(mutant)
    return [(crate, path, items) for (crate, path), items in groups.items()]


def validate_mutants(source: str, mutants: tuple[Mutant, ...] = MUTANTS) -> None:
    """Validate a core-only view of the manifest against supplied source."""
    ids = [mutant.id for mutant in mutants]
    if not mutants or len(ids) != len(set(ids)):
        raise ValueError("mutation manifest must be nonempty with unique ids")
    for mutant in mutants:
        if not mutant.id or not mutant.description:
            raise ValueError("mutation manifest entries need id and description")
        if mutant.path != SOURCE_PATH or mutant.crate != "yone-core":
            raise ValueError(f"mutation {mutant.id!r} belongs to another target; validate the workspace manifest")
        apply_mutation(source, mutant)


def validate_manifest(root: Path = ROOT, mutants: tuple[Mutant, ...] = MUTANTS) -> list[tuple[str, Path, list[Mutant]]]:
    """Require every manifest edit to match its checked-in source once."""
    groups = mutant_groups(mutants)
    for _, path, items in groups:
        original = (root / path).read_text(encoding="utf-8")
        for mutant in items:
            apply_mutation(original, mutant)
    return groups


def baseline_path(root: Path = ROOT) -> Path:
    return root / BASELINE_REPORT_PATH


def workspace_rust_floor(root: Path) -> tuple[int, int, int]:
    """The minimum rust version the workspace under test declares."""
    try:
        text = (root / "Cargo.toml").read_text(encoding="utf-8")
    except OSError:
        return (0, 0, 0)
    match = WORKSPACE_RUST_VERSION_RE.search(text)
    if match is None:
        return (0, 0, 0)
    parts = match.group(1).split(".")
    try:
        return (int(parts[0]), int(parts[1]), int(parts[2]) if len(parts) > 2 else 0)
    except ValueError:
        return (0, 0, 0)


def toolchain_versions(cargo: str = "cargo") -> dict[str, str]:
    """The rustc and cargo versions this host actually runs."""
    versions: dict[str, str] = {}
    for tool, command in (("rustc", "rustc"), ("cargo", cargo)):
        try:
            proc = subprocess.run(
                [command, "--version"], cwd=str(ROOT), stdout=subprocess.PIPE,
                stderr=subprocess.PIPE, text=True, check=False,
            )
        except OSError:
            versions[tool] = "unknown"
            continue
        output = proc.stdout.strip()
        versions[tool] = output.splitlines()[0] if output else "unknown"
    return versions


def crate_harness_names(root: Path, crate: str) -> list[str]:
    """The cargo test targets a crate really has: its lib unittests and every integration test file."""
    base = root / "crates" / crate
    if not (base / "src" / "lib.rs").is_file():
        raise MutationError(f"crate {crate} has no library target to measure")
    manifest = base / "Cargo.toml"
    if manifest.is_file():
        text = manifest.read_text(encoding="utf-8")
        if "[[test]]" in text:
            raise MutationError(
                f"crate {crate} declares explicit test targets; the recorded harness identity rule "
                "must cover them before the baseline can be accepted"
            )
    names = ["unittests"]
    tests = base / "tests"
    if tests.is_dir():
        names.extend(f"tests/{path.name}" for path in sorted(tests.glob("*.rs")))
    return names


def source_manifest_digest(files: list[dict]) -> str:
    """Digest of a recorded per-file source manifest."""
    digest = hashlib.sha256()
    for entry in files:
        digest.update((entry["path"] + "\0" + entry["sha256"] + "\n").encode("utf-8"))
    return digest.hexdigest()


def validate_baseline_toolchain(record: dict, root: Path = ROOT) -> dict[str, str]:
    """Require exactly one well formed rustc and cargo pair the workspace floor allows."""
    environment = record.get("environment")
    if not isinstance(environment, dict) or set(environment) != {"rustc", "cargo"}:
        raise MutationError(
            "measured mutation baseline does not bind exactly one rustc and cargo toolchain"
        )
    versions: dict[str, str] = {}
    for tool, pattern in (("rustc", RUSTC_VERSION_RE), ("cargo", CARGO_VERSION_RE)):
        value = environment[tool]
        if not isinstance(value, str) or pattern.match(value) is None:
            raise MutationError(
                f"measured mutation baseline does not record a usable {tool} version: {value!r}"
            )
        versions[tool] = value
    rustc_release = tuple(int(part) for part in RUSTC_VERSION_RE.match(versions["rustc"]).groups())
    cargo_release = tuple(int(part) for part in CARGO_VERSION_RE.match(versions["cargo"]).groups())
    if rustc_release != cargo_release:
        raise MutationError(
            "measured mutation baseline binds mismatched rustc and cargo versions: "
            f"{versions['rustc']!r} and {versions['cargo']!r}"
        )
    floor = workspace_rust_floor(root)
    if floor != (0, 0, 0) and rustc_release < floor:
        raise MutationError(
            "measured mutation baseline was measured below the workspace rust-version floor "
            f"{'.'.join(str(part) for part in floor)}: {versions['rustc']!r}"
        )
    return versions


def load_baseline(root: Path = ROOT) -> dict:
    """Load the measured unmutated baseline and refuse an untrustworthy one.

    The baseline artifact carries the toolchain, the command, the harness
    inventory and the per-file content binding of the crate sources it
    measured. If any of those parts is missing, doctored or no longer matches
    the sources, the recorded counts describe an older source and the campaign
    must not continue with them.
    """
    path = baseline_path(root)
    if not path.is_file():
        raise MutationError(
            f"missing measured mutation baseline {BASELINE_REPORT_PATH}; "
            "generate it with scripts/q0_mutation_baseline.py"
        )
    try:
        record = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise MutationError(f"invalid measured mutation baseline: {exc}") from exc
    if not isinstance(record, dict) or record.get("schema") != BASELINE_SCHEMA:
        raise MutationError("measured mutation baseline has an unexpected schema")
    if record.get("generated_by") != BASELINE_GENERATED_BY:
        raise MutationError("measured mutation baseline was not produced by the baseline generator")
    if record.get("status") != BASELINE_STATUS:
        raise MutationError("measured mutation baseline does not carry the measured unmutated status")
    validate_baseline_toolchain(record, root)
    crates = record.get("crates")
    if not isinstance(crates, dict) or not crates:
        raise MutationError("measured mutation baseline carries no crate baselines")
    for crate in MUTATED_CRATES:
        entry = crates.get(crate)
        if not isinstance(entry, dict):
            raise MutationError(f"measured mutation baseline lacks crate {crate}")
        passed = entry.get("tests_passed")
        if type(passed) is not int or passed <= 0 or entry.get("tests_failed") != 0:
            raise MutationError(f"measured mutation baseline for {crate} is not a clean nonzero pass")
        command = entry.get("command")
        if command != CAMPAIGN_COMMAND.format(crate=crate):
            raise MutationError(
                f"measured mutation baseline for {crate} does not record the campaign command "
                f"{CAMPAIGN_COMMAND.format(crate=crate)!r}"
            )
        harnesses = entry.get("harnesses")
        if not isinstance(harnesses, list) or not harnesses:
            raise MutationError(f"measured mutation baseline for {crate} carries no harness inventory")
        recorded_names: list[str] = []
        total_passed = 0
        for harness in harnesses:
            if not isinstance(harness, dict) or set(harness) != {"harness", "tests_passed", "tests_failed"}:
                raise MutationError(f"measured mutation baseline for {crate} has a malformed harness entry")
            name = harness["harness"]
            if not isinstance(name, str) or not name:
                raise MutationError(f"measured mutation baseline for {crate} has an unnamed harness")
            count = harness["tests_passed"]
            if type(count) is not int or count < 0 or harness["tests_failed"] != 0:
                raise MutationError(
                    f"measured mutation baseline for {crate} has a harness that is not a clean pass"
                )
            recorded_names.append(name)
            total_passed += count
        if len(set(recorded_names)) != len(recorded_names):
            raise MutationError(f"measured mutation baseline for {crate} repeats a harness")
        expected_names = crate_harness_names(root, crate)
        if set(recorded_names) != set(expected_names):
            raise MutationError(
                f"measured mutation baseline for {crate} does not match the crate's test targets: "
                f"recorded {sorted(recorded_names)}, expected {sorted(expected_names)}"
            )
        if total_passed != passed:
            raise MutationError(
                f"measured mutation baseline for {crate} totals do not match its harness inventory: "
                f"{total_passed} != {passed}"
            )
        binding = entry.get("source_binding")
        if not isinstance(binding, dict) or not isinstance(binding.get("files"), list):
            raise MutationError(f"measured mutation baseline for {crate} lacks a source binding")
        if binding.get("algorithm") != SOURCE_ALGORITHM:
            raise MutationError(f"measured mutation baseline for {crate} uses an unknown source binding algorithm")
        files = binding["files"]
        if not files:
            raise MutationError(f"measured mutation baseline for {crate} binds no source files")
        for item in files:
            if not isinstance(item, dict) or set(item) != {"path", "sha256", "bytes"}:
                raise MutationError(f"measured mutation baseline for {crate} has a malformed source file entry")
            path_value = item["path"]
            if not isinstance(path_value, str) or not path_value.startswith(f"crates/{crate}/"):
                raise MutationError(
                    f"measured mutation baseline for {crate} binds a file outside the crate: {path_value!r}"
                )
            if not isinstance(item["sha256"], str) or re.fullmatch(r"[0-9a-f]{64}", item["sha256"]) is None:
                raise MutationError(
                    f"measured mutation baseline for {crate} has a malformed source digest for {path_value!r}"
                )
            if type(item["bytes"]) is not int or item["bytes"] < 0:
                raise MutationError(
                    f"measured mutation baseline for {crate} has a malformed source size for {path_value!r}"
                )
        if source_manifest_digest(files) != binding.get("sha256"):
            raise MutationError(
                f"measured mutation baseline for {crate} does not match its own source manifest; "
                "the recorded file details were rewritten"
            )
        current = crate_source_digest(root, crate)
        if binding.get("sha256") != current:
            raise MutationError(
                f"measured mutation baseline for {crate} is stale: the crate sources changed since the "
                "baseline was measured; regenerate it with scripts/q0_mutation_baseline.py"
            )
    extra = set(crates) - set(MUTATED_CRATES)
    if extra:
        raise MutationError(f"measured mutation baseline carries unexpected crate baselines: {sorted(extra)}")
    return record


def crate_source_digest(root: Path, crate: str) -> str:
    """Digest of the crate sources the baseline must have measured."""
    base = root / "crates" / crate
    digest = hashlib.sha256()
    for path in sorted(base.rglob("*.rs")):
        if not path.is_file():
            continue
        relative = path.relative_to(root).as_posix()
        content = hashlib.sha256(path.read_bytes()).hexdigest()
        digest.update((relative + "\0" + content + "\n").encode("utf-8"))
    return digest.hexdigest()


def baseline_counts(record: dict) -> dict[str, int]:
    return {crate: int(record["crates"][crate]["tests_passed"]) for crate in MUTATED_CRATES}

def classify_outcome(
    returncode: int,
    output: str,
    timed_out: bool = False,
    expected_tests: int = 0,
) -> str:
    """Classify one fresh run using its exit code and complete harness totals.

    Only a test phase can report a detection. A compile failure, a timeout, an
    environment failure, a run that executed fewer tests than the measured
    baseline and a run with ignored tests are never counted as a kill.
    """
    if not isinstance(expected_tests, int) or isinstance(expected_tests, bool) or expected_tests <= 0:
        raise ValueError("expected test count must be a positive integer")
    if timed_out:
        return "error"
    if returncode == 0:
        try:
            passed, failed, ignored = parse_test_totals(output)
        except MutationError:
            return "error"
        if ignored != 0 or failed != 0 or passed + failed != expected_tests:
            return "error"
        return "survived"
    if re.search(r"could not compile `yone-(?:core|runtime|ffi)`", output) or re.search(r"error\[E\d+\]", output):
        return "invalid_compile"
    try:
        passed, failed, ignored = parse_test_totals(output)
    except MutationError:
        return "error"
    if ignored == 0 and passed + failed == expected_tests and failed > 0:
        return "killed"
    return "error"


def summarize_outcomes(outcomes: list[str]) -> dict[str, Any]:
    counts = {name: outcomes.count(name) for name in ALLOWED_OUTCOMES}
    total = len(outcomes)
    if sum(counts.values()) != total or total == 0:
        raise ValueError("mutation outcomes must be nonempty and recognized")
    all_killed = counts["killed"] == total
    return {
        "selected": total,
        **counts,
        "detection_percent": round(100.0 * counts["killed"] / total, 2),
        "all_selected_killed": all_killed,
    }


def parse_test_results(output: str) -> tuple[int, int]:
    """Read cargo test summary lines; require at least one result line."""
    matches = re.findall(r"test result: (ok|FAILED)\. (\d+) passed; (\d+) failed;", output)
    if not matches:
        raise MutationError("cargo test output contains no recognizable test result summary")
    passed = sum(int(item[1]) for item in matches)
    failed = sum(int(item[2]) for item in matches)
    return passed, failed


def parse_test_totals(output: str) -> tuple[int, int, int]:
    """Read the complete passed, failed and ignored totals of every harness summary."""
    matches = re.findall(r"test result: (ok|FAILED)\. (\d+) passed; (\d+) failed; (\d+) ignored;?", output)
    if not matches:
        raise MutationError("cargo test output contains no complete test result summary")
    passed = sum(int(item[1]) for item in matches)
    failed = sum(int(item[2]) for item in matches)
    ignored = sum(int(item[3]) for item in matches)
    return passed, failed, ignored


def parse_failed_tests(output: str) -> list[str]:
    """The names of the tests cargo listed as failed, kept for attribution."""
    names: list[str] = []
    collecting = False
    for line in output.splitlines():
        if line.strip() == "failures:":
            collecting = True
            continue
        if not collecting:
            continue
        if not line.strip():
            collecting = False
            continue
        match = FAILED_TEST_RE.match(line)
        if match is not None:
            names.append(match.group("name"))
    return names


def command_env(workspace: Path, target_dir: Path | None = None) -> dict[str, str]:
    """The environment every cargo child process of this campaign runs with.

    The Cargo target directory is always this run's own directory: a caller's
    CARGO_TARGET_DIR is never inherited, so a cargo clean can never delete the
    caller's artifacts. The dependency cache (CARGO_HOME) may be shared.
    """
    env = os.environ.copy()
    cache = ROOT.parent / ".cargo-home"
    if not env.get("CARGO_HOME") and cache.is_dir():
        env["CARGO_HOME"] = str(cache)
    env["CARGO_TARGET_DIR"] = str(target_dir if target_dir is not None else workspace / "target")
    env["CARGO_INCREMENTAL"] = "0"
    env["CARGO_TERM_COLOR"] = "never"
    env.pop("CARGO_ENCODED_RUSTFLAGS", None)
    return env


def run_process(argv: list[str], cwd: Path, env: dict[str, str], timeout: int) -> tuple[int, str, bool]:
    try:
        result = subprocess.run(
            argv, cwd=cwd, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            text=True, encoding="utf-8", errors="replace", timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        return -1, "", True
    return result.returncode, result.stdout, False


def run_build(cargo: str, workspace: Path, env: dict[str, str], crate: str = "yone-core") -> tuple[int, str, bool]:
    """Compile the crate's test binaries without running them.

    The build phase has its own deadline so a slow compile is never reported
    as a hanging test, and so a compile failure is seen before any test runs.
    """
    argv = [cargo, "test", "--offline", "--locked", "-p", crate, "--lib", "--tests", "--no-run"]
    return run_process(argv, workspace, env, BUILD_TIMEOUT_SECONDS)


def run_tests(cargo: str, workspace: Path, env: dict[str, str], crate: str = "yone-core") -> tuple[int, str, bool]:
    argv = [cargo, "test", "--offline", "--locked", "-p", crate, "--lib", "--tests", "--no-fail-fast"]
    return run_process(argv, workspace, env, TEST_TIMEOUT_SECONDS)


def stage_workspace(workspace: Path, root: Path | None = None) -> None:
    """Populate the owned workspace with the core inputs used by its tests."""
    root = ROOT if root is None else root
    for name in ("Cargo.toml", "Cargo.lock"):
        shutil.copy2(root / name, workspace / name)
    shutil.copytree(root / "crates", workspace / "crates", ignore=shutil.ignore_patterns("target"))
    # Integration tests compile local rule fixtures via include_str!. Copy the
    # checked-in configs tree alongside crates so neither the host checkout nor
    # an omitted fixture can mask a mutant run.
    shutil.copytree(root / "configs", workspace / "configs")


def staged_input_map(base: Path) -> dict[str, Path]:
    """Every source, config and manifest input the campaign compiles from."""
    mapping: dict[str, Path] = {}
    for name in ("Cargo.toml", "Cargo.lock"):
        path = base / name
        if path.is_file():
            mapping[name] = path
    for name in ("crates", "configs"):
        directory = base / name
        if not directory.is_dir():
            continue
        for path in sorted(directory.rglob("*")):
            if not path.is_file():
                continue
            relative = path.relative_to(directory)
            if any(part == "target" for part in relative.parts):
                continue
            mapping[f"{name}/{relative.as_posix()}"] = path
    return mapping


def staged_input_diff(workspace: Path, root: Path) -> list[dict[str, str]]:
    """Every staged input that differs from the pristine source, with the reason."""
    staged = staged_input_map(workspace)
    pristine = staged_input_map(root)
    differences: list[dict[str, str]] = []
    for name in sorted(set(staged) | set(pristine)):
        if name not in staged:
            differences.append({"path": name, "reason": "missing_from_staged"})
        elif name not in pristine:
            differences.append({"path": name, "reason": "unexpected_in_staged"})
        else:
            staged_digest = hashlib.sha256(staged[name].read_bytes()).hexdigest()
            pristine_digest = hashlib.sha256(pristine[name].read_bytes()).hexdigest()
            if staged_digest != pristine_digest:
                differences.append({
                    "path": name,
                    "reason": "modified",
                    "staged_sha256": staged_digest,
                    "pristine_sha256": pristine_digest,
                })
    return differences


def restore_pristine_sources(workspace: Path, root: Path) -> None:
    """Re-stage the pristine crate and config inputs so a crate group starts clean."""
    for name in ("crates", "configs"):
        destination = workspace / name
        if destination.exists():
            shutil.rmtree(destination)
        shutil.copytree(root / name, workspace / name, ignore=shutil.ignore_patterns("target"))
    for name in ("Cargo.toml", "Cargo.lock"):
        shutil.copy2(root / name, workspace / name)


def restore_staged_sources(workspace: Path, root: Path) -> dict[str, Any]:
    """Put every staged input back to the pristine bytes and verify the result."""
    restored: list[str] = []
    for name, staged in staged_input_map(workspace).items():
        pristine = root / name
        if not pristine.is_file():
            continue
        original = pristine.read_bytes()
        if staged.read_bytes() != original:
            staged.write_bytes(original)
            restored.append(name)
    differences = staged_input_diff(workspace, root)
    return {
        "restored_paths": sorted(restored),
        "verified_pristine": not differences,
        "unexpected_changes": differences,
    }


def environment_note() -> str:
    return (
        "no timestamp or temporary path is recorded; each package baseline and each mutant is compiled and tested "
        "once without retries; the elapsed seconds of every mutant are recorded per phase so a slow build is never "
        "confused with a slow test"
    )


def report_unverified() -> list[str]:
    return [
        "This bounded selected campaign is not a whole-program mutation score and does not establish all equivalent or surviving mutants.",
        "No enforced mutation threshold, security/protocol mutation suite, continuous campaign or clean-host CI is claimed.",
    ]


def report_limitations() -> list[str]:
    return [
        "Each mutation is a reviewed semantic replacement in one production crate source; tests are the existing workspace package suite, not an independent oracle rerun.",
        "Compilation failures are excluded as invalid, never counted as kills; runner errors abort without a passing report.",
        "Killed mutants show sensitivity of existing tests to those edits only; device, real-account and live-network behavior remain outside this campaign.",
    ]


def manifest_targets(root: Path = ROOT) -> list[dict[str, Any]]:
    """Reviewable target list: crate, source file, measured baseline and count."""
    counts = baseline_counts(load_baseline(root))
    return [
        {
            "crate": crate,
            "path": path.as_posix(),
            "baseline_tests": counts[crate],
            "selected_mutants": len(items),
        }
        for crate, path, items in mutant_groups()
    ]


def build_report(
    root: Path | None = None,
    *,
    trace_sink: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Run the campaign and return its report.

    Every crate group is measured on a pristine copy of the inputs, every
    mutation is built from the pristine text and every staged input is checked
    against the pristine source before the run, so no baseline and no mutant can
    inherit another mutant's edit. The per-mutant traceability trace is filled
    into trace_sink when one is given.
    """
    root = ROOT if root is None else root
    groups = validate_manifest(root)
    record = load_baseline(root)
    counts = baseline_counts(record)
    targets = manifest_targets(root)
    suites = [
        {"crate": crate, "path": path.as_posix(), "tests_passed": counts[crate], "tests_failed": 0}
        for crate, path, _ in groups
    ]
    commands = [
        f"cargo test --offline --locked -p {target['crate']} --lib --tests --no-fail-fast"
        for target in targets
    ]
    cargo = os.environ.get("CARGO", "cargo")
    live_toolchain = toolchain_versions(cargo)
    recorded_toolchain = record.get("environment")
    if live_toolchain != recorded_toolchain:
        raise MutationError(
            "the measured mutation baseline was measured with a different toolchain "
            f"({recorded_toolchain}) than this host runs ({live_toolchain}); "
            "regenerate it with scripts/q0_mutation_baseline.py"
        )
    trace: dict[str, Any] = trace_sink if trace_sink is not None else {}
    trace.update({
        "schema": TRACE_SCHEMA,
        "generated_by": GENERATED_BY,
        "status": "recorded",
        "isolation": {
            "workspace": "workspace",
            "target_dir": "workspace/target",
            "caller_target_dir_present": bool(os.environ.get("CARGO_TARGET_DIR")),
            "caller_target_dir_inherited": False,
            "caller_cargo_home_shared": bool(os.environ.get("CARGO_HOME"))
            or (ROOT.parent / ".cargo-home").is_dir(),
            "toolchain": live_toolchain,
        },
        "baselines": [],
        "mutants": [],
        "restore_audit": {"restored_paths": [], "verified_pristine": False, "unexpected_changes": []},
    })
    with tempfile.TemporaryDirectory(prefix="yone-q0-mutation-") as temporary:
        workspace = Path(temporary) / "workspace"
        workspace.mkdir()
        stage_workspace(workspace, root)
        env = command_env(workspace, workspace / "target")
        results: list[dict[str, str]] = []
        failure: BaseException | None = None
        try:
            for crate, source_path, items in groups:
                # Every crate group starts from a pristine copy of the inputs,
                # so no group can inherit the previous group's mutation.
                restore_pristine_sources(workspace, root)
                differences = staged_input_diff(workspace, root)
                if differences:
                    raise MutationError(
                        f"the {crate} group workspace is not pristine before its baseline: "
                        f"{json.dumps(differences[:5], ensure_ascii=False)}"
                    )
                baseline = counts[crate]
                original = (workspace / source_path).read_text(encoding="utf-8")
                declared = source_path.as_posix()
                clean_code, clean_output, clean_timeout = run_process(
                    [cargo, "clean", "-p", crate], workspace, env, BUILD_TIMEOUT_SECONDS,
                )
                if clean_timeout or clean_code != 0:
                    raise MutationError(f"cargo clean failed before {crate} baseline: {clean_output[-2000:]}")
                code, output, timed_out = run_tests(cargo, workspace, env, crate)
                if timed_out or code != 0:
                    raise MutationError(f"baseline {crate} tests failed (exit={code}, timeout={timed_out}):\n{output[-3000:]}")
                passed, failed = parse_test_results(output)
                if passed != baseline or failed != 0:
                    raise MutationError(
                        f"the measured baseline for {crate} no longer matches the campaign: passed={passed}, "
                        f"failed={failed}, expected {baseline}/0; regenerate scripts/q0_mutation_baseline.py"
                    )
                trace["baselines"].append({
                    "crate": crate,
                    "path": declared,
                    "tests_passed": passed,
                    "tests_failed": failed,
                    "unexpected_changes": [],
                })
                for mutant in items:
                    # The mutation is always built from the pristine text, never
                    # from the text of the previous mutation.
                    mutated = apply_mutation(original, mutant)
                    source = workspace / source_path
                    source.write_text(mutated, encoding="utf-8")
                    differences = staged_input_diff(workspace, root)
                    if [item["path"] for item in differences] != [declared]:
                        raise MutationError(
                            f"mutant {mutant.id} changed {len(differences)} staged inputs instead of exactly "
                            f"{declared}: {json.dumps(differences[:5], ensure_ascii=False)}"
                        )
                    pristine_digest = hashlib.sha256((root / source_path).read_bytes()).hexdigest()
                    mutated_digest = hashlib.sha256(source.read_bytes()).hexdigest()
                    clean_code, clean_output, clean_timeout = run_process(
                        [cargo, "clean", "-p", crate], workspace, env, BUILD_TIMEOUT_SECONDS,
                    )
                    if clean_timeout or clean_code != 0:
                        raise MutationError(f"cargo clean failed before {mutant.id}: {clean_output[-2000:]}")
                    started = time.monotonic()
                    build_code, build_output, build_timeout = run_build(cargo, workspace, env, crate)
                    build_elapsed = time.monotonic() - started
                    if build_timeout:
                        raise MutationError(
                            f"mutant {mutant.id} build timed out after {build_elapsed:.1f}s; "
                            "raise the build deadline deliberately instead of counting it as a detection"
                        )
                    if build_code != 0:
                        outcome = classify_outcome(build_code, build_output, False, expected_tests=baseline)
                        if outcome != "invalid_compile":
                            raise MutationError(
                                f"mutant {mutant.id} produced an unclassified build failure:\n{build_output[-3000:]}"
                            )
                        results.append({
                            "id": mutant.id,
                            "outcome": outcome,
                            "description": mutant.description,
                            "phase": "build",
                            "elapsed_seconds": round(build_elapsed, 1),
                        })
                        trace["mutants"].append({
                            "id": mutant.id,
                            "crate": crate,
                            "path": declared,
                            "phase": "build",
                            "outcome": outcome,
                            "elapsed_seconds": round(build_elapsed, 1),
                            "input_diff": {
                                "changed_files": [declared],
                                "pristine_sha256": pristine_digest,
                                "mutated_sha256": mutated_digest,
                                "replacements": 1,
                                "unexpected_changes": [],
                            },
                            "failing_tests": [],
                        })
                        continue
                    started = time.monotonic()
                    code, output, timed_out = run_tests(cargo, workspace, env, crate)
                    test_elapsed = time.monotonic() - started
                    outcome = classify_outcome(code, output, timed_out, expected_tests=baseline)
                    if outcome == "error":
                        raise MutationError(
                            f"mutant {mutant.id} produced an unclassified failure (exit={code}, timeout={timed_out}):\n{output[-3000:]}"
                        )
                    results.append({
                        "id": mutant.id,
                        "outcome": outcome,
                        "description": mutant.description,
                        "phase": "test",
                        "elapsed_seconds": round(test_elapsed, 1),
                    })
                    trace["mutants"].append({
                        "id": mutant.id,
                        "crate": crate,
                        "path": declared,
                        "phase": "test",
                        "outcome": outcome,
                        "elapsed_seconds": round(test_elapsed, 1),
                        "input_diff": {
                            "changed_files": [declared],
                            "pristine_sha256": pristine_digest,
                            "mutated_sha256": mutated_digest,
                            "replacements": 1,
                            "unexpected_changes": [],
                        },
                        "failing_tests": parse_failed_tests(output) if outcome == "killed" else [],
                    })
        except BaseException as error:
            failure = error
            raise
        finally:
            audit = restore_staged_sources(workspace, root)
            trace["restore_audit"] = audit
            if not audit["verified_pristine"]:
                if failure is None:
                    raise MutationError(
                        "the staged sources could not be restored to pristine: "
                        f"{json.dumps(audit, ensure_ascii=False)}"
                    )
            elif failure is not None and hasattr(failure, "add_note"):
                failure.add_note(
                    "staged inputs restored to pristine: " + ", ".join(audit["restored_paths"])
                )
    outcomes = [item["outcome"] for item in results]
    summary = summarize_outcomes(outcomes)
    status = "all_selected_mutants_killed" if summary["all_selected_killed"] else "selected_mutants_not_all_killed"
    return {
        "schema": SCHEMA,
        "generated_by": GENERATED_BY,
        "status": status,
        "environment": {
            "commands": commands,
            "target_origin": "owned_workspace_target",
            "isolation": "owned temporary source workspace and independent Cargo target; original source restored by temporary-directory cleanup",
            "timeouts": {"build_seconds": BUILD_TIMEOUT_SECONDS, "test_seconds": TEST_TIMEOUT_SECONDS},
            "baseline_artifact": BASELINE_REPORT_PATH,
            "note": environment_note(),
        },
        "baseline": {
            "tests_passed": sum(item["tests_passed"] for item in suites),
            "tests_failed": 0,
            "suites": suites,
        },
        "targets": targets,
        "mutants": results,
        "summary": summary,
        "unverified": report_unverified(),
        "limitations": report_limitations(),
    }


def build_campaign(root: Path | None = None) -> tuple[dict[str, Any], dict[str, Any]]:
    """Run the campaign and return its report plus its per-mutant trace."""
    trace: dict[str, Any] = {}
    report = build_report(root, trace_sink=trace)
    return report, trace


def validate_report(report: Any) -> None:
    expected_keys = {
        "schema", "generated_by", "status", "environment", "baseline", "targets", "mutants",
        "summary", "unverified", "limitations",
    }
    if not isinstance(report, dict) or report.get("schema") != SCHEMA or report.get("generated_by") != GENERATED_BY:
        raise ValueError("unexpected mutation report identity")
    if set(report) != expected_keys:
        raise ValueError("mutation report has missing or unexpected top-level fields")
    targets = report.get("targets")
    mutants = report.get("mutants")
    summary = report.get("summary")
    if not isinstance(targets, list) or targets != manifest_targets():
        raise ValueError("mutation report targets do not match the manifest and package baselines")
    if not isinstance(mutants, list) or len(mutants) != len(MUTANTS) or not isinstance(summary, dict):
        raise ValueError("mutation report lacks the complete manifest result list or summary")
    if not all(
        isinstance(item, dict)
        and set(item) == {"id", "outcome", "description", "phase", "elapsed_seconds"}
        and item["phase"] in {"build", "test"}
        and type(item["elapsed_seconds"]) is float
        and item["elapsed_seconds"] >= 0
        for item in mutants
    ):
        raise ValueError("mutation result entries have an unexpected shape")
    ids = [item["id"] for item in mutants]
    descriptions = [item["description"] for item in mutants]
    outcomes = [item["outcome"] for item in mutants]
    if ids != [mutant.id for mutant in MUTANTS] or descriptions != [mutant.description for mutant in MUTANTS]:
        raise ValueError("mutation report results do not follow the reviewed manifest")
    if any(outcome not in ALLOWED_OUTCOMES for outcome in outcomes):
        raise ValueError("mutation report contains an unknown outcome")
    # A detection is a test observation. A build phase can only report a
    # compile failure, so a build phase that claims a kill or a survival is a
    # forged result and is refused.
    for item in mutants:
        if item["outcome"] in {"killed", "survived"} and item["phase"] != "test":
            raise ValueError(
                f"mutation {item['id']!r} reports {item['outcome']!r} in the {item['phase']!r} phase; "
                "only the test phase can report a detection"
            )
    computed = summarize_outcomes(outcomes)
    if set(summary) != set(computed) or any(summary.get(key) != value for key, value in computed.items()):
        raise ValueError("mutation summary does not match the complete outcome list")
    if any(type(summary.get(key)) is not int for key in ("selected", "killed", "survived", "invalid_compile", "error")):
        raise ValueError("mutation summary counts must be integers")
    if type(summary.get("all_selected_killed")) is not bool or type(summary.get("detection_percent")) not in (int, float):
        raise ValueError("mutation summary flags and percentage have unexpected types")
    if "error" in outcomes:
        raise ValueError("unclassified runner errors abort the campaign and cannot appear in a report")
    expected_status = "all_selected_mutants_killed" if computed["all_selected_killed"] else "selected_mutants_not_all_killed"
    if report.get("status") != expected_status:
        raise ValueError("mutation report status does not match outcomes")
    counts = baseline_counts(load_baseline())
    suites = [
        {"crate": crate, "path": path.as_posix(), "tests_passed": counts[crate], "tests_failed": 0}
        for crate, path, _ in mutant_groups()
    ]
    baseline = report.get("baseline")
    expected_baseline = {
        "tests_passed": sum(item["tests_passed"] for item in suites),
        "tests_failed": 0,
        "suites": suites,
    }
    if baseline != expected_baseline or type(baseline.get("tests_passed")) is not int:
        raise ValueError("mutation report baseline does not match the package suites")
    environment = report.get("environment")
    commands = [
        f"cargo test --offline --locked -p {target['crate']} --lib --tests --no-fail-fast"
        for target in targets
    ]
    if not isinstance(environment, dict) or set(environment) != {"commands", "target_origin", "isolation", "timeouts", "baseline_artifact", "note"}:
        raise ValueError("mutation environment metadata has an unexpected shape")
    if environment.get("timeouts") != {"build_seconds": BUILD_TIMEOUT_SECONDS, "test_seconds": TEST_TIMEOUT_SECONDS}:
        raise ValueError("mutation environment timeouts mismatch")
    if environment.get("baseline_artifact") != BASELINE_REPORT_PATH:
        raise ValueError("mutation environment baseline artifact mismatch")
    if environment.get("commands") != commands or environment.get("target_origin") != "owned_workspace_target":
        raise ValueError("mutation environment commands or target origin mismatch")
    if environment.get("isolation") != "owned temporary source workspace and independent Cargo target; original source restored by temporary-directory cleanup" or environment.get("note") != environment_note():
        raise ValueError("mutation environment isolation or note mismatch")
    if report.get("unverified") != report_unverified() or report.get("limitations") != report_limitations():
        raise ValueError("mutation scope qualifiers were changed")



def write_atomic(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix=path.name + ".", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
        os.replace(temporary, path)
    except BaseException:
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass
        raise


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, help="write the bounded campaign report atomically instead of stdout")
    parser.add_argument(
        "--trace-output", type=Path,
        help="write the per-mutant traceability trace (default: <output>.trace.json)",
    )
    args = parser.parse_args()
    trace: dict[str, Any] = {}
    try:
        report = build_report(trace_sink=trace)
        validate_report(report)
    except (MutationError, ValueError, OSError) as error:
        print(f"Q0 mutation campaign failed: {error}", file=sys.stderr)
        return 2
    rendered = json.dumps(report, indent=2, ensure_ascii=False) + "\n"
    summary = report["summary"]
    status = report["status"]
    killed = summary["killed"]
    selected = summary["selected"]
    survived = summary["survived"]
    invalid = summary["invalid_compile"]
    crates = ", ".join(target["crate"] for target in report["targets"])
    message = (f"Q0 selected mutation campaign: status={status} "
               f"killed={killed}/{selected} survived={survived} invalid={invalid} "
               f"(selected {crates} mutants only; not a whole-program score)")
    if args.output is None:
        sys.stdout.write(rendered)
    else:
        destination = args.output if args.output.is_absolute() else ROOT / args.output
        write_atomic(destination, rendered)
        trace_destination = args.trace_output
        if trace_destination is None:
            trace_destination = destination.with_suffix(".trace.json")
        elif not trace_destination.is_absolute():
            trace_destination = ROOT / trace_destination
        write_atomic(trace_destination, json.dumps(trace, indent=2, ensure_ascii=False) + "\n")
        print(message)
    return 0 if summary["all_selected_killed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
