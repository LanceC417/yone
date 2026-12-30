#!/usr/bin/env python3
"""Run local Q0 gates and emit a deterministic machine-readable evidence report.

The report separates executed pass/fail results from capabilities that have no
measurement or implementation yet. It never turns an unverified blueprint item
into a passing coverage, mutation, interoperability, or device claim.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import re
import subprocess
import sys
import tempfile
from pathlib import Path

import q0_coverage
import q0_mutation

ROOT = Path(__file__).resolve().parent.parent
SCHEMA = "yone.q0.evidence-report.v1"
RUNNING_RE = re.compile(r"^\s*Running (unittests )?(.+?) \([^)]*\)$")
DOCTEST_RE = re.compile(r"^\s*Doc-tests (.+)$")
RESULT_RE = re.compile(
    r"^\s*test result: (ok|FAILED)\. (\d+) passed; (\d+) failed; (\d+) ignored; "
    r"(\d+) measured; (\d+) filtered out; finished in [0-9.]+s$"
)
DOC_COUNT_RE = re.compile(r"^(\d+) (.+)$")
UNITTEST_RAN_RE = re.compile(r"^Ran (\d+) tests? in [0-9.]+s$")
FUZZ_REPORT_SCHEMA = "yone.q0-fuzz.report.v1"
SEMANTIC_REPORT_SCHEMA = "yone.q0.semantic-fuzz.report.v1"
SEMANTIC_DEFAULT_SEED = 0x594F4E45
SEMANTIC_GENERATOR = "scripts/q0_semantic_fuzz.py"
SEMANTIC_SCOPE = "generated valid configs, normalize/rule order/action and invalid hosts/ports"
SEMANTIC_LIMITATIONS = (
    "not proof of absence",
    "not parser syntax fuzzing",
    "generated inputs are valid configurations",
    "does not measure line/branch coverage or mutation detection",
)
INTEROP_REPORT_SCHEMA = "yone.q0.interop.report.v1"
INTEROP_PRODUCTION_DATA_PLANE = "yone-runtime Engine over TokioEnv on real loopback TCP"
INTEROP_PEER = "independent Python standard-library HTTP/1.1 origin, http.client, raw TCP echo and SOCKS5/HTTP clients"
INTEROP_SCOPE = "one live local loopback campaign per invocation; sentinels are fresh OS-random and never reported"
INTEROP_LIMITATIONS = (
    "not proof of absence or protocol conformance beyond these four bounded observations",
    "HTTP GET forwarding, CONNECT half-close tunneling, SOCKS5 no-auth CONNECT and a REJECT decision only",
    "IPv4 loopback only; no remote proxy protocols, UDP, DNS-provider/TTL semantics, TLS, device/adapter or long-horizon stress coverage",
    "fixtures are independent Python standard-library peers authored here, not a third-party proxy or cross-vendor certification",
)
INTEROP_CASES = [
    "http_forward_get_through_independent_origin",
    "connect_tunnel_half_close_through_independent_echo",
    "socks5_no_auth_connect_through_independent_echo",
    "rejected_connect_is_not_forwarded",
]
CORPUS_REPORT_SCHEMA = "yone.q0-corpus-fuzz.report.v1"
CORPUS_DEFAULT_SEED = 0x594F4E45
CORPUS_BATCH_DOMAIN = "yone.q0-corpus-fuzz.batch.v1"
CORPUS_RESPONSE_KINDS = {"err", "invalid_utf8", "ok"}
CORPUS_MUTATION_KINDS = {"byte", "line", "structured", "truncate", "unicode_boundary"}
COVERAGE_REPORT_PATH = "reports/q0-coverage.json"
COVERAGE_RECORDED_SHA256 = "9ce326c3901964fadf57a2f194efa2fcd99e689ea85c6b44af6d0177a3982039"
# Only time stamps and ephemeral scratch paths may be ignored when comparing a
# fresh report with its checked-in deterministic counterpart. Counts, verdicts,
# provenance, caveats and non-claims (disclaimer, limitations, not_proven,
# unverified, scope) are never excluded.
VOLATILE_REPORT_FIELDS = frozenset({
    "timestamp", "generated_at", "generated_at_utc", "duration_seconds",
    "elapsed_seconds", "wall_clock_seconds", "temporary_directory", "temp_dir", "temp_path",
})


def normalize_report_for_comparison(value: object) -> object:
    """Drop only the explicit volatile allowlist; keep everything else verbatim."""
    if isinstance(value, dict):
        return {key: normalize_report_for_comparison(item) for key, item in value.items() if key not in VOLATILE_REPORT_FIELDS}
    if isinstance(value, list):
        return [normalize_report_for_comparison(item) for item in value]
    return value


def report_differences(fresh: object, expected: object, path: str = "$") -> list[str]:
    """Return JSON paths that differ; booleans never compare equal to integers."""
    if type(fresh) is not type(expected):
        return [path]
    if isinstance(fresh, dict):
        differences = []
        for key in sorted(set(fresh) | set(expected), key=str):
            child = f"{path}.{key}"
            if key not in fresh or key not in expected:
                differences.append(child)
            else:
                differences.extend(report_differences(fresh[key], expected[key], child))
        return differences
    if isinstance(fresh, list):
        if len(fresh) != len(expected):
            return [path + "[length]"]
        differences = []
        for index, (left, right) in enumerate(zip(fresh, expected)):
            differences.extend(report_differences(left, right, f"{path}[{index}]"))
        return differences
    return [] if fresh == expected else [path]


def compare_reports(fresh: object, checked_in: object) -> tuple[bool, list[str]]:
    differences = report_differences(normalize_report_for_comparison(fresh), normalize_report_for_comparison(checked_in))
    return not differences, differences

# These are explicit non-claims, not failed gates. Remove an entry only with a
# rerunnable command and measured result that covers that exact item.
UNVERIFIED = [
    ("qf01-resource-budgets-and-sink", "A finite session admission budget and bounded observation sink exist through RuntimeEnv and pass shared TokioEnv/TestEnv checks; testkit-only operation-level connect/resolve/bind/accept error/stall rules pass targeted engine cases on both adapters, including ten injected binding/accept error kinds and cancellation of stalled lifecycle operations; ProbeEnv counts runtime task/timeout lifecycle on both adapters. These are not production fault injection or measured OS failure coverage: broader real OS fault kinds, socket/buffer/DNS-admission probes and operational slow-sink stress are still unmeasured."),
    ("qf02-retries-library-waits-real-clock", "Development-only QF-02 tests drive Tokio Notify, Semaphore, mpsc, oneshot and Mutex waits through explicit RuntimeEnv timeouts: a ManualClock exact deadline cancels all five pending waits; a stored notification remains available, the semaphore permit stays held, a queued mpsc message remains receivable, the dropped oneshot receiver is reported to its sender and the cancelled mutex waiter does not retain ownership. Early completion and task abort remove timers on both TokioEnv and TestEnv. Two development-only cases cancel an in-progress Engine::stop with cleanup pending on both adapters: a same-port restart waits for prior listener completion instead of BIND_FAILED, and a later stop waits for cleanup, joins an admitted session and publishes cancelled:1 with zero bytes before stopped, with ordered observations and no active resources; both passed 30 repetitions. Three manual-clock TestEnv regressions (ADR-0015) verify that an established HTTP CONNECT, SOCKS5 CONNECT or streaming plain-HTTP relay releases the handshake timeout and survives a ten-second advance without leaking a pending timer or dropping later bytes. They are development-deterministic tests, not a real-clock exact-boundary suite. No production retry/backoff policy exists; the later ADR-0013 C ABI request-error and ADR-0014 strict HTTP request-validation regressions add no clock or retry evidence, nor do the two ADR-0016 authority-consistent Host-forwarding or two ADR-0017 Connection-option cases add clock or retry evidence."),
    ("qf05-probes-and-race-rollback", "Session active/peak/waiting snapshots, bounded observation drops and sink-panic isolation, startup/shutdown boundary cases, explicit cancellation terminal accounting and zero-byte events during stopped stalled dial/partial handshake/active relay pass on both adapters. ProbeEnv task/timeout lifecycle counts and real Tokio expiry cases pass; six additional live runtime tests cover malformed heads/authorities, bad forward targets, SOCKS replies, observer outcomes and bind recovery. Four development-only cases on both adapters inject five error kinds at bind and accept: typed BIND_FAILED leaves no state/listener/session/resource/event and recovers on retry; cancelled stalled bind releases start serialization; accept errors admit/account no session; stalled accept stops without admitting or emitting a session. Hits, exhaustion and bounded observations are asserted; these are testkit-only rules. Separately, a real C ABI start-versus-destroy regression now passes after per-handle lifecycle serialization and permanent retirement. Cancellation-safe engine lifecycle completion (ADR-0012) adds two development-only cases on both adapters covering restart and later-stop cancellation accounting. These cover reported lifecycle races, not socket buffers, DNS permits, OS threads/FDs, multi-resource rollback or all stop/interleaving matrices. ADR-0015 fixes the handshake-timeout scope so established relays no longer retain it; a ProbeEnv expectation was corrected accordingly. Its three new regressions use deterministic TestEnv only, not real OS resource probes. Partial-relay byte accounting remains unmeasured. The later ADR-0013 FFI request-error regressions, two ADR-0014 strict pre-dial HTTP request-validation regressions two ADR-0016 authority-consistent Host-forwarding tests and two ADR-0017 Connection-option regressions add neither lifecycle nor resource-probe evidence."),
    ("qf06-persistent-fuzz-and-minimizer", "A local bounded parser fuzz runner/ddmin and an independent seeded configuration/decision semantic oracle exist (64 configs, 7729 recorded requests). The persistent-corpus runner replays 11 checked-in recipe-only entries and runs eight derived batches of 512 parser probes (4096 generated, 4107 checks overall in the recorded smoke), with recipe regeneration, state/artifact validation and 18 self-tests. No continuous or long-horizon campaign, broader semantic corpus or measured trace coverage exists."),
    ("qf08-wrapper-logs-panic-crash-output", "Randomized core sentinels, a runtime observation Debug/JSON rejection scenario, two Engine wrapper Debug tests using fresh OS-random 48-character secrets (development and default production environments, before/after start, only control/resource metadata admitted) and a 24-round randomized real C ABI error/success response audit exclude tested secrets; three real C ABI nested-Tokio-host calls exercise generic panic containment and destroy restore. The latest real C ABI request-shape handling (ADR-0013) no longer reflects unknown methods, malformed envelopes or invalid typed parameters through serde or error text; a 24-round real-export OS-random sentinel regression and a control test preserving ordinary business names passed 30 consecutive full runs. Separately, two ADR-0014 runtime regressions verify strict pre-dial HTTP request validation and rejection diagnostics, not logging/tracing, raw panic/stderr payloads, OS crash dumps or the host native bridge; those remain unverified. The two later ADR-0016 absolute-form Host-forwarding regressions and two ADR-0017 Connection-option forwarding/rejection regressions do not change the FFI messages, logging, tracing or redaction boundaries."),
    ("qf09-remote-interop-and-persistent-fuzz", "Bounded offline parser, persistent-corpus recipe replay, and independent semantic configuration/decision campaigns plus testkit-only faults run locally. Six earlier actual-runtime tests exercise malformed HTTP/SOCKS input and bind failures; two later real-TokioEnv regressions reject eleven malformed or ambiguous plain-HTTP forms with exact 400 before origin dial, refuse three unsupported body forms without dialing and forward one ordinary GET once, with failed/direct byte accounting. Two later real-TokioEnv regressions (ADR-0016) verify absolute-form forwarding derives and replaces or inserts Host from the dialed target authority without transmitting a conflicting client Host. Two later real-TokioEnv regressions (ADR-0017) remove Connection-nominated custom fields across multiple headers, including case-insensitive ordinary names, before forwarding; five invalid or routing-sensitive Connection option cases return exact 400 before dialing. The live loopback smoke drives the production runtime via the standalone example with independently implemented Python origin/raw-echo/HTTP-proxy/SOCKS5 clients (four cases); no independent remote HTTP/SOCKS/SS/VMess/VLESS/Trojan/WireGuard/TLS peer, broad interoperability matrix or continuous fuzzing exists."),
    ("coverage-line-branch", "The checked-in reports/q0-coverage.json is a fresh local raw-src coverage baseline for eight of the workspace's nine crates (core, runtime, ffi, cli, dns, import, transport and dev-only testkit); the experimental yone-packet crate is not included in the coverage baseline. It is measured with Rust/Cargo 1.88.0 and matching LLVM 20.1.5 tools: 73 workspace src files; production aggregate 31813/40712 lines (78.14%), 77.58% functions and 79.01% regions; dev-only testkit 1466/1729 lines (84.79%); one source file (crates/yone-dns/src/error.rs) has instrumented counters with zero covered lines. Each file's counters come from one test executable's view (the largest instrumented view) and are never mixed across executables, so the percentages are a lower bound on union coverage and are not comparable with an all-objects union; raw profiles from child processes are dropped and source files with no instrumented code are recorded with zero counters. reports/q0-coverage.json SHA-256 9ce326c3901964fadf57a2f194efa2fcd99e689ea85c6b44af6d0177a3982039. q0_report.py audits the stored digest, self-consistency, exact current source inventory and recomputed metrics only; it does not rerun coverage. Branch coverage remains unmeasured, the raw crates/*/src baseline includes inline #[cfg(test)] modules and makes no production-only subtraction, and no line/critical-path/trajectory threshold, mutation detection or clean-host CI is claimed, so this stays an explicit non-claim rather than a passed coverage claim."),
    ("mutation-fault-detection", "A local bounded campaign is recorded in reports/mutation-smoke.json: all 51/51 selected semantic mutations across production sources in yone-core, yone-runtime and yone-ffi (34 core, 9 runtime, 8 FFI) were killed by each package's existing offline tests (122 core, 138 runtime and 45 FFI baseline tests; 305 total) in an owned temporary workspace, with 0 survived, 0 invalid compile failures and 14 tool self-tests. All baseline figures are kept as record and are stated side by side rather than rewritten: the 305-item figure above (122 core, 138 runtime and 45 FFI) belongs to the earlier recorded run; the intermediate 188 core, 306 runtime and 59 FFI (553 total) baseline is also historical; the 188 core, 315 runtime and 59 FFI (562 total) baseline is historical; the 188 core, 318 runtime and 59 FFI (565 total) baseline is historical; the 188 core, 320 runtime and 59 FFI (567 total) baseline is historical; the 188 core, 329 runtime and 61 FFI (578 total) baseline is historical; the 188 core, 333 runtime and 61 FFI (582 total) baseline is historical; the 188 core, 334 runtime and 61 FFI (583 total) baseline is also historical; the 188 core, 344 runtime and 63 FFI (595 total) baseline (2026-12-29 R2) is historical; the 188 core, 344 runtime and 69 FFI (601 total) baseline (2026-12-30 R3) is historical; the current measured baseline recorded in the same checked-in artifact is 188 core, 343 runtime and 68 FFI (599 total) from the workspace's present offline test inventory, which includes one fallback placeholder per feature-gated default harness (controlled_egress_runtime, controlled_host_joint, ordinary_egress_runtime), the host_control_snapshot and host_control regressions, and the R3 host_display_label_identity regression while keeping controlled feature tests out of the default layer; the figures are not comparable and none is a threshold. An earlier 17-mutant core-only/57-test campaign is superseded historical evidence. This is a selected-source sensitivity smoke only, not a whole-program mutation score, equivalent-mutant analysis, enforced threshold or continuous CI measurement."),
    ("release-ci-and-clean-host", "This report records commands on one local host; no project release CI, clean-host build matrix or external real-device rerun is claimed."),
    ("real-device-external-host", "The earlier HarmonyOS device checks belong to a temporary external host integration and are historical evidence, not rerun or generalized by this local Rust workspace."),
]


MUTATION_REPORT_SCHEMA = "yone.q0.mutation-campaign.v2"
MUTATION_GATE_ID = "bounded-selected-workspace-mutation-smoke"
MUTATION_REFERENCE_RELPATH = "reports/mutation-smoke.json"
# The verification entry writes this marker next to the artifact it produces.
# An artifact that predates the marker is a leftover from an earlier round.
MUTATION_RUN_MARKER_NAME = "run-start"
# A local absolute path never belongs in a committable report. The pattern
# matches POSIX absolute paths and Windows drive paths, but not repository
# relative paths, URLs or bare fractions such as 51/51.
LOCAL_ABSOLUTE_PATH_RE = re.compile(
    r"(?<![\w:./\\])(?:/(?=[^\s/])|[A-Za-z]:[\\/])"
)


def command_env() -> dict[str, str]:
    env = os.environ.copy()
    cache = ROOT.parent / ".cargo-home"
    if cache.is_dir():
        env["CARGO_HOME"] = str(cache)
    return env


def cargo_bin(env: dict[str, str]) -> str:
    return env.get("CARGO", "cargo")


def run_combined(argv: list[str], env: dict[str, str]) -> tuple[int, str]:
    proc = subprocess.run(
        argv, cwd=ROOT, env=env, stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT, text=True, encoding="utf-8", errors="replace",
    )
    return proc.returncode, proc.stdout


def version_line(argv: list[str], env: dict[str, str]) -> str:
    proc = subprocess.run(argv, cwd=ROOT, env=env, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, text=True, check=False)
    return proc.stdout.splitlines()[0] if proc.stdout.splitlines() else ""


def workspace_packages(manifest: Path, env: dict[str, str]) -> tuple[list[str], str | None]:
    proc = subprocess.run(
        [cargo_bin(env), "metadata", "--no-deps", "--format-version", "1", "--manifest-path", str(manifest)],
        cwd=ROOT, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        text=True, encoding="utf-8", errors="replace",
    )
    if proc.returncode != 0:
        return [], (proc.stderr or proc.stdout).strip()[-2000:]
    try:
        data = json.loads(proc.stdout)
        names = [pkg["name"] for pkg in data["packages"]]
        if not isinstance(data, dict) or not isinstance(data.get("packages"), list):
            raise ValueError("packages must be a list")
        if any(not isinstance(name, str) or not name for name in names) or len(set(names)) != len(names):
            raise ValueError("package names must be unique nonempty strings")
    except (KeyError, TypeError, ValueError, json.JSONDecodeError) as error:
        return [], f"cannot read cargo metadata packages: {error}"
    return names, None


def parse_package_test_output(package: str, output: str) -> dict:
    suites = []
    parse_errors = []
    current = None
    for raw in output.splitlines():
        line = raw.rstrip()
        match = RUNNING_RE.match(line)
        if match:
            if current is not None:
                parse_errors.append(f"suite {current['id']} has no test result line")
            kind = "unit" if match.group(1) else "integration"
            current = {"id": f"{package}::{kind}:{match.group(2)}"}
            continue
        match = DOCTEST_RE.match(line)
        if match:
            if current is not None:
                parse_errors.append(f"suite {current['id']} has no test result line")
            current = {"id": f"{package}::doc:{match.group(1)}"}
            continue
        match = RESULT_RE.match(line)
        if match:
            counts = {
                "passed": int(match.group(2)),
                "failed": int(match.group(3)),
                "ignored": int(match.group(4)),
                "measured": int(match.group(5)),
                "filtered_out": int(match.group(6)),
            }
            if current is None:
                parse_errors.append("test result line appeared without a suite header")
                current = {"id": f"{package}::unknown"}
            current["status"] = "pass" if match.group(1) == "ok" else "fail"
            current.update(counts)
            suites.append(current)
            current = None
    if current is not None:
        parse_errors.append(f"suite {current['id']} has no test result line")
    totals = {key: sum(s[key] for s in suites) for key in ("passed", "failed", "ignored", "measured", "filtered_out")}
    return {"suites": suites, "totals": totals, "parse_errors": parse_errors}


def format_gate(manifest: Path, env: dict[str, str]) -> dict:
    rc, output = run_combined([cargo_bin(env), "fmt", "--all", "--manifest-path", str(manifest), "--", "--check"], env)
    gate = {"id": "rustfmt", "status": "pass" if rc == 0 else "fail"}
    if rc != 0:
        gate["exit_code"] = rc
        gate["output_tail"] = output[-4000:]
    return gate


def tests_gate(manifest: Path, env: dict[str, str]) -> dict:
    names, metadata_error = workspace_packages(manifest, env)
    if metadata_error is not None:
        return {"id": "workspace-rust-tests", "status": "fail", "error": metadata_error, "packages": []}
    packages = []
    all_passed = True
    totals = {key: 0 for key in ("passed", "failed", "ignored", "measured", "filtered_out")}
    all_parse_errors = []
    for name in names:
        rc, output = run_combined([cargo_bin(env), "test", "--manifest-path", str(manifest), "--package", name, "--no-fail-fast"], env)
        parsed = parse_package_test_output(name, output)
        expected_ok = (
            rc == 0 and not parsed["parse_errors"]
            and parsed["totals"]["failed"] == 0 and parsed["totals"]["ignored"] == 0
            and parsed["totals"]["filtered_out"] == 0 and parsed["totals"]["passed"] > 0
        )
        if not expected_ok:
            all_passed = False
        for key in totals:
            totals[key] += parsed["totals"][key]
        all_parse_errors.extend(parsed["parse_errors"])
        pkg = {"name": name, "status": "pass" if expected_ok else "fail", "exit_code": rc, **parsed}
        if not expected_ok:
            pkg["output_tail"] = output[-4000:]
        packages.append(pkg)
    return {
        "id": "workspace-rust-tests",
        "status": "pass" if all_passed and totals["passed"] > 0 else "fail",
        "totals": {**totals, "executed": totals["passed"] + totals["failed"]},
        "parse_errors": all_parse_errors,
        "packages": packages,
    }


def parse_doc_counts(output: str) -> dict[str, int]:
    counts = {}
    for line in output.splitlines():
        marker = "Documentation gate passed: "
        if line.startswith(marker):
            for item in line[len(marker):].split(", "):
                match = DOC_COUNT_RE.match(item)
                if match:
                    counts[match.group(2)] = int(match.group(1))
    return counts


def docs_gate(env: dict[str, str]) -> dict:
    script = ROOT / "scripts" / "check_docs.py"
    rc, output = run_combined([sys.executable, str(script)], env)
    gate = {"id": "documentation-structure", "status": "pass" if rc == 0 else "fail"}
    counts = parse_doc_counts(output)
    if counts:
        gate["counts"] = counts
        gate["scope"] = "structural and public-context checks only; semantic and translation quality are not machine-proven"
    if rc != 0:
        gate["exit_code"] = rc
        gate["output_tail"] = output[-4000:]
    return gate


def summarize_selftest_output(returncode: int, output: str, gate_id: str) -> dict:
    """A runner self-test gate passes only on a clean, nonempty unittest OK."""
    gate = {"id": gate_id, "status": "fail"}
    lines = [line.strip() for line in output.splitlines() if line.strip()]
    ran = [UNITTEST_RAN_RE.match(line) for line in lines]
    ran = [match for match in ran if match]
    reasons = []
    if returncode != 0:
        reasons.append("unittest exited nonzero")
    if len(ran) != 1:
        reasons.append("no single unittest Ran summary parsed" if not ran else "multiple unittest Ran summaries")
    else:
        gate["tests_run"] = int(ran[0].group(1))
        if gate["tests_run"] <= 0:
            reasons.append("unittest ran zero tests")
    terminal = lines[-1] if lines else ""
    if terminal == "OK":
        pass
    elif terminal.startswith("OK (") or "skipped=" in terminal:
        reasons.append("unittest reported skipped tests; skipped is not passed")
    elif terminal.startswith("FAILED"):
        reasons.append("unittest reported failures")
    else:
        reasons.append("unittest terminal status was not a clean OK")
    if reasons:
        gate["reason"] = "; ".join(reasons)
    else:
        gate["status"] = "pass"
    return gate


def run_selftest_gate(gate_id: str, argv: list[str], env: dict[str, str]) -> dict:
    # A self-test must exercise the real nested behavior of the gate it
    # covers, so the campaign-report reuse switch never leaks into it.
    child_env = dict(env)
    child_env.pop("YONE_MUTATION_REPORT_PATH", None)
    rc, output = run_combined(argv, child_env)
    gate = summarize_selftest_output(rc, output, gate_id)
    if gate["status"] != "pass":
        gate["exit_code"] = rc
        gate["output_tail"] = output[-4000:]
    return gate


def selftests_gate(env: dict[str, str]) -> dict:
    return run_selftest_gate("report-generator-self-tests", [sys.executable, str(ROOT / "scripts" / "test_q0_report.py")], env)


def fuzz_selftests_gate(env: dict[str, str]) -> dict:
    return run_selftest_gate("fuzz-runner-self-tests", [sys.executable, str(ROOT / "scripts" / "test_q0_fuzz.py"), "-q"], env)


def coverage_selftests_gate(env: dict[str, str]) -> dict:
    return run_selftest_gate("coverage-runner-self-tests", [sys.executable, str(ROOT / "scripts" / "test_q0_coverage.py"), "-q"], env)


def mutation_selftests_gate(env: dict[str, str]) -> dict:
    return run_selftest_gate("mutation-runner-self-tests", [sys.executable, "-B", str(ROOT / "scripts" / "test_q0_mutation.py"), "-q"], env)


def semantic_selftests_gate(env: dict[str, str]) -> dict:
    return run_selftest_gate("semantic-runner-self-tests", [sys.executable, str(ROOT / "scripts" / "test_q0_semantic_fuzz.py"), "-q"], env)


def interop_selftests_gate(env: dict[str, str]) -> dict:
    return run_selftest_gate("interop-runner-self-tests", [sys.executable, str(ROOT / "scripts" / "test_q0_interop.py"), "-q"], env)


def corpus_selftests_gate(env: dict[str, str]) -> dict:
    return run_selftest_gate("corpus-runner-self-tests", [sys.executable, "-B", str(ROOT / "scripts" / "test_q0_corpus_fuzz.py"), "-q"], env)


def summarize_mutation_run(returncode: int, report: object) -> dict:
    """Validate multi-target v2 mutation evidence; invalid compiles are never kills."""
    failure = {"id": MUTATION_GATE_ID, "status": "fail", "exit_code": returncode}
    if not isinstance(report, dict):
        return {**failure, "reason": "mutation report is not an object"}
    if returncode != 0:
        return {**failure, "reason": "mutation runner exited nonzero; its report is not accepted as passing evidence"}
    if report.get("schema") != MUTATION_REPORT_SCHEMA:
        return {
            **failure,
            "report_schema": report.get("schema") if isinstance(report.get("schema"), str) else "invalid",
            "reason": "only the yone.q0.mutation-campaign.v2 multi-target report schema is accepted; historical fixed-core reports remain readable but fail closed and are not current evidence",
        }
    try:
        # The mutation runner owns the strict manifest/outcome validator. Reuse
        # it rather than maintaining a second, weaker report contract here.
        q0_mutation.validate_report(report)
    except (ValueError, TypeError, KeyError, AttributeError) as error:
        return {**failure, "reason": f"mutation report failed strict v2 validation: {error}"}
    if _contains_public_key(report, MUTATION_RAW_PUBLIC_KEYS):
        return {**failure, "reason": "mutation report contains a forbidden raw command/diagnostic field"}
    if _contains_absolute_path(report):
        return {**failure, "reason": "mutation report contains an absolute local path"}
    baseline = report["baseline"]
    targets = report["targets"]
    summary = report["summary"]
    outcomes = {item["id"]: item["outcome"] for item in report["mutants"]}
    by_crate: dict[str, dict[str, int]] = {}
    for mutant in q0_mutation.MUTANTS:
        row = by_crate.setdefault(mutant.crate, {
            "baseline_tests": 0, "selected_mutants": 0,
            "killed": 0, "survived": 0, "invalid_compile": 0,
        })
        outcome = outcomes[mutant.id]
        row["selected_mutants"] += 1
        row[outcome] += 1
    for target in targets:
        by_crate[target["crate"]]["baseline_tests"] = target["baseline_tests"]
    # The crate order follows the reviewed manifest; keep report insertion
    # order deterministic and independent of hash order.
    sufficiency_ok = (
        summary["all_selected_killed"]
        and summary["survived"] == 0
        and summary["invalid_compile"] == 0
        and summary["error"] == 0
        and summary["killed"] == summary["selected"] == len(report["mutants"])
    )
    gate = {
        **failure,
        "status": "pass" if sufficiency_ok else "fail",
        "baseline_tests_passed": baseline["tests_passed"],
        "baseline_tests_failed": baseline["tests_failed"],
        "baselines": [
            {
                "crate": suite["crate"], "path": suite["path"],
                "tests_passed": suite["tests_passed"], "tests_failed": suite["tests_failed"],
            }
            for suite in baseline["suites"]
        ],
        "selected_mutants": summary["selected"],
        "killed": summary["killed"],
        "survived": summary["survived"],
        "invalid_compile": summary["invalid_compile"],
        "runner_errors": summary["error"],
        "detection_percent": summary["detection_percent"],
        "all_selected_killed": summary["all_selected_killed"],
        "by_crate": by_crate,
        "report_status": report["status"],
        "scope": (
            f"{summary['selected']} reviewed semantic mutations across production sources in "
            f"{', '.join(by_crate)}; each was compiled and run once against its package's existing offline tests "
            "in a fresh isolated workspace. This is selected-only sensitivity evidence, not a whole-program "
            "mutation score, enforced threshold or CI."
        ),
        "note": (
            "invalid_compile outcomes are reported separately and never counted as killed; "
            "nonzero runner errors abort without a report and survived or invalid mutants cannot pass this gate"
        ),
    }
    if not sufficiency_ok:
        gate["reason"] = (
            "campaign did not kill every selected mutant: "
            f"survived={summary['survived']}, invalid_compile={summary['invalid_compile']}; "
            "compile failures and survived mutants are not kills"
        )
    return gate

MUTATION_VOLATILE_MUTANT_FIELDS = frozenset({"elapsed_seconds"})


def normalize_mutation_report(value: object, *, inside_mutants: bool = False) -> object:
    """Strip only the measured duration of a mutant; keep everything else."""
    if isinstance(value, dict):
        return {
            key: normalize_mutation_report(item, inside_mutants=(key == "mutants"))
            for key, item in value.items()
            if not (inside_mutants and key in MUTATION_VOLATILE_MUTANT_FIELDS)
        }
    if isinstance(value, list):
        return [normalize_mutation_report(item, inside_mutants=inside_mutants) for item in value]
    return value


def compare_mutation_reports(fresh: object, reference: object) -> tuple[bool, list[str]]:
    """Compare a fresh campaign with the checked-in reference.

    Only the per-mutant duration is volatile. Every id, outcome, phase,
    baseline count and total is compared verbatim, so a materially different
    campaign can never pass by being compared with itself.
    """
    differences = report_differences(
        normalize_mutation_report(fresh), normalize_mutation_report(reference)
    )
    return not differences, differences


def internal_log(message: str) -> None:
    """Write an internal diagnostic to stderr.

    Internal diagnostics may carry local absolute paths; the committable
    report never does. The two channels are kept apart on purpose.
    """
    sys.stderr.write(f"[q0-report internal] {message}\n")


def redact_local_paths(text: str) -> str:
    """Replace local absolute paths with a placeholder for committable output.

    A path is not a single whitespace-delimited token: quoted paths and
    unquoted paths whose components contain spaces must be removed as a whole,
    otherwise the tail of the path (which can itself identify a private
    directory or fixture) leaks into the report. Only path spans are replaced;
    surrounding diagnostics, relative paths, counts and error types are kept.
    """
    pieces: list[str] = []
    position = 0
    for match in LOCAL_ABSOLUTE_PATH_RE.finditer(text):
        start = match.start()
        if start < position:
            continue
        quote = text[start - 1] if start > 0 and text[start - 1] in "\"'\x60" else ""
        if quote:
            closing = text.find(quote, start)
            end = closing if closing != -1 else len(text)
        else:
            end = start
            while end < len(text):
                char = text[end]
                if char in "\r\n\"'\x60;,()[]{}<>|:":
                    break
                if char == "\t":
                    break
                if char == " ":
                    rest = text[end + 1:]
                    # A single space may belong to the path (for example
                    # "/private/tmp/test run/NESTED/x.rs"). Stop when the next
                    # word begins ordinary diagnostic prose instead.
                    word = rest.split(None, 1)[0].rstrip(":,;.()[]").lower() if rest.strip() else ""
                    if not word or word in {
                        "at", "in", "on", "for", "from", "with", "during", "while",
                        "after", "before", "because", "line", "column", "expected",
                        "found", "error", "warning", "failed", "panicked", "cannot",
                        "see", "exit", "status", "when", "try", "and", "or",
                    }:
                        break
                end += 1
            while end > start and text[end - 1].isspace():
                end -= 1
        pieces.append(text[position:start])
        pieces.append("<local-path>")
        position = end
    pieces.append(text[position:])
    return "".join(pieces)


def redact_local_paths_in(value: object) -> object:
    """Return a copy of a structure with every local absolute path redacted."""
    if isinstance(value, dict):
        return {key: redact_local_paths_in(item) for key, item in value.items()}
    if isinstance(value, list):
        return [redact_local_paths_in(item) for item in value]
    if isinstance(value, str):
        return redact_local_paths(value)
    return value


def redact_report_paths(report: dict) -> dict:
    """Return the report with every local absolute path redacted."""
    redacted = redact_local_paths_in(report)
    return redacted if isinstance(redacted, dict) else report


def logical_artifact_path(path: Path) -> str:
    """Return the committable logical path of a local artifact.

    A path inside the repository is recorded relative to the repository root;
    anything outside is recorded by file name only. A local absolute path is
    never written into the committable report.
    """
    candidate = Path(path)
    try:
        resolved = candidate.resolve()
    except OSError:
        resolved = candidate
    try:
        return resolved.relative_to(ROOT).as_posix()
    except ValueError:
        return candidate.name or "artifact"


def logical_given_path(path: Path) -> str:
    """Return the path as it was handed in, without resolving symlinks.

    A rejection message must name the artifact the caller actually passed,
    not only the file it points at.
    """
    candidate = Path(path)
    absolute = candidate if candidate.is_absolute() else (ROOT / candidate)
    try:
        return absolute.relative_to(ROOT).as_posix()
    except ValueError:
        return candidate.name or "artifact"


def same_file(left: Path, right: Path) -> bool:
    """True when two paths denote one file, symlink and hardlink aliases included."""
    try:
        if Path(left).resolve() == Path(right).resolve():
            return True
    except OSError:
        pass
    try:
        left_stat = Path(left).stat()
        right_stat = Path(right).stat()
    except OSError:
        return False
    return (left_stat.st_dev, left_stat.st_ino) == (right_stat.st_dev, right_stat.st_ino)


def mutation_reference_alias_reason(reference: Path, candidate: Path) -> str | None:
    """Explain why the candidate artifact is the reference itself, else None.

    A report compared with itself always matches, so an alias of the reference
    (the same path, a symlink, a hardlink or an identical realpath) can never
    be accepted as this round's fresh evidence.
    """
    kinds: list[str] = []
    try:
        if Path(reference).resolve() == Path(candidate).resolve():
            kinds.append("identical realpath")
    except OSError:
        pass
    try:
        reference_stat = Path(reference).stat()
        candidate_stat = Path(candidate).stat()
        if (reference_stat.st_dev, reference_stat.st_ino) == (candidate_stat.st_dev, candidate_stat.st_ino):
            kinds.append("identical inode")
    except OSError:
        pass
    if not kinds:
        return None
    return (
        "the fresh mutation report must not be the checked-in reference itself: "
        f"{logical_given_path(candidate)} and {logical_artifact_path(reference)} "
        "are the same file (alias: " + ", ".join(kinds) + ")"
    )


def mutation_run_marker_for(artifact: Path) -> Path | None:
    """Locate the marker that records when this round started, if there is one.

    The verification entry writes the marker next to the artifact it produces;
    an explicit marker may also be named in the environment.
    """
    explicit = os.environ.get("YONE_MUTATION_RUN_MARKER")
    if explicit:
        marker = Path(explicit)
        return marker if marker.is_file() else None
    sibling = Path(artifact).parent / MUTATION_RUN_MARKER_NAME
    return sibling if sibling.is_file() else None


def stale_artifact_reason(artifact: Path) -> str | None:
    """Explain why the artifact is a leftover from an earlier round, else None."""
    marker = mutation_run_marker_for(artifact)
    if marker is None:
        return None
    try:
        produced = Path(artifact).stat().st_mtime
        started = marker.stat().st_mtime
    except OSError:
        return None
    if produced >= started:
        return None
    return (
        "the fresh mutation report predates this round's run marker and is a leftover "
        "from an earlier run, not this round's result"
    )


MUTATION_HANDOFF_NAME = "mutation-handoff.json"
MUTATION_HANDOFF_SCHEMA = "yone.q0.mutation-handoff.v1"


def mutation_handoff_for(artifact: Path) -> Path | None:
    """Locate the handoff credential explicitly supplied for this invocation.

    A credential merely sitting next to an artifact is part of the same old
    directory and is never an explicit handoff for the current run.
    """
    explicit = os.environ.get("YONE_MUTATION_HANDOFF")
    if explicit:
        path = Path(explicit)
        return path if path.is_file() else None
    return None


def mutation_handoff_reason(artifact: Path, raw: bytes) -> str | None:
    """Explain why an artifact is not this round's evidence, else None.

    Only a handoff credential written by the current strict entry can turn an
    artifact into this round's result. A file that merely exists, sits next to
    an old marker, has a plausible timestamp or happens to equal the checked-in
    reference is an external review, never this round's evidence.
    """
    handoff = mutation_handoff_for(artifact)
    if handoff is None:
        return (
            "no handoff credential accompanies the artifact; an externally supplied file "
            "is an external review, not this round's result"
        )
    try:
        record = json.loads(handoff.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        return f"the handoff credential could not be read: {exc}"
    if not isinstance(record, dict) or record.get("schema") != MUTATION_HANDOFF_SCHEMA:
        return "the handoff credential has an unexpected schema"
    if record.get("campaign_status") != "passed":
        return "the handoff credential does not report a passed campaign"
    credential_artifact = record.get("artifact")
    if not isinstance(credential_artifact, str) or not credential_artifact or credential_artifact != Path(artifact).name:
        return "the handoff credential does not describe this artifact"
    if record.get("artifact_sha256") != hashlib.sha256(raw).hexdigest():
        return "the handoff credential does not describe this artifact"
    run_id = os.environ.get("YONE_MUTATION_RUN_ID")
    if not isinstance(run_id, str) or not run_id.strip():
        return "no current run identity is present; the handoff cannot credit this artifact to this invocation"
    credential_run_id = record.get("run_id")
    if not isinstance(credential_run_id, str) or not credential_run_id.strip():
        return "the handoff credential has no run identity"
    if credential_run_id != run_id:
        return "the handoff credential belongs to a different run"
    return None


def mutation_smoke_gate(
    env: dict[str, str], new_report_path: str | os.PathLike[str] | None = None
) -> dict:
    """Audit the selected mutation campaign against the checked-in reference.

    The fresh artifact and the reference are always two different files: the
    fresh artifact is produced by this round, the reference is the version
    controlled baseline. A missing fresh artifact fails the gate instead of
    silently reusing the reference, and an artifact that turns out to be an
    alias of the reference (the same path, a symlink, a hardlink or an
    identical realpath) is rejected before it is read or generated.
    """
    script = ROOT / "scripts" / "q0_mutation.py"
    checked_in = ROOT / MUTATION_REFERENCE_RELPATH
    if new_report_path is None:
        new_report_path = os.environ.get("YONE_MUTATION_REPORT_PATH")
    source = "campaign_run" if not new_report_path else "fresh_artifact"
    path: Path | None = None

    def rejected(reason: str, **extra: object) -> dict:
        """Build a failed gate that records no local absolute path."""
        external = new_report_path is not None
        gate: dict = {
            "id": MUTATION_GATE_ID, "status": "fail", "exit_code": 0,
            "reason": reason,
            "new_report_source": "rejected_artifact" if external else "campaign_run",
            "evidence_origin": "rejected_artifact" if external else "failed_this_invocation",
            "reference_path": logical_artifact_path(checked_in),
        }
        if path is not None:
            gate["new_report_logical_path"] = logical_artifact_path(path)
        gate.update(extra)
        return redact_local_paths_in(gate)

    if new_report_path:
        path = Path(new_report_path)
        if not path.is_absolute():
            path = ROOT / path
        # An alias of the reference is refused before the artifact is read:
        # a report compared with itself always matches and is never evidence.
        alias = mutation_reference_alias_reason(checked_in, path)
        if alias is not None:
            internal_log(alias)
            return rejected(alias)
        stale = stale_artifact_reason(path)
        if stale is not None:
            internal_log(stale)
            return rejected(stale)
        rc, output = 0, ""
        try:
            raw = path.read_bytes()
            report = json.loads(raw.decode("utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            internal_log(f"the fresh mutation report could not be read: {exc}")
            return rejected(
                "the fresh mutation report is missing or invalid "
                f"({type(exc).__name__}); this round produced no usable artifact"
            )
        fresh_sha256 = hashlib.sha256(raw).hexdigest()
        handoff_problem = mutation_handoff_reason(path, raw)
        if handoff_problem is not None:
            internal_log(handoff_problem)
            gate = {
                "id": MUTATION_GATE_ID, "status": "unverified", "exit_code": 0,
                "reason": handoff_problem,
                "new_report_source": "external_review",
                "evidence_origin": "external_review",
                "new_report_logical_path": logical_artifact_path(path),
                "new_report_sha256": fresh_sha256,
                "reference_path": logical_artifact_path(checked_in),
            }
            return redact_local_paths_in(gate)
    else:
        with tempfile.TemporaryDirectory(prefix="yone-q0-mutation-") as temporary:
            path = Path(temporary) / "smoke.json"
            # The alias check runs before the campaign generates anything.
            alias = mutation_reference_alias_reason(checked_in, path)
            if alias is not None:
                internal_log(alias)
                return rejected(alias)
            # The nested campaign stages its own workspace and target. Never inherit
            # an outer test target: that would falsify its owned-target provenance.
            nested_env = dict(env)
            nested_env.pop("CARGO_TARGET_DIR", None)
            rc, output = run_combined([sys.executable, "-B", str(script), "--output", str(path)], nested_env)
            try:
                raw = path.read_bytes()
                report = json.loads(raw.decode("utf-8"))
            except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
                internal_log(f"the mutation campaign produced no usable report: {exc}")
                internal_log(output[-4000:])
                return rejected(
                    "the mutation campaign produced no usable report "
                    f"({type(exc).__name__}); this round produced no artifact",
                    exit_code=rc, output_tail=redact_local_paths(output[-4000:]),
                )
            fresh_sha256 = hashlib.sha256(raw).hexdigest()
    try:
        reference_raw = checked_in.read_bytes()
        reference = json.loads(reference_raw.decode("utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        internal_log(f"the checked-in mutation reference could not be read: {exc}")
        return rejected(
            "the checked-in mutation reference is missing or invalid "
            f"({type(exc).__name__})", exit_code=rc,
        )
    gate = summarize_mutation_run(rc, report)
    # Only logical paths, the source and the artifact digests are recorded: a
    # local absolute path never belongs in the committable report.
    gate["new_report_logical_path"] = logical_artifact_path(path)
    gate["new_report_source"] = source
    gate["new_report_status"] = report.get("status") if isinstance(report, dict) else None
    gate["new_report_sha256"] = fresh_sha256
    gate["reference_path"] = logical_artifact_path(checked_in)
    gate["reference_sha256"] = hashlib.sha256(reference_raw).hexdigest()
    gate["reference_status"] = reference.get("status") if isinstance(reference, dict) else None
    if gate["status"] == "pass":
        equal, differences = compare_mutation_reports(report, reference)
        gate["matches_checked_in_report"] = equal
        if not equal:
            gate["status"] = "fail"
            gate["evidence_origin"] = "rejected_artifact" if new_report_path is not None else "failed_this_invocation"
            gate["reason"] = (
                "the fresh mutation report differs from the unchanged checked-in reference at "
                + ", ".join(differences[:8])
            )
        else:
            gate["evidence_origin"] = "current_run"
    else:
        gate["evidence_origin"] = "rejected_artifact" if new_report_path is not None else "failed_this_invocation"
        gate["output_tail"] = redact_local_paths(output[-4000:])
        internal_log(output[-4000:])
    return redact_local_paths_in(gate)


FUZZ_PUBLIC_LIMITS = {
    "default_rounds": 256, "max_rounds": 4096, "default_max_bytes": 8192,
    "max_generated_bytes": 65536, "probe_request_bytes": 1048576,
}
FUZZ_FORBIDDEN_PUBLIC_KEYS = frozenset({
    "command", "build_command", "argv", "failure_detail", "raw_stdout", "raw_stderr",
    "stdout", "stderr", "output", "input_hex", "original_hex", "minimized_hex",
    "raw_payload", "replay_payload", "environment",
})
REPORT_RAW_PUBLIC_KEYS = FUZZ_FORBIDDEN_PUBLIC_KEYS - {"environment"}
MUTATION_RAW_PUBLIC_KEYS = REPORT_RAW_PUBLIC_KEYS
PUBLIC_ABSOLUTE_PATH_RE = re.compile(r"/Users/|/home/|/root/|/private/|/var/folders/|/tmp/|[A-Za-z]:[\\/]|\\Users\\")


def _contains_public_key(value: object, forbidden: frozenset[str]) -> bool:
    if isinstance(value, dict):
        return any(key in forbidden or _contains_public_key(item, forbidden) for key, item in value.items())
    if isinstance(value, list):
        return any(_contains_public_key(item, forbidden) for item in value)
    return False


def _contains_absolute_path(value: object) -> bool:
    if isinstance(value, dict):
        return any(_contains_absolute_path(item) for item in value.values())
    if isinstance(value, list):
        return any(_contains_absolute_path(item) for item in value)
    return isinstance(value, str) and bool(PUBLIC_ABSOLUTE_PATH_RE.search(value))


FUZZ_FAILURE_CATEGORIES = frozenset(("rust_panic", "nonzero_exit", "timeout", "protocol_anomaly"))
FUZZ_TIMEOUT_STAGES = frozenset((
    "startup_readiness_write", "startup_readiness_read", "request_write", "request_read",
))
FUZZ_FINDING_REDUCTION_KEYS = frozenset((
    "complete", "one_minimal_byte_deletion", "reason", "line_phase_complete",
    "byte_phase_complete", "attempt_budget", "fresh_predicate_evaluations", "cache_hits",
    "reproduction_match_scope",
    "original_reproduced_in_fresh_process", "minimized_reproduced_in_fresh_process",
    "original_fresh_category_match", "original_fresh_timeout_stage_match",
    "minimized_fresh_category_match", "minimized_fresh_timeout_stage_match",
    "original_fresh_category", "minimized_fresh_category",
    "original_fresh_timeout_stage", "minimized_fresh_timeout_stage",
))
FUZZ_REPRODUCTION_MATCH_SCOPES = frozenset((
    "category_and_timeout_stage", "category_only", "category_only_legacy",
))


def _summarize_fuzz_finding_failure(returncode: int, report: dict) -> dict:
    """Retain only sanitized, checkable finding facts when the fuzz gate is red."""
    issues: list[str] = []
    if report.get("outcome") != "finding_observed":
        issues.append("outcome")
    category = report.get("failure_category")
    if not isinstance(category, str) or category not in FUZZ_FAILURE_CATEGORIES:
        category = None
        issues.append("failure_category")
    def bounded_int(name: str, low: int, high: int) -> int | None:
        value = report.get(name)
        if type(value) is not int or not low <= value <= high:
            issues.append(name)
            return None
        return value
    round_number = bounded_int("round", 1, 4096)
    rounds_requested = bounded_int("rounds_requested", 1, 4096)
    rounds_completed = bounded_int("rounds_completed", 0, 4096)
    seed = bounded_int("seed", 0, 0xFFFF_FFFF_FFFF_FFFF)
    max_bytes = bounded_int("max_bytes", 1, 65536)
    original_length = bounded_int("original_length", 0, 65536)
    minimized_length = bounded_int("minimized_length", 0, 65536)
    if None not in (round_number, rounds_requested, rounds_completed) and not (
        round_number <= rounds_requested and rounds_completed == round_number - 1
    ):
        issues.append("round_counts")
    if None not in (original_length, minimized_length) and minimized_length > original_length:
        issues.append("minimized_length")
    timeout_seconds = report.get("timeout_seconds")
    if (isinstance(timeout_seconds, bool) or not isinstance(timeout_seconds, (int, float))
            or not isinstance(timeout_seconds, (int, float)) or timeout_seconds != timeout_seconds
            or not 0 < float(timeout_seconds) <= 30.0):
        issues.append("timeout_seconds")
        timeout_seconds = None
    else:
        timeout_seconds = float(timeout_seconds)
    digest_pattern = re.compile(r"[0-9a-f]{64}")
    digests: dict[str, str | None] = {}
    for name in ("original_sha256", "minimized_sha256"):
        value = report.get(name)
        if not isinstance(value, str) or digest_pattern.fullmatch(value) is None:
            issues.append(name)
            digests[name] = None
        else:
            digests[name] = value
    timeout_stage = report.get("timeout_stage")
    if category == "timeout":
        if not isinstance(timeout_stage, str) or timeout_stage not in FUZZ_TIMEOUT_STAGES:
            issues.append("timeout_stage")
            timeout_stage = timeout_stage if isinstance(timeout_stage, str) and timeout_stage in FUZZ_TIMEOUT_STAGES else None
    elif timeout_stage is not None:
        issues.append("timeout_stage")
        timeout_stage = None
    reduction: dict[str, object] = {}
    raw_reduction = report.get("reduction")
    if isinstance(raw_reduction, dict):
        for key, value in raw_reduction.items():
            if key not in FUZZ_FINDING_REDUCTION_KEYS:
                continue
            if key in {"complete", "one_minimal_byte_deletion", "line_phase_complete",
                       "byte_phase_complete", "original_reproduced_in_fresh_process",
                       "minimized_reproduced_in_fresh_process"}:
                if type(value) is bool:
                    reduction[key] = value
            elif key in {"attempt_budget", "fresh_predicate_evaluations", "cache_hits"}:
                if type(value) is int and 0 <= value <= 4096:
                    reduction[key] = value
            elif key in {"original_fresh_category", "minimized_fresh_category"}:
                if value is None or (isinstance(value, str) and value in FUZZ_FAILURE_CATEGORIES):
                    reduction[key] = value
            elif key in {"original_fresh_timeout_stage", "minimized_fresh_timeout_stage"}:
                if value is None or (isinstance(value, str) and value in FUZZ_TIMEOUT_STAGES):
                    reduction[key] = value
            elif key in {"original_fresh_category_match", "minimized_fresh_category_match"}:
                if type(value) is bool:
                    reduction[key] = value
            elif key in {"original_fresh_timeout_stage_match", "minimized_fresh_timeout_stage_match"}:
                if value is None or type(value) is bool:
                    reduction[key] = value
            elif key == "reproduction_match_scope":
                if isinstance(value, str) and value in FUZZ_REPRODUCTION_MATCH_SCOPES:
                    reduction[key] = value
            elif key == "reason" and isinstance(value, str) and len(value) <= 128 and re.fullmatch(r"[a-z0-9_]+", value):
                reduction[key] = value
    fresh: dict[str, object] = {}
    raw_fresh = report.get("fresh_process_reproduction")
    if isinstance(raw_fresh, dict):
        for key in ("original_reproduced_in_fresh_process", "minimized_reproduced_in_fresh_process"):
            value = raw_fresh.get(key)
            if type(value) is bool:
                fresh[key] = value
        for key in ("original_fresh_category", "minimized_fresh_category"):
            value = raw_fresh.get(key)
            if value is None or (isinstance(value, str) and value in FUZZ_FAILURE_CATEGORIES):
                fresh[key] = value
        for key in ("original_fresh_timeout_stage", "minimized_fresh_timeout_stage"):
            value = raw_fresh.get(key)
            if value is None or (isinstance(value, str) and value in FUZZ_TIMEOUT_STAGES):
                fresh[key] = value
        for key in ("original_fresh_category_match", "minimized_fresh_category_match"):
            value = raw_fresh.get(key)
            if type(value) is bool:
                fresh[key] = value
        for key in ("original_fresh_timeout_stage_match", "minimized_fresh_timeout_stage_match"):
            value = raw_fresh.get(key)
            if value is None or type(value) is bool:
                fresh[key] = value
        value = raw_fresh.get("reproduction_match_scope")
        if isinstance(value, str) and value in FUZZ_REPRODUCTION_MATCH_SCOPES:
            fresh["reproduction_match_scope"] = value
    reason = "bounded fuzz run reported a finding; sanitized diagnostics retained from the public report"
    if issues:
        reason += "; malformed or missing public fields: " + ", ".join(sorted(set(issues)))
    return {
        "status": "fail",
        "exit_code": returncode,
        "outcome": "finding_observed" if report.get("outcome") == "finding_observed" else "unknown",
        "reason": reason,
        "failure_category": category,
        "round": round_number,
        "rounds_requested": rounds_requested,
        "rounds_completed": rounds_completed,
        "seed": seed,
        "max_bytes": max_bytes,
        "timeout_seconds": timeout_seconds,
        "timeout_stage": timeout_stage,
        "original_length": original_length,
        "minimized_length": minimized_length,
        **digests,
        "reduction": reduction,
        "fresh_process_reproduction": fresh,
    }


def summarize_fuzz_run(returncode: int, report: object) -> dict:
    if not isinstance(report, dict):
        return {"status": "fail", "exit_code": returncode, "reason": "fuzz report is not a JSON object"}
    if returncode != 0:
        if report.get("kind") == "finding" and report.get("schema") == FUZZ_REPORT_SCHEMA:
            return _summarize_fuzz_finding_failure(returncode, report)
        return {
            "status": "fail",
            "exit_code": returncode,
            "outcome": report.get("outcome", "unknown"),
            "failure_category": report.get("failure_category") if report.get("kind") == "replay" else None,
            "reason": "bounded fuzz run reported a finding or failed",
        }
    try:
        stats = report["statistics"]
        responses = stats["responses"]
        mutations = stats["mutation_kind_counts"]
        not_proven = report["not_proven"]
        answer = responses["ok"]
        valid = (
            set(report) == {
                "schema", "kind", "outcome", "seed", "rounds_requested", "rounds_completed",
                "max_bytes", "timeout_seconds", "failures", "limits", "probe_origin",
                "probe_provenance", "not_proven", "disclaimer", "statistics",
            }
            and not _contains_absolute_path(report)
            and report.get("schema") == FUZZ_REPORT_SCHEMA
            and report.get("kind") == "bounded_run"
            and report.get("outcome") == "no_findings_observed"
            and type(report.get("seed")) is int and report["seed"] == 0x594F4E45
            and type(report.get("rounds_requested")) is int and report["rounds_requested"] == 256
            and type(report.get("rounds_completed")) is int and report["rounds_completed"] == 256
            and type(report.get("max_bytes")) is int and report["max_bytes"] == 8192
            and type(report.get("timeout_seconds")) is float and report["timeout_seconds"] == 2.0
            and report.get("failures") == []
            and report.get("limits") == FUZZ_PUBLIC_LIMITS
            and report.get("probe_origin") == "trusted_local_build"
            and isinstance(report.get("probe_provenance"), str) and bool(report["probe_provenance"].strip())
            and not _contains_public_key(report, FUZZ_FORBIDDEN_PUBLIC_KEYS)
            and isinstance(responses, dict) and set(responses) == {"ok", "err", "invalid_utf8"}
            and all(type(value) is int and value >= 0 for value in responses.values())
            and answer > 0 and sum(responses.values()) == 256
            and isinstance(mutations, dict) and set(mutations) == {"byte", "line", "structured", "truncate", "unicode_boundary"}
            and all(type(value) is int and value > 0 for value in mutations.values())
            and type(stats.get("min_generated_bytes")) is int and type(stats.get("max_generated_bytes")) is int
            and 0 <= stats["min_generated_bytes"] <= stats["max_generated_bytes"] <= 8192
            and isinstance(not_proven, list) and bool(not_proven)
            and all(isinstance(item, str) and bool(item.strip()) for item in not_proven)
            and isinstance(report.get("disclaimer"), str)
            and "NOT proof" in report["disclaimer"]
        )
        summary = {
            "seed": report.get("seed"),
            "rounds_completed": report.get("rounds_completed"),
            "max_bytes": report.get("max_bytes"),
            "outcome": report.get("outcome"),
            "probe_origin": report.get("probe_origin"),
            "responses": responses,
            "mutation_kind_counts": mutations,
        }
    except (KeyError, TypeError, ValueError, AttributeError) as exc:
        return {"status": "fail", "exit_code": returncode, "reason": f"malformed fuzz report: {exc}"}
    summary["status"] = "pass" if valid else "fail"
    if not valid:
        summary["reason"] = "fuzz report did not satisfy the expected clean public schema, provenance, bounds and counts"
    return summary


def fuzz_smoke_gate(env: dict[str, str]) -> dict:
    script = ROOT / "scripts" / "q0_fuzz.py"
    checked_in = ROOT / "reports" / "fuzz-smoke.json"
    with tempfile.TemporaryDirectory(prefix="yone-q0-fuzz-") as temporary:
        path = Path(temporary) / "smoke.json"
        rc, output = run_combined([sys.executable, str(script), "--rounds", "256", "--output", str(path)], env)
        try:
            report = json.loads(path.read_text(encoding="utf-8"))
            checked_in_report = json.loads(checked_in.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            return {"id": "bounded-config-fuzz-smoke", "status": "fail", "exit_code": rc, "reason": f"missing or invalid smoke report: {exc}", "output_tail": output[-4000:]}
    gate = {"id": "bounded-config-fuzz-smoke", **summarize_fuzz_run(rc, report)}
    gate["scope"] = "one fixed-seed bounded parser campaign; clean means no listed oracle failure was observed, not absence of defects or coverage"
    if gate["status"] == "pass":
        equal, differences = compare_reports(report, checked_in_report)
        gate["matches_checked_in_report"] = equal
        if not equal:
            gate["status"] = "fail"
            gate["reason"] = "fresh fuzz report differs from checked-in reports/fuzz-smoke.json at " + ", ".join(differences[:8])
    if gate["status"] != "pass":
        gate["output_tail"] = output[-4000:]
    return gate


def summarize_semantic_run(returncode: int, report: object, *, expected_rounds: int = 64) -> dict:
    if not isinstance(report, dict):
        return {"status": "fail", "exit_code": returncode, "reason": "semantic report is not a JSON object"}
    if returncode != 0:
        return {"id": "bounded-semantic-config-fuzz-smoke", "status": "fail", "exit_code": returncode, "reason": "bounded semantic oracle campaign failed or reported a finding"}
    expected_keys = {
        "schema", "generator", "oracle", "status", "seed", "configs", "requests",
        "timeout_seconds", "bounded", "scope", "limitations",
    }
    try:
        valid = (
            set(report) == expected_keys
            and not _contains_public_key(report, REPORT_RAW_PUBLIC_KEYS)
            and not _contains_absolute_path(report)
            and report.get("schema") == SEMANTIC_REPORT_SCHEMA
            and report.get("generator") == SEMANTIC_GENERATOR
            and report.get("oracle") == "independent-structured-policy-v1"
            and report.get("status") == "no-findings-observed"
            and type(report.get("seed")) is int and report["seed"] == SEMANTIC_DEFAULT_SEED
            and type(report.get("configs")) is int and 0 < report["configs"] == expected_rounds <= 4096
            and type(report.get("requests")) is int and report["requests"] > report["configs"]
            and type(report.get("timeout_seconds")) is float and report["timeout_seconds"] == 10.0
            and report.get("bounded") is True
            and report.get("scope") == SEMANTIC_SCOPE
            and report.get("limitations") == list(SEMANTIC_LIMITATIONS)
        )
    except (TypeError, KeyError, AttributeError):
        return {"id": "bounded-semantic-config-fuzz-smoke", "status": "fail", "exit_code": returncode, "reason": "malformed semantic report"}
    summary = {"id": "bounded-semantic-config-fuzz-smoke", "status": "pass" if valid else "fail",
               "seed": report.get("seed"), "configs": report.get("configs"),
               "requests": report.get("requests"),
               "scope": "one fixed-seed bounded valid-config normalization and decision-oracle campaign; no finding is not proof of absence or measured coverage"}
    if not valid:
        summary["reason"] = "semantic report did not satisfy the strict clean schema, seed, bounds and oracle requirements"
    return summary


def semantic_smoke_gate(env: dict[str, str]) -> dict:
    script = ROOT / "scripts" / "q0_semantic_fuzz.py"
    checked_in = ROOT / "reports" / "semantic-fuzz.json"
    with tempfile.TemporaryDirectory(prefix="yone-q0-semantic-") as temporary:
        path = Path(temporary) / "smoke.json"
        rc, output = run_combined([sys.executable, str(script), "--rounds", "64", "--output", str(path)], env)
        try:
            report = json.loads(path.read_text(encoding="utf-8"))
            checked_in_report = json.loads(checked_in.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            return {"id": "bounded-semantic-config-fuzz-smoke", "status": "fail", "exit_code": rc, "reason": f"missing or invalid semantic report: {exc}", "output_tail": output[-4000:]}
    gate = summarize_semantic_run(rc, report, expected_rounds=64)
    if gate["status"] == "pass":
        equal, differences = compare_reports(report, checked_in_report)
        gate["matches_checked_in_report"] = equal
        if not equal:
            gate["status"] = "fail"
            gate["reason"] = "fresh semantic report differs from checked-in reports/semantic-fuzz.json at " + ", ".join(differences[:8])
    if gate["status"] != "pass":
        gate["output_tail"] = output[-4000:]
    return gate



def summarize_interop_run(returncode: int, report: object) -> dict:
    if not isinstance(report, dict):
        return {"status": "fail", "exit_code": returncode, "reason": "interop report is not a JSON object"}
    if returncode != 0:
        return {"status": "fail", "exit_code": returncode, "reason": "bounded live interoperability check failed or reported a finding"}
    expected_keys = {
        "schema", "generated_by", "status", "case_count", "cases", "bounded",
        "scope", "peer", "production_data_plane", "limitations",
    }
    try:
        valid = (
            set(report) == expected_keys
            and not _contains_public_key(report, REPORT_RAW_PUBLIC_KEYS)
            and not _contains_absolute_path(report)
            and report.get("schema") == INTEROP_REPORT_SCHEMA
            and report.get("generated_by") == "scripts/q0_interop.py"
            and report.get("status") == "no-findings-observed"
            and type(report.get("case_count")) is int and report["case_count"] == len(INTEROP_CASES)
            and report.get("cases") == [{"id": name, "status": "pass"} for name in INTEROP_CASES]
            and report.get("bounded") is True
            and report.get("scope") == INTEROP_SCOPE
            and report.get("peer") == INTEROP_PEER
            and report.get("production_data_plane") == INTEROP_PRODUCTION_DATA_PLANE
            and report.get("limitations") == list(INTEROP_LIMITATIONS)
        )
    except (TypeError, KeyError, AttributeError):
        return {"id": "bounded-live-independent-peer-smoke", "status": "fail", "exit_code": returncode, "reason": "malformed interoperability report"}
    summary = {"id": "bounded-live-independent-peer-smoke", "status": "pass" if valid else "fail",
               "case_count": len(INTEROP_CASES),
               "scope": "four bounded loopback cases through the standalone runtime example and independent Python fixtures; no finding is not proof of absence, remote protocol interoperability or measured coverage"}
    if not valid:
        summary["reason"] = "interop report did not satisfy the strict clean schema, case list, bounds and disclaimer requirements"
    return summary


def interop_smoke_gate(env: dict[str, str]) -> dict:
    script = ROOT / "scripts" / "q0_interop.py"
    checked_in = ROOT / "reports" / "interop-smoke.json"
    with tempfile.TemporaryDirectory(prefix="yone-q0-interop-") as temporary:
        path = Path(temporary) / "smoke.json"
        rc, output = run_combined([sys.executable, str(script), "--output", str(path)], env)
        try:
            report = json.loads(path.read_text(encoding="utf-8"))
            checked_in_report = json.loads(checked_in.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            return {"id": "bounded-live-independent-peer-smoke", "status": "fail", "exit_code": rc, "reason": f"missing or invalid interop report: {exc}", "output_tail": output[-4000:]}
    gate = summarize_interop_run(rc, report)
    if gate["status"] == "pass":
        equal, differences = compare_reports(report, checked_in_report)
        gate["matches_checked_in_report"] = equal
        if not equal:
            gate["status"] = "fail"
            gate["reason"] = "fresh interop report differs from checked-in reports/interop-smoke.json at " + ", ".join(differences[:8])
    if gate["status"] != "pass":
        gate["output_tail"] = output[-4000:]
    return gate


def summarize_corpus_run(returncode: int, report: object) -> dict:
    gate_id = "bounded-persistent-corpus-smoke"
    if not isinstance(report, dict):
        return {"id": gate_id, "status": "fail", "exit_code": returncode, "reason": "corpus report is not a JSON object"}
    if returncode != 0:
        return {"id": gate_id, "status": "fail", "exit_code": returncode, "reason": "bounded persistent-corpus campaign failed or reported a finding"}
    try:
        campaign, corpus, totals = report["campaign"], report["corpus"], report["totals"]
        scope, limits = report["scope"], report["limits"]
        expected_seeds = [
            int.from_bytes(hashlib.sha256(f"{CORPUS_BATCH_DOMAIN}:{CORPUS_DEFAULT_SEED}:{index}".encode("ascii")).digest()[:8], "big")
            for index in range(1, 9)
        ]
        valid = (
            set(report) == {
                "schema", "kind", "status", "campaign", "corpus", "totals", "findings", "errors",
                "scope", "limits", "disclaimer",
            }
            and not _contains_public_key(report, REPORT_RAW_PUBLIC_KEYS)
            and not _contains_absolute_path(report)
            and report.get("schema") == CORPUS_REPORT_SCHEMA
            and report.get("kind") == "bounded_corpus_campaign"
            and report.get("status") == "no-findings-observed"
            and report.get("findings") == []
            and report.get("errors") == []
            and isinstance(campaign, dict)
            and set(campaign) == {
                "master_seed", "batches_requested", "batches_completed", "rounds_per_batch",
                "rounds_requested", "rounds_generated", "rounds_completed", "max_bytes",
                "timeout_seconds", "batch_seeds", "batches",
            }
            and campaign.get("master_seed") == CORPUS_DEFAULT_SEED
            and campaign.get("batches_requested") == 8
            and campaign.get("batches_completed") == 8
            and campaign.get("rounds_per_batch") == 512
            and campaign.get("rounds_requested") == 4096
            and campaign.get("rounds_generated") == 4096
            and campaign.get("rounds_completed") == 4096
            and campaign.get("max_bytes") == 8192
            and campaign.get("timeout_seconds") == 2.0
            and campaign.get("batch_seeds") == expected_seeds
            and isinstance(campaign.get("batches"), list)
            and len(campaign["batches"]) == 8
            and type(corpus) is dict
            and set(corpus) == {
                "entries_replayed", "entries_passed", "entries_failed", "findings_replayed",
                "findings_reproduced", "entries_newly_persisted", "entries_capacity_skipped",
                "state_updated", "entries",
            }
            and corpus.get("entries_replayed") == 11
            and corpus.get("entries_passed") == 11
            and corpus.get("entries_failed") == 0
            and corpus.get("findings_replayed") == 0
            and corpus.get("findings_reproduced") == 0
            and corpus.get("entries_newly_persisted") == 0
            and corpus.get("entries_capacity_skipped") == 0
            and corpus.get("state_updated") is False
            and isinstance(corpus.get("entries"), list)
            and len(corpus["entries"]) == 11
            and type(totals) is dict
            and totals == {
                "generated_rounds": 4096, "corpus_entry_replays": 11,
                "stored_finding_replays": 0, "checks_total": 4107, "digest_checks": 11,
            }
            and isinstance(scope, dict)
            and set(scope) <= {
                "entry_point", "generator", "mutation_families", "failure_oracle", "coverage_measured",
                "semantic_conformance_judged", "generated_inputs", "report_policy",
            }
            and all(isinstance(scope.get(key), str) and bool(scope[key].strip()) for key in (
                "entry_point", "generator", "failure_oracle", "generated_inputs",
            ) if key in scope)
            and ("mutation_families" not in scope or (
                isinstance(scope["mutation_families"], list) and bool(scope["mutation_families"])
                and all(isinstance(item, str) and bool(item) for item in scope["mutation_families"])
            ))
            and scope.get("coverage_measured") is False
            and scope.get("semantic_conformance_judged") is False
            and isinstance(scope.get("report_policy"), str) and bool(scope["report_policy"])
            and isinstance(limits, dict)
            and set(limits) <= {"bounds", "defaults", "not_proven"}
            and all(isinstance(limits.get(key), dict) and bool(limits[key]) for key in ("bounds", "defaults") if key in limits)
            and isinstance(limits.get("not_proven"), list)
            and len(limits["not_proven"]) > 0
            and all(isinstance(item, str) and item for item in limits["not_proven"])
            and isinstance(report.get("disclaimer"), str)
            and "not proof of absence" in report["disclaimer"]
            and "does not close" in report["disclaimer"]
        )
        entry_ids = set()
        for index, entry in enumerate(corpus["entries"]):
            if not valid:
                break
            if not (
                isinstance(entry, dict)
                and set(entry) == {"id", "seed", "round", "max_bytes", "mutations", "config_hex_sha256", "config_length"}
                and isinstance(entry["id"], str) and re.fullmatch(r"gen-[0-9a-f]{16}", entry["id"])
                and entry["id"] not in entry_ids
                and type(entry["seed"]) is int and 0 <= entry["seed"] <= (1 << 64) - 1
                and type(entry["round"]) is int and 1 <= entry["round"] <= 4096
                and entry["max_bytes"] == 8192
                and isinstance(entry["mutations"], list) and 1 <= len(entry["mutations"]) <= 3
                and all(isinstance(item, str) and item for item in entry["mutations"])
                and isinstance(entry["config_hex_sha256"], str) and re.fullmatch(r"[0-9a-f]{64}", entry["config_hex_sha256"])
                and type(entry["config_length"]) is int and 0 <= entry["config_length"] <= entry["max_bytes"]
            ):
                valid = False
                break
            entry_ids.add(entry["id"])
        for index, batch in enumerate(campaign["batches"]):
            if not valid:
                break
            responses = batch.get("responses") if isinstance(batch, dict) else None
            mutations = batch.get("mutation_kind_counts") if isinstance(batch, dict) else None
            if not (
                isinstance(batch, dict)
                and set(batch) == {"batch", "seed", "rounds_completed", "responses", "mutation_kind_counts", "min_generated_bytes", "max_generated_bytes"}
                and batch["batch"] == index + 1
                and batch["seed"] == expected_seeds[index]
                and batch["rounds_completed"] == 512
                and isinstance(responses, dict) and set(responses) == CORPUS_RESPONSE_KINDS
                and all(type(value) is int and value >= 0 for value in responses.values())
                and sum(responses.values()) == 512
                and isinstance(mutations, dict) and set(mutations) == CORPUS_MUTATION_KINDS
                and all(type(value) is int and value > 0 for value in mutations.values())
                and type(batch["min_generated_bytes"]) is int and type(batch["max_generated_bytes"]) is int
                and 0 <= batch["min_generated_bytes"] <= batch["max_generated_bytes"] <= 8192
            ):
                valid = False
                break
    except (TypeError, KeyError, ValueError, AttributeError):
        return {"id": gate_id, "status": "fail", "exit_code": returncode, "reason": "malformed persistent-corpus report"}
    summary = {
        "id": gate_id, "status": "pass" if valid else "fail",
        "seed": CORPUS_DEFAULT_SEED,
        "generated_rounds": 4096, "corpus_entry_replays": 11, "checks_total": 4107,
        "scope": "one fixed-seed bounded campaign of eight derived parser batches plus eleven checked-in recipe replays; no coverage, semantic correctness, remote protocol or continuous fuzzing is tested and it is not proof of absence",
    }
    if not valid:
        summary["reason"] = "corpus report did not satisfy the strict clean schema, seed derivation, bounds, counts, sanitization or disclaimer requirements"
    return summary


def corpus_smoke_gate(env: dict[str, str]) -> dict:
    script = ROOT / "scripts" / "q0_corpus_fuzz.py"
    checked_in = ROOT / "reports" / "corpus-fuzz.json"
    with tempfile.TemporaryDirectory(prefix="yone-q0-corpus-") as temporary:
        path = Path(temporary) / "smoke.json"
        rc, output = run_combined([sys.executable, "-B", str(script), "--output", str(path)], env)
        try:
            report = json.loads(path.read_text(encoding="utf-8"))
            checked_in_report = json.loads(checked_in.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            return {"id": "bounded-persistent-corpus-smoke", "status": "fail", "exit_code": rc, "reason": f"missing or invalid corpus report: {exc}", "output_tail": output[-4000:]}
    gate = summarize_corpus_run(rc, report)
    if gate["status"] == "pass":
        equal, differences = compare_reports(report, checked_in_report)
        gate["matches_checked_in_report"] = equal
        if not equal:
            gate["status"] = "fail"
            gate["reason"] = "fresh deterministic corpus report differs from the checked-in reports/corpus-fuzz.json at " + ", ".join(differences[:8])
    else:
        gate["output_tail"] = output[-4000:]
    return gate


def _audit_coverage_scope(scope: str, entry: object, kind: str, prefix: str, root: Path, issues: list[str]) -> tuple[list[dict], bool]:
    """Validate one per-file raw src scope and return normalized counters."""
    label = f"scope {scope}"
    if not isinstance(entry, dict):
        issues.append(f"{label} is not an object")
        return [], False
    expected_keys = {"kind", "source_prefix", "file_count", "summary", "files"}
    if set(entry) != expected_keys:
        issues.append(f"{label} keys differ from the expected measured-scope schema")
    if entry.get("kind") != kind:
        issues.append(f"{label} has wrong kind")
    if entry.get("source_prefix") != prefix:
        issues.append(f"{label} has wrong source prefix")
    files = entry.get("files")
    if not isinstance(files, list) or not files:
        issues.append(f"{label} has no measured files")
        return [], False
    normalized = []
    paths = []
    complete = True
    for item in files:
        if (
            not isinstance(item, dict)
            or set(item) != {"path", "sha256", "bytes", "summary"}
            or not isinstance(item.get("path"), str)
            or not isinstance(item.get("sha256"), str)
            or re.fullmatch(r"[0-9a-f]{64}", item["sha256"]) is None
            or type(item.get("bytes")) is not int
        ):
            issues.append(f"{label} contains a malformed file row")
            complete = False
            continue
        relative = item["path"]
        paths.append(relative)
        if not relative.endswith(".rs") or not relative.startswith(prefix + "/") or q0_coverage.classify_source(str(root / relative), root) != (scope, relative):
            issues.append(f"{label} file path does not classify into its own workspace source prefix")
            complete = False
        summary = item.get("summary")
        try:
            if not isinstance(summary, dict) or set(summary) != set(q0_coverage.METRICS):
                raise ValueError("unexpected metric keys")
            counters = {metric: q0_coverage._counter(summary, metric) for metric in q0_coverage.METRICS}
            normalized.append({"path": relative, "summary": counters})
        except (KeyError, TypeError, ValueError) as exc:
            issues.append(f"{label} has invalid per-file counters: {exc}")
            complete = False
    if len(set(paths)) != len(paths) or paths != sorted(paths):
        issues.append(f"{label} paths are not unique and sorted")
    if type(entry.get("file_count")) is not int or entry.get("file_count") != len(files):
        issues.append(f"{label} file_count does not match its file rows")
    if len(normalized) == len(files):
        recomputed = q0_coverage.aggregate_files(normalized)
        if entry.get("summary") != recomputed:
            issues.append(f"{label} summary does not equal counters recomputed from its files")
    else:
        complete = False
    return normalized, complete


def coverage_audit_gate(root: Path = ROOT, recorded_sha256: str = COVERAGE_RECORDED_SHA256) -> dict:
    """Audit the checked-in locally measured coverage record without claiming this invocation reran it."""
    root = Path(root)
    path = root / COVERAGE_REPORT_PATH
    gate = {
        "id": "coverage-baseline-audit",
        "evidence_origin": "checked_in_local_measurement",
        "fresh_measurement": False,
        "path": COVERAGE_REPORT_PATH,
        "recorded_sha256": recorded_sha256,
    }
    issues: list[str] = []
    unverified_reasons: list[str] = []
    try:
        raw = path.read_bytes()
    except OSError as exc:
        gate.update(status="fail", sha256=None, sha256_matches_recorded=False, issues=[f"cannot read checked-in coverage report: {exc}"])
        gate["reason"] = gate["issues"][0]
        return gate
    actual = hashlib.sha256(raw).hexdigest()
    digest_matches = actual == recorded_sha256
    gate.update(sha256=actual, sha256_matches_recorded=digest_matches)
    if not digest_matches:
        issues.append("checked-in coverage report SHA-256 differs from the documented measured-record digest")
    try:
        report = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        gate.update(status="fail", issues=issues + [f"checked-in coverage report is not valid UTF-8 JSON: {exc}"])
        gate["reason"] = "coverage baseline audit failed: " + "; ".join(gate["issues"])
        return gate
    if not isinstance(report, dict):
        gate.update(status="fail", issues=issues + ["coverage report root is not an object"])
        gate["reason"] = "coverage baseline audit failed: " + "; ".join(gate["issues"])
        return gate
    if report.get("schema") != q0_coverage.SCHEMA:
        issues.append("coverage report schema differs from the current runner schema")
    if report.get("generated_by") != "scripts/q0_coverage.py":
        issues.append("coverage report generated_by does not identify scripts/q0_coverage.py")
    if report.get("status") != q0_coverage.STATUS:
        issues.append("coverage report status differs from the runner's measured-baseline status")
    if report.get("unverified") != q0_coverage.UNVERIFIED:
        issues.append("coverage report unverified non-claims differ from the current runner")
    if report.get("limitations") != q0_coverage.LIMITATIONS:
        unverified_reasons.append("coverage record limitations differ from the current raw-src-scope runner; the recorded metrics are not a new coverage run or a production-only baseline")
    environment = report.get("environment")
    expected_environment = {"os", "machine", "cargo", "rustc", "rustc_verbose", "llvm_cov", "llvm_profdata", "command", "note"}
    if not isinstance(environment, dict):
        issues.append("coverage report environment is not an object")
    else:
        if set(environment) != expected_environment:
            issues.append("coverage report environment keys differ from the expected toolchain provenance schema")
        for key in sorted(expected_environment):
            if not isinstance(environment.get(key), str) or not environment[key].strip():
                issues.append(f"coverage report environment.{key} is missing or empty")
        if environment.get("command") != q0_coverage.COMMAND:
            issues.append("coverage report command differs from the bounded offline instrumented command")
        try:
            q0_coverage.validate_toolchain(environment.get("rustc_verbose"), environment.get("llvm_cov"), environment.get("llvm_profdata"))
        except q0_coverage.CoverageError as exc:
            unverified_reasons.append(f"recorded coverage toolchain is not self-consistent: {exc}")
    scopes = report.get("scopes")
    recomputed: dict[str, object] = {"scopes": {}}
    if not isinstance(scopes, dict):
        issues.append("coverage report scopes is not an object")
    else:
        expected_scopes = set(q0_coverage.SOURCE_SCOPES) | {"production"}
        extra_scopes = sorted(set(scopes) - expected_scopes)
        missing_scopes = sorted(expected_scopes - set(scopes))
        if extra_scopes:
            issues.append("coverage report contains unknown workspace scopes: " + ", ".join(extra_scopes))
        normalized_by_scope: dict[str, list[dict]] = {}
        ready = True
        for scope, (prefix, kind) in q0_coverage.SOURCE_SCOPES.items():
            if scope not in scopes:
                continue
            normalized, complete = _audit_coverage_scope(scope, scopes[scope], kind, prefix, root, issues)
            normalized_by_scope[scope] = normalized
            ready = ready and complete
            if isinstance(scopes[scope], dict):
                recomputed["scopes"][scope] = scopes[scope].get("summary")
        production_scopes = [scope for scope, (_prefix, kind) in q0_coverage.SOURCE_SCOPES.items() if kind == "production" and scope in normalized_by_scope]
        production = scopes.get("production")
        if not isinstance(production, dict):
            issues.append("scope production is missing or malformed")
        else:
            expected_production_keys = {"kind", "included_scopes", "file_count", "summary"}
            if set(production) != expected_production_keys:
                issues.append("production scope keys differ from the expected aggregate schema")
            if production.get("kind") != "production_total":
                issues.append("production scope kind is not production_total")
            if production.get("included_scopes") != production_scopes:
                issues.append("production scope included_scopes differs from the production scopes")
            production_files = [entry for scope in production_scopes for entry in normalized_by_scope.get(scope, [])]
            if type(production.get("file_count")) is not int or production.get("file_count") != len(production_files):
                issues.append("production scope file_count does not equal the summed production scope file rows")
            production_inputs_complete = all(
                isinstance(scopes.get(scope), dict)
                and isinstance(scopes[scope].get("files"), list)
                and len(normalized_by_scope[scope]) == len(scopes[scope]["files"])
                for scope in production_scopes
            )
            if not production_inputs_complete:
                ready = False
            else:
                production_summary = q0_coverage.aggregate_files(production_files)
                if production.get("summary") != production_summary:
                    issues.append("production scope summary does not equal counters recomputed from " + "/".join(production_scopes) + " files")
                recomputed["scopes"]["production"] = production_summary
        recomputed["file_count"] = sum(len(entries) for entries in normalized_by_scope.values())
        recomputed["production_file_count"] = sum(len(normalized_by_scope.get(scope, [])) for scope in production_scopes)
        if ready and missing_scopes:
            # A valid older record predates newly measured scopes (for example
            # a workspace crate added after that local run). Present rows and
            # the recorded aggregate were checked above. Absent current files
            # are temporal inventory drift, never a fresh pass.
            try:
                current_inventory = q0_coverage.source_inventory(root)
            except q0_coverage.CoverageError as exc:
                issues.append(f"coverage source inventory validation failed: {exc}")
            else:
                drift = {}
                for scope, current_files in current_inventory.items():
                    recorded_files = sorted(item["path"] for item in normalized_by_scope.get(scope, []))
                    new_files = sorted(set(current_files) - set(recorded_files))
                    absent_files = sorted(set(recorded_files) - set(current_files))
                    if new_files or absent_files:
                        drift[scope] = {
                            "not_in_export": new_files,
                            "not_on_disk": absent_files,
                            "recorded_file_count": len(recorded_files),
                            "current_disk_file_count": len(current_files),
                        }
                if drift:
                    gate["source_inventory_drift"] = drift
                    details = "; ".join(
                        f"{scope}: not_in_export={entry['not_in_export']}, not_on_disk={entry['not_on_disk']}"
                        for scope, entry in drift.items()
                    )
                    unverified_reasons.append(
                        f"source inventory drift after recorded measurement (recorded scopes omit current {', '.join(missing_scopes)}): {details}; "
                        f"recorded inventory has {recomputed['file_count']} files, current disk has {sum(len(files) for files in current_inventory.values())}; "
                        "this path inventory check does not remeasure changed existing files and the recorded coverage is not current evidence for added or removed files"
                    )
                else:
                    issues.append("coverage report omits current scopes but no source inventory drift explains the difference")
        elif ready:
            try:
                q0_coverage.validate_inventory(scopes, root)
            except (q0_coverage.CoverageError, KeyError, TypeError, ValueError) as exc:
                message = str(exc)
                if message.startswith("coverage source drift in scope "):
                    # The record's digest and internal totals can remain intact
                    # while the workspace grows or shrinks after measurement.
                    # Report that temporal limitation explicitly as unverified,
                    # not as tampering or a fresh coverage failure.
                    try:
                        current_inventory = q0_coverage.source_inventory(root)
                    except q0_coverage.CoverageError:
                        current_inventory = None
                    if current_inventory is not None:
                        drift = {}
                        for scope, current_files in current_inventory.items():
                            recorded_files = sorted(item["path"] for item in normalized_by_scope[scope])
                            new_files = sorted(set(current_files) - set(recorded_files))
                            absent_files = sorted(set(recorded_files) - set(current_files))
                            if new_files or absent_files:
                                drift[scope] = {
                                    "not_in_export": new_files,
                                    "not_on_disk": absent_files,
                                    "recorded_file_count": len(recorded_files),
                                    "current_disk_file_count": len(current_files),
                                }
                    else:
                        drift = {}
                    if drift:
                        gate["source_inventory_drift"] = drift
                        details = "; ".join(
                            f"{scope}: not_in_export={entry['not_in_export']}, not_on_disk={entry['not_on_disk']}"
                            for scope, entry in drift.items()
                        )
                        disk_count = sum(entry["current_disk_file_count"] for entry in drift.values())
                        disk_count += recomputed["file_count"] - sum(entry["recorded_file_count"] for entry in drift.values())
                        unverified_reasons.append(
                            f"source inventory drift after recorded measurement: {details}; "
                            f"recorded inventory has {recomputed['file_count']} files, current disk has {disk_count}; "
                            "this path inventory check does not remeasure changed existing files and the recorded coverage is not current evidence for added or removed files"
                        )
                    else:
                        issues.append(f"coverage source inventory validation failed: {message}")
                elif message.startswith(("missing workspace source tree for scope ", "empty workspace source tree for scope ")):
                    gate["source_inventory_comparison"] = {"status": "unavailable", "reason": message}
                    unverified_reasons.append(f"source inventory comparison unavailable after recorded measurement: {message}")
                else:
                    issues.append(f"coverage source inventory validation failed: {message}")
        else:
            issues.append("coverage source inventory could not be validated because scope rows are malformed")
        try:
            content_drift = q0_coverage.validate_inventory_content(scopes, root)
        except q0_coverage.CoverageError as exc:
            issues.append(f"coverage source content binding validation failed: {exc}")
        else:
            if content_drift:
                gate["source_content_drift"] = content_drift
                unverified_reasons.append(
                    "recorded coverage input content differs from the current workspace ("
                    + "; ".join(f"{scope}: {paths}" for scope, paths in sorted(content_drift.items()))
                    + "); the recorded counters are dated history for an older input and are not current evidence"
                )
    gate["recomputed"] = recomputed
    gate["historical_completeness"] = "complete" if not issues else "incomplete"
    gate["current_applicability"] = "current" if not issues and not unverified_reasons else "stale"
    if issues:
        gate["status"] = "fail"
        gate["issues"] = issues
        gate["reason"] = "coverage baseline audit failed: " + "; ".join(issues)
    elif unverified_reasons:
        gate["status"] = "unverified"
        gate["caveats"] = unverified_reasons
        gate["reason"] = "checked-in coverage record is not a valid current baseline: " + "; ".join(unverified_reasons)
    else:
        gate["status"] = "pass"
        gate["reason"] = "checked-in locally measured raw-src coverage record matches its digest, self-consistent toolchain, recomputes consistently and its source inventory matches the current workspace; q0_report.py does not rerun coverage and this is not a production-only claim"
    return gate


def overall_status(gates: list[dict], unverified: list[dict]) -> str:
    if any(gate["status"] == "fail" for gate in gates):
        return "failed"
    if unverified:
        return "incomplete"
    if any(gate["status"] in {"skipped", "unverified"} for gate in gates):
        return "incomplete"
    return "verified"


def build_report() -> dict:
    manifest = ROOT / "Cargo.toml"
    env = command_env()
    fresh_mutation_report = os.environ.get("YONE_MUTATION_REPORT_PATH")
    gates = [format_gate(manifest, env), tests_gate(manifest, env), docs_gate(env), selftests_gate(env), fuzz_selftests_gate(env), coverage_selftests_gate(env), mutation_selftests_gate(env), semantic_selftests_gate(env), interop_selftests_gate(env), corpus_selftests_gate(env), fuzz_smoke_gate(env), semantic_smoke_gate(env), interop_smoke_gate(env), corpus_smoke_gate(env), mutation_smoke_gate(env, fresh_mutation_report), coverage_audit_gate()]
    for gate in gates:
        if "evidence_origin" not in gate:
            gate["evidence_origin"] = "current_run" if gate.get("status") == "pass" else "failed_this_invocation"
    unverified = [{"id": item_id, "status": "unverified", "reason": reason} for item_id, reason in UNVERIFIED]
    report = {
        "schema": SCHEMA,
        "generated_by": "scripts/q0_report.py",
        "status": overall_status(gates, unverified),
        "environment": {
            "os": sys.platform,
            "machine": platform.machine(),
            "cargo": version_line([cargo_bin(env), "--version"], env),
            "rustc": version_line([env.get("RUSTC", "rustc"), "--version"], env),
            "note": "local host run without timestamp so the checked-in report is reviewable; rerun for current evidence",
        },
        "gates": gates,
        "evidence_model": {
            "fresh_this_invocation": [gate["id"] for gate in gates if gate["evidence_origin"] == "current_run"],
            "checked_in_local_measurement_only": [gate["id"] for gate in gates if gate["evidence_origin"] == "checked_in_local_measurement"],
            "note": "Gates in fresh_this_invocation were executed and passed in this invocation. coverage-baseline-audit has fresh_measurement=false: it audits the checked-in locally measured raw-src record's digest, self-consistent toolchain provenance, exact current source inventory and recomputed metrics; it does not run coverage or turn it into production-only coverage. A mismatched recorded toolchain, changed limitations or source inventory drift makes that gate unverified, not a fresh pass; drift lists recorded-versus-disk paths only. Unverified entries remain explicit non-claims.",
        },
        "skipped": [],
        "unverified": unverified,
        "limitations": [
            "Only the gate entries above are executed observations; unverified entries are explicit non-claims, not successes.",
            "Passing tests do not establish coverage or mutation thresholds, protocol interoperability, or platform release readiness.",
            "The report is a point-in-time local record and must be regenerated after changes.",
        ],
    }
    # The committable report never carries a local absolute path; such paths
    # stay in the internal diagnostics on stderr.
    return redact_report_paths(report)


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


def console_summary(report: object) -> str:
    """Format a safe console summary even when test metadata was unavailable."""
    if not isinstance(report, dict):
        return "Q0 report status=invalid missing-or-malformed-report"
    status = report.get("status", "unknown")
    gates = report.get("gates")
    if not isinstance(gates, list):
        gates = []
    tests = next((gate for gate in gates if isinstance(gate, dict) and gate.get("id") == "workspace-rust-tests"), None)
    totals = tests.get("totals") if isinstance(tests, dict) else None
    if not isinstance(totals, dict):
        totals = {}
    passed = totals.get("passed", "unavailable")
    failed = totals.get("failed", "unavailable")
    unverified = report.get("unverified")
    unverified_count = len(unverified) if isinstance(unverified, list) else "unavailable"
    return f"Q0 report status={status} rust_tests_passed={passed} rust_tests_failed={failed} unverified={unverified_count}"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, help="write the report atomically to this path instead of stdout")
    args = parser.parse_args()
    report = build_report()
    rendered = json.dumps(report, indent=2, ensure_ascii=False) + "\n"
    if args.output is None:
        sys.stdout.write(rendered)
    else:
        destination = args.output if args.output.is_absolute() else ROOT / args.output
        write_atomic(destination, rendered)
        print(console_summary(report))
    return 1 if report["status"] == "failed" else 0


if __name__ == "__main__":
    raise SystemExit(main())
